use crate::xml::{first_descendant_text, parse_xml};
use crate::{Error, Result};
use rand::rngs::OsRng;
use rsa::{BigUint, Pkcs1v15Encrypt, RsaPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

pub const MAX_CAPTCHA_IMAGE_BYTES: usize = 128 * 1024;

const SAFE_AUTH_FIELDS: &[&str] = &[
    "ErrorCode",
    "NextService",
    "NextAuth",
    "CurAuth",
    "IsFirstAuth",
    "RndImg",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthState {
    Authenticated,
    PasswordRequired,
    CaptchaRequired,
    SmsRequired,
    TokenRequired,
    CertificateRequired,
    HidRequired,
    SsoRequired,
    SecondaryUnknown,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AuthSummary {
    pub error_code: i64,
    pub next_service: String,
    pub state: AuthState,
    pub cur_auth: i64,
    pub session_identifier_present: bool,
    pub schema_fields: Vec<String>,
}

pub fn safe_int(value: &str, default: i64) -> i64 {
    value.parse().unwrap_or(default)
}

pub fn safe_next_service(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        return String::new();
    }
    if value.len() <= 64
        && value
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_/-".contains(character))
    {
        value.to_owned()
    } else {
        "present_unknown".to_owned()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthChallengeKind {
    GraphicCaptcha,
    Sms,
    Token,
    RadiusChallenge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptchaImageFormat {
    Png,
    Jpeg,
    Gif,
    Bmp,
    Webp,
}

impl CaptchaImageFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpg",
            Self::Gif => "gif",
            Self::Bmp => "bmp",
            Self::Webp => "webp",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthChallenge {
    pub kind: AuthChallengeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub can_refresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub image_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_format: Option<CaptchaImageFormat>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthChallengeResponse {
    Code(Zeroizing<String>),
    Refresh,
}

pub fn detect_captcha_image_format(
    bytes: &[u8],
    content_type: Option<&str>,
) -> Option<CaptchaImageFormat> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(CaptchaImageFormat::Png);
    }
    if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some(CaptchaImageFormat::Jpeg);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(CaptchaImageFormat::Gif);
    }
    if bytes.starts_with(b"BM") {
        return Some(CaptchaImageFormat::Bmp);
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        return Some(CaptchaImageFormat::Webp);
    }
    let mime = content_type?.split(';').next()?.trim().to_ascii_lowercase();
    match mime.as_str() {
        "image/png" => Some(CaptchaImageFormat::Png),
        "image/jpeg" | "image/jpg" => Some(CaptchaImageFormat::Jpeg),
        "image/gif" => Some(CaptchaImageFormat::Gif),
        "image/bmp" | "image/x-ms-bmp" => Some(CaptchaImageFormat::Bmp),
        "image/webp" => Some(CaptchaImageFormat::Webp),
        _ => None,
    }
}

pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let value = (b0 << 16) | (b1 << 8) | b2;
        output.push(TABLE[((value >> 18) & 0x3f) as usize] as char);
        output.push(TABLE[((value >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[((value >> 6) & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(value & 0x3f) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(Error("invalid base64 length".into()));
    }
    let decode_char = |byte: u8| -> Result<u8> {
        match byte {
            b'A'..=b'Z' => Ok(byte - b'A'),
            b'a'..=b'z' => Ok(byte - b'a' + 26),
            b'0'..=b'9' => Ok(byte - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(Error("invalid base64 character".into())),
        }
    };
    let mut output = Vec::with_capacity((bytes.len() / 4) * 3);
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (index + 1) * 4 == bytes.len();
        let v0 = u32::from(decode_char(chunk[0])?);
        let v1 = u32::from(decode_char(chunk[1])?);
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return Err(Error("unexpected base64 padding".into()));
        }
        if pad2 && !pad3 {
            return Err(Error("malformed base64 padding".into()));
        }
        let v2 = if pad2 {
            0
        } else {
            u32::from(decode_char(chunk[2])?)
        };
        let v3 = if pad3 {
            0
        } else {
            u32::from(decode_char(chunk[3])?)
        };
        let value = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        output.push(((value >> 16) & 0xff) as u8);
        if !pad2 {
            output.push(((value >> 8) & 0xff) as u8);
        }
        if !pad3 {
            output.push((value & 0xff) as u8);
        }
    }
    Ok(output)
}

pub fn auth_error_message(error_code: i64) -> Option<&'static str> {
    match error_code {
        20004 | 20009 => Some("用户名或密码错误"),
        20005 => Some("当前不在允许登录的时间段内"),
        20006 => Some("账号已过期，请联系管理员"),
        20007 => Some("账号已被禁用，请联系管理员"),
        20008 | 20017 => Some("网关未启用当前认证方式"),
        20011 | 20211 | 20212 => Some("短信验证码发送失败，请稍后重试"),
        20012 => Some("短信验证码错误，请重新输入"),
        20014 | 20026 => Some("登录会话已超时，请重新连接"),
        20016 => Some("账号未绑定手机号码，无法进行短信认证，请联系管理员"),
        20018 => Some("网关已达到最大在线用户限制"),
        20019 => Some("所在用户组已达到最大在线用户限制"),
        20020 | 20042 => Some("认证错误次数过多，账号已被锁定"),
        20023 => Some("图形验证码错误或已过期，请重新输入"),
        20029 => Some("需要进行挑战认证"),
        20030 => Some("挑战认证失败，请重新输入"),
        20032 | 20285 => Some("动态口令错误，请重新输入"),
        20040 => Some("认证错误次数过多，当前 IP 已被锁定"),
        20041 | 20043 => Some("网关已启用图形验证码，请输入图形验证码"),
        20044 => Some("短信验证码已过期并已重新发送，请输入最新收到的验证码"),
        20047 => Some("挑战认证已超时，请重新连接"),
        20048 | 20262 => Some("当前账号不符合网关登录策略，禁止登录"),
        20049 => Some("网关防中间人攻击校验未通过"),
        20053 => Some("用户名或密码错误，且网关已启用图形验证码；请核对密码后重试"),
        20268 => Some("验证码已过期，请重新获取"),
        _ => None,
    }
}

pub fn sanitize_phone_hint(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_digit() || matches!(c, '*' | '-' | '+' | ' ' | ';' | ','))
        .take(64)
        .collect();
    let cleaned = cleaned.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_owned())
}

pub fn sanitize_challenge_prompt(raw: &str) -> Option<String> {
    let mut cleaned = String::new();
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if in_tag => {}
            c if c.is_control() => {
                if !cleaned.ends_with(' ') {
                    cleaned.push(' ');
                }
            }
            c => cleaned.push(c),
        }
        if cleaned.chars().count() >= 160 {
            break;
        }
    }
    let cleaned = cleaned.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_owned())
}

pub fn classify_auth(error_code: i64, next_service: &str) -> AuthState {
    let normalized = if error_code == 20021 { 1 } else { error_code };
    if normalized == 20029 {
        return AuthState::CaptchaRequired;
    }
    if !matches!(normalized, 1 | 2) {
        return AuthState::Failed;
    }
    if next_service.is_empty() {
        return if normalized == 1 {
            AuthState::Authenticated
        } else {
            AuthState::SecondaryUnknown
        };
    }
    match next_service {
        "auth/psw" => AuthState::PasswordRequired,
        "auth/challenge" => AuthState::CaptchaRequired,
        "auth/sms" => AuthState::SmsRequired,
        "auth/token" => AuthState::TokenRequired,
        "auth/logincert" | "auth/_key" => AuthState::CertificateRequired,
        "auth/hid" => AuthState::HidRequired,
        "auth/domain" | "auth/wechat" | "auth/wechat_qrcode" => AuthState::SsoRequired,
        _ => AuthState::SecondaryUnknown,
    }
}

fn resolve_next_service(next_service: &str, next_auth: &str) -> String {
    let safe = safe_next_service(next_service);
    if !safe.is_empty() {
        return safe;
    }
    match next_auth.trim() {
        "2" => "auth/sms".to_owned(),
        "7" => "auth/token".to_owned(),
        "0" => "auth/logincert".to_owned(),
        _ => String::new(),
    }
}

pub fn auth_summary(data: &[u8], source: &str) -> Result<AuthSummary> {
    let document = parse_xml(data, source)?;
    let root = document.root_element();
    let auth = if root.tag_name().name() == "Auth" {
        root
    } else {
        root.descendants()
            .find(|node| node.is_element() && node.tag_name().name() == "Auth")
            .ok_or_else(|| Error(format!("{source}: missing Auth element")))?
    };
    let error_code = safe_int(&first_descendant_text(auth, "ErrorCode"), 0);
    let next_service = resolve_next_service(
        &first_descendant_text(auth, "NextService"),
        &first_descendant_text(auth, "NextAuth"),
    );
    let fields = auth
        .descendants()
        .filter(|node| node.is_element())
        .map(|node| node.tag_name().name())
        .filter(|name| SAFE_AUTH_FIELDS.contains(name))
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(AuthSummary {
        error_code,
        next_service: next_service.clone(),
        state: classify_auth(error_code, &next_service),
        cur_auth: safe_int(&first_descendant_text(auth, "CurAuth"), 0),
        session_identifier_present: !first_descendant_text(auth, "TwfID").is_empty(),
        schema_fields: fields,
    })
}

pub fn pkcs1_v1_5_encode_with<F>(
    message: &[u8],
    size: usize,
    mut random_source: F,
) -> Result<Vec<u8>>
where
    F: FnMut(usize) -> Vec<u8>,
{
    if message.len() > size.saturating_sub(11) {
        return Err(Error(
            "password material is too long for the gateway RSA key".into(),
        ));
    }
    let padding_length = size - message.len() - 3;
    let mut padding = Vec::with_capacity(padding_length);
    while padding.len() < padding_length {
        for byte in random_source(padding_length - padding.len()) {
            if byte != 0 {
                padding.push(byte);
            }
            if padding.len() == padding_length {
                break;
            }
        }
    }
    let mut encoded = Vec::with_capacity(size);
    encoded.extend_from_slice(&[0, 2]);
    encoded.extend_from_slice(&padding);
    encoded.push(0);
    encoded.extend_from_slice(message);
    Ok(encoded)
}

pub fn rsa_encrypt_hex(message: &[u8], modulus_hex: &str, exponent: u64) -> Result<String> {
    let modulus_bytes = hex::decode(modulus_hex)
        .map_err(|_| Error("gateway returned an invalid RSA modulus".into()))?;
    let modulus = BigUint::from_bytes_be(&modulus_bytes);
    let exponent = BigUint::from(exponent);
    let key = RsaPublicKey::new(modulus, exponent)
        .map_err(|_| Error("gateway returned invalid RSA parameters".into()))?;
    let size = rsa::traits::PublicKeyParts::size(&key);
    if message.len() > size.saturating_sub(11) {
        return Err(Error(
            "password material is too long for the gateway RSA key".into(),
        ));
    }
    let encrypted = key
        .encrypt(&mut OsRng, Pkcs1v15Encrypt, message)
        .map_err(|error| Error(format!("RSA encryption failed: {error}")))?;
    Ok(hex::encode(encrypted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_transitions_fail_closed() {
        assert_eq!(classify_auth(1, ""), AuthState::Authenticated);
        assert_eq!(classify_auth(20021, ""), AuthState::Authenticated);
        assert_eq!(classify_auth(20021, "auth/sms"), AuthState::SmsRequired);
        assert_eq!(classify_auth(2, "auth/sms"), AuthState::SmsRequired);
        assert_eq!(
            classify_auth(2, "auth/future-method"),
            AuthState::SecondaryUnknown
        );
        assert_eq!(classify_auth(1001, "auth/sms"), AuthState::Failed);
    }

    #[test]
    fn deterministic_encoding_has_correct_shape() {
        let encoded = pkcs1_v1_5_encode_with(b"message", 64, |size| vec![1; size]).unwrap();
        assert_eq!(encoded.len(), 64);
        assert!(encoded.starts_with(&[0, 2]));
        assert!(encoded.ends_with(b"\0message"));
        assert!(!encoded[2..56].contains(&0));
    }

    #[test]
    fn rsa_ciphertext_has_fixed_modulus_width() {
        let modulus = (BigUint::from(1_u8) << 512) - BigUint::from(569_u16);
        let encrypted =
            rsa_encrypt_hex(b"message", &hex::encode(modulus.to_bytes_be()), 3).unwrap();
        assert_eq!(encrypted.len(), 128);
    }

    #[test]
    fn summary_does_not_retain_secrets() {
        let data = br#"<Auth><ErrorCode>1</ErrorCode><NextService>auth/sms</NextService>
            <CurAuth>1</CurAuth><TwfID>secret-session</TwfID>
            <CSRF_RAND_CODE>secret-csrf</CSRF_RAND_CODE><Note>private-note</Note></Auth>"#;
        let summary = auth_summary(data, "test").unwrap();
        let serialized = serde_json::to_string(&summary).unwrap();
        assert_eq!(summary.state, AuthState::SmsRequired);
        assert!(summary.session_identifier_present);
        assert!(!serialized.contains("secret-session"));
        assert!(!serialized.contains("secret-csrf"));
        assert!(!serialized.contains("private-note"));
    }

    #[test]
    fn next_auth_and_radius_challenge_codes_map_to_expected_states() {
        let sms = br#"<Auth><ErrorCode>2</ErrorCode><NextAuth>2</NextAuth></Auth>"#;
        assert_eq!(
            auth_summary(sms, "test").unwrap().state,
            AuthState::SmsRequired
        );
        let totp = br#"<Auth><ErrorCode>1</ErrorCode><NextAuth>7</NextAuth></Auth>"#;
        assert_eq!(
            auth_summary(totp, "test").unwrap().state,
            AuthState::TokenRequired
        );
        let radius = br#"<Auth><ErrorCode>20029</ErrorCode></Auth>"#;
        assert_eq!(
            auth_summary(radius, "test").unwrap().state,
            AuthState::CaptchaRequired
        );
        assert!(auth_error_message(20023).unwrap().contains("图形验证码"));
        assert!(auth_error_message(20012).unwrap().contains("短信验证码"));
        assert!(auth_error_message(20032).unwrap().contains("动态口令"));
    }

    #[test]
    fn base64_and_captcha_format_detection_round_trip() {
        for sample in [&b""[..], b"a", b"ab", b"abc", b"\x89PNG\r\n\x1a\nhello"] {
            let encoded = encode_base64(sample);
            assert_eq!(decode_base64(&encoded).unwrap(), sample);
        }
        assert!(decode_base64("abc").is_err());
        assert!(decode_base64("ab=c").is_err());
        assert_eq!(
            detect_captcha_image_format(b"\x89PNG\r\n\x1a\nrest", None),
            Some(CaptchaImageFormat::Png)
        );
        assert_eq!(
            detect_captcha_image_format(&[0xff, 0xd8, 0xff, 0xe0], None),
            Some(CaptchaImageFormat::Jpeg)
        );
        assert_eq!(
            detect_captcha_image_format(b"GIF89a...", None),
            Some(CaptchaImageFormat::Gif)
        );
        assert_eq!(
            detect_captcha_image_format(b"BM...", None),
            Some(CaptchaImageFormat::Bmp)
        );
        assert_eq!(
            detect_captcha_image_format(b"unknown", Some("image/png; charset=binary")),
            Some(CaptchaImageFormat::Png)
        );
        assert_eq!(detect_captcha_image_format(b"not-an-image", None), None);
    }

    #[test]
    fn sanitizers_strip_html_and_preserve_safe_hints() {
        assert_eq!(
            sanitize_phone_hint(" 138****1234;<script> "),
            Some("138****1234;".into())
        );
        assert_eq!(
            sanitize_challenge_prompt("<b>Enter</b> token\nnow"),
            Some("Enter token now".into())
        );
    }
}
