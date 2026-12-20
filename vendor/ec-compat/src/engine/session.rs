use crate::auth::{
    AuthChallenge, AuthChallengeKind, AuthChallengeResponse, AuthState, MAX_CAPTCHA_IMAGE_BYTES,
    auth_error_message, auth_summary, detect_captcha_image_format, rsa_encrypt_hex, safe_int,
    sanitize_challenge_prompt, sanitize_phone_hint,
};
use crate::config::{GatewayConfiguration, parse_gateway_configuration};
use crate::engine::data_plane::EasyConnectDataPlane;
use crate::modern::{ModernSessionId, parse_sha256_pin, request_modern_token_with_pin};
use crate::probe::{DEFAULT_TIMEOUT_SECONDS, GatewaySession};
use crate::session_renewal::{MaintenanceStatus, Termination};
use crate::session_status::SessionEndReason;
use crate::session_status::{SessionStatus, SessionStatusQuery};
use crate::xml::{first_descendant_text, parse_xml};
use crate::{Error, Result};
use rand::RngCore;
use reqwest::Method;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::Duration;
use url::Url;
use zeroize::{Zeroize, Zeroizing};

const MAX_INTERACTIVE_AUTH_STEPS: usize = 12;
const DEFAULT_RAND_CODE_PATH: &str = "/por/rand_code.csp";
const SMS_CONFIG_PATH: &str = "/por/login_sms.csp?apiversion=1";
const SMS_RESEND_PATH: &str = "/por/post_sms.csp?apiversion=1";
const SMS_LOGIN_PATH: &str = "/por/login_sms1.csp?apiversion=1";
const TOKEN_LOGIN_PATH: &str = "/por/login_token.csp?apiversion=1";
const TOTP_LOGIN_PATH: &str = "/auth/token?apiversion=1";
const RADIUS_LOGIN_PATH: &str = "/por/login_radius.csp?apiversion=1";

pub struct AuthenticatedEngineSession {
    http: GatewaySession,
    password_policy: Option<crate::password::PasswordPolicy>,
    logout_path: String,
    gateway_host: String,
    timeout: Duration,
    modern_session: ModernSessionId,
    base_url: String,
    https_pin: Option<[u8; 32]>,
    resource_path: String,
    gateway_configuration: GatewayConfiguration,
    configured_certificate_pin: Option<[u8; 32]>,
    status_query: SessionStatusQuery,
    renewal: MaintenanceStatus,
}

impl AuthenticatedEngineSession {
    pub fn password_policy(&self) -> Option<&crate::password::PasswordPolicy> {
        self.password_policy.as_ref()
    }
    /// Number of positive TIMQ validity replies received by this login's worker.
    pub fn renewal_confirmations(&self) -> u64 {
        self.renewal.confirmations()
    }
    pub fn authenticate(config: &Value, username: &str, password: &str) -> Result<Self> {
        Self::authenticate_interactive(config, username, password, |challenge| {
            let label = match challenge.kind {
                AuthChallengeKind::GraphicCaptcha => "图形验证码",
                AuthChallengeKind::Sms => "短信验证码",
                AuthChallengeKind::Token => "动态口令",
                AuthChallengeKind::RadiusChallenge => "挑战认证",
            };
            Err(Error(format!(
                "网关要求进行{label}验证，当前模式不支持交互式输入"
            )))
        })
    }

    pub fn authenticate_interactive<F>(
        config: &Value,
        username: &str,
        password: &str,
        on_challenge: F,
    ) -> Result<Self>
    where
        F: FnMut(&AuthChallenge) -> Result<AuthChallengeResponse>,
    {
        let base_url = required_text(config, "base_url")?;
        let parsed_url = Url::parse(base_url).map_err(|_| Error("invalid gateway URL".into()))?;
        let gateway_host = parsed_url
            .host_str()
            .ok_or_else(|| Error("gateway host missing".into()))?
            .to_owned();
        let timeout = Duration::from_secs(
            config["timeout_seconds"]
                .as_u64()
                .unwrap_or(DEFAULT_TIMEOUT_SECONDS),
        );
        let pin = config["tls"]["leaf_sha256"]
            .as_str()
            .map(parse_sha256_pin)
            .transpose()?;
        let outcome = authenticate_http_interactive(config, username, password, on_challenge)?;
        let mut pending = PendingSession {
            http: Some(outcome.http),
            logout_path: required_endpoint(config, "logout")?.to_owned(),
        };
        let password_policy = match outcome.password_policy {
            Some(policy) => Some(policy),
            None => crate::password::PasswordPolicy::from_login(&outcome.login)?,
        };
        if let Some(policy) = &password_policy {
            if policy.required() {
                return Err(Error(format!(
                    "{}；请运行 easy-connect change-password。{}",
                    policy.message(),
                    policy.marker()
                )));
            }
        }
        let modern_session = ModernSessionId::from_bytes(outcome.session_id.as_bytes())?;
        let status_query =
            SessionStatusQuery::new(outcome.session_id, outcome.modulus, outcome.exponent);
        let resource_path = required_endpoint(config, "resource_list")?.to_owned();
        let http = pending
            .http
            .as_ref()
            .ok_or_else(|| Error("missing HTTP session".into()))?;

        let configuration_path = required_endpoint(config, "session_config")?;
        let (configuration, _, _) =
            http.request("session_config", configuration_path, Method::GET, None)?;
        let configuration = Zeroizing::new(configuration);
        let gateway_configuration = parse_gateway_configuration(&configuration)?;
        if !gateway_configuration.has_l3_configuration {
            return Err(Error("gateway supplied no L3 configuration".into()));
        }

        let configured_certificate_pin = config["modern_tunnel"]["special_tls_leaf_sha256"]
            .as_str()
            .filter(|value| !value.is_empty())
            .map(parse_sha256_pin)
            .transpose()?;
        Ok(Self {
            password_policy,
            http: pending
                .http
                .take()
                .ok_or_else(|| Error("missing HTTP session".into()))?,
            logout_path: required_endpoint(config, "logout")?.to_owned(),
            gateway_host,
            timeout,
            modern_session,
            base_url: base_url.to_owned(),
            https_pin: pin,
            resource_path,
            gateway_configuration,
            configured_certificate_pin,
            status_query,
            renewal: MaintenanceStatus::default(),
        })
    }

    /// Starts the TLS data channels and legacy TIMQ renewal for this login.
    /// TIMQ uses an independent unencrypted, unauthenticated TCP connection
    /// carrying the session ID, as required by the macOS 7.6.7 protocol.
    pub fn establish_data_plane(&self) -> Result<EasyConnectDataPlane> {
        let acquisition = request_modern_token_with_pin(
            &self.base_url,
            &self.modern_session,
            self.timeout,
            self.https_pin,
        )?;
        let mut plane = EasyConnectDataPlane::connect(
            &self.gateway_host,
            &acquisition,
            self.timeout,
            self.configured_certificate_pin.as_ref(),
        )?;
        plane.start_session_renewal(&self.modern_session, self.renewal.clone())?;
        Ok(plane)
    }

    /// P0 diagnostic only. Unlike the data plane, this sends the session ID
    /// in plaintext and cannot authenticate the peer. The HTTPS verification
    /// below does NOT secure the subsequent independent TCP connection.
    /// Call only after explicit consent to the legacy protocol's exposure.
    pub fn probe_legacy_renewal_without_server_authentication(
        &self,
        uptime_seconds: u32,
    ) -> Result<(
        crate::session_renewal::LegacyProbe,
        crate::session_renewal::Observation,
    )> {
        let acquisition = request_modern_token_with_pin(
            &self.base_url,
            &self.modern_session,
            self.timeout,
            self.https_pin,
        )?;
        crate::session_renewal::LegacyProbe::connect_without_server_authentication(
            acquisition.peer_address(),
            &self.modern_session,
            uptime_seconds,
        )
    }

    pub fn resource_xml(&self) -> Result<Zeroizing<Vec<u8>>> {
        let (xml, _, _) =
            self.http
                .request("resource_list", &self.resource_path, Method::GET, None)?;
        Ok(Zeroizing::new(xml))
    }

    pub fn dns_servers(&self) -> Vec<Ipv4Addr> {
        self.gateway_configuration
            .l3_dns
            .iter()
            .filter_map(|value| value.parse().ok())
            .collect()
    }

    /// Reuse the authenticated cookie jar and RSA context; never logs in again.
    pub fn session_status(&self) -> Result<SessionStatus> {
        if self.renewal.termination() == Some(Termination::SessionChanged) {
            return Ok(SessionStatus::Ended(SessionEndReason::SessionChanged));
        }
        let status = self.status_query.query(|stage, path| {
            self.http
                .get_once_with_timeout(stage, path, self.timeout.min(Duration::from_secs(3)))
        });
        // Read AFTER HTTP too: renewal may have ended while the portal request
        // was in flight. A positive or failed portal query cannot resurrect it.
        resolve_renewal_status(status, self.renewal.termination())
    }

    pub fn logout(self) -> Result<()> {
        let timeout = self.timeout.min(Duration::from_secs(3));
        self.logout_with_timeout(timeout)
    }

    pub fn logout_with_timeout(self, timeout: Duration) -> Result<()> {
        self.renewal.stop();
        if self.renewal.termination() == Some(Termination::SessionChanged) {
            // Never send the old cookie to a logout endpoint after replacement.
            return Ok(());
        }
        self.http
            .get_once_with_timeout("logout", &self.logout_path, self.timeout.min(timeout))
            .map(|_| ())
    }
}

fn resolve_renewal_status(
    status: Result<SessionStatus>,
    termination: Option<Termination>,
) -> Result<SessionStatus> {
    match termination {
        Some(Termination::SessionChanged) => {
            Ok(SessionStatus::Ended(SessionEndReason::SessionChanged))
        }
        Some(reason) => {
            if let Ok(SessionStatus::Ended(reason)) = status {
                return Ok(SessionStatus::Ended(reason));
            }
            Ok(SessionStatus::Ended(match reason {
                Termination::ServerTimeout => SessionEndReason::Timeout,
                Termination::ValidityExpired
                | Termination::Unresponsive
                | Termination::ProtocolError => SessionEndReason::ConnectionLost,
                Termination::SessionChanged => SessionEndReason::SessionChanged,
            }))
        }
        None => status,
    }
}

#[cfg(test)]
mod renewal_tests {
    use super::*;

    #[test]
    fn portal_online_or_failure_cannot_overwrite_terminal_renewal() {
        for (termination, reason) in [
            (Termination::ServerTimeout, SessionEndReason::Timeout),
            (
                Termination::SessionChanged,
                SessionEndReason::SessionChanged,
            ),
            (
                Termination::ValidityExpired,
                SessionEndReason::ConnectionLost,
            ),
            (Termination::Unresponsive, SessionEndReason::ConnectionLost),
            (Termination::ProtocolError, SessionEndReason::ConnectionLost),
        ] {
            for status in [
                Ok(SessionStatus::Online),
                Err(Error("portal unavailable".into())),
            ] {
                assert_eq!(
                    resolve_renewal_status(status, Some(termination)).unwrap(),
                    SessionStatus::Ended(reason)
                );
            }
        }
    }

    #[test]
    fn preserve_explicit_remote_logout_and_never_guess_a_private_kick() {
        assert_eq!(
            resolve_renewal_status(
                Ok(SessionStatus::Ended(SessionEndReason::AdminKick)),
                Some(Termination::ServerTimeout)
            )
            .unwrap(),
            SessionStatus::Ended(SessionEndReason::AdminKick)
        );
        assert_eq!(
            resolve_renewal_status(Ok(SessionStatus::Online), None).unwrap(),
            SessionStatus::Online
        );
        assert!(resolve_renewal_status(Err(Error("portal unavailable".into())), None).is_err());
        let marker = SessionEndReason::SessionChanged.marker();
        assert_eq!(
            SessionEndReason::from_log(&marker),
            Some(SessionEndReason::SessionChanged)
        );
    }
}

/// Release authenticated cookies if post-login configuration parsing fails.
struct PendingSession {
    http: Option<GatewaySession>,
    logout_path: String,
}

impl Drop for PendingSession {
    fn drop(&mut self) {
        if let Some(http) = &self.http {
            let _ = http.request("logout", &self.logout_path, Method::GET, None);
        }
    }
}

fn required_text<'a>(config: &'a Value, name: &str) -> Result<&'a str> {
    config[name]
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error(format!("engine configuration is missing {name}")))
}

fn required_endpoint<'a>(config: &'a Value, name: &str) -> Result<&'a str> {
    config["endpoints"][name]
        .as_str()
        .map(str::trim)
        .filter(|value| value.starts_with('/'))
        .ok_or_else(|| Error(format!("engine endpoint is missing {name}")))
}

pub(crate) struct HttpAuthOutcome {
    pub http: GatewaySession,
    pub login: Zeroizing<Vec<u8>>,
    pub session_id: Zeroizing<String>,
    pub modulus: Zeroizing<String>,
    pub exponent: u64,
    pub password_policy: Option<crate::password::PasswordPolicy>,
}

pub(crate) fn reject_interactive_challenge(
    challenge: &AuthChallenge,
) -> Result<AuthChallengeResponse> {
    let label = match challenge.kind {
        AuthChallengeKind::GraphicCaptcha => "图形验证码",
        AuthChallengeKind::Sms => "短信验证码",
        AuthChallengeKind::Token => "动态口令",
        AuthChallengeKind::RadiusChallenge => "挑战认证",
    };
    Err(Error(format!(
        "网关要求进行{label}验证，当前操作不支持交互式输入"
    )))
}

trait AuthTransport {
    fn request(
        &mut self,
        stage: &'static str,
        path: &str,
        method: Method,
        form: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>>;
    fn fetch_binary(
        &mut self,
        stage: &'static str,
        path: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<String>)>;
    fn set_twfid(&mut self, twfid: &str);
    fn twfid(&self) -> Option<Zeroizing<String>>;
}

impl AuthTransport for GatewaySession {
    fn request(
        &mut self,
        stage: &'static str,
        path: &str,
        method: Method,
        form: Option<&BTreeMap<String, String>>,
    ) -> Result<Vec<u8>> {
        GatewaySession::request(self, stage, path, method, form).map(|(body, _, _)| body)
    }

    fn fetch_binary(
        &mut self,
        stage: &'static str,
        path: &str,
        max_bytes: usize,
    ) -> Result<(Vec<u8>, Option<String>)> {
        GatewaySession::fetch_binary(self, stage, path, max_bytes)
    }

    fn set_twfid(&mut self, twfid: &str) {
        GatewaySession::set_twfid(self, twfid);
    }

    fn twfid(&self) -> Option<Zeroizing<String>> {
        GatewaySession::twfid(self)
    }
}

struct PasswordParams {
    modulus: Zeroizing<String>,
    exponent: u64,
    csrf: Zeroizing<String>,
    captcha_enabled: bool,
    rand_code_path: String,
}

fn safe_rand_code_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_RAND_CODE_PATH.to_owned();
    }
    let path = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
    {
        rest.find('/').map(|idx| &rest[idx..]).unwrap_or("")
    } else {
        trimmed
    };
    if path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 256
        && !path
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        path.to_owned()
    } else {
        DEFAULT_RAND_CODE_PATH.to_owned()
    }
}

fn rand_code_request_path(base_path: &str) -> String {
    let mut nonce = [0_u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let rnd = hex::encode(nonce);
    let separator = if base_path.contains('?') { '&' } else { '?' };
    if base_path.contains("apiversion=") {
        format!("{base_path}{separator}rnd={rnd}")
    } else {
        format!("{base_path}{separator}apiversion=1&rnd={rnd}")
    }
}

fn sync_twfid_from_xml(transport: &mut impl AuthTransport, data: &[u8], source: &str) {
    if let Ok(doc) = parse_xml(data, source) {
        let twfid = Zeroizing::new(first_descendant_text(doc.root_element(), "TwfID"));
        if !twfid.is_empty() {
            transport.set_twfid(&twfid);
        }
    }
}

fn fetch_password_params(
    transport: &mut impl AuthTransport,
    password_config_path: &str,
) -> Result<PasswordParams> {
    let raw = Zeroizing::new(transport.request(
        "password_config",
        password_config_path,
        Method::GET,
        None,
    )?);
    sync_twfid_from_xml(transport, &raw, "engine password configuration");
    let document = parse_xml(&raw, "engine password configuration")?;
    let root = document.root_element();
    let modulus = Zeroizing::new(first_descendant_text(root, "RSA_ENCRYPT_KEY"));
    let csrf = Zeroizing::new(first_descendant_text(root, "CSRF_RAND_CODE"));
    let exponent = safe_int(&first_descendant_text(root, "RSA_ENCRYPT_EXP"), 65_537);
    let mid_attack = safe_int(&first_descendant_text(root, "MID_ATK_CHECK"), 0);
    if modulus.is_empty() || csrf.is_empty() || mid_attack != 0 || exponent <= 0 {
        return Err(Error(
            "gateway password configuration is unsupported".into(),
        ));
    }
    let captcha_enabled = safe_int(&first_descendant_text(root, "USE_RAND_CODE"), 0) == 1
        || safe_int(&first_descendant_text(root, "RndImg"), 0) == 1;
    let rand_code_path = safe_rand_code_path(&first_descendant_text(root, "RAND_CODE_URL"));
    Ok(PasswordParams {
        modulus,
        exponent: exponent as u64,
        csrf,
        captcha_enabled,
        rand_code_path,
    })
}

fn format_auth_failure(error_code: i64, state: AuthState) -> Error {
    if let Some(message) = auth_error_message(error_code) {
        Error(format!("{message}（错误码 {error_code}）"))
    } else {
        Error(format!(
            "网关认证失败（error_code={error_code}, state={state:?}）"
        ))
    }
}

fn run_auth_flow<T, F>(
    transport: &mut T,
    discovery_path: &str,
    password_config_path: &str,
    password_login_path: &str,
    username: &str,
    password: &str,
    mut on_challenge: F,
) -> Result<(
    Zeroizing<Vec<u8>>,
    Zeroizing<String>,
    Zeroizing<String>,
    u64,
    Option<crate::password::PasswordPolicy>,
)>
where
    T: AuthTransport,
    F: FnMut(&AuthChallenge) -> Result<AuthChallengeResponse>,
{
    let discovery =
        Zeroizing::new(transport.request("discovery", discovery_path, Method::GET, None)?);
    sync_twfid_from_xml(transport, &discovery, "engine discovery");
    let mut captcha_required = parse_xml(&discovery, "engine discovery")
        .ok()
        .is_some_and(|doc| safe_int(&first_descendant_text(doc.root_element(), "RndImg"), 0) == 1);

    let mut params = fetch_password_params(transport, password_config_path)?;
    captcha_required |= params.captcha_enabled;
    let mut need_refresh_params = false;
    let mut pending_error: Option<String> = None;
    let mut steps = 0_usize;
    let mut observed_policy: Option<crate::password::PasswordPolicy> = None;

    let mut current_response: Zeroizing<Vec<u8>>;
    loop {
        if need_refresh_params {
            params = fetch_password_params(transport, password_config_path)?;
            captcha_required |= params.captcha_enabled;
            need_refresh_params = false;
        }

        let mut rand_code = Zeroizing::new(String::new());
        if captcha_required {
            loop {
                steps += 1;
                if steps > MAX_INTERACTIVE_AUTH_STEPS {
                    return Err(Error("验证码重试次数过多，请重新连接".into()));
                }
                let path = rand_code_request_path(&params.rand_code_path);
                let (image_bytes, content_type) =
                    transport.fetch_binary("captcha", &path, MAX_CAPTCHA_IMAGE_BYTES)?;
                let image_format =
                    detect_captcha_image_format(&image_bytes, content_type.as_deref())
                        .ok_or_else(|| Error("网关返回的图形验证码格式不受支持".into()))?;
                let challenge = AuthChallenge {
                    kind: AuthChallengeKind::GraphicCaptcha,
                    prompt: None,
                    error: pending_error.take(),
                    can_refresh: true,
                    cooldown_seconds: None,
                    image_bytes,
                    image_format: Some(image_format),
                };
                match on_challenge(&challenge)? {
                    AuthChallengeResponse::Refresh => continue,
                    AuthChallengeResponse::Code(code) => {
                        let trimmed = code.trim();
                        if trimmed.is_empty() {
                            pending_error = Some("请输入图形验证码".into());
                            continue;
                        }
                        rand_code = Zeroizing::new(trimmed.to_owned());
                        break;
                    }
                }
            }
        }

        let password_material = Zeroizing::new(format!("{password}_{}", params.csrf.as_str()));
        let encrypted_password = Zeroizing::new(rsa_encrypt_hex(
            password_material.as_bytes(),
            &params.modulus,
            params.exponent,
        )?);
        let mut form = [
            ("mitm_result".into(), String::new()),
            ("svpn_req_randcode".into(), params.csrf.as_str().to_owned()),
            ("svpn_name".into(), username.to_owned()),
            (
                "svpn_password".into(),
                encrypted_password.as_str().to_owned(),
            ),
            ("svpn_rand_code".into(), rand_code.as_str().to_owned()),
        ]
        .into_iter()
        .collect::<BTreeMap<String, String>>();
        let login_result = transport.request(
            "password_login",
            password_login_path,
            Method::POST,
            Some(&form),
        );
        form.values_mut().for_each(Zeroize::zeroize);
        let login = Zeroizing::new(login_result?);
        sync_twfid_from_xml(transport, &login, "engine password login");
        let summary = auth_summary(&login, "engine password login")?;

        if let Ok(doc) = parse_xml(&login, "engine password login") {
            let next_csrf =
                Zeroizing::new(first_descendant_text(doc.root_element(), "CSRF_RAND_CODE"));
            if !next_csrf.is_empty() {
                params.csrf = next_csrf;
            } else {
                need_refresh_params = true;
            }
        } else {
            need_refresh_params = true;
        }

        if matches!(summary.error_code, 20023 | 20041 | 20043) {
            captcha_required = true;
            pending_error = auth_error_message(summary.error_code).map(str::to_owned);
            continue;
        }

        if summary.state == AuthState::Authenticated
            || matches!(
                summary.state,
                AuthState::SmsRequired | AuthState::TokenRequired | AuthState::CaptchaRequired
            )
        {
            if let Ok(Some(policy)) = crate::password::PasswordPolicy::from_login(&login) {
                observed_policy = Some(policy);
            }
            current_response = login;
            break;
        }

        return Err(format_auth_failure(summary.error_code, summary.state));
    }

    loop {
        if let Ok(Some(policy)) = crate::password::PasswordPolicy::from_login(&current_response) {
            observed_policy = Some(policy);
        }
        let summary = auth_summary(&current_response, "engine auth state")?;
        match summary.state {
            AuthState::Authenticated => {
                let session_id = parse_xml(&current_response, "session monitor login")
                    .ok()
                    .map(|doc| Zeroizing::new(first_descendant_text(doc.root_element(), "TwfID")))
                    .filter(|value| !value.is_empty())
                    .or_else(|| transport.twfid())
                    .ok_or_else(|| Error("网关登录成功但未返回会话标识 TwfID".into()))?;
                return Ok((
                    current_response,
                    session_id,
                    params.modulus,
                    params.exponent,
                    observed_policy,
                ));
            }
            AuthState::SmsRequired => {
                let sms_config = Zeroizing::new(transport.request(
                    "sms_config",
                    SMS_CONFIG_PATH,
                    Method::POST,
                    None,
                )?);
                sync_twfid_from_xml(transport, &sms_config, "sms config");
                let config_doc = parse_xml(&sms_config, "sms config")?;
                let config_root = config_doc.root_element();
                let config_code = safe_int(&first_descendant_text(config_root, "ErrorCode"), 1);
                if matches!(config_code, 20011 | 20016 | 20054 | 20055 | 20211 | 20212) {
                    return Err(format_auth_failure(config_code, AuthState::Failed));
                }
                let raw_phone = first_descendant_text(config_root, "USER_PHONE");
                let fallback_phone = first_descendant_text(config_root, "Phone");
                let phone_hint = sanitize_phone_hint(if !raw_phone.is_empty() {
                    &raw_phone
                } else {
                    &fallback_phone
                })
                .map(|p| format!("已向 {p} 发送短信验证码"));
                let mut cooldown = first_descendant_text(config_root, "SmsSendInterval")
                    .parse::<u32>()
                    .ok()
                    .filter(|v| *v > 0);
                let mut sms_error: Option<String> = None;

                loop {
                    steps += 1;
                    if steps > MAX_INTERACTIVE_AUTH_STEPS {
                        return Err(Error("短信验证码尝试次数过多，请重新连接".into()));
                    }
                    let challenge = AuthChallenge {
                        kind: AuthChallengeKind::Sms,
                        prompt: phone_hint.clone(),
                        error: sms_error.take(),
                        can_refresh: true,
                        cooldown_seconds: cooldown,
                        image_bytes: Vec::new(),
                        image_format: None,
                    };
                    match on_challenge(&challenge)? {
                        AuthChallengeResponse::Refresh => {
                            let form = BTreeMap::from([
                                ("phone_number".into(), String::new()),
                                ("phone_index".into(), "0".into()),
                            ]);
                            let resend = Zeroizing::new(transport.request(
                                "sms_resend",
                                SMS_RESEND_PATH,
                                Method::POST,
                                Some(&form),
                            )?);
                            if let Ok(doc) = parse_xml(&resend, "sms resend") {
                                let root = doc.root_element();
                                let code = safe_int(&first_descendant_text(root, "ErrorCode"), 1);
                                cooldown = first_descendant_text(root, "SmsSendInterval")
                                    .parse::<u32>()
                                    .ok()
                                    .or_else(|| {
                                        first_descendant_text(root, "SmsIsStillValid")
                                            .parse::<u32>()
                                            .ok()
                                    })
                                    .filter(|v| *v > 0);
                                if code == 1 {
                                    sms_error = Some("已重新发送短信验证码".into());
                                } else {
                                    sms_error = Some(
                                        auth_error_message(code)
                                            .unwrap_or("重新发送短信验证码失败，请稍后重试")
                                            .to_owned(),
                                    );
                                }
                            }
                            continue;
                        }
                        AuthChallengeResponse::Code(code) => {
                            let trimmed = code.trim();
                            if trimmed.is_empty() {
                                sms_error = Some("请输入短信验证码".into());
                                continue;
                            }
                            let mut form =
                                BTreeMap::from([("svpn_inputsms".into(), trimmed.to_owned())]);
                            let submit = transport.request(
                                "sms_login",
                                SMS_LOGIN_PATH,
                                Method::POST,
                                Some(&form),
                            );
                            form.values_mut().for_each(Zeroize::zeroize);
                            let reply = Zeroizing::new(submit?);
                            sync_twfid_from_xml(transport, &reply, "sms login");
                            let reply_summary = auth_summary(&reply, "sms login")?;
                            if matches!(reply_summary.error_code, 20012 | 20044 | 20268) {
                                sms_error =
                                    auth_error_message(reply_summary.error_code).map(str::to_owned);
                                continue;
                            }
                            current_response = reply;
                            break;
                        }
                    }
                }
            }
            AuthState::TokenRequired => {
                let prefer_totp =
                    parse_xml(&current_response, "token auth")
                        .ok()
                        .is_some_and(|doc| {
                            first_descendant_text(doc.root_element(), "NextServiceSubType")
                                .eq_ignore_ascii_case("totp")
                        });
                let mut token_error: Option<String> = None;
                loop {
                    steps += 1;
                    if steps > MAX_INTERACTIVE_AUTH_STEPS {
                        return Err(Error("动态口令尝试次数过多，请重新连接".into()));
                    }
                    let challenge = AuthChallenge {
                        kind: AuthChallengeKind::Token,
                        prompt: Some("请输入动态令牌 / TOTP 验证码".into()),
                        error: token_error.take(),
                        can_refresh: false,
                        cooldown_seconds: None,
                        image_bytes: Vec::new(),
                        image_format: None,
                    };
                    match on_challenge(&challenge)? {
                        AuthChallengeResponse::Refresh => continue,
                        AuthChallengeResponse::Code(code) => {
                            let trimmed = code.trim();
                            if trimmed.is_empty() {
                                token_error = Some("请输入动态口令".into());
                                continue;
                            }
                            let reply = if prefer_totp {
                                let twfid = transport
                                    .twfid()
                                    .unwrap_or_else(|| Zeroizing::new("0".into()));
                                let mut totp_form = BTreeMap::from([
                                    ("twfid".into(), twfid.as_str().to_owned()),
                                    ("svpn_inputtoken".into(), trimmed.to_owned()),
                                ]);
                                let primary = transport.request(
                                    "totp_login",
                                    TOTP_LOGIN_PATH,
                                    Method::POST,
                                    Some(&totp_form),
                                );
                                totp_form.values_mut().for_each(Zeroize::zeroize);
                                match primary {
                                    Ok(bytes) => Zeroizing::new(bytes),
                                    Err(error)
                                        if error.0 == "gateway totp_login returned HTTP 404" =>
                                    {
                                        let mut alt = BTreeMap::from([(
                                            "svpn_inputtoken".into(),
                                            trimmed.to_owned(),
                                        )]);
                                        let fallback = transport.request(
                                            "token_login",
                                            TOKEN_LOGIN_PATH,
                                            Method::POST,
                                            Some(&alt),
                                        );
                                        alt.values_mut().for_each(Zeroize::zeroize);
                                        Zeroizing::new(fallback?)
                                    }
                                    Err(error) => return Err(error),
                                }
                            } else {
                                let mut form = BTreeMap::from([(
                                    "svpn_inputtoken".into(),
                                    trimmed.to_owned(),
                                )]);
                                let primary = transport.request(
                                    "token_login",
                                    TOKEN_LOGIN_PATH,
                                    Method::POST,
                                    Some(&form),
                                );
                                form.values_mut().for_each(Zeroize::zeroize);
                                match primary {
                                    Ok(bytes) => Zeroizing::new(bytes),
                                    Err(error)
                                        if error.0 == "gateway token_login returned HTTP 404" =>
                                    {
                                        let twfid = transport
                                            .twfid()
                                            .unwrap_or_else(|| Zeroizing::new("0".into()));
                                        let mut alt = BTreeMap::from([
                                            ("twfid".into(), twfid.as_str().to_owned()),
                                            ("svpn_inputtoken".into(), trimmed.to_owned()),
                                        ]);
                                        let fallback = transport.request(
                                            "totp_login",
                                            TOTP_LOGIN_PATH,
                                            Method::POST,
                                            Some(&alt),
                                        );
                                        alt.values_mut().for_each(Zeroize::zeroize);
                                        Zeroizing::new(fallback?)
                                    }
                                    Err(error) => return Err(error),
                                }
                            };
                            sync_twfid_from_xml(transport, &reply, "token login");
                            let reply_summary = auth_summary(&reply, "token login")?;
                            if matches!(reply_summary.error_code, 20032 | 20285) {
                                token_error =
                                    auth_error_message(reply_summary.error_code).map(str::to_owned);
                                continue;
                            }
                            current_response = reply;
                            break;
                        }
                    }
                }
            }
            AuthState::CaptchaRequired => {
                let prompt = parse_xml(&current_response, "radius challenge")
                    .ok()
                    .and_then(|doc| {
                        let root = doc.root_element();
                        let msg = first_descendant_text(root, "ChallengeMsg");
                        let note = first_descendant_text(root, "Note");
                        sanitize_challenge_prompt(if !msg.is_empty() { &msg } else { &note })
                    });
                let mut challenge_error: Option<String> = None;
                loop {
                    steps += 1;
                    if steps > MAX_INTERACTIVE_AUTH_STEPS {
                        return Err(Error("挑战认证尝试次数过多，请重新连接".into()));
                    }
                    let challenge = AuthChallenge {
                        kind: AuthChallengeKind::RadiusChallenge,
                        prompt: prompt.clone(),
                        error: challenge_error.take(),
                        can_refresh: false,
                        cooldown_seconds: None,
                        image_bytes: Vec::new(),
                        image_format: None,
                    };
                    match on_challenge(&challenge)? {
                        AuthChallengeResponse::Refresh => continue,
                        AuthChallengeResponse::Code(code) => {
                            let trimmed = code.trim();
                            if trimmed.is_empty() {
                                challenge_error = Some("请输入挑战应答码".into());
                                continue;
                            }
                            let mut form =
                                BTreeMap::from([("svpn_inputradius".into(), trimmed.to_owned())]);
                            let submit = transport.request(
                                "radius_login",
                                RADIUS_LOGIN_PATH,
                                Method::POST,
                                Some(&form),
                            );
                            form.values_mut().for_each(Zeroize::zeroize);
                            let reply = Zeroizing::new(submit?);
                            sync_twfid_from_xml(transport, &reply, "radius login");
                            let reply_summary = auth_summary(&reply, "radius login")?;
                            if reply_summary.error_code == 20030 {
                                challenge_error =
                                    auth_error_message(reply_summary.error_code).map(str::to_owned);
                                continue;
                            }
                            current_response = reply;
                            break;
                        }
                    }
                }
            }
            other => return Err(format_auth_failure(summary.error_code, other)),
        }
    }
}

pub(crate) fn authenticate_http_interactive<F>(
    config: &Value,
    username: &str,
    password: &str,
    on_challenge: F,
) -> Result<HttpAuthOutcome>
where
    F: FnMut(&AuthChallenge) -> Result<AuthChallengeResponse>,
{
    let base_url = required_text(config, "base_url")?;
    let parsed_url =
        Url::parse(base_url).map_err(|_| Error("engine base URL is invalid".into()))?;
    if parsed_url.scheme() != "https" {
        return Err(Error("engine base URL must use HTTPS".into()));
    }

    let timeout_seconds = config["timeout_seconds"]
        .as_u64()
        .unwrap_or(DEFAULT_TIMEOUT_SECONDS);

    let user_agent = config["user_agent"]
        .as_str()
        .unwrap_or("EasyConnect_windows");
    let pin = config["tls"]["leaf_sha256"]
        .as_str()
        .map(parse_sha256_pin)
        .transpose()?;
    let mut http = GatewaySession::new_with_pin(
        base_url.to_owned(),
        user_agent.to_owned(),
        timeout_seconds,
        pin,
    )?;

    let discovery_path = required_endpoint(config, "discovery")?;
    let password_config_path = required_endpoint(config, "password_config")?;
    let password_login_path = required_endpoint(config, "password_login")?;
    let (login, session_id, modulus, exponent, password_policy) = run_auth_flow(
        &mut http,
        discovery_path,
        password_config_path,
        password_login_path,
        username,
        password,
        on_challenge,
    )?;
    Ok(HttpAuthOutcome {
        http,
        login,
        session_id,
        modulus,
        exponent,
        password_policy,
    })
}

#[cfg(test)]
mod auth_flow_tests {
    use super::*;
    use crate::auth::CaptchaImageFormat;
    use rsa::BigUint;
    use std::collections::VecDeque;

    fn test_modulus_hex() -> String {
        let modulus = (BigUint::from(1_u8) << 512) - BigUint::from(569_u16);
        hex::encode(modulus.to_bytes_be())
    }

    enum MockStep {
        Xml {
            expected_path_prefix: &'static str,
            expected_field: Option<(&'static str, &'static str)>,
            response: Result<String>,
        },
        Image {
            expected_path_prefix: &'static str,
            bytes: Vec<u8>,
            content_type: Option<&'static str>,
        },
    }

    struct MockTransport {
        steps: VecDeque<MockStep>,
        twfid: Option<Zeroizing<String>>,
    }

    impl MockTransport {
        fn new(steps: impl IntoIterator<Item = MockStep>) -> Self {
            Self {
                steps: steps.into_iter().collect(),
                twfid: None,
            }
        }
    }

    impl AuthTransport for MockTransport {
        fn request(
            &mut self,
            _stage: &'static str,
            path: &str,
            _method: Method,
            form: Option<&BTreeMap<String, String>>,
        ) -> Result<Vec<u8>> {
            let Some(MockStep::Xml {
                expected_path_prefix,
                expected_field,
                response,
            }) = self.steps.pop_front()
            else {
                panic!("unexpected xml request: {path}");
            };
            assert!(
                path.starts_with(expected_path_prefix),
                "expected {expected_path_prefix}, got {path}"
            );
            if let Some((key, value)) = expected_field {
                let form = form.expect("expected form body");
                assert_eq!(form.get(key).map(String::as_str), Some(value));
            }
            response.map(|s| s.into_bytes())
        }

        fn fetch_binary(
            &mut self,
            _stage: &'static str,
            path: &str,
            _max_bytes: usize,
        ) -> Result<(Vec<u8>, Option<String>)> {
            let Some(MockStep::Image {
                expected_path_prefix,
                bytes,
                content_type,
            }) = self.steps.pop_front()
            else {
                panic!("unexpected binary request: {path}");
            };
            assert!(
                path.starts_with(expected_path_prefix),
                "expected {expected_path_prefix}, got {path}"
            );
            Ok((bytes, content_type.map(str::to_owned)))
        }

        fn set_twfid(&mut self, twfid: &str) {
            self.twfid = Some(Zeroizing::new(twfid.to_owned()));
        }

        fn twfid(&self) -> Option<Zeroizing<String>> {
            self.twfid
                .as_ref()
                .map(|v| Zeroizing::new(v.as_str().to_owned()))
        }
    }

    fn psw_config_xml(modulus: &str, csrf: &str, use_rand_code: u8) -> String {
        format!(
            "<Auth><ErrorCode>1</ErrorCode><RSA_ENCRYPT_KEY>{modulus}</RSA_ENCRYPT_KEY><RSA_ENCRYPT_EXP>3</RSA_ENCRYPT_EXP><CSRF_RAND_CODE>{csrf}</CSRF_RAND_CODE><MID_ATK_CHECK>0</MID_ATK_CHECK><USE_RAND_CODE>{use_rand_code}</USE_RAND_CODE></Auth>"
        )
    }

    #[test]
    fn graphic_captcha_supports_refresh_retry_and_submits_with_fresh_csrf() {
        let modulus = test_modulus_hex();
        let png = b"\x89PNG\r\n\x1a\nimg".to_vec();
        let mut transport = MockTransport::new([
            MockStep::Xml {
                expected_path_prefix: "/por/login_auth.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>1</ErrorCode><TwfID>0123456789abcdef</TwfID><RndImg>1</RndImg></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/public/psw_config",
                expected_field: None,
                response: Ok(psw_config_xml(&modulus, "csrf1", 0)),
            },
            MockStep::Image {
                expected_path_prefix: "/por/rand_code.csp?apiversion=1&rnd=",
                bytes: png.clone(),
                content_type: Some("image/png"),
            },
            MockStep::Image {
                expected_path_prefix: "/por/rand_code.csp?apiversion=1&rnd=",
                bytes: png.clone(),
                content_type: Some("image/png"),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_psw.csp",
                expected_field: Some(("svpn_rand_code", "bad1")),
                response: Ok("<Auth><ErrorCode>20023</ErrorCode><CSRF_RAND_CODE>csrf2</CSRF_RAND_CODE></Auth>".into()),
            },
            MockStep::Image {
                expected_path_prefix: "/por/rand_code.csp?apiversion=1&rnd=",
                bytes: png,
                content_type: None,
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_psw.csp",
                expected_field: Some(("svpn_rand_code", "ok99")),
                response: Ok("<Auth><ErrorCode>1</ErrorCode><TwfID>fedcba9876543210</TwfID></Auth>".into()),
            },
        ]);

        let mut prompts = Vec::new();
        let mut responses = VecDeque::from([
            AuthChallengeResponse::Refresh,
            AuthChallengeResponse::Code(Zeroizing::new("bad1".into())),
            AuthChallengeResponse::Code(Zeroizing::new("ok99".into())),
        ]);
        let (_, twfid, _, _, _) = run_auth_flow(
            &mut transport,
            "/por/login_auth.csp?apiversion=1",
            "/public/psw_config?apiversion=1",
            "/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            "alice",
            "pass",
            |challenge| {
                assert_eq!(challenge.kind, AuthChallengeKind::GraphicCaptcha);
                assert_eq!(challenge.image_format, Some(CaptchaImageFormat::Png));
                assert!(challenge.can_refresh);
                prompts.push(challenge.error.clone());
                Ok(responses.pop_front().unwrap())
            },
        )
        .unwrap();
        assert_eq!(twfid.as_str(), "fedcba9876543210");
        assert_eq!(prompts[0], None);
        assert_eq!(prompts[1], None);
        assert!(prompts[2].as_deref().unwrap().contains("图形验证码"));
        assert!(transport.steps.is_empty());
    }

    #[test]
    fn dynamic_captcha_20041_retries_while_wrong_password_20053_fails_closed() {
        let modulus = test_modulus_hex();
        let mut transport = MockTransport::new([
            MockStep::Xml {
                expected_path_prefix: "/por/login_auth.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>1</ErrorCode><TwfID>0123456789abcdef</TwfID><RndImg>0</RndImg></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/public/psw_config",
                expected_field: None,
                response: Ok(psw_config_xml(&modulus, "csrf1", 0)),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_psw.csp",
                expected_field: Some(("svpn_rand_code", "")),
                response: Ok("<Auth><ErrorCode>20041</ErrorCode></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/public/psw_config",
                expected_field: None,
                response: Ok(psw_config_xml(&modulus, "csrf2", 1)),
            },
            MockStep::Image {
                expected_path_prefix: "/por/rand_code.csp",
                bytes: b"GIF89a123".to_vec(),
                content_type: Some("image/gif"),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_psw.csp",
                expected_field: Some(("svpn_rand_code", "7788")),
                response: Ok("<Auth><ErrorCode>1</ErrorCode></Auth>".into()),
            },
        ]);
        let (_, twfid, _, _, _) = run_auth_flow(
            &mut transport,
            "/por/login_auth.csp?apiversion=1",
            "/public/psw_config?apiversion=1",
            "/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            "alice",
            "pass",
            |challenge| {
                assert_eq!(challenge.kind, AuthChallengeKind::GraphicCaptcha);
                assert_eq!(challenge.image_format, Some(CaptchaImageFormat::Gif));
                Ok(AuthChallengeResponse::Code(Zeroizing::new("7788".into())))
            },
        )
        .unwrap();
        assert_eq!(twfid.as_str(), "0123456789abcdef");
        assert!(transport.steps.is_empty());

        let mut wrong_pass = MockTransport::new([
            MockStep::Xml {
                expected_path_prefix: "/por/login_auth.csp",
                expected_field: None,
                response: Ok(
                    "<Auth><ErrorCode>1</ErrorCode><TwfID>0123456789abcdef</TwfID></Auth>".into(),
                ),
            },
            MockStep::Xml {
                expected_path_prefix: "/public/psw_config",
                expected_field: None,
                response: Ok(psw_config_xml(&modulus, "csrf1", 0)),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_psw.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>20053</ErrorCode></Auth>".into()),
            },
        ]);
        let error = run_auth_flow(
            &mut wrong_pass,
            "/por/login_auth.csp?apiversion=1",
            "/public/psw_config?apiversion=1",
            "/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            "alice",
            "wrong",
            |_| panic!("wrong password 20053 must not auto-retry"),
        )
        .unwrap_err();
        assert!(error.0.contains("用户名或密码错误"));
        assert!(error.0.contains("20053"));
    }

    #[test]
    fn sms_resend_and_chained_totp_fallback_complete_authentication() {
        let modulus = test_modulus_hex();
        let mut transport = MockTransport::new([
            MockStep::Xml {
                expected_path_prefix: "/por/login_auth.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>1</ErrorCode><TwfID>0123456789abcdef</TwfID></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/public/psw_config",
                expected_field: None,
                response: Ok(psw_config_xml(&modulus, "csrf1", 0)),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_psw.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>2</ErrorCode><NextService>auth/sms</NextService><TwfID>1111222233334444</TwfID></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_sms.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>1</ErrorCode><USER_PHONE>138****1234</USER_PHONE><SmsSendInterval>60</SmsSendInterval></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/post_sms.csp",
                expected_field: Some(("phone_index", "0")),
                response: Ok("<Auth><ErrorCode>1</ErrorCode><SmsSendInterval>60</SmsSendInterval></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_sms1.csp",
                expected_field: Some(("svpn_inputsms", "000000")),
                response: Ok("<Auth><ErrorCode>20012</ErrorCode></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_sms1.csp",
                expected_field: Some(("svpn_inputsms", "654321")),
                response: Ok("<Auth><ErrorCode>2</ErrorCode><NextAuth>7</NextAuth></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_token.csp",
                expected_field: Some(("svpn_inputtoken", "123456")),
                response: Err(Error("gateway token_login returned HTTP 404".into())),
            },
            MockStep::Xml {
                expected_path_prefix: "/auth/token",
                expected_field: Some(("svpn_inputtoken", "123456")),
                response: Ok("<Auth><ErrorCode>1</ErrorCode></Auth>".into()),
            },
        ]);

        let mut seen = Vec::new();
        let mut answers = VecDeque::from([
            AuthChallengeResponse::Refresh,
            AuthChallengeResponse::Code(Zeroizing::new("000000".into())),
            AuthChallengeResponse::Code(Zeroizing::new("654321".into())),
            AuthChallengeResponse::Code(Zeroizing::new("123456".into())),
        ]);
        let (_, twfid, _, _, _) = run_auth_flow(
            &mut transport,
            "/por/login_auth.csp?apiversion=1",
            "/public/psw_config?apiversion=1",
            "/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            "alice",
            "pass",
            |challenge| {
                seen.push((
                    challenge.kind,
                    challenge.prompt.clone(),
                    challenge.error.clone(),
                ));
                Ok(answers.pop_front().unwrap())
            },
        )
        .unwrap();
        assert_eq!(twfid.as_str(), "1111222233334444");
        assert_eq!(seen.len(), 4);
        assert_eq!(seen[0].0, AuthChallengeKind::Sms);
        assert!(seen[0].1.as_deref().unwrap().contains("138****1234"));
        assert!(seen[1].2.as_deref().unwrap().contains("已重新发送"));
        assert!(seen[2].2.as_deref().unwrap().contains("短信验证码错误"));
        assert_eq!(seen[3].0, AuthChallengeKind::Token);
        assert!(transport.steps.is_empty());
    }

    #[test]
    fn totp_subtype_and_earlier_password_policy_are_preserved_across_secondary_auth() {
        let modulus = test_modulus_hex();
        let mut transport = MockTransport::new([
            MockStep::Xml {
                expected_path_prefix: "/por/login_auth.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>1</ErrorCode><TwfID>0123456789abcdef</TwfID></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/public/psw_config",
                expected_field: None,
                response: Ok(psw_config_xml(&modulus, "csrf1", 0)),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_psw.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>2</ErrorCode><NextService>auth/token</NextService><NextServiceSubType>totp</NextServiceSubType><pwpErrorCode>2</pwpErrorCode></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/auth/token",
                expected_field: Some(("svpn_inputtoken", "654321")),
                response: Ok("<Auth><ErrorCode>1</ErrorCode></Auth>".into()),
            },
        ]);
        let (_, twfid, _, _, policy) = run_auth_flow(
            &mut transport,
            "/por/login_auth.csp?apiversion=1",
            "/public/psw_config?apiversion=1",
            "/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            "alice",
            "pass",
            |challenge| {
                assert_eq!(challenge.kind, AuthChallengeKind::Token);
                Ok(AuthChallengeResponse::Code(Zeroizing::new("654321".into())))
            },
        )
        .unwrap();
        assert_eq!(twfid.as_str(), "0123456789abcdef");
        assert_eq!(policy.unwrap().mask, 2);
        assert!(transport.steps.is_empty());
    }

    #[test]
    fn radius_challenge_prompt_is_sanitized_and_submitted() {
        let modulus = test_modulus_hex();
        let mut transport = MockTransport::new([
            MockStep::Xml {
                expected_path_prefix: "/por/login_auth.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>1</ErrorCode><TwfID>aaaabbbbccccdddd</TwfID></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/public/psw_config",
                expected_field: None,
                response: Ok(psw_config_xml(&modulus, "csrf1", 0)),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_psw.csp",
                expected_field: None,
                response: Ok("<Auth><ErrorCode>20029</ErrorCode><ChallengeMsg>&lt;b&gt;Enter&lt;/b&gt; OTP</ChallengeMsg></Auth>".into()),
            },
            MockStep::Xml {
                expected_path_prefix: "/por/login_radius.csp",
                expected_field: Some(("svpn_inputradius", "998877")),
                response: Ok("<Auth><ErrorCode>1</ErrorCode></Auth>".into()),
            },
        ]);
        let (_, twfid, _, _, _) = run_auth_flow(
            &mut transport,
            "/por/login_auth.csp?apiversion=1",
            "/public/psw_config?apiversion=1",
            "/por/login_psw.csp?anti_replay=1&encrypt=1&apiversion=1",
            "alice",
            "pass",
            |challenge| {
                assert_eq!(challenge.kind, AuthChallengeKind::RadiusChallenge);
                assert_eq!(challenge.prompt.as_deref(), Some("Enter OTP"));
                Ok(AuthChallengeResponse::Code(Zeroizing::new("998877".into())))
            },
        )
        .unwrap();
        assert_eq!(twfid.as_str(), "aaaabbbbccccdddd");
        assert!(transport.steps.is_empty());
    }
}
