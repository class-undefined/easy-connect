//! Loopback broker. A per-user capability authenticates fixed VPN operations.
use anyhow::{Context, Result, bail};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
#[cfg(target_os = "windows")]
use std::net::{TcpListener, TcpStream};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::os::unix::net::{UnixListener as TcpListener, UnixStream as TcpStream};
#[cfg(not(target_os = "windows"))]
use std::process::Command;
use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Child, ChildStdin, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};
#[cfg(target_os = "macos")]
mod macos_install;
mod reconnect;
use reconnect::Reconnect;
pub(crate) const TRANSIENT_FAILURE_EVENT: &str = "EC_TRANSIENT_CONNECTION_FAILURE";
pub(crate) const AUTH_CHALLENGE_EVENT: &str = "EC_AUTH_CHALLENGE:";
pub(crate) const AUTH_CHALLENGE_CLEARED_EVENT: &str = "EC_AUTH_CHALLENGE_CLEARED";
const MAX_CHALLENGE_CODE_LEN: usize = 128;
const MAX_PROTOCOL_LINE_BYTES: u64 = 256 * 1024;
const MAX_LOG_LINE_BYTES: usize = 8192;
const MAX_BUFFERED_LOGS: usize = 1000;
const MAX_BUFFERED_LOG_BYTES: usize = 128 * 1024;
const POLL_TAIL_LOGS: usize = 5;
const MAX_LOG_PAGE_LIMIT: usize = 200;
#[cfg(target_os = "windows")]
const PORT: u16 = 40571;
const LIMIT: u64 = 16384;
#[cfg(target_os = "windows")]
const NAME: &str = "EasyConnectRust";
pub(crate) static STOP: AtomicBool = AtomicBool::new(false);
pub(crate) static CONTROLLED: AtomicBool = AtomicBool::new(false);

#[cfg(target_os = "windows")]
fn known_folder(id: &windows_sys::core::GUID) -> Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    let mut path = std::ptr::null_mut();
    // SAFETY: valid GUID and output pointer. Windows allocates a NUL-terminated path.
    let result = unsafe {
        windows_sys::Win32::UI::Shell::SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut path)
    };
    if result < 0 || path.is_null() {
        bail!("Windows known folder unavailable");
    }
    // SAFETY: SHGetKnownFolderPath guarantees a NUL-terminated allocation until freed.
    let owned = unsafe {
        let mut len = 0;
        while *path.add(len) != 0 {
            len += 1;
        }
        let value = std::ffi::OsString::from_wide(std::slice::from_raw_parts(path, len));
        windows_sys::Win32::System::Com::CoTaskMemFree(path as _);
        value
    };
    Ok(PathBuf::from(owned))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthChallengeInfo {
    pub id: u64,
    pub kind: ec_compat::auth::AuthChallengeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub can_refresh: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_format: Option<ec_compat::auth::CaptchaImageFormat>,
}

impl AuthChallengeInfo {
    pub fn from_challenge(id: u64, challenge: &ec_compat::auth::AuthChallenge) -> Self {
        Self {
            id,
            kind: challenge.kind,
            prompt: challenge.prompt.clone(),
            error: challenge.error.clone(),
            can_refresh: challenge.can_refresh,
            cooldown_seconds: challenge.cooldown_seconds,
            image_base64: (!challenge.image_bytes.is_empty())
                .then(|| ec_compat::auth::encode_base64(&challenge.image_bytes)),
            image_format: challenge.image_format,
        }
    }

    pub fn label(&self) -> &'static str {
        match self.kind {
            ec_compat::auth::AuthChallengeKind::GraphicCaptcha => "图形验证码",
            ec_compat::auth::AuthChallengeKind::Sms => "短信验证码",
            ec_compat::auth::AuthChallengeKind::Token => "动态口令",
            ec_compat::auth::AuthChallengeKind::RadiusChallenge => "挑战认证",
        }
    }
}

#[derive(Serialize, Deserialize)]
pub enum Request {
    Status,
    /// Lightweight status poll for UI refresh: returns only the latest few log
    /// lines plus `log_total`/`log_seq` so polling stays cheap with large logs.
    Poll,
    /// On-demand reverse-chronological log page (newest first).
    Logs {
        offset: usize,
        limit: usize,
    },
    Disconnect,
    Connect {
        gateway: String,
        username: String,
        password: String,
        cert_sha256: Option<String>,
    },
    SubmitChallenge {
        id: u64,
        code: String,
    },
    RefreshChallenge {
        id: u64,
    },
}
impl Drop for Request {
    fn drop(&mut self) {
        match self {
            Self::Connect { password, .. } => password.zeroize(),
            Self::SubmitChallenge { code, .. } => code.zeroize(),
            Self::Status
            | Self::Poll
            | Self::Logs { .. }
            | Self::Disconnect
            | Self::RefreshChallenge { .. } => {}
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Challenge {
    nonce: String,
}
#[derive(Serialize, Deserialize)]
struct ServerProof {
    nonce: String,
    proof: String,
}
#[derive(Serialize, Deserialize)]
struct Frame {
    payload: String,
    proof: String,
}
impl Drop for Frame {
    fn drop(&mut self) {
        self.payload.zeroize();
    }
}
fn nonce() -> String {
    let mut bytes = [0_u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
fn valid_nonce(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
fn mac(key: &[u8], role: &str, client: &str, server: &str, payload: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts every key length");
    for value in ["easy-connect-rpc-v1", role, client, server, payload] {
        mac.update(value.as_bytes());
        mac.update(&[0]);
    }
    mac
}
fn proof(key: &[u8], role: &str, client: &str, server: &str, payload: &str) -> String {
    hex::encode(
        mac(key, role, client, server, payload)
            .finalize()
            .into_bytes(),
    )
}
fn verify(
    key: &[u8],
    role: &str,
    client: &str,
    server: &str,
    payload: &str,
    signature: &str,
) -> Result<()> {
    let bytes = hex::decode(signature).context("invalid broker proof")?;
    mac(key, role, client, server, payload)
        .verify_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("background service authentication failed"))
}
fn send_frame(socket: &mut impl Write, value: &impl Serialize) -> Result<()> {
    // Serializing directly to a socket issues a write for each JSON fragment.
    // Assemble the frame first so escaping a large status does not turn into
    // thousands of system calls (and small TCP packets on Windows).
    let mut bytes = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *bytes, value)?;
    bytes.push(b'\n');
    socket.write_all(&bytes)?;
    socket.flush()?;
    Ok(())
}
fn receive<T: serde::de::DeserializeOwned>(socket: &mut TcpStream, limit: u64) -> Result<T> {
    let mut bytes = Zeroizing::new(Vec::new());
    BufReader::new(socket)
        .take(limit + 1)
        .read_until(b'\n', &mut bytes)?;
    if bytes.len() as u64 > limit || bytes.last() != Some(&b'\n') {
        bail!("invalid broker frame");
    }
    Ok(serde_json::from_slice(&bytes)?)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Disconnected,
    Connecting,
    Connected,
    Stopping,
    Failed,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Status {
    pub phase: Phase,
    pub interface: Option<String>,
    pub address: Option<String>,
    pub routes: usize,
    pub resources: usize,
    pub groups: usize,
    pub logs: VecDeque<String>,
    #[serde(default)]
    pub log_total: usize,
    #[serde(default)]
    pub log_seq: u64,
    pub version: String,
    #[serde(default)]
    pub password_policy: Option<ec_compat::password::PasswordPolicy>,
    #[serde(default)]
    pub resource_catalog: crate::resources::ResourceCatalog,
    #[serde(default)]
    pub session_end: Option<ec_compat::session_status::SessionEndReason>,
    #[serde(default)]
    pub reconnect_attempt: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_challenge: Option<AuthChallengeInfo>,
}
impl Default for Status {
    fn default() -> Self {
        Self {
            phase: Phase::Disconnected,
            interface: None,
            address: None,
            routes: 0,
            resources: 0,
            groups: 0,
            logs: VecDeque::new(),
            log_total: 0,
            log_seq: 0,
            version: env!("CARGO_PKG_VERSION").into(),
            password_policy: None,
            resource_catalog: Default::default(),
            session_end: None,
            reconnect_attempt: 0,
            auth_challenge: None,
        }
    }
}
#[derive(Serialize, Deserialize)]
struct Response {
    status: Option<Status>,
    error: Option<String>,
}

pub fn current_owner() -> Result<String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        // SAFETY: geteuid takes no pointers.
        Ok(unsafe { libc::geteuid() }.to_string())
    }
    #[cfg(target_os = "windows")]
    {
        static OWNER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        if let Some(owner) = OWNER.get() {
            return Ok(owner.clone());
        }
        let out = crate::windows::command("whoami.exe")
            .args(["/user", "/fo", "csv", "/nh"])
            .output()?;
        if !out.status.success() {
            bail!(
                "whoami.exe failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let owner = text
            .split('"')
            .find(|s| s.starts_with("S-1-"))
            .context("user SID unavailable")?
            .to_owned();
        validate_owner(&owner)?;
        let _ = OWNER.set(owner.clone());
        Ok(owner)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    bail!("unsupported platform")
}
fn validate_owner(owner: &str) -> Result<()> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if owner.parse::<u32>().unwrap_or(0) == 0 || !owner.bytes().all(|b| b.is_ascii_digit()) {
        bail!("owner must be a regular user UID");
    }
    #[cfg(target_os = "windows")]
    if !owner.starts_with("S-1-")
        || !owner
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'S' | b'-'))
    {
        bail!("invalid SID");
    }
    Ok(())
}
pub fn token_path(owner: &str) -> Result<PathBuf> {
    validate_owner(owner)?;
    #[cfg(target_os = "macos")]
    let base = PathBuf::from("/Library/Application Support/EasyConnect");
    #[cfg(target_os = "linux")]
    let base = PathBuf::from("/run/easy-connect");
    #[cfg(target_os = "windows")]
    let base = known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramData)?
        .join("EasyConnect Rust");
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    let base = PathBuf::from("/unsupported");
    Ok(base.join(format!("rpc-{owner}.token")))
}
fn token(owner: &str) -> Result<Zeroizing<String>> {
    let value = Zeroizing::new(
        std::fs::read_to_string(token_path(owner)?)
            .context("background service is not installed for this user")?,
    );
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid service capability");
    }
    Ok(value)
}
pub fn installed() -> bool {
    current_owner().and_then(|o| token(&o)).is_ok()
}
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn socket_path(owner: &str) -> Result<PathBuf> {
    validate_owner(owner)?;
    Ok(PathBuf::from(format!("/var/run/easy-connect-{owner}.sock")))
}
#[cfg(target_os = "macos")]
fn connect_broker(owner: &str) -> Result<TcpStream> {
    use std::os::fd::AsRawFd;
    let socket =
        TcpStream::connect(socket_path(owner)?).context("background service is not running")?;
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: live descriptor and valid integer output pointers.
    if unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if uid != 0 {
        bail!("broker endpoint is not root-owned");
    }
    Ok(socket)
}
#[cfg(target_os = "linux")]
fn connect_broker(owner: &str) -> Result<TcpStream> {
    use std::os::fd::AsRawFd;
    let socket =
        TcpStream::connect(socket_path(owner)?).context("background service is not running")?;
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: live fd and correctly sized writable SO_PEERCRED output buffer.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if credentials.uid != 0 {
        bail!("broker endpoint is not root-owned");
    }
    Ok(socket)
}
#[cfg(any(target_os = "windows", test))]
fn windows_netstat_matches_listener(text: &str, endpoint: &str, pid: u32) -> bool {
    text.lines().any(|line| {
        let p: Vec<_> = line.split_whitespace().collect();
        p.len() >= 5
            && p.get(1) == Some(&endpoint)
            && matches!(p.get(2).copied(), Some("0.0.0.0:0" | "*:*"))
            && p.last().and_then(|v| v.parse::<u32>().ok()) == Some(pid)
    })
}
#[cfg(target_os = "windows")]
fn windows_scm_status() -> Result<Option<windows_service::service::ServiceStatus>> {
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = match manager.open_service(NAME, ServiceAccess::QUERY_STATUS) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error()
                == Some(windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    Ok(Some(service.query_status()?))
}
#[cfg(target_os = "windows")]
fn connect_broker(_: &str) -> Result<TcpStream> {
    static VERIFIED_PID: Mutex<Option<u32>> = Mutex::new(None);
    let pid = windows_scm_status()?
        .and_then(|status| status.process_id)
        .filter(|pid| *pid != 0)
        .context("background service is not running")?;
    let endpoint = format!("127.0.0.1:{PORT}");
    let cached = VERIFIED_PID
        .lock()
        .ok()
        .is_some_and(|guard| *guard == Some(pid));
    if !cached {
        // Verify listener ownership BEFORE opening the broker socket so subprocess
        // latency never exhausts the broker's 2-second handshake read timeout.
        let table = crate::windows::command("netstat.exe")
            .args(["-ano", "-p", "tcp"])
            .output()?;
        if !table.status.success() {
            bail!("cannot verify Windows broker endpoint");
        }
        let text = String::from_utf8_lossy(&table.stdout);
        if !windows_netstat_matches_listener(&text, &endpoint, pid) {
            bail!("broker endpoint does not belong to the installed SCM service");
        }
        if let Ok(mut guard) = VERIFIED_PID.lock() {
            *guard = Some(pid);
        }
    }
    match TcpStream::connect_timeout(&([127, 0, 0, 1], PORT).into(), Duration::from_secs(2)) {
        Ok(socket) => Ok(socket),
        Err(error) => {
            if let Ok(mut guard) = VERIFIED_PID.lock() {
                *guard = None;
            }
            Err(error).context("background service is not running")
        }
    }
}
#[cfg(any(target_os = "macos", target_os = "linux"))]
struct SocketGuard(PathBuf);
#[cfg(any(target_os = "macos", target_os = "linux"))]
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
pub fn request(request: Request) -> Result<Status> {
    request_with_timeout(request, Duration::from_secs(5))
}
pub(crate) fn request_with_timeout(request: Request, timeout: Duration) -> Result<Status> {
    let owner = current_owner()?;
    let capability = token(&owner)?;
    let mut socket = connect_broker(&owner)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    let client = nonce();
    send_frame(
        &mut socket,
        &Challenge {
            nonce: client.clone(),
        },
    )?;
    let server: ServerProof = receive(&mut socket, LIMIT)?;
    if !valid_nonce(&server.nonce) {
        bail!("invalid broker nonce");
    }
    // Authenticate the server before serializing or transmitting a VPN password.
    verify(
        capability.as_bytes(),
        "server",
        &client,
        &server.nonce,
        "",
        &server.proof,
    )?;
    let payload = Zeroizing::new(serde_json::to_string(&request)?);
    if payload.len() as u64 > LIMIT / 2 {
        bail!("request too large");
    }
    let frame = Frame {
        proof: proof(
            capability.as_bytes(),
            "request",
            &client,
            &server.nonce,
            &payload,
        ),
        payload: payload.to_string(),
    };
    send_frame(&mut socket, &frame)?;
    let frame: Frame = receive(&mut socket, 2 * 1024 * 1024)?;
    verify(
        capability.as_bytes(),
        "response",
        &client,
        &server.nonce,
        &frame.payload,
        &frame.proof,
    )?;
    let response: Response = serde_json::from_str(&frame.payload)?;
    if let Some(error) = response.error {
        bail!("{error}");
    }
    response.status.context("missing service status")
}
fn validate_credentials(
    gateway: &str,
    user: &str,
    password: &str,
    pin: Option<&str>,
) -> Result<()> {
    crate::cli::validate_gateway(gateway)?;
    if user.is_empty()
        || user.len() > 256
        || password.is_empty()
        || password.len() > 4096
        || user.contains(['\n', '\r', '\0'])
        || password.contains(['\n', '\r', '\0'])
    {
        bail!("invalid credentials");
    }
    if let Some(pin) = pin {
        ec_compat::modern::parse_sha256_pin(pin)?;
    }
    Ok(())
}
// Kept only for this active connection, including network recovery. Never
// serialized, logged, passed as arguments, or retained after a user disconnect.
struct Connection {
    gateway: String,
    username: String,
    password: Zeroizing<String>,
    cert_sha256: Option<String>,
}

struct Worker {
    child: Option<Child>,
    input: Option<ChildStdin>,
    status: Arc<Mutex<Status>>,
    log_readers: Vec<std::thread::JoinHandle<()>>,
    connection: Option<Connection>,
    reconnect: Reconnect,
    transient_failure: Arc<AtomicBool>,
    stopping_since: Option<(Instant, bool)>,
}
impl Worker {
    fn new() -> Self {
        Self {
            child: None,
            input: None,
            status: Arc::new(Mutex::new(Status::default())),
            log_readers: Vec::new(),
            connection: None,
            reconnect: Reconnect::default(),
            transient_failure: Arc::new(AtomicBool::new(false)),
            stopping_since: None,
        }
    }

    fn refresh(&mut self) -> Result<()> {
        if let Some(child) = &mut self.child {
            let mut exited = child.try_wait()?;
            if exited.is_none()
                && let Some((started, was_connected)) = self.stopping_since
            {
                // Cancelling before a tunnel is established should never hang on
                // a blocked TCP/TLS handshake; connected teardown gets a longer
                // window to cleanly remove routes and DNS rules.
                let grace = if was_connected {
                    Duration::from_secs(5)
                } else {
                    Duration::from_millis(500)
                };
                if started.elapsed() >= grace {
                    let _ = child.kill();
                    exited = Some(child.wait()?);
                }
            }
            if let Some(exit) = exited {
                #[cfg(target_os = "windows")]
                crate::tun::cleanup_worker_dns(child.id());
                self.child = None;
                self.input = None;
                self.stopping_since = None;
                // Drain terminal events before publishing exit or accepting a new
                // connection; old reader threads must not mutate the next session.
                for reader in self.log_readers.drain(..) {
                    let _ = reader.join();
                }
                self.finished(exit.success(), Instant::now())?;
            }
        }
        Ok(())
    }

    fn finished(&mut self, success: bool, now: Instant) -> Result<()> {
        let mut state = self
            .status
            .lock()
            .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
        if state.phase == Phase::Connected && self.connection.is_some() {
            self.reconnect.connected();
        }
        finish_worker(&mut state, success);
        let transient = self.transient_failure.swap(false, Ordering::Relaxed);
        let delay = self
            .connection
            .as_ref()
            .and_then(|_| self.reconnect.schedule(state.session_end, transient, now));
        if let Some(delay) = delay {
            state.phase = Phase::Connecting;
            state.session_end = None;
            state.reconnect_attempt = self.reconnect.attempt();
            let attempt = state.reconnect_attempt;
            append_log(
                &mut state,
                format!(
                    "连接已中断，{} 秒后自动重连（第 {} 次）；可点击取消重连。",
                    delay.as_secs(),
                    attempt,
                ),
            );
        } else {
            if state.reconnect_attempt > 0 {
                append_log(
                    &mut state,
                    "自动重连已停止，请查看失败原因后手动连接。".into(),
                );
            }
            state.reconnect_attempt = 0;
            self.reconnect.cancel();
            self.connection = None;
        }
        Ok(())
    }

    fn reconnect_if_due(&mut self, now: Instant) -> Result<()> {
        if self.child.is_some() || !self.reconnect.take_due(now) {
            return Ok(());
        }
        let Some(connection) = self.connection.take() else {
            self.reconnect.cancel();
            return Ok(());
        };
        match self.start(&connection, true) {
            Ok(()) => self.connection = Some(connection),
            Err(error) => {
                self.reconnect.cancel();
                let mut state = self
                    .status
                    .lock()
                    .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
                state.phase = Phase::Failed;
                append_log(&mut state, format!("自动重连无法启动：{error:#}"));
            }
        }
        Ok(())
    }

    fn start(&mut self, connection: &Connection, preserve_logs: bool) -> Result<()> {
        #[cfg(not(target_os = "windows"))]
        let mut command = Command::new(std::env::current_exe()?);
        #[cfg(target_os = "windows")]
        let mut command = crate::windows::command(std::env::current_exe()?);
        command
            .args([
                "connect",
                "--gateway",
                &connection.gateway,
                "--mode",
                "tun",
                "--credentials-stdin",
                "--shutdown-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(pin) = &connection.cert_sha256 {
            command.args(["--cert-sha256", pin]);
        }
        // Obtain the state lock before creating a process. A poisoned state
        // must not leave an untracked worker with an open credential pipe.
        let mut state = self
            .status
            .lock()
            .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
        let mut child = command.spawn()?;
        let mut input = match child.stdin.take() {
            Some(input) => input,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("worker input missing");
            }
        };
        let bytes = Zeroizing::new(format!(
            "{}\n{}\n",
            connection.username,
            connection.password.as_str()
        ));
        if let Err(error) = input
            .write_all(bytes.as_bytes())
            .and_then(|_| input.flush())
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }
        self.transient_failure.store(false, Ordering::Relaxed);
        let (previous_logs, previous_seq) = if preserve_logs {
            (std::mem::take(&mut state.logs), state.log_seq)
        } else {
            // Keep log_seq monotonic across sessions so an open log window
            // never mistakes a newly started session for an unchanged one.
            let next_seq = if state.logs.is_empty() {
                state.log_seq
            } else {
                state.log_seq.wrapping_add(1)
            };
            (VecDeque::new(), next_seq)
        };
        let previous_total = previous_logs.len();
        *state = Status {
            phase: Phase::Connecting,
            reconnect_attempt: self.reconnect.attempt(),
            logs: previous_logs,
            log_total: previous_total,
            log_seq: previous_seq,
            ..Default::default()
        };
        if preserve_logs {
            let attempt = state.reconnect_attempt;
            append_log(&mut state, format!("正在自动重连（第 {attempt} 次）…"));
        }
        drop(state);
        if let Some(out) = child.stdout.take() {
            self.log_readers.push(logs(
                out,
                self.status.clone(),
                self.transient_failure.clone(),
            ));
        }
        if let Some(out) = child.stderr.take() {
            self.log_readers.push(logs(
                out,
                self.status.clone(),
                self.transient_failure.clone(),
            ));
        }
        self.child = Some(child);
        self.input = Some(input);
        self.stopping_since = None;
        Ok(())
    }

    fn handle(&mut self, request: &Request) -> Result<Status> {
        // Cancel the timer and erase credentials BEFORE refreshing an exited
        // worker. A disconnect racing the retry deadline must never log in again.
        if matches!(request, Request::Disconnect) {
            self.reconnect.cancel();
            self.connection = None;
        }
        self.refresh()?;
        match request {
            Request::Status => {}
            Request::Poll => {
                let state = self
                    .status
                    .lock()
                    .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
                let mut lite = state.clone();
                lite.log_total = state.logs.len();
                let skip = state.logs.len().saturating_sub(POLL_TAIL_LOGS);
                lite.logs = state.logs.iter().skip(skip).cloned().collect();
                return Ok(lite);
            }
            Request::Logs { offset, limit } => {
                let state = self
                    .status
                    .lock()
                    .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
                let count = (*limit).min(MAX_LOG_PAGE_LIMIT);
                let page: VecDeque<String> = state
                    .logs
                    .iter()
                    .rev()
                    .skip(*offset)
                    .take(count)
                    .cloned()
                    .collect();
                return Ok(Status {
                    phase: state.phase,
                    logs: page,
                    log_total: state.logs.len(),
                    log_seq: state.log_seq,
                    version: state.version.clone(),
                    ..Default::default()
                });
            }
            Request::Disconnect => {
                let was_connected = {
                    let mut state = self
                        .status
                        .lock()
                        .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
                    let was_connected =
                        state.phase == Phase::Connected || state.interface.is_some();
                    state.session_end = None;
                    state.reconnect_attempt = 0;
                    state.auth_challenge = None;
                    if self.child.is_some() {
                        state.phase = Phase::Stopping;
                    } else {
                        state.phase = Phase::Disconnected;
                    }
                    was_connected
                };
                if self.child.is_some() {
                    self.stopping_since
                        .get_or_insert_with(|| (Instant::now(), was_connected));
                }
                if let Some(input) = &mut self.input
                    && let Err(error) = input.write_all(b"stop\n").and_then(|_| input.flush())
                    && error.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(error.into());
                }
            }
            Request::Connect {
                gateway,
                username,
                password,
                cert_sha256,
            } => {
                if self.child.is_some() || self.reconnect.pending() {
                    bail!("disconnect the active connection first");
                }
                validate_credentials(gateway, username, password, cert_sha256.as_deref())?;
                let connection = Connection {
                    gateway: gateway.clone(),
                    username: username.clone(),
                    password: Zeroizing::new(password.clone()),
                    cert_sha256: cert_sha256.clone(),
                };
                self.reconnect.cancel();
                self.start(&connection, false)?;
                self.connection = Some(connection);
            }
            Request::SubmitChallenge { id, code } => {
                let trimmed = code.trim();
                if trimmed.is_empty()
                    || trimmed.len() > MAX_CHALLENGE_CODE_LEN
                    || trimmed.contains(['\n', '\r', '\0'])
                {
                    bail!("验证码不能为空且不能包含换行符");
                }
                if self.child.is_none() {
                    bail!("当前没有等待验证的连接");
                }
                {
                    let mut state = self
                        .status
                        .lock()
                        .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
                    let matches = state
                        .auth_challenge
                        .as_ref()
                        .is_some_and(|challenge| challenge.id == *id);
                    if !matches {
                        bail!("验证码已过期或已刷新，请重新输入");
                    }
                    state.auth_challenge = None;
                }
                let line = Zeroizing::new(format!("auth_code:{trimmed}\n"));
                let input = self.input.as_mut().context("worker input missing")?;
                input.write_all(line.as_bytes())?;
                input.flush()?;
            }
            Request::RefreshChallenge { id } => {
                if self.child.is_none() {
                    bail!("当前没有等待验证的连接");
                }
                {
                    let mut state = self
                        .status
                        .lock()
                        .map_err(|_| anyhow::anyhow!("state lock poisoned"))?;
                    let matches = state
                        .auth_challenge
                        .as_ref()
                        .is_some_and(|challenge| challenge.id == *id && challenge.can_refresh);
                    if !matches {
                        bail!("当前验证码不支持刷新或已过期");
                    }
                    state.auth_challenge = None;
                }
                let input = self.input.as_mut().context("worker input missing")?;
                input.write_all(b"auth_refresh\n")?;
                input.flush()?;
            }
        }
        let mut snapshot = self
            .status
            .lock()
            .map_err(|_| anyhow::anyhow!("state lock poisoned"))?
            .clone();
        snapshot.log_total = snapshot.logs.len();
        Ok(snapshot)
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.handle(&Request::Disconnect);
        for _ in 0..100 {
            let _ = self.refresh();
            if self.child.is_none() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Some(c) = &mut self.child {
            let _ = c.kill();
            let _ = c.wait();
            #[cfg(target_os = "windows")]
            crate::tun::cleanup_worker_dns(c.id());
        }
    }
}
fn finish_worker(state: &mut Status, success: bool) {
    if state.phase == Phase::Stopping {
        state.session_end = None;
        state.phase = Phase::Disconnected;
    } else {
        if state.phase == Phase::Connected && state.session_end.is_none() && !success {
            state.session_end = Some(ec_compat::session_status::SessionEndReason::ConnectionLost);
        }
        state.phase = if success && state.session_end.is_none() {
            Phase::Disconnected
        } else {
            Phase::Failed
        };
    }
    state.interface = None;
    state.address = None;
    state.routes = 0;
    state.resources = 0;
    state.groups = 0;
    state.resource_catalog = Default::default();
    state.auth_challenge = None;
}

fn parse_tun_ready_line(line: &str) -> Option<(String, String, usize)> {
    let rest = line.strip_prefix("TUN ready:")?.trim();
    let summary = rest.split(';').next()?.trim();
    let mut parts = summary.split(',');
    let interface = parts.next()?.trim();
    if interface.is_empty() {
        return None;
    }
    let mut address = None;
    let mut routes = 0;
    for part in parts {
        let part = part.trim();
        if let Some(ip) = part.strip_prefix("IPv4 ") {
            let ip = ip.trim();
            if !ip.is_empty() {
                address = Some(ip.to_owned());
            }
        } else if let Some(count) = part.strip_suffix(" routes") {
            routes = count.trim().parse().ok()?;
        }
    }
    Some((interface.to_owned(), address?, routes))
}

fn ingest_worker_line(state: &mut Status, line: String) {
    if let Some(reason) = ec_compat::session_status::SessionEndReason::from_log(&line) {
        if state.phase != Phase::Stopping {
            state.session_end = Some(reason);
            append_log(state, reason.message().to_owned());
        }
        return;
    }
    if line == AUTH_CHALLENGE_CLEARED_EVENT {
        state.auth_challenge = None;
        return;
    }
    if let Some(payload) = line.strip_prefix(AUTH_CHALLENGE_EVENT) {
        if let Ok(challenge) = serde_json::from_str::<AuthChallengeInfo>(payload) {
            let label = challenge.label();
            let detail = challenge
                .error
                .as_deref()
                .or(challenge.prompt.as_deref())
                .map(|text| format!("：{text}"))
                .unwrap_or_default();
            state.auth_challenge = Some(challenge);
            append_log(state, format!("网关要求输入{label}{detail}"));
        }
        return;
    }
    if state.resource_catalog.consume_event(&line) {
        return;
    }
    if let Some(policy) = ec_compat::password::PasswordPolicy::from_log(&line) {
        state.password_policy = Some(policy);
    }
    let words: Vec<_> = line.split_whitespace().collect();
    if let Some((interface, address, routes)) = parse_tun_ready_line(&line)
        && state.phase == Phase::Connecting
    {
        state.phase = Phase::Connected;
        state.auth_challenge = None;
        if state.reconnect_attempt > 0 {
            append_log(state, "自动重连成功。".into());
            state.reconnect_attempt = 0;
        }
        state.interface = Some(interface);
        state.address = Some(address);
        state.routes = routes;
    }
    if line.starts_with("Loaded ") {
        state.resources = words.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        state.groups = words.get(4).and_then(|s| s.parse().ok()).unwrap_or(0);
    }
    let truncated = if line.len() > MAX_LOG_LINE_BYTES {
        let mut end = MAX_LOG_LINE_BYTES;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line[..end].to_owned()
    } else {
        line
    };
    append_log(state, truncated);
}

fn append_log(state: &mut Status, line: String) {
    // Timestamp once at ingestion, after parsing worker protocol events. UI
    // refreshes and reopening the log window must not change the event time.
    let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
    state.logs.push_back(format!("[{timestamp}] {line}"));
    while state.logs.len() > MAX_BUFFERED_LOGS
        || state.logs.iter().map(String::len).sum::<usize>() > MAX_BUFFERED_LOG_BYTES
    {
        state.logs.pop_front();
    }
    state.log_total = state.logs.len();
    state.log_seq = state.log_seq.wrapping_add(1);
}

fn logs(
    reader: impl Read + Send + 'static,
    state: Arc<Mutex<Status>>,
    transient_failure: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        loop {
            let mut bytes = Vec::new();
            match reader
                .by_ref()
                .take(MAX_PROTOCOL_LINE_BYTES)
                .read_until(b'\n', &mut bytes)
            {
                Ok(0) | Err(_) => break,
                _ => {}
            }
            let line = String::from_utf8_lossy(&bytes).trim().to_owned();
            if line == TRANSIENT_FAILURE_EVENT {
                transient_failure.store(true, Ordering::Relaxed);
                continue;
            }
            let Ok(mut state) = state.lock() else {
                break;
            };
            ingest_worker_line(&mut state, line);
        }
    })
}
fn authenticate_request(
    socket: &mut TcpStream,
    capability: &[u8],
) -> Result<(String, String, Request)> {
    // macOS accept() inherits O_NONBLOCK from the listener. Each handshake
    // exchanges multiple frames, so wait for the peer using bounded I/O.
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    let client: Challenge = receive(socket, LIMIT)?;
    if !valid_nonce(&client.nonce) {
        bail!("invalid client nonce");
    }
    let server = nonce();
    send_frame(
        socket,
        &ServerProof {
            proof: proof(capability, "server", &client.nonce, &server, ""),
            nonce: server.clone(),
        },
    )?;
    let frame: Frame = receive(socket, LIMIT)?;
    verify(
        capability,
        "request",
        &client.nonce,
        &server,
        &frame.payload,
        &frame.proof,
    )?;
    let request: Request = serde_json::from_str(&frame.payload)?;
    Ok((client.nonce, server, request))
}
pub fn run(owner: &str, stop: Arc<AtomicBool>) -> Result<()> {
    crate::tun::preflight()?;
    let capability = token(owner)?;
    #[cfg(target_os = "windows")]
    let listener = {
        let mut bound = None;
        let mut last_error = None;
        for attempt in 0..20 {
            match TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, PORT)) {
                Ok(listener) => {
                    bound = Some(listener);
                    break;
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::AddrInUse
                        && attempt + 1 < 20
                        && !stop.load(Ordering::Relaxed) =>
                {
                    last_error = Some(error);
                    std::thread::sleep(Duration::from_millis(150));
                }
                Err(error) => return Err(error.into()),
            }
        }
        match bound {
            Some(listener) => listener,
            None => {
                return Err(last_error
                    .unwrap_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::AddrInUse,
                            "Windows broker port unavailable",
                        )
                    })
                    .into());
            }
        }
    };
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let (listener, _socket_guard) = {
        use std::{
            ffi::CString,
            os::unix::{
                ffi::OsStrExt,
                fs::{FileTypeExt, PermissionsExt},
            },
        };
        let path = socket_path(owner)?;
        if let Ok(metadata) = std::fs::symlink_metadata(&path) {
            if !metadata.file_type().is_socket() {
                bail!("broker path is not a socket");
            }
            if TcpStream::connect(&path).is_ok() {
                bail!("another broker instance is active");
            }
            std::fs::remove_file(&path)?;
        }
        let listener = TcpListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let file = CString::new(path.as_os_str().as_bytes())?;
        // SAFETY: live NUL-terminated socket path and validated owner UID.
        if unsafe { libc::chown(file.as_ptr(), owner.parse()?, u32::MAX) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        (listener, SocketGuard(path))
    };
    listener.set_nonblocking(true)?;
    let mut worker = Worker::new();
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut socket, peer)) => {
                #[cfg(target_os = "windows")]
                if !peer.ip().is_loopback() {
                    continue;
                }
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                let _ = peer;
                let Ok((client, server, request)) =
                    authenticate_request(&mut socket, capability.as_bytes())
                else {
                    continue;
                };
                let result = worker.handle(&request);
                let response = match result {
                    Ok(status) => Response {
                        status: Some(status),
                        error: None,
                    },
                    Err(error) => Response {
                        status: None,
                        error: Some(error.to_string()),
                    },
                };
                let payload = serde_json::to_string(&response)?;
                let frame = Frame {
                    proof: proof(
                        capability.as_bytes(),
                        "response",
                        &client,
                        &server,
                        &payload,
                    ),
                    payload,
                };
                let _ = send_frame(&mut socket, &frame);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(error) => return Err(error.into()),
        }
        worker.refresh()?;
        if !stop.load(Ordering::Relaxed) {
            worker.reconnect_if_due(Instant::now())?;
        }
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub fn install(owner: &str) -> Result<()> {
    validate_owner(owner)?;
    crate::tun::preflight()?;
    let file = token_path(owner)?;
    let dir = file.parent().context("service directory missing")?;
    std::fs::create_dir_all(dir)?;
    if std::fs::symlink_metadata(dir)?.file_type().is_symlink() {
        bail!("service directory may not be a symlink");
    }
    #[cfg(target_os = "macos")]
    {
        use std::{
            ffi::CString,
            os::unix::{ffi::OsStrExt, fs::PermissionsExt},
        };
        let path = CString::new(dir.as_os_str().as_bytes())?;
        // SAFETY: the checked directory path is NUL-terminated; root owns the shared directory.
        if unsafe { libc::chown(path.as_ptr(), 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    }
    if !file.exists() {
        let mut random = [0_u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let value = Zeroizing::new(hex::encode(random));
        random.zeroize();
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(&file)?.write_all(value.as_bytes())?;
    } else if std::fs::symlink_metadata(&file)?.file_type().is_symlink() {
        bail!("capability may not be a symlink");
    }
    #[cfg(target_os = "macos")]
    install_macos(owner, &file)?;
    #[cfg(target_os = "windows")]
    install_windows(owner, &file)?;
    println!("Background service installed; subsequent connections need no elevation");
    Ok(())
}
#[cfg(target_os = "linux")]
pub fn install(_: &str) -> Result<()> {
    bail!("Linux runs the VPN directly under systemd; use scripts/install-linux.sh")
}
#[cfg(target_os = "macos")]
fn install_macos(owner: &str, token: &std::path::Path) -> Result<()> {
    macos_install::install(owner, token)
}
#[cfg(all(target_os = "macos", feature = "desktop"))]
pub(crate) fn installed_macos_version() -> Result<Option<String>> {
    macos_install::installed_version()
}
#[cfg(all(target_os = "windows", feature = "desktop"))]
pub(crate) fn installed_windows_version() -> Result<Option<String>> {
    use windows_service::service::ServiceState;
    let dir = known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles)?
        .join("EasyConnect Rust");
    let binary = dir.join("easy-connect.exe");
    if !binary.is_file() || !dir.join("wintun.dll").is_file() {
        return Ok(None);
    }
    let Some(scm) = windows_scm_status()? else {
        return Ok(None);
    };
    let output = crate::windows::command(&binary)
        .arg("--version")
        .output()
        .context("无法读取已安装的后台版本，请点击重试修复")?;
    if !output.status.success() {
        bail!("无法读取已安装的后台版本，请点击重试修复");
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let version = text
        .trim()
        .strip_prefix("easy-connect ")
        .filter(|version| !version.is_empty())
        .context("已安装的后台版本无效，请点击重试修复")?
        .to_owned();
    let newer = semver::Version::parse(&version)
        .ok()
        .zip(semver::Version::parse(env!("CARGO_PKG_VERSION")).ok())
        .is_some_and(|(installed, current)| installed > current);
    // Preserve downgrade protection even if stopped; otherwise only wait out
    // startup when SCM reports the service is running or starting.
    if newer
        || matches!(
            scm.current_state,
            ServiceState::Running | ServiceState::StartPending
        )
    {
        Ok(Some(version))
    } else {
        Ok(None)
    }
}
#[cfg(target_os = "windows")]
fn stop_windows_service() -> Result<()> {
    use windows_service::{
        service::{ServiceAccess, ServiceState},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    let service = match manager
        .open_service(NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
    {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error()
                == Some(windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let mut status = service.query_status()?;
    for _ in 0..20 {
        if status.current_state != ServiceState::StartPending {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
        status = service.query_status()?;
    }
    if status.current_state == ServiceState::Stopped {
        return Ok(());
    }
    // Retain the process handle before stopping, so SCM's Stopped notification
    // cannot race copying the executable while its process is still exiting.
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0},
        System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
    };
    let pid = status
        .process_id
        .context("service process ID unavailable")?;
    // SAFETY: a PID from SCM and SYNCHRONIZE-only access are passed to OpenProcess.
    let process = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if process.is_null() {
        return Err(std::io::Error::last_os_error()).context("cannot wait for service shutdown");
    }
    let result = (|| -> Result<()> {
        if status.current_state != ServiceState::StopPending {
            service.stop()?;
        }
        // SAFETY: process is a live owned handle, closed below on all paths.
        if unsafe { WaitForSingleObject(process, 30_000) } != WAIT_OBJECT_0 {
            bail!("background service did not stop; update was not applied");
        }
        Ok(())
    })();
    // SAFETY: close our OpenProcess handle exactly once, including on stop errors.
    unsafe {
        CloseHandle(process);
    }
    result
}

#[cfg(target_os = "windows")]
fn same_windows_file(left: &std::path::Path, right: &std::path::Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(target_os = "windows")]
fn format_command_failure(output: &std::process::Output) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    match (stdout.is_empty(), stderr.is_empty()) {
        (false, false) => format!("exit {:?}: {stdout}; {stderr}", output.status.code()),
        (false, true) => format!("exit {:?}: {stdout}", output.status.code()),
        (true, false) => format!("exit {:?}: {stderr}", output.status.code()),
        (true, true) => format!("exit {:?}", output.status.code()),
    }
}

#[cfg(target_os = "windows")]
fn install_windows(owner: &str, token: &std::path::Path) -> Result<()> {
    let source = std::env::current_exe()?;
    let source_dll = source.with_file_name("wintun.dll");
    if !source_dll.is_file() {
        bail!("wintun.dll is missing beside easy-connect.exe; use the complete release package");
    }
    let dir = known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles)?
        .join("EasyConnect Rust");
    std::fs::create_dir_all(&dir)?;
    stop_windows_service()?;
    let binary = dir.join("easy-connect.exe");
    if !same_windows_file(&source, &binary) {
        std::fs::copy(&source, &binary).context("cannot copy easy-connect.exe")?;
    }
    let target_dll = dir.join("wintun.dll");
    if !same_windows_file(&source_dll, &target_dll) {
        std::fs::copy(&source_dll, &target_dll).context("cannot copy wintun.dll")?;
    }
    let icacls = crate::windows::command("icacls.exe")
        .arg(token)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:F",
            "*S-1-5-32-544:F",
            &format!("*{owner}:R"),
        ])
        .output()?;
    if !icacls.status.success() {
        bail!(
            "cannot protect service capability ({})",
            format_command_failure(&icacls)
        );
    }
    let exists = crate::windows::command("sc.exe")
        .args(["query", NAME])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success();
    let bin = format!("\"{}\" service --owner {owner}", binary.display());
    let configure = crate::windows::command("sc.exe")
        .args([
            if exists { "config" } else { "create" },
            NAME,
            "binPath=",
            &bin,
            "start=",
            "auto",
        ])
        .output()?;
    if !configure.status.success() {
        bail!(
            "cannot install Windows service ({})",
            format_command_failure(&configure)
        );
    }
    let start = crate::windows::command("sc.exe")
        .args(["start", NAME])
        .output()?;
    if !start.status.success() {
        let already_active = windows_scm_status().ok().flatten().is_some_and(|status| {
            matches!(
                status.current_state,
                windows_service::service::ServiceState::Running
                    | windows_service::service::ServiceState::StartPending
            )
        });
        if !already_active {
            bail!(
                "cannot start Windows service ({})",
                format_command_failure(&start)
            );
        }
    }
    Ok(())
}
#[cfg(target_os = "windows")]
pub fn run_windows(owner: String) -> Result<()> {
    static OWNER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    windows_service::define_windows_service!(entry, service_main);
    fn service_main(_: Vec<std::ffi::OsString>) {
        use windows_service::{
            service::{
                ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
                ServiceType,
            },
            service_control_handler::{self, ServiceControlHandlerResult},
        };
        let stopped = Arc::new(AtomicBool::new(false));
        let flag = stopped.clone();
        let Ok(handler) = service_control_handler::register(NAME, move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                flag.store(true, Ordering::Relaxed);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }) else {
            return;
        };
        let status = |state, exit_code| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        };
        let _ =
            handler.set_service_status(status(ServiceState::Running, ServiceExitCode::Win32(0)));
        let exit_code = match OWNER.get() {
            Some(owner) => match run(owner, stopped) {
                Ok(()) => ServiceExitCode::Win32(0),
                Err(_) => ServiceExitCode::ServiceSpecific(1),
            },
            None => ServiceExitCode::ServiceSpecific(1),
        };
        let _ = handler.set_service_status(status(ServiceState::Stopped, exit_code));
    }
    let _ = OWNER.set(owner);
    windows_service::service_dispatcher::start(NAME, entry)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use ec_compat::session_status::SessionEndReason;

    fn connected_worker(reason: SessionEndReason) -> Worker {
        let mut worker = Worker::new();
        worker.connection = Some(Connection {
            gateway: "https://example.com".into(),
            username: "test-user".into(),
            password: Zeroizing::new("test-password".into()),
            cert_sha256: Some("ab".repeat(32)),
        });
        *worker.status.lock().unwrap() = Status {
            phase: Phase::Connected,
            interface: Some("test-tun".into()),
            address: Some("192.0.2.5".into()),
            session_end: Some(reason),
            logs: VecDeque::from(["previous session event".into()]),
            ..Default::default()
        };
        worker
    }

    #[test]
    fn poll_trims_logs_and_logs_request_paginates_newest_first() -> Result<()> {
        let mut worker = Worker::new();
        {
            let mut state = worker.status.lock().unwrap();
            for index in 1..=12 {
                append_log(&mut state, format!("event-{index}"));
            }
        }
        let polled = worker.handle(&Request::Poll)?;
        assert_eq!(polled.log_total, 12);
        assert_eq!(polled.log_seq, 12);
        assert_eq!(polled.logs.len(), POLL_TAIL_LOGS);
        assert!(polled.logs.back().unwrap().ends_with("event-12"));

        let page1 = worker.handle(&Request::Logs {
            offset: 0,
            limit: 4,
        })?;
        assert_eq!(page1.log_total, 12);
        assert_eq!(page1.logs.len(), 4);
        assert!(page1.logs[0].ends_with("event-12"));
        assert!(page1.logs[3].ends_with("event-9"));

        let page2 = worker.handle(&Request::Logs {
            offset: 4,
            limit: 4,
        })?;
        assert_eq!(page2.logs.len(), 4);
        assert!(page2.logs[0].ends_with("event-8"));
        assert!(page2.logs[3].ends_with("event-5"));

        let beyond = worker.handle(&Request::Logs {
            offset: 100,
            limit: 10,
        })?;
        assert!(beyond.logs.is_empty());
        assert_eq!(beyond.log_total, 12);
        Ok(())
    }

    #[test]
    fn auth_challenge_events_populate_status_without_leaking_image_base64_to_logs() {
        let mut status = Status {
            phase: Phase::Connecting,
            ..Default::default()
        };
        let challenge = AuthChallengeInfo {
            id: 1,
            kind: ec_compat::auth::AuthChallengeKind::GraphicCaptcha,
            prompt: None,
            error: Some("图形验证码错误".into()),
            can_refresh: true,
            cooldown_seconds: None,
            image_base64: Some("iVBORw0KGgoAAAANSUhEUg==".into()),
            image_format: Some(ec_compat::auth::CaptchaImageFormat::Png),
        };
        let line = format!(
            "{AUTH_CHALLENGE_EVENT}{}",
            serde_json::to_string(&challenge).unwrap()
        );
        ingest_worker_line(&mut status, line);
        assert_eq!(status.auth_challenge.as_ref(), Some(&challenge));
        assert!(status.logs.iter().any(|l| l.contains("图形验证码")));
        assert!(!status.logs.iter().any(|l| l.contains("iVBORw0KGgo")));

        ingest_worker_line(&mut status, AUTH_CHALLENGE_CLEARED_EVENT.into());
        assert!(status.auth_challenge.is_none());

        ingest_worker_line(
            &mut status,
            format!(
                "{AUTH_CHALLENGE_EVENT}{}",
                serde_json::to_string(&challenge).unwrap()
            ),
        );
        finish_worker(&mut status, false);
        assert!(status.auth_challenge.is_none());
    }

    #[test]
    fn submit_and_refresh_challenge_reject_invalid_code_or_missing_worker() {
        let mut worker = Worker::new();
        assert!(
            worker
                .handle(&Request::SubmitChallenge {
                    id: 1,
                    code: "   ".into()
                })
                .is_err()
        );
        assert!(
            worker
                .handle(&Request::SubmitChallenge {
                    id: 1,
                    code: "abc\nstop".into()
                })
                .is_err()
        );
        assert!(
            worker
                .handle(&Request::SubmitChallenge {
                    id: 1,
                    code: "1234".into()
                })
                .is_err()
        );
        assert!(worker.handle(&Request::RefreshChallenge { id: 1 }).is_err());
    }

    #[test]
    fn tun_ready_parser_handles_windows_adapter_names_with_spaces() {
        let line = "TUN ready: EasyConnectRust 2, IPv4 10.20.30.40, MTU 1400, 55 routes; TCP/UDP/ICMP forwarding enabled";
        assert_eq!(
            parse_tun_ready_line(line),
            Some(("EasyConnectRust 2".into(), "10.20.30.40".into(), 55))
        );
        let mac = "TUN ready: utun6, IPv4 198.18.0.5, MTU 1400, 12 routes; TCP/UDP/ICMP forwarding enabled";
        assert_eq!(
            parse_tun_ready_line(mac),
            Some(("utun6".into(), "198.18.0.5".into(), 12))
        );
        assert_eq!(parse_tun_ready_line("Loaded 10 resources"), None);
    }

    #[test]
    fn windows_netstat_matcher_is_locale_independent_and_listener_only() {
        let zh_cn = "\r\n  TCP    127.0.0.1:40571        0.0.0.0:0              侦听            4321\r\n  TCP    127.0.0.1:40571        127.0.0.1:52010        ESTABLISHED     4321\r\n";
        assert!(windows_netstat_matches_listener(
            zh_cn,
            "127.0.0.1:40571",
            4321
        ));
        assert!(!windows_netstat_matches_listener(
            zh_cn,
            "127.0.0.1:40571",
            9999
        ));
        let established_only =
            "  TCP    127.0.0.1:40571        127.0.0.1:52010        TIME_WAIT       4321\n";
        assert!(!windows_netstat_matches_listener(
            established_only,
            "127.0.0.1:40571",
            4321
        ));
    }

    #[test]
    fn connection_loss_and_session_timeout_schedule_a_cancellable_relogin() -> Result<()> {
        let now = Instant::now();
        for reason in [SessionEndReason::ConnectionLost, SessionEndReason::Timeout] {
            let mut worker = connected_worker(reason);
            worker.finished(false, now)?;
            {
                let state = worker.status.lock().unwrap();
                assert_eq!(state.phase, Phase::Connecting);
                assert_eq!(state.reconnect_attempt, 1);
                assert!(state.session_end.is_none());
                assert!(state.interface.is_none());
                assert!(state.address.is_none());
                assert_eq!(state.logs.front().unwrap(), "previous session event");
                assert!(state.logs.back().unwrap().contains("3 秒后自动重连"));
                assert!(!state.logs.iter().any(|line| line.contains("test-password")));
            }
            assert!(worker.reconnect.pending());
            assert!(worker.connection.is_some());
            // Even if cancellation arrives exactly when the retry becomes due,
            // no new worker, login, or system network operation may be started.
            let status = worker.handle(&Request::Disconnect)?;
            assert_eq!(status.phase, Phase::Disconnected);
            assert_eq!(status.reconnect_attempt, 0);
            assert!(worker.connection.is_none());
            worker.reconnect_if_due(now + Duration::from_secs(300))?;
            assert!(worker.child.is_none());
            assert!(!worker.reconnect.pending());
        }
        Ok(())
    }

    #[test]
    fn transient_login_failures_continue_recovery_but_authentication_errors_stop_it() -> Result<()>
    {
        let now = Instant::now();
        let mut worker = connected_worker(SessionEndReason::ConnectionLost);
        worker.finished(false, now)?;
        assert!(worker.reconnect.take_due(now + Duration::from_secs(3)));
        worker.transient_failure.store(true, Ordering::Relaxed);
        worker.finished(false, now + Duration::from_secs(3))?;
        assert_eq!(worker.status.lock().unwrap().reconnect_attempt, 2);
        assert!(worker.connection.is_some());
        assert!(worker.reconnect.take_due(now + Duration::from_secs(8)));
        // No transient marker: invalid credentials, changed certificate, or
        // local configuration errors must erase credentials and stop retrying.
        worker.finished(false, now + Duration::from_secs(8))?;
        assert_eq!(worker.status.lock().unwrap().phase, Phase::Failed);
        assert_eq!(worker.status.lock().unwrap().reconnect_attempt, 0);
        assert!(worker.connection.is_none());
        assert!(!worker.reconnect.pending());
        Ok(())
    }

    #[test]
    fn explicit_remote_session_ends_erase_relogin_credentials() -> Result<()> {
        for reason in [
            SessionEndReason::PrivateKick,
            SessionEndReason::AdminKick,
            SessionEndReason::OutsideTimePlan,
            SessionEndReason::LoggedOut,
            SessionEndReason::Unknown,
            SessionEndReason::SessionChanged,
        ] {
            let mut worker = connected_worker(reason);
            worker.finished(false, Instant::now())?;
            assert_eq!(worker.status.lock().unwrap().phase, Phase::Failed);
            assert_eq!(worker.status.lock().unwrap().session_end, Some(reason));
            assert!(worker.connection.is_none());
            assert!(!worker.reconnect.pending());
        }
        Ok(())
    }

    #[test]
    fn reconnect_events_are_consumed_and_success_is_visible_in_logs() {
        let state = Arc::new(Mutex::new(Status {
            phase: Phase::Connecting,
            reconnect_attempt: 2,
            ..Default::default()
        }));
        let transient = Arc::new(AtomicBool::new(false));
        logs(
            std::io::Cursor::new(format!("{TRANSIENT_FAILURE_EVENT}\n")),
            state.clone(),
            transient.clone(),
        )
        .join()
        .unwrap();
        assert!(transient.load(Ordering::Relaxed));
        let mut state = state.lock().unwrap();
        assert!(state.logs.is_empty());
        ingest_worker_line(&mut state,
            "TUN ready: test-tun, IPv4 192.0.2.5, MTU 1400, 2 routes; TCP/UDP/ICMP forwarding enabled".into());
        assert_eq!(state.phase, Phase::Connected);
        assert_eq!(state.reconnect_attempt, 0);
        assert!(state.logs.front().unwrap().contains("自动重连成功"));
    }

    #[test]
    fn escaped_status_is_sent_as_one_complete_frame() -> Result<()> {
        #[derive(Default)]
        struct Writer {
            bytes: Vec<u8>,
            writes: usize,
        }
        impl Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.writes += 1;
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut status = Status::default();
        status
            .logs
            .push_back("日志 \"quoted\" \\path\n".repeat(4096));
        let frame = Frame {
            payload: serde_json::to_string(&status)?,
            proof: "0".repeat(64),
        };
        let mut writer = Writer::default();
        send_frame(&mut writer, &frame)?;
        assert_eq!(writer.writes, 1);
        assert_eq!(writer.bytes.last(), Some(&b'\n'));
        let decoded: Frame = serde_json::from_slice(&writer.bytes)?;
        assert_eq!(decoded.payload, frame.payload);
        assert_eq!(decoded.proof, frame.proof);
        Ok(())
    }

    #[test]
    fn event_timestamps_preserve_worker_state_parsing_and_are_stored_once() {
        let mut state = Status {
            phase: Phase::Connecting,
            ..Default::default()
        };
        let message =
            "TUN ready: utun7, IPv4 10.0.0.2, MTU 1400, 55 routes; TCP/UDP/ICMP forwarding enabled";
        ingest_worker_line(&mut state, message.into());
        assert_eq!(state.phase, Phase::Connected);
        assert_eq!(state.interface.as_deref(), Some("utun7"));
        assert_eq!(state.routes, 55);
        let line = state.logs.front().unwrap().clone();
        assert_eq!(&line[..1], "[");
        assert_eq!(&line[20..22], "] ");
        chrono::NaiveDateTime::parse_from_str(&line[1..20], "%Y-%m-%d %H:%M:%S").unwrap();
        assert_eq!(&line[22..], message);
        // The RPC payload carries the original timestamp, not a display-time value.
        let restored: Status =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        assert_eq!(restored.logs.front(), Some(&line));
    }

    #[test]
    fn worker_resource_events_do_not_fill_logs_and_are_cleared_on_exit() {
        let rows = (1..100)
            .map(|id| format!(r#"<Rc id="{id}" name="资源{id}" host="10.0.0.{id}"/>"#))
            .collect::<String>();
        let published = crate::resources::PublishedResources::parse(
            format!("<Resource>{rows}</Resource>").as_bytes(),
        )
        .unwrap();
        let mut events = Vec::new();
        crate::resources::ResourceCatalog::from_published(&published)
            .write_events(&mut events)
            .unwrap();
        assert!(events.len() > 8192);
        let state = Arc::new(Mutex::new(Status {
            phase: Phase::Connecting,
            ..Default::default()
        }));
        logs(
            std::io::Cursor::new(events),
            state.clone(),
            Arc::new(AtomicBool::new(false)),
        )
        .join()
        .unwrap();
        let mut state = state.lock().unwrap();
        assert_eq!(state.resource_catalog.entries.len(), 99);
        assert!(state.logs.is_empty());
        finish_worker(&mut state, true);
        assert!(state.resource_catalog.entries.is_empty());
    }

    #[test]
    fn confirmed_kick_is_retained_but_a_user_stop_suppresses_terminal_events() {
        let mut state = Status {
            phase: Phase::Connected,
            ..Default::default()
        };
        ingest_worker_line(&mut state, SessionEndReason::PrivateKick.marker());
        finish_worker(&mut state, false);
        assert_eq!(state.phase, Phase::Failed);
        assert_eq!(state.session_end, Some(SessionEndReason::PrivateKick));
        assert!(state.logs.back().unwrap().contains("其他设备"));

        let mut stopped = Status {
            phase: Phase::Stopping,
            ..Default::default()
        };
        ingest_worker_line(&mut stopped, SessionEndReason::PrivateKick.marker());
        finish_worker(&mut stopped, false);
        assert_eq!(stopped.phase, Phase::Disconnected);
        assert!(stopped.session_end.is_none());
        assert!(stopped.logs.is_empty());
    }

    #[test]
    fn an_unexplained_transport_exit_is_never_labeled_as_a_kick() {
        let mut state = Status {
            phase: Phase::Connected,
            ..Default::default()
        };
        finish_worker(&mut state, false);
        assert_eq!(state.session_end, Some(SessionEndReason::ConnectionLost));
    }

    #[test]
    fn older_broker_status_remains_readable() {
        let mut value = serde_json::to_value(Status::default()).unwrap();
        let fields = value.as_object_mut().unwrap();
        fields.remove("resource_catalog");
        fields.remove("session_end");
        fields.remove("reconnect_attempt");
        let status: Status = serde_json::from_value(value).unwrap();
        assert!(status.resource_catalog.entries.is_empty());
        assert!(status.session_end.is_none());
        assert_eq!(status.reconnect_attempt, 0);
    }

    #[test]
    fn large_catalog_and_logs_fit_the_authenticated_response_frame() {
        let mut published = crate::resources::PublishedResources::parse(b"<Resource/>").unwrap();
        published.entries = vec![serde_json::json!({"host":"\\\"".repeat(1024)}); 10_000];
        let mut state = Status {
            resource_catalog: crate::resources::ResourceCatalog::from_published(&published),
            ..Default::default()
        };
        for _ in 0..100 {
            append_log(&mut state, "\0".repeat(8192));
        }
        let frame = Frame {
            payload: serde_json::to_string(&Response {
                status: Some(state),
                error: None,
            })
            .unwrap(),
            proof: "0".repeat(64),
        };
        assert!(serde_json::to_vec(&frame).unwrap().len() + 1 < 2 * 1024 * 1024);
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn accepted_socket_waits_for_authenticated_request_after_server_proof() -> Result<()> {
        let path = std::env::temp_dir().join(format!("ec-{}.sock", &nonce()[..16]));
        let listener = TcpListener::bind(&path)?;
        let _guard = SocketGuard(path.clone());
        listener.set_nonblocking(true)?;
        let mut client = TcpStream::connect(&path)?;
        client.set_read_timeout(Some(Duration::from_secs(3)))?;
        client.set_write_timeout(Some(Duration::from_secs(3)))?;
        let client_nonce = nonce();
        send_frame(
            &mut client,
            &Challenge {
                nonce: client_nonce.clone(),
            },
        )?;
        let (mut socket, _) = listener.accept()?;
        let server = std::thread::spawn(move || authenticate_request(&mut socket, b"test-key"));
        let server_proof: ServerProof = receive(&mut client, LIMIT)?;
        verify(
            b"test-key",
            "server",
            &client_nonce,
            &server_proof.nonce,
            "",
            &server_proof.proof,
        )?;
        // The server must wait while the client verifies its proof, even though
        // macOS inherits O_NONBLOCK from the listening socket on accept().
        std::thread::sleep(Duration::from_millis(50));
        let payload = serde_json::to_string(&Request::Status)?;
        let sent = send_frame(
            &mut client,
            &Frame {
                proof: proof(
                    b"test-key",
                    "request",
                    &client_nonce,
                    &server_proof.nonce,
                    &payload,
                ),
                payload,
            },
        );
        let (_, _, request) = server.join().expect("broker thread panicked")?;
        sent?;
        assert!(matches!(request, Request::Status));
        Ok(())
    }
    #[test]
    fn credentials_cannot_inject_worker_control() {
        for password in ["a\nb", "a\rb", "a\0b", ""] {
            assert!(validate_credentials("https://example.com", "u", password, None).is_err());
        }
        assert!(validate_credentials("https://example.com", "u", "p", None).is_ok());
    }
    #[test]
    fn broker_proofs_bind_role_nonces_and_payload() {
        let signature = proof(b"key", "request", "client", "server", "data");
        assert!(verify(b"key", "request", "client", "server", "data", &signature).is_ok());
        assert!(verify(b"other", "request", "client", "server", "data", &signature).is_err());
        assert!(verify(b"key", "response", "client", "server", "data", &signature).is_err());
        assert!(verify(b"key", "request", "different", "server", "data", &signature).is_err());
        assert!(
            verify(
                b"key", "request", "client", "server", "tampered", &signature
            )
            .is_err()
        );
    }
}
