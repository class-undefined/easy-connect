use super::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, RecvTimeoutError, Sender},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Readiness {
    #[default]
    Preparing,
    Updating,
    Ready,
    Failed,
}
impl Readiness {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Preparing => "正在准备连接环境…",
            Self::Updating => "正在更新连接环境…",
            Self::Ready => "连接环境已就绪",
            Self::Failed => "连接环境未就绪",
        }
    }
}

#[derive(Default)]
pub(super) struct Live {
    pub status: Option<Status>,
    pub notice: Option<String>,
    pub readiness: Readiness,
    pub busy: bool,
    pub quitting: bool,
    pub quit_ready: bool,
    pub replacement_password: Option<Zeroizing<String>>,
    pub revision: u64,
    pending: Option<Phase>,
}
impl Live {
    pub(super) fn bump(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }
    fn observe_status(&mut self, result: Result<Status>) {
        match result {
            Ok(status) if current_version(&status) => {
                let changed = self.status.as_ref() != Some(&status)
                    || self.readiness != Readiness::Ready
                    || (self.readiness == Readiness::Failed && self.notice.is_some());
                self.status = Some(status);
                if self.readiness == Readiness::Failed {
                    self.notice = None;
                }
                self.readiness = Readiness::Ready;
                if changed {
                    self.bump();
                }
            }
            result => {
                let changed = self.status.is_some() || self.readiness == Readiness::Ready;
                self.status = None;
                if self.readiness == Readiness::Ready {
                    self.readiness = Readiness::Failed;
                    self.notice = Some(match result {
                        Ok(status) => format!(
                            "后台版本已变更（{}），请点击重试检查连接环境",
                            status.version
                        ),
                        Err(error) => {
                            format!("无法连接后台服务：{error:#}；请点击重试检查连接环境")
                        }
                    });
                }
                if changed {
                    self.bump();
                }
            }
        }
    }
    pub(super) fn phase(&self) -> Option<Phase> {
        self.pending
            .or_else(|| self.status.as_ref().map(|s| s.phase))
    }
    pub(super) fn can_connect(&self) -> bool {
        self.readiness == Readiness::Ready
            && !self.busy
            && !self.quitting
            && matches!(self.phase(), Some(Phase::Disconnected | Phase::Failed))
    }
    pub(super) fn can_disconnect(&self) -> bool {
        self.readiness == Readiness::Ready
            && !self.quitting
            && matches!(self.phase(), Some(Phase::Connecting | Phase::Connected))
            && (!self.busy || self.phase() == Some(Phase::Connecting))
    }
    pub(super) fn connect_label(&self) -> &'static str {
        if self.quitting {
            return "正在退出…";
        }
        match self.readiness {
            Readiness::Preparing => "正在准备…",
            Readiness::Updating => "正在更新…",
            Readiness::Failed => "暂不可连接",
            Readiness::Ready => match self.phase() {
                Some(Phase::Connecting) if self.reconnecting() => "取消重连",
                Some(Phase::Connecting) => "取消连接",
                Some(Phase::Connected) => "断开连接",
                Some(Phase::Stopping) => "正在断开…",
                _ if self.busy => "处理中…",
                _ => "连接",
            },
        }
    }
    pub(super) fn reconnecting(&self) -> bool {
        self.phase() == Some(Phase::Connecting)
            && self
                .status
                .as_ref()
                .is_some_and(|s| s.reconnect_attempt > 0)
    }
    pub(super) fn waiting_challenge(&self) -> bool {
        self.phase() == Some(Phase::Connecting)
            && self
                .status
                .as_ref()
                .is_some_and(|s| s.auth_challenge.is_some())
    }
    pub(super) fn loading(&self) -> bool {
        self.busy
            || self.quitting
            || matches!(self.readiness, Readiness::Preparing | Readiness::Updating)
            || (matches!(self.phase(), Some(Phase::Connecting | Phase::Stopping))
                && !self.waiting_challenge())
    }
    pub(super) fn connecting_summary(&self) -> String {
        if let Some(status) = &self.status {
            if status.reconnect_attempt > 0 {
                return format!("正在自动重连（第 {} 次）…", status.reconnect_attempt);
            }
            if status.resources > 0 {
                return format!("已加载 {} 项资源，正在建立隧道…", status.resources);
            }
        }
        "正在认证并建立安全隧道…".into()
    }
    pub(super) fn forced_password_policy(&self) -> Option<ec_compat::password::PasswordPolicy> {
        if self.phase() != Some(Phase::Failed) {
            return None;
        }
        let status = self.status.as_ref()?;
        status
            .password_policy
            .clone()
            .or_else(|| {
                status
                    .logs
                    .iter()
                    .rev()
                    .find_map(|line| ec_compat::password::PasswordPolicy::from_log(line))
            })
            .filter(ec_compat::password::PasswordPolicy::required)
    }
    pub(super) fn last_failure_detail(&self) -> Option<String> {
        if self.phase() != Some(Phase::Failed) {
            return None;
        }
        let logs = &self.status.as_ref()?.logs;
        logs.iter().rev().find_map(|entry| {
            let text = strip_log_timestamp(entry).trim();
            if text.is_empty()
                || text.starts_with("自动重连已停止")
                || text.starts_with("Loaded ")
                || text.starts_with("Restored ")
            {
                return None;
            }
            let text = text
                .split_once(ec_compat::password::POLICY_MARKER)
                .map_or(text, |(head, _)| head.trim());
            let text = text
                .strip_suffix("；请运行 easy-connect change-password。")
                .unwrap_or(text)
                .trim();
            let text = text.strip_prefix("Error: ").unwrap_or(text).trim();
            (!text.is_empty()).then(|| text.to_owned())
        })
    }

    fn finish_action(
        &mut self,
        pending: Option<Phase>,
        result: Result<()>,
        status: Option<Status>,
    ) {
        self.status = status;
        // A cancel can be queued while the connect request is still in flight.
        // Only the last queued action may release its UI state or set a notice.
        if self.pending == pending {
            self.pending = None;
            self.busy = false;
            self.notice = result.err().map(|e| format!("{e:#}"));
        }
        self.bump();
    }
}

fn strip_log_timestamp(line: &str) -> &str {
    if line.starts_with('[')
        && let Some((_, rest)) = line.split_once("] ")
    {
        rest
    } else {
        line
    }
}

type Work = Box<dyn FnOnce() -> Result<()> + Send>;
enum Command {
    Action { pending: Option<Phase>, work: Work },
    Prepare,
    Quit(Option<Work>),
}
pub(super) struct Controller {
    pub live: Arc<Mutex<Live>>,
    commands: Sender<Command>,
    cancel_connecting: Arc<AtomicBool>,
}

const POLL: Duration = Duration::from_millis(750);
const FAST_POLL: Duration = Duration::from_millis(80);
const RETRY: Duration = Duration::from_millis(250);
const WAIT_ATTEMPTS: usize = 120;
const SERVICE_GRACE: Duration = Duration::from_secs(2);
const SERVICE_START_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Default)]
struct ServiceSetup {
    installed_version: Option<String>,
    repair: bool,
}

impl ServiceSetup {
    fn for_launch(repair: bool) -> Result<Self> {
        #[cfg(target_os = "macos")]
        {
            let installed_version = match service::installed_macos_version() {
                Ok(version) => version,
                // Only an explicit retry may repair an unreadable installation.
                Err(_) if repair => None,
                Err(error) => return Err(error),
            };
            Ok(Self {
                installed_version,
                repair,
            })
        }
        #[cfg(target_os = "windows")]
        {
            let installed_version = match service::installed_windows_version() {
                Ok(version) => version,
                Err(_) if repair => None,
                Err(error) => return Err(error),
            };
            Ok(Self {
                installed_version,
                repair,
            })
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            let _ = repair;
            Ok(Self::default())
        }
    }
}

fn inactive(status: &Status) -> bool {
    matches!(status.phase, Phase::Disconnected | Phase::Failed)
}

// Keep polling and mutations on one worker: an older status response must never
// overwrite the result of a newer connect/disconnect request.
impl Controller {
    pub(super) fn new() -> Self {
        Self::configured(true)
    }
    pub(super) fn for_tailscale() -> Self {
        Self::configured(false)
    }
    fn configured(native: bool) -> Self {
        let live = Arc::new(Mutex::new(if native {
            Live::default()
        } else {
            Live {
                readiness: Readiness::Ready,
                status: Some(Status::default()),
                ..Default::default()
            }
        }));
        let (commands, receiver) = mpsc::channel();
        let cancel_connecting = Arc::new(AtomicBool::new(false));
        let state = live.clone();
        std::thread::spawn(move || {
            if native {
                prepare(&state, false);
            }
            loop {
                let interval = if native
                    && state.lock().is_ok_and(|live| {
                        matches!(live.phase(), Some(Phase::Connecting | Phase::Stopping))
                    }) {
                    FAST_POLL
                } else {
                    POLL
                };
                match receiver.recv_timeout(interval) {
                    Ok(Command::Action { pending, work }) => {
                        let result = work();
                        let status = if native {
                            service::request(Request::Poll).ok()
                        } else {
                            Some(Status::default())
                        };
                        if let Ok(mut live) = state.lock() {
                            live.finish_action(pending, result, status);
                        }
                    }
                    Ok(Command::Prepare) => {
                        if native {
                            prepare(&state, true);
                        }
                    }
                    Ok(Command::Quit(install)) => {
                        let updating = install.is_some();
                        let result = if native {
                            finish_exit(
                                &mut service::request,
                                &mut || std::thread::sleep(RETRY),
                                install,
                                service::installed(),
                            )
                        } else {
                            install.map_or(Ok(()), |work| work())
                        };
                        if let Ok(mut live) = state.lock() {
                            live.quit_ready = result.is_ok();
                            live.quitting = result.is_ok();
                            live.notice = result.err().map(|e| {
                                format!(
                                    "{}：{e:#}",
                                    if updating {
                                        "更新安装失败"
                                    } else {
                                        "退出失败"
                                    }
                                )
                            });
                            live.bump();
                        }
                        if state.lock().is_ok_and(|s| s.quit_ready) {
                            break;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) if !native => {}
                    Err(RecvTimeoutError::Timeout) => {
                        let status = service::request(Request::Poll);
                        if let Ok(mut live) = state.lock() {
                            // Polling may recover readiness, but must never
                            // launch an installer or repeat an elevation prompt.
                            live.observe_status(status);
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        });
        Self {
            live,
            commands,
            cancel_connecting,
        }
    }

    pub(super) fn action(&self, work: impl FnOnce() -> Result<()> + Send + 'static) -> bool {
        self.submit(None, work)
    }
    #[cfg(test)]
    pub(super) fn connect(&self, work: impl FnOnce() -> Result<()> + Send + 'static) -> bool {
        self.connect_cancellable(move |_| work())
    }
    pub(super) fn connect_cancellable(
        &self,
        work: impl FnOnce(Arc<AtomicBool>) -> Result<()> + Send + 'static,
    ) -> bool {
        self.cancel_connecting.store(false, Ordering::Release);
        let cancelled = self.cancel_connecting.clone();
        self.submit(Some(Phase::Connecting), move || work(cancelled))
    }
    fn submit(
        &self,
        pending: Option<Phase>,
        work: impl FnOnce() -> Result<()> + Send + 'static,
    ) -> bool {
        let Ok(mut live) = self.live.lock() else {
            return false;
        };
        let queue_cancel =
            pending == Some(Phase::Stopping) && live.phase() == Some(Phase::Connecting);
        if (live.busy && !queue_cancel)
            || live.quitting
            || (pending == Some(Phase::Connecting) && !live.can_connect())
            || (pending == Some(Phase::Stopping) && !live.can_disconnect())
        {
            return false;
        }
        live.busy = true;
        live.pending = pending;
        live.notice = None;
        live.bump();
        if self
            .commands
            .send(Command::Action {
                pending,
                work: Box::new(work),
            })
            .is_err()
        {
            live.busy = false;
            live.pending = None;
            live.notice = Some("后台任务已停止，请重新打开应用".into());
            live.bump();
            return false;
        }
        true
    }
    pub(super) fn disconnect(&self) {
        self.cancel_connecting.store(true, Ordering::Release);
        self.submit(Some(Phase::Stopping), || {
            service::request(Request::Disconnect)?;
            Ok(())
        });
    }
    pub(super) fn submit_challenge(&self, id: u64, code: Zeroizing<String>) -> bool {
        self.action(move || {
            service::request(Request::SubmitChallenge {
                id,
                code: code.to_string(),
            })?;
            Ok(())
        })
    }
    pub(super) fn refresh_challenge(&self, id: u64) -> bool {
        self.action(move || {
            service::request(Request::RefreshChallenge { id })?;
            Ok(())
        })
    }
    pub(super) fn retry(&self) {
        if let Ok(mut live) = self.live.lock()
            && live.readiness == Readiness::Failed
            && !live.busy
            && !live.quitting
        {
            live.readiness = Readiness::Preparing;
            live.notice = None;
            live.bump();
            let _ = self.commands.send(Command::Prepare);
        }
    }
    pub(super) fn quit(&self) {
        self.request_quit(None);
    }
    pub(super) fn quit_with_install(
        &self,
        install: impl FnOnce() -> Result<()> + Send + 'static,
    ) -> bool {
        self.request_quit(Some(Box::new(install)))
    }
    fn request_quit(&self, install: Option<Work>) -> bool {
        if let Ok(mut live) = self.live.lock()
            && !live.quitting
        {
            live.quitting = true;
            live.bump();
            if self.commands.send(Command::Quit(install)).is_ok() {
                return true;
            }
            live.quitting = false;
            live.notice = Some("后台任务已停止，请重新打开应用".into());
            live.bump();
        }
        false
    }
}
fn current_version(status: &Status) -> bool {
    status.version == env!("CARGO_PKG_VERSION")
}
fn finish_exit(
    request: &mut impl FnMut(Request) -> Result<Status>,
    sleep: &mut impl FnMut(),
    install: Option<Work>,
    installed: bool,
) -> Result<()> {
    match request(Request::Status) {
        Ok(status) if !inactive(&status) => disconnect_and_wait(request, sleep)?,
        Err(error) if install.is_some() && installed => {
            return Err(error).context("无法确认 VPN 已断开，暂不安装更新");
        }
        _ => {}
    }
    install.map_or(Ok(()), |work| work())
}
fn prepare(live: &Arc<Mutex<Live>>, repair: bool) {
    if let Ok(mut state) = live.lock() {
        state.readiness = Readiness::Preparing;
        state.status = None;
        state.notice = None;
        state.bump();
    }
    let result = ServiceSetup::for_launch(repair).and_then(|setup| {
        ensure_service(
            &mut |request| match request {
                Request::Status => service::request_with_timeout(request, PROBE_TIMEOUT),
                _ => service::request(request),
            },
            install_service,
            &mut || std::thread::sleep(RETRY),
            |readiness| {
                if let Ok(mut state) = live.lock() {
                    state.readiness = readiness;
                    state.bump();
                }
            },
            setup,
        )
    });
    if let Ok(mut state) = live.lock() {
        match result {
            Ok(status) => {
                state.status = Some(status);
                state.readiness = Readiness::Ready;
            }
            Err(error) => {
                state.status = None;
                state.readiness = Readiness::Failed;
                state.notice = Some(format!("连接环境准备失败：{error:#}"));
            }
        }
        state.bump();
    }
}
fn disconnect_and_wait(
    request: &mut impl FnMut(Request) -> Result<Status>,
    sleep: &mut impl FnMut(),
) -> Result<()> {
    let mut status = request(Request::Disconnect)?;
    for _ in 0..WAIT_ATTEMPTS {
        if inactive(&status) {
            return Ok(());
        }
        sleep();
        status = request(Request::Status).context("无法确认旧连接已断开")?;
    }
    bail!("旧连接尚未完全断开，请稍后重试");
}
fn ensure_service(
    request: &mut impl FnMut(Request) -> Result<Status>,
    install: impl FnOnce() -> Result<()>,
    sleep: &mut impl FnMut(),
    progress: impl Fn(Readiness),
    setup: ServiceSetup,
) -> Result<Status> {
    ensure_service_with_clock(request, install, sleep, progress, Instant::now, setup)
}
fn ensure_service_with_clock(
    request: &mut impl FnMut(Request) -> Result<Status>,
    install: impl FnOnce() -> Result<()>,
    sleep: &mut impl FnMut(),
    progress: impl Fn(Readiness),
    now: impl Fn() -> Instant,
    setup: ServiceSetup,
) -> Result<Status> {
    // Installed macOS helpers recover through launchd without elevation. Allow
    // its boot/restart backoff instead of treating a brief outage as a reinstall.
    let installed = setup.installed_version.is_some();
    let grace_deadline = now()
        + if installed {
            SERVICE_START_TIMEOUT
        } else {
            SERVICE_GRACE
        };
    let mut status = request(Request::Status);
    for _ in 0..if installed { WAIT_ATTEMPTS } else { 8 } {
        if status.is_ok() || now() >= grace_deadline {
            break;
        }
        sleep();
        status = request(Request::Status);
    }
    if let Ok(status) = status {
        if current_version(&status) {
            return Ok(status);
        }
        if semver::Version::parse(&status.version)?
            > semver::Version::parse(env!("CARGO_PKG_VERSION"))?
        {
            bail!("后台已由较新版本管理，请打开最新版应用");
        }
        progress(Readiness::Updating);
        if !inactive(&status) {
            disconnect_and_wait(request, sleep)?;
        }
    } else if let Some(version) = setup.installed_version {
        if semver::Version::parse(&version)? > semver::Version::parse(env!("CARGO_PKG_VERSION"))? {
            bail!("后台已由较新版本管理，请打开最新版应用");
        }
        if version == env!("CARGO_PKG_VERSION") && !setup.repair {
            return status.context(
                "已安装的后台服务暂不可用；请检查系统设置是否允许后台运行，或点击重试修复",
            );
        }
        progress(Readiness::Updating);
    }
    install()?;
    let startup_deadline = now() + SERVICE_START_TIMEOUT;
    let mut last_error = anyhow::anyhow!("后台未返回状态");
    for _ in 0..WAIT_ATTEMPTS {
        match request(Request::Status) {
            Ok(status) if current_version(&status) => return Ok(status),
            Ok(status) => {
                last_error = anyhow::anyhow!("后台版本不匹配：{}", status.version);
            }
            Err(error) => last_error = error,
        }
        // Count wall time, including IPC, rather than adding a full timeout to
        // every retry. An unresponsive broker used to keep this UI busy for minutes.
        if now() >= startup_deadline {
            break;
        }
        sleep();
    }
    Err(last_error).context("后台启动超时，请重试；若问题持续，请重新打开应用")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_detail_extracts_last_actionable_log_line_and_strips_timestamp() {
        let mut live = Live {
            readiness: Readiness::Ready,
            status: Some(Status {
                phase: Phase::Failed,
                logs: std::collections::VecDeque::from([
                    "[2026-12-16 21:00:01] Error: 用户名或密码错误（错误码 20004）".into(),
                    "[2026-12-16 21:00:01] 自动重连已停止，请查看失败原因后手动连接。".into(),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            live.last_failure_detail().as_deref(),
            Some("用户名或密码错误（错误码 20004）")
        );
        let initial_rev = live.revision;
        live.observe_status(Ok(live.status.clone().unwrap()));
        assert_eq!(live.revision, initial_rev);

        let expired = Live {
            readiness: Readiness::Ready,
            status: Some(Status {
                phase: Phase::Failed,
                password_policy: Some(ec_compat::password::PasswordPolicy {
                    mask: 2,
                    min_length: 6,
                    remaining_days: Some(0),
                }),
                logs: std::collections::VecDeque::from([
                    "[2026-12-20 19:40:00] Error: VPN 密码已过期，请修改密码；请运行 easy-connect change-password。PASSWORD_POLICY:{\"mask\":2,\"min_length\":6,\"remaining_days\":0}".into(),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            expired.last_failure_detail().as_deref(),
            Some("VPN 密码已过期，请修改密码")
        );
        assert!(expired.forced_password_policy().is_some());
    }

    #[test]
    fn waiting_challenge_keeps_cancel_available_without_spinning() {
        let live = Live {
            readiness: Readiness::Ready,
            status: Some(Status {
                phase: Phase::Connecting,
                auth_challenge: Some(crate::service::AuthChallengeInfo {
                    id: 1,
                    kind: ec_compat::auth::AuthChallengeKind::GraphicCaptcha,
                    prompt: None,
                    error: None,
                    can_refresh: true,
                    cooldown_seconds: None,
                    image_base64: None,
                    image_format: None,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(live.waiting_challenge());
        assert!(!live.loading());
        assert!(live.can_disconnect());
        assert!(!live.can_connect());
    }

    #[test]
    fn background_reconnect_exposes_a_cancel_action_while_waiting() {
        let mut live = Live {
            readiness: Readiness::Ready,
            status: Some(Status {
                phase: Phase::Connecting,
                reconnect_attempt: 3,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(live.reconnecting());
        assert_eq!(live.connect_label(), "取消重连");
        assert!(live.can_disconnect());
        assert!(!live.can_connect());
        live.pending = Some(Phase::Stopping);
        assert!(!live.reconnecting());
        assert_eq!(live.connect_label(), "正在断开…");
    }
    #[test]
    fn client_mode_runs_actions_and_exits_without_preparing_native_service() {
        let controller = Controller::for_tailscale();
        assert_eq!(controller.live.lock().unwrap().readiness, Readiness::Ready);
        let (sent, received) = std::sync::mpsc::channel();
        assert!(controller.action(move || {
            sent.send(()).unwrap();
            Ok(())
        }));
        received.recv_timeout(Duration::from_secs(1)).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while controller.live.lock().unwrap().busy && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        controller.quit();
        while !controller.live.lock().unwrap().quit_ready && std::time::Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(controller.live.lock().unwrap().quit_ready);
    }
    #[test]
    fn update_installer_waits_for_disconnect_and_aborts_on_cleanup_failure() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let launched = Arc::new(AtomicBool::new(false));
        let marker = launched.clone();
        let mut calls = 0;
        finish_exit(
            &mut |_| {
                calls += 1;
                assert!(!launched.load(Ordering::Relaxed));
                Ok(status(
                    if calls < 3 {
                        Phase::Stopping
                    } else {
                        Phase::Disconnected
                    },
                    env!("CARGO_PKG_VERSION"),
                ))
            },
            &mut || {},
            Some(Box::new(move || {
                marker.store(true, Ordering::Relaxed);
                Ok(())
            })),
            true,
        )
        .unwrap();
        assert_eq!(calls, 3);
        assert!(launched.load(Ordering::Relaxed));
        assert!(
            finish_exit(
                &mut |_| Ok(status(Phase::Stopping, env!("CARGO_PKG_VERSION"))),
                &mut || {},
                Some(Box::new(|| panic!("installer ran before cleanup"))),
                true
            )
            .is_err()
        );
        assert!(
            finish_exit(
                &mut |_| bail!("offline"),
                &mut || {},
                Some(Box::new(|| panic!("installer ran without status"))),
                true
            )
            .is_err()
        );
    }
    fn status(phase: Phase, version: &str) -> Status {
        Status {
            phase,
            version: version.into(),
            ..Default::default()
        }
    }
    #[test]
    fn polling_outages_never_restart_preparation() {
        let mut live = Live {
            readiness: Readiness::Ready,
            status: Some(Status::default()),
            ..Default::default()
        };
        for _ in 0..3 {
            live.observe_status(Err(anyhow::anyhow!("broken pipe")));
            assert_eq!(live.readiness, Readiness::Failed);
            assert!(!live.can_connect());
            assert!(!live.loading());
            assert!(live.notice.as_ref().unwrap().contains("broken pipe"));
            live.observe_status(Err(anyhow::anyhow!("offline")));
            assert_eq!(live.readiness, Readiness::Failed);
            assert!(live.notice.as_ref().unwrap().contains("broken pipe"));
            live.observe_status(Ok(Status::default()));
            assert_eq!(live.readiness, Readiness::Ready);
            assert!(live.can_connect());
            assert!(live.notice.is_none());
        }
    }
    #[test]
    fn polling_version_change_requires_manual_retry() {
        let mut live = Live {
            readiness: Readiness::Ready,
            ..Default::default()
        };
        live.observe_status(Ok(status(Phase::Disconnected, "0.0.1")));
        assert_eq!(live.readiness, Readiness::Failed);
        assert!(live.notice.as_ref().unwrap().contains("0.0.1"));
        assert!(!live.can_connect());
    }
    #[test]
    fn polling_preserves_authorization_failure_until_manual_retry() {
        let (commands, receiver) = mpsc::channel();
        let controller = Controller {
            live: Arc::new(Mutex::new(Live {
                readiness: Readiness::Failed,
                notice: Some("管理员授权被取消".into()),
                ..Default::default()
            })),
            commands,
            cancel_connecting: Arc::new(AtomicBool::new(false)),
        };
        {
            let mut live = controller.live.lock().unwrap();
            live.observe_status(Err(anyhow::anyhow!("offline")));
            assert_eq!(live.readiness, Readiness::Failed);
            assert_eq!(live.notice.as_deref(), Some("管理员授权被取消"));
            assert!(receiver.try_recv().is_err());
        }
        controller.retry();
        controller.retry();
        assert!(matches!(receiver.try_recv(), Ok(Command::Prepare)));
        assert!(receiver.try_recv().is_err());
        assert_eq!(
            controller.live.lock().unwrap().readiness,
            Readiness::Preparing
        );
    }
    #[test]
    fn startup_timeout_retains_the_broker_error_and_installs_only_once() {
        use std::cell::Cell;
        let installs = Cell::new(0);
        let error = ensure_service(
            &mut |_| Err(anyhow::anyhow!("broken pipe").context("status handshake failed")),
            || {
                installs.set(installs.get() + 1);
                Ok(())
            },
            &mut || {},
            |_| {},
            ServiceSetup::default(),
        )
        .unwrap_err();
        assert_eq!(installs.get(), 1);
        let message = format!("{error:#}");
        assert!(message.contains("后台启动超时"));
        assert!(message.contains("status handshake failed"));
        assert!(message.contains("broken pipe"));
    }
    #[test]
    fn connection_controls_follow_worker_phase_after_request_finishes() {
        let mut live = Live {
            readiness: Readiness::Ready,
            status: Some(Status::default()),
            ..Default::default()
        };
        assert!(live.can_connect());
        live.pending = Some(Phase::Connecting);
        live.busy = true;
        assert!(live.loading());
        assert!(!live.can_connect());
        assert!(live.can_disconnect());
        assert_eq!(live.connect_label(), "取消连接");
        live.pending = None;
        live.busy = false;
        for phase in [Phase::Connecting, Phase::Connected, Phase::Stopping] {
            live.status.as_mut().unwrap().phase = phase;
            assert!(!live.can_connect());
            assert_eq!(live.loading(), phase != Phase::Connected);
            assert_eq!(live.can_disconnect(), phase != Phase::Stopping);
        }
        live.status.as_mut().unwrap().phase = Phase::Failed;
        assert!(live.can_connect());
        live.readiness = Readiness::Preparing;
        assert!(!live.can_connect());
        live.readiness = Readiness::Ready;
        live.status = None;
        assert!(!live.can_connect());
    }
    #[test]
    fn repeated_connect_commands_are_rejected_before_worker_acknowledges() {
        let (commands, receiver) = mpsc::channel();
        let controller = Controller {
            live: Arc::new(Mutex::new(Live {
                readiness: Readiness::Ready,
                status: Some(Status::default()),
                ..Default::default()
            })),
            commands,
            cancel_connecting: Arc::new(AtomicBool::new(false)),
        };
        assert!(controller.connect(|| Ok(())));
        assert!(!controller.connect(|| panic!("duplicate connection")));
        assert_eq!(
            controller.live.lock().unwrap().phase(),
            Some(Phase::Connecting)
        );
        assert!(matches!(receiver.try_recv(), Ok(Command::Action { .. })));
        assert!(receiver.try_recv().is_err());
        let mut live = controller.live.lock().unwrap();
        live.pending = None;
        live.busy = false;
        live.status.as_mut().unwrap().phase = Phase::Connected;
        drop(live);
        assert!(!controller.connect(|| panic!("already connected")));
    }
    #[test]
    fn cancel_queues_while_connect_is_pending_and_survives_its_completion() {
        let (commands, receiver) = mpsc::channel();
        let controller = Controller {
            live: Arc::new(Mutex::new(Live {
                readiness: Readiness::Ready,
                status: Some(Status::default()),
                ..Default::default()
            })),
            commands,
            cancel_connecting: Arc::new(AtomicBool::new(false)),
        };
        assert!(controller.connect(|| Ok(())));
        controller.disconnect();
        assert!(controller.cancel_connecting.load(Ordering::Acquire));
        controller.disconnect();
        assert!(matches!(
            receiver.try_recv(),
            Ok(Command::Action {
                pending: Some(Phase::Connecting),
                ..
            })
        ));
        assert!(matches!(
            receiver.try_recv(),
            Ok(Command::Action {
                pending: Some(Phase::Stopping),
                ..
            })
        ));
        assert!(receiver.try_recv().is_err());
        let mut live = controller.live.lock().unwrap();
        live.finish_action(
            Some(Phase::Connecting),
            Err(anyhow::anyhow!("connection cancelled")),
            Some(status(Phase::Connecting, env!("CARGO_PKG_VERSION"))),
        );
        assert_eq!(live.phase(), Some(Phase::Stopping));
        assert!(live.busy);
        assert!(!live.can_connect());
        assert!(!live.can_disconnect());
        assert!(live.notice.is_none());
        live.finish_action(Some(Phase::Stopping), Ok(()), Some(Status::default()));
        assert_eq!(live.phase(), Some(Phase::Disconnected));
        assert!(!live.busy);
        assert!(live.can_connect());
    }
    #[test]
    fn installer_success_is_not_readiness_until_matching_service_responds() {
        use std::cell::Cell;
        let installed = Cell::new(false);
        assert!(
            ensure_service(
                &mut |_| Ok(status(Phase::Disconnected, "0.0.1")),
                || {
                    installed.set(true);
                    Ok(())
                },
                &mut || {},
                |_| {},
                ServiceSetup::default(),
            )
            .is_err()
        );
        assert!(installed.get());
    }
    #[test]
    fn compatible_service_keeps_existing_connection() {
        let ready = status(Phase::Connected, env!("CARGO_PKG_VERSION"));
        let result = ensure_service(
            &mut |_| Ok(ready.clone()),
            || panic!("must not reinstall"),
            &mut || panic!("a ready service must not wait"),
            |_| {},
            ServiceSetup::default(),
        )
        .unwrap();
        assert_eq!(result.phase, Phase::Connected);
    }
    #[test]
    fn slow_probes_consume_the_grace_and_startup_budgets() {
        use std::cell::Cell;
        let start = Instant::now();
        let elapsed = Cell::new(Duration::ZERO);
        let calls = Cell::new(0);
        let mut sleeps = 0;
        let mut installs = 0;
        let error = ensure_service_with_clock(
            &mut |_| {
                calls.set(calls.get() + 1);
                elapsed.set(elapsed.get() + Duration::from_secs(10));
                bail!("unresponsive broker")
            },
            || {
                installs += 1;
                Ok(())
            },
            &mut || sleeps += 1,
            |_| {},
            || start + elapsed.get(),
            ServiceSetup::default(),
        )
        .unwrap_err();
        // One initial probe exhausts the grace period, then three probes use
        // the 30-second startup budget. Never run all 129 status requests.
        assert_eq!(calls.get(), 4);
        assert_eq!(installs, 1);
        assert_eq!(sleeps, 2);
        assert!(format!("{error:#}").contains("unresponsive broker"));
    }
    #[test]
    fn service_recovering_during_grace_does_not_require_authorization() {
        let mut calls = 0;
        let mut sleeps = 0;
        let result = ensure_service(
            &mut |_| {
                calls += 1;
                if calls < 3 {
                    bail!("starting")
                }
                Ok(Status::default())
            },
            || panic!("recovering service must not reinstall"),
            &mut || sleeps += 1,
            |_| {},
            ServiceSetup::default(),
        )
        .unwrap();
        assert!(current_version(&result));
        assert_eq!(calls, 3);
        assert_eq!(sleeps, 2);
    }
    #[test]
    fn upgrade_waits_for_disconnect_before_installing_and_for_new_service() {
        use std::cell::Cell;
        let calls = Cell::new(0);
        let installed = Cell::new(false);
        let progress = Cell::new(Readiness::Preparing);
        let result = ensure_service(
            &mut |request| {
                let n = calls.get();
                calls.set(n + 1);
                match n {
                    0 => Ok(status(Phase::Connected, "0.0.1")),
                    1 => {
                        assert!(matches!(request, Request::Disconnect));
                        Ok(status(Phase::Stopping, "0.0.1"))
                    }
                    2 => {
                        assert!(!installed.get());
                        Ok(status(Phase::Stopping, "0.0.1"))
                    }
                    3 => {
                        assert!(!installed.get());
                        Ok(status(Phase::Disconnected, "0.0.1"))
                    }
                    4 => {
                        assert!(installed.get());
                        bail!("restarting")
                    }
                    5 => Ok(Status::default()),
                    _ => panic!("unexpected request"),
                }
            },
            || {
                assert_eq!(calls.get(), 4);
                installed.set(true);
                Ok(())
            },
            &mut || {},
            |s| progress.set(s),
            ServiceSetup::default(),
        )
        .unwrap();
        assert!(current_version(&result));
        assert_eq!(progress.get(), Readiness::Updating);
    }
    #[test]
    fn unavailable_service_is_installed_and_authorization_failure_is_returned() {
        use std::cell::Cell;
        let installed = Cell::new(false);
        let result = ensure_service(
            &mut |_| {
                if installed.get() {
                    Ok(Status::default())
                } else {
                    bail!("offline")
                }
            },
            || {
                installed.set(true);
                Ok(())
            },
            &mut || {},
            |_| {},
            ServiceSetup::default(),
        )
        .unwrap();
        assert!(current_version(&result));
        let error = ensure_service(
            &mut |_| bail!("offline"),
            || bail!("授权取消"),
            &mut || {},
            |_| {},
            ServiceSetup::default(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("授权取消"));
    }
    #[test]
    fn stalled_disconnect_never_replaces_service() {
        assert!(
            ensure_service(
                &mut |_| Ok(status(Phase::Stopping, "0.0.1")),
                || panic!("must not replace active worker"),
                &mut || {},
                |_| {},
                ServiceSetup::default(),
            )
            .is_err()
        );
    }
    #[test]
    fn old_app_never_downgrades_newer_service() {
        assert!(
            ensure_service(
                &mut |_| Ok(status(Phase::Connected, "99.0.0")),
                || panic!("must not downgrade"),
                &mut || {},
                |_| {},
                ServiceSetup::default(),
            )
            .is_err()
        );
    }

    #[test]
    fn installed_service_can_recover_after_the_old_two_second_grace_without_elevation() {
        use std::cell::Cell;
        let start = Instant::now();
        let elapsed = Cell::new(Duration::ZERO);
        let result = ensure_service_with_clock(
            &mut |_| {
                if elapsed.get() < Duration::from_secs(10) {
                    bail!("launchd is restarting the helper");
                }
                Ok(Status::default())
            },
            || panic!("an installed helper must recover without authorization"),
            &mut || elapsed.set(elapsed.get() + RETRY),
            |_| {},
            || start + elapsed.get(),
            ServiceSetup {
                installed_version: Some(env!("CARGO_PKG_VERSION").into()),
                repair: false,
            },
        )
        .unwrap();
        assert!(current_version(&result));
        assert_eq!(elapsed.get(), Duration::from_secs(10));
    }

    #[test]
    fn unavailable_current_service_never_reauthorizes_on_repeated_launches() {
        use std::cell::Cell;
        for _ in 0..3 {
            let start = Instant::now();
            let elapsed = Cell::new(Duration::ZERO);
            let error = ensure_service_with_clock(
                &mut |_| {
                    elapsed.set(elapsed.get() + PROBE_TIMEOUT);
                    bail!("service socket unavailable");
                },
                || panic!("launching an installed app must not request authorization again"),
                &mut || elapsed.set(elapsed.get() + RETRY),
                |_| {},
                || start + elapsed.get(),
                ServiceSetup {
                    installed_version: Some(env!("CARGO_PKG_VERSION").into()),
                    repair: false,
                },
            )
            .unwrap_err();
            let message = format!("{error:#}");
            assert!(message.contains("点击重试修复"));
            assert!(message.contains("service socket unavailable"));
            assert!(elapsed.get() >= SERVICE_START_TIMEOUT);
            assert!(elapsed.get() < SERVICE_START_TIMEOUT + RETRY + PROBE_TIMEOUT);
        }
    }

    #[test]
    fn explicit_retry_can_repair_an_unavailable_current_service_once() {
        use std::cell::Cell;
        let installs = Cell::new(0);
        let result = ensure_service(
            &mut |_| {
                if installs.get() == 0 {
                    bail!("service disabled");
                }
                Ok(Status::default())
            },
            || {
                installs.set(installs.get() + 1);
                Ok(())
            },
            &mut || {},
            |_| {},
            ServiceSetup {
                installed_version: Some(env!("CARGO_PKG_VERSION").into()),
                repair: true,
            },
        )
        .unwrap();
        assert!(current_version(&result));
        assert_eq!(installs.get(), 1);
    }

    #[test]
    fn offline_helper_version_allows_an_upgrade_but_never_a_downgrade() {
        use std::cell::Cell;
        for version in ["0.0.1", "99.0.0"] {
            let installs = Cell::new(0);
            let result = ensure_service(
                &mut |_| {
                    if installs.get() == 0 {
                        bail!("offline");
                    }
                    Ok(Status::default())
                },
                || {
                    installs.set(installs.get() + 1);
                    Ok(())
                },
                &mut || {},
                |_| {},
                ServiceSetup {
                    installed_version: Some(version.into()),
                    repair: false,
                },
            );
            if version == "0.0.1" {
                assert!(current_version(&result.unwrap()));
                assert_eq!(installs.get(), 1);
            } else {
                assert!(result.unwrap_err().to_string().contains("较新版本"));
                assert_eq!(installs.get(), 0);
            }
        }
    }
}
