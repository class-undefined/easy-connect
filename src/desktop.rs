//! GPUI desktop shell. Secrets remain in the OS vault and privileged broker input.
use crate::service::{self, AuthChallengeInfo, Phase, Request, Status};
use anyhow::{Context as _, Result, bail};
use ec_compat::auth::{AuthChallengeKind, CaptchaImageFormat, decode_base64};
use gpui::{
    AnyWindowHandle, Application, Bounds, ClipboardItem, Context, Div, Entity, FontWeight, Image,
    ImageFormat, IntoElement, ObjectFit, Render, Stateful, Subscription, Task, TitlebarOptions,
    Window, WindowBounds, WindowOptions, div, img, prelude::*, px, rgb, size,
};
use gpui_component::{
    Disableable, Root, Sizable, Theme, ThemeMode,
    button::{Button, ButtonVariants},
    input::{Input, InputEvent, InputState},
    text::{TextView, TextViewStyle},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tray_icon::{
    TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuItem},
};
use zeroize::Zeroizing;

mod certificates;
mod controller;
mod password;
mod resources;
mod tailscale;
mod updates;
use controller::{Controller, Live, Readiness};
use updates::UpdateState;
const AUTHOR: &str = "野漫横江";
gpui::actions!(
    easy_connect,
    [
        ShowMain,
        HideMain,
        ConnectVpn,
        DisconnectVpn,
        ShowLogs,
        ShowAbout,
        ShowPassword,
        CheckUpdates,
        QuitApp
    ]
);

#[derive(Clone, Copy)]
enum MenuCommand {
    Show,
    Hide,
    Connect,
    Disconnect,
    Logs,
    About,
    Password,
    Updates,
    Quit,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Preferences {
    gateway: String,
    username: String,
    remember: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    cert_sha256: String,
    #[serde(default = "enabled")]
    auto_login: bool,
    #[serde(default = "enabled")]
    auto_update: bool,
    #[serde(default)]
    tailscale_client: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tailscale_router: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tailscale_routes_before: Option<bool>,
}
fn enabled() -> bool {
    true
}
impl Default for Preferences {
    fn default() -> Self {
        Self {
            gateway: String::new(),
            username: String::new(),
            remember: true,
            cert_sha256: String::new(),
            auto_login: true,
            auto_update: true,
            tailscale_client: false,
            tailscale_router: String::new(),
            tailscale_routes_before: None,
        }
    }
}
fn preferences_path() -> Result<PathBuf> {
    Ok(dirs::config_dir()
        .context("configuration directory unavailable")?
        .join("easy-connect")
        .join("desktop.json"))
}
fn vault(preferences: &Preferences) -> Result<keyring::Entry> {
    let key = hex::encode(Sha256::digest(format!(
        "{}\0{}",
        preferences.gateway.trim_end_matches('/'),
        preferences.username
    )));
    Ok(keyring::Entry::new("com.easy-connect.desktop", &key)?)
}
fn save(preferences: &Preferences, password: &str) -> Result<()> {
    if preferences.remember {
        if !preferences.username.trim().is_empty() && !password.is_empty() {
            vault(preferences)?.set_password(password)?;
        }
    } else {
        match vault(preferences)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let path = preferences_path()?;
    std::fs::create_dir_all(path.parent().context("missing configuration directory")?)?;
    let temp = path.with_extension("tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut file = options.open(&temp)?;
    let mut stored = preferences.clone();
    if stored.cert_sha256.is_empty()
        && let Ok(bytes) = std::fs::read(&path)
        && let Ok(previous) = serde_json::from_slice::<Preferences>(&bytes)
        && let (Ok(current), Ok(old)) = (
            url::Url::parse(&stored.gateway),
            url::Url::parse(&previous.gateway),
        )
        && current.origin() == old.origin()
    {
        stored.cert_sha256 = previous.cert_sha256;
    }
    file.write_all(&serde_json::to_vec_pretty(&stored)?)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(temp, path)?;
    Ok(())
}
fn cli_path() -> Result<PathBuf> {
    let path = std::env::current_exe()?.with_file_name(if cfg!(windows) {
        "easy-connect.exe"
    } else {
        "easy-connect"
    });
    if !path.is_file() {
        bail!("the CLI executable is missing beside the desktop app");
    }
    Ok(path)
}

#[cfg(target_os = "windows")]
fn show_window(window: &Window, visible: bool) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    if let Ok(handle) = HasWindowHandle::window_handle(window)
        && let RawWindowHandle::Win32(handle) = handle.as_raw()
    {
        // SAFETY: the native handle belongs to this retained GPUI window.
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::ShowWindow(
                handle.hwnd.get() as _,
                if visible { 9 } else { 0 },
            );
        }
    }
}
fn hide_to_tray(_window: &Window, _cx: &gpui::App) {
    #[cfg(target_os = "macos")]
    _cx.hide();
    #[cfg(target_os = "windows")]
    show_window(_window, false);
}
fn install_service() -> Result<()> {
    let binary = cli_path()?;
    let owner = service::current_owner()?;
    #[cfg(target_os = "macos")]
    {
        let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        let command = format!(
            "{} install-service --owner {}",
            quote(&binary.to_string_lossy()),
            quote(&owner)
        );
        let script = format!(
            "do shell script {} with administrator privileges",
            serde_json::to_string(&command)?
        );
        let output = Command::new("/usr/bin/osascript")
            .args(["-e", &script])
            .output()?;
        if !output.status.success() {
            bail!(
                "安装失败或管理员授权被取消：{}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<_>>();
        let operation = wide(std::ffi::OsStr::new("runas"));
        let file = wide(binary.as_os_str());
        let arguments = wide(std::ffi::OsStr::new(&format!(
            "install-service --owner {owner}"
        )));
        use windows_sys::Win32::{
            Foundation::{CloseHandle, WAIT_OBJECT_0},
            System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
            UI::Shell::{
                SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
            },
        };
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: operation.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: arguments.as_ptr(),
            nShow: 0,
            ..Default::default()
        };
        // SAFETY: all UTF-16 buffers live for this call, and cbSize matches info.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            return Err(std::io::Error::last_os_error())
                .context("安装程序未启动或管理员授权被取消");
        }
        if info.hProcess.is_null() {
            bail!("无法确认后台安装程序的运行状态");
        }
        let mut code = 0;
        // SAFETY: ShellExecuteExW returned an owned process handle. Wait on the
        // controller thread, inspect its exit code, then close the handle once.
        let success = unsafe {
            let success = WaitForSingleObject(info.hProcess, INFINITE) == WAIT_OBJECT_0
                && GetExitCodeProcess(info.hProcess, &mut code) != 0;
            CloseHandle(info.hProcess);
            success
        };
        if !success || code != 0 {
            bail!("后台安装失败（退出码 {code}），请重试");
        }
    }
    Ok(())
}

enum TailOutcome {
    Mode {
        enabled: bool,
        before: Option<bool>,
        summary: Option<tailscale::Summary>,
    },
    Checked(tailscale::Summary),
}
struct Desktop {
    gateway: Entity<InputState>,
    username: Entity<InputState>,
    password: Entity<InputState>,
    password_visible: bool,
    challenge_input: Entity<InputState>,
    active_challenge_id: Option<u64>,
    challenge_image: Option<Arc<Image>>,
    challenge_error: Option<String>,
    copied_host: Option<(String, Instant)>,
    _subscriptions: Vec<Subscription>,
    remember: bool,
    auto_login: bool,
    auto_update: bool,
    advanced: bool,
    tailscale_client: bool,
    tailscale_router: Entity<InputState>,
    tailscale_routes_before: Option<bool>,
    tailscale_summary: Option<tailscale::Summary>,
    tailscale_outcome: Arc<Mutex<Option<TailOutcome>>>,
    startup_pending: bool,
    updates: Arc<Mutex<UpdateState>>,
    last_update: Instant,
    commands: Arc<Mutex<Vec<MenuCommand>>>,
    log_window: Option<AnyWindowHandle>,
    about_window: Option<AnyWindowHandle>,
    password_window: Option<AnyWindowHandle>,
    password_view: Option<gpui::WeakEntity<password::PasswordView>>,
    password_prompt_handled: bool,
    password_cleared_log_seq: Option<u64>,
    logs_item: MenuItem,
    about_item: MenuItem,
    updates_item: MenuItem,
    controller: Controller,
    last_phase: Option<Phase>,
    last_live_revision: u64,
    last_update_label: String,
    last_tray_state: Option<(bool, &'static str, bool)>,
    last_log_fingerprint: (u64, usize),
    tray: TrayIcon,
    show: MenuItem,
    disconnect: MenuItem,
    quit: MenuItem,
    poll: Option<Task<()>>,
}
fn tray_icon(connected: bool) -> Result<tray_icon::Icon> {
    let mut pixels = vec![0_u8; 18 * 18 * 4];
    for y in 2..16 {
        for x in 2..16 {
            if x == 2
                || x == 15
                || y == 2
                || y == 15
                || (y == 8 && x > 4 && x < 13)
                || (connected && y >= 11 && (6..=11).contains(&x))
            {
                let i = (y * 18 + x) * 4;
                pixels[i..i + 4].copy_from_slice(if cfg!(windows) {
                    if connected {
                        &[34, 211, 176, 255]
                    } else {
                        &[130, 152, 174, 255]
                    }
                } else {
                    &[20, 20, 20, 255]
                });
            }
        }
    }
    Ok(tray_icon::Icon::from_rgba(pixels, 18, 18)?)
}
impl Desktop {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Result<Self> {
        let preferences = preferences_path()
            .ok()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice::<Preferences>(&b).ok())
            .unwrap_or_default();
        // Probe the broker while the UI and OS credential store initialize.
        // Keychain access must not delay starting environment preparation.
        let controller = if preferences.tailscale_client {
            Controller::for_tailscale()
        } else {
            Controller::new()
        };
        let gateway =
            cx.new(|cx| InputState::new(window, cx).placeholder("https://vpn.example.com:443"));
        let username = cx.new(|cx| InputState::new(window, cx).placeholder("VPN 账号"));
        let password = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("VPN 密码")
                .masked(true)
        });
        let challenge_input = cx.new(|cx| InputState::new(window, cx).placeholder("请输入验证码"));
        let gateway_sub = cx.subscribe_in(
            &gateway,
            window,
            |view: &mut Self, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    view.try_submit_connect(window, cx);
                }
            },
        );
        let username_sub = cx.subscribe_in(
            &username,
            window,
            |view: &mut Self, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    view.try_submit_connect(window, cx);
                }
            },
        );
        let password_sub = cx.subscribe_in(
            &password,
            window,
            |view: &mut Self, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    view.try_submit_connect(window, cx);
                }
            },
        );
        let challenge_sub = cx.subscribe_in(
            &challenge_input,
            window,
            |view: &mut Self, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    view.submit_challenge(window, cx);
                }
            },
        );
        gateway.update(cx, |s, cx| {
            s.set_value(preferences.gateway.clone(), window, cx)
        });
        username.update(cx, |s, cx| {
            s.set_value(preferences.username.clone(), window, cx)
        });
        if preferences.remember
            && !preferences.tailscale_client
            && let Ok(entry) = vault(&preferences)
            && let Ok(secret) = entry.get_password()
        {
            let secret = Zeroizing::new(secret);
            password.update(cx, |s, cx| s.set_value(secret.to_string(), window, cx));
        }
        let tailscale_router = cx.new(|cx| {
            InputState::new(window, cx).placeholder("出口主机名或 Tailscale IP，留空自动检测")
        });
        tailscale_router.update(cx, |s, cx| {
            s.set_value(preferences.tailscale_router.clone(), window, cx)
        });
        let commands = Arc::new(Mutex::new(Vec::new()));
        install_menus(commands.clone(), cx);
        let initial_update = updates::initial_state();
        let should_check =
            preferences.auto_update && !matches!(initial_update, UpdateState::Failed { .. });
        let updates = Arc::new(Mutex::new(initial_update));
        if should_check {
            updates::check(updates.clone());
        }
        let menu = Menu::new();
        let show = MenuItem::new("显示 EasyConnect", true, None);
        let disconnect = MenuItem::new("断开隧道", true, None);
        let quit = MenuItem::new("退出", true, None);
        let logs_item = MenuItem::new("事件日志", true, None);
        let about_item = MenuItem::new("关于 EasyConnect", true, None);
        let updates_item = MenuItem::new("检查更新", true, None);
        menu.append_items(&[
            &show,
            &disconnect,
            &logs_item,
            &updates_item,
            &about_item,
            &quit,
        ])?;
        let tray = TrayIconBuilder::new()
            .with_icon(tray_icon(false)?)
            .with_icon_as_template(cfg!(target_os = "macos"))
            .with_tooltip("EasyConnect · 未连接")
            .with_menu(Box::new(menu))
            .build()?;
        let window_handle = window.window_handle();
        window.on_window_should_close(cx, |window, cx| {
            hide_to_tray(window, cx);
            false
        });
        let mut view = Self {
            gateway,
            username,
            password,
            password_visible: false,
            challenge_input,
            active_challenge_id: None,
            challenge_image: None,
            challenge_error: None,
            copied_host: None,
            _subscriptions: vec![gateway_sub, username_sub, password_sub, challenge_sub],
            remember: preferences.remember,
            auto_login: preferences.auto_login
                && preferences.remember
                && !preferences.tailscale_client,
            auto_update: preferences.auto_update,
            advanced: false,
            tailscale_client: preferences.tailscale_client,
            tailscale_router,
            tailscale_routes_before: preferences.tailscale_routes_before,
            tailscale_summary: None,
            tailscale_outcome: Arc::new(Mutex::new(None)),
            startup_pending: preferences.auto_login
                && preferences.remember
                && !preferences.tailscale_client,
            updates,
            last_update: Instant::now(),
            commands,
            log_window: None,
            about_window: None,
            password_window: None,
            password_view: None,
            password_prompt_handled: false,
            password_cleared_log_seq: None,
            logs_item,
            about_item,
            updates_item,
            controller,
            last_phase: None,
            last_live_revision: u64::MAX,
            last_update_label: String::new(),
            last_tray_state: None,
            last_log_fingerprint: (0, 0),
            tray,
            show,
            disconnect,
            quit,
            poll: None,
        };
        view.poll = Some(cx.spawn(async move |view, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(100))
                    .await;
                if view
                    .upgrade()
                    .ok_or_else(|| anyhow::anyhow!("window closed"))
                    .and_then(|view| {
                        window_handle.update(cx, |_, window, cx| {
                            view.update(cx, |view, cx| {
                                if view.tick(window, cx) {
                                    cx.notify();
                                }
                            });
                        })
                    })
                    .is_err()
                {
                    break;
                }
            }
        }));
        if view.tailscale_client {
            view.check_tailscale(cx);
        }
        Ok(view)
    }
    fn tick(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let mut dirty = false;
        if let Some((_, copied_at)) = &self.copied_host
            && copied_at.elapsed() >= Duration::from_secs(2)
        {
            self.copied_host = None;
            dirty = true;
        }
        let outcome = self
            .tailscale_outcome
            .lock()
            .ok()
            .and_then(|mut value| value.take());
        match outcome {
            Some(TailOutcome::Mode {
                enabled,
                before,
                summary,
            }) => {
                self.tailscale_client = enabled;
                self.tailscale_routes_before = before;
                self.tailscale_summary = summary;
                self.startup_pending = false;
                self.last_live_revision = u64::MAX;
                dirty = true;
                if enabled {
                    self.auto_login = false;
                    self.controller = Controller::for_tailscale();
                } else {
                    self.controller = Controller::new();
                    if self.remember
                        && let Ok(entry) = vault(&self.preferences(cx))
                        && let Ok(password) = entry.get_password()
                    {
                        let password = Zeroizing::new(password);
                        self.password
                            .update(cx, |s, cx| s.set_value(password.to_string(), window, cx));
                    }
                }
            }
            Some(TailOutcome::Checked(summary)) => {
                self.tailscale_summary = Some(summary);
                dirty = true;
            }
            None => {}
        }

        let changed = self.controller.live.lock().ok().and_then(|mut s| {
            let secret = s.replacement_password.take()?;
            let log_seq = s.status.as_ref().map(|st| st.log_seq).unwrap_or(0);
            Some((secret, log_seq))
        });
        if let Some((secret, log_seq)) = changed {
            dirty = true;
            self.password_prompt_handled = true;
            self.password_cleared_log_seq = Some(log_seq);
            self.password
                .update(cx, |s, cx| s.set_value(secret.to_string(), window, cx));
            self.password_view = None;
            if let Some(handle) = self.password_window.take() {
                let _ = handle.update(cx, |_, window, _| window.remove_window());
            }
            cx.activate(true);
            #[cfg(target_os = "windows")]
            show_window(window, true);
            window.activate_window();
        }

        if updates::install_if_ready(&self.updates, &self.controller) {
            self.startup_pending = false;
            dirty = true;
        }
        if self
            .controller
            .live
            .lock()
            .ok()
            .is_some_and(|s| s.quit_ready)
        {
            cx.quit();
            return false;
        }
        if self.auto_update && self.last_update.elapsed() >= Duration::from_secs(12 * 60 * 60) {
            updates::check(self.updates.clone());
            self.last_update = Instant::now();
            dirty = true;
        }
        let update_label = self.updates.lock().map(|s| s.label()).unwrap_or_default();
        if update_label != self.last_update_label {
            self.last_update_label = update_label;
            dirty = true;
        }
        if self.startup_pending {
            let status = self.controller.live.lock().ok().and_then(|s| {
                (s.readiness == Readiness::Ready && !s.busy && !s.quitting)
                    .then(|| s.status.clone())
                    .flatten()
            });
            if let Some(status) = status {
                self.startup_pending = false;
                dirty = true;
                if self.auto_login
                    && self.remember
                    && status.phase == Phase::Disconnected
                    && status.session_end.is_none()
                    && !self.username.read(cx).value().is_empty()
                    && !self.password.read(cx).value().is_empty()
                {
                    self.connect(window, cx);
                }
            }
        }
        let (
            live_revision,
            phase,
            can_disconnect,
            reconnecting,
            waiting_challenge,
            active_challenge,
            forced_policy,
            log_fingerprint,
        ) = self
            .controller
            .live
            .lock()
            .map(|s| {
                let challenge = s
                    .status
                    .as_ref()
                    .filter(|_| s.phase() == Some(Phase::Connecting))
                    .and_then(|st| st.auth_challenge.clone());
                let forced_policy = s.forced_password_policy();
                let logs = s
                    .status
                    .as_ref()
                    .map(|st| (st.log_seq, st.log_total))
                    .unwrap_or((0, 0));
                (
                    s.revision,
                    s.phase(),
                    s.can_disconnect(),
                    s.reconnecting(),
                    s.waiting_challenge(),
                    challenge,
                    forced_policy,
                    logs,
                )
            })
            .unwrap_or_default();
        if live_revision != self.last_live_revision {
            self.last_live_revision = live_revision;
            dirty = true;
        }
        if matches!(phase, Some(Phase::Connecting | Phase::Connected)) {
            self.password_cleared_log_seq = None;
        }
        if should_auto_open_password(
            self.tailscale_client,
            phase,
            forced_policy.as_ref(),
            &mut self.password_prompt_handled,
            self.password_cleared_log_seq,
            log_fingerprint.0,
        ) {
            dirty = true;
            self.open_password(forced_policy, cx);
        }
        if let Some(challenge) = active_challenge {
            if self.active_challenge_id != Some(challenge.id) {
                self.active_challenge_id = Some(challenge.id);
                self.challenge_image = gpui_image_from_challenge(&challenge);
                self.challenge_error = None;
                self.challenge_input.update(cx, |s, cx| {
                    s.set_value("", window, cx);
                    s.focus(window, cx);
                });
                dirty = true;
                cx.activate(true);
                #[cfg(target_os = "windows")]
                show_window(window, true);
                window.activate_window();
            }
        } else if self.active_challenge_id.is_some() {
            self.active_challenge_id = None;
            self.challenge_image = None;
            self.challenge_error = None;
            self.challenge_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            dirty = true;
        }
        if let Some(phase) = phase {
            let connected = phase == Phase::Connected && self.last_phase != Some(Phase::Connected);
            self.last_phase = Some(phase);
            if connected {
                hide_to_tray(window, cx);
            }
        }

        let commands = self
            .commands
            .lock()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default();
        for command in commands {
            dirty = true;
            self.menu_command(command, window, cx);
        }
        if dirty && let Some(handle) = self.password_window {
            let _ = handle.update(cx, |_, window, _| window.refresh());
        }
        if log_fingerprint != self.last_log_fingerprint {
            self.last_log_fingerprint = log_fingerprint;
            if let Some(logs) = self.log_window {
                let _ = logs.update(cx, |_, window, _| window.refresh());
            }
        }

        let connected_icon = phase == Some(Phase::Connected);
        let tooltip_label = phase_style(phase, reconnecting, waiting_challenge).0;
        let tray_state = (connected_icon, tooltip_label, can_disconnect);
        if self.last_tray_state != Some(tray_state) {
            self.last_tray_state = Some(tray_state);
            let _ = self.tray.set_icon(Some(
                tray_icon(connected_icon).unwrap_or_else(|_| self.tray_icon_fallback()),
            ));
            let _ = self
                .tray
                .set_tooltip(Some(format!("EasyConnect · {tooltip_label}")));
            self.disconnect.set_enabled(can_disconnect);
        }
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            let command = if event.id == *self.show.id() {
                Some(MenuCommand::Show)
            } else if event.id == *self.disconnect.id() {
                Some(MenuCommand::Disconnect)
            } else if event.id == *self.logs_item.id() {
                Some(MenuCommand::Logs)
            } else if event.id == *self.about_item.id() {
                Some(MenuCommand::About)
            } else if event.id == *self.updates_item.id() {
                Some(MenuCommand::Updates)
            } else if event.id == *self.quit.id() {
                Some(MenuCommand::Quit)
            } else {
                None
            };
            if let Some(command) = command {
                dirty = true;
                self.menu_command(command, window, cx);
            }
        }
        dirty
    }
    fn tray_icon_fallback(&self) -> tray_icon::Icon {
        tray_icon(false).expect("static tray icon dimensions are valid")
    }
    fn submit_challenge(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.active_challenge_id else {
            return;
        };
        let raw = Zeroizing::new(self.challenge_input.read(cx).value().to_string());
        let trimmed = Zeroizing::new(raw.trim().to_owned());
        if trimmed.is_empty() {
            self.challenge_error = Some("请输入验证码".into());
            cx.notify();
            return;
        }
        if self.controller.submit_challenge(id, trimmed) {
            self.challenge_error = None;
            self.challenge_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        cx.notify();
    }
    fn refresh_challenge(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.active_challenge_id else {
            return;
        };
        if self.controller.refresh_challenge(id) {
            self.challenge_error = None;
            self.challenge_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
        cx.notify();
    }
    fn try_submit_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let can_connect = self.controller.live.lock().is_ok_and(|s| s.can_connect());
        if can_connect && self.active_challenge_id.is_none() {
            self.startup_pending = false;
            self.connect(window, cx);
        }
    }
    fn toggle_password_visibility(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.password_visible = !self.password_visible;
        let masked = !self.password_visible;
        self.password
            .update(cx, |state, cx| state.set_masked(masked, window, cx));
        cx.notify();
    }
    fn copy_resource_host(&mut self, host: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(host.clone()));
        self.copied_host = Some((host, Instant::now()));
        cx.notify();
    }
    fn connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.tailscale_client {
            self.check_tailscale(cx);
            return;
        }
        let preferences = Preferences {
            gateway: self.gateway.read(cx).value().to_string(),
            username: self.username.read(cx).value().to_string(),
            remember: self.remember,
            auto_login: self.auto_login,
            auto_update: self.auto_update,
            tailscale_client: self.tailscale_client,
            tailscale_router: self.tailscale_router.read(cx).value().trim().to_owned(),
            tailscale_routes_before: self.tailscale_routes_before,
            cert_sha256: String::new(),
        };
        let password = Zeroizing::new(self.password.read(cx).value().to_string());
        let accepted = self.controller.connect_cancellable(move |cancelled| {
            use std::sync::atomic::Ordering;
            crate::cli::validate_gateway(&preferences.gateway)?;
            if preferences.username.is_empty() || password.is_empty() {
                bail!("请填写 VPN 账号与密码");
            }
            if cancelled.load(Ordering::Acquire) {
                return Ok(());
            }
            // Resolve first-use TLS certificate on a helper thread so clicking
            // Cancel aborts promptly instead of waiting for a slow TCP handshake.
            let gateway_for_cert = preferences.gateway.clone();
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(certificates::resolve(&gateway_for_cert));
            });
            let pin = loop {
                if cancelled.load(Ordering::Acquire) {
                    return Ok(());
                }
                match rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(result) => break result?,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        bail!("证书校验线程异常终止");
                    }
                }
            };
            if cancelled.load(Ordering::Acquire) {
                return Ok(());
            }
            let status = service::request(Request::Connect {
                gateway: preferences.gateway.clone(),
                username: preferences.username.clone(),
                password: password.to_string(),
                cert_sha256: Some(pin),
            })?;
            if cancelled.load(Ordering::Acquire) {
                return Ok(());
            }
            save(&preferences, &password)?;
            if status.phase == Phase::Failed {
                bail!("连接失败，请查看事件日志");
            }
            Ok(())
        });
        if accepted {
            self.last_phase = Some(Phase::Connecting);
            self.password_prompt_handled = false;
            self.password_cleared_log_seq = None;
        }
        self.password.update(cx, |s, cx| {
            if accepted && !self.remember {
                s.set_value("", window, cx);
            }
        });
        cx.notify();
    }
}

// Input::h only affects multiline editors; use Styled::h for a single-line field.
fn field(title: &'static str, state: &Entity<InputState>) -> Div {
    div()
        .w_full()
        .min_w_0()
        .flex_shrink_0()
        .flex()
        .flex_col()
        .gap(px(6.))
        .child(
            div()
                .h(px(16.))
                .text_size(px(12.))
                .text_color(rgb(0x91a2b4))
                .child(title),
        )
        .child(
            gpui::Styled::h(Input::new(state).small().rounded_none(), px(36.))
                .w_full()
                .flex_shrink_0()
                .px(px(10.))
                .py(px(6.))
                .text_size(px(14.)),
        )
}
fn button(id: &'static str, text: &str, primary: bool) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(30.))
        .px(px(10.))
        .flex()
        .items_center()
        .justify_center()
        .border_1()
        .border_color(rgb(if primary { 0x52849e } else { 0x303e4e }))
        .bg(rgb(if primary { 0x243e50 } else { 0x202c39 }))
        .text_color(rgb(if primary { 0xc0eaff } else { 0xdce6ee }))
        .text_size(px(12.))
        .cursor_pointer()
        .hover(|s| s.bg(rgb(0x304458)).border_color(rgb(0x5b829d)))
        .active(|s| s.bg(rgb(0x172633)))
        .child(text.to_owned())
}
fn install_menus(queue: Arc<Mutex<Vec<MenuCommand>>>, cx: &mut gpui::App) {
    macro_rules! register {
        ($action:ty, $command:expr) => {{
            let queue = queue.clone();
            cx.on_action(move |_: &$action, _| {
                if let Ok(mut q) = queue.lock() {
                    q.push($command);
                }
            });
        }};
    }
    register!(ShowMain, MenuCommand::Show);
    register!(HideMain, MenuCommand::Hide);
    register!(ShowAbout, MenuCommand::About);
    register!(ShowPassword, MenuCommand::Password);
    register!(ConnectVpn, MenuCommand::Connect);
    register!(DisconnectVpn, MenuCommand::Disconnect);
    register!(ShowLogs, MenuCommand::Logs);
    register!(CheckUpdates, MenuCommand::Updates);
    register!(QuitApp, MenuCommand::Quit);
    cx.bind_keys([gpui::KeyBinding::new("secondary-q", QuitApp, None)]);
    #[cfg(target_os = "macos")]
    cx.bind_keys([gpui::KeyBinding::new("cmd-w", HideMain, None)]);
    #[cfg(target_os = "macos")]
    cx.set_menus(vec![
        gpui::Menu {
            name: "EasyConnect".into(),
            items: vec![
                gpui::MenuItem::action("关于 EasyConnect", ShowAbout),
                gpui::MenuItem::action("显示主窗口", ShowMain),
                gpui::MenuItem::action("检查更新…", CheckUpdates),
                gpui::MenuItem::separator(),
                gpui::MenuItem::action("退出 EasyConnect", QuitApp),
            ],
        },
        gpui::Menu {
            name: "连接".into(),
            items: vec![
                gpui::MenuItem::action("连接", ConnectVpn),
                gpui::MenuItem::action("断开", DisconnectVpn),
                gpui::MenuItem::separator(),
                gpui::MenuItem::action("修改 VPN 密码…", ShowPassword),
            ],
        },
        gpui::Menu {
            name: "编辑".into(),
            items: vec![
                gpui::MenuItem::action("撤销", gpui_component::input::Undo),
                gpui::MenuItem::action("重做", gpui_component::input::Redo),
                gpui::MenuItem::separator(),
                gpui::MenuItem::action("剪切", gpui_component::input::Cut),
                gpui::MenuItem::action("复制", gpui_component::input::Copy),
                gpui::MenuItem::action("粘贴", gpui_component::input::Paste),
                gpui::MenuItem::action("全选", gpui_component::input::SelectAll),
            ],
        },
        gpui::Menu {
            name: "窗口".into(),
            items: vec![
                gpui::MenuItem::action("隐藏到菜单栏", HideMain),
                gpui::MenuItem::separator(),
                gpui::MenuItem::action("主窗口", ShowMain),
                gpui::MenuItem::action("事件日志", ShowLogs),
            ],
        },
    ]);
}

impl Desktop {
    fn check_tailscale(&mut self, cx: &mut Context<Self>) {
        let router = self.tailscale_router.read(cx).value().trim().to_owned();
        let outcome = self.tailscale_outcome.clone();
        self.controller.action(move || {
            let summary = tailscale::check(&router)?;
            *outcome
                .lock()
                .map_err(|_| anyhow::anyhow!("Tailscale 状态锁异常"))? =
                Some(TailOutcome::Checked(summary));
            Ok(())
        });
    }
    fn switch_tailscale(&mut self, cx: &mut Context<Self>) {
        let eligible = self.controller.live.lock().is_ok_and(|live| {
            !live.busy
                && !live.quitting
                && !matches!(
                    live.phase(),
                    Some(Phase::Connecting | Phase::Connected | Phase::Stopping)
                )
        });
        if !eligible {
            if let Ok(mut live) = self.controller.live.lock() {
                live.notice = Some("请先断开本机 VPN 或等待当前操作完成，再切换模式".into());
            }
            return;
        }
        let enabled = !self.tailscale_client;
        let mut preferences = self.preferences(cx);
        let password = Zeroizing::new(self.password.read(cx).value().to_string());
        let outcome = self.tailscale_outcome.clone();
        self.controller.action(move || {
            let (summary, before) = if enabled {
                let (summary, before) = tailscale::activate(&preferences.tailscale_router)?;
                (Some(summary), Some(before))
            } else {
                if let Some(before) = preferences.tailscale_routes_before {
                    tailscale::restore(before)?;
                }
                (None, None)
            };
            preferences.tailscale_client = enabled;
            preferences.tailscale_routes_before = before;
            if enabled {
                preferences.auto_login = false;
            }
            if let Err(error) = save(&preferences, &password) {
                if enabled && let Some(before) = before {
                    let _ = tailscale::restore(before);
                } else if !enabled {
                    let _ = tailscale::check(&preferences.tailscale_router);
                }
                return Err(error);
            }
            *outcome
                .lock()
                .map_err(|_| anyhow::anyhow!("Tailscale 状态锁异常"))? = Some(TailOutcome::Mode {
                enabled,
                before,
                summary,
            });
            Ok(())
        });
    }
    fn preferences(&self, cx: &Context<Self>) -> Preferences {
        Preferences {
            gateway: self.gateway.read(cx).value().to_string(),
            username: self.username.read(cx).value().to_string(),
            remember: self.remember,
            cert_sha256: String::new(),
            auto_login: self.auto_login,
            auto_update: self.auto_update,
            tailscale_client: self.tailscale_client,
            tailscale_router: self.tailscale_router.read(cx).value().trim().to_owned(),
            tailscale_routes_before: self.tailscale_routes_before,
        }
    }
    fn persist(&self, cx: &Context<Self>) {
        let preferences = self.preferences(cx);
        let password = Zeroizing::new(self.password.read(cx).value().to_string());
        self.controller.action(move || {
            if preferences.tailscale_client {
                tailscale::check(&preferences.tailscale_router)?;
            }
            save(&preferences, &password)
        });
    }
    fn menu_command(&mut self, command: MenuCommand, window: &mut Window, cx: &mut Context<Self>) {
        match command {
            MenuCommand::Show => {
                cx.activate(true);
                #[cfg(target_os = "windows")]
                show_window(window, true);
                window.activate_window();
            }
            MenuCommand::Hide => hide_to_tray(window, cx),
            MenuCommand::Connect => self.connect(window, cx),
            MenuCommand::Disconnect => {
                self.startup_pending = false;
                self.controller.disconnect();
            }
            MenuCommand::Updates => {
                self.last_update = Instant::now();
                updates::check(self.updates.clone());
                cx.activate(true);
                #[cfg(target_os = "windows")]
                show_window(window, true);
                window.activate_window();
            }
            MenuCommand::Logs => self.open_logs(cx),
            MenuCommand::About => self.open_about(cx),
            MenuCommand::Password => {
                let policy = self
                    .controller
                    .live
                    .lock()
                    .ok()
                    .and_then(|s| s.forced_password_policy());
                self.open_password(policy, cx);
            }
            MenuCommand::Quit => {
                self.startup_pending = false;
                self.controller.quit();
            }
        }
    }
    fn open_logs(&mut self, cx: &mut Context<Self>) {
        cx.activate(true);
        if let Some(handle) = self.log_window
            && handle
                .update(cx, |_, window, _| window.activate_window())
                .is_ok()
        {
            return;
        }
        let live = self.controller.live.clone();
        let native = !self.tailscale_client;
        let bounds = Bounds::centered(None, size(px(700.), px(420.)), cx);
        match cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(420.), px(390.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("EasyConnect · 事件日志".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |window, cx| {
                let logs = cx.new(|cx| LogView::new(live, native, cx));
                cx.new(|cx| Root::new(logs, window, cx))
            },
        ) {
            Ok(handle) => self.log_window = Some(handle.into()),
            Err(error) => {
                if let Ok(mut live) = self.controller.live.lock() {
                    live.notice = Some(error.to_string());
                }
            }
        }
    }
}

fn should_auto_open_password(
    tailscale_client: bool,
    phase: Option<Phase>,
    forced_policy: Option<&ec_compat::password::PasswordPolicy>,
    handled: &mut bool,
    cleared_log_seq: Option<u64>,
    current_log_seq: u64,
) -> bool {
    if tailscale_client {
        return false;
    }
    if matches!(phase, Some(Phase::Connecting | Phase::Connected)) {
        *handled = false;
        return false;
    }
    if phase != Some(Phase::Failed) {
        return false;
    }
    if cleared_log_seq == Some(current_log_seq) {
        return false;
    }
    let Some(policy) = forced_policy else {
        return false;
    };
    if !policy.required() || *handled {
        return false;
    }
    *handled = true;
    true
}

fn gpui_image_from_challenge(challenge: &AuthChallengeInfo) -> Option<Arc<Image>> {
    let encoded = challenge.image_base64.as_deref()?;
    let bytes = decode_base64(encoded).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let format = match challenge.image_format? {
        CaptchaImageFormat::Png => ImageFormat::Png,
        CaptchaImageFormat::Jpeg => ImageFormat::Jpeg,
        CaptchaImageFormat::Gif => ImageFormat::Gif,
        CaptchaImageFormat::Bmp => ImageFormat::Bmp,
        CaptchaImageFormat::Webp => ImageFormat::Webp,
    };
    Some(Arc::new(Image::from_bytes(format, bytes)))
}

fn phase_style(
    phase: Option<Phase>,
    reconnecting: bool,
    waiting_challenge: bool,
) -> (&'static str, u32) {
    match phase {
        Some(Phase::Connected) => ("已连接", 0x72cfa7),
        Some(Phase::Connecting) if waiting_challenge => ("等待验证", 0x6bc9f3),
        Some(Phase::Connecting) if reconnecting => ("正在重连", 0xe1ad68),
        Some(Phase::Connecting) => ("连接中", 0xe1ad68),
        Some(Phase::Stopping) => ("正在断开", 0xe1ad68),
        Some(Phase::Failed) => ("连接失败", 0xf87171),
        _ => ("未连接", 0x91a2b4),
    }
}
fn toggle(id: &'static str, text: &'static str, checked: bool) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(7.))
        .h(px(26.))
        .cursor_pointer()
        .hover(|s| s.text_color(rgb(0x6bc9f3)))
        .child(
            div()
                .size(px(12.))
                .border_1()
                .border_color(rgb(if checked { 0x6bc9f3 } else { 0x546475 }))
                .flex()
                .items_center()
                .justify_center()
                .when(checked, |s| s.child(div().size(px(6.)).bg(rgb(0x6bc9f3)))),
        )
        .child(text)
}
const LOG_PAGE_SIZE: usize = 50;
const LOG_RESYNC_MAX: usize = 200;

#[derive(Clone, Copy, Eq, PartialEq)]
enum LogLoadMode {
    Reset,
    PrependDelta,
    AppendOlder,
}

struct LogPageState {
    entries: Vec<String>,
    total: usize,
    synced_seq: u64,
}

impl LogPageState {
    fn apply(&mut self, mode: LogLoadMode, page: Vec<String>, total: usize, seq: u64) {
        match mode {
            LogLoadMode::Reset => {
                self.entries = page;
            }
            LogLoadMode::PrependDelta => {
                let mut combined = page;
                combined.append(&mut self.entries);
                combined.truncate(total);
                self.entries = combined;
            }
            LogLoadMode::AppendOlder => {
                self.entries.extend(page);
                self.entries.truncate(total);
            }
        }
        self.total = total.max(self.entries.len());
        self.synced_seq = seq;
    }
}

struct LogView {
    live: Arc<Mutex<Live>>,
    native: bool,
    state: LogPageState,
    rendered_html: gpui::SharedString,
    loading: bool,
    error: Option<String>,
    copied_at: Option<Instant>,
}

impl LogView {
    fn new(live: Arc<Mutex<Live>>, native: bool, cx: &mut Context<Self>) -> Self {
        let mut view = Self {
            live,
            native,
            state: LogPageState {
                entries: Vec::new(),
                total: 0,
                synced_seq: 0,
            },
            rendered_html: log_html_entries(&[]).into(),
            loading: false,
            error: None,
            copied_at: None,
        };
        if native {
            view.fetch_page(LogLoadMode::Reset, 0, LOG_PAGE_SIZE, cx);
        }
        view
    }

    fn fetch_page(
        &mut self,
        mode: LogLoadMode,
        offset: usize,
        limit: usize,
        cx: &mut Context<Self>,
    ) {
        if !self.native || self.loading {
            return;
        }
        self.loading = true;
        self.error = None;
        let expected_seq = self.state.synced_seq;
        let expected_total = self.state.total;
        cx.spawn(async move |view, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { service::request(Request::Logs { offset, limit }) })
                .await;
            let _ = view.update(cx, |view, cx| {
                view.loading = false;
                match result {
                    Ok(status) => {
                        let page: Vec<String> = status.logs.into_iter().collect();
                        match mode {
                            LogLoadMode::AppendOlder if status.log_seq != expected_seq => {
                                // New logs arrived while loading an older page; re-sync from
                                // latest so offsets cannot duplicate or skip entries.
                                view.fetch_page(
                                    LogLoadMode::Reset,
                                    0,
                                    view.state
                                        .entries
                                        .len()
                                        .clamp(LOG_PAGE_SIZE, LOG_RESYNC_MAX),
                                    cx,
                                );
                                return;
                            }
                            LogLoadMode::PrependDelta
                                if status.log_seq != expected_seq.wrapping_add(limit as u64)
                                    || page.len() != limit
                                    || status.log_total < expected_total =>
                            {
                                // Additional logs arrived or the session log buffer reset while
                                // fetching the delta; reload the latest page cleanly.
                                view.fetch_page(
                                    LogLoadMode::Reset,
                                    0,
                                    view.state
                                        .entries
                                        .len()
                                        .clamp(LOG_PAGE_SIZE, LOG_RESYNC_MAX),
                                    cx,
                                );
                                return;
                            }
                            _ => {}
                        }
                        view.state
                            .apply(mode, page, status.log_total, status.log_seq);
                        view.rendered_html = log_html_entries(&view.state.entries).into();
                        view.error = None;
                    }
                    Err(error) => {
                        view.error = Some(format!("加载事件日志失败：{error:#}"));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn sync_from_live(&mut self, cx: &mut Context<Self>) {
        if !self.native || self.loading || self.error.is_some() {
            return;
        }
        let Some((live_seq, live_total)) = self
            .live
            .lock()
            .ok()
            .and_then(|s| s.status.as_ref().map(|st| (st.log_seq, st.log_total)))
        else {
            return;
        };
        if live_seq == self.state.synced_seq && live_total == self.state.total {
            return;
        }
        if live_total == 0 {
            self.state.entries.clear();
            self.state.total = 0;
            self.state.synced_seq = live_seq;
            self.rendered_html = log_html_entries(&[]).into();
            return;
        }
        if live_seq > self.state.synced_seq
            && live_total >= self.state.total
            && !self.state.entries.is_empty()
            && let Ok(delta) = usize::try_from(live_seq - self.state.synced_seq)
            && delta > 0
            && delta <= LOG_PAGE_SIZE
        {
            self.fetch_page(LogLoadMode::PrependDelta, 0, delta, cx);
        } else {
            self.fetch_page(LogLoadMode::Reset, 0, LOG_PAGE_SIZE, cx);
        }
    }
}

// One text view allows selection across log lines. Escape all content so a
// gateway message can never become a link, image, or formatting instruction.
fn log_html_entries(entries: &[String]) -> String {
    if entries.is_empty() {
        return "<p>暂无日志</p>".into();
    }
    let mut html = String::new();
    for line in entries {
        html.push_str("<p>");
        for ch in line.chars() {
            match ch {
                '&' => html.push_str("&amp;"),
                '<' => html.push_str("&lt;"),
                '>' => html.push_str("&gt;"),
                '\n' => html.push_str("<br>"),
                _ => html.push(ch),
            }
        }
        html.push_str("</p>");
    }
    html
}

impl Render for LogView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_from_live(cx);
        let copied = self
            .copied_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(2));
        let loaded = self.state.entries.len();
        let total = self.state.total;
        let remaining = total.saturating_sub(loaded);
        let has_more = remaining > 0;
        let chrome_height = px(60.)
            + if self.error.is_some() {
                px(38.)
            } else {
                px(0.)
            }
            + if has_more { px(38.) } else { px(0.) };
        let summary = if total == 0 {
            if self.loading {
                "正在加载日志…".into()
            } else {
                "共 0 条事件 · 最新在前".into()
            }
        } else if loaded < total {
            format!("已加载 {loaded} / 共 {total} 条 · 最新在前")
        } else {
            format!("共 {total} 条事件 · 最新在前")
        };
        div()
            .id("event-log")
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(0x10161e))
            .text_color(rgb(0xdce6ee))
            .p(px(12.))
            .gap(px(8.))
            .overflow_hidden()
            .child(
                div()
                    .h(px(28.))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_size(px(12.))
                            .text_color(rgb(0x91a2b4))
                            .child(summary),
                    )
                    .child(
                        button(
                            "copy-all-logs",
                            if copied {
                                "已复制"
                            } else if has_more {
                                "复制已加载"
                            } else {
                                "复制全部"
                            },
                            false,
                        )
                        .on_click(cx.listener(|view, _, _, cx| {
                            if view.state.entries.is_empty() {
                                return;
                            }
                            cx.write_to_clipboard(ClipboardItem::new_string(
                                view.state.entries.join("\n"),
                            ));
                            view.copied_at = Some(Instant::now());
                            cx.spawn(async move |view, cx| {
                                cx.background_executor().timer(Duration::from_secs(2)).await;
                                let _ = view.update(cx, |view, cx| {
                                    if view
                                        .copied_at
                                        .is_some_and(|at| at.elapsed() >= Duration::from_secs(2))
                                    {
                                        view.copied_at = None;
                                        cx.notify();
                                    }
                                });
                            })
                            .detach();
                            cx.notify();
                        })),
                    ),
            )
            .when_some(self.error.clone(), |s, message| {
                s.child(
                    div()
                        .h(px(30.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .justify_between()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .text_size(px(12.))
                                .text_color(rgb(0xe1ad68))
                                .child(message),
                        )
                        .child(button("retry-logs", "重试", false).on_click(cx.listener(
                            |view, _, _, cx| {
                                view.fetch_page(
                                    LogLoadMode::Reset,
                                    0,
                                    view.state
                                        .entries
                                        .len()
                                        .clamp(LOG_PAGE_SIZE, LOG_RESYNC_MAX),
                                    cx,
                                );
                                cx.notify();
                            },
                        ))),
                )
            })
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .font_family(if cfg!(windows) { "Consolas" } else { "Menlo" })
                    .text_size(px(12.))
                    .child(
                        // The nested virtual list needs a definite viewport height;
                        // percentage heights can expand with the log instead of scrolling.
                        TextView::html("log-text", self.rendered_html.clone(), window, cx)
                            .scrollable(true)
                            .selectable(true)
                            .style(TextViewStyle::default().paragraph_gap(gpui::rems(0.3)))
                            .w_full()
                            .h((window.viewport_size().height - chrome_height).max(px(0.)))
                            .min_h_0(),
                    ),
            )
            .when(has_more, |s| {
                let next_batch = remaining.min(LOG_PAGE_SIZE);
                let loading = self.loading;
                s.child(
                    div()
                        .h(px(30.))
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            Button::new("load-more-logs")
                                .label(if loading {
                                    "正在加载更早日志…".into()
                                } else {
                                    format!("加载更早 {next_batch} 条（剩余 {remaining} 条）")
                                })
                                .small()
                                .rounded_none()
                                .disabled(loading)
                                .on_click(cx.listener(move |view, _, _, cx| {
                                    let offset = view.state.entries.len();
                                    view.fetch_page(
                                        LogLoadMode::AppendOlder,
                                        offset,
                                        LOG_PAGE_SIZE,
                                        cx,
                                    );
                                    cx.notify();
                                })),
                        ),
                )
            })
    }
}
impl Render for Desktop {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let live = self.controller.live.lock().ok();
        let status = live.as_ref().and_then(|s| s.status.clone());
        let policy_suppressed = status
            .as_ref()
            .is_some_and(|s| self.password_cleared_log_seq == Some(s.log_seq));
        let policy = (!policy_suppressed)
            .then(|| {
                status.as_ref().and_then(|s| {
                    s.password_policy.clone().or_else(|| {
                        s.logs
                            .iter()
                            .rev()
                            .find_map(|line| ec_compat::password::PasswordPolicy::from_log(line))
                    })
                })
            })
            .flatten();
        let forced_policy = policy.as_ref().filter(|p| p.required()).cloned();
        let reminder_policy = policy.as_ref().filter(|p| !p.required()).cloned();
        let readiness = live.as_ref().map(|s| s.readiness).unwrap_or_default();
        let phase = live.as_ref().and_then(|s| s.phase());
        let can_connect = live.as_ref().is_some_and(|s| s.can_connect());
        let can_disconnect = live.as_ref().is_some_and(|s| s.can_disconnect());
        let connect_label = if self.tailscale_client {
            "检查 Tailscale 连接"
        } else {
            live.as_ref()
                .map(|s| s.connect_label())
                .unwrap_or("正在准备…")
        };
        // gpui-component disables click handlers on loading buttons. Keep the
        // connecting action clickable so the same button can cancel it.
        let loading =
            live.as_ref().is_some_and(|s| s.loading()) && phase != Some(Phase::Connecting);
        let notice = live.as_ref().and_then(|s| s.notice.clone());
        let busy = live.as_ref().is_some_and(|s| s.busy);
        let reconnecting = live.as_ref().is_some_and(|s| s.reconnecting());
        let waiting_challenge = live.as_ref().is_some_and(|s| s.waiting_challenge());
        let connecting_summary = live
            .as_ref()
            .filter(|s| s.phase() == Some(Phase::Connecting) && !s.waiting_challenge())
            .map(|s| s.connecting_summary());
        let failure_detail = (!policy_suppressed)
            .then(|| {
                live.as_ref()
                    .filter(|s| s.notice.is_none())
                    .and_then(|s| s.last_failure_detail())
            })
            .flatten();
        drop(live);
        let active_challenge = status
            .as_ref()
            .filter(|_| phase == Some(Phase::Connecting))
            .and_then(|s| s.auth_challenge.clone());
        let session_end = status
            .as_ref()
            .filter(|_| !matches!(phase, Some(Phase::Connecting | Phase::Stopping)))
            .and_then(|s| s.session_end.as_ref());
        let show_resources = status.as_ref().is_some_and(resources::visible);
        let (state, color) = if self.tailscale_client {
            ("Tailscale 子网模式", 0x8bb8e8)
        } else if session_end.is_some() {
            ("连接已结束", 0xe1ad68)
        } else {
            phase_style(phase, reconnecting, waiting_challenge)
        };
        let update = self.updates.lock().map(|s| s.clone()).unwrap_or_default();
        let update_label = update.label();
        let manual_update_url = update.manual_url();
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(0x10161e))
            .text_color(rgb(0xdce6ee))
            .text_size(px(12.))
            .child(
                div()
                    .h(px(46.))
                    .flex_shrink_0()
                    .px(px(16.))
                    .flex()
                    .items_center()
                    .justify_between()
                    .bg(rgb(0x18212c))
                    .border_b_1()
                    .border_color(rgb(0x303e4e))
                    .child(
                        div()
                            .text_size(px(18.))
                            .font_weight(FontWeight::BOLD)
                            .child("EasyConnect"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(
                                Button::new("open-logs-header")
                                    .label("日志")
                                    .small()
                                    .rounded_none()
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        view.open_logs(cx);
                                    })),
                            )
                            .child(
                                Button::new("updates")
                                    .label(update_label)
                                    .small()
                                    .rounded_none()
                                    .when(update.can_install(), |button| button.primary())
                                    .disabled(update.busy())
                                    .on_click(cx.listener(|view, _, _, _| {
                                        updates::activate(view.updates.clone());
                                        view.last_update = Instant::now();
                                    })),
                            ),
                    ),
            )
            .child(
                div()
                    .id(if show_resources {
                        "resource-content"
                    } else if session_end.is_some() {
                        "session-ended-content"
                    } else {
                        "connection-content"
                    })
                    .flex_1()
                    .w_full()
                    .min_w_0()
                    .min_h_0()
                    .overflow_x_hidden()
                    .overflow_y_scroll()
                    .p(px(16.))
                    .when_some(session_end, |s, reason| {
                        s.child(
                            div()
                                .id("session-ended")
                                .mb(px(12.))
                                .p(px(10.))
                                .border_1()
                                .border_color(rgb(0x725734))
                                .bg(rgb(0x30271e))
                                .text_color(rgb(0xe1ad68))
                                .child(reason.message()),
                        )
                    })
                    .when(show_resources, |s| {
                        let connected = status.as_ref().expect("connected status");
                        let summary_parts: Vec<String> = [
                            connected.address.as_ref().map(|ip| format!("IPv4 {ip}")),
                            connected.interface.clone(),
                            (connected.routes > 0).then(|| format!("{} 条路由", connected.routes)),
                        ]
                        .into_iter()
                        .flatten()
                        .collect();
                        let copied_host = self.copied_host.as_ref().map(|(h, _)| h.as_str());
                        s.child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(14.))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            div()
                                                .text_size(px(16.))
                                                .font_weight(FontWeight::BOLD)
                                                .child("可用资源"),
                                        )
                                        .child(
                                            Button::new("disconnect")
                                                .label(if phase == Some(Phase::Stopping) {
                                                    "正在断开…"
                                                } else {
                                                    "断开连接"
                                                })
                                                .rounded_none()
                                                .disabled(!can_disconnect)
                                                .on_click(cx.listener(|view, _, _, cx| {
                                                    view.startup_pending = false;
                                                    view.controller.disconnect();
                                                    cx.notify();
                                                })),
                                        ),
                                )
                                .when(!summary_parts.is_empty(), |s| {
                                    s.child(
                                        div()
                                            .px(px(10.))
                                            .py(px(7.))
                                            .border_1()
                                            .border_color(rgb(0x284339))
                                            .bg(rgb(0x14241f))
                                            .text_size(px(12.))
                                            .text_color(rgb(0x72cfa7))
                                            .child(summary_parts.join(" · ")),
                                    )
                                })
                                .child(resources::catalog(
                                    &connected.resource_catalog,
                                    copied_host,
                                    cx,
                                )),
                        )
                    })
                    .when(!show_resources, |s| {
                        s.child(
                            div()
                                .id("connection-form")
                                .w_full()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(12.))
                                .when(!self.tailscale_client && active_challenge.is_none(),|s|{s
                                .child(field("网关 URL", &self.gateway))
                                .child(field("账号", &self.username))
                                .child(
                                    div()
                                        .w_full()
                                        .min_w_0()
                                        .flex_shrink_0()
                                        .flex()
                                        .flex_col()
                                        .gap(px(6.))
                                        .child(
                                            div()
                                                .h(px(16.))
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .child(
                                                    div()
                                                        .text_size(px(12.))
                                                        .text_color(rgb(0x91a2b4))
                                                        .child("密码"),
                                                )
                                                .child(
                                                    div()
                                                        .id("toggle-password-visible")
                                                        .text_size(px(11.))
                                                        .text_color(rgb(0x6bc9f3))
                                                        .cursor_pointer()
                                                        .hover(|s| s.text_color(rgb(0xa4e0fa)))
                                                        .on_click(cx.listener(
                                                            |view, _, window, cx| {
                                                                view.toggle_password_visibility(
                                                                    window, cx,
                                                                );
                                                            },
                                                        ))
                                                        .child(if self.password_visible {
                                                            "隐藏"
                                                        } else {
                                                            "显示"
                                                        }),
                                                ),
                                        )
                                        .child(
                                            gpui::Styled::h(
                                                Input::new(&self.password).small().rounded_none(),
                                                px(36.),
                                            )
                                            .w_full()
                                            .flex_shrink_0()
                                            .px(px(10.))
                                            .py(px(6.))
                                            .text_size(px(14.)),
                                        ),
                                )
                                .child(
                                    div()
                                        .flex()
                                        .gap(px(22.))
                                        .child(
                                            toggle("remember", "记住密码", self.remember).on_click(
                                                cx.listener(|view, _, _, cx| {
                                                    if view
                                                        .controller
                                                        .live
                                                        .lock()
                                                        .ok()
                                                        .is_some_and(|s| s.busy)
                                                    {
                                                        return;
                                                    }
                                                    view.remember = !view.remember;
                                                    if !view.remember {
                                                        view.auto_login = false;
                                                        view.startup_pending = false;
                                                    }
                                                    view.persist(cx);
                                                    cx.notify();
                                                }),
                                            ),
                                        )
                                        .child(
                                            toggle("auto-login", "启动时自动登录", self.auto_login)
                                                .on_click(cx.listener(|view, _, _, cx| {
                                                    if view
                                                        .controller
                                                        .live
                                                        .lock()
                                                        .ok()
                                                        .is_some_and(|s| s.busy)
                                                    {
                                                        return;
                                                    }
                                                    view.auto_login = !view.auto_login;
                                                    if view.auto_login {
                                                        view.remember = true;
                                                    }
                                                    view.persist(cx);
                                                    cx.notify();
                                                })),
                                        ),
                                )
                                })
                                .when_some(active_challenge.clone(), |s, challenge| {
                                    let is_graphic = challenge.kind == AuthChallengeKind::GraphicCaptcha;
                                    let is_sms = challenge.kind == AuthChallengeKind::Sms;
                                    let error_text =
                                        self.challenge_error.clone().or(challenge.error.clone());
                                    let captcha_image = self.challenge_image.clone();
                                    s.child(
                                        div()
                                            .id("auth-challenge-panel")
                                            .w_full()
                                            .p(px(12.))
                                            .border_1()
                                            .border_color(rgb(0x405064))
                                            .bg(rgb(0x16202b))
                                            .flex()
                                            .flex_col()
                                            .gap(px(10.))
                                            .child(
                                                div()
                                                    .text_size(px(14.))
                                                    .font_weight(FontWeight::BOLD)
                                                    .child(format!("登录验证 · {}", challenge.label())),
                                            )
                                            .when_some(challenge.prompt.clone(), |s, prompt| {
                                                s.child(
                                                    div()
                                                        .text_color(rgb(0x91a2b4))
                                                        .child(prompt),
                                                )
                                            })
                                            .when(is_graphic, |s| {
                                                s.child(
                                                    div()
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(10.))
                                                        .child(
                                                            div()
                                                                .id("captcha-image-box")
                                                                .w(px(156.))
                                                                .h(px(48.))
                                                                .border_1()
                                                                .border_color(rgb(0x405064))
                                                                .bg(rgb(0xf4f7fa))
                                                                .flex()
                                                                .items_center()
                                                                .justify_center()
                                                                .cursor_pointer()
                                                                .on_click(cx.listener(
                                                                    |view, _, window, cx| {
                                                                        view.refresh_challenge(
                                                                            window, cx,
                                                                        );
                                                                    },
                                                                ))
                                                                .when_some(
                                                                    captcha_image,
                                                                    |s, image| {
                                                                        s.child(
                                                                            img(image)
                                                                                .w(px(148.))
                                                                                .h(px(42.))
                                                                                .object_fit(
                                                                                    ObjectFit::Contain,
                                                                                ),
                                                                        )
                                                                    },
                                                                ),
                                                        )
                                                        .child(
                                                            button(
                                                                "refresh-captcha",
                                                                "换一张",
                                                                false,
                                                            )
                                                            .on_click(cx.listener(
                                                                |view, _, window, cx| {
                                                                    view.refresh_challenge(
                                                                        window, cx,
                                                                    );
                                                                },
                                                            )),
                                                        ),
                                                )
                                            })
                                            .child(field("验证码", &self.challenge_input))
                                            .when_some(error_text, |s, message| {
                                                s.child(
                                                    div()
                                                        .text_color(rgb(0xe1ad68))
                                                        .child(message),
                                                )
                                            })
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(8.))
                                                    .child(
                                                        Button::new("submit-challenge")
                                                            .label("提交验证")
                                                            .primary()
                                                            .rounded_none()
                                                            .h(px(34.))
                                                            .flex_1()
                                                            .disabled(busy)
                                                            .on_click(cx.listener(
                                                                |view, _, window, cx| {
                                                                    view.submit_challenge(
                                                                        window, cx,
                                                                    );
                                                                },
                                                            )),
                                                    )
                                                    .when(is_sms && challenge.can_refresh, |s| {
                                                        s.child(
                                                            Button::new("resend-sms")
                                                                .label("重新发送")
                                                                .rounded_none()
                                                                .h(px(34.))
                                                                .disabled(busy)
                                                                .on_click(cx.listener(
                                                                    |view, _, window, cx| {
                                                                        view.refresh_challenge(
                                                                            window, cx,
                                                                        );
                                                                    },
                                                                )),
                                                        )
                                                    })
                                                    .child(
                                                        Button::new("cancel-challenge")
                                                            .label("取消")
                                                            .rounded_none()
                                                            .h(px(34.))
                                                            .disabled(!can_disconnect)
                                                            .on_click(cx.listener(
                                                                |view, _, _, cx| {
                                                                    view.startup_pending = false;
                                                                    view.controller.disconnect();
                                                                    cx.notify();
                                                                },
                                                            )),
                                                    ),
                                            ),
                                    )
                                })
                                .when_some(connecting_summary, |s, summary| {
                                    s.child(
                                        div()
                                            .px(px(10.))
                                            .py(px(8.))
                                            .border_1()
                                            .border_color(rgb(0x5a482c))
                                            .bg(rgb(0x262018))
                                            .flex()
                                            .items_center()
                                            .gap(px(8.))
                                            .child(div().size(px(6.)).bg(rgb(0xe1ad68)))
                                            .child(
                                                div()
                                                    .text_color(rgb(0xe1ad68))
                                                    .child(summary),
                                            ),
                                    )
                                })
                                .when(
                                    !self.tailscale_client
                                        && session_end.is_none()
                                        && active_challenge.is_none(),
                                    |s| {
                                        if let Some(policy) = forced_policy.clone() {
                                            let open_policy = policy.clone();
                                            s.child(
                                                div()
                                                    .id("forced-password-policy")
                                                    .p(px(10.))
                                                    .border_1()
                                                    .border_color(rgb(0x725734))
                                                    .bg(rgb(0x30271e))
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap(px(8.))
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .text_color(rgb(0xe1ad68))
                                                            .child(policy.message()),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex()
                                                            .items_center()
                                                            .gap(px(6.))
                                                            .child(
                                                                button(
                                                                    "change-password",
                                                                    "修改密码",
                                                                    true,
                                                                )
                                                                .on_click(cx.listener(
                                                                    move |view, _, _, cx| {
                                                                        view.open_password(
                                                                            Some(
                                                                                open_policy.clone(),
                                                                            ),
                                                                            cx,
                                                                        );
                                                                    },
                                                                )),
                                                            )
                                                            .child(
                                                                button(
                                                                    "failure-open-logs",
                                                                    "日志",
                                                                    false,
                                                                )
                                                                .on_click(cx.listener(
                                                                    |view, _, _, cx| {
                                                                        view.open_logs(cx);
                                                                    },
                                                                )),
                                                            ),
                                                    ),
                                            )
                                        } else {
                                            s.when_some(failure_detail, |s, detail| {
                                                s.child(
                                                    div()
                                                        .p(px(10.))
                                                        .border_1()
                                                        .border_color(rgb(0x7c3438))
                                                        .bg(rgb(0x2c181a))
                                                        .flex()
                                                        .items_center()
                                                        .justify_between()
                                                        .gap(px(8.))
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w_0()
                                                                .text_color(rgb(0xfca5a5))
                                                                .child(detail),
                                                        )
                                                        .child(
                                                            button(
                                                                "failure-open-logs",
                                                                "查看日志",
                                                                false,
                                                            )
                                                            .on_click(cx.listener(
                                                                |view, _, _, cx| {
                                                                    view.open_logs(cx);
                                                                },
                                                            )),
                                                        ),
                                                )
                                            })
                                        }
                                    },
                                )
                                .when(active_challenge.is_none(), |s| {
                                    let is_cancel = phase == Some(Phase::Connecting);
                                    s.child(
                                        div().flex().gap(px(8.)).child(
                                            Button::new("connect")
                                                .label(connect_label)
                                                .when(!is_cancel, |button| button.primary())
                                                .rounded_none()
                                                .h(px(36.))
                                                .flex_1()
                                                .loading(loading)
                                                .disabled(!can_connect && !can_disconnect)
                                                .on_click(cx.listener(|view, _, window, cx| {
                                                    view.startup_pending = false;
                                                    let can_disconnect = view
                                                        .controller
                                                        .live
                                                        .lock()
                                                        .is_ok_and(|s| s.can_disconnect());
                                                    if can_disconnect {
                                                        view.controller.disconnect();
                                                        cx.notify();
                                                    } else {
                                                        view.connect(window, cx);
                                                    }
                                                })),
                                        ),
                                    )
                                })
                                .when(self.tailscale_client,|s| {
                                    s.child(div().text_color(rgb(0x91a2b4)).child("使用已部署的 Tailscale 子网出口；请先安装并登录 Tailscale。"))
                                      .when_some(self.tailscale_summary.clone(),|s,summary|s.child(format!("最近检查：{} 个在线出口，{} 条已批准 IPv4 路由",summary.routers,summary.routes)))
                                })
                                .when_some(reminder_policy, |s, policy| {
                                    let open_policy = policy.clone();
                                    s.child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(8.))
                                            .text_color(rgb(0xe1ad68))
                                            .child(policy.message())
                                            .child(
                                                button("reminder-change-password", "修改密码", true)
                                                    .on_click(cx.listener(move |view, _, _, cx| {
                                                        view.open_password(
                                                            Some(open_policy.clone()),
                                                            cx,
                                                        );
                                                    })),
                                            ),
                                    )
                                })
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .child(
                                            toggle("auto-update", "自动检查更新", self.auto_update)
                                                .on_click(cx.listener(|view, _, _, cx| {
                                                    if view
                                                        .controller
                                                        .live
                                                        .lock()
                                                        .ok()
                                                        .is_some_and(|s| s.busy)
                                                    {
                                                        return;
                                                    }
                                                    view.auto_update = !view.auto_update;
                                                    if view.auto_update {
                                                        updates::check(view.updates.clone());
                                                    }
                                                    view.persist(cx);
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            button(
                                                "advanced",
                                                if self.advanced {
                                                    "收起高级设置"
                                                } else {
                                                    "高级设置"
                                                },
                                                false,
                                            )
                                            .on_click(
                                                cx.listener(|view, _, _, cx| {
                                                    view.advanced = !view.advanced;
                                                    cx.notify();
                                                }),
                                            ),
                                        ),
                                )
                                .when(self.advanced, |s| {
                                    s.child(
                                        div()
                                            .w_full()
                                            .min_w_0()
                                            .flex()
                                            .flex_col()
                                            .gap(px(12.))
                                            .border_t_1()
                                            .border_color(rgb(0x303e4e))
                                            .pt(px(12.))
                                            .child(toggle("tailscale-client","Tailscale 客户端模式",self.tailscale_client)
                                                .on_click(cx.listener(|view,_,_,cx|view.switch_tailscale(cx))))
                                            .child(field("Tailscale 子网出口（可选）",&self.tailscale_router))
                                            .child(div().text_color(rgb(0x91a2b4)).child("开启后接收已批准的 IPv4 子网路由，并停用本机 VPN 自动登录。关闭时恢复原来的路由接收设置。"))
                                            .child(
                                                button(
                                                    "manual-change-password",
                                                    "修改 VPN 密码",
                                                    false,
                                                )
                                                .on_click(cx.listener(|view, _, _, cx| {
                                                    view.open_password(None, cx);
                                                })),
                                            )
                                            .child(
                                                button("save-settings", "保存设置", false)
                                                    .on_click(cx.listener(|view, _, _, cx| {
                                                        view.persist(cx)
                                                    })),
                                            ),
                                    )
                                }),
                        )
                    })
                    .when(update.can_install(), |s| {
                        s.child(
                            div()
                                .mt(px(12.))
                                .text_color(rgb(0x91a2b4))
                                .child("一键更新会下载新版、断开 VPN，并安装重启应用。"),
                        )
                    })
                    .when_some(notice, |s, notice| {
                        s.child(div().mt(px(12.)).text_color(rgb(0xe1ad68)).child(notice))
                    })
                    .when(matches!(update, UpdateState::Failed { .. }), |s| {
                        if let UpdateState::Failed { message, .. } = update {
                            s.child(div().mt(px(12.)).text_color(rgb(0xe1ad68)).child(message))
                        } else {
                            s
                        }
                    })
                    .when_some(manual_update_url, |s, url| {
                        s.child(
                            button("manual-update", "手动下载安装包", false)
                                .on_click(cx.listener(move |_, _, _, cx| cx.open_url(&url))),
                        )
                    }),
            )
            .child(
                div()
                    .h(px(32.))
                    .flex_shrink_0()
                    .px(px(12.))
                    .flex()
                    .items_center()
                    .justify_between()
                    .bg(rgb(0x18212c))
                    .border_t_1()
                    .border_color(rgb(0x303e4e))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(div().size(px(7.)).bg(rgb(color)))
                            .child(div().text_color(rgb(color)).child(state))
                            .child(
                                div()
                                    .text_color(rgb(0x9babb9))
                                    .child(format!("v{}", env!("CARGO_PKG_VERSION"))),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .text_color(rgb(if readiness == Readiness::Ready {
                                0x72cfa7
                            } else {
                                0xe1ad68
                            }))
                            .child(readiness.label())
                            .when(readiness == Readiness::Failed, |s| {
                                s.child(
                                    Button::new("retry-prepare")
                                        .label("重试")
                                        .small()
                                        .rounded_none()
                                        .on_click(cx.listener(|view, _, _, cx| {
                                            view.controller.retry();
                                            cx.notify();
                                        })),
                                )
                            }),
                    ),
            )
    }
}

struct AboutView;
impl Render for AboutView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .bg(rgb(0x10161e))
            .text_color(rgb(0xdce6ee))
            .p(px(20.))
            .flex()
            .flex_col()
            .gap(px(14.))
            .child(
                div()
                    .text_size(px(20.))
                    .font_weight(FontWeight::BOLD)
                    .child("EasyConnect Rust"),
            )
            .child(format!("版本 {} · CLI + GUI", env!("CARGO_PKG_VERSION")))
            .child(format!("开发者：{AUTHOR} / class-undefined"))
            .child(
                button("project", "项目主页", false).on_click(cx.listener(|_, _, _, cx| {
                    cx.open_url("https://github.com/class-undefined/easy-connect")
                })),
            )
    }
}
impl Desktop {
    fn open_about(&mut self, cx: &mut Context<Self>) {
        cx.activate(true);
        if let Some(handle) = self.about_window
            && handle
                .update(cx, |_, window, _| window.activate_window())
                .is_ok()
        {
            return;
        }
        let bounds = Bounds::centered(None, size(px(350.), px(220.)), cx);
        match cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("关于 EasyConnect".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |window, cx| {
                let view = cx.new(|_| AboutView);
                cx.new(|cx| Root::new(view, window, cx))
            },
        ) {
            Ok(handle) => self.about_window = Some(handle.into()),
            Err(error) => {
                if let Ok(mut live) = self.controller.live.lock() {
                    live.notice = Some(error.to_string());
                }
            }
        }
    }
}

struct DesktopAssets;
impl gpui::AssetSource for DesktopAssets {
    fn load(&self, path: &str) -> Result<Option<std::borrow::Cow<'static, [u8]>>> {
        Ok((path == "icons/loader.svg")
            .then(|| std::borrow::Cow::Borrowed(include_bytes!("../assets/loader.svg").as_slice())))
    }
    fn list(&self, path: &str) -> Result<Vec<gpui::SharedString>> {
        Ok(if "icons/loader.svg".starts_with(path) {
            vec!["icons/loader.svg".into()]
        } else {
            vec![]
        })
    }
}

pub fn run() -> Result<()> {
    Application::new().with_assets(DesktopAssets).run(|cx| {
        gpui_component::init(cx);
        Theme::change(ThemeMode::Dark, None, cx);
        let theme = Theme::global_mut(cx);
        theme.radius = px(0.);
        theme.radius_lg = px(0.);
        theme.shadow = false;
        theme.font_size = px(12.);
        theme.colors.background = rgb(0x10161e).into();
        theme.colors.foreground = rgb(0xdce6ee).into();
        theme.colors.border = rgb(0x303e4e).into();
        theme.colors.input = rgb(0x405064).into();
        theme.colors.primary = rgb(0x6bc9f3).into();
        theme.colors.ring = rgb(0x6bc9f3).into();
        theme.colors.caret = rgb(0x6bc9f3).into();
        theme.colors.muted_foreground = rgb(0x91a2b4).into();
        let bounds = Bounds::centered(None, size(px(440.), px(440.)), cx);
        let result = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(420.), px(390.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("EasyConnect".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |window, cx| {
                let view = cx
                    .new(|cx| Desktop::new(window, cx).expect("desktop UI initialization failed"));
                cx.new(|cx| Root::new(view, window, cx))
            },
        );
        if let Err(error) = result {
            eprintln!("Cannot open EasyConnect: {error}");
            cx.quit();
        }
        cx.activate(true);
    });
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forced_password_policy_auto_opens_once_per_attempt_and_resets_on_reconnect() {
        let expired = ec_compat::password::PasswordPolicy {
            mask: 2,
            min_length: 6,
            remaining_days: Some(0),
        };
        let reminder = ec_compat::password::PasswordPolicy {
            mask: 4,
            min_length: 6,
            remaining_days: Some(5),
        };
        let mut handled = false;
        assert!(!should_auto_open_password(
            false,
            Some(Phase::Failed),
            Some(&reminder),
            &mut handled,
            None,
            10
        ));
        assert!(!handled);
        assert!(should_auto_open_password(
            false,
            Some(Phase::Failed),
            Some(&expired),
            &mut handled,
            None,
            10
        ));
        assert!(handled);
        // Subsequent ticks for the same failed attempt must not reopen a closed window.
        assert!(!should_auto_open_password(
            false,
            Some(Phase::Failed),
            Some(&expired),
            &mut handled,
            None,
            10
        ));
        // Starting a new connection resets the latch so another forced failure pops up again.
        assert!(!should_auto_open_password(
            false,
            Some(Phase::Connecting),
            None,
            &mut handled,
            None,
            11
        ));
        assert!(!handled);
        // After a successful password change clears this log_seq, do not re-trigger.
        assert!(!should_auto_open_password(
            false,
            Some(Phase::Failed),
            Some(&expired),
            &mut handled,
            Some(12),
            12
        ));
        assert!(should_auto_open_password(
            false,
            Some(Phase::Failed),
            Some(&expired),
            &mut handled,
            Some(12),
            13
        ));
        assert!(!should_auto_open_password(
            true,
            Some(Phase::Failed),
            Some(&expired),
            &mut false,
            None,
            14
        ));
    }

    #[test]
    fn captcha_challenge_decodes_supported_images_and_rejects_invalid_payloads() {
        let png_bytes = b"\x89PNG\r\n\x1a\nfake";
        let valid = AuthChallengeInfo {
            id: 1,
            kind: AuthChallengeKind::GraphicCaptcha,
            prompt: None,
            error: None,
            can_refresh: true,
            cooldown_seconds: None,
            image_base64: Some(ec_compat::auth::encode_base64(png_bytes)),
            image_format: Some(CaptchaImageFormat::Png),
        };
        let image = gpui_image_from_challenge(&valid).unwrap();
        assert_eq!(image.format, ImageFormat::Png);
        assert_eq!(image.bytes, png_bytes);

        let invalid = AuthChallengeInfo {
            image_base64: Some("not-valid-b64!".into()),
            ..valid
        };
        assert!(gpui_image_from_challenge(&invalid).is_none());
    }

    #[test]
    fn log_content_remains_literal_in_the_selectable_view() {
        let lines = vec![
            "第二行\n第三行".into(),
            "[2026-10-13 12:34:56] <img src=\"https://example.com\"> & **原文**".into(),
        ];
        assert_eq!(
            log_html_entries(&lines),
            "<p>第二行<br>第三行</p><p>[2026-10-13 12:34:56] &lt;img src=\"https://example.com\"&gt; &amp; **原文**</p>"
        );
    }

    #[test]
    fn log_pagination_merges_initial_older_and_live_delta_newest_first() {
        let mut state = LogPageState {
            entries: Vec::new(),
            total: 0,
            synced_seq: 0,
        };
        state.apply(LogLoadMode::Reset, vec!["e5".into(), "e4".into()], 5, 5);
        assert_eq!(state.entries, vec!["e5", "e4"]);
        assert_eq!(state.total, 5);
        state.apply(
            LogLoadMode::AppendOlder,
            vec!["e3".into(), "e2".into()],
            5,
            5,
        );
        assert_eq!(state.entries, vec!["e5", "e4", "e3", "e2"]);
        state.apply(LogLoadMode::PrependDelta, vec!["e6".into()], 6, 6);
        assert_eq!(state.entries, vec!["e6", "e5", "e4", "e3", "e2"]);
        assert_eq!(state.total, 6);
        assert_eq!(state.synced_seq, 6);
    }

    #[test]
    fn preferences_never_serialize_passwords() {
        let value = serde_json::to_value(Preferences::default()).unwrap();
        assert!(value.get("password").is_none());
        assert!(serde_json::from_str::<Preferences>(r#"{"gateway":"https://example.com","username":"u","remember":true,"cert_sha256":"","password":"secret"}"#).is_err());
    }
    #[test]
    fn preferences_roundtrip_preserves_existing_certificate_trust() {
        let fresh = serde_json::to_string(&Preferences::default()).unwrap();
        assert!(!fresh.contains("cert_sha256"));
        assert!(serde_json::from_str::<Preferences>(&fresh).is_ok());
        let legacy: Preferences = serde_json::from_str(r#"{"gateway":"https://example.com","username":"user","remember":true,"cert_sha256":"saved-pin"}"#).unwrap();
        let saved = serde_json::to_string(&legacy).unwrap();
        assert_eq!(
            serde_json::from_str::<Preferences>(&saved)
                .unwrap()
                .cert_sha256,
            "saved-pin"
        );
    }
    #[test]
    fn old_preferences_preserve_credentials_choices_and_gain_update_detection() {
        let preferences: Preferences = serde_json::from_str(r#"{"gateway":"https://example.com","username":"user","remember":false,"cert_sha256":""}"#).unwrap();
        assert!(!preferences.remember);
        assert!(preferences.auto_login);
        assert!(preferences.auto_update);
        let defaults = Preferences::default();
        assert!(defaults.remember);
        assert!(defaults.auto_login);
        assert!(defaults.auto_update);
    }
    #[test]
    fn legacy_settings_do_not_enable_tailscale_or_restore_unowned_route_preferences() {
        let legacy: Preferences = serde_json::from_str(
            r#"{"gateway":"https://vpn.example.com","username":"user","remember":true}"#,
        )
        .unwrap();
        assert!(!legacy.tailscale_client);
        assert!(legacy.tailscale_routes_before.is_none());
        assert!(legacy.tailscale_router.is_empty());
        let defaults = Preferences::default();
        assert!(defaults.gateway.is_empty());
    }
}
