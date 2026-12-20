use super::*;
use ec_compat::auth::AuthChallengeResponse;
use ec_compat::password::PasswordPolicy;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{self, RecvTimeoutError, Sender},
};

#[derive(Default)]
struct PasswordTaskState {
    busy: bool,
    challenge: Option<AuthChallengeInfo>,
    error: Option<String>,
    revision: u64,
}

impl PasswordTaskState {
    fn bump(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }
}

pub(super) struct PasswordView {
    parent: gpui::WeakEntity<Desktop>,
    live: Arc<Mutex<Live>>,
    policy: Option<PasswordPolicy>,
    old: Entity<InputState>,
    new: Entity<InputState>,
    confirm: Entity<InputState>,
    challenge_input: Entity<InputState>,
    active_challenge_id: Option<u64>,
    challenge_image: Option<Arc<Image>>,
    challenge_error: Option<String>,
    error: Option<String>,
    task_state: Arc<Mutex<PasswordTaskState>>,
    last_task_revision: u64,
    response_tx: Option<Sender<AuthChallengeResponse>>,
    cancelled: Option<Arc<AtomicBool>>,
    _subscriptions: Vec<Subscription>,
    _poll: Option<Task<()>>,
}

impl Drop for PasswordView {
    fn drop(&mut self) {
        if let Some(flag) = &self.cancelled {
            flag.store(true, Ordering::Release);
        }
        self.response_tx = None;
    }
}

impl PasswordView {
    pub(super) fn set_policy(&mut self, policy: Option<PasswordPolicy>, cx: &mut Context<Self>) {
        if policy.is_some() {
            self.policy = policy;
            cx.notify();
        }
    }

    fn is_busy(&self) -> bool {
        self.task_state.lock().is_ok_and(|state| state.busy)
    }

    fn cancel_task(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(flag) = &self.cancelled {
            flag.store(true, Ordering::Release);
        }
        self.response_tx = None;
        self.active_challenge_id = None;
        self.challenge_image = None;
        self.challenge_error = None;
        self.challenge_input
            .update(cx, |s, cx| s.set_value("", window, cx));
        if let Ok(mut state) = self.task_state.lock() {
            state.challenge = None;
            state.bump();
        }
        cx.notify();
    }

    fn submit_challenge(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.active_challenge_id.is_none() {
            return;
        }
        let raw = Zeroizing::new(self.challenge_input.read(cx).value().to_string());
        let trimmed = Zeroizing::new(raw.trim().to_owned());
        if trimmed.is_empty() {
            self.challenge_error = Some("请输入验证码".into());
            cx.notify();
            return;
        }
        if let Some(tx) = &self.response_tx
            && tx.send(AuthChallengeResponse::Code(trimmed)).is_ok()
        {
            self.challenge_error = None;
            self.challenge_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        } else {
            self.challenge_error = Some("验证会话已结束，请重新提交修改密码".into());
        }
        cx.notify();
    }

    fn refresh_challenge(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.active_challenge_id.is_none() {
            return;
        }
        if let Some(tx) = &self.response_tx
            && tx.send(AuthChallengeResponse::Refresh).is_ok()
        {
            self.challenge_error = None;
            self.challenge_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        } else {
            self.challenge_error = Some("验证会话已结束，请重新提交修改密码".into());
        }
        cx.notify();
    }

    fn tick(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let (revision, challenge, task_error, busy) = self
            .task_state
            .lock()
            .map(|state| {
                (
                    state.revision,
                    state.challenge.clone(),
                    state.error.clone(),
                    state.busy,
                )
            })
            .unwrap_or((self.last_task_revision, None, None, false));
        if revision == self.last_task_revision {
            return false;
        }
        self.last_task_revision = revision;
        if let Some(challenge) = challenge {
            if self.active_challenge_id != Some(challenge.id) {
                self.active_challenge_id = Some(challenge.id);
                self.challenge_image = gpui_image_from_challenge(&challenge);
                self.challenge_error = None;
                self.challenge_input.update(cx, |s, cx| {
                    s.set_value("", window, cx);
                    s.focus(window, cx);
                });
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
        }
        if !busy {
            self.response_tx = None;
            self.cancelled = None;
            if let Some(err) = task_error {
                self.error = Some(err);
            }
        }
        true
    }

    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_busy() {
            return;
        }
        let old = Zeroizing::new(self.old.read(cx).value().to_string());
        let new = Zeroizing::new(self.new.read(cx).value().to_string());
        if new.as_str() != self.confirm.read(cx).value().as_ref() {
            self.error = Some("两次输入的新密码不一致".into());
            cx.notify();
            return;
        }
        if old.is_empty() || new.is_empty() {
            self.error = Some("请填写当前密码和新密码".into());
            cx.notify();
            return;
        }
        let preferences = match self.parent.update(cx, |parent, cx| parent.preferences(cx)) {
            Ok(prefs) => prefs,
            Err(_) => {
                self.error = Some("主窗口已关闭，请重新打开应用".into());
                cx.notify();
                return;
            }
        };
        if preferences.gateway.trim().is_empty() || preferences.username.trim().is_empty() {
            self.error = Some("请先在主窗口填写网关 URL 和 VPN 账号".into());
            cx.notify();
            return;
        }

        let (resp_tx, resp_rx) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        self.response_tx = Some(resp_tx);
        self.cancelled = Some(cancelled.clone());
        self.error = None;
        self.active_challenge_id = None;
        self.challenge_image = None;
        self.challenge_error = None;
        self.challenge_input
            .update(cx, |s, cx| s.set_value("", window, cx));

        if let Ok(mut state) = self.task_state.lock() {
            state.busy = true;
            state.challenge = None;
            state.error = None;
            state.bump();
            self.last_task_revision = state.revision;
        }

        let task_state = self.task_state.clone();
        let live = self.live.clone();
        std::thread::spawn(move || {
            let outcome = (|| -> Result<()> {
                if service::request(Request::Status).ok().is_some_and(|s| {
                    matches!(
                        s.phase,
                        Phase::Connected | Phase::Connecting | Phase::Stopping
                    )
                }) {
                    bail!("请先断开连接，再修改密码");
                }
                let pin = certificates::resolve(&preferences.gateway)?;
                let config = crate::cli::profile(&preferences.gateway, Some(&pin))?;
                let mut seq = 0_u64;
                ec_compat::password::change_password_interactive(
                    &config,
                    &preferences.username,
                    &old,
                    &new,
                    |challenge| {
                        if cancelled.load(Ordering::Acquire) {
                            return Err(ec_compat::Error("已取消修改密码".into()));
                        }
                        seq = seq.saturating_add(1);
                        let info = AuthChallengeInfo::from_challenge(seq, challenge);
                        if let Ok(mut state) = task_state.lock() {
                            state.challenge = Some(info);
                            state.bump();
                        }
                        let deadline = Instant::now() + Duration::from_secs(300);
                        loop {
                            if cancelled.load(Ordering::Acquire) {
                                return Err(ec_compat::Error("已取消修改密码".into()));
                            }
                            if Instant::now() >= deadline {
                                return Err(ec_compat::Error("等待验证码输入超时，请重试".into()));
                            }
                            match resp_rx.recv_timeout(Duration::from_millis(100)) {
                                Ok(response) => {
                                    if let Ok(mut state) = task_state.lock() {
                                        state.challenge = None;
                                        state.bump();
                                    }
                                    return Ok(response);
                                }
                                Err(RecvTimeoutError::Timeout) => continue,
                                Err(RecvTimeoutError::Disconnected) => {
                                    return Err(ec_compat::Error("已取消修改密码".into()));
                                }
                            }
                        }
                    },
                )?;
                let saved = save(&preferences, &new);
                if let Ok(mut state) = live.lock() {
                    state.replacement_password = Some(new);
                    state.notice = Some(match saved {
                        Ok(()) => "密码已更新，请点击「连接」重新登录".into(),
                        Err(error) => {
                            format!("密码已修改，但本地保存失败（{error:#}）；请用新密码连接")
                        }
                    });
                    state.bump();
                }
                Ok(())
            })();

            if let Ok(mut state) = task_state.lock() {
                state.busy = false;
                state.challenge = None;
                state.error = outcome.err().map(|error| format!("{error:#}"));
                state.bump();
            }
        });
        cx.notify();
    }
}

impl Render for PasswordView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let (busy, active_challenge) = self
            .task_state
            .lock()
            .map(|state| (state.busy, state.challenge.clone()))
            .unwrap_or((false, None));
        let policy_banner = self.policy.as_ref().map(|policy| {
            let requirements = policy.requirements();
            (policy.message(), requirements)
        });
        div()
            .id("password-change-view")
            .size_full()
            .overflow_y_scroll()
            .bg(rgb(0x10161e))
            .text_color(rgb(0xdce6ee))
            .text_size(px(12.))
            .p(px(16.))
            .flex()
            .flex_col()
            .gap(px(12.))
            .when_some(policy_banner, |s, (message, requirements)| {
                s.child(
                    div()
                        .p(px(10.))
                        .border_1()
                        .border_color(rgb(0x725734))
                        .bg(rgb(0x30271e))
                        .flex()
                        .flex_col()
                        .gap(px(4.))
                        .child(
                            div()
                                .font_weight(FontWeight::BOLD)
                                .text_color(rgb(0xe1ad68))
                                .child(message),
                        )
                        .when(!requirements.is_empty(), |s| {
                            s.child(
                                div()
                                    .text_color(rgb(0xcbd5e1))
                                    .child(requirements.join("；")),
                            )
                        }),
                )
            })
            .when(active_challenge.is_none(), |s| {
                s.child(field("当前密码", &self.old))
                    .child(field("新密码", &self.new))
                    .child(field("确认新密码", &self.confirm))
                    .when_some(self.error.clone(), |s, e| {
                        s.child(
                            div()
                                .p(px(8.))
                                .border_1()
                                .border_color(rgb(0x7c3438))
                                .bg(rgb(0x2c181a))
                                .text_size(px(12.))
                                .text_color(rgb(0xfca5a5))
                                .child(e),
                        )
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                Button::new("submit-password")
                                    .label(if busy {
                                        "正在修改…"
                                    } else {
                                        "修改密码"
                                    })
                                    .primary()
                                    .rounded_none()
                                    .h(px(36.))
                                    .flex_1()
                                    .loading(busy)
                                    .disabled(busy)
                                    .on_click(cx.listener(|view, _, window, cx| {
                                        view.submit(window, cx);
                                    })),
                            )
                            .when(busy, |s| {
                                s.child(
                                    Button::new("cancel-password")
                                        .label("取消")
                                        .rounded_none()
                                        .h(px(36.))
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.cancel_task(window, cx);
                                        })),
                                )
                            }),
                    )
            })
            .when_some(active_challenge, |s, challenge| {
                let is_graphic = challenge.kind == AuthChallengeKind::GraphicCaptcha;
                let is_sms = challenge.kind == AuthChallengeKind::Sms;
                let error_text = self.challenge_error.clone().or(challenge.error.clone());
                let captcha_image = self.challenge_image.clone();
                s.child(
                    div()
                        .id("password-challenge-panel")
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
                                .child(format!("改密验证 · {}", challenge.label())),
                        )
                        .when_some(challenge.prompt.clone(), |s, prompt| {
                            s.child(div().text_color(rgb(0x91a2b4)).child(prompt))
                        })
                        .when(is_graphic, |s| {
                            s.child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(10.))
                                    .child(
                                        div()
                                            .id("password-captcha-image-box")
                                            .w(px(156.))
                                            .h(px(48.))
                                            .border_1()
                                            .border_color(rgb(0x405064))
                                            .bg(rgb(0xf4f7fa))
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .cursor_pointer()
                                            .on_click(cx.listener(|view, _, window, cx| {
                                                view.refresh_challenge(window, cx);
                                            }))
                                            .when_some(captcha_image, |s, image| {
                                                s.child(
                                                    img(image)
                                                        .w(px(148.))
                                                        .h(px(42.))
                                                        .object_fit(ObjectFit::Contain),
                                                )
                                            }),
                                    )
                                    .child(
                                        button("password-refresh-captcha", "换一张", false)
                                            .on_click(cx.listener(|view, _, window, cx| {
                                                view.refresh_challenge(window, cx);
                                            })),
                                    ),
                            )
                        })
                        .child(field("验证码", &self.challenge_input))
                        .when_some(error_text, |s, message| {
                            s.child(div().text_color(rgb(0xe1ad68)).child(message))
                        })
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(
                                    Button::new("password-submit-challenge")
                                        .label("提交验证")
                                        .primary()
                                        .rounded_none()
                                        .h(px(34.))
                                        .flex_1()
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.submit_challenge(window, cx);
                                        })),
                                )
                                .when(is_sms && challenge.can_refresh, |s| {
                                    s.child(
                                        Button::new("password-resend-sms")
                                            .label("重新发送")
                                            .rounded_none()
                                            .h(px(34.))
                                            .on_click(cx.listener(|view, _, window, cx| {
                                                view.refresh_challenge(window, cx);
                                            })),
                                    )
                                })
                                .child(
                                    Button::new("password-cancel-challenge")
                                        .label("取消")
                                        .rounded_none()
                                        .h(px(34.))
                                        .on_click(cx.listener(|view, _, window, cx| {
                                            view.cancel_task(window, cx);
                                        })),
                                ),
                        ),
                )
            })
    }
}

impl Desktop {
    pub(super) fn open_password(&mut self, policy: Option<PasswordPolicy>, cx: &mut Context<Self>) {
        if self.tailscale_client {
            if let Ok(mut live) = self.controller.live.lock() {
                live.notice = Some("切换到 VPN 模式后才能修改 VPN 账号密码".into());
                live.bump();
            }
            return;
        }
        self.startup_pending = false;
        cx.activate(true);
        let existing_view = self.password_view.clone();
        if let Some(handle) = self.password_window
            && handle
                .update(cx, |_, window, cx| {
                    #[cfg(target_os = "windows")]
                    show_window(window, true);
                    window.activate_window();
                    if let Some(view) = &existing_view {
                        let _ = view.update(cx, |view, cx| view.set_policy(policy.clone(), cx));
                    }
                })
                .is_ok()
        {
            return;
        }
        self.password_window = None;
        self.password_view = None;
        let parent = cx.weak_entity();
        let live = self.controller.live.clone();
        let old = Zeroizing::new(self.password.read(cx).value().to_string());
        let has_old = !old.is_empty();
        let bounds = Bounds::centered(None, size(px(420.), px(420.)), cx);
        let mut created_view = None;
        match cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(380.), px(340.))),
                titlebar: Some(TitlebarOptions {
                    title: Some("修改 VPN 密码".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            |window, cx| {
                let old_input = cx.new(|cx| {
                    let mut s = InputState::new(window, cx).masked(true);
                    s.set_value(old.to_string(), window, cx);
                    s
                });
                let new_input = cx.new(|cx| InputState::new(window, cx).masked(true));
                let confirm_input = cx.new(|cx| InputState::new(window, cx).masked(true));
                let challenge_input =
                    cx.new(|cx| InputState::new(window, cx).placeholder("请输入验证码"));
                if has_old {
                    new_input.update(cx, |s, cx| s.focus(window, cx));
                } else {
                    old_input.update(cx, |s, cx| s.focus(window, cx));
                }
                let window_handle = window.window_handle();
                let view = cx.new(|cx| {
                    let confirm_sub = cx.subscribe_in(
                        &confirm_input,
                        window,
                        |view: &mut PasswordView, _, event: &InputEvent, window, cx| {
                            if matches!(event, InputEvent::PressEnter { .. }) {
                                view.submit(window, cx);
                            }
                        },
                    );
                    let challenge_sub = cx.subscribe_in(
                        &challenge_input,
                        window,
                        |view: &mut PasswordView, _, event: &InputEvent, window, cx| {
                            if matches!(event, InputEvent::PressEnter { .. }) {
                                view.submit_challenge(window, cx);
                            }
                        },
                    );
                    let mut view = PasswordView {
                        parent,
                        live,
                        policy,
                        old: old_input,
                        new: new_input,
                        confirm: confirm_input,
                        challenge_input,
                        active_challenge_id: None,
                        challenge_image: None,
                        challenge_error: None,
                        error: None,
                        task_state: Arc::new(Mutex::new(PasswordTaskState::default())),
                        last_task_revision: 0,
                        response_tx: None,
                        cancelled: None,
                        _subscriptions: vec![confirm_sub, challenge_sub],
                        _poll: None,
                    };
                    view._poll = Some(cx.spawn(async move |view, cx| {
                        loop {
                            cx.background_executor()
                                .timer(Duration::from_millis(100))
                                .await;
                            if view
                                .upgrade()
                                .ok_or_else(|| anyhow::anyhow!("password window closed"))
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
                    view
                });
                created_view = Some(view.downgrade());
                window.activate_window();
                cx.new(|cx| Root::new(view, window, cx))
            },
        ) {
            Ok(handle) => {
                self.password_window = Some(handle.into());
                self.password_view = created_view;
            }
            Err(error) => {
                if let Ok(mut live) = self.controller.live.lock() {
                    live.notice = Some(error.to_string());
                    live.bump();
                }
            }
        }
    }
}
