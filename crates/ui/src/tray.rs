// C31, C33: 系统托盘采用事件驱动回调（无 100ms 轮询，待机与纯净模式下零唤醒），支持一键纯净暂停与彻底退出停服。

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Arc;

use slint::ComponentHandle;

use crate::Overlay;

pub mod menu_id {
    pub const SHOW_HIDE: &str = "show_hide";
    pub const CLEAN_MODE: &str = "clean_mode";
    pub const TOGGLE_PAUSE: &str = "toggle_pause";
    pub const PROCESS_LIST: &str = "process_list";
    pub const ANALYSIS: &str = "analysis";
    pub const SETTINGS: &str = "settings";
    pub const QUIT: &str = "quit";
    pub const QUIT_WITH_SERVICE: &str = "quit_with_service";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    ShowHide,
    ToggleCleanMode,
    TogglePause,
    ProcessList,
    Analysis,
    Settings,
    Quit,
    QuitWithService,
}

const WM_APP_SET_CLEAN_MODE: u32 = 0x8000 + 1;

pub struct Tray {
    _thread: std::thread::JoinHandle<()>,
    rx: Receiver<TrayCommand>,
    tray_thread_id: Arc<AtomicU32>,
}

impl Tray {
    pub fn spawn(wake_ui: impl Fn() + Send + Sync + 'static) -> anyhow::Result<Self> {
        let (tx, rx) = std::sync::mpsc::channel();
        let tray_thread_id = Arc::new(AtomicU32::new(0));
        let tid_slot = Arc::clone(&tray_thread_id);
        let wake = Arc::new(wake_ui);

        let thread = std::thread::Builder::new()
            .name("find-stutter-tray".into())
            .spawn(move || {
                if let Err(e) = run_tray_loop(tx, tid_slot, wake) {
                    log::warn!("托盘图标启动失败: {}", e);
                }
            })?;

        Ok(Self {
            _thread: thread,
            rx,
            tray_thread_id,
        })
    }

    pub fn try_recv(&self) -> Option<TrayCommand> {
        self.rx.try_recv().ok()
    }

    // C33: 切换纯净模式时实时更新托盘菜单文案与悬停提示
    pub fn set_clean_mode(&self, active: bool) {
        let tid = self.tray_thread_id.load(Ordering::Acquire);
        if tid == 0 {
            return;
        }
        unsafe {
            let _ = windows::Win32::UI::WindowsAndMessaging::PostThreadMessageW(
                tid,
                WM_APP_SET_CLEAN_MODE,
                windows::Win32::Foundation::WPARAM(usize::from(active)),
                windows::Win32::Foundation::LPARAM(0),
            );
        }
    }
}

fn run_tray_loop(
    tx: Sender<TrayCommand>,
    tid_slot: Arc<AtomicU32>,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> anyhow::Result<()> {
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, PeekMessageW, TranslateMessage, MSG, PM_NOREMOVE,
    };

    unsafe {
        // C33: 先创建线程消息队列，确保切换纯净模式时 PostThreadMessageW 立即可用
        let mut init_msg = MSG::default();
        let _ = PeekMessageW(&mut init_msg, None, 0, 0, PM_NOREMOVE);
        tid_slot.store(GetCurrentThreadId(), Ordering::Release);
    }

    let (menu, clean_item) = build_menu()?;
    let icon = build_icon()?;
    let tray = tray_icon::TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("find-stutter 系统卡顿监控")
        .with_icon(icon)
        .build()?;

    let tx_shared = Arc::new(std::sync::Mutex::new(tx));
    let tx_menu = Arc::clone(&tx_shared);
    let wake_menu = Arc::clone(&wake);
    tray_icon::menu::MenuEvent::set_event_handler(Some(Arc::new(
        move |ev: tray_icon::menu::MenuEvent| {
            let cmd = match ev.id().0.as_str() {
                menu_id::SHOW_HIDE => Some(TrayCommand::ShowHide),
                menu_id::CLEAN_MODE => Some(TrayCommand::ToggleCleanMode),
                menu_id::TOGGLE_PAUSE => Some(TrayCommand::TogglePause),
                menu_id::PROCESS_LIST => Some(TrayCommand::ProcessList),
                menu_id::ANALYSIS => Some(TrayCommand::Analysis),
                menu_id::SETTINGS => Some(TrayCommand::Settings),
                menu_id::QUIT => Some(TrayCommand::Quit),
                menu_id::QUIT_WITH_SERVICE => Some(TrayCommand::QuitWithService),
                _ => None,
            };
            if let Some(cmd) = cmd {
                if let Ok(guard) = tx_menu.lock() {
                    let _ = guard.send(cmd);
                }
                wake_menu();
            }
        },
    )));

    let tx_tray = tx_shared;
    let wake_tray = wake;
    tray_icon::TrayIconEvent::set_event_handler(Some(move |ev: tray_icon::TrayIconEvent| {
        use tray_icon::MouseButtonState;
        if let tray_icon::TrayIconEvent::Click {
            button: tray_icon::MouseButton::Left,
            button_state: MouseButtonState::Up,
            ..
        } = ev
        {
            if let Ok(guard) = tx_tray.lock() {
                let _ = guard.send(TrayCommand::ShowHide);
            }
            wake_tray();
        }
    }));

    unsafe {
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            if msg.message == WM_APP_SET_CLEAN_MODE {
                let active = msg.wParam.0 != 0;
                if active {
                    clean_item.set_text("✓ 退出纯净模式（恢复监控）");
                    let _ = tray.set_tooltip(Some("find-stutter（纯净暂停中 · 点击托盘恢复）"));
                } else {
                    clean_item.set_text("纯净模式（隐藏并暂停）");
                    let _ = tray.set_tooltip(Some("find-stutter 系统卡顿监控"));
                }
                continue;
            }
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

fn build_menu() -> anyhow::Result<(tray_icon::menu::Menu, tray_icon::menu::MenuItem)> {
    use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};

    let menu = Menu::new();
    let show_hide = MenuItem::with_id(menu_id::SHOW_HIDE, "显示/隐藏悬浮窗", true, None);
    let clean_mode = MenuItem::with_id(menu_id::CLEAN_MODE, "纯净模式（隐藏并暂停）", true, None);
    let toggle_pause = MenuItem::with_id(menu_id::TOGGLE_PAUSE, "暂停/恢复刷新", true, None);
    let sep1 = PredefinedMenuItem::separator();
    let process_list = MenuItem::with_id(menu_id::PROCESS_LIST, "进程详情", true, None);
    let analysis = MenuItem::with_id(menu_id::ANALYSIS, "卡顿分析", true, None);
    let settings = MenuItem::with_id(menu_id::SETTINGS, "设置…", true, None);
    let sep2 = PredefinedMenuItem::separator();
    let quit = MenuItem::with_id(menu_id::QUIT, "退出（仅关闭界面）", true, None);
    let quit_with_service = MenuItem::with_id(
        menu_id::QUIT_WITH_SERVICE,
        "彻底退出（停后台服务）",
        true,
        None,
    );
    menu.append_items(&[
        &show_hide,
        &clean_mode,
        &toggle_pause,
        &sep1,
        &process_list,
        &analysis,
        &settings,
        &sep2,
        &quit,
        &quit_with_service,
    ])?;
    Ok((menu, clean_mode))
}

fn build_icon() -> anyhow::Result<tray_icon::Icon> {
    let image = slint::Image::load_from_svg_data(include_bytes!("../assets/find-stutter.svg"))?;
    let pixels = image
        .to_rgba8()
        .ok_or_else(|| anyhow::anyhow!("could not rasterize the tray icon"))?;
    Ok(tray_icon::Icon::from_rgba(
        pixels.as_bytes().to_vec(),
        pixels.width(),
        pixels.height(),
    )?)
}

pub fn apply_command(
    ui: &Overlay,
    state: &parking_lot::Mutex<crate::overlay::OverlayState>,
    cmd: TrayCommand,
    is_clean_mode: bool,
    toggle_clean_mode: impl FnOnce(),
    open_process: impl FnOnce(),
    open_analysis: impl FnOnce(),
    open_settings: impl FnOnce(String),
    quit_with_service: impl FnOnce(),
) {
    match cmd {
        TrayCommand::ShowHide => {
            if is_clean_mode {
                toggle_clean_mode();
            } else if ui.window().is_visible() {
                log::info!("托盘：隐藏悬浮窗");
                ui.hide().ok();
            } else {
                log::info!("托盘：显示悬浮窗");
                ui.show().ok();
            }
        }
        TrayCommand::ToggleCleanMode => toggle_clean_mode(),
        TrayCommand::TogglePause => {
            if is_clean_mode {
                toggle_clean_mode();
            } else {
                let mut s = state.lock();
                s.paused = !s.paused;
                crate::overlay::apply_metrics(ui, &mut s);
                log::info!(
                    "托盘暂停监控: {}",
                    if s.paused { "暂停" } else { "恢复" }
                );
            }
        }
        TrayCommand::ProcessList => open_process(),
        TrayCommand::Analysis => open_analysis(),
        TrayCommand::Settings => {
            let active = state.lock().skin().id.clone();
            open_settings(active);
        }
        TrayCommand::Quit => {
            log::info!("托盘：仅退出界面");
            let _ = slint::quit_event_loop();
        }
        TrayCommand::QuitWithService => quit_with_service(),
    }
}
