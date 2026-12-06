use std::sync::mpsc::{Receiver, Sender};

use slint::ComponentHandle;

use crate::Overlay;


pub mod menu_id {
    pub const SHOW_HIDE: &str = "show_hide";
    pub const TOGGLE_PAUSE: &str = "toggle_pause";
    pub const PROCESS_LIST: &str = "process_list";
    pub const ANALYSIS: &str = "analysis";
    pub const SETTINGS: &str = "settings";
    pub const QUIT: &str = "quit";
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {

    ShowHide,

    TogglePause,

    ProcessList,

    Analysis,

    Settings,

    Quit,
}


pub struct Tray {

    _thread: std::thread::JoinHandle<()>,

    rx: Receiver<TrayCommand>,

    #[allow(dead_code)]
    tx: Sender<TrayCommand>,
}

impl Tray {


    pub fn spawn() -> anyhow::Result<Self> {
        let (tx, rx) = std::sync::mpsc::channel();

        #[cfg(windows)]
        let thread = {
            let tx = tx.clone();
            std::thread::Builder::new()
                .name("find-stutter-tray".into())
                .spawn(move || {
                    if let Err(e) = run_tray_loop(tx) {
                        log::warn!("托盘图标启动失败: {}", e);
                    }
                })?
        };

        #[cfg(not(windows))]
        let thread = {
            let _ = tx;
            std::thread::Builder::new()
                .name("find-stutter-tray".into())
                .spawn(|| {})?
        };

        Ok(Self { _thread: thread, rx, tx })
    }


    pub fn try_recv(&self) -> Option<TrayCommand> {
        self.rx.try_recv().ok()
    }
}

#[cfg(windows)]
fn run_tray_loop(tx: Sender<TrayCommand>) -> anyhow::Result<()> {
    use windows::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, GetMessageW, TranslateMessage, MSG,
    };


    let menu = build_menu()?;


    let icon = build_icon()?;
    let tray = tray_icon::TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_tooltip("find-stutter 系统卡顿监控")
        .with_icon(icon)
        .build()?;
    let _tray = tray;


    let tx_menu = tx.clone();
    let tx_tray = tx.clone();
    std::thread::Builder::new()
        .name("find-stutter-tray-events".into())
        .spawn(move || {
            loop {

                if let Ok(ev) = tray_icon::menu::MenuEvent::receiver().try_recv() {
                    let cmd = match ev.id().0.as_str() {
                        menu_id::SHOW_HIDE => Some(TrayCommand::ShowHide),
                        menu_id::TOGGLE_PAUSE => Some(TrayCommand::TogglePause),
                        menu_id::PROCESS_LIST => Some(TrayCommand::ProcessList),
                        menu_id::ANALYSIS => Some(TrayCommand::Analysis),
                        menu_id::SETTINGS => Some(TrayCommand::Settings),
                        menu_id::QUIT => Some(TrayCommand::Quit),
                        _ => None,
                    };
                    if let Some(cmd) = cmd {
                        let _ = tx_menu.send(cmd);
                    }
                }

                if let Ok(ev) = tray_icon::TrayIconEvent::receiver().try_recv() {
                    use tray_icon::MouseButtonState;
                    if let tray_icon::TrayIconEvent::Click {
                        button: tray_icon::MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = ev
                    {
                        let _ = tx_tray.send(TrayCommand::ShowHide);
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        })?;


    unsafe {
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn build_menu() -> anyhow::Result<tray_icon::menu::Menu> {
    use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};

    let menu = Menu::new();
    let show_hide = MenuItem::with_id(menu_id::SHOW_HIDE, "显示/隐藏悬浮窗", true, None);
    let toggle_pause = MenuItem::with_id(menu_id::TOGGLE_PAUSE, "暂停/恢复监控", true, None);
    let process_list = MenuItem::with_id(menu_id::PROCESS_LIST, "进程详情", true, None);
    let analysis = MenuItem::with_id(menu_id::ANALYSIS, "卡顿分析", true, None);
    let settings = MenuItem::with_id(menu_id::SETTINGS, "设置…", true, None);
    let sep = PredefinedMenuItem::separator();
    let quit = MenuItem::with_id(menu_id::QUIT, "退出", true, None);
    menu.append_items(&[
        &show_hide,
        &toggle_pause,
        &process_list,
        &analysis,
        &settings,
        &sep,
        &quit,
    ])?;
    Ok(menu)
}

#[cfg(windows)]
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
    state: &mut crate::overlay::OverlayState,
    cmd: TrayCommand,
    open_process: impl FnOnce(),
    open_analysis: impl FnOnce(),
    // 传入当前皮肤 id 而不是让回调自己读 state，避免在持有锁时重入
    open_settings: impl FnOnce(String),
) {
    match cmd {
        TrayCommand::ShowHide => {
            if ui.window().is_visible() {
                log::info!("托盘：隐藏悬浮窗");
                ui.hide().ok();
            } else {
                log::info!("托盘：显示悬浮窗");
                ui.show().ok();
            }
        }
        TrayCommand::TogglePause => {
            state.paused = !state.paused;
            crate::overlay::apply_metrics(ui, state);
            log::info!(
                "托盘暂停监控: {}",
                if state.paused { "暂停" } else { "恢复" }
            );
        }
        TrayCommand::ProcessList => open_process(),
        TrayCommand::Analysis => open_analysis(),
        TrayCommand::Settings => open_settings(state.skin().id.clone()),
        TrayCommand::Quit => {

            log::info!("托盘：退出程序");
            let _ = slint::quit_event_loop();
        }
    }
}
