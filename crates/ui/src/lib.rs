pub mod analysis;
pub mod resource_page;
pub mod analytics;
pub mod app_split;
pub mod auto_start;
pub mod chart;
pub mod compare;
pub mod elevate;
pub mod hotreload;
pub mod kernel_diag;
pub mod logging;
pub mod notify;
pub mod overlay;
pub mod process_icons;
pub mod process_list;
pub mod reader;
pub mod settings;
pub mod skin;
pub mod taskbar;
pub mod traffic;
pub mod tray;
#[cfg(windows)]
mod tooltip;
mod desktop_probe;
mod usage_context;
pub mod window;


pub(crate) use chart::render_resource_chart;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use find_stutter_core::power::{PowerGate, WaitOutcome};
use parking_lot::Mutex;
use slint::{ComponentHandle, Timer};

use crate::overlay::OverlayState;
use crate::reader::{DbReader, PollResult};

type CloseCallback = Rc<RefCell<Option<Box<dyn Fn()>>>>;
type SavedWindowRect = Arc<std::sync::Mutex<Option<(i32,i32,i32,i32)>>>;
type ExitCallback = Rc<dyn Fn(Result<(),String>)>;

thread_local! {
    static UI_TRAY_DISPATCH: RefCell<Option<Rc<dyn Fn()>>> = RefCell::new(None);
    static UI_POWER_SYNC: RefCell<Option<Rc<dyn Fn()>>> = RefCell::new(None);
    static UI_FULL_EXIT_DONE: RefCell<Option<ExitCallback>> = RefCell::new(None);
    static UI_PRIVACY_STATUS: RefCell<Option<slint::Weak<crate::Settings>>> = const { RefCell::new(None) };
}

fn dispatch_tray_on_ui_thread() {
    let cb = UI_TRAY_DISPATCH.with(|slot| slot.borrow().clone());
    if let Some(cb) = cb {
        cb();
    }
}

fn sync_power_on_ui_thread() {
    let cb = UI_POWER_SYNC.with(|slot| slot.borrow().clone());
    if let Some(cb) = cb {
        cb();
    }
}

fn finish_full_exit_on_ui_thread(res: Result<(), String>) {
    let cb = UI_FULL_EXIT_DONE.with(|slot| slot.borrow().clone());
    if let Some(cb) = cb {
        cb(res);
    }
}

// 后台清除/清理线程完成后回到界面线程更新隐私页状态提示
fn set_privacy_status_on_ui_thread(msg: String) {
    UI_PRIVACY_STATUS.with(|slot| {
        if let Some(ui) = slot.borrow().as_ref().and_then(|w| w.upgrade()) {
            ui.set_privacy_status_text(msg.into());
        }
    });
}

fn build_monitor_settings_state(
    probe_ctrl: &desktop_probe::DesktopProbeController,
    full_exit_busy: &AtomicBool,
    show_event_badge: bool,
) -> settings::MonitorSettingsState {
    settings::MonitorSettingsState {
        probe_enabled: probe_ctrl.probe_enabled(),
        probe_ac_only: probe_ctrl.probe_ac_only(),
        probe_status_text: probe_ctrl.status_summary(),
        probe_status_level: probe_ctrl.status_level(),
        show_event_badge,
        clean_mode_active: probe_ctrl.is_clean_paused(),
        full_exit_busy: full_exit_busy.load(Ordering::Acquire),
    }
}

fn build_privacy_settings_state(status: String) -> settings::PrivacySettingsState {
    let prefs = skin::saved_privacy_prefs();
    settings::PrivacySettingsState {
        record_window_titles: prefs.record_window_titles,
        usage_context_enabled: prefs.usage_context_enabled,
        privacy_mode: prefs.privacy_mode,
        usage_retention_days: prefs.usage_retention_days as i32,
        export_redact: prefs.export_redact,
        privacy_status_text: status,
    }
}

slint::include_modules!();


const POLL_INTERVAL: Duration = Duration::from_millis(1000);


fn select_renderer() {
    if std::env::var_os("SLINT_BACKEND").is_some() {
        log::info!("检测到 SLINT_BACKEND，跳过渲染器默认选择");
        return;
    }
    match slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()
    {
        Ok(()) => log::info!("渲染后端: winit + software（软件光栅化）"),


        Err(e) => log::warn!("软件渲染器选择失败，回退 Slint 默认后端: {}", e),
    }
}


pub fn run() -> anyhow::Result<()> {


    logging::init();
    logging::install_panic_hook();

    select_renderer();

    let mut config = find_stutter_core::Config::load_or_default("config.toml");
    log::info!(
        "find-stutter overlay (P3 read-only) starting, db={}",
        config.storage.db_path
    );


    // 数据库位于受保护的 ProgramData 目录（普通用户只读）；界面状态文件切到用户级状态目录
    let state_dir = find_stutter_core::security::app_state_dir();
    if let Err(e) = std::fs::create_dir_all(&state_dir) {
        log::warn!("创建界面状态目录失败 ({}): {}", state_dir.display(), e);
    }
    match std::env::set_current_dir(&state_dir) {
        Ok(()) => log::info!("工作目录已切到用户状态目录: {}", state_dir.display()),
        Err(e) => log::warn!("切换工作目录失败 ({}): {}", state_dir.display(), e),
    }


    if config.ui.software_render {

        unsafe {
            std::env::set_var("SLINT_BACKEND", "winit-software");
        }
        log::info!("软件渲染模式已启用 (SLINT_BACKEND=winit-software)");
    }


    let auto = if config.ui.auto_start_service
        && !auto_start::auto_start_disabled()
    {
        auto_start::ensure_service_running(std::path::Path::new(&config.storage.db_path))
    } else {
        log::info!(
            "服务自动启动已关闭 (auto_start_service={}, FIND_STUTTER_SKIP_SERVICE={:?})",
            config.ui.auto_start_service,
            std::env::var_os("FIND_STUTTER_SKIP_SERVICE")
        );
        auto_start::AutoStartResult::Skipped
    };
    if auto.is_ok() {
        log::info!("后台服务: {}", auto.message());
    } else {
        log::warn!("后台服务: {}", auto.message());
    }


    let watcher = hotreload::ConfigWatcher::new("config.toml", "skins").unwrap_or_else(|e| {
        log::warn!("配置热加载 watcher 启动失败 ({}), 热更新禁用", e);
        hotreload::ConfigWatcher::disabled()
    });


    // 设置页选定的主题优先于 config.toml 里的默认值，换主题后重启仍沿用
    if let Some(saved) = skin::saved_skin()
        && saved != config.ui.skin {
            config.ui.skin = saved;
        }
    let skin_cfg = skin::SkinConfig::load(&config.ui.skin);
    let mut initial_state = OverlayState::new(skin_cfg);
    initial_state.show_event_badge = skin::saved_show_event_badge();
    let state = Arc::new(Mutex::new(initial_state));


    // C31, C32: 启动 Windows 现代待机与插电/电池状态监听，并加载持久化的高频探针偏好
    let (power_gate, _power_guard) = PowerGate::start_monitor();
    let saved_probe_prefs = skin::saved_stutter_probe_prefs();
    let probe_ctrl = desktop_probe::DesktopProbeController::new(
        Arc::clone(&power_gate),
        saved_probe_prefs,
    );
    state.lock().probe_pause_hint = probe_ctrl.paused_hint();
    let full_exit_busy = Arc::new(AtomicBool::new(false));

    let reader = Arc::new(DbReader::new(config.storage.db_path.clone()));
    usage_context::start(config.storage.db_path.clone(), Arc::clone(&probe_ctrl));
    desktop_probe::start(
        config.storage.db_path.clone(),
        config.detection.clone(),
        Arc::clone(&probe_ctrl),
    );


    let ui = Overlay::new()?;

    // C14: 告警条展开/收起让悬浮窗变高后，贴边的那一侧留在屏幕内
    let weak_ui_for_layout = ui.as_weak();
    ui.on_layout_resized(move |logical_w, logical_h| {
        if let Some(ui) = weak_ui_for_layout.upgrade() {
            crate::window::shift_overlay_for_size(ui.window(), logical_w, logical_h);
        }
    });


    let dragged = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dragged_for_move = dragged.clone();
    let weak_ui_for_drag = ui.as_weak();
    ui.on_drag_moved(move |dx, dy| {
        use slint::PhysicalPosition;
        if dx.abs() + dy.abs() > 3.0 {
            dragged_for_move.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(ui) = weak_ui_for_drag.upgrade() {
            let window = ui.window();
            let scale = window.scale_factor();
            let pos = window.position();

            let new_x = pos.x + (dx * scale) as i32;
            let new_y = pos.y + (dy * scale) as i32;
            window.set_position(PhysicalPosition::new(new_x, new_y));
        }
    });


    let snap_enabled = config.ui.snap_enabled;
    let snap_threshold = config.ui.snap_threshold;
    let weak_ui_for_drag_end = ui.as_weak();
    ui.on_drag_ended(move || {
        if !dragged.swap(false, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        if !snap_enabled {
            return;
        }
        if let Some(ui) = weak_ui_for_drag_end.upgrade()
            && crate::window::snap_to_work_area(ui.window(), snap_threshold) {
                log::info!("贴边吸附：已吸附到工作区边缘");
            }
    });
    #[cfg(windows)]
    tooltip::attach(&ui);
    {
        let mut s = state.lock();
        overlay::apply_metrics(&ui, &mut s);
    }
    ui.show()?;


    crate::window::ensure_tool_window_for(ui.window());


    let weak_ui_for_menu = ui.as_weak();
    let state_for_menu = state.clone();


    let tray_ok = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tray_ok_for_menu = tray_ok.clone();

    let proc_highlight_pct = config.ui.process_highlight_pct;
    let proc_handle_threshold = config.detection.handle_leak_threshold;
    let proc_refresh_ms = config.ui.process_refresh_ms;

    let proc_db_path = std::path::PathBuf::from(&config.storage.db_path);

    let process_win: std::rc::Rc<
        std::sync::Mutex<Option<std::rc::Rc<crate::process_list::ProcessListWindow>>>,
    > = std::rc::Rc::new(std::sync::Mutex::new(None));
    // C5: 统一复用单一「进程详情」主窗口，任何入口唤起都直接找回并带到最前，避免生成多个被压住的重复窗口
    let open_process = {
        let slot_holder = process_win.clone();
        let anchor = ui.as_weak();
        Rc::new(move |sort_col: Option<&str>, current_name: Option<&str>| {
            let anchor_ui = anchor.upgrade();
            let anchor_win = anchor_ui.as_ref().map(|ui| ui.window());
            let mut slot = slot_holder.lock().unwrap();
            if let Some(window) = slot.as_ref() {
                if let Some(name) = current_name {
                    window.navigate_current_process(name, anchor_win);
                } else {
                    window.focus_with_sort(sort_col, anchor_win);
                }
                return;
            }
            match crate::process_list::ProcessListWindow::show(
                proc_highlight_pct,
                proc_handle_threshold,
                proc_refresh_ms,
                false,
                false,
                sort_col.unwrap_or(""),
                Some(proc_db_path.clone()),
                anchor_win,
            ) {
                Ok(window) => {
                    if let Some(name) = current_name {
                        window.navigate_current_process(name, anchor_win);
                    }
                    let window_arc = Rc::new(window);
                    let closed_id = window_arc.id();
                    let slot_for_close = slot_holder.clone();
                    window_arc.set_on_closed(move || {
                        let slot_drop = slot_for_close.clone();
                        slint::Timer::single_shot(Duration::from_millis(10), move || {
                            let mut guard = slot_drop.lock().unwrap();
                            if guard.as_ref().is_some_and(|w| w.id() == closed_id) {
                                *guard = None;
                                drop(guard);
                                crate::process_list::release_closed_process_list_memory();
                                find_stutter_core::win32::trim_process_memory();
                            }
                        });
                    });
                    log::info!("进程详情窗口已打开");
                    *slot = Some(window_arc);
                }
                Err(e) => log::warn!("进程详情窗口打开失败: {}", e),
            }
        })
    };

    // 二级页面「返回详情」统一回到这个入口：复用已在的窗口，窗口被关掉时重新创建
    crate::process_list::set_reveal_process_list_hook({
        let open_process = open_process.clone();
        Rc::new(move || open_process(None, None))
    });

    let analysis_win: std::rc::Rc<
        std::sync::Mutex<Option<std::rc::Rc<crate::analysis::AnalysisWindow>>>,
    > = std::rc::Rc::new(std::sync::Mutex::new(None));

    let settings_win: std::rc::Rc<
        std::sync::Mutex<Option<std::rc::Rc<crate::settings::SettingsWindow>>>,
    > = std::rc::Rc::new(std::sync::Mutex::new(None));
    let traffic_win: std::rc::Rc<
        std::sync::Mutex<Option<std::rc::Rc<crate::traffic::TrafficStatsWindow>>>,
    > = std::rc::Rc::new(std::sync::Mutex::new(None));

    let tray_slot: std::rc::Rc<std::sync::Mutex<Option<std::rc::Rc<crate::tray::Tray>>>> =
        std::rc::Rc::new(std::sync::Mutex::new(None));
    let taskbar_slot: std::rc::Rc<
        std::sync::Mutex<Option<std::rc::Rc<crate::taskbar::TaskbarWindow>>>,
    > = std::rc::Rc::new(std::sync::Mutex::new(None));
    let timer = Rc::new(Timer::default());

    let sync_settings_monitor = {
        let slot_holder = settings_win.clone();
        let analysis_holder = analysis_win.clone();
        let state_holder = state.clone();
        let weak_ui = ui.as_weak();
        let probe_ctrl = Arc::clone(&probe_ctrl);
        let full_exit_busy = Arc::clone(&full_exit_busy);
        Rc::new(move || {
            let show_event_badge = {
                let mut s = state_holder.lock();
                s.probe_pause_hint = probe_ctrl.paused_hint();
                let show = s.show_event_badge;
                if !probe_ctrl.is_clean_paused()
                    && let Some(ui) = weak_ui.upgrade() {
                        overlay::apply_metrics(&ui, &mut s);
                    }
                show
            };
            let monitor =
                build_monitor_settings_state(&probe_ctrl, &full_exit_busy, show_event_badge);
            if let Some(window) = slot_holder.lock().unwrap().as_ref() {
                window.sync_monitor(&monitor);
            }
            // C32, C33: 同步更新卡顿分析页上的实时探针状态徽章与空态说明
            if let Some(window) = analysis_holder.lock().unwrap().as_ref() {
                window.sync_probe_status(&monitor.probe_status_text, monitor.probe_status_level);
            }
        })
    };

    // C33: 考试/纯净暂停模式（隐藏悬浮窗、关闭二级/对比浮窗并暂停全部监控与提醒、安静驻留托盘；再次触发一键恢复）
    let set_clean_mode = {
        let weak_ui = ui.as_weak();
        let state_holder = state.clone();
        let probe_ctrl = Arc::clone(&probe_ctrl);
        let tray_slot = tray_slot.clone();
        let taskbar_slot = taskbar_slot.clone();
        let settings_slot = settings_win.clone();
        let process_slot = process_win.clone();
        let analysis_slot = analysis_win.clone();
        let traffic_slot = traffic_win.clone();
        let timer = Rc::clone(&timer);
        let sync_settings_monitor = Rc::clone(&sync_settings_monitor);
        let previous=std::cell::Cell::new((false,false));
        Rc::new(move |active: bool| {
            if active==probe_ctrl.is_clean_paused(){return;}
            if active{
                previous.set((weak_ui.upgrade().is_some_and(|ui|ui.window().is_visible()),
                    taskbar_slot.lock().unwrap().as_ref().is_some_and(|tb|tb.window().is_visible())));
            }
            probe_ctrl.set_clean_paused(active);
            {
                let mut s = state_holder.lock();
                s.paused = active;
                s.clear_stutter_flash();
            }
            if let Some(tray) = tray_slot.lock().unwrap().as_ref() {
                tray.set_clean_mode(active);
            }
            if active {
                log::info!("纯净暂停模式：已开启（隐藏悬浮窗、关闭二级窗口并暂停全部监控）");
                timer.stop();
                if let Some(ui) = weak_ui.upgrade() {
                    ui.invoke_tooltip_hover(false);
                    let _ = ui.hide();
                }
                if let Some(tb) = taskbar_slot.lock().unwrap().as_ref() {
                    let _ = tb.window().hide();
                }
                if let Some(sw) = settings_slot.lock().unwrap().as_ref() {
                    sw.hide();
                }
                crate::process_list::close_compare_float_if_open();
                if let Some(pw) = process_slot.lock().unwrap().take() {
                    let _ = pw.window().hide();
                    drop(pw);
                    crate::process_list::release_closed_process_list_memory();
                }
                if let Some(aw) = analysis_slot.lock().unwrap().take() {
                    let _ = aw.window().hide();
                }
                if let Some(tw) = traffic_slot.lock().unwrap().take() {
                    let _ = tw.window().hide();
                }
                find_stutter_core::win32::trim_process_memory();
            } else {
                log::info!("纯净暂停模式：已恢复监控与悬浮窗");
                if previous.get().0 && let Some(ui) = weak_ui.upgrade() {
                    let mut s = state_holder.lock();
                    overlay::apply_metrics(&ui, &mut s);
                    drop(s);
                    let _ = ui.show();
                }
                if previous.get().1 && let Some(tb) = taskbar_slot.lock().unwrap().as_ref() {
                    let _ = tb.window().show();
                }
                if !probe_ctrl.in_standby() {
                    timer.restart();
                }
            }
            sync_settings_monitor();
        })
    };

    let toggle_clean_mode = {
        let probe_ctrl = Arc::clone(&probe_ctrl);
        let set_clean_mode = Rc::clone(&set_clean_mode);
        Rc::new(move || {
            let next = !probe_ctrl.is_clean_paused();
            set_clean_mode(next);
        })
    };

    // C33: 彻底退出模式（经 UAC 提权停止 FindStutter 后台服务并关闭 GUI，不留任何残留进程）
    let quit_with_service = {
        let full_exit_busy = Arc::clone(&full_exit_busy);
        let sync_settings_monitor = Rc::clone(&sync_settings_monitor);
        Rc::new(move || {
            if full_exit_busy.swap(true, Ordering::AcqRel) {
                return;
            }
            sync_settings_monitor();
            let _ = std::thread::Builder::new()
                .name("full-exit-stop-service".into())
                .spawn(move || {
                    let res = crate::auto_start::stop_service_via_elevation();
                    let _ = slint::invoke_from_event_loop(move || {
                        finish_full_exit_on_ui_thread(res);
                    });
                });
        })
    };

    {
        let full_exit_busy = Arc::clone(&full_exit_busy);
        let probe_ctrl = Arc::clone(&probe_ctrl);
        let sync_settings_monitor = Rc::clone(&sync_settings_monitor);
        let on_done: Rc<dyn Fn(Result<(), String>)> = Rc::new(move |res| match res {
            Ok(()) => {
                log::info!("彻底退出：后台服务已停止，准备退出界面进程");
                probe_ctrl.stop();
                let _ = slint::quit_event_loop();
            }
            Err(msg) => {
                log::warn!("彻底退出未完成: {}", msg);
                full_exit_busy.store(false, Ordering::Release);
                sync_settings_monitor();
                let _ = std::thread::Builder::new()
                    .name("full-exit-error-dialog".into())
                    .spawn(move || {
                        crate::window::show_error_dialog("无法彻底退出", &msg);
                    });
            }
        });
        UI_FULL_EXIT_DONE.with(|slot| *slot.borrow_mut() = Some(on_done));
    }

    // 主题清单在窗口打开时从 skins 目录现读，新增皮肤不用改这里
    let open_settings = {
        let slot_holder = settings_win.clone();
        let state_holder = state.clone();
        let anchor = ui.as_weak();
        let probe_ctrl = Arc::clone(&probe_ctrl);
        let full_exit_busy = Arc::clone(&full_exit_busy);
        let toggle_clean_mode = Rc::clone(&toggle_clean_mode);
        let quit_with_service = Rc::clone(&quit_with_service);
        let sync_settings_monitor = Rc::clone(&sync_settings_monitor);
        let db_path_for_privacy = std::path::PathBuf::from(&config.storage.db_path);
        // 当前主题由调用方带进来，避免在这里抢 OverlayState 的锁与调用方互相等待
        Rc::new(move |active: String| {
            let anchor_ui = anchor.upgrade();
            let anchor_win = anchor_ui.as_ref().map(|ui| ui.window());
            let mut slot = slot_holder.lock().unwrap();
            let show_event_badge = state_holder.lock().show_event_badge;
            let monitor =
                build_monitor_settings_state(&probe_ctrl, &full_exit_busy, show_event_badge);
            if let Some(window) = slot.as_ref() {
                window.set_current(&active);
                window.sync_monitor(&monitor);
                window.sync_privacy(&build_privacy_settings_state(String::new()));
                window.focus_with_anchor(anchor_win);
                return;
            }
            match crate::settings::SettingsWindow::show(anchor_win, &active, &monitor) {
                Ok(window) => {
                    window.sync_privacy(&build_privacy_settings_state(String::new()));
                    let privacy_weak = window.ui_weak();
                    UI_PRIVACY_STATUS.with(|slot| {
                        *slot.borrow_mut() = Some(privacy_weak.clone());
                    });
                    let state_for_pick = state_holder.clone();
                    let weak_ui = anchor.clone();
                    let win_for_pick = window.ui_weak();
                    window.on_theme_picked(move |id: String| {
                        if !skin::save_skin(&id) {
                            log::warn!("主题选择保存失败: {}", id);
                        }
                        if let Some(ui) = weak_ui.upgrade() {
                            {
                                let mut s = state_for_pick.lock();
                                s.set_skin(skin::SkinConfig::load(&id));
                                log::info!("切换悬浮窗主题: {}", id);
                                overlay::apply_metrics(&ui, &mut s);
                            }
                            if let Some(win) = win_for_pick.upgrade() {
                                crate::settings::highlight(&win, &id);
                            }
                        }
                    });
                    {
                        let ctrl = Arc::clone(&probe_ctrl);
                        let sync = Rc::clone(&sync_settings_monitor);
                        window.on_probe_enabled_toggled(move |enabled| {
                            ctrl.set_probe_enabled(enabled);
                            if !skin::save_stutter_probe_prefs(ctrl.prefs()) {
                                log::warn!("保存卡顿高频探针总开关失败");
                            }
                            log::info!(
                                "设置页：卡顿高频探针 {}",
                                if enabled { "开启" } else { "关闭" }
                            );
                            sync();
                        });
                    }
                    {
                        let ctrl = Arc::clone(&probe_ctrl);
                        let sync = Rc::clone(&sync_settings_monitor);
                        window.on_probe_ac_only_toggled(move |ac_only| {
                            ctrl.set_probe_ac_only(ac_only);
                            if !skin::save_stutter_probe_prefs(ctrl.prefs()) {
                                log::warn!("保存卡顿高频探针仅插电开关失败");
                            }
                            log::info!(
                                "设置页：卡顿高频探针仅插电启用 {}",
                                if ac_only { "开启" } else { "关闭" }
                            );
                            sync();
                        });
                    }
                    {
                        let state_for_badge = state_holder.clone();
                        let sync = Rc::clone(&sync_settings_monitor);
                        window.on_show_event_badge_toggled(move |show| {
                            {
                                let mut s = state_for_badge.lock();
                                s.show_event_badge = show;
                            }
                            if !skin::save_show_event_badge(show) {
                                log::warn!("保存卡顿数字显示偏好失败");
                            }
                            log::info!(
                                "设置页：{}今日卡顿数字",
                                if show { "显示" } else { "隐藏" }
                            );
                            sync();
                        });
                    }
                    {
                        let toggle = Rc::clone(&toggle_clean_mode);
                        window.on_clean_mode_toggled(move || toggle());
                    }
                    {
                        let quit_all = Rc::clone(&quit_with_service);
                        window.on_quit_with_service_requested(move || quit_all());
                    }
                    {
                        window.on_record_window_titles_toggled(move |on| {
                            let mut p = skin::saved_privacy_prefs();
                            p.record_window_titles = on;
                            if !skin::save_privacy_prefs(p) {
                                log::warn!("保存窗口标题采集偏好失败");
                            }
                            log::info!("设置页：记录完整窗口标题 {}", if on { "开启" } else { "关闭" });
                        });
                    }
                    {
                        let settings_weak = privacy_weak.clone();
                        window.on_usage_context_enabled_toggled(move |on| {
                            let mut p = skin::saved_privacy_prefs();
                            if on && !p.usage_context_consent {
                                let confirmed = crate::window::confirm_dialog(
                                    "开启使用场景采集",
                                    "开启后将记录：\n• 前台程序的进程名与窗口标题（仅在「记录完整窗口标题」开启时保存标题）\n• 可见窗口所属程序与最小化状态\n• 活跃/空闲状态与停留时长\n\n记录只保存在本机受保护的数据库，不会上传；可随时关闭、清除使用记录或开启隐私模式。\n\n确定开启使用场景采集吗？",
                                );
                                if !confirmed {
                                    if let Some(ui) = settings_weak.upgrade() {
                                        ui.set_usage_context_enabled(false);
                                    }
                                    return;
                                }
                                p.usage_context_consent = true;
                            }
                            p.usage_context_enabled = on;
                            if !skin::save_privacy_prefs(p) {
                                log::warn!("保存使用场景采集偏好失败");
                            }
                            log::info!("设置页：使用场景采集 {}", if on { "开启" } else { "关闭" });
                        });
                    }
                    {
                        window.on_privacy_mode_toggled(move |on| {
                            let mut p = skin::saved_privacy_prefs();
                            p.privacy_mode = on;
                            if !skin::save_privacy_prefs(p) {
                                log::warn!("保存隐私模式偏好失败");
                            }
                            log::info!("设置页：隐私模式 {}", if on { "开启" } else { "关闭" });
                        });
                    }
                    {
                        let db = db_path_for_privacy.clone();
                        window.on_usage_retention_picked(move |days| {
                            let days = days.clamp(1, 3650) as u32;
                            let mut p = skin::saved_privacy_prefs();
                            p.usage_retention_days = days;
                            if !skin::save_privacy_prefs(p) {
                                log::warn!("保存使用场景保留期限失败");
                            }
                            let db = db.clone();
                            let _ = std::thread::Builder::new()
                                .name("usage-purge".into())
                                .spawn(move || {
                                    let _ = find_stutter_core::service_data::send_data_request(
                                        &db,
                                        &find_stutter_core::service_data::DataRequest::PurgeUsage {
                                            retention_days: days,
                                        },
                                        800,
                                    );
                                });
                            log::info!("设置页：使用场景保留期限改为 {} 天", days);
                        });
                    }
                    {
                        let db = db_path_for_privacy.clone();
                        let settings_weak = privacy_weak.clone();
                        window.on_clear_usage_requested(move || {
                            if let Some(ui) = settings_weak.upgrade() {
                                ui.set_privacy_status_text("正在清除使用记录…".into());
                            }
                            let db = db.clone();
                            let _ = std::thread::Builder::new()
                                .name("usage-clear".into())
                                .spawn(move || {
                                    let resp = find_stutter_core::service_data::send_data_request(
                                        &db,
                                        &find_stutter_core::service_data::DataRequest::ClearUsage,
                                        800,
                                    );
                                    let msg = match resp {
                                        Some(r) if r.ok => r.message,
                                        Some(r) => format!("清除失败：{}", r.message),
                                        None => "清除失败：无法连接后台服务".to_string(),
                                    };
                                    let _ = slint::invoke_from_event_loop(move || {
                                        set_privacy_status_on_ui_thread(msg);
                                    });
                                });
                        });
                    }
                    {
                        window.on_export_redact_toggled(move |on| {
                            let mut p = skin::saved_privacy_prefs();
                            p.export_redact = on;
                            if !skin::save_privacy_prefs(p) {
                                log::warn!("保存导出脱敏偏好失败");
                            }
                            log::info!("设置页：导出脱敏 {}", if on { "开启" } else { "关闭" });
                        });
                    }
                    log::info!("设置窗口已打开");
                    let window_arc = std::rc::Rc::new(window);
                    let weak_closed = Rc::downgrade(&window_arc);
                    let slot_for_close = slot_holder.clone();
                    window_arc.set_on_closed(move || {
                        let slot_drop = slot_for_close.clone();
                        let weak_ref = weak_closed.clone();
                        slint::Timer::single_shot(Duration::from_millis(10), move || {
                            let mut guard = slot_drop.lock().unwrap();
                            if let (Some(cur), Some(target)) = (guard.as_ref(), weak_ref.upgrade())
                                && Rc::ptr_eq(cur, &target) {
                                    *guard = None;
                                    drop(target);
                                    drop(guard);
                                    find_stutter_core::win32::trim_process_memory();
                                }
                        });
                    });
                    *slot = Some(window_arc);
                }
                Err(e) => log::warn!("设置窗口打开失败: {}", e),
            }
        })
    };

    let open_analysis = {
        let slot_holder = analysis_win.clone();
        let settings_holder = settings_win.clone();
        let state_holder = state.clone();
        let probe_ctrl = Arc::clone(&probe_ctrl);
        let full_exit_busy = Arc::clone(&full_exit_busy);
        let open_process = open_process.clone();
        let open_settings = open_settings.clone();
        let anchor = ui.as_weak();
        Rc::new(move || {
            let anchor_ui = anchor.upgrade();
            let anchor_win = anchor_ui.as_ref().map(|ui| ui.window());
            let show_event_badge = state_holder.lock().show_event_badge;
            let monitor =
                build_monitor_settings_state(&probe_ctrl, &full_exit_busy, show_event_badge);
            let mut slot = slot_holder.lock().unwrap();
            if let Some(window) = slot.as_ref() {
                window.sync_probe_status(&monitor.probe_status_text, monitor.probe_status_level);
                window.refresh_with_anchor(anchor_win);
                return;
            }
            match crate::analysis::AnalysisWindow::show_with_anchor(anchor_win) {
                Ok(window) => {
                    window.sync_probe_status(&monitor.probe_status_text, monitor.probe_status_level);
                    let open_process = open_process.clone();
                    window.on_open_current_process(move |name| open_process(None, Some(&name)));
                    let state_for_set = state_holder.clone();
                    let open_settings_for_mon = open_settings.clone();
                    let settings_slot = settings_holder.clone();
                    window.on_open_monitor_settings(move || {
                        let active = state_for_set.lock().skin().id.clone();
                        open_settings_for_mon(active);
                        if let Some(sw) = settings_slot.lock().unwrap().as_ref() {
                            sw.select_page(crate::settings::SettingsWindow::PAGE_MONITOR);
                        }
                    });
                    let window_arc = Rc::new(window);
                    let weak_closed = Rc::downgrade(&window_arc);
                    let slot_for_close = slot_holder.clone();
                    window_arc.set_on_closed(move || {
                        let slot_drop = slot_for_close.clone();
                        let weak_ref = weak_closed.clone();
                        slint::Timer::single_shot(Duration::from_millis(10), move || {
                            let mut guard = slot_drop.lock().unwrap();
                            if let (Some(cur), Some(target)) = (guard.as_ref(), weak_ref.upgrade())
                                && Rc::ptr_eq(cur, &target) {
                                    *guard = None;
                                    drop(target);
                                    drop(guard);
                                    find_stutter_core::win32::trim_process_memory();
                                }
                        });
                    });
                    log::info!("卡顿分析窗口已打开");
                    *slot = Some(window_arc);
                }
                Err(e) => log::warn!("卡顿分析窗口打开失败: {}", e),
            }
        })
    };

    crate::process_list::set_open_resource_hook({
        let open_analysis = open_analysis.clone();
        let slot_holder = analysis_win.clone();
        Rc::new(move |launch| {
            if slot_holder.lock().unwrap().is_none() {
                open_analysis();
            }
            if let Some(window) = slot_holder.lock().unwrap().as_ref() {
                window.show_resource(&launch.name, launch.pid, launch.created_at, launch.prefer_event);
            }
        })
    });

    let traffic_win_for_event = traffic_win.clone();
    let traffic_history = Arc::new(traffic::TrafficHistory::new(std::path::PathBuf::from(
        &config.storage.db_path,
    )));
    let traffic_history_for_event = traffic_history.clone();


    let open_process_for_res = open_process.clone();
    ui.on_resource_clicked(move |kind: slint::SharedString| {
        let Some(target) = crate::process_list::resource_sort(kind.as_str()) else {
            return;
        };
        open_process_for_res(Some(target.key), None);
    });

    let open_analysis_for_event = open_analysis.clone();
    let state_for_event = state.clone();
    let weak_ui_for_event = ui.as_weak();
    ui.on_event_count_clicked(move || {
        // C14: 点击卡顿数字入口后立即消除短暂闪烁提醒
        state_for_event.lock().clear_stutter_flash();
        if let Some(ui) = weak_ui_for_event.upgrade() {
            let mut s = state_for_event.lock();
            overlay::apply_metrics(&ui, &mut s);
        }
        open_analysis_for_event();
    });

    let open_traffic = {
        let slot = traffic_win_for_event.clone();
        let history = traffic_history_for_event.clone();
        let anchor = ui.as_weak();
        Rc::new(move || {
            let anchor_ui = anchor.upgrade();
            let anchor_win = anchor_ui.as_ref().map(|ui| ui.window());
            let mut guard = slot.lock().unwrap();
            if guard.is_none() {
                match traffic::TrafficStatsWindow::show_with_history_and_anchor(
                    history.clone(),
                    anchor_win,
                ) {
                    Ok(w) => {
                        let window_arc = std::rc::Rc::new(w);
                        let weak_closed = Rc::downgrade(&window_arc);
                        let slot_for_close = traffic_win_for_event.clone();
                        let history_for_close = history.clone();
                        window_arc.set_on_closed(move || {
                            let slot_drop = slot_for_close.clone();
                            let weak_ref = weak_closed.clone();
                            let hist = history_for_close.clone();
                            slint::Timer::single_shot(Duration::from_millis(10), move || {
                                let mut guard = slot_drop.lock().unwrap();
                                if let (Some(cur), Some(target)) =
                                    (guard.as_ref(), weak_ref.upgrade())
                                    && Rc::ptr_eq(cur, &target) {
                                        *guard = None;
                                        drop(target);
                                        drop(guard);
                                        hist.release_memory();
                                        find_stutter_core::win32::trim_process_memory();
                                    }
                            });
                        });
                        *guard = Some(window_arc);
                    }
                    Err(e) => {
                        log::warn!("历史流量统计窗口打开失败: {}", e);
                        return;
                    }
                }
            }
            if let Some(w) = guard.as_ref() {
                w.refresh_with_anchor(anchor_win);
            }
        })
    };

    let open_traffic_for_click = open_traffic.clone();
    ui.on_traffic_clicked(move || {
        log::info!("今日流量点击: 打开历史流量统计");
        open_traffic_for_click();
    });

    let open_analysis_for_menu = open_analysis.clone();
    let open_process_for_menu = open_process.clone();
    let open_settings_for_menu = open_settings.clone();
    let toggle_clean_for_menu = Rc::clone(&toggle_clean_mode);
    let quit_service_for_menu = Rc::clone(&quit_with_service);
    let sync_settings_for_menu = Rc::clone(&sync_settings_monitor);
    ui.on_menu_requested(move |x: f32, y: f32| {
        let (click_through, show_event_badge) = {
            let s = state_for_menu.lock();
            (s.click_through, s.show_event_badge)
        };
        if let Some(ui) = weak_ui_for_menu.upgrade() {
            let allow_hide = tray_ok_for_menu.load(std::sync::atomic::Ordering::Relaxed);
            let cmd = crate::window::show_context_menu(
                &ui,
                x,
                y,
                click_through,
                allow_hide,
                show_event_badge,
            );
            match cmd {
                Some(crate::window::NativeMenuCmd::ToggleCleanMode) => {
                    toggle_clean_for_menu();
                }
                Some(crate::window::NativeMenuCmd::ToggleClickThrough) => {
                    let mut s = state_for_menu.lock();
                    s.click_through = !s.click_through;
                    let enable = s.click_through;
                    drop(s);
                    match crate::window::set_click_through_for(&ui, enable) {
                        Ok(()) => log::info!("点击穿透 {}", if enable { "开" } else { "关" }),
                        Err(e) => log::warn!("点击穿透切换失败: {}", e),
                    }
                }
                Some(crate::window::NativeMenuCmd::ToggleEventBadge) => {
                    let show = {
                        let mut s = state_for_menu.lock();
                        s.show_event_badge = !s.show_event_badge;
                        s.show_event_badge
                    };
                    if !skin::save_show_event_badge(show) {
                        log::warn!("保存卡顿数字显示偏好失败");
                    }
                    log::info!(
                        "右键菜单{}今日卡顿数字",
                        if show { "显示" } else { "隐藏" }
                    );
                    sync_settings_for_menu();
                }
                Some(crate::window::NativeMenuCmd::ProcessList) => {
                    open_process_for_menu(None, None);
                }
                Some(crate::window::NativeMenuCmd::Quit) => {
                    log::info!("右键菜单：仅退出界面");
                    let _ = slint::quit_event_loop();
                }
                Some(crate::window::NativeMenuCmd::QuitWithService) => {
                    quit_service_for_menu();
                }
                Some(crate::window::NativeMenuCmd::Analysis) => {
                    open_analysis_for_menu();
                }
                Some(crate::window::NativeMenuCmd::Settings) => {
                    let active = state_for_menu.lock().skin().id.clone();
                    open_settings_for_menu(active);
                }
                Some(crate::window::NativeMenuCmd::HideOverlay) => {


                    log::info!("右键菜单隐藏悬浮窗（托盘可恢复）");
                    if let Err(e) = ui.hide() {
                        log::warn!("隐藏悬浮窗失败: {}", e);
                    }
                }
                None => {}
            }
        }
    });


    let tray: Option<std::rc::Rc<crate::tray::Tray>> =
        match crate::tray::Tray::spawn(|| {
            let _ = slint::invoke_from_event_loop(dispatch_tray_on_ui_thread);
        }) {
            Ok(t) => {
                log::info!("托盘图标已创建");
                Some(std::rc::Rc::new(t))
            }
            Err(e) => {
                log::warn!("托盘图标启动失败 ({}), 继续运行", e);
                None
            }
        };

    if let Some(t) = &tray {
        *tray_slot.lock().unwrap() = Some(Rc::clone(t));
        tray_ok.store(true, std::sync::atomic::Ordering::Relaxed);
    }


    let tray_ok_for_close = tray_ok.clone();

    let weak_ui_for_close = ui.as_weak();
    ui.window().on_close_requested(move || {
        if let Some(ui) = weak_ui_for_close.upgrade() {
            ui.invoke_tooltip_hover(false);
        }
        if tray_ok_for_close.load(std::sync::atomic::Ordering::Relaxed) {
            log::info!("悬浮窗收到关闭请求 → 隐藏（托盘可恢复），进程继续运行");
            slint::CloseRequestResponse::HideWindow
        } else {
            log::info!("悬浮窗收到关闭请求 → 托盘不可用，按退出处理");
            let _ = slint::quit_event_loop();
            slint::CloseRequestResponse::KeepWindowShown
        }
    });


    let taskbar: Option<std::rc::Rc<crate::taskbar::TaskbarWindow>> =
        if config.ui.taskbar {
            match crate::taskbar::TaskbarWindow::show() {
                Ok(t) => {
                    log::info!("任务栏嵌入窗口已显示");
                    let arc = std::rc::Rc::new(t);
                    *taskbar_slot.lock().unwrap() = Some(Rc::clone(&arc));
                    Some(arc)
                }
                Err(e) => {
                    log::warn!("任务栏嵌入窗口启动失败 ({}), 继续运行", e);
                    None
                }
            }
        } else {
            None
        };


    let pending_poll = Arc::new(Mutex::new(None::<PollResult>));
    {
        let poll_slot = Arc::downgrade(&pending_poll);
        let reader_for_thread = reader.clone();
        let probe_ctrl_for_poll = Arc::clone(&probe_ctrl);
        let prof_thread = std::env::var("FIND_STUTTER_PROF").as_deref() == Ok("1");
        let spawned = std::thread::Builder::new()
            .name("db-poller".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let gate = probe_ctrl_for_poll.power_gate();
                loop {
                    // C31, C33: 现代待机或纯净暂停模式期间阻塞挂起，零定时唤醒
                    if gate.in_standby() || probe_ctrl_for_poll.is_clean_paused() {
                        match gate.wait_or_block(POLL_INTERVAL, || {
                            gate.in_standby() || probe_ctrl_for_poll.is_clean_paused()
                        }) {
                            WaitOutcome::Stopped => break,
                            WaitOutcome::ResumedFromBlock | WaitOutcome::Elapsed => {}
                        }
                    }
                    let Some(pending) = poll_slot.upgrade() else { break };
                    let t0 = std::time::Instant::now();
                    let poll = reader_for_thread.poll_light();
                    if prof_thread {
                        let ms = t0.elapsed().as_millis();
                        if ms >= 20 {
                            log::info!("[PROF] 后台 poll_light {}ms", ms);
                        }
                    }

                    *pending.lock() = Some(poll);
                    drop(pending);
                    let wait = POLL_INTERVAL.saturating_sub(t0.elapsed());
                    match gate.wait_or_block(wait, || {
                        gate.in_standby() || probe_ctrl_for_poll.is_clean_paused()
                    }) {
                        WaitOutcome::Stopped => break,
                        WaitOutcome::ResumedFromBlock | WaitOutcome::Elapsed => {}
                    }
                }
            });


        if let Err(e) = spawned {
            log::error!("db-poller 线程创建失败: {}（界面将收不到任何 DB 数据）", e);
        }
    }
    let weak_ui = ui.as_weak();
    let state_for_tick = state.clone();
    let tray_for_tick = tray.clone();
    let taskbar_for_tick = taskbar.clone();
    let process_win_for_tick = process_win.clone();
    let analysis_win_for_tick = analysis_win.clone();
    let settings_win_for_tick = settings_win.clone();
    let open_settings_for_tray = open_settings.clone();
    let traffic_win_for_tick = traffic_win.clone();
    let open_process_for_tray = open_process.clone();

    let drain_tray: Rc<dyn Fn()> = {
        let tray_for_drain = tray_for_tick.clone();
        let weak_ui = weak_ui.clone();
        let state_for_drain = state_for_tick.clone();
        let probe_ctrl = Arc::clone(&probe_ctrl);
        let toggle_clean_mode = Rc::clone(&toggle_clean_mode);
        let open_process_for_tray = open_process_for_tray.clone();
        let open_analysis_for_tray = open_analysis.clone();
        let open_settings_for_tray = open_settings_for_tray.clone();
        let quit_with_service = Rc::clone(&quit_with_service);
        Rc::new(move || {
            if let Some(tray) = &tray_for_drain {
                while let Some(cmd) = tray.try_recv() {
                    if let Some(ui) = weak_ui.upgrade() {
                        let is_clean = probe_ctrl.is_clean_paused();
                        crate::tray::apply_command(
                            &ui,
                            &state_for_drain,
                            cmd,
                            is_clean,
                            || toggle_clean_mode(),
                            || open_process_for_tray(None, None),
                            || open_analysis_for_tray(),
                            |id| open_settings_for_tray(id),
                            || quit_with_service(),
                        );
                    }
                }
            }
        })
    };
    UI_TRAY_DISPATCH.with(|slot| *slot.borrow_mut() = Some(Rc::clone(&drain_tray)));

    // C31, C32: 电源与现代待机变化时立即更新 UI 定时器（待机停定时器、唤醒立刻恢复）并刷新设置页探针状态
    {
        let probe_ctrl = Arc::clone(&probe_ctrl);
        let timer = Rc::clone(&timer);
        let sync_settings_monitor = Rc::clone(&sync_settings_monitor);
        let on_power: Rc<dyn Fn()> = Rc::new(move || {
            if probe_ctrl.in_standby() {
                timer.stop();
            } else if !probe_ctrl.is_clean_paused() {
                timer.restart();
            }
            sync_settings_monitor();
        });
        UI_POWER_SYNC.with(|slot| *slot.borrow_mut() = Some(on_power));
        power_gate.set_on_change(|| {
            let _ = slint::invoke_from_event_loop(sync_power_on_ui_thread);
        });
    }

    if std::env::var("FIND_STUTTER_TEST_OPEN_PROCESS").as_deref() == Ok("1") {
        let open_process_for_test = open_process.clone();
        slint::Timer::single_shot(Duration::from_millis(1000), move || {
            open_process_for_test(None, None)
        });
    }
    if std::env::var("FIND_STUTTER_TEST_OPEN_RESOURCE").as_deref() == Ok("1") {
        let open_analysis_for_resource = open_analysis.clone();
        let resource_slot = analysis_win.clone();
        slint::Timer::single_shot(Duration::from_millis(1200), move || {
            if resource_slot.lock().unwrap().is_none() {
                open_analysis_for_resource();
            }
            if let Some(window) = resource_slot.lock().unwrap().as_ref() {
                window.show_resource_overview();
            }
        });
    }
    if std::env::var("FIND_STUTTER_TEST_OPEN_ANALYSIS").as_deref() == Ok("1") {
        let open_analysis_for_test = open_analysis.clone();
        slint::Timer::single_shot(Duration::from_millis(1000), move || {
            open_analysis_for_test()
        });
    }
    if std::env::var("FIND_STUTTER_TEST_OPEN_SETTINGS").as_deref() == Ok("1") {
        let open_settings_for_test = open_settings.clone();
        let state_for_test = state.clone();
        slint::Timer::single_shot(Duration::from_millis(1000), move || {
            let active = state_for_test.lock().skin().id.clone();
            open_settings_for_test(active)
        });
    }
    if std::env::var("FIND_STUTTER_TEST_OPEN_TRAFFIC").as_deref() == Ok("1") {
        let open_traffic_for_test = open_traffic.clone();
        slint::Timer::single_shot(Duration::from_millis(1000), move || {
            open_traffic_for_test()
        });
    }


    let prof_tick = std::env::var("FIND_STUTTER_PROF").as_deref() == Ok("1");
    timer.start(
        slint::TimerMode::Repeated,
        POLL_INTERVAL,
        move || {


            if crate::window::size_move_active() {
                return;
            }
            let prof_t0 = std::time::Instant::now();





            if let Some(ui) = weak_ui.upgrade() {
                crate::window::ensure_tool_window_for(ui.window());
                if let Some(tb) = &taskbar_for_tick {
                    crate::window::ensure_tool_window_for(tb.window());
                }
                if let Some(pw) = process_win_for_tick.lock().unwrap().as_ref() {
                    crate::window::ensure_app_window_for(pw.window());
                }
                if let Some(aw) = analysis_win_for_tick.lock().unwrap().as_ref() {
                    crate::window::ensure_app_window_for(aw.window());
                }

                if let Some(sw) = settings_win_for_tick.lock().unwrap().as_ref() {
                    crate::window::ensure_app_window_for(sw.window());
                }

                if let Some(tw) = traffic_win_for_tick.lock().unwrap().as_ref() {
                    crate::window::ensure_app_window_for(tw.window());
                }
            }

            drain_tray();


            if let Some(ev) = watcher.try_recv() {
                match &ev {
                    hotreload::HotReloadEvent::ConfigChanged(_) => {
                        if let Ok(new_config) =
                            find_stutter_core::Config::load("config.toml")
                        {
                            log::info!("config.toml 热更新: db={}", new_config.storage.db_path);

                            // 手改 config.toml 的 [ui] skin 即视为最新选择，顺手把设置页记住的选择同步过去
                            if new_config.ui.skin != config.ui.skin {
                                let new_skin = skin::SkinConfig::load(&new_config.ui.skin);
                                state_for_tick.lock().set_skin(new_skin);
                                skin::save_skin(&new_config.ui.skin);
                            }
                            config = new_config;
                        }
                    }
                    hotreload::HotReloadEvent::SkinChanged { skin_name, .. } => {

                        let active = state_for_tick.lock().skin().id.clone();
                        if skin_name == &active {
                            log::info!("skin.toml 热更新: {}", skin_name);
                            let new_skin = skin::SkinConfig::load(skin_name);
                            state_for_tick.lock().set_skin(new_skin);
                        }
                    }
                }
                watcher.clear_debounce();
            }

            let paused = state_for_tick.lock().paused;


            let prof_a = std::time::Instant::now();
            let latest = pending_poll.lock().take();
            let prof_poll = prof_a.elapsed().as_millis();

            let prof_b = std::time::Instant::now();
            if let Some(poll) = &latest
                && !paused {
                    let mut s = state_for_tick.lock();
                    s.update_from_poll(poll);
                    if let Some(ev) = &poll.event
                        && crate::notify::should_notify(
                            s.last_notified_at,
                            ev,
                            &config.notifications,
                        ) {
                            s.last_notified_at = Some(ev.timestamp);
                            crate::notify::show_stutter_notification(ev);
                        }
                }
            let prof_state = prof_b.elapsed().as_millis();

            let prof_c = std::time::Instant::now();
            if !paused {
                if let Some(ui) = weak_ui.upgrade() {
                    let mut s = state_for_tick.lock();
                    overlay::apply_metrics(&ui, &mut s);

                    if let Some(tb) = &taskbar_for_tick {
                        tb.apply(&s);
                    }
                }
            } else if let Some(ui) = weak_ui.upgrade() {
                let mut s = state_for_tick.lock();
                overlay::apply_metrics(&ui, &mut s);
            }
            let prof_push = prof_c.elapsed().as_millis();
            if prof_tick {
                let total = prof_t0.elapsed().as_millis();
                if total >= 5 {
                    log::info!(
                        "[PROF] 1Hz tick {}ms（poll {}ms / state {}ms / push {}ms）",
                        total,
                        prof_poll,
                        prof_state,
                        prof_push
                    );
                }
            }
        },
    );


    find_stutter_core::win32::trim_process_memory();
    slint::run_event_loop_until_quit()?;

    probe_ctrl.stop();
    UI_TRAY_DISPATCH.with(|slot| *slot.borrow_mut() = None);
    UI_POWER_SYNC.with(|slot| *slot.borrow_mut() = None);
    UI_FULL_EXIT_DONE.with(|slot| *slot.borrow_mut() = None);

    log::info!("事件循环已退出，GUI 进程正常结束");
    Ok(())
}
