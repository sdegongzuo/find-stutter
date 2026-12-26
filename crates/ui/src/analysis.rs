use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use find_stutter_core::{EventPeaks, ProcessBrief, Sample};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};

use crate::analytics::{self, EventRow, ResourceView, TimeRange};

const ANALYSIS_LOGICAL_W: f32 = 1020.0;
const ANALYSIS_LOGICAL_H: f32 = 700.0;

struct ResetFlag(Arc<std::sync::atomic::AtomicBool>);

impl Drop for ResetFlag {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

pub struct AnalysisWindow {
    ui: crate::Analysis,
    refresh: Arc<AnalysisRefresh>,
    current_range: Arc<Mutex<TimeRange>>,
    on_closed: crate::CloseCallback,
    resource: Rc<RefCell<crate::resource_page::ResourcePage>>,
}

impl AnalysisWindow {
    pub fn on_open_current_process(&self, callback: impl Fn(String) + 'static) {
        self.ui
            .on_open_current_process(move |name| callback(name.to_string()));
    }

    // C32, C33: 卡顿分析页状态徽章或空态按钮可直达设置页「监控」页签
    pub fn on_open_monitor_settings(&self, callback: impl Fn() + 'static) {
        self.ui.on_open_monitor_settings(callback);
    }

    // C32, C33: 同步实时高频探针状态到卡顿分析页顶栏与空态说明
    pub fn sync_probe_status(&self, status_text: &str, status_level: i32) {
        self.ui
            .set_probe_status_text(SharedString::from(status_text));
        self.ui.set_probe_status_level(status_level);
    }

    pub fn show_with_anchor(anchor: Option<&slint::Window>) -> anyhow::Result<Self> {
        let config = find_stutter_core::Config::load_or_default("config.toml");
        let db_path = PathBuf::from(config.storage.db_path);

        let ui = crate::Analysis::new()?;
        let range_index: Arc<Mutex<i32>> = Arc::new(Mutex::new(0));
        let custom_range: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
        let current_range: Arc<Mutex<TimeRange>> = Arc::new(Mutex::new(TimeRange::Today));
        let refresh = Arc::new(AnalysisRefresh::new(db_path.clone()));
        let on_closed: crate::CloseCallback = Rc::new(RefCell::new(None));

        let pre_maximize_rect: crate::SavedWindowRect =
            Arc::new(Mutex::new(None));

        let toggle_maximize = {
            let weak_max = ui.as_weak();
            let pre_max = pre_maximize_rect.clone();
            Arc::new(move || {
                let Some(ui) = weak_max.upgrade() else {
                    return;
                };
                if ui.get_is_maximized() {
                    let target = pre_max.lock().unwrap().take().or_else(|| {
                        crate::window::plan_centered_rect(ANALYSIS_LOGICAL_W, ANALYSIS_LOGICAL_H)
                    });
                    if let Some(rect) = target {
                        crate::window::restore_window_rect(ui.window(), rect);
                    }
                    ui.set_is_maximized(false);
                } else if let Some(prev) = crate::window::maximize_to_work_area(ui.window()) {
                    *pre_max.lock().unwrap() = Some(prev);
                    ui.set_is_maximized(true);
                }
            })
        };

        let weak_min = ui.as_weak();
        ui.on_minimize_requested(move || {
            if let Some(ui) = weak_min.upgrade() {
                crate::window::minimize_window(ui.window());
            }
        });

        let toggle_max_btn = toggle_maximize.clone();
        ui.on_maximize_requested(move || {
            toggle_max_btn();
        });

        let weak_pin = ui.as_weak();
        ui.on_toggle_pin(move || {
            if let Some(ui) = weak_pin.upgrade() {
                let next = !ui.get_pinned();
                ui.set_pinned(next);
                crate::window::set_always_on_top(ui.window(), next);
            }
        });

        let last_title_down: Arc<Mutex<Instant>> =
            Arc::new(Mutex::new(Instant::now() - Duration::from_secs(2)));
        let weak_drag = ui.as_weak();
        let pre_max_drag = pre_maximize_rect.clone();
        let toggle_max_drag = toggle_maximize.clone();
        ui.on_drag_started(move || {
            let Some(ui) = weak_drag.upgrade() else {
                return;
            };
            if !crate::window::cursor_in_title_bar(ui.window(), 52.0) {
                return;
            }
            let now = Instant::now();
            let is_double = {
                let mut prev = last_title_down.lock().unwrap();
                let dbl = now.duration_since(*prev) < Duration::from_millis(350);
                *prev = if dbl {
                    now - Duration::from_secs(2)
                } else {
                    now
                };
                dbl
            };
            if is_double {
                toggle_max_drag();
                return;
            }
            if ui.get_is_maximized() {
                if let Some((_, _, rw, rh)) = pre_max_drag.lock().unwrap().take() {
                    let (nx, ny) = if let Some((cx, cy)) = crate::window::cursor_screen_px() {
                        (cx - rw / 2, cy - 20)
                    } else {
                        (100, 100)
                    };
                    crate::window::restore_window_rect(ui.window(), (nx, ny, rw, rh));
                }
                ui.set_is_maximized(false);
            }
            crate::window::start_native_drag(ui.window());
        });

        let weak_close = ui.as_weak();
        let on_closed_for_close = on_closed.clone();
        ui.on_close_requested(move || {
            if let Some(ui) = weak_close.upgrade() {
                let _ = ui.hide();
            }
            if let Some(cb) = on_closed_for_close.borrow().as_ref() {
                cb();
            }
        });

        let on_native_close = on_closed.clone();
        ui.window().on_close_requested(move || {
            if let Some(cb) = on_native_close.borrow().as_ref() {
                cb();
            }
            slint::CloseRequestResponse::HideWindow
        });

        let range_for_cb = range_index.clone();
        let custom_for_cb = custom_range.clone();
        let current_for_cb = current_range.clone();
        let refresh_for_range = refresh.clone();
        let weak_range = ui.as_weak();
        ui.on_range_changed(move |value: SharedString| {
            let idx = match value.as_str() {
                "近7天" => 1,
                "近30天" => 2,
                "自定义" => 3,
                _ => 0,
            };
            *range_for_cb.lock().unwrap() = idx;
            if idx != 3 {
                *custom_for_cb.lock().unwrap() = None;
            }
            let range = resolve_range(TimeRange::from_index(idx), &custom_for_cb.lock().unwrap());
            *current_for_cb.lock().unwrap() = range.clone();
            if let Some(ui) = weak_range.upgrade() {
                ui.set_export_status(SharedString::default());
                refresh_for_range.reload_list(&ui, range);
            }
        });

        let custom_for_apply = custom_range.clone();
        let current_for_apply = current_range.clone();
        let refresh_for_apply = refresh.clone();
        let weak_apply = ui.as_weak();
        ui.on_custom_range_applied(move |from: SharedString, to: SharedString| {
            let from_s = from.trim().to_string();
            let to_s = to.trim().to_string();
            let parsed_from = if from_s.is_empty() {
                None
            } else {
                match analytics::parse_custom_time_bound(&from_s, false) {
                    Some(dt) => Some(dt),
                    None => {
                        if let Some(ui) = weak_apply.upgrade() {
                            ui.set_export_is_error(true);
                        ui.set_export_status(SharedString::from(
                                "开始时间格式无效，示例：2026-12-01 00:00:00",
                            ));
                        }
                        return;
                    }
                }
            };
            let parsed_to = if to_s.is_empty() {
                None
            } else {
                match analytics::parse_custom_time_bound(&to_s, true) {
                    Some(dt) => Some(dt),
                    None => {
                        if let Some(ui) = weak_apply.upgrade() {
                            ui.set_export_is_error(true);
                        ui.set_export_status(SharedString::from(
                                "结束时间格式无效，示例：2026-12-03 23:59:59",
                            ));
                        }
                        return;
                    }
                }
            };
            if let (Some(s), Some(e)) = (parsed_from, parsed_to)
                && s >= e {
                    if let Some(ui) = weak_apply.upgrade() {
                        ui.set_export_is_error(true);
                        ui.set_export_status(SharedString::from("开始时间必须早于结束时间"));
                    }
                    return;
                }
            let range = TimeRange::Custom(from_s.clone(), to_s.clone());
            *custom_for_apply.lock().unwrap() = Some((from_s, to_s));
            *current_for_apply.lock().unwrap() = range.clone();
            if let Some(ui) = weak_apply.upgrade() {
                ui.set_export_is_error(false);
                ui.set_export_status(SharedString::default());
                refresh_for_apply.reload_list(&ui, range);
            }
        });

        let refresh_for_cat = refresh.clone();
        let weak_cat = ui.as_weak();
        ui.on_category_changed(move |cat: i32| {
            if let Some(ui) = weak_cat.upgrade() {
                ui.set_selected_category(cat);
                refresh_for_cat.apply_filter(&ui);
            }
        });

        let refresh_for_row = refresh.clone();
        let weak_row = ui.as_weak();
        ui.on_row_clicked(move |idx: i32| {
            let Some(ui) = weak_row.upgrade() else {
                return;
            };
            let event = usize::try_from(idx)
                .ok()
                .and_then(|i| refresh_for_row.visible_events.lock().unwrap().get(i).cloned());
            if let Some(event) = event {
                refresh_for_row.select_event(&ui, event);
            }
        });

        let db_for_export = db_path.clone();
        let current_for_export = current_range.clone();
        let custom_for_export = custom_range.clone();
        let range_index_for_export = range_index.clone();
        let weak_export = ui.as_weak();
        let exporting = Arc::new(std::sync::atomic::AtomicBool::new(false));
        ui.on_export_csv_requested(move || {
            if exporting.swap(true, std::sync::atomic::Ordering::AcqRel) {
                return;
            }
            let busy = exporting.clone();
            let db_for_export = db_for_export.clone();
            let weak_export = weak_export.clone();
            if let Some(ui) = weak_export.upgrade() {
                ui.set_export_is_error(false);
                ui.set_export_status("正在导出…".into());
            }
            let base = TimeRange::from_index(*range_index_for_export.lock().unwrap());
            let range = resolve_range(base, &custom_for_export.lock().unwrap());
            *current_for_export.lock().unwrap() = range.clone();
            std::thread::spawn(move || {
                let _reset = ResetFlag(busy);
                let result = export_current_range(&db_for_export, &range);
                match &result {
                    Ok((path, count)) => log::info!(
                        "卡顿分析：已导出 {} 条真实卡顿 CSV → {}",
                        count,
                        path
                    ),
                    Err(e) => log::warn!("卡顿分析：导出 CSV 失败 ({})", e),
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = weak_export.upgrade() {
                        ui.set_export_is_error(result.is_err());
                        ui.set_export_status(
                            match result {
                                Ok((_, count)) => format!("已导出 {count} 条 → 桌面"),
                                Err(e) => format!("导出失败：{e}"),
                            }
                            .into(),
                        );
                    }
                });
            });
        });

        let weak_refresh = ui.as_weak();
        let current_for_refresh = current_range.clone();
        let refresh_for_button = refresh.clone();
        ui.on_refresh_requested(move || {
            if let Some(ui) = weak_refresh.upgrade() {
                ui.set_export_is_error(false);
                ui.set_export_status(SharedString::default());
                refresh_for_button.reload_list(&ui, current_for_refresh.lock().unwrap().clone());
            }
        });

        // C15: 打开卡顿分析窗口时自动避开可见悬浮窗
        let planned = crate::window::plan_secondary_rect(
            ANALYSIS_LOGICAL_W,
            ANALYSIS_LOGICAL_H,
            anchor,
            None,
        );
        if let Some(rect) = planned {
            ui.window()
                .set_position(slint::PhysicalPosition::new(rect.0, rect.1));
            ui.window().set_size(slint::PhysicalSize::new(
                rect.2.max(1) as u32,
                rect.3.max(1) as u32,
            ));
        }
        ui.show()?;
        if let Some(rect) = planned {
            crate::window::set_window_rect(ui.window(), rect.0, rect.1, rect.2, rect.3);
        }

        crate::window::fit_window_to_work(ui.window());
        crate::window::ensure_app_window_for(ui.window());
        crate::window::install_native_resize(ui.window());
        crate::window::bring_to_front_ex(ui.window(), ui.get_pinned());

        let weak_toolwin = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(500), move || {
            if let Some(ui) = weak_toolwin.upgrade() {
                crate::window::ensure_app_window_for(ui.window());
                crate::window::install_native_resize(ui.window());
                crate::window::fit_window_to_work(ui.window());
            }
        });

        refresh.reload_list(&ui, TimeRange::Today);
        let resource = crate::resource_page::ResourcePage::attach(&ui, db_path);

        Ok(Self {
            ui,
            refresh,
            current_range,
            on_closed,
            resource,
        })
    }

    pub fn set_on_closed(&self, f: impl Fn() + 'static) {
        *self.on_closed.borrow_mut() = Some(Box::new(f));
    }

    pub fn show_resource_overview(&self) {
        self.resource.borrow_mut().show_overview(&self.ui);
        if !self.ui.window().is_visible() {
            let _ = self.ui.show();
            crate::window::ensure_app_window_for(self.ui.window());
            crate::window::install_native_resize(self.ui.window());
        }
        crate::window::bring_to_front_ex(self.ui.window(), self.ui.get_pinned());
    }

    pub fn show_resource(&self, name: &str, pid: u32, created: i64, prefer_event: bool) {
        self.resource
            .borrow_mut()
            .open_target(&self.ui, name, pid, created, prefer_event);
        if !self.ui.window().is_visible() {
            let _ = self.ui.show();
            crate::window::ensure_app_window_for(self.ui.window());
            crate::window::install_native_resize(self.ui.window());
        }
        crate::window::bring_to_front_ex(self.ui.window(), self.ui.get_pinned());
    }

    pub fn refresh_with_anchor(&self, avoid_overlay: Option<&slint::Window>) {
        // C14: 从悬浮窗或托盘再次点开「卡顿分析」时切回卡顿视图，避免停留在上次的「资源历史」
        self.ui.set_resource_mode(false);
        if !self.ui.window().is_visible() {
            let _ = self.ui.show();
            crate::window::ensure_app_window_for(self.ui.window());
            crate::window::install_native_resize(self.ui.window());
        }
        if !self.ui.get_is_maximized()
            && let Some(ov) = avoid_overlay {
                crate::window::ensure_window_avoids_overlay(self.ui.window(), ov);
            }
        crate::window::bring_to_front_ex(self.ui.window(), self.ui.get_pinned());
        self.refresh
            .reload_list(&self.ui, self.current_range.lock().unwrap().clone());
    }

    pub fn window(&self) -> &slint::Window {
        self.ui.window()
    }
}

type RefreshJob = Box<dyn FnOnce(RefreshToken) + Send>;

struct RefreshQueue {
    state: Mutex<RefreshState>,
    generation: Arc<AtomicU64>,
    thread_name: &'static str,
}

struct RefreshState {
    pending: Option<(RefreshJob, RefreshToken)>,
    running: bool,
}

impl RefreshQueue {
    fn new(thread_name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(RefreshState {
                pending: None,
                running: false,
            }),
            generation: Arc::new(AtomicU64::new(0)),
            thread_name,
        })
    }

    fn request(self: &Arc<Self>, job: impl FnOnce(RefreshToken) + Send + 'static) {
        let mut state = self.state.lock().unwrap();
        let revision = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        state.pending = Some((
            Box::new(job),
            RefreshToken {
                generation: self.generation.clone(),
                revision,
            },
        ));
        if !state.running {
            state.running = true;
            let queue = self.clone();
            if let Err(err) = std::thread::Builder::new()
                .name(self.thread_name.into())
                .spawn(move || queue.run())
            {
                log::warn!("卡顿分析：启动后台任务失败 ({})", err);
                state.running = false;
                state.pending = None;
            }
        }
    }

    fn run(&self) {
        loop {
            let job = {
                let mut state = self.state.lock().unwrap();
                match state.pending.take() {
                    Some(job) => job,
                    None => {
                        state.running = false;
                        return;
                    }
                }
            };
            let (job, token) = job;
            if token.is_current() {
                job(token);
            }
        }
    }

    fn invalidate(&self) {
        let mut state = self.state.lock().unwrap();
        state.pending = None;
        self.generation.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct RefreshToken {
    generation: Arc<AtomicU64>,
    revision: u64,
}

impl RefreshToken {
    fn is_current(&self) -> bool {
        self.generation.load(Ordering::Relaxed) == self.revision
    }

    fn post(
        &self,
        weak: Weak<crate::Analysis>,
        apply: impl FnOnce(&crate::Analysis) + Send + 'static,
    ) {
        let token = self.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if token.is_current()
                && let Some(ui) = weak.upgrade() {
                    apply(&ui);
                }
        });
    }
}

struct AnalysisRefresh {
    db: PathBuf,
    list_queue: Arc<RefreshQueue>,
    detail_queue: Arc<RefreshQueue>,
    all_events: Arc<Mutex<Vec<EventRow>>>,
    visible_events: Arc<Mutex<Vec<EventRow>>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RealStutterSummary {
    total: usize,
    worst_duration: String,
    top_type: String,
    top_app: String,
    cat_ui: usize,
    cat_sys: usize,
    cat_driver_disk: usize,
    cat_mem_kernel: usize,
}

impl AnalysisRefresh {
    fn new(db: PathBuf) -> Self {
        Self {
            db,
            list_queue: RefreshQueue::new("analysis-list"),
            detail_queue: RefreshQueue::new("analysis-detail"),
            all_events: Arc::new(Mutex::new(Vec::new())),
            visible_events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn reload_list(self: &Arc<Self>, ui: &crate::Analysis, range: TimeRange) {
        self.detail_queue.invalidate();
        ui.set_is_loading(true);
        let weak = ui.as_weak();
        let db = self.db.clone();
        let this = Arc::clone(self);
        self.list_queue.request(move |token| {
            let loaded = analytics::open_readonly(&db).and_then(|conn| {
                let _ = analytics::ensure_indexes(&conn);
                analytics::load_real_stutter_events(&conn, &range)
            });
            let events = match loaded {
                Ok(rows) => rows,
                Err(err) => {
                    log::warn!("卡顿分析：读取真实卡顿事件失败 ({})", err);
                    Vec::new()
                }
            };
            token.post(weak, move |ui| {
                let summary = summarize_real_events(&events);
                ui.set_is_loading(false);
                ui.set_total_real_count(summary.total as i32);
                ui.set_summary_count(SharedString::from(format!("{} 次", summary.total)));
                ui.set_summary_worst(SharedString::from(summary.worst_duration));
                ui.set_summary_top_type(SharedString::from(summary.top_type));
                ui.set_summary_top_app(SharedString::from(summary.top_app));
                ui.set_cat_count_ui(summary.cat_ui as i32);
                ui.set_cat_count_sys(summary.cat_sys as i32);
                ui.set_cat_count_driver_disk(summary.cat_driver_disk as i32);
                ui.set_cat_count_mem_kernel(summary.cat_mem_kernel as i32);

                *this.all_events.lock().unwrap() = events;
                this.apply_filter(ui);
            });
        });
    }

    fn apply_filter(self: &Arc<Self>, ui: &crate::Analysis) {
        let cat = ui.get_selected_category();
        let all = self.all_events.lock().unwrap();
        let total = all.len();
        let filtered: Vec<EventRow> = all
            .iter()
            .filter(|e| cat == 0 || e.category as i32 == cat)
            .cloned()
            .collect();
        drop(all);

        let count_text = if total == 0 {
            String::new()
        } else if cat == 0 {
            format!("{total} 条真实卡顿")
        } else {
            format!("{} / {} 条", filtered.len(), total)
        };

        let prev_selected = ui.get_selected_event_key().parse::<i64>().ok();
        let to_select = prev_selected
            .and_then(|id| filtered.iter().find(|e| e.id == id).cloned())
            .or_else(|| filtered.first().cloned());

        let slint_rows: Vec<crate::EventRow> = filtered.iter().map(to_slint_event_row).collect();
        *self.visible_events.lock().unwrap() = filtered;
        ui.set_event_model(ModelRc::from(Rc::new(VecModel::from(slint_rows))));
        ui.set_event_count_text(SharedString::from(count_text));

        match to_select {
            Some(event) => self.select_event(ui, event),
            None => self.clear_detail(ui),
        }
    }

    fn clear_detail(&self, ui: &crate::Analysis) {
        self.detail_queue.invalidate();
        ui.set_selected_event_key(SharedString::default());
        ui.set_detail_type_label(SharedString::default());
        ui.set_detail_category(0);
        ui.set_detail_severity(SharedString::default());
        ui.set_detail_time(SharedString::default());
        ui.set_detail_duration(SharedString::default());
        ui.set_detail_duration_ms(0);
        ui.set_detail_boot_note(SharedString::default());
        ui.set_detail_advice(SharedString::default());
        ui.set_event_process_names(ModelRc::default());
        ui.set_detail_chart_image(slint::Image::default());
        ui.set_detail_has_chart(false);
        ui.set_detail_chart_status(SharedString::default());
        ui.set_detail_causes(SharedString::default());
        ui.set_detail_peaks(SharedString::default());
        ui.set_detail_snapshot(SharedString::default());
        ui.set_detail_culprits(SharedString::default());
        ui.set_detail_win_events(SharedString::default());
        ui.set_detail_modules(SharedString::default());
        ui.set_detail_stack_hotspots(SharedString::default());
    }

    fn select_event(&self, ui: &crate::Analysis, event: EventRow) {
        let event_id = event.id;
        ui.set_selected_event_key(SharedString::from(event_id.to_string()));
        ui.set_detail_type_label(SharedString::from(event.primary_label.as_str()));
        ui.set_detail_category(event.category as i32);
        ui.set_detail_severity(SharedString::from(event.severity_cn.as_str()));
        ui.set_detail_time(SharedString::from(event.time_local.as_str()));
        ui.set_detail_duration(SharedString::from(analytics::format_duration(
            event.duration_ms,
        )));
        ui.set_detail_duration_ms(event.duration_ms as i32);
        let boot_note = event
            .since_boot_secs
            .map(format_boot_note)
            .unwrap_or_default();
        ui.set_detail_boot_note(SharedString::from(boot_note));

        let mut names: Vec<SharedString> = Vec::new();
        for name in &event.culprit_names {
            if !name.is_empty()
                && !names
                    .iter()
                    .any(|n| n.as_str().eq_ignore_ascii_case(name))
            {
                names.push(name.as_str().into());
            }
        }
        ui.set_event_process_names(ModelRc::from(Rc::new(VecModel::from(names))));

        ui.set_detail_advice(SharedString::from("正在分析事件现场…"));
        ui.set_detail_causes(SharedString::from(event.summary_text.as_str()));
        ui.set_detail_peaks(SharedString::from("读取中…"));
        ui.set_detail_snapshot(SharedString::from("读取中…"));
        ui.set_detail_culprits(SharedString::default());
        ui.set_detail_win_events(SharedString::default());
        ui.set_detail_modules(SharedString::default());
        ui.set_detail_stack_hotspots(SharedString::default());
        ui.set_detail_chart_image(slint::Image::default());
        ui.set_detail_has_chart(false);
        ui.set_detail_chart_status(SharedString::from("正在加载前后 ±60 秒采样…"));

        let db = self.db.clone();
        let weak = ui.as_weak();
        let ts_secs = event.ts_secs;
        self.detail_queue.request(move |token| {
            let Ok(conn) = analytics::open_readonly(&db) else {
                token.post(weak, move |ui| {
                    if ui.get_selected_event_key().parse::<i64>().ok() != Some(event_id) {
                        return;
                    }
                    ui.set_detail_advice(SharedString::from("数据库只读连接打开失败"));
                    ui.set_detail_peaks(SharedString::from("读取失败"));
                    ui.set_detail_snapshot(SharedString::from("读取失败"));
                    ui.set_detail_chart_status(SharedString::from("无法读取前后采样"));
                });
                return;
            };

            let detail = load_event_detail_text(&conn, event_id);
            let weak_text = weak.clone();
            token.post(weak_text, move |ui| {
                if ui.get_selected_event_key().parse::<i64>().ok() != Some(event_id) {
                    return;
                }
                ui.set_detail_advice(SharedString::from(detail.advice));
                ui.set_detail_causes(SharedString::from(detail.causes));
                ui.set_detail_peaks(SharedString::from(detail.peaks));
                ui.set_detail_snapshot(SharedString::from(detail.snapshot));
                ui.set_detail_culprits(SharedString::from(detail.culprits));
                ui.set_detail_win_events(SharedString::from(detail.win_events));
                ui.set_detail_modules(SharedString::from(detail.modules));
                ui.set_detail_stack_hotspots(SharedString::from(detail.stack_hotspots));
            });

            if !token.is_current() {
                return;
            }
            match analytics::load_resource_samples_window(&conn, ts_secs, 60, 620) {
                Ok(data) if !data.points.is_empty() => {
                    let chart_token = token.clone();
                    super::render_resource_chart(
                        &data,
                        620,
                        156,
                        &ResourceView::default(),
                        move |image| {
                            chart_token.post(weak, move |ui| {
                                if ui.get_selected_event_key().parse::<i64>().ok() != Some(event_id)
                                {
                                    return;
                                }
                                if let Some(buf) = image {
                                    ui.set_detail_chart_image(slint::Image::from_rgb8(buf));
                                    ui.set_detail_has_chart(true);
                                    ui.set_detail_chart_status(SharedString::default());
                                } else {
                                    ui.set_detail_has_chart(false);
                                    ui.set_detail_chart_status(SharedString::from(
                                        "暂无前后 ±60 秒采样数据",
                                    ));
                                }
                            });
                        },
                    );
                }
                _ => {
                    token.post(weak, move |ui| {
                        if ui.get_selected_event_key().parse::<i64>().ok() != Some(event_id) {
                            return;
                        }
                        ui.set_detail_has_chart(false);
                        ui.set_detail_chart_status(SharedString::from("暂无前后 ±60 秒采样数据"));
                    });
                }
            }
        });
    }
}

struct EventDetailText {
    advice: String,
    causes: String,
    peaks: String,
    snapshot: String,
    culprits: String,
    win_events: String,
    modules: String,
    stack_hotspots: String,
}

fn load_event_detail_text(conn: &rusqlite::Connection, event_id: i64) -> EventDetailText {
    let ev = analytics::load_event_by_id(conn, event_id).ok().flatten();
    let srd = analytics::load_software_root_cause(conn, event_id).unwrap_or_default();

    let (advice, causes, peaks, snapshot, culprits) = match ev {
        Some(ev) => {
            let advice = analytics::cause_troubleshooting_advice(&ev);
            let causes = if ev.causes.is_empty() {
                "未记录触发信号".to_string()
            } else {
                ev.causes
                    .iter()
                    .map(|c| format!("• {}", analytics::format_cause_item_cn(c)))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let peaks = format_peaks_line(ev.peaks.as_ref());
            let snapshot = format_snapshot_line(&ev.snapshot);
            let culprits = format_culprits_detail(&ev.culprits);
            (advice, causes, peaks, snapshot, culprits)
        }
        None => (
            "未找到该事件的完整记录".to_string(),
            "—".to_string(),
            "未记录".to_string(),
            "未记录".to_string(),
            String::new(),
        ),
    };

    let win_events = if srd.win_events.is_empty() {
        String::new()
    } else {
        srd.win_events
            .iter()
            .take(5)
            .map(|we| {
                let msg: String = we.message.chars().take(72).collect();
                format!(
                    "[{}] {} 事件 {} ({}) {}",
                    we.channel, we.provider, we.win_event_id, we.level, msg
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let modules = if srd.modules.is_empty() {
        String::new()
    } else {
        let mut sorted: Vec<_> = srd.modules.iter().collect();
        sorted.sort_by_key(|m| is_system_module_path(&m.module_path));
        sorted
            .into_iter()
            .take(12)
            .map(|m| {
                let name = Path::new(&m.module_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&m.module_path);
                let tag = if is_system_module_path(&m.module_path) {
                    ""
                } else {
                    "[第三方] "
                };
                format!("{tag}{name}（{}）", fmt_bytes(m.module_size as f64))
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let stack_hotspots = if srd.stack_samples.is_empty() {
        String::new()
    } else {
        srd.stack_samples
            .iter()
            .take(6)
            .map(|s| {
                let name = Path::new(&s.module)
                    .file_name()
                    .and_then(|x| x.to_str())
                    .unwrap_or(&s.module);
                format!(
                    "{}!{} +0x{:X} ×{}",
                    s.process_name, name, s.rva, s.sample_count
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    EventDetailText {
        advice,
        causes,
        peaks,
        snapshot,
        culprits,
        win_events,
        modules,
        stack_hotspots,
    }
}

fn is_system_module_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("c:\\windows\\system32")
        || lower.starts_with("c:\\windows\\syswow64")
        || lower.starts_with("c:\\windows\\microsoft.net")
}

// C29, C30: 汇总区间内真实卡顿指标，与列表及分类筛选 100% 同源
fn summarize_real_events(events: &[EventRow]) -> RealStutterSummary {
    let total = events.len();
    let worst_ms = events.iter().map(|e| e.duration_ms).max().unwrap_or(0);

    let mut type_tally: HashMap<&str, (usize, u64)> = HashMap::new();
    let mut app_tally: HashMap<&str, (usize, u64)> = HashMap::new();
    let mut cat_ui = 0usize;
    let mut cat_sys = 0usize;
    let mut cat_driver_disk = 0usize;
    let mut cat_mem_kernel = 0usize;

    for ev in events {
        match ev.category {
            1 => cat_ui += 1,
            2 => cat_sys += 1,
            3 => cat_driver_disk += 1,
            4 => cat_mem_kernel += 1,
            _ => {}
        }
        let te = type_tally.entry(ev.primary_label.as_str()).or_insert((0, 0));
        te.0 += 1;
        te.1 += ev.duration_ms;

        let mut seen_apps = std::collections::HashSet::new();
        for name in &ev.culprit_names {
            let trimmed = name.trim();
            if !trimmed.is_empty() && seen_apps.insert(trimmed) {
                let ae = app_tally.entry(trimmed).or_insert((0, 0));
                ae.0 += 1;
                ae.1 += ev.duration_ms;
            }
        }
    }

    let top_type = type_tally
        .into_iter()
        .max_by(|(la, (ca, da)), (lb, (cb, db))| {
            ca.cmp(cb).then(da.cmp(db)).then_with(|| lb.cmp(la))
        })
        .map(|(label, (cnt, _))| format!("{label} ({cnt})"))
        .unwrap_or_else(|| "—".to_string());

    let top_app = app_tally
        .into_iter()
        .max_by(|(na, (ca, da)), (nb, (cb, db))| {
            ca.cmp(cb).then(da.cmp(db)).then_with(|| nb.cmp(na))
        })
        .map(|(name, (cnt, _))| format!("{name} ({cnt})"))
        .unwrap_or_else(|| "—".to_string());

    RealStutterSummary {
        total,
        worst_duration: analytics::format_duration(worst_ms),
        top_type,
        top_app,
        cat_ui,
        cat_sys,
        cat_driver_disk,
        cat_mem_kernel,
    }
}

fn to_slint_event_row(event: &EventRow) -> crate::EventRow {
    let time_short = event
        .time_local
        .get(5..)
        .unwrap_or(event.time_local.as_str())
        .to_string();
    let culprit_top = event
        .culprit_names
        .first()
        .cloned()
        .unwrap_or_default();
    crate::EventRow {
        key: SharedString::from(event.id.to_string()),
        time_short: SharedString::from(time_short),
        duration: SharedString::from(analytics::format_duration(event.duration_ms)),
        duration_ms: event.duration_ms as i32,
        type_label: SharedString::from(event.primary_label.as_str()),
        category: event.category as i32,
        summary: SharedString::from(event.summary_text.as_str()),
        culprit_top: SharedString::from(culprit_top),
    }
}

// C2: 详情里的开机时长说明：<=120 秒标注启动风暴期，其余写开机后 X 小时 Y 分/X 分 Y 秒
fn format_boot_note(secs: u64) -> String {
    if secs <= find_stutter_core::types::BOOT_STORM_SECS {
        if secs < 60 {
            format!("开机后 {} 秒 · 启动风暴期", secs)
        } else {
            format!("开机后 {} 分 {} 秒 · 启动风暴期", secs / 60, secs % 60)
        }
    } else if secs < 3600 {
        format!("开机后 {} 分 {} 秒", secs / 60, secs % 60)
    } else {
        format!("开机后 {} 小时 {} 分", secs / 3600, (secs % 3600) / 60)
    }
}

fn format_peaks_line(peaks: Option<&EventPeaks>) -> String {
    let Some(p) = peaks else {
        return "这条旧记录未采集窗口峰值".to_string();
    };
    let mut parts = Vec::new();
    if p.max_cpu_percent > 0.0 {
        parts.push(format!("CPU {:.1}%", p.max_cpu_percent));
    }
    if p.max_mem_percent > 0.0 {
        parts.push(format!("内存 {:.1}%", p.max_mem_percent));
    }
    if p.max_disk_busy_percent > 0.0 {
        parts.push(format!("磁盘忙 {:.1}%", p.max_disk_busy_percent));
    }
    if p.max_disk_io_ms > 0.0 {
        parts.push(format!("IO 延迟 {:.1}ms", p.max_disk_io_ms));
    }
    if p.max_disk_read_bps > 0 {
        parts.push(format!("磁盘读 {}/s", fmt_bytes(p.max_disk_read_bps as f64)));
    }
    if p.max_disk_write_bps > 0 {
        parts.push(format!(
            "磁盘写 {}/s",
            fmt_bytes(p.max_disk_write_bps as f64)
        ));
    }
    if p.max_page_reads_per_sec > 0.0 {
        parts.push(format!("硬缺页 {:.0}/s", p.max_page_reads_per_sec));
    }
    if p.max_dpc_percent > 0.0 {
        parts.push(format!("DPC {:.1}%", p.max_dpc_percent));
    }
    if p.max_interrupt_percent > 0.0 {
        parts.push(format!("中断 {:.1}%", p.max_interrupt_percent));
    }
    if let Some(gpu) = p.max_gpu_usage_percent {
        parts.push(format!("GPU {:.1}%", gpu));
    }
    if p.sample_count > 0 {
        parts.push(format!("共 {} 个采样", p.sample_count));
    }
    if parts.is_empty() {
        "这条旧记录未采集窗口峰值".to_string()
    } else {
        parts.join("  ·  ")
    }
}

fn format_snapshot_line(snapshot: &Sample) -> String {
    let mut parts = Vec::new();
    if snapshot.cpu_usage_percent > 0.0 || snapshot.mem_usage_percent > 0.0 {
        parts.push(format!("CPU {:.1}%", snapshot.cpu_usage_percent));
        parts.push(format!("内存 {:.1}%", snapshot.mem_usage_percent));
    }
    if snapshot.mem_available_mb > 0 {
        parts.push(format!("可用内存 {} MB", snapshot.mem_available_mb));
    }
    if let Some(gpu) = snapshot.gpu_usage_percent {
        parts.push(format!("GPU {:.1}%", gpu));
    }
    if snapshot.disk_read_bps > 0 || snapshot.disk_write_bps > 0 {
        parts.push(format!(
            "磁盘读 {}/s / 写 {}/s",
            fmt_bytes(snapshot.disk_read_bps as f64),
            fmt_bytes(snapshot.disk_write_bps as f64)
        ));
    }
    if snapshot.page_reads_per_sec >= 1.0 {
        parts.push(format!("硬缺页 {:.0}/s", snapshot.page_reads_per_sec));
    }
    if snapshot.kernel_paged_bytes > 0 || snapshot.kernel_nonpaged_bytes > 0 {
        parts.push(format!(
            "内核池 分页 {} / 非分页 {}",
            fmt_bytes(snapshot.kernel_paged_bytes as f64),
            fmt_bytes(snapshot.kernel_nonpaged_bytes as f64)
        ));
    }
    if snapshot.handle_count > 0 {
        parts.push(format!("全机句柄 {}", snapshot.handle_count));
    }
    if parts.is_empty() {
        "当时未采集系统快照".to_string()
    } else {
        parts.join("  ·  ")
    }
}

fn format_culprits_detail(culprits: &[ProcessBrief]) -> String {
    if culprits.is_empty() {
        return String::new();
    }
    let total_io = |c: &ProcessBrief| c.io_read_bps.unwrap_or(0) + c.io_write_bps.unwrap_or(0);
    let max_io = culprits.iter().map(total_io).max().unwrap_or(0);
    let second_io = culprits
        .iter()
        .map(total_io)
        .filter(|v| *v < max_io)
        .max()
        .unwrap_or(0);
    let io_dominant = max_io > 0 && (second_io == 0 || max_io >= second_io * 3);

    culprits
        .iter()
        .map(|c| {
            let mut parts = vec![format!("{} (PID {})", c.name, c.pid)];
            if io_dominant && total_io(c) == max_io {
                parts.insert(0, "[磁盘高负载]".to_string());
            }
            if c.cpu_usage_percent >= 1.0 {
                parts.push(format!("CPU {:.1}%", c.cpu_usage_percent));
            }
            if c.mem_used_mb > 0 {
                parts.push(format!("内存 {} MB", c.mem_used_mb));
            }
            if let Some(h) = c.handle_count {
                parts.push(format!("句柄 {h}"));
            }
            if c.gdi_objects.is_some() || c.user_objects.is_some() {
                parts.push(format!(
                    "GDI {}/USER {}",
                    c.gdi_objects.unwrap_or(0),
                    c.user_objects.unwrap_or(0)
                ));
            }
            if c.io_read_bps.is_some() || c.io_write_bps.is_some() {
                parts.push(format!(
                    "IO 读 {}/写 {}",
                    fmt_bytes(c.io_read_bps.unwrap_or(0) as f64),
                    fmt_bytes(c.io_write_bps.unwrap_or(0) as f64)
                ));
            }
            if let Some(exe) = &c.exe_path {
                parts.push(exe.clone());
            }
            parts.join(" · ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn fmt_bytes(b: f64) -> String {
    if b >= 1e9 {
        format!("{:.1} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.1} KB", b / 1e3)
    } else {
        format!("{:.0} B", b)
    }
}

fn resolve_range(base: TimeRange, custom: &Option<(String, String)>) -> TimeRange {
    match (&base, custom) {
        (TimeRange::Custom(..), Some((from, to))) => TimeRange::Custom(from.clone(), to.clone()),
        _ => base,
    }
}

fn export_current_range(db_path: &std::path::Path, range: &TimeRange) -> anyhow::Result<(String, usize)> {
    let dir = std::env::var("USERPROFILE")
        .map(|p| Path::new(&p).join("Desktop"))
        .ok()
        .filter(|d| d.exists())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let label = range.label();
    let filename = format!("真实卡顿事件_{label}.csv");
    let path = dir.join(filename);

    let conn = analytics::open_readonly(db_path)?;
    analytics::ensure_indexes(&conn).ok();
    let redact = crate::skin::saved_privacy_prefs().export_redact;
    let count = analytics::export_real_events_csv_with_redaction(&conn, range, &path, redact)?;
    Ok((path.to_string_lossy().to_string(), count))
}

#[cfg(test)]
mod analysis_ui_tests {
    use super::*;
    use find_stutter_core::CauseKind;

    // C2: 详情里的开机时长说明：120 秒内含 120 标启动风暴期，分钟/秒与小时分钟格式化正确
    #[test]
    fn c2_format_boot_note_marks_boot_storm_and_formats_duration() {
        assert_eq!(format_boot_note(58), "开机后 58 秒 · 启动风暴期");
        assert_eq!(format_boot_note(87), "开机后 1 分 27 秒 · 启动风暴期");
        assert_eq!(format_boot_note(60), "开机后 1 分 0 秒 · 启动风暴期");
        assert_eq!(format_boot_note(120), "开机后 2 分 0 秒 · 启动风暴期");
        assert_eq!(format_boot_note(121), "开机后 2 分 1 秒");
        assert_eq!(format_boot_note(3600), "开机后 1 小时 0 分");
        assert_eq!(format_boot_note(7385), "开机后 2 小时 3 分");
    }

    // C30: 卡顿记录备查详情必须展示实际采集到的内核分页/非分页池与全机句柄
    #[test]
    fn c30_format_snapshot_line_includes_kernel_pool_and_handles() {
        let snap = Sample {
            cpu_usage_percent: 42.5,
            mem_usage_percent: 78.2,
            mem_available_mb: 3450,
            kernel_paged_bytes: 512_000_000,
            kernel_nonpaged_bytes: 280_000_000,
            handle_count: 148_200,
            ..Default::default()
        };
        let line = format_snapshot_line(&snap);
        assert!(line.contains("CPU 42.5%"), "line={line}");
        assert!(line.contains("内存 78.2%"), "line={line}");
        assert!(line.contains("分页 512.0 MB / 非分页 280.0 MB"), "line={line}");
        assert!(line.contains("全机句柄 148200"), "line={line}");

        let empty = Sample::default();
        assert_eq!(format_snapshot_line(&empty), "当时未采集系统快照");
    }

    // C29, C30: 真实卡顿汇总与分类计数必须同源，统计数字与事件列表完全一致
    #[test]
    fn c29_c30_summarize_real_events_counts_categories_and_top_metrics() {
        let mk = |id: i64, dur: u64, kind: CauseKind, label: &str, cat: u8, app: &str| EventRow {
            id,
            time_local: format!("2026-12-26 01:0{id}:00"),
            ts_secs: 1_798_218_000 + id * 60,
            duration_ms: dur,
            severity_cn: "严重".into(),
            causes_text: label.into(),
            culprits_text: app.into(),
            culprit_names: vec![app.into()],
            since_boot_secs: None,
            is_legacy_noise: false,
            is_direct_freeze: kind.is_direct_freeze(),
            build_induced: false,
            primary_kind: Some(kind),
            primary_label: label.into(),
            category: cat,
            summary_text: label.into(),
        };
        let events = vec![
            mk(1, 2400, CauseKind::UiFrozen, "界面冻结", 1, "Code.exe"),
            mk(2, 5200, CauseKind::SystemFreeze, "系统冻结", 2, "dwm.exe"),
            mk(3, 1800, CauseKind::UiFrozen, "界面冻结", 1, "Code.exe"),
            mk(4, 3100, CauseKind::DiskBusy, "磁盘繁忙", 3, "TiWorker.exe"),
            mk(5, 1900, CauseKind::MemLow, "内存不足", 4, "chrome.exe"),
        ];
        let summary = summarize_real_events(&events);
        assert_eq!(summary.total, 5);
        assert_eq!(summary.worst_duration, "5.2s");
        assert_eq!(summary.top_type, "界面冻结 (2)");
        assert_eq!(summary.top_app, "Code.exe (2)");
        assert_eq!(summary.cat_ui, 2);
        assert_eq!(summary.cat_sys, 1);
        assert_eq!(summary.cat_driver_disk, 1);
        assert_eq!(summary.cat_mem_kernel, 1);
    }
}
