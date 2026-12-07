use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, Duration as ChronoDuration, Local, NaiveDate, Utc};
use find_stutter_core::logger::{DailyTraffic, DailyTrafficCache, DailyTrafficDetail};
use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};

mod process_detail;


const TRAFFIC_LOGICAL_W: f32 = 920.0;
const TRAFFIC_LOGICAL_H: f32 = 640.0;


const LOOKBACK_DAYS: i64 = 60;


const REFRESH_INTERVAL: Duration = Duration::from_secs(15);


const MIN_LOAD_INTERVAL: Duration = Duration::from_secs(2);


const EST_MARK: &str = "≈";

const GIB: u64 = 1024 * 1024 * 1024;
const TIB: u64 = GIB * 1024;


#[derive(Debug, Clone, PartialEq, Eq)]
enum TrafficOutcome {

    Ok(Vec<DailyTrafficDetail>),

    Failed(String),
}


#[derive(Debug, Clone, Default)]
struct CacheState {

    rows: Vec<DailyTrafficDetail>,

    loaded: bool,

    loaded_at: Option<DateTime<Local>>,

    last_error: Option<String>,
}

impl CacheState {

    fn traffic_rows(&self) -> Vec<DailyTraffic> {
        self.rows.iter().map(|d| d.traffic).collect()
    }


    fn estimated_dates(&self) -> HashSet<NaiveDate> {
        self.rows
            .iter()
            .filter(|d| d.estimated)
            .map(|d| d.traffic.date)
            .collect()
    }
}


#[derive(Debug, Default)]
struct LoadGate {

    last_started: Option<Instant>,

    in_flight: bool,

    prewarm_failed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadSource {
    Open,
    Auto,
    Prewarm,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadDecision {
    Start,

    SkipInFlight,

    SkipTooSoon,

    SkipPrewarm,
}

impl LoadGate {


    fn admit(&mut self, now: Instant, source: LoadSource) -> LoadDecision {
        if self.in_flight {
            return LoadDecision::SkipInFlight;
        }
        if source == LoadSource::Prewarm && self.last_started.is_some() {
            return LoadDecision::SkipPrewarm;
        }
        if let Some(last) = self.last_started {

            let retry_failed_prewarm = source == LoadSource::Open && self.prewarm_failed;
            if !retry_failed_prewarm && now.saturating_duration_since(last) < MIN_LOAD_INTERVAL {
                return LoadDecision::SkipTooSoon;
            }
        }
        self.last_started = Some(now);
        self.in_flight = true;
        self.prewarm_failed = false;
        LoadDecision::Start
    }
}


struct LoadInFlight(Arc<Mutex<LoadGate>>);

impl Drop for LoadInFlight {
    fn drop(&mut self) {
        self.0.lock().unwrap().in_flight = false;
    }
}


pub struct TrafficHistory {
    db_path: PathBuf,
    query_cache: Mutex<Option<DailyTrafficCache>>,
    daily: Mutex<CacheState>,
    detail: Mutex<process_detail::DetailState>,
    gate: Arc<Mutex<LoadGate>>,
    view: Mutex<Option<TrafficView>>,
}

#[derive(Clone)]
struct TrafficView {
    ui: slint::Weak<crate::TrafficStats>,
    stats_mode: Arc<Mutex<i32>>,
    scale_mode: Arc<Mutex<i32>>,
    month: Arc<Mutex<(i32, u32)>>,
}


pub struct TrafficStatsWindow {
    ui: crate::TrafficStats,
    history: Arc<TrafficHistory>,

    refresh_timer: Arc<Mutex<Timer>>,
    on_closed: Rc<std::cell::RefCell<Option<Box<dyn Fn()>>>>,
}


fn recompute_from_cache(
    ui: &crate::TrafficStats,
    daily: &Mutex<CacheState>,
    stats_mode: &Mutex<i32>,
    scale_mode: &Mutex<i32>,
    month: &Mutex<(i32, u32)>,
) {
    let state = daily.lock().unwrap().clone();
    let stats = *stats_mode.lock().unwrap();
    let scale = *scale_mode.lock().unwrap();
    let month = *month.lock().unwrap();
    recompute(ui, &state, stats, scale, month);
}

impl TrafficStatsWindow {


    pub fn show(db_path: PathBuf) -> anyhow::Result<Self> {
        Self::show_with_history(Arc::new(TrafficHistory::new(db_path)))
    }


    pub fn show_with_history(history: Arc<TrafficHistory>) -> anyhow::Result<Self> {
        Self::show_with_history_and_anchor(history, None)
    }

    pub fn show_with_history_and_anchor(
        history: Arc<TrafficHistory>,
        anchor: Option<&slint::Window>,
    ) -> anyhow::Result<Self> {
        let ui = crate::TrafficStats::new()?;
        let stats_mode: Arc<Mutex<i32>> = Arc::new(Mutex::new(0));
        let scale_mode = Arc::new(Mutex::new(ui.get_scale_mode()));
        let month: Arc<Mutex<(i32, u32)>> = Arc::new(Mutex::new(current_month()));
        let refresh_timer: Arc<Mutex<Timer>> = Arc::new(Mutex::new(Timer::default()));
        let on_closed: Rc<std::cell::RefCell<Option<Box<dyn Fn()>>>> =
            Rc::new(std::cell::RefCell::new(None));


        recompute_from_cache(&ui, &history.daily, &stats_mode, &scale_mode, &month);
        history.connect_detail(&ui);

        let pre_maximize_rect: Arc<Mutex<Option<(i32, i32, i32, i32)>>> =
            Arc::new(Mutex::new(None));

        let toggle_maximize = {
            let weak_max = ui.as_weak();
            let pre_max = pre_maximize_rect.clone();
            Arc::new(move || {
                let Some(ui) = weak_max.upgrade() else {
                    return;
                };
                if ui.get_is_maximized() {
                    let target = pre_max
                        .lock()
                        .unwrap()
                        .take()
                        .or_else(|| {
                            crate::window::plan_centered_rect(TRAFFIC_LOGICAL_W, TRAFFIC_LOGICAL_H)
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
        let timer_for_close = refresh_timer.clone();
        let history_for_close = Arc::clone(&history);
        let on_closed_for_close = on_closed.clone();
        ui.on_close_requested(move || {
            timer_for_close.lock().unwrap().stop();
            log::info!("历史流量统计：窗口关闭，停止低频刷新");
            if let Some(ui) = weak_close.upgrade() {
                history_for_close.close_detail(&ui);
                let _ = ui.hide();
            }
            if let Some(cb) = on_closed_for_close.borrow().as_ref() {
                cb();
            }
        });

        let weak_native_close = ui.as_weak();
        let timer_for_native_close = refresh_timer.clone();
        let history_for_native_close = Arc::clone(&history);
        let on_native_close = on_closed.clone();
        ui.window().on_close_requested(move || {
            timer_for_native_close.lock().unwrap().stop();
            if let Some(ui) = weak_native_close.upgrade() {
                history_for_native_close.close_detail(&ui);
            }
            if let Some(cb) = on_native_close.borrow().as_ref() {
                cb();
            }
            slint::CloseRequestResponse::HideWindow
        });


        ui.on_view_changed(move |idx| {
            log::info!("历史流量统计：切换到{}", if idx == 1 { "日历视图" } else { "列表视图" });
        });


        let history_for_mode = Arc::clone(&history);
        let mode_for_stats = stats_mode.clone();
        let scale_for_mode = scale_mode.clone();
        let month_for_mode = month.clone();
        let weak_mode = ui.as_weak();
        ui.on_stats_mode_changed(move |idx| {
            *mode_for_stats.lock().unwrap() = idx;
            log::info!(
                "历史流量统计：统计方式 = {}",
                match idx {
                    1 => "周",
                    2 => "月",
                    _ => "日",
                }
            );
            if let Some(ui) = weak_mode.upgrade() {
                ui.set_stats_mode(idx);

                recompute_from_cache(
                    &ui,
                    &history_for_mode.daily,
                    &mode_for_stats,
                    &scale_for_mode,
                    &month_for_mode,
                );
            }
        });


        let history_for_scale = Arc::clone(&history);
        let mode_for_scale = stats_mode.clone();
        let scale_for_scale = scale_mode.clone();
        let month_for_scale = month.clone();
        let weak_scale = ui.as_weak();
        ui.on_scale_mode_changed(move |idx| {
            *scale_for_scale.lock().unwrap() = idx;
            if let Some(ui) = weak_scale.upgrade() {


                ui.set_scale_mode(idx);
                recompute_from_cache(
                    &ui,
                    &history_for_scale.daily,
                    &mode_for_scale,
                    &scale_for_scale,
                    &month_for_scale,
                );
            }
        });


        let history_for_step = Arc::clone(&history);
        let mode_for_step = stats_mode.clone();
        let scale_for_step = scale_mode.clone();
        let month_for_step = month.clone();
        let weak_step = ui.as_weak();
        ui.on_month_step(move |delta| {
            {
                let mut m = month_for_step.lock().unwrap();
                *m = shift_month(*m, delta);
            }
            if let Some(ui) = weak_step.upgrade() {
                recompute_from_cache(
                    &ui,
                    &history_for_step.daily,
                    &mode_for_step,
                    &scale_for_step,
                    &month_for_step,
                );
            }
        });


        let history_for_reset = Arc::clone(&history);
        let mode_for_reset = stats_mode.clone();
        let scale_for_reset = scale_mode.clone();
        let month_for_reset = month.clone();
        let weak_reset = ui.as_weak();
        ui.on_month_reset(move || {
            *month_for_reset.lock().unwrap() = current_month();
            if let Some(ui) = weak_reset.upgrade() {
                recompute_from_cache(
                    &ui,
                    &history_for_reset.daily,
                    &mode_for_reset,
                    &scale_for_reset,
                    &month_for_reset,
                );
            }
        });


        // C15: 打开历史流量统计窗口时自动避开可见悬浮窗
        let planned = crate::window::plan_secondary_rect(
            TRAFFIC_LOGICAL_W,
            TRAFFIC_LOGICAL_H,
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

        if planned.is_none() {
            crate::window::fit_window_to_work(ui.window());
        }

        crate::window::ensure_app_window_for(ui.window());
        crate::window::install_native_resize(ui.window());
        crate::window::bring_to_front_ex(ui.window(), ui.get_pinned());

        let weak_toolwin = ui.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(500), move || {
            if let Some(ui) = weak_toolwin.upgrade() {
                crate::window::ensure_app_window_for(ui.window());
                crate::window::install_native_resize(ui.window());
            }
        });

        *history.view.lock().unwrap() = Some(TrafficView {
            ui: ui.as_weak(),
            stats_mode,
            scale_mode,
            month,
        });
        let win = Self {
            ui,
            history,
            refresh_timer,
            on_closed,
        };

        win.start_auto_refresh();
        Ok(win)
    }


    fn start_auto_refresh(&self) {
        let weak = self.ui.as_weak();
        let history = Arc::clone(&self.history);
        self.refresh_timer.lock().unwrap().start(
            TimerMode::Repeated,
            REFRESH_INTERVAL,
            move || {

                let Some(ui) = weak.upgrade() else {
                    return;
                };
                if !ui.window().is_visible() {
                    return;
                }
                history.load(LoadSource::Auto);
                history.refresh_detail();
            },
        );
    }


    pub fn refresh(&self) {
        self.refresh_with_anchor(None);
    }

    pub fn refresh_with_anchor(&self, avoid_overlay: Option<&slint::Window>) {
        if !self.ui.window().is_visible() {
            let _ = self.ui.show();
            crate::window::ensure_app_window_for(self.ui.window());
            crate::window::install_native_resize(self.ui.window());

            self.start_auto_refresh();
        }
        if !self.ui.get_is_maximized() {
            if let Some(ov) = avoid_overlay {
                crate::window::ensure_window_avoids_overlay(self.ui.window(), ov);
            }
        }

        crate::window::bring_to_front_ex(self.ui.window(), self.ui.get_pinned());

        self.history.load(LoadSource::Open);
    }


    pub fn window(&self) -> &slint::Window {
        self.ui.window()
    }

    pub fn set_on_closed(&self, f: impl Fn() + 'static) {
        *self.on_closed.borrow_mut() = Some(Box::new(f));
    }
}

impl Drop for TrafficStatsWindow {
    fn drop(&mut self) {
        self.refresh_timer.lock().unwrap().stop();
    }
}

impl TrafficHistory {
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            query_cache: Mutex::default(),
            daily: Mutex::new(CacheState::default()),
            detail: Mutex::default(),
            gate: Arc::new(Mutex::new(LoadGate::default())),
            view: Mutex::new(None),
        }
    }


    pub fn prewarm(self: &Arc<Self>) {
        self.load(LoadSource::Prewarm);
    }

    pub fn release_memory(&self) {
        *self.view.lock().unwrap() = None;
        *self.query_cache.lock().unwrap() = None;
        *self.daily.lock().unwrap() = CacheState::default();
        *self.detail.lock().unwrap() = Default::default();
        self.gate.lock().unwrap().last_started = None;
    }

    fn load(self: &Arc<Self>, source: LoadSource) {
        let decision = self.gate.lock().unwrap().admit(Instant::now(), source);
        if decision != LoadDecision::Start {
            if source == LoadSource::Open {
                log::debug!("历史流量统计：跳过本次查询（{decision:?}）");
            }
            return;
        }

        let in_flight = LoadInFlight(Arc::clone(&self.gate));
        let retrying_first_load = {
            let mut state = self.daily.lock().unwrap();
            !state.loaded && state.last_error.take().is_some()
        };
        if retrying_first_load {
            self.render_view();
        }

        let history = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("traffic-daily".into())
            .spawn(move || {
                let outcome =
                    query_daily(&history.db_path, &mut history.query_cache.lock().unwrap());
                let _ = slint::invoke_from_event_loop(move || {
                    let _in_flight = in_flight;
                    history.handle_outcome(source, outcome);
                });
            });

        if let Err(err) = spawned {
            log::warn!("历史流量统计：查询线程启动失败（{err}）");
            self.handle_outcome(source, TrafficOutcome::Failed("无法启动查询线程".into()));
        }
    }

    fn handle_outcome(&self, source: LoadSource, outcome: TrafficOutcome) {
        if source == LoadSource::Prewarm && matches!(&outcome, TrafficOutcome::Failed(_)) {
            self.gate.lock().unwrap().prewarm_failed = true;

            let visible = self
                .view
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|view| view.ui.upgrade())
                .is_some_and(|ui| ui.window().is_visible());
            if !visible {
                return;
            }
        }
        merge_outcome(&mut self.daily.lock().unwrap(), outcome, Local::now());
        self.render_view();
    }

    fn render_view(&self) {
        let view = self.view.lock().unwrap().clone();
        if let Some(view) = view {
            if let Some(ui) = view.ui.upgrade() {
                recompute_from_cache(
                    &ui,
                    &self.daily,
                    &view.stats_mode,
                    &view.scale_mode,
                    &view.month,
                );
                self.render_detail(&ui);
            }
        }
    }
}


fn query_daily(db_path: &Path, cache: &mut Option<DailyTrafficCache>) -> TrafficOutcome {

    let since = (Utc::now() - ChronoDuration::days(LOOKBACK_DAYS))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string();
    let conn = match crate::analytics::open_readonly(db_path) {
        Ok(c) => c,
        Err(e) => {
            log::warn!("历史流量统计：打开数据库失败 ({})", e);
            return TrafficOutcome::Failed(format!("打开数据库失败：{e}"));
        }
    };
    let mut rows = match DailyTrafficCache::refresh(cache, &conn, &since) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("历史流量统计：每日流量查询失败 ({})", e);
            return TrafficOutcome::Failed(format!("查询失败：{e}"));
        }
    };

    let today = Local::now().date_naive();
    rows.retain(|d| d.traffic.date <= today);
    TrafficOutcome::Ok(rows)
}


fn merge_outcome(cache: &mut CacheState, outcome: TrafficOutcome, now: DateTime<Local>) {
    match outcome {
        TrafficOutcome::Ok(rows) => {
            cache.rows = rows;
            cache.loaded = true;
            cache.loaded_at = Some(now);
            cache.last_error = None;
        }
        TrafficOutcome::Failed(reason) => {

            cache.last_error = Some(reason);
        }
    }
}


fn current_month() -> (i32, u32) {
    let today = Local::now().date_naive();
    (today.year(), today.month())
}


fn shift_month((year, month): (i32, u32), delta: i32) -> (i32, u32) {
    let mut y = year;
    let mut m = month as i32 + delta;
    while m > 12 {
        m -= 12;
        y += 1;
    }
    while m < 1 {
        m += 12;
        y -= 1;
    }
    (y, m as u32)
}


#[derive(Debug, Clone, PartialEq, Eq)]
struct AggRow {

    sort_date: NaiveDate,

    label: String,
    up: u64,
    down: u64,

    estimated: bool,
}

impl AggRow {
    fn total(&self) -> u64 {
        self.up.saturating_add(self.down)
    }
}


fn aggregate(daily: &[DailyTraffic], mode: i32, estimated_dates: &HashSet<NaiveDate>) -> Vec<AggRow> {
    use std::collections::BTreeMap;


    let mut by_key: BTreeMap<NaiveDate, AggRow> = BTreeMap::new();
    for d in daily {
        let (key, label) = match mode {
            1 => {
                let iso = d.date.iso_week();

                let monday = d.date - ChronoDuration::days(d.date.weekday().num_days_from_monday() as i64);
                (monday, format!("{}/第 {} 周", iso.year(), iso.week()))
            }
            2 => {
                let first = NaiveDate::from_ymd_opt(d.date.year(), d.date.month(), 1).unwrap_or(d.date);
                (first, format!("{}/{}", d.date.year(), d.date.month()))
            }
            _ => (d.date, d.date.format("%Y-%m-%d").to_string()),
        };
        let est = estimated_dates.contains(&d.date);
        let slot = by_key.entry(key).or_insert_with(|| AggRow {
            sort_date: key,
            label,
            up: 0,
            down: 0,
            estimated: false,
        });
        slot.up = slot.up.saturating_add(d.sent_bytes);
        slot.down = slot.down.saturating_add(d.recv_bytes);
        slot.estimated |= est;
    }

    let mut rows: Vec<AggRow> = by_key.into_values().collect();
    rows.reverse();
    rows
}


fn bar_ratio(value: u64, min_nz: u64, max: u64, log_scale: bool) -> f32 {
    if value == 0 || max == 0 {
        return 0.0;
    }
    let v = value as f64;
    let m = max as f64;
    let r = if log_scale {
        if max == min_nz {
            1.0
        } else {
            ((v.ln() - (min_nz as f64).ln()) / (m.ln() - (min_nz as f64).ln())).max(0.0)
        }
    } else {
        v / m
    };
    if r.is_finite() {
        (r as f32).clamp(0.0, 1.0)
    } else {
        0.0
    }
}


fn format_traffic_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    let mut v = bytes as f64;
    let mut unit = 0usize;
    while v >= 1024.0 && unit + 1 < UNITS.len() {
        v /= 1024.0;
        unit += 1;
    }
    let text = if v >= 100.0 {
        format!("{:.1}", v)
    } else {
        format!("{:.2}", v)
    };
    format!("{} {}", trim_trailing_zeros(&text), UNITS[unit])
}


fn trim_trailing_zeros(s: &str) -> String {
    if !s.contains('.') {
        return s.to_string();
    }
    let t = s.trim_end_matches('0').trim_end_matches('.');
    if t.is_empty() {
        "0".to_string()
    } else {
        t.to_string()
    }
}


fn format_cal_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return String::new();
    }
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    let v = bytes as f64;
    if bytes >= TIB {
        format!("{:.1}T", v / TIB as f64)
    } else if bytes >= GIB {
        let g = v / GIB as f64;
        if g < 10.0 {
            format!("{:.1}G", g)
        } else {
            format!("{:.0}G", g)
        }
    } else if bytes >= MB {
        format!("{:.0}M", v / MB as f64)
    } else if bytes >= KB {
        format!("{:.0}K", v / KB as f64)
    } else {
        format!("{bytes}B")
    }
}


fn format_cal_bytes_marked(bytes: u64, estimated: bool) -> String {
    let base = format_cal_bytes(bytes);
    if estimated && !base.is_empty() {
        format!("{EST_MARK}{base}")
    } else {
        base
    }
}


fn traffic_level(total: u64) -> i32 {
    if total == 0 {
        return -1;
    }
    if total < GIB {
        0
    } else if total < 10 * GIB {
        1
    } else if total < 100 * GIB {
        2
    } else if total < TIB {
        3
    } else {
        4
    }
}


fn build_calendar(
    year: i32,
    month: u32,
    daily: &[DailyTraffic],
    estimated_dates: &HashSet<NaiveDate>,
) -> Vec<crate::CalCell> {
    use std::collections::HashMap;

    let mut by_day: HashMap<NaiveDate, u64> = HashMap::new();
    for d in daily {
        if d.date.year() == year && d.date.month() == month {
            let slot = by_day.entry(d.date).or_insert(0);
            *slot = slot.saturating_add(d.sent_bytes.saturating_add(d.recv_bytes));
        }
    }

    let Some(first) = NaiveDate::from_ymd_opt(year, month, 1) else {
        return Vec::new();
    };

    let offset = first.weekday().num_days_from_sunday() as i64;
    let start = first - ChronoDuration::days(offset);

    let mut cells = Vec::with_capacity(42);
    let today = Local::now().date_naive();
    for i in 0..42i64 {
        let date = start + ChronoDuration::days(i);
        let in_month = date.year() == year && date.month() == month;

        let total = if in_month {
            by_day.get(&date).copied().unwrap_or(0)
        } else {
            0
        };
        let level = if in_month { traffic_level(total) } else { -1 };
        cells.push(crate::CalCell {
            drill_date: if in_month && by_day.contains_key(&date) {
                date.to_string().into()
            } else {
                SharedString::new()
            },
            day: date.day() as i32,
            level,
            in_month,

            is_today: in_month && date == today,
            total_text: if in_month {
                SharedString::from(format_cal_bytes_marked(
                    total,
                    estimated_dates.contains(&date),
                ))
            } else {
                SharedString::new()
            },
        });
    }
    cells
}


fn month_totals(
    year: i32,
    month: u32,
    daily: &[DailyTraffic],
    estimated_dates: &HashSet<NaiveDate>,
) -> (u64, u64, bool, bool) {
    let mut up = 0u64;
    let mut down = 0u64;
    let mut has = false;
    let mut estimated = false;
    for d in daily {
        if d.date.year() == year && d.date.month() == month {
            has = true;
            up = up.saturating_add(d.sent_bytes);
            down = down.saturating_add(d.recv_bytes);
            estimated |= estimated_dates.contains(&d.date);
        }
    }
    (up, down, has, estimated)
}


fn recompute(
    ui: &crate::TrafficStats,
    state: &CacheState,
    stats_mode: i32,
    scale_mode: i32,
    month: (i32, u32),
) {
    let daily = state.traffic_rows();
    let estimated_dates = state.estimated_dates();


    let agg = aggregate(&daily, stats_mode, &estimated_dates);
    let max = agg.iter().map(|r| r.total()).max().unwrap_or(0);

    let min_nz = agg
        .iter()
        .map(|r| r.total())
        .filter(|v| *v > 0)
        .min()
        .unwrap_or(0);
    let log_scale = scale_mode == 0;
    let total_up: u64 = agg.iter().fold(0u64, |a, r| a.saturating_add(r.up));
    let total_down: u64 = agg.iter().fold(0u64, |a, r| a.saturating_add(r.down));
    let total = total_up.saturating_add(total_down);
    let any_estimated = agg.iter().any(|r| r.estimated);

    let rows: Vec<crate::TrafficRow> = agg
        .iter()
        .map(|r| crate::TrafficRow {
            label: SharedString::from(r.label.clone()),
            up: SharedString::from(format_traffic_bytes(r.up)),
            down: SharedString::from(format_traffic_bytes(r.down)),


            total: SharedString::from(if r.estimated {
                format!("{EST_MARK}{}", format_traffic_bytes(r.total()))
            } else {
                format_traffic_bytes(r.total())
            }),
            ratio: bar_ratio(r.total(), min_nz, max, log_scale),
        })
        .collect();

    ui.set_has_data(!rows.is_empty());
    let (empty_title, empty_description) = match (state.loaded, state.last_error.is_some()) {
        (_, true) => ("流量数据暂不可用", "窗口打开时会自动重试"),
        (false, false) => ("正在加载流量数据…", "正在读取历史记录"),
        (true, false) => ("暂无流量数据", "当前统计范围内没有流量记录"),
    };
    ui.set_empty_title(empty_title.into());
    ui.set_empty_description(empty_description.into());
    ui.set_rows(ModelRc::from(Rc::new(VecModel::from(rows))));


    let summary_main = if !state.loaded && agg.is_empty() {
        if state.last_error.is_some() {
            "流量数据暂不可用".to_string()
        } else {
            "正在加载…".to_string()
        }
    } else {
        format!(
            "共 {} 条 · 累计 {}",
            agg.len(),
            format_traffic_bytes(total)
        )
    };
    ui.set_summary_main(SharedString::from(summary_main));
    ui.set_summary_sub(SharedString::from(summary_sub_text(
        state,
        total_up,
        total_down,
        any_estimated,
        stats_mode,
    )));


    ui.set_cells(ModelRc::from(Rc::new(VecModel::from(build_calendar(
        month.0,
        month.1,
        &daily,
        &estimated_dates,
    )))));
    ui.set_month_text(SharedString::from(format!("{} 年 {} 月", month.0, month.1)));
    let (m_up, m_down, has_month, m_est) =
        month_totals(month.0, month.1, &daily, &estimated_dates);
    if has_month {
        let month_is_current = is_current_month(month, Local::now().date_naive());
        ui.set_cal_summary_main(SharedString::from(format!(
            "{}本月总流量 {}{}",
            if month_is_current { "截至今日 · " } else { "" },
            if m_est { EST_MARK } else { "" },
            format_traffic_bytes(m_up.saturating_add(m_down))
        )));
        ui.set_cal_summary_sub(SharedString::from(format!(
            "上传 {} · 下载 {}{}{}",
            format_traffic_bytes(m_up),
            format_traffic_bytes(m_down),
            if m_est { "（含估算值）" } else { "" },
            if state.last_error.is_some() { " · 更新失败，显示上次结果" } else { "" }
        )));
    } else {


        let title = match (state.loaded, state.last_error.is_some()) {
            (_, true) => "本月数据暂不可用",
            (false, false) => "正在加载…",
            (true, false) => "本月暂无数据",
        };
        ui.set_cal_summary_main(title.into());
        ui.set_cal_summary_sub(state.last_error.as_deref().unwrap_or_default().into());
    }
}


fn is_current_month(month: (i32, u32), today: NaiveDate) -> bool {
    month.0 == today.year() && month.1 == today.month()
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Coverage {
    first: NaiveDate,
    last: NaiveDate,
}

impl Coverage {

    fn of(daily: &[DailyTraffic]) -> Option<Self> {
        let first = daily.iter().map(|d| d.date).min()?;
        let last = daily.iter().map(|d| d.date).max()?;
        Some(Self { first, last })
    }


    fn range_text(&self) -> String {
        if self.first == self.last {
            return self.first.format("%Y-%m-%d").to_string();
        }
        if self.first.year() == self.last.year() {
            format!(
                "{} ~ {}",
                self.first.format("%m-%d"),
                self.last.format("%Y-%m-%d")
            )
        } else {
            format!(
                "{} ~ {}",
                self.first.format("%Y-%m-%d"),
                self.last.format("%Y-%m-%d")
            )
        }
    }
}


fn summary_sub_text(
    state: &CacheState,
    total_up: u64,
    total_down: u64,
    any_estimated: bool,
    stats_mode: i32,
) -> String {
    if !state.loaded {
        return match &state.last_error {
            Some(err) => format!("数据暂不可用（{err}）"),
            None => "正在读取历史数据…".to_string(),
        };
    }
    let mut parts: Vec<String> = Vec::new();
    parts.push(format!(
        "上传 {} · 下载 {}",
        format_traffic_bytes(total_up),
        format_traffic_bytes(total_down)
    ));
    if let Some(err) = &state.last_error {

        parts.push(format!("数据可能不是最新（{err}），显示上次结果"));
    }
    if any_estimated {
        parts.push(format!("含估算值（{EST_MARK} 标记）"));
    }
    let coverage = Coverage::of(&state.traffic_rows());
    if let Some(c) = coverage {
        parts.push(format!("数据范围 {}", c.range_text()));
    }
    if let Some(at) = state.loaded_at {
        parts.push(format!("更新于 {}", at.format("%m-%d %H:%M")));
    }
    if let Some(note) = incomplete_period_note(stats_mode, Local::now().date_naive(), coverage) {
        parts.push(note.to_string());
    }
    parts.join(" · ")
}


fn incomplete_period_note(
    stats_mode: i32,
    today: NaiveDate,
    coverage: Option<Coverage>,
) -> Option<&'static str> {
    let covers_today = coverage.is_some_and(|c| c.first <= today && today <= c.last);
    if !covers_today {
        return None;
    }
    match stats_mode {

        1 => {
            let monday = today - ChronoDuration::days(today.weekday().num_days_from_monday() as i64);
            if monday < today {
                Some("当周尚未结束")
            } else {
                None
            }
        }

        2 => {
            let first = NaiveDate::from_ymd_opt(today.year(), today.month(), 1)?;
            if first < today {
                Some("当月尚未结束")
            } else {
                None
            }
        }

        _ => Some("今天数据仍在累计"),
    }
}
