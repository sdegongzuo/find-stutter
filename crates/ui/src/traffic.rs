//! 历史流量统计窗口（悬浮窗列3 行1 / 行2 的今日累计流量点击打开）。
//!
//! 复用 `AnalysisWindow` 的窗口模式（`Arc<Mutex<Option<Arc<...>>>>` 首次创建 +
//! 之后只 `refresh()`，见 `lib.rs`），风格也对齐 `Analysis`：no-frame 窗口 +
//! 透明背景 + 白底背板 + 自绘标题栏（拖动经 `drag-moved` 回调）。
//!
//! ## 线程模型（硬约束：UI 线程绝不碰 sqlite）
//!
//! - 日汇总走 [`TrafficHistory::load`]：后台线程查 [`daily_network_traffic_detail`]
//!   → `slint::invoke_from_event_loop` 把结果推回 UI 线程。
//!   上一次查询的回调处理完前，后续请求复用该查询。
//! - 视图内一切切换（日/周/月、对数/线性、翻月）**只读内存缓存重算**，
//!   不重新查库：聚合与日历生成都是几十行的纯函数，UI 线程做无感知。
//! - 日期详情按需在后台读取，搜索和排序只使用已加载的进程数据。
//!
//! ## 刷新时机
//!
//! 1. 点悬浮窗入口 → `refresh()`。首次创窗也只走这条路径：`show()` **自己不再查库**，
//!    否则建窗后调用方紧接着的 `refresh()` 会让开窗瞬间连打两次库；
//! 2. 窗口可见时每 [`REFRESH_INTERVAL`] 低频刷新一次；隐藏（关闭按钮）立即停表，
//!    隐藏期间就算表还活着也不查库（定时器回调里先卡一道 `is_visible`）；
//! 3. 悬浮窗就绪后可预查一次，结果与点击入口共用缓存。
//! 4. [`LoadGate`] 保证同一时刻只有一个查询，并控制连续刷新之间的最小间隔。
//!
//! ## 口径
//!
//! 数据层 [`daily_network_traffic_detail`] 已经按「字节总量」口径算好每日流量：原始行取
//! 本采样间隔的字节增量，降采样分钟行取该分钟聚合出的 SUM（不再按峰值 ×60 反推）。
//! 本模块**不做任何补偿/换算**，只做按日 → 按周/月的纯加法聚合。
//!
//! ## 三种「数据不是看上去那样」的状态（都必须让用户看见）
//!
//! - **查询失败**：打开库 / 查询出错时**保留上次成功结果**（见 [`merge_outcome`]），
//!   只把原因写进 [`CacheState::last_error`] 并在汇总行提示。旧实现在失败时返回空表
//!   并无条件覆盖缓存，用户看到「暂无流量数据」会误判成「真的没流量」。
//! - **估算值**：历史库里被旧版本降采样过的分钟行没有字节总量，数据层按峰值 ×60 估算
//!   并给出 `DailyTrafficDetail::estimated`。这类日期在列表「总流量」列与日历格流量前
//!   加 [`EST_MARK`]（`≈`），汇总行再加「含估算值」说明。
//! - **覆盖范围 / 不完整周期**：汇总行给出实际数据日期区间、最后更新时间，以及
//!   今天 / 进行中的 ISO 周 / 当月这类「还没走完」的周期提示。

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Datelike, Duration as ChronoDuration, Local, NaiveDate, Utc};
use find_stutter_core::logger::{daily_network_traffic_detail, DailyTraffic, DailyTrafficDetail};
use slint::{Brush, Color, ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};

mod process_detail;

/// 窗口初始尺寸（逻辑像素，与 `overlay.slint` 的 `TrafficStats` 声明同源）。
///
/// 只在「显示之前推算落点」时用：那一刻窗口还没创建，拿不到它自己的尺寸。
/// 改 .slint 里的 width/height 必须同步改这里，否则居中会算偏。
const TRAFFIC_LOGICAL_W: f32 = 880.0;
const TRAFFIC_LOGICAL_H: f32 = 620.0;

/// 查库回溯天数：日历可翻到前两个月，多取一点冗余无害（服务只保留有限天数）。
const LOOKBACK_DAYS: i64 = 60;

/// 窗口可见时的低频刷新间隔。
///
/// 历史窗口的数据一小时才长一截，而查库是「按天遍历 + 每天一条聚合 SQL」；
/// 15 秒足够跟上「今天」那一格的增长，又不会让共享只读连接频繁占住 WAL 读视图。
/// 窗口隐藏时定时器直接 stop，不留后台轮询。
const REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// 两次查询的最小间隔：双击入口、定时器与手动刷新撞车时，只真正查一次库。
const MIN_LOAD_INTERVAL: Duration = Duration::from_secs(2);

/// 估算值的可见标记：列表「总流量」列、日历格流量、汇总行共用同一个符号。
const EST_MARK: &str = "≈";

const GIB: u64 = 1024 * 1024 * 1024;
const TIB: u64 = GIB * 1024;

/// 一次查询的结果：要么整批新数据，要么「失败 + 原因」。
///
/// 失败**不携带空表**：空表与「查询成功但库里确实没数据」在语义上不同，
/// 前者必须保留旧缓存，后者才该把缓存换成空（见 [`merge_outcome`]）。
#[derive(Debug, Clone, PartialEq, Eq)]
enum TrafficOutcome {
    /// 查询成功（空表也是成功：库里确实没有这个区间的数据）
    Ok(Vec<DailyTrafficDetail>),
    /// 查询失败，附带给用户看的原因
    Failed(String),
}

/// 日聚合缓存 + 「这份缓存是怎么来的」的全部元信息。
///
/// 整体替换而不是逐字段加锁：UI 线程克隆一次快照即可重算，
/// 不必在读的同时担心中间态（例如已换数据但还没换加载时间）。
#[derive(Debug, Clone, Default)]
struct CacheState {
    /// 上次**成功**查询的每日数据；查询失败时保持不变
    rows: Vec<DailyTrafficDetail>,
    /// 至少成功查过一次（用来区分「首帧占位」与「查到了但库里没有」）
    loaded: bool,
    /// 上次成功查询的本地时间
    loaded_at: Option<DateTime<Local>>,
    /// 最近一次查询失败的原因（成功后清空）
    last_error: Option<String>,
}

impl CacheState {
    /// 只把行数据交给聚合函数（本模块的纯函数都只关心日期与字节量）。
    fn traffic_rows(&self) -> Vec<DailyTraffic> {
        self.rows.iter().map(|d| d.traffic).collect()
    }

    /// 含估算值的日期集合（列表「总流量」列与日历格据此加 [`EST_MARK`]）。
    fn estimated_dates(&self) -> HashSet<NaiveDate> {
        self.rows
            .iter()
            .filter(|d| d.estimated)
            .map(|d| d.traffic.date)
            .collect()
    }
}

/// 查询闸门：保证同一时刻只有一个查询在飞，且两次查询不贴在一起。
///
/// 「刷新不重复查询」只靠 UI 侧的可见性判断不够——入口点击、定时器、
/// 建窗后的首次加载可能在毫秒内连着来三次。闸门放在共享状态里，
/// 由 [`LoadGate::admit`] 一处裁决，[`LoadDecision`] 记录裁决结果便于测试断言。
#[derive(Debug, Default)]
struct LoadGate {
    /// 最近一次真正发起查询的时刻（UI 线程写，UI 线程读）
    last_started: Option<Instant>,
    /// 查询或结果回填是否仍在进行
    in_flight: bool,
    /// 预热失败后，第一次主动打开可以立即重试。
    prewarm_failed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadSource {
    Open,
    Auto,
    Prewarm,
}

/// 闸门裁决：允许发起 / 跳过（附跳过原因，用于日志与测试）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadDecision {
    Start,
    /// 已有查询在飞
    SkipInFlight,
    /// 距上次查询不足 [`MIN_LOAD_INTERVAL`]
    SkipTooSoon,
    /// 可见窗口已经触发过查询，无须再预热。
    SkipPrewarm,
}

impl LoadGate {
    /// 在 `now` 这一刻请求发起一次查询。
    ///
    /// 两个条件都满足才放行，并记录查询开始时刻；
    /// 否则原样返回跳过原因，**不改任何状态**——被挡的调用若推后 `last_started`，
    /// 每次被挡都会把下一次放行时间往后推，形成自我延长的死循环。
    fn admit(&mut self, now: Instant, source: LoadSource) -> LoadDecision {
        if self.in_flight {
            return LoadDecision::SkipInFlight;
        }
        if source == LoadSource::Prewarm && self.last_started.is_some() {
            return LoadDecision::SkipPrewarm;
        }
        if let Some(last) = self.last_started {
            // 时钟不会倒退，但仍用 saturating 相减，避免任何 panic 分支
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

/// 查询线程或界面回调退出时释放闸门，线程创建和回调投递失败也会释放。
struct LoadInFlight(Arc<Mutex<LoadGate>>);

impl Drop for LoadInFlight {
    fn drop(&mut self) {
        self.0.lock().unwrap().in_flight = false;
    }
}

/// 悬浮窗进程共享的历史流量缓存，启动预热和详情窗口共用。
pub struct TrafficHistory {
    db_path: PathBuf,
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

/// 历史流量统计窗口句柄。
pub struct TrafficStatsWindow {
    ui: crate::TrafficStats,
    history: Arc<TrafficHistory>,
    /// 低频刷新定时器（窗口可见时运行，关闭窗口即 stop）
    refresh_timer: Arc<Mutex<Timer>>,
}

/// UI 线程上的重算入口：从共享缓存取快照 + 三个视图状态，直接写属性。
///
/// 抽成函数是因为「切换视图 / 翻月 / 刷新回写」四条路径必须走同一套参数顺序，
/// 早先每条路径都手抄一遍 `recompute(...)` 的五参数调用，加一个参数就要改五处。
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
    /// 创建并显示窗口（首次调用；之后复用 `refresh()`）。
    ///
    /// **不在这里查库**：建窗之后 lib.rs 必定紧接着调一次 `refresh()`，
    /// 若这里再查一次，开窗瞬间就会连打两次库（旧实现正是如此）。
    /// 首帧由下面的占位重算铺满，数据由那一次 `refresh()` 填。
    pub fn show(db_path: PathBuf) -> anyhow::Result<Self> {
        Self::show_with_history(Arc::new(TrafficHistory::new(db_path)))
    }

    /// 打开窗口，有预热数据时先从共享缓存绘制。
    pub fn show_with_history(history: Arc<TrafficHistory>) -> anyhow::Result<Self> {
        let ui = crate::TrafficStats::new()?;
        let stats_mode: Arc<Mutex<i32>> = Arc::new(Mutex::new(0));
        let scale_mode = Arc::new(Mutex::new(ui.get_scale_mode()));
        let month: Arc<Mutex<(i32, u32)>> = Arc::new(Mutex::new(current_month()));
        let refresh_timer: Arc<Mutex<Timer>> = Arc::new(Mutex::new(Timer::default()));

        // 皮肤注入：让窗口外框跟随 skin.toml（与 Analysis / ProcessList 一致）
        apply_skin(&ui);

        recompute_from_cache(&ui, &history.daily, &stats_mode, &scale_mode, &month);
        history.connect_detail(&ui);

        // 拖动：标题栏 TouchArea 传 dx/dy → window.set_position()
        let weak_drag = ui.as_weak();
        ui.on_drag_moved(move |dx, dy| {
            use slint::PhysicalPosition;
            if let Some(ui) = weak_drag.upgrade() {
                let window = ui.window();
                let scale = window.scale_factor();
                let pos = window.position();
                window.set_position(PhysicalPosition::new(
                    pos.x + (dx as f32 * scale) as i32,
                    pos.y + (dy as f32 * scale) as i32,
                ));
            }
        });

        // 关闭：只隐藏，保留实例复用（下次点击入口直接 refresh）。
        // 隐藏与「停低频刷新」必须绑在一起：窗口不可见时继续 15 秒查一次库
        // 是纯粹的浪费，用户也看不到任何变化。
        let weak_close = ui.as_weak();
        let timer_for_close = refresh_timer.clone();
        let history_for_close = Arc::clone(&history);
        ui.on_close_requested(move || {
            timer_for_close.lock().unwrap().stop();
            log::info!("历史流量统计：窗口隐藏，停止低频刷新");
            if let Some(ui) = weak_close.upgrade() {
                history_for_close.close_detail(&ui);
                let _ = ui.hide();
            }
        });

        // 视图切换：纯展示切换（两视图数据同时在线），只记日志
        ui.on_view_changed(move |idx| {
            log::info!("历史流量统计：切换到{}", if idx == 1 { "日历视图" } else { "列表视图" });
        });

        // 统计方式（日/周/月）：只读缓存重算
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
                // 统计方式已存进 stats_mode，这里统一从缓存重算（不再手抄参数）
                recompute_from_cache(
                    &ui,
                    &history_for_mode.daily,
                    &mode_for_stats,
                    &scale_for_mode,
                    &month_for_mode,
                );
            }
        });

        // 图表比例（对数/线性）：只读缓存重算
        let history_for_scale = Arc::clone(&history);
        let mode_for_scale = stats_mode.clone();
        let scale_for_scale = scale_mode.clone();
        let month_for_scale = month.clone();
        let weak_scale = ui.as_weak();
        ui.on_scale_mode_changed(move |idx| {
            *scale_for_scale.lock().unwrap() = idx;
            if let Some(ui) = weak_scale.upgrade() {
                // 回写属性：ComboBox 的 current-index 绑在 root.scale-mode 上，
                // slint 端选中后只改了它自己的索引，这里把根属性同步过来。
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

        // 翻月（-1 / +1）：只重算日历，不查库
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

        // 回到本月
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

        // 首帧即终态：显示之前把落点算好（光标所在显示器工作区居中），
        // 避免先按 winit 默认位置画一帧再跳到居中的闪动（同 Analysis）。
        let planned = crate::window::plan_centered_rect(TRAFFIC_LOGICAL_W, TRAFFIC_LOGICAL_H);
        if let Some(rect) = planned {
            ui.window()
                .set_position(slint::PhysicalPosition::new(rect.0, rect.1));
        }
        ui.show()?;
        // 推算失败（拿不到工作区）才退回「显示后夹取」
        if planned.is_none() {
            crate::window::fit_window_to_work(ui.window());
        }
        // 普通应用窗口（留在任务栏 / Alt-Tab），不置顶
        crate::window::ensure_app_window_for(ui.window());
        crate::window::bring_to_front(ui.window());
        // winit 在 show 后重算样式 → 延迟补一次（与 Analysis 一致）
        let weak_toolwin = ui.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(500), move || {
            if let Some(ui) = weak_toolwin.upgrade() {
                crate::window::ensure_app_window_for(ui.window());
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
        };
        // 低频刷新：只在窗口可见时跑（隐藏时在 close 回调里 stop，这里也自检一次）
        win.start_auto_refresh();
        Ok(win)
    }

    /// 启动/重启低频刷新定时器（幂等：重复调用只是覆盖同一个 `Timer` 的设置）。
    ///
    /// 定时器持有的是 `Weak<crate::TrafficStats>`，窗口销毁后自动空转退出，不会泄漏。
    fn start_auto_refresh(&self) {
        let weak = self.ui.as_weak();
        let history = Arc::clone(&self.history);
        self.refresh_timer.lock().unwrap().start(
            TimerMode::Repeated,
            REFRESH_INTERVAL,
            move || {
                // 窗口已隐藏却还没 stop（例如被系统最小化后再恢复的竞态）：不查库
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

    /// 重新查库并刷新视图（窗口已关闭则先 show）。
    ///
    /// 查库在后台线程：UI 线程只做属性写入 + 几十行纯函数重算。
    /// 是否真的发起查询由 [`LoadGate`] 裁决；被闸门挡下时静默返回（视图保持现状）。
    pub fn refresh(&self) {
        if !self.ui.window().is_visible() {
            let _ = self.ui.show();
            crate::window::ensure_app_window_for(self.ui.window());
            // 打开即恢复低频刷新（隐藏时已 stop）
            self.start_auto_refresh();
        }
        // 复用已有窗口时前置（窗口不置顶，可能已被别的 APP 压到后面）
        crate::window::bring_to_front(self.ui.window());

        self.history.load(LoadSource::Open);
    }

    /// 底层 Slint 窗口（供 lib.rs 1Hz tick 守护窗口样式）。
    pub fn window(&self) -> &slint::Window {
        self.ui.window()
    }
}

impl TrafficHistory {
    pub fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            daily: Mutex::new(CacheState::default()),
            detail: Mutex::default(),
            gate: Arc::new(Mutex::new(LoadGate::default())),
            view: Mutex::new(None),
        }
    }

    /// 在界面事件循环中请求一次后台预热，已有查询请求时跳过。
    pub fn prewarm(self: &Arc<Self>) {
        self.load(LoadSource::Prewarm);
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
                let outcome = query_daily(&history.db_path);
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
            // 预热失败时，如果用户还没打开详情，下次打开直接从加载状态开始。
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

/// 后台线程里真正执行的那次查询（**不**改任何共享状态，便于单测）。
///
/// 失败一律返回 [`TrafficOutcome::Failed`]，绝不返回空表——空表在语义上是
/// 「查到了，库里没有数据」，会让 UI 把「查询失败」显示成「暂无流量数据」。
fn query_daily(db_path: &Path) -> TrafficOutcome {
    // 多取 60 天：日历可以往前翻两个月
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
    let mut rows = match daily_network_traffic_detail(&conn, &since) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("历史流量统计：每日流量查询失败 ({})", e);
            return TrafficOutcome::Failed(format!("查询失败：{e}"));
        }
    };
    // 过滤未来日期（时钟回拨 / 服务写入了异常时间戳时不该出现在图表里）
    let today = Local::now().date_naive();
    rows.retain(|d| d.traffic.date <= today);
    TrafficOutcome::Ok(rows)
}

/// 把一次查询结果并入缓存。
///
/// 关键规则：**失败绝不覆盖缓存**。打开库失败、查询报错、库被删/锁住……
/// 这些都不代表「没有流量」，此时保留上次成功结果并把原因写进 `last_error`，
/// UI 侧在汇总行显示「数据可能不是最新」。只有查询**成功**时才替换行数据。
fn merge_outcome(cache: &mut CacheState, outcome: TrafficOutcome, now: DateTime<Local>) {
    match outcome {
        TrafficOutcome::Ok(rows) => {
            cache.rows = rows;
            cache.loaded = true;
            cache.loaded_at = Some(now);
            cache.last_error = None;
        }
        TrafficOutcome::Failed(reason) => {
            // 缓存原样保留：rows / loaded / loaded_at 都不动，只记下失败原因
            cache.last_error = Some(reason);
        }
    }
}

/// 本地时区的当月（年, 月）。
fn current_month() -> (i32, u32) {
    let today = Local::now().date_naive();
    (today.year(), today.month())
}

/// 按月平移（`delta` = -1 / +1），跨年自动进退位。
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

/// 聚合后的一行（列表视图数据源）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct AggRow {
    /// 该桶的代表日期（日=当天 / 周=周一 / 月=当月 1 号），仅用于排序
    sort_date: NaiveDate,
    /// 显示标签
    label: String,
    up: u64,
    down: u64,
    /// 该桶里是否混有估算值（旧降采样行按峰值 ×60 推算的近似值）
    estimated: bool,
}

impl AggRow {
    fn total(&self) -> u64 {
        self.up.saturating_add(self.down)
    }
}

/// 按 `mode`（0=日 / 1=周 / 2=月）聚合，结果按日期**降序**（最新在上）。
///
/// 周用 ISO 周（周一起算）：跨月同属一个 ISO 周的两天会合并到同一行。
/// 估算标记按「桶内任一天是估算」向上汇总：周/月里混进一天估算值，整桶都不能
/// 当成精确值展示。第二个参数是含估算值的日期集合（见 [`CacheState::estimated_dates`]）。
fn aggregate(daily: &[DailyTraffic], mode: i32, estimated_dates: &HashSet<NaiveDate>) -> Vec<AggRow> {
    use std::collections::BTreeMap;

    // 键用代表日期（升序），最后整体 reverse 得到降序；同周/同月天然合并。
    let mut by_key: BTreeMap<NaiveDate, AggRow> = BTreeMap::new();
    for d in daily {
        let (key, label) = match mode {
            1 => {
                let iso = d.date.iso_week();
                // 该日所在 ISO 周的周一：date - num_days_from_monday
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
        slot.up = slot.up.saturating_add(d.sent);
        slot.down = slot.down.saturating_add(d.recv);
        slot.estimated |= est;
    }

    let mut rows: Vec<AggRow> = by_key.into_values().collect();
    rows.reverse();
    rows
}

/// 图表条宽度比例。
///
/// - 线性：`v / max`
/// - 对数：以**数据自身的最小非零值**为下界——`(ln v − ln min_nz) / (ln max − ln min_nz)`，
///   让最小非零条为 0、最大条为 1、中间按对数分布。若用 `ln(1+v)/ln(1+max)` 这类
///   以 0 为起点的口径，数据动态范围只有一两个数量级时（本机日流量 7~750 GB），
///   所有条都会被压到 0.75 以上、几乎等长，对数比例就失去意义了（实测踩坑）。
/// - `v == 0` 或 `max == 0` → 0.0；非零值全相等（max == min_nz）→ 1.0；结果 clamp 到 [0,1]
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

/// 字节数转人类可读文本（"14.58 MB" / "590 KB" / "3.2 GB" / "1.05 TB"）。
///
/// 命名与 `process_list::format_bytes` 区分开：那边是「速率/百分比」场景的既有实现，
/// 本窗口按累计流量的量级重新定精度（>100 保留 1 位、否则 2 位，再去掉多余的 0）。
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

/// 去掉小数末尾多余的 0（"590.0" → "590"，"3.20" → "3.2"，"1.05" 不变）。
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

/// 日历格右上角的紧凑流量文本（"1.0T" / "12G" / "3.2G" / "590M" / "12K"）。
///
/// 格子宽约 90px，只放得下 4~5 个字符；无数据（0 字节）返回空串，由 slint 侧不画。
/// 精度取舍：TB 恒 1 位小数；GB 小于 10 保留 1 位（"3.2G"），否则取整（"12G"）；
/// MB / KB / B 取整——避免同一列里数字长短参差。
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

/// 日历格流量文本 + 估算标记。
///
/// 估算日加 `≈` 前缀（`"≈3.2G"`）。无数据时仍返回空串——`"≈"` 单独出现没有意义，
/// 会让「今天还没采到数」的格子看起来像有数据。
fn format_cal_bytes_marked(bytes: u64, estimated: bool) -> String {
    let base = format_cal_bytes(bytes);
    if estimated && !base.is_empty() {
        format!("{EST_MARK}{base}")
    } else {
        base
    }
}

/// 流量档位（0..4；`total == 0` 视为无数据 → -1）。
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

/// 生成 42 个日历格子（周日为每行第一列；首个格子是当月 1 号所在周的周日）。
///
/// 同一天若有多条（正常不会发生）取和；非本月格子不着色（`level = -1`）。
/// `estimated_dates` 里的日期，其格内流量文本加 [`EST_MARK`] 前缀——slint 侧
/// 的 `CalCell` 没有独立的「估算」布尔字段（`overlay.slint` 不在本任务所有权内），
/// 因此标记拼在 `total_text` 里，改动只落在 Rust 侧。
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
            *slot = slot.saturating_add(d.sent.saturating_add(d.recv));
        }
    }

    let Some(first) = NaiveDate::from_ymd_opt(year, month, 1) else {
        return Vec::new();
    };
    // 周日为一周第一列：1 号距离所在周的周日还有几天
    let offset = first.weekday().num_days_from_sunday() as i64;
    let start = first - ChronoDuration::days(offset);

    let mut cells = Vec::with_capacity(42);
    let today = Local::now().date_naive();
    for i in 0..42i64 {
        let date = start + ChronoDuration::days(i);
        let in_month = date.year() == year && date.month() == month;
        // 本月内取当日总量（无样本 = 0），档位与右上角紧凑流量都由它派生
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
            // 今天只在当前月份里出现，跨月格子不必描边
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

/// 某月（本地日期）的累计流量：(上传, 下载, 是否有数据, 是否含估算值)。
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
            up = up.saturating_add(d.sent);
            down = down.saturating_add(d.recv);
            estimated |= estimated_dates.contains(&d.date);
        }
    }
    (up, down, has, estimated)
}

/// 重算并写入两个视图的全部属性（纯内存，UI 线程可放心调用）。
///
/// 入参是整份 [`CacheState`]（而不只是行数据）：估算标记、失败原因、最后更新时间
/// 都要参与文案，只传行数据的话这些状态就得再从别处捞一遍。
fn recompute(
    ui: &crate::TrafficStats,
    state: &CacheState,
    stats_mode: i32,
    scale_mode: i32,
    month: (i32, u32),
) {
    let daily = state.traffic_rows();
    let estimated_dates = state.estimated_dates();

    // === 列表视图 ===
    let agg = aggregate(&daily, stats_mode, &estimated_dates);
    let max = agg.iter().map(|r| r.total()).max().unwrap_or(0);
    // 对数比例的下界：数据中最小的非零总量（0 值条恒为 0，不参与参照）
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
            // 估算行的总量加前缀，避免用户把近似值当精确值（上传/下载分列不动：
            // 列宽有限，且总量已是估算，再逐列加标记只是噪声）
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
    // 汇总拆两段：主行（条数 + 累计）加粗，明细（上传 / 下载）弱化。
    // 首帧必须说「正在加载」，不能说「共 0 条」——把「还没查」显示成
    // 「查到 0 条」正是本任务要修的误导。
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

    // === 日历视图 ===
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
        // 三种「没有可信数字」的原因要分开说：还没查到 / 查失败 / 真的没数据。
        // 首帧占位（loaded = false）绝不能说成「暂无数据」——那正是本任务要修的坑。
        let title = match (state.loaded, state.last_error.is_some()) {
            (_, true) => "本月数据暂不可用",
            (false, false) => "正在加载…",
            (true, false) => "本月暂无数据",
        };
        ui.set_cal_summary_main(title.into());
        ui.set_cal_summary_sub(state.last_error.as_deref().unwrap_or_default().into());
    }
}

/// 某个月是否就是「今天所在的月」（当年当月）。
fn is_current_month(month: (i32, u32), today: NaiveDate) -> bool {
    month.0 == today.year() && month.1 == today.month()
}

/// 时间范围（数据实际覆盖的日期区间）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Coverage {
    first: NaiveDate,
    last: NaiveDate,
}

impl Coverage {
    /// 从行数据推出覆盖范围；没有数据返回 None。
    fn of(daily: &[DailyTraffic]) -> Option<Self> {
        let first = daily.iter().map(|d| d.date).min()?;
        let last = daily.iter().map(|d| d.date).max()?;
        Some(Self { first, last })
    }

    /// 覆盖范围的短文案：`"10-03 ~ 2026-12-02"`（同年只给后端点年份，跨年两端都带）。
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

/// 列表视图汇总次要行：上传/下载明细 + 估算说明 + 覆盖范围 + 最后更新时间。
///
/// 这一行是「数据可信度」的唯一出口：查询失败、含估算值、周期没走完
/// 这三件事都塞在这里，避免为提示单独加 slint 属性（`overlay.slint` 不在本任务
/// 所有权内）。优先级：失败 > 估算（都与数字准不准直接相关），覆盖范围与
/// 不完整周期提示次之。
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
        // 失败时明确说「显示的还是上次的数据」，否则用户会把旧数字当实时值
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

/// 「这个桶还没走完」的提示（今天 / 进行中的 ISO 周 / 当月）。
///
/// 只在数据覆盖到了今天时才提示：服务停了、最后一次采集是几天前，
/// 这时说「当周尚未结束」是噪声——用户看到的数字本来就不是当下的。
/// 覆盖范围由 [`Coverage`] 给出（行数据的最早/最晚日期）。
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
        // 周视图：今天所在 ISO 周一 < 今天，说明这周还没过完
        1 => {
            let monday = today - ChronoDuration::days(today.weekday().num_days_from_monday() as i64);
            if monday < today {
                Some("当周尚未结束")
            } else {
                None
            }
        }
        // 月视图：当月 1 号 < 今天，说明这月还没过完
        2 => {
            let first = NaiveDate::from_ymd_opt(today.year(), today.month(), 1)?;
            if first < today {
                Some("当月尚未结束")
            } else {
                None
            }
        }
        // 日视图：今天这一格随着采集还在长
        _ => Some("今天数据仍在累计"),
    }
}

/// 皮肤注入：让窗口外框跟随 skin.toml（与 Analysis / ProcessList 一致）。
fn apply_skin(ui: &crate::TrafficStats) {
    let config = find_stutter_core::Config::load("config.toml")
        .unwrap_or_else(|_| find_stutter_core::Config::default());
    let skin = crate::skin::SkinConfig::load(&config.ui.skin);
    ui.set_skin_bg(Brush::SolidColor(
        parse_skin_color(&skin.background_color).unwrap_or(Color::from_rgb_u8(0xff, 0xff, 0xff)),
    ));
    ui.set_skin_border_color(
        parse_skin_color(&skin.border_color).unwrap_or(Color::from_rgb_u8(0xc0, 0xc0, 0xc0)),
    );
    ui.set_skin_border_radius(skin.border_radius as f32);
    // 文字色与内部面板固定为浅色中性色（与 Analysis 内部区域一致）
    ui.set_skin_text_color(Color::from_rgb_u8(0x1e, 0x1e, 0x2e));
    ui.set_skin_subtext_color(Color::from_rgb_u8(0x60, 0x60, 0x66));
    ui.set_skin_panel_bg(Color::from_rgb_u8(0xfa, 0xfb, 0xfc));
    ui.set_skin_panel_border(Color::from_rgb_u8(0xe2, 0xe4, 0xea));
}

/// 解析 `#RRGGBB` 皮肤色为 slint `Color`（与 overlay / analysis 同款逻辑）。
fn parse_skin_color(s: &str) -> Option<Color> {
    let s = s.trim_start_matches('#');
    if s.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&s[0..2], 16).ok()?;
    let g = u8::from_str_radix(&s[2..4], 16).ok()?;
    let b = u8::from_str_radix(&s[4..6], 16).ok()?;
    Some(Color::from_rgb_u8(r, g, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(y: i32, m: u32, d: u32, sent: u64, recv: u64) -> DailyTraffic {
        DailyTraffic {
            date: NaiveDate::from_ymd_opt(y, m, d).unwrap(),
            sent,
            recv,
        }
    }

    /// 一条带估算标记的日数据（`DailyTrafficDetail` 是数据层的对外类型）。
    fn detail(y: i32, m: u32, d: u32, sent: u64, recv: u64, estimated: bool) -> DailyTrafficDetail {
        DailyTrafficDetail {
            traffic: day(y, m, d, sent, recv),
            estimated,
        }
    }

    /// 只有行数据、没有额外状态的缓存（大多数纯函数测试用不到元信息）。
    fn cache_of(rows: Vec<DailyTrafficDetail>) -> CacheState {
        CacheState {
            rows,
            loaded: true,
            loaded_at: None,
            last_error: None,
        }
    }

    /// 空估算集合的简写（未加标记的路径）。
    fn none_est() -> HashSet<NaiveDate> {
        HashSet::new()
    }

    // === 字节格式化 ===

    #[test]
    fn format_bytes_below_1k_is_integer_b() {
        assert_eq!(format_traffic_bytes(0), "0 B");
        assert_eq!(format_traffic_bytes(1), "1 B");
        assert_eq!(format_traffic_bytes(1023), "1023 B");
    }

    #[test]
    fn format_bytes_units_and_precision() {
        assert_eq!(format_traffic_bytes(1024), "1 KB");
        assert_eq!(format_traffic_bytes(590 * 1024), "590 KB");
        assert_eq!(format_traffic_bytes(15288238), "14.58 MB");
        assert_eq!(format_traffic_bytes(3435973837), "3.2 GB");
        assert_eq!(format_traffic_bytes(1154487209165), "1.05 TB");
        // 超过 TB 仍以 TB 为单位，不越界
        assert_eq!(format_traffic_bytes(u64::MAX), "16777216 TB");
    }

    /// 日历格右上角的紧凑文本（4~5 字符以内，无数据为空串）。
    #[test]
    fn format_cal_bytes_is_compact() {
        let gb = 1024 * 1024 * 1024u64;
        assert_eq!(format_cal_bytes(0), "");
        assert_eq!(format_cal_bytes(512), "512B");
        assert_eq!(format_cal_bytes(12 * 1024), "12K");
        assert_eq!(format_cal_bytes(590 * 1024 * 1024), "590M");
        assert_eq!(format_cal_bytes(3 * gb + gb / 5), "3.2G");
        assert_eq!(format_cal_bytes(12 * gb), "12G");
        assert_eq!(format_cal_bytes(1024 * gb), "1.0T");
    }

    // === 聚合 ===

    /// 周聚合：跨月同属一个 ISO 周（2026-11-01 是周日，与 2026-10-31 同属第 44 周）
    /// 必须合并，且周一（2026-11-02）另起一周。
    #[test]
    fn weekly_aggregates_cross_month_same_iso_week() {
        let data = vec![
            day(2026, 10, 31, 100, 200),  // 周六，ISO 第 44 周
            day(2026, 11, 1, 1, 2),       // 周日，仍是第 44 周
            day(2026, 11, 2, 10, 20),     // 周一，第 45 周（周一起算）
        ];
        let rows = aggregate(&data, 1, &none_est());
        assert_eq!(rows.len(), 2, "跨月的同一 ISO 周必须合并成一个桶");
        // 降序：最新一周在上
        assert_eq!(rows[0].label, "2026/第 45 周");
        assert_eq!(rows[0].sort_date, NaiveDate::from_ymd_opt(2026, 11, 2).unwrap());
        assert_eq!(rows[0].up, 10);
        assert_eq!(rows[0].down, 20);
        assert_eq!(rows[1].label, "2026/第 44 周");
        assert_eq!(rows[1].sort_date, NaiveDate::from_ymd_opt(2026, 10, 26).unwrap());
        assert_eq!(rows[1].up, 101, "10-31 与 11-01 应相加");
        assert_eq!(rows[1].down, 202);
    }

    /// 月聚合：按年月分桶，标签 "YYYY/M"，降序。
    #[test]
    fn monthly_aggregates_by_year_month() {
        let data = vec![
            day(2026, 10, 31, 5, 6),
            day(2026, 10, 1, 1, 1),
            day(2026, 11, 1, 7, 8),
        ];
        let rows = aggregate(&data, 2, &none_est());
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].label, "2026/11");
        assert_eq!(rows[0].up, 7);
        assert_eq!(rows[0].down, 8);
        assert_eq!(rows[0].total(), 15);
        assert_eq!(rows[1].label, "2026/10");
        assert_eq!(rows[1].up, 6);
        assert_eq!(rows[1].down, 7);
    }

    /// 日聚合：一条一天不变形，降序排列。
    #[test]
    fn daily_aggregates_per_date_desc() {
        let data = vec![day(2026, 11, 1, 1, 1), day(2026, 11, 3, 3, 4), day(2026, 11, 2, 2, 2)];
        let rows = aggregate(&data, 0, &none_est());
        assert_eq!(rows.len(), 3);
        let labels: Vec<&str> = rows.iter().map(|r| r.label.as_str()).collect();
        assert_eq!(labels, vec!["2026-11-03", "2026-11-02", "2026-11-01"]);
        assert_eq!(rows[0].total(), 7);
    }

    // === 比例 ===

    #[test]
    fn ratio_linear_and_zero_safe() {
        // 线性分支不使用 min_nz（传 0 表示无参照）
        assert_eq!(bar_ratio(0, 0, 100, false), 0.0);
        assert_eq!(bar_ratio(50, 0, 100, false), 0.5);
        assert_eq!(bar_ratio(100, 0, 100, false), 1.0);
        // max = 0 不 panic，任何值都给 0
        assert_eq!(bar_ratio(0, 0, 0, false), 0.0);
        assert_eq!(bar_ratio(123, 0, 0, false), 0.0);
        assert_eq!(bar_ratio(123, 0, 0, true), 0.0);
    }

    #[test]
    fn ratio_log_uses_min_nonzero_as_floor() {
        // 0 值恒为 0
        assert_eq!(bar_ratio(0, 10, 100, true), 0.0);
        // 最小非零值是对数下界（ratio 0），最大值是 1
        assert_eq!(bar_ratio(10, 10, 100, true), 0.0);
        assert_eq!(bar_ratio(100, 10, 100, true), 1.0);
        // 几何中点：min=10, max=100, v≈sqrt(10*100)≈32 → 对数正中 0.5
        let mid = bar_ratio(32, 10, 100, true);
        assert!((mid - 0.5).abs() < 0.02, "对数中点应约 0.5，实测 {mid}");
        // 单调
        let a = bar_ratio(10, 10, 100, true);
        let b = bar_ratio(31, 10, 100, true);
        let c = bar_ratio(100, 10, 100, true);
        assert!(a == 0.0 && a < b && b < c, "对数比例必须单调递增");
        // 非零值全相等 → 1.0（都是同一量级，条形等长合理）
        assert_eq!(bar_ratio(50, 50, 50, true), 1.0);
        // 超出 max 的值 clamp 到 1
        assert_eq!(bar_ratio(200, 10, 100, true), 1.0);
        // 真实场景回归：7~753 GB 的日流量在对数下必须有明显梯度
        // （旧实现 ln(1+v)/ln(1+max) 会把全部条压到 0.74~1.0，视觉等长）
        let gb = 1024.0 * 1024.0 * 1024.0;
        let small = (7.21 * gb) as u64;
        let big = (753.2 * gb) as u64;
        let mid_v = (58.34 * gb) as u64;
        let r_small = bar_ratio(small, small, big, true);
        let r_mid = bar_ratio(mid_v, small, big, true);
        assert_eq!(r_small, 0.0, "最小值应贴 0");
        assert_eq!(bar_ratio(big, small, big, true), 1.0);
        assert!(
            r_mid > 0.25 && r_mid < 0.75,
            "中间量级应有明显梯度，实测 {r_mid}"
        );
    }

    // === 日历 ===

    /// 固定用例：2026-11-01 是周日 → 格子 0 必须是 1 号本身。
    #[test]
    fn calendar_nov_2026_starts_on_first() {
        let cells = build_calendar(2026, 11, &[], &none_est());
        assert_eq!(cells.len(), 42);
        assert_eq!(cells[0].day, 1);
        assert!(cells[0].in_month, "1 号所在格必须属于本月");
        // 2026-11 有 30 天：0..29 为本月，30..41 为下月
        assert!(cells[29].in_month);
        assert_eq!(cells[29].day, 30);
        assert!(!cells[30].in_month);
        assert_eq!(cells[30].day, 1, "第 31 格是 12 月 1 日");
        assert_eq!(cells.len(), 42);
        let in_month = cells.iter().filter(|c| c.in_month).count();
        assert_eq!(in_month, 30);
        // 每行 7 格：第 1 列都是周日
        assert_eq!(cells[0].day, 1);
        assert_eq!(cells[7].day, 8);
        assert_eq!(cells[14].day, 15);
    }

    /// 偏移正确：2026-10-01 是周四 → 前 4 格是 9 月的周日..周三，格子 4 才是 1 号。
    #[test]
    fn calendar_offset_for_month_starting_thursday() {
        let cells = build_calendar(2026, 10, &[], &none_est());
        assert_eq!(cells.len(), 42);
        assert!(!cells[0].in_month);
        assert_eq!(cells[0].day, 27, "首格是 9 月 27 日（周日）");
        assert_eq!(cells[4].day, 1);
        assert!(cells[4].in_month);
        // 末尾跨到下月
        assert!(!cells[41].in_month);
    }

    /// 档位：无样本 -1，1.5GB → 1，总和按上传+下载计。
    #[test]
    fn calendar_levels_by_total_traffic() {
        let gb = 1024 * 1024 * 1024;
        let data = vec![
            day(2026, 11, 5, gb / 2, gb),        // 1.5GB → level 1
            day(2026, 11, 6, 0, 0),               // 有样本但 0 字节 → 视为无数据
            day(2026, 11, 7, 150 * gb, 0),        // 150GB → level 3
            day(2026, 11, 8, 2048 * gb, 0),       // 2TB → level 4
        ];
        let cells = build_calendar(2026, 11, &data, &none_est());
        let find = |d: i32| {
            cells
                .iter()
                .find(|c| c.in_month && c.day == d)
                .cloned()
                .unwrap()
        };
        assert_eq!(find(5).level, 1);
        assert_eq!(find(7).level, 3);
        assert_eq!(find(8).level, 4);
        assert_eq!(find(6).level, -1, "0 字节按无数据处理");
        assert_eq!(find(9).level, -1, "无样本按无数据处理");
        // 非本月一律 -1（slint 侧据此不着色）
        assert!(cells.iter().filter(|c| !c.in_month).all(|c| c.level == -1));
    }

    #[test]
    fn month_summary_totals() {
        let data = vec![day(2026, 11, 1, 10, 20), day(2026, 11, 2, 1, 2), day(2026, 10, 5, 9, 9)];
        let (up, down, has, est) = month_totals(2026, 11, &data, &none_est());
        assert!(has);
        assert_eq!(up, 11);
        assert_eq!(down, 22);
        assert!(!est, "没有估算值时不应标记");
        // 没有数据的月份
        let (_, _, has_empty, est_empty) = month_totals(2026, 9, &data, &none_est());
        assert!(!has_empty);
        assert!(!est_empty);
    }

    #[test]
    fn shift_month_crosses_year_boundaries() {
        assert_eq!(shift_month((2026, 11), -1), (2026, 10));
        assert_eq!(shift_month((2026, 12), 1), (2027, 1));
        assert_eq!(shift_month((2026, 1), -1), (2025, 12));
        assert_eq!(shift_month((2026, 11), 0), (2026, 11));
    }

    // === 查询失败保留旧值 ===(本任务的核心回归)

    /// 失败必须保留上次成功结果：行数据、加载时间都不动，只记失败原因。
    #[test]
    fn failed_query_keeps_previous_rows() {
        let mut cache = CacheState::default();
        let t1 = Local::now();
        merge_outcome(
            &mut cache,
            TrafficOutcome::Ok(vec![detail(2026, 11, 1, 100, 200, false)]),
            t1,
        );
        assert_eq!(cache.rows.len(), 1);
        assert!(cache.loaded);
        assert_eq!(cache.loaded_at, Some(t1));
        assert!(cache.last_error.is_none());

        // 第二次查询失败（例如库被删 / 被锁 / 表结构异常）
        merge_outcome(
            &mut cache,
            TrafficOutcome::Failed("查询失败：disk I/O error".into()),
            t1 + ChronoDuration::seconds(30),
        );
        assert_eq!(
            cache.rows.len(),
            1,
            "查询失败不得清空缓存（旧实现会覆盖成空表，用户误以为真没流量）"
        );
        assert_eq!(cache.rows[0].traffic.sent, 100, "旧值必须原样保留");
        assert_eq!(
            cache.loaded_at,
            Some(t1),
            "失败不应刷新「最后更新时间」，否则提示的「更新于」会变成假时间"
        );
        assert!(
            cache.last_error.as_deref().is_some_and(|e| e.contains("disk I/O error")),
            "失败原因要传给 UI：{:?}",
            cache.last_error
        );
    }

    /// 失败之后再次成功：新数据替换旧数据，失败原因清空。
    #[test]
    fn success_after_failure_replaces_rows_and_clears_error() {
        let mut cache = cache_of(vec![detail(2026, 11, 1, 1, 2, false)]);
        merge_outcome(
            &mut cache,
            TrafficOutcome::Failed("打开数据库失败".into()),
            Local::now(),
        );
        merge_outcome(
            &mut cache,
            TrafficOutcome::Ok(vec![detail(2026, 11, 2, 3, 4, false)]),
            Local::now(),
        );
        assert_eq!(cache.rows.len(), 1);
        assert_eq!(cache.rows[0].traffic.date, NaiveDate::from_ymd_opt(2026, 11, 2).unwrap());
        assert!(cache.last_error.is_none(), "成功后必须清掉旧的失败提示");
    }

    /// 成功但空表（库里确实没数据）**允许**清空缓存 —— 与失败语义相反。
    #[test]
    fn successful_empty_result_does_clear_rows() {
        let mut cache = cache_of(vec![detail(2026, 11, 1, 1, 2, false)]);
        merge_outcome(&mut cache, TrafficOutcome::Ok(Vec::new()), Local::now());
        assert!(cache.rows.is_empty(), "查询成功且无数据时应如实显示为空");
        assert!(cache.loaded, "仍然算「成功加载过一次」");
        assert!(cache.last_error.is_none());
    }

    /// 用户可见文案：失败 + 有旧数据 → 明确说「数据可能不是最新」。
    #[test]
    fn summary_mentions_stale_data_on_failure() {
        let mut cache = cache_of(vec![detail(2026, 11, 1, 10, 20, false)]);
        cache.loaded_at = Some(Local::now());
        merge_outcome(&mut cache, TrafficOutcome::Failed("查询失败：locked".into()), Local::now());
        let text = summary_sub_text(&cache, 10, 20, false, 0);
        assert!(text.contains("数据可能不是最新"), "失败提示缺失：{text}");
        assert!(text.contains("locked"), "失败原因缺失：{text}");
        assert!(text.contains("显示上次结果"), "要说清显示的是旧值：{text}");
    }

    /// 首帧（还没查、也没失败）必须说「正在读取」，不能说「上传 0 B」——
    /// 后者跟「查到了但确实没有流量」在界面上完全无法区分。
    #[test]
    fn summary_says_loading_before_first_result() {
        let text = summary_sub_text(&CacheState::default(), 0, 0, false, 0);
        assert!(text.contains("正在读取"), "首帧文案不符：{text}");
        assert!(!text.contains("上传"), "首帧不能给出伪数字：{text}");
        assert!(!text.contains("暂无"), "首帧不等于没数据：{text}");
    }

    /// 首次查询就失败（没有任何旧数据）→ 文案是「暂不可用」而非「上次结果」。
    #[test]
    fn summary_says_unavailable_when_never_loaded() {
        let mut cache = CacheState::default();
        merge_outcome(
            &mut cache,
            TrafficOutcome::Failed("打开数据库失败：no such file".into()),
            Local::now(),
        );
        let text = summary_sub_text(&cache, 0, 0, false, 0);
        assert!(text.contains("数据暂不可用"), "文案不符：{text}");
        assert!(!text.contains("上次结果"), "从没成功过，不该提「上次结果」：{text}");
        assert!(!text.contains("上传"), "首查失败时没有可用数字：{text}");
    }

    // === 估算标记 ===

    /// 日视图：估算日的主行总量带 `≈`，非估算日不带。
    #[test]
    fn daily_aggregate_marks_estimated_only_where_flagged() {
        let rows = vec![
            detail(2026, 11, 1, 1, 1, false),
            detail(2026, 11, 2, 2, 2, true),
        ];
        let est: HashSet<NaiveDate> = rows
            .iter()
            .filter(|d| d.estimated)
            .map(|d| d.traffic.date)
            .collect();
        let data: Vec<DailyTraffic> = rows.iter().map(|d| d.traffic).collect();
        let agg = aggregate(&data, 0, &est);
        // 降序：11-02 在前（估算），11-01 在后（精确）
        assert!(agg[0].estimated, "11-02 是估算日，必须标记");
        assert!(!agg[1].estimated, "11-01 是精确日，不得标记");
    }

    /// 周 / 月视图：桶内只要有一天是估算，整桶都要标记（近似值会污染整桶）。
    #[test]
    fn weekly_and_monthly_mark_bucket_if_any_day_estimated() {
        // 2026-11-02(周一) / 11-03 同属第 45 周，其中 11-03 是估算
        let data = vec![
            day(2026, 11, 2, 10, 0),
            day(2026, 11, 3, 20, 0),
            day(2026, 11, 4, 30, 0),
        ];
        let mixed: HashSet<NaiveDate> =
            [NaiveDate::from_ymd_opt(2026, 11, 3).unwrap()].into_iter().collect();
        let weekly = aggregate(&data, 1, &mixed);
        assert_eq!(weekly.len(), 1, "三天同属第 45 周");
        assert!(weekly[0].estimated, "同一周内有一天估算，整周必须标估算");

        let monthly = aggregate(&data, 2, &mixed);
        assert_eq!(monthly.len(), 1);
        assert!(monthly[0].estimated, "同一月内有一天估算，整月必须标估算");

        // 完全不估算：估算集合为空，任何桶都不得标记
        let none: HashSet<NaiveDate> = HashSet::new();
        let w_none = aggregate(&data, 1, &none);
        assert_eq!(w_none.len(), 1);
        assert!(!w_none[0].estimated, "没有估算日时不得标记");
        let m_none = aggregate(&data, 2, &none);
        assert!(!m_none[0].estimated);

        // 估算日落在别的月：本月桶不受影响（不能因为「别处有估算」就全标）
        let other_month: HashSet<NaiveDate> =
            [NaiveDate::from_ymd_opt(2026, 10, 3).unwrap()].into_iter().collect();
        let m_other = aggregate(&data, 2, &other_month);
        assert_eq!(m_other.len(), 1);
        assert!(
            !m_other[0].estimated,
            "集合里只有不相干的 10 月日期，11 月的桶不该被标记"
        );
    }

    /// 日历格：估算日文本前加 `≈`，精确日不加；无数据格保持空串（不出现裸 `≈`）。
    #[test]
    fn calendar_cell_text_marks_estimated() {
        let gb = 1024 * 1024 * 1024u64;
        let data = vec![day(2026, 11, 5, gb, 0), day(2026, 11, 6, 2 * gb, 0)];
        let est: HashSet<NaiveDate> =
            [NaiveDate::from_ymd_opt(2026, 11, 6).unwrap()].into_iter().collect();
        let cells = build_calendar(2026, 11, &data, &est);
        let find = |d: i32| {
            cells
                .iter()
                .find(|c| c.in_month && c.day == d)
                .cloned()
                .unwrap()
        };
        // SharedString 对 &str 有 PartialEq，直接比字符串更好读
        assert_eq!(find(5).total_text, "1.0G", "精确日不带标记");
        assert_eq!(find(6).total_text, "≈2.0G", "估算日必须带 ≈");
        // 无样本的日子：level -1 且文本为空（不能只剩一个 ≈）
        assert_eq!(find(7).level, -1);
        assert_eq!(find(7).total_text, "", "无数据格不得出现裸 ≈");
    }

    #[test]
    fn format_cal_bytes_marked_only_when_nonzero() {
        assert_eq!(format_cal_bytes_marked(0, true), "");
        assert_eq!(format_cal_bytes_marked(0, false), "");
        assert_eq!(format_cal_bytes_marked(1024, false), "1K");
        assert_eq!(format_cal_bytes_marked(1024, true), "≈1K");
    }

    // === 覆盖范围 / 不完整周期 ===

    #[test]
    fn coverage_text_collapses_same_year() {
        let c = Coverage {
            first: NaiveDate::from_ymd_opt(2026, 10, 3).unwrap(),
            last: NaiveDate::from_ymd_opt(2026, 12, 2).unwrap(),
        };
        assert_eq!(c.range_text(), "10-03 ~ 2026-12-02", "同年首个日期省掉年份");
        let cross = Coverage {
            first: NaiveDate::from_ymd_opt(2025, 12, 30).unwrap(),
            last: NaiveDate::from_ymd_opt(2026, 1, 2).unwrap(),
        };
        assert_eq!(cross.range_text(), "2025-12-30 ~ 2026-01-02", "跨年两端都要带年份");
        let one = Coverage {
            first: NaiveDate::from_ymd_opt(2026, 11, 5).unwrap(),
            last: NaiveDate::from_ymd_opt(2026, 11, 5).unwrap(),
        };
        assert_eq!(one.range_text(), "2026-11-05", "只有一天时不画区间");
        assert_eq!(Coverage::of(&[]), None, "无数据没有覆盖范围");
    }

    #[test]
    fn summary_includes_range_and_last_update() {
        let mut cache = cache_of(vec![
            detail(2026, 11, 1, 1, 1, false),
            detail(2026, 11, 30, 2, 2, false),
        ]);
        cache.loaded_at = Some(Local::now());
        let text = summary_sub_text(&cache, 3, 3, false, 0);
        assert!(text.contains("数据范围 11-01 ~ 2026-11-30"), "覆盖范围缺失：{text}");
        assert!(text.contains("更新于"), "最后更新时间缺失：{text}");
    }

    /// 不完整周期提示：只有桶里确实有今天的数据时才提示。
    #[test]
    fn incomplete_period_note_cases() {
        // 周三：所在周一 2026-11-02 早于今天 → 当周未结束
        let wed = NaiveDate::from_ymd_opt(2026, 11, 4).unwrap();
        let cov = Coverage {
            first: NaiveDate::from_ymd_opt(2026, 11, 1).unwrap(),
            last: wed,
        };
        assert_eq!(incomplete_period_note(1, wed, Some(cov)), Some("当周尚未结束"));
        assert_eq!(incomplete_period_note(2, wed, Some(cov)), Some("当月尚未结束"));
        assert_eq!(incomplete_period_note(0, wed, Some(cov)), Some("今天数据仍在累计"));

        // 数据里根本没有今天（服务没采数）：不提「不完整」，避免噪声
        let old = Coverage {
            first: NaiveDate::from_ymd_opt(2026, 10, 1).unwrap(),
            last: NaiveDate::from_ymd_opt(2026, 10, 20).unwrap(),
        };
        assert_eq!(incomplete_period_note(1, wed, Some(old)), None);
        assert_eq!(incomplete_period_note(2, wed, Some(old)), None);
        assert_eq!(incomplete_period_note(0, wed, Some(old)), None);
        assert_eq!(incomplete_period_note(0, wed, None), None, "没有数据时不提示");

        // 今天是周一 / 1 号：所在周 / 月刚开头，同样算「未结束」
        let mon = NaiveDate::from_ymd_opt(2026, 11, 2).unwrap();
        let cov_mon = Coverage {
            first: mon,
            last: mon,
        };
        assert_eq!(incomplete_period_note(1, mon, Some(cov_mon)), None, "周一没有「已过几天」可言");
        let first_of_month = NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
        let cov_first = Coverage {
            first: first_of_month,
            last: first_of_month,
        };
        assert_eq!(incomplete_period_note(2, first_of_month, Some(cov_first)), None);
    }

    // === 刷新不重复查询 ===

    /// 闸门基本语义：第一次放行、在飞时挡住、结束后间隔内仍挡住、间隔过了再放行。
    #[test]
    fn load_gate_blocks_duplicate_queries() {
        let gate = Arc::new(Mutex::new(LoadGate::default()));
        let t0 = Instant::now();

        assert_eq!(gate.lock().unwrap().admit(t0, LoadSource::Open), LoadDecision::Start, "首次应放行");
        let in_flight = LoadInFlight(Arc::clone(&gate));
        // 同一毫秒内再来一次（双击入口 / 定时器撞车）：在飞，挡住
        assert_eq!(gate.lock().unwrap().admit(t0, LoadSource::Open), LoadDecision::SkipInFlight);

        // 查询回来，但距上次发起还不到 MIN_LOAD_INTERVAL
        drop(in_flight);
        let mut gate = gate.lock().unwrap();
        assert_eq!(gate.admit(t0 + Duration::from_millis(500), LoadSource::Open), LoadDecision::SkipTooSoon);
        // 恰好等于最小间隔：放行（边界取下界闭合）
        assert_eq!(gate.admit(t0 + MIN_LOAD_INTERVAL, LoadSource::Open), LoadDecision::Start);
    }

    /// 闸门放行会记账：被挡下时不得改动 `last_started` 或在飞标记，
    /// 否则一次被挡的调用会把「上次查询时间」推后，形成自我延长的死循环。
    #[test]
    fn abandoning_delayed_callback_unblocks_refresh_without_overlapping() {
        let gate = Arc::new(Mutex::new(LoadGate::default()));
        let t0 = Instant::now();
        assert_eq!(gate.lock().unwrap().admit(t0, LoadSource::Open), LoadDecision::Start);
        let in_flight = LoadInFlight(Arc::clone(&gate));
        let callback = move || drop(in_flight);
        let after_delay = t0 + Duration::from_secs(60);
        assert_eq!(
            gate.lock().unwrap().admit(after_delay, LoadSource::Auto),
            LoadDecision::SkipInFlight,
            "回调等待过久也不能启动另一次查询"
        );
        assert_eq!(gate.lock().unwrap().last_started, Some(t0));
        // 线程创建或投递失败时，未执行的闭包退出作用域。
        drop(callback);
        assert_eq!(
            gate.lock().unwrap().admit(after_delay, LoadSource::Auto),
            LoadDecision::Start,
            "丢弃回调后必须能开始下次查询"
        );
    }

    #[test]
    fn prewarm_and_open_share_one_query_and_cache() {
        let history = TrafficHistory::new(PathBuf::new());
        let now = Instant::now();
        assert_eq!(
            history.gate.lock().unwrap().admit(now, LoadSource::Prewarm),
            LoadDecision::Start
        );
        let in_flight = LoadInFlight(Arc::clone(&history.gate));
        assert_eq!(
            history.gate.lock().unwrap().admit(now, LoadSource::Open),
            LoadDecision::SkipInFlight
        );
        // 尚未创建窗口也能保存预热结果。
        history.handle_outcome(
            LoadSource::Prewarm,
            TrafficOutcome::Ok(vec![detail(2026, 12, 1, 15, 20, false)]),
        );
        drop(in_flight);
        let cache = history.daily.lock().unwrap();
        assert!(cache.loaded);
        assert_eq!(cache.rows[0].traffic.sent, 15);
        assert_eq!(
            history.gate.lock().unwrap().admit(now, LoadSource::Open),
            LoadDecision::SkipTooSoon
        );
    }

    #[test]
    fn prewarm_skips_after_open_even_when_first_query_finished() {
        let gate = Arc::new(Mutex::new(LoadGate::default()));
        let now = Instant::now();
        assert_eq!(gate.lock().unwrap().admit(now, LoadSource::Open), LoadDecision::Start);
        drop(LoadInFlight(Arc::clone(&gate)));
        assert_eq!(
            gate.lock().unwrap().admit(now + MIN_LOAD_INTERVAL, LoadSource::Prewarm),
            LoadDecision::SkipPrewarm
        );
    }

    #[test]
    fn failed_prewarm_without_window_allows_immediate_open_retry() {
        let history = TrafficHistory::new(PathBuf::new());
        let now = Instant::now();
        assert_eq!(
            history.gate.lock().unwrap().admit(now, LoadSource::Prewarm),
            LoadDecision::Start
        );
        let in_flight = LoadInFlight(Arc::clone(&history.gate));
        history.handle_outcome(LoadSource::Prewarm, TrafficOutcome::Failed("测试失败".into()));
        drop(in_flight);
        assert!(history.daily.lock().unwrap().last_error.is_none());
        assert_eq!(
            history.gate.lock().unwrap().admit(now, LoadSource::Open),
            LoadDecision::Start
        );
    }
}
