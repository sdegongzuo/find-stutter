//! 进程资源对比：对比项选择、多关键词筛选、走势采样与置顶对比浮窗。

use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use slint::{ComponentHandle, Model, Rgb8Pixel, SharedPixelBuffer, SharedString, VecModel};

/// 曲线保留窗口：默认 5 分钟，可配置在 1~5 分钟之间。
pub const DEFAULT_WINDOW_SECS: u64 = 300;
pub const MIN_WINDOW_SECS: u64 = 60;
pub const MAX_WINDOW_SECS: u64 = 300;
/// 采样间隔约 1s。
pub const SAMPLE_INTERVAL_MS: u64 = 1_000;

/// 一个对比对象：整应用，或某个具体子进程。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompareTarget {
    /// 行标识：组行为 `g:<group_key>`，子进程为 `p:<pid>`。
    pub key: String,
    pub pid: u32,
    pub is_group: bool,
    /// 对象自身名称。
    pub name: String,
    /// 所属主应用名称（整应用时等于自身名称）。
    pub app_name: String,
    /// 列表与浮窗里显示的标签，子进程附带所属应用与 PID。
    pub label: String,
}

/// 已加入对比的对象集合（上限 4 个）。
#[derive(Debug, Clone, Default)]
pub struct CompareSelection {
    items: Vec<CompareTarget>,
}

impl CompareSelection {
    pub const MAX: usize = 4;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn contains(&self, key: &str) -> bool {
        self.items.iter().any(|t| t.key == key)
    }

    /// 加入或移出；返回操作后是否仍在对比中。
    pub fn toggle(&mut self, target: CompareTarget) -> bool {
        if let Some(pos) = self.items.iter().position(|t| t.key == target.key) {
            self.items.remove(pos);
            return false;
        }
        if self.items.len() >= Self::MAX {
            return false;
        }
        self.items.push(target);
        true
    }

    pub fn remove(&mut self, key: &str) {
        self.items.retain(|t| t.key != key);
    }

    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn keys(&self) -> Vec<String> {
        self.items.iter().map(|t| t.key.clone()).collect()
    }

    pub fn items(&self) -> &[CompareTarget] {
        &self.items
    }
}

/// 把搜索框内容拆成多个关键词（`|`、逗号、空格分隔）。
pub fn split_keywords(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for part in raw.split(['|', ',', '\u{FF0C}', ' ', '\t', '\u{3000}']) {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        let lower = token.to_lowercase();
        if seen.iter().any(|s| s == &lower) {
            continue;
        }
        seen.push(lower);
        out.push(token.to_string());
    }
    out
}

/// 任一关键词命中任一字段即为命中；没有关键词时不过滤。
pub fn matches_any_keyword(keywords: &[String], haystacks: &[String]) -> bool {
    if keywords.is_empty() {
        return true;
    }
    let fields: Vec<String> = haystacks.iter().map(|h| h.to_lowercase()).collect();
    keywords.iter().any(|kw| {
        let needle = kw.trim().to_lowercase();
        !needle.is_empty() && fields.iter().any(|f| f.contains(&needle))
    })
}

/// 某个对比对象在某一时刻的指标采样。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CompareSample {
    pub key: String,
    /// 进程是否仍在运行。
    pub alive: bool,
    pub cpu_pct: f32,
    pub private_working_set: u64,
    pub commit: u64,
    pub net_bps: u64,
    pub net_total: u64,
    pub disk_bps: u64,
}

/// 浮窗的数据来源：由「进程详情」按当前分组结果实现。
pub trait CompareSource: Send + Sync {
    /// 返回每个对比对象当前的指标（已退出的对象 `alive=false`）。
    fn sample(&self, keys: &[String]) -> Vec<CompareSample>;
}

/// 曲线上的一个采样点。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SeriesPoint {
    /// 单调时钟毫秒（由调用方传入，便于测试）。
    pub at_ms: u64,
    pub cpu_pct: f32,
    pub private_working_set: u64,
    pub commit: u64,
    pub net_bps: u64,
}

/// 某个对象的当前值、均值、峰值与存活状态。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CompareStats {
    pub key: String,
    pub alive: bool,
    pub has_current: bool,
    pub has_samples: bool,
    pub sample_count: usize,
    pub cpu_pct: f32,
    pub private_working_set: u64,
    pub commit: u64,
    pub net_bps: u64,
    pub net_total: u64,
    pub disk_bps: u64,
    pub cpu_avg: f64,
    pub cpu_peak: f64,
    pub private_working_set_avg: f64,
    pub private_working_set_peak: f64,
    pub memory_avg: f64,
    pub memory_peak: f64,
    pub net_avg: f64,
    pub net_peak: f64,
}

/// 一条曲线的绘图数据：横轴为「距今秒数」（负数），纵轴为指标值。
#[derive(Debug, Clone, PartialEq)]
pub struct ChartSeries {
    pub key: String,
    pub color: [u8; 3],
    pub points: Vec<(f64, f64)>,
}

#[derive(Debug, Clone)]
struct KeySeries {
    key: String,
    points: VecDeque<SeriesPoint>,
    /// 最近一次存活采样；退出后保留最后已知值用于灰显。
    current: Option<CompareSample>,
    alive: bool,
    /// 退出时刻：曲线冻结，时间轴不再随时间漂移。
    frozen_at_ms: Option<u64>,
}

impl KeySeries {
    fn new(key: &str) -> Self {
        Self {
            key: key.to_string(),
            points: VecDeque::new(),
            current: None,
            alive: true,
            frozen_at_ms: None,
        }
    }

    fn stats(&self) -> CompareStats {
        let n = self.points.len();
        let mut cpu_sum = 0.0;
        let mut pws_sum = 0.0;
        let mut mem_sum = 0.0;
        let mut net_sum = 0.0;
        let mut cpu_peak = 0.0f64;
        let mut pws_peak = 0.0f64;
        let mut mem_peak = 0.0f64;
        let mut net_peak = 0.0f64;
        for p in &self.points {
            let cpu = p.cpu_pct as f64;
            let pws = p.private_working_set as f64;
            let mem = p.commit as f64;
            let net = p.net_bps as f64;
            cpu_sum += cpu;
            pws_sum += pws;
            mem_sum += mem;
            net_sum += net;
            cpu_peak = cpu_peak.max(cpu);
            pws_peak = pws_peak.max(pws);
            mem_peak = mem_peak.max(mem);
            net_peak = net_peak.max(net);
        }
        let denom = n.max(1) as f64;
        let cur = self.current.clone().unwrap_or_default();
        CompareStats {
            key: self.key.clone(),
            alive: self.alive,
            has_current: self.current.is_some(),
            has_samples: n > 0,
            sample_count: n,
            cpu_pct: cur.cpu_pct,
            private_working_set: cur.private_working_set,
            commit: cur.commit,
            net_bps: cur.net_bps,
            net_total: cur.net_total,
            disk_bps: cur.disk_bps,
            cpu_avg: cpu_sum / denom,
            cpu_peak,
            private_working_set_avg: pws_sum / denom,
            private_working_set_peak: pws_peak,
            memory_avg: mem_sum / denom,
            memory_peak: mem_peak,
            net_avg: net_sum / denom,
            net_peak,
        }
    }
}

/// 每个对比对象一条曲线：保留最近窗口内的采样点，并给出均值与峰值。
#[derive(Debug, Clone)]
pub struct SeriesBuffer {
    window_secs: u64,
    sample_interval_ms: u64,
    paused: bool,
    series: Vec<KeySeries>,
}

impl Default for SeriesBuffer {
    fn default() -> Self {
        Self::with_window(DEFAULT_WINDOW_SECS)
    }
}

impl SeriesBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// 窗口秒数会被夹到 1~5 分钟。
    pub fn with_window(window_secs: u64) -> Self {
        Self {
            window_secs: window_secs.clamp(MIN_WINDOW_SECS, MAX_WINDOW_SECS),
            sample_interval_ms: SAMPLE_INTERVAL_MS,
            paused: false,
            series: Vec::new(),
        }
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    pub fn set_window_secs(&mut self, secs: u64) {
        self.window_secs = secs.clamp(MIN_WINDOW_SECS, MAX_WINDOW_SECS);
        let now = self
            .series
            .iter()
            .flat_map(|s| s.points.iter().map(|p| p.at_ms))
            .max()
            .unwrap_or(0);
        self.trim(now);
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// 暂停时不再追加采样点，但当前值仍会刷新。
    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn len(&self) -> usize {
        self.series.len()
    }

    pub fn is_empty(&self) -> bool {
        self.series.is_empty()
    }

    pub fn keys(&self) -> Vec<String> {
        self.series.iter().map(|s| s.key.clone()).collect()
    }

    /// 只保留这些 key（对比条内容变化时同步），不改动已有曲线。
    pub fn retain_keys(&mut self, keys: &[String]) {
        self.series.retain(|s| keys.iter().any(|k| k == &s.key));
        for key in keys {
            if !self.series.iter().any(|s| &s.key == key) {
                self.series.push(KeySeries::new(key));
            }
        }
    }

    /// 重置起点：清空曲线与均值/峰值，保留 key。
    pub fn reset(&mut self) {
        for s in &mut self.series {
            s.points.clear();
            s.frozen_at_ms = None;
        }
    }

    /// 追加一批采样；已退出的对象只标记状态、不再追加采样点。
    pub fn push(&mut self, now_ms: u64, samples: &[CompareSample]) {
        let paused = self.paused;
        for sample in samples {
            let idx = match self.series.iter().position(|s| s.key == sample.key) {
                Some(i) => i,
                None => {
                    self.series.push(KeySeries::new(&sample.key));
                    self.series.len() - 1
                }
            };
            let series = &mut self.series[idx];
            if sample.alive {
                series.alive = true;
                series.frozen_at_ms = None;
                series.current = Some(sample.clone());
                if !paused {
                    series.points.push_back(SeriesPoint {
                        at_ms: now_ms,
                        cpu_pct: sample.cpu_pct,
                        private_working_set: sample.private_working_set,
                        commit: sample.commit,
                        net_bps: sample.net_bps,
                    });
                }
            } else {
                // 退出：保留已记录曲线与峰值，曲线冻结
                series.alive = false;
                if series.frozen_at_ms.is_none() {
                    series.frozen_at_ms = Some(now_ms);
                }
            }
        }
        self.trim(now_ms);
    }

    pub fn points(&self, key: &str) -> Vec<SeriesPoint> {
        self.series
            .iter()
            .find(|s| s.key == key)
            .map(|s| s.points.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn stats_of(&self, key: &str) -> Option<CompareStats> {
        self.series.iter().find(|s| s.key == key).map(|s| s.stats())
    }

    pub fn stats(&self) -> Vec<CompareStats> {
        self.series.iter().map(|s| s.stats()).collect()
    }

    /// 按对比对象顺序给出绘图曲线；冻结曲线的时间轴停在退出时刻。
    pub fn chart_series(
        &self,
        targets: &[CompareTarget],
        now_ms: u64,
        pick: impl Fn(&SeriesPoint) -> f64,
    ) -> Vec<ChartSeries> {
        targets
            .iter()
            .enumerate()
            .map(|(idx, t)| {
                let color = SERIES_COLORS[idx % SERIES_COLORS.len()];
                let points = self
                    .series
                    .iter()
                    .find(|s| s.key == t.key)
                    .map(|s| {
                        let frozen = s.frozen_at_ms.unwrap_or(now_ms);
                        s.points
                            .iter()
                            .map(|p| {
                                let age = frozen.saturating_sub(p.at_ms) as f64 / 1000.0;
                                (-age, pick(p))
                            })
                            .collect::<Vec<(f64, f64)>>()
                    })
                    .unwrap_or_default();
                ChartSeries {
                    key: t.key.clone(),
                    color,
                    points,
                }
            })
            .collect()
    }

    fn max_points(&self) -> usize {
        ((self.window_secs * 1000) / self.sample_interval_ms.max(1)).max(2) as usize
    }

    fn trim(&mut self, now_ms: u64) {
        let keep_from = now_ms.saturating_sub(self.window_secs * 1000);
        let max_points = self.max_points();
        for s in &mut self.series {
            if s.frozen_at_ms.is_none() {
                while s.points.front().is_some_and(|p| p.at_ms < keep_from) {
                    s.points.pop_front();
                }
            }
            while s.points.len() > max_points {
                s.points.pop_front();
            }
        }
    }
}

/// 差值文案：按单位给出绝对差（`%`、`bytes`、`bps`）或倍数（其余）。
pub fn diff_text(a: f64, b: f64, unit: &str) -> String {
    let d = a - b;
    match unit {
        "%" | "pct" => {
            if d.abs() < 0.05 {
                "持平".to_string()
            } else {
                format!("{d:+.1}%")
            }
        }
        "bytes" | "B" | "MB" => {
            if d.abs() < 1.0 {
                "持平".to_string()
            } else {
                format!(
                    "{}{}",
                    if d > 0.0 { "+" } else { "-" },
                    fmt_amount(d.abs(), false)
                )
            }
        }
        "bps" | "B/s" => {
            if d.abs() < 1.0 {
                "持平".to_string()
            } else {
                format!(
                    "{}{}",
                    if d > 0.0 { "+" } else { "-" },
                    fmt_amount(d.abs(), true)
                )
            }
        }
        _ => ratio_text(a, b),
    }
}

/// 倍数文案：a 相对 b 是高还是低多少倍。
pub fn ratio_text(a: f64, b: f64) -> String {
    if b.abs() < f64::EPSILON {
        return if a.abs() < f64::EPSILON {
            "持平".to_string()
        } else {
            "仅前者".to_string()
        };
    }
    let r = a / b;
    if (r - 1.0).abs() < 0.05 {
        "持平".to_string()
    } else if r > 1.0 {
        format!("高 {r:.1} 倍")
    } else {
        format!("低 {:.1} 倍", 1.0 / r)
    }
}

/// 差值是否值得高亮（2 个对象对比时用）。
pub fn diff_hot(a: f64, b: f64, unit: &str) -> bool {
    let d = (a - b).abs();
    match unit {
        "%" | "pct" => d >= 2.0,
        "bytes" | "B" | "MB" => d >= 10.0 * 1024.0 * 1024.0,
        "bps" | "B/s" => d >= 100.0 * 1024.0,
        _ => {
            let base = a.abs().max(b.abs());
            base > 0.0 && d / base >= 0.2
        }
    }
}

fn fmt_amount(v: f64, per_sec: bool) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let body = if v >= GB {
        format!("{:.2} GB", v / GB)
    } else if v >= MB {
        if v >= 10.0 * MB {
            format!("{:.0} MB", v / MB)
        } else {
            format!("{:.1} MB", v / MB)
        }
    } else if v >= KB {
        format!("{:.0} KB", v / KB)
    } else {
        format!("{:.0} B", v)
    };
    if per_sec { format!("{body}/s") } else { body }
}

fn fmt_cpu(v: f64) -> String {
    if v <= 0.0 {
        "0%".to_string()
    } else {
        format!("{v:.1}%")
    }
}

fn fmt_mem(v: f64) -> String {
    crate::process_list::format_mem(v.max(0.0) as u64)
}

fn fmt_rate(v: f64) -> String {
    if v <= 0.0 {
        "—".to_string()
    } else {
        format!("{}/s", crate::process_list::format_bytes(v as u64))
    }
}

fn fmt_total(v: u64) -> String {
    if v == 0 {
        "—".to_string()
    } else {
        crate::process_list::format_bytes(v)
    }
}

fn comparison_totals(a: &CompareStats, b: &CompareStats) -> [String; 5] {
    if !a.has_current || !b.has_current {
        return std::array::from_fn(|_| "—".to_string());
    }
    [
        fmt_cpu(f64::from(a.cpu_pct) + f64::from(b.cpu_pct)),
        crate::process_list::format_mem(a.private_working_set.saturating_add(b.private_working_set)),
        crate::process_list::format_mem(a.commit.saturating_add(b.commit)),
        fmt_rate(a.net_bps.saturating_add(b.net_bps) as f64),
        fmt_total(a.net_total.saturating_add(b.net_total)),
    ]
}

fn window_label(secs: u64) -> String {
    if secs % 60 == 0 {
        format!("近 {} 分钟", secs / 60)
    } else {
        format!("近 {secs} 秒")
    }
}

const SERIES_COLORS: [[u8; 3]; 4] = [
    [0x16, 0x68, 0xdc],
    [0xe8, 0x9a, 0x2e],
    [0x16, 0xa3, 0x4a],
    [0xc4, 0x4c, 0x4c],
];

const CHART_LOGICAL_W: u32 = 372;
const CHART_LOGICAL_H: u32 = 100;
const WINDOW_LOGICAL_W: f32 = 402.0;
const WINDOW_LOGICAL_H: f32 = 640.0;

/// 画一条对比曲线图（多对象两色叠加，浅色底）。在后台线程调用。
pub fn render_compare_chart(
    series: &[ChartSeries],
    width: u32,
    height: u32,
    window_secs: u64,
    y_bytes: bool,
    scale: u32,
) -> Option<SharedPixelBuffer<Rgb8Pixel>> {
    if series.iter().all(|s| s.points.is_empty()) {
        return None;
    }
    let width = width.max(1);
    let height = height.max(1);
    let scale = scale.clamp(1, 3);
    let mut pixels = SharedPixelBuffer::<Rgb8Pixel>::new(width, height);

    {
        use plotters::prelude::*;
        let root = BitMapBackend::with_buffer(pixels.make_mut_bytes(), (width, height))
            .into_drawing_area();
        root.fill(&RGBColor(0xff, 0xff, 0xff)).ok();

        let max_y = series
            .iter()
            .flat_map(|s| s.points.iter().map(|p| p.1))
            .fold(0.0, f64::max);
        let top = if max_y <= 0.0 { 1.0 } else { max_y * 1.15 };
        let span = window_secs.max(1) as f64;
        let font = (10 * scale) as i32;
        let mut chart = ChartBuilder::on(&root)
            .margin(6 * scale as i32)
            .x_label_area_size(16 * scale as i32)
            .y_label_area_size(46 * scale as i32)
            .build_cartesian_2d(-span..0f64, 0f64..top)
            .ok()?;

        chart
            .configure_mesh()
            .disable_x_mesh()
            .max_light_lines(1)
            .x_labels(4)
            .y_labels(3)
            .label_style(("sans-serif", font))
            .x_label_formatter(&|x: &f64| {
                let secs = (-*x).round();
                if secs <= 0.0 {
                    "now".to_string()
                } else if secs >= 60.0 {
                    format!("-{}m", (secs / 60.0).round())
                } else {
                    format!("-{secs:.0}s")
                }
            })
            .y_label_formatter(&|y: &f64| {
                if y_bytes {
                    fmt_chart_bytes(*y)
                } else {
                    format!("{y:.0}")
                }
            })
            .draw()
            .ok();

        for s in series {
            let color = RGBColor(s.color[0], s.color[1], s.color[2]);
            if s.points.len() >= 2 {
                chart
                    .draw_series(LineSeries::new(
                        s.points.iter().copied(),
                        color.stroke_width(2 * scale),
                    ))
                    .ok();
            } else if let Some(p) = s.points.first() {
                chart
                    .draw_series(std::iter::once(Circle::new(
                        *p,
                        3 * scale as i32,
                        color.filled(),
                    )))
                    .ok();
            }
        }

        root.present().ok();
    }

    Some(pixels)
}

fn fmt_chart_bytes(b: f64) -> String {
    if b >= 1e9 {
        format!("{:.1}G", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1}M", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.1}K", b / 1e3)
    } else {
        format!("{b:.0}")
    }
}

struct RowPayload {
    key: String,
    name: String,
    sub: String,
    alive: bool,
    color: [u8; 3],
    cpu: String,
    pws: String,
    mem: String,
    net: String,
    net_total: String,
    cpu_avg: String,
    cpu_peak: String,
    mem_avg: String,
    mem_peak: String,
    net_avg: String,
    net_peak: String,
}

struct Frame {
    epoch: u64,
    paused: bool,
    window: String,
    rows: Vec<RowPayload>,
    show_diff: bool,
    diffs: [String; 5],
    totals: [String; 5],
    hot: [bool; 5],
    cpu_chart: Option<SharedPixelBuffer<Rgb8Pixel>>,
    mem_chart: Option<SharedPixelBuffer<Rgb8Pixel>>,
}

struct Shared {
    targets: Mutex<Vec<CompareTarget>>,
    buffer: Mutex<SeriesBuffer>,
    pending_frame: Mutex<Option<Frame>>,
    pinned: AtomicBool,
    paused: AtomicBool,
    closed: AtomicBool,
    worker: OnceLock<Thread>,
    /// 目标或重置变化时递增，用于丢弃过期的推送。
    epoch: AtomicU64,
    /// 窗口缩放比，由 UI 线程刷新，供后台线程按物理像素绘图。
    scale: AtomicU64,
}

impl Shared {
    fn stop_worker(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(worker) = self.worker.get() {
            worker.unpark();
        }
    }
}

fn close_compare(ui: &crate::CompareWindow, shared: &Shared, timer: &slint::Timer) {
    timer.stop();
    shared.stop_worker();
    shared.pending_frame.lock().take();
    shared.buffer.lock().retain_keys(&[]);
    TARGET_ICONS.with(|cell| cell.borrow_mut().clear());
    ui.set_targets(Default::default());
    ui.set_cpu_chart(Default::default());
    ui.set_memory_chart(Default::default());
    ui.set_has_charts(false);
}

thread_local! {
    /// 图标只能在 UI 线程读写（`slint::Image` 不是 Send）。
    static TARGET_ICONS: std::cell::RefCell<HashMap<String, slint::Image>> =
        std::cell::RefCell::new(HashMap::new());
}

fn sub_label(t: &CompareTarget) -> String {
    if t.is_group {
        if t.app_name.is_empty() || t.app_name == t.name {
            "整应用".to_string()
        } else {
            format!("整应用 · {}", t.app_name)
        }
    } else {
        format!("{} · PID {}", t.app_name, t.pid)
    }
}

#[derive(Default)]
struct CachedChart {
    series: Vec<ChartSeries>,
    window_secs: u64,
    scale: u32,
    bytes: bool,
    pixels: Option<SharedPixelBuffer<Rgb8Pixel>>,
}

impl CachedChart {
    fn render(
        &mut self,
        series: Vec<ChartSeries>,
        window_secs: u64,
        scale: u32,
        bytes: bool,
    ) -> Option<SharedPixelBuffer<Rgb8Pixel>> {
        if self.window_secs != window_secs
            || self.scale != scale
            || self.bytes != bytes
            || self.series != series
        {
            self.pixels = render_compare_chart(
                &series,
                CHART_LOGICAL_W * scale,
                CHART_LOGICAL_H * scale,
                window_secs,
                bytes,
                scale,
            );
            self.series = series;
            self.window_secs = window_secs;
            self.scale = scale;
            self.bytes = bytes;
        }
        self.pixels.clone()
    }
}

fn build_frame(
    shared: &Shared,
    epoch: u64,
    now_ms: u64,
    scale: u32,
    charts: &mut [CachedChart; 2],
) -> Frame {
    let targets = shared.targets.lock().clone();
    let (stats, window_secs) = {
        let buf = shared.buffer.lock();
        (buf.stats(), buf.window_secs())
    };
    let paused = shared.paused.load(Ordering::Relaxed);

    let mut rows = Vec::with_capacity(targets.len());
    for (idx, t) in targets.iter().enumerate() {
        let st = stats.iter().find(|s| s.key == t.key);
        let alive = st.map(|s| s.alive).unwrap_or(true);
        let has = st.map(|s| s.has_current).unwrap_or(false);
        let cpu = st.map(|s| s.cpu_pct as f64).unwrap_or(0.0);
        let pws = st.map(|s| s.private_working_set as f64).unwrap_or(0.0);
        let mem = st.map(|s| s.commit as f64).unwrap_or(0.0);
        let net = st.map(|s| s.net_bps as f64).unwrap_or(0.0);
        let net_total = st.map(|s| s.net_total).unwrap_or(0);
        rows.push(RowPayload {
            key: t.key.clone(),
            name: t.name.clone(),
            sub: sub_label(t),
            alive,
            color: SERIES_COLORS[idx % SERIES_COLORS.len()],
            cpu: if has { fmt_cpu(cpu) } else { "—".to_string() },
            pws: if has { fmt_mem(pws) } else { "—".to_string() },
            mem: if has { fmt_mem(mem) } else { "—".to_string() },
            net: if has {
                fmt_rate(net)
            } else {
                "—".to_string()
            },
            net_total: if has {
                fmt_total(net_total)
            } else {
                "—".to_string()
            },
            cpu_avg: st.map(|s| fmt_cpu(s.cpu_avg)).unwrap_or_else(|| "—".into()),
            cpu_peak: st
                .map(|s| fmt_cpu(s.cpu_peak))
                .unwrap_or_else(|| "—".into()),
            mem_avg: st
                .map(|s| fmt_mem(s.memory_avg))
                .unwrap_or_else(|| "—".into()),
            mem_peak: st
                .map(|s| fmt_mem(s.memory_peak))
                .unwrap_or_else(|| "—".into()),
            net_avg: st
                .map(|s| fmt_rate(s.net_avg))
                .unwrap_or_else(|| "—".into()),
            net_peak: st
                .map(|s| fmt_rate(s.net_peak))
                .unwrap_or_else(|| "—".into()),
        });
    }

    let show_diff = targets.len() == 2;
    let mut diffs: [String; 5] = Default::default();
    let mut totals: [String; 5] = Default::default();
    let mut hot = [false; 5];
    if show_diff {
        let a = &rows[0];
        let b = &rows[1];
        let sa = stats.iter().find(|s| s.key == a.key);
        let sb = stats.iter().find(|s| s.key == b.key);
        if let (Some(sa), Some(sb)) = (sa, sb) {
            totals = comparison_totals(sa, sb);
            let pairs: [(f64, f64, &str); 5] = [
                (sa.cpu_pct as f64, sb.cpu_pct as f64, "%"),
                (
                    sa.private_working_set as f64,
                    sb.private_working_set as f64,
                    "bytes",
                ),
                (sa.commit as f64, sb.commit as f64, "bytes"),
                (sa.net_bps as f64, sb.net_bps as f64, "bps"),
                (sa.net_total as f64, sb.net_total as f64, "bytes"),
            ];
            for (i, (x, y, unit)) in pairs.iter().enumerate() {
                diffs[i] = diff_text(*x, *y, unit);
                hot[i] = diff_hot(*x, *y, unit);
            }
        }
    }

    let (cpu_chart, mem_chart) = {
        let (cpu_series, mem_series) = {
            let buf = shared.buffer.lock();
            (
                buf.chart_series(&targets, now_ms, |p| p.cpu_pct as f64),
                buf.chart_series(&targets, now_ms, |p| p.commit as f64),
            )
        };
        let [cpu, mem] = charts;
        (
            cpu.render(cpu_series, window_secs, scale, false),
            mem.render(mem_series, window_secs, scale, true),
        )
    };

    Frame {
        epoch,
        paused,
        window: window_label(window_secs),
        rows,
        show_diff,
        diffs,
        totals,
        hot,
        cpu_chart,
        mem_chart,
    }
}

fn apply_frame(ui: &crate::CompareWindow, frame: Frame) {
    let rows: Vec<crate::CompareTargetRow> = frame
        .rows
        .into_iter()
        .map(|r| {
            let (icon, has_icon) = TARGET_ICONS.with(|cell| {
                let map = cell.borrow();
                match map.get(&r.key) {
                    Some(img) => (img.clone(), true),
                    None => (slint::Image::default(), false),
                }
            });
            crate::CompareTargetRow {
                key: SharedString::from(r.key),
                name: SharedString::from(r.name),
                sub: SharedString::from(r.sub),
                icon,
                has_icon,
                alive: r.alive,
                series_color: slint::Color::from_rgb_u8(r.color[0], r.color[1], r.color[2]),
                cpu: SharedString::from(r.cpu),
                private_working_set: SharedString::from(r.pws),
                memory: SharedString::from(r.mem),
                net: SharedString::from(r.net),
                net_total: SharedString::from(r.net_total),
                cpu_avg: SharedString::from(r.cpu_avg),
                cpu_peak: SharedString::from(r.cpu_peak),
                mem_avg: SharedString::from(r.mem_avg),
                mem_peak: SharedString::from(r.mem_peak),
                net_avg: SharedString::from(r.net_avg),
                net_peak: SharedString::from(r.net_peak),
            }
        })
        .collect();

    let current = ui.get_targets();
    match current.as_any().downcast_ref::<VecModel<crate::CompareTargetRow>>() {
        Some(model) if model.row_count() == rows.len() => {
            for (index, row) in rows.into_iter().enumerate() {
                if model.row_data(index).as_ref() != Some(&row) {
                    model.set_row_data(index, row);
                }
            }
        }
        _ => ui.set_targets(slint::ModelRc::new(VecModel::from(rows))),
    }
    ui.set_show_diff(frame.show_diff);
    let [cpu, private_working_set, memory, net, net_total] = frame.diffs.map(SharedString::from);
    ui.set_diff_cpu(cpu);
    ui.set_diff_private_working_set(private_working_set);
    ui.set_diff_memory(memory);
    ui.set_diff_net(net);
    ui.set_diff_net_total(net_total);
    let [cpu, private_working_set, memory, net, net_total] = frame.totals.map(SharedString::from);
    ui.set_total_cpu(cpu);
    ui.set_total_private_working_set(private_working_set);
    ui.set_total_memory(memory);
    ui.set_total_net(net);
    ui.set_total_net_total(net_total);
    ui.set_diff_cpu_hot(frame.hot[0]);
    ui.set_diff_private_working_set_hot(frame.hot[1]);
    ui.set_diff_memory_hot(frame.hot[2]);
    ui.set_diff_net_hot(frame.hot[3]);
    ui.set_diff_net_total_hot(frame.hot[4]);
    ui.set_paused(frame.paused);
    ui.set_window_label(SharedString::from(frame.window));
    ui.set_status_text(SharedString::from(if frame.paused {
        "已暂停"
    } else {
        "采集中"
    }));
    ui.set_has_charts(frame.cpu_chart.is_some() || frame.mem_chart.is_some());
    ui.set_cpu_chart(frame.cpu_chart.map(slint::Image::from_rgb8).unwrap_or_default());
    ui.set_memory_chart(frame.mem_chart.map(slint::Image::from_rgb8).unwrap_or_default());
}

/// 紧凑、浅色、默认置顶的独立对比浮窗。
pub struct CompareFloatWindow {
    ui: crate::CompareWindow,
    shared: Arc<Shared>,
    timer: Rc<slint::Timer>,
}

impl CompareFloatWindow {
    pub fn show(
        targets: Vec<CompareTarget>,
        source: Arc<dyn CompareSource>,
        on_back_to_detail: Arc<dyn Fn() + Send + Sync>,
    ) -> anyhow::Result<Self> {
        let ui = crate::CompareWindow::new()?;

        let keys: Vec<String> = targets.iter().map(|t| t.key.clone()).collect();
        let mut buffer = SeriesBuffer::new();
        buffer.retain_keys(&keys);
        let shared = Arc::new(Shared {
            targets: Mutex::new(targets),
            buffer: Mutex::new(buffer),
            pending_frame: Mutex::new(None),
            pinned: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            worker: OnceLock::new(),
            epoch: AtomicU64::new(0),
            scale: AtomicU64::new(1),
        });
        let timer = Rc::new(slint::Timer::default());

        ui.set_pinned(true);
        ui.set_paused(false);

        {
            let weak = ui.as_weak();
            ui.on_drag_started(move || {
                if let Some(ui) = weak.upgrade() {
                    crate::window::start_native_drag(ui.window());
                }
            });
        }

        {
            let weak = ui.as_weak();
            let shared_pin = shared.clone();
            ui.on_toggle_pin(move || {
                let next = !shared_pin.pinned.load(Ordering::Relaxed);
                shared_pin.pinned.store(next, Ordering::Relaxed);
                if let Some(ui) = weak.upgrade() {
                    ui.set_pinned(next);
                    crate::window::set_always_on_top(ui.window(), next);
                }
            });
        }

        {
            let shared_reset = shared.clone();
            ui.on_reset_requested(move || {
                let mut buffer = shared_reset.buffer.lock();
                buffer.reset();
                shared_reset.epoch.fetch_add(1, Ordering::Release);
            });
        }

        {
            let weak = ui.as_weak();
            let shared_pause = shared.clone();
            ui.on_toggle_pause(move || {
                let next = !shared_pause.paused.load(Ordering::Relaxed);
                shared_pause.paused.store(next, Ordering::Relaxed);
                shared_pause.buffer.lock().set_paused(next);
                if let Some(ui) = weak.upgrade() {
                    ui.set_paused(next);
                }
            });
        }

        {
            let cb = on_back_to_detail.clone();
            ui.on_back_to_detail(move || {
                cb();
            });
        }

        {
            let weak = ui.as_weak();
            let shared_close = shared.clone();
            let timer = timer.clone();
            ui.on_close_requested(move || {
                if let Some(ui) = weak.upgrade() {
                    close_compare(&ui, &shared_close, &timer);
                    let _ = ui.hide();
                }
            });
        }

        {
            let weak = ui.as_weak();
            let shared_native = shared.clone();
            let timer = timer.clone();
            ui.window().on_close_requested(move || {
                if let Some(ui) = weak.upgrade() {
                    close_compare(&ui, &shared_native, &timer);
                }
                slint::CloseRequestResponse::HideWindow
            });
        }

        ui.show()?;

        // 采样与绘图都在后台线程，UI 线程只收结果
        {
            let shared_worker = shared.clone();
            let weak = ui.as_weak();
            let spawned = thread::Builder::new()
                .name("compare-float".into())
                .spawn(move || {
                    let started = Instant::now();
                    let interval = Duration::from_millis(SAMPLE_INTERVAL_MS);
                    let mut charts = [CachedChart::default(), CachedChart::default()];
                    while !shared_worker.closed.load(Ordering::Acquire) {
                        let t0 = Instant::now();
                        let epoch = shared_worker.epoch.load(Ordering::Acquire);
                        let keys: Vec<String> = shared_worker
                            .targets
                            .lock()
                            .iter()
                            .map(|t| t.key.clone())
                            .collect();
                        let samples = source.sample(&keys);
                        let now_ms = started.elapsed().as_millis() as u64;
                        {
                            let mut buf = shared_worker.buffer.lock();
                            if !shared_worker.closed.load(Ordering::Relaxed)
                                && shared_worker.epoch.load(Ordering::Acquire) == epoch
                            {
                                buf.set_paused(shared_worker.paused.load(Ordering::Relaxed));
                                buf.push(now_ms, &samples);
                            }
                        }
                        let scale = shared_worker.scale.load(Ordering::Relaxed).clamp(1, 3) as u32;
                        let frame = build_frame(&shared_worker, epoch, now_ms, scale, &mut charts);
                        let queue_callback = {
                            let mut pending = shared_worker.pending_frame.lock();
                            if shared_worker.closed.load(Ordering::Relaxed) {
                                break;
                            }
                            pending.replace(frame).is_none()
                        };
                        if queue_callback {
                            let weak_apply = weak.clone();
                            let shared_apply = shared_worker.clone();
                            if slint::invoke_from_event_loop(move || {
                                let frame = shared_apply.pending_frame.lock().take();
                                if let Some(frame) = frame {
                                    if !shared_apply.closed.load(Ordering::Relaxed)
                                        && shared_apply.epoch.load(Ordering::Acquire) == frame.epoch
                                    {
                                        if let Some(ui) = weak_apply.upgrade() {
                                            apply_frame(&ui, frame);
                                        }
                                    }
                                }
                            })
                            .is_err()
                            {
                                shared_worker.pending_frame.lock().take();
                                break;
                            }
                        }

                        while !shared_worker.closed.load(Ordering::Acquire) {
                            let remaining = interval.saturating_sub(t0.elapsed());
                            if remaining.is_zero() {
                                break;
                            }
                            thread::park_timeout(remaining);
                        }
                    }
                });
            match spawned {
                Ok(worker) => {
                    let _ = shared.worker.set(worker.thread().clone());
                }
                Err(e) => log::warn!("对比浮窗后台线程启动失败: {e}"),
            }
        }

        // 自带 Timer：窗口独立存活，置顶状态不被其他窗口抢走
        {
            let weak = ui.as_weak();
            let shared_tick = shared.clone();
            timer.start(
                slint::TimerMode::Repeated,
                Duration::from_secs(1),
                move || {
                    if shared_tick.closed.load(Ordering::Relaxed) {
                        return;
                    }
                    if let Some(ui) = weak.upgrade() {
                        shared_tick.scale.store(
                            ui.window().scale_factor().round().clamp(1.0, 3.0) as u64,
                            Ordering::Relaxed,
                        );
                        if ui.window().is_visible()
                            && shared_tick.pinned.load(Ordering::Relaxed)
                            && !crate::window::size_move_active()
                        {
                            crate::window::set_always_on_top(ui.window(), true);
                        }
                    }
                },
            );
        }

        crate::window::ensure_app_window_for(ui.window());
        // 落位：贴在光标所在屏幕右上角，避免挡住正在操作的软件。
        // 必须在 show() 之后做：窗口创建前设置的尺寸/位置会被 preferred 尺寸和
        // 缩放重新算一遍，落点会被再乘一次缩放而跑到工作区外
        if let Some((l, t, r, b)) = crate::window::monitor_work_area_at_cursor() {
            // 窗口刚创建时 scale_factor 还可能是 1.0，按它算会把窗口放到工作区外，
            // 因此直接取光标所在屏幕的 DPI 缩放
            let scale = crate::window::cursor_screen_px()
                .and_then(|(cx, cy)| crate::window::monitor_scale_at(cx, cy))
                .unwrap_or_else(|| ui.window().scale_factor())
                .max(1.0);
            let w = (WINDOW_LOGICAL_W * scale).round() as i32;
            let h = (WINDOW_LOGICAL_H * scale).round() as i32;
            let x = (r - w - 16).max(l);
            let y = (t + 16).clamp(t, (b - h).max(t));
            ui.window()
                .set_size(slint::PhysicalSize::new(w.max(1) as u32, h.max(1) as u32));
            ui.window().set_position(slint::PhysicalPosition::new(x, y));
        } else {
            crate::window::fit_window_to_work(ui.window());
        }
        // C12: 默认置顶
        crate::window::set_always_on_top(ui.window(), true);
        crate::window::bring_to_front_ex(ui.window(), true);

        Ok(Self {
            ui,
            shared,
            timer,
        })
    }

    pub fn window(&self) -> &slint::Window {
        self.ui.window()
    }

    /// 对比条内容变化时同步浮窗对象。
    pub fn set_targets(&self, targets: Vec<CompareTarget>) {
        if self.shared.closed.load(Ordering::Relaxed) {
            return;
        }
        let mut buffer = self.shared.buffer.lock();
        let mut current = self.shared.targets.lock();
        if *current == targets {
            return;
        }
        let keys: Vec<String> = targets.iter().map(|t| t.key.clone()).collect();
        buffer.retain_keys(&keys);
        *current = targets;
        self.shared.epoch.fetch_add(1, Ordering::Release);
        TARGET_ICONS.with(|cell| cell.borrow_mut().retain(|key, _| keys.contains(key)));
    }

    /// 给某个对象设置图标（须在 UI 线程调用，下一帧生效）。
    pub fn set_target_icon(&self, key: &str, icon: slint::Image) {
        TARGET_ICONS.with(|cell| {
            cell.borrow_mut().insert(key.to_string(), icon);
        });
    }

    /// 清空曲线与均值/峰值（保留对象）。
    pub fn reset(&self) {
        let mut buffer = self.shared.buffer.lock();
        buffer.reset();
        self.shared.epoch.fetch_add(1, Ordering::Release);
    }

    /// 曲线保留窗口秒数（1~5 分钟）。
    pub fn set_window_secs(&self, secs: u64) {
        let mut buffer = self.shared.buffer.lock();
        buffer.set_window_secs(secs);
        self.shared.epoch.fetch_add(1, Ordering::Release);
    }

    /// 窗口是否仍开着。
    pub fn is_alive(&self) -> bool {
        !self.shared.closed.load(Ordering::Relaxed) && self.ui.window().is_visible()
    }
}

impl Drop for CompareFloatWindow {
    fn drop(&mut self) {
        self.timer.stop();
        self.shared.stop_worker();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c18_totals_add_raw_metrics_and_wait_for_both_targets() {
        let mib = 1024 * 1024;
        let a = CompareStats {
            has_current: true,
            cpu_pct: 0.14,
            private_working_set: 55 * mib + mib / 2,
            commit: 61 * mib,
            net_bps: 1024,
            net_total: 4096,
            ..CompareStats::default()
        };
        let mut b = CompareStats {
            has_current: true,
            cpu_pct: 0.14,
            private_working_set: 13 * mib + mib / 2,
            commit: 13 * mib,
            net_bps: 2048,
            net_total: 8192,
            ..CompareStats::default()
        };
        assert_eq!(
            comparison_totals(&a, &b),
            [
                "0.3%".to_string(),
                fmt_mem((69 * mib) as f64),
                fmt_mem((74 * mib) as f64),
                fmt_rate(3072.0),
                fmt_total(12288),
            ]
        );
        b.has_current = false;
        assert_eq!(comparison_totals(&a, &b), ["—", "—", "—", "—", "—"]);
    }

    fn target(key: &str) -> CompareTarget {
        CompareTarget {
            key: key.to_string(),
            pid: 1,
            is_group: true,
            name: key.to_string(),
            app_name: key.to_string(),
            label: key.to_string(),
        }
    }

    fn sample(key: &str, cpu: f32, pws: u64, commit: u64, net: u64) -> CompareSample {
        CompareSample {
            key: key.to_string(),
            alive: true,
            cpu_pct: cpu,
            private_working_set: pws,
            commit,
            net_bps: net,
            net_total: net * 10,
            disk_bps: 0,
        }
    }

    #[test]
    fn selection_toggle_dedup_and_cap() {
        let mut sel = CompareSelection::new();
        assert!(sel.is_empty());
        assert!(sel.toggle(target("a")));
        assert!(sel.toggle(target("b")));
        assert!(sel.toggle(target("c")));
        assert!(sel.toggle(target("d")));
        assert_eq!(sel.len(), CompareSelection::MAX);
        assert!(sel.contains("a"));
        // 超上限不加入
        assert!(!sel.toggle(target("e")));
        assert_eq!(sel.len(), CompareSelection::MAX);
        assert!(!sel.contains("e"));
        // 已有则移除
        assert!(!sel.toggle(target("b")));
        assert!(!sel.contains("b"));
        assert_eq!(sel.keys(), vec!["a", "c", "d"]);
        sel.remove("a");
        assert_eq!(sel.keys(), vec!["c", "d"]);
        // 移出后可以再加入，且保持加入顺序
        assert!(sel.toggle(target("b")));
        assert_eq!(sel.keys(), vec!["c", "d", "b"]);
        sel.clear();
        assert!(sel.is_empty());
        assert!(sel.items().is_empty());
    }

    #[test]
    fn keywords_split_and_match() {
        let kws = split_keywords(" chrome | Edge，svchost  chrome ");
        assert_eq!(kws, vec!["chrome", "Edge", "svchost"]);
        assert!(split_keywords("   ").is_empty());
        assert!(split_keywords("").is_empty());

        let fields = vec!["Chrome.exe".to_string(), "1234".to_string()];
        assert!(matches_any_keyword(&kws, &fields));
        assert!(matches_any_keyword(&["chrome".to_string()], &fields));
        assert!(!matches_any_keyword(&["edge".to_string()], &fields));
        assert!(!matches_any_keyword(&["firefox".to_string()], &fields));
        // 大小写不敏感
        assert!(matches_any_keyword(&["CHROME".to_string()], &fields));
        // 没有关键词时不过滤
        assert!(matches_any_keyword(&[], &fields));
        assert!(!matches_any_keyword(&["chrome".to_string()], &[]));
    }

    #[test]
    fn series_avg_peak_and_window_trim() {
        let mut buf = SeriesBuffer::with_window(60);
        assert_eq!(buf.window_secs(), 60);
        buf.push(0, &[sample("a", 10.0, 100, 200, 10)]);
        buf.push(1_000, &[sample("a", 30.0, 300, 400, 30)]);
        let st = buf.stats_of("a").unwrap();
        assert_eq!(st.sample_count, 2);
        assert!((st.cpu_avg - 20.0).abs() < 1e-6);
        assert!((st.cpu_peak - 30.0).abs() < 1e-6);
        assert!((st.private_working_set_avg - 200.0).abs() < 1e-6);
        assert!((st.private_working_set_peak - 300.0).abs() < 1e-6);
        assert!((st.memory_avg - 300.0).abs() < 1e-6);
        assert!((st.memory_peak - 400.0).abs() < 1e-6);
        assert!((st.net_avg - 20.0).abs() < 1e-6);
        assert!((st.net_peak - 30.0).abs() < 1e-6);
        assert!(st.alive);

        // 超出窗口的旧点被裁掉
        buf.push(62_000, &[sample("a", 50.0, 500, 600, 50)]);
        let st = buf.stats_of("a").unwrap();
        assert_eq!(st.sample_count, 1);
        assert!((st.cpu_avg - 50.0).abs() < 1e-6);
    }

    #[test]
    fn series_window_clamped_and_point_cap() {
        let buf = SeriesBuffer::with_window(1);
        assert_eq!(buf.window_secs(), MIN_WINDOW_SECS);
        let buf = SeriesBuffer::with_window(9_999);
        assert_eq!(buf.window_secs(), MAX_WINDOW_SECS);

        let mut buf = SeriesBuffer::with_window(60);
        for i in 0..200u64 {
            buf.push(i * 100, &[sample("a", 1.0, 1, 1, 1)]);
        }
        assert!(buf.points("a").len() <= 60);
    }

    #[test]
    fn series_reset_keeps_keys() {
        let mut buf = SeriesBuffer::new();
        buf.retain_keys(&["a".to_string(), "b".to_string()]);
        buf.push(0, &[sample("a", 10.0, 10, 10, 10)]);
        buf.push(1_000, &[sample("b", 20.0, 20, 20, 20)]);
        buf.reset();
        assert_eq!(buf.keys(), vec!["a", "b"]);
        for st in buf.stats() {
            assert!(!st.has_samples);
            assert_eq!(st.sample_count, 0);
            assert_eq!(st.cpu_peak, 0.0);
            assert_eq!(st.cpu_avg, 0.0);
        }
    }

    #[test]
    fn series_pause_keeps_current_but_not_points() {
        let mut buf = SeriesBuffer::new();
        buf.push(0, &[sample("a", 10.0, 10, 10, 10)]);
        buf.set_paused(true);
        assert!(buf.is_paused());
        buf.push(1_000, &[sample("a", 90.0, 90, 90, 90)]);
        let st = buf.stats_of("a").unwrap();
        assert_eq!(st.sample_count, 1);
        assert!((st.cpu_peak - 10.0).abs() < 1e-6);
        // 暂停时仍显示当前值
        assert!((st.cpu_pct - 90.0).abs() < 1e-6);
        buf.set_paused(false);
        buf.push(2_000, &[sample("a", 30.0, 30, 30, 30)]);
        assert_eq!(buf.stats_of("a").unwrap().sample_count, 2);
    }

    #[test]
    fn c12_series_dead_freezes_curve_and_reuses_chart() {
        let mut buf = SeriesBuffer::new();
        buf.push(0, &[sample("a", 10.0, 10, 10, 10)]);
        buf.push(1_000, &[sample("a", 40.0, 40, 40, 40)]);
        let mut dead = sample("a", 0.0, 0, 0, 0);
        dead.alive = false;
        buf.push(2_000, &[dead.clone()]);
        let st = buf.stats_of("a").unwrap();
        assert!(!st.alive);
        assert_eq!(st.sample_count, 2);
        assert!((st.cpu_peak - 40.0).abs() < 1e-6);
        // 退出后不再追加
        buf.push(3_000, &[dead]);
        assert_eq!(buf.points("a").len(), 2);

        // 曲线时间轴冻结：时间流逝后横坐标不变
        let targets = vec![target("a")];
        let before = buf.chart_series(&targets, 2_000, |p| p.cpu_pct as f64);
        let after = buf.chart_series(&targets, 120_000, |p| p.cpu_pct as f64);
        assert_eq!(before[0].points, after[0].points);
        let mut chart = CachedChart::default();
        let drawn = chart.render(before, buf.window_secs(), 1, false).unwrap();
        let same = chart.render(after, buf.window_secs(), 1, false).unwrap();
        assert_eq!(drawn.as_bytes().as_ptr(), same.as_bytes().as_ptr());
        // 存活对象的时间轴照常推进
        buf.push(121_000, &[sample("b", 1.0, 1, 1, 1)]);
        let live = buf.chart_series(&[target("b")], 121_000, |p| p.cpu_pct as f64);
        assert_eq!(live[0].points, vec![(0.0, 1.0)]);
        let updated = chart.render(live, buf.window_secs(), 1, false).unwrap();
        assert_ne!(drawn.as_bytes().as_ptr(), updated.as_bytes().as_ptr());
    }

    #[test]
    fn diff_text_formats() {
        assert_eq!(diff_text(1.2, 0.0, "%"), "+1.2%");
        assert_eq!(diff_text(0.0, 1.2, "%"), "-1.2%");
        assert_eq!(diff_text(1.0, 1.0, "%"), "持平");
        let mb = 1024.0 * 1024.0;
        assert_eq!(diff_text(100.0 * mb, 64.0 * mb, "bytes"), "+36 MB");
        assert_eq!(diff_text(64.0 * mb, 100.0 * mb, "bytes"), "-36 MB");
        assert_eq!(diff_text(2.0 * mb, 1.0 * mb, "bps"), "+1.0 MB/s");
        assert_eq!(diff_text(140.0, 100.0, "ratio"), "高 1.4 倍");
        assert_eq!(diff_text(50.0, 100.0, "ratio"), "低 2.0 倍");
        assert_eq!(diff_text(100.0, 100.0, "ratio"), "持平");
        assert_eq!(ratio_text(140.0, 100.0), "高 1.4 倍");
        assert!(diff_hot(10.0, 1.0, "%"));
        assert!(!diff_hot(1.0, 0.5, "%"));
        assert!(diff_hot(64.0 * mb, 1.0 * mb, "bytes"));
    }

    #[test]
    fn render_chart_produces_pixels() {
        let series = vec![ChartSeries {
            key: "a".to_string(),
            color: SERIES_COLORS[0],
            points: vec![(-10.0, 1.0), (-5.0, 4.0), (0.0, 2.0)],
        }];
        let buf = render_compare_chart(&series, 372, 100, 300, false, 1);
        assert!(buf.is_some());
        let buf = buf.unwrap();
        assert_eq!(buf.width(), 372);
        assert_eq!(buf.height(), 100);
        assert!(render_compare_chart(&[], 372, 100, 300, false, 1).is_none());
    }
}
