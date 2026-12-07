//! 进程资源对比：基于共享核心引擎的多组对比、差值/总和全联动与置顶对比浮窗（C11、C12、C18、C20、C21、C22、C23）。

use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use slint::{ComponentHandle, Model, Rgb8Pixel, SharedPixelBuffer, SharedString, VecModel};

pub use find_stutter_core::compare::{
    diff_hot, diff_text, matches_any_keyword, ratio_text, remove_window_snapshot,
    save_window_snapshot, signed_diff_hot, signed_diff_text, split_keywords, CompareEngine,
    CompareGroup, CompareSample, CompareSelection, CompareSessionSnapshot, CompareTarget,
    CompareViewMode, DedupRecord, PidMetric, DEFAULT_WINDOW_SECS, MAX_WINDOW_SECS,
    MIN_WINDOW_SECS, SAMPLE_INTERVAL_MS,
};

/// 浮窗的数据来源：由「进程详情」按当前分组结果实现。
pub trait CompareSource: Send + Sync {
    /// 返回每个对比对象当前的指标（已退出的对象 `alive=false`）。
    fn sample(&self, keys: &[String]) -> Vec<CompareSample>;
}

/// 一条曲线的绘图数据：横轴为「距今秒数」（负数），纵轴为指标值。
#[derive(Debug, Clone, PartialEq)]
pub struct ChartSeries {
    pub key: String,
    pub color: [u8; 3],
    pub stroke_width: u32,
    pub points: Vec<(f64, f64)>,
}

const SERIES_COLORS: [[u8; 3]; 6] = [
    [0x16, 0x68, 0xdc], // A: 蓝
    [0xe8, 0x9a, 0x2e], // B: 橙
    [0x16, 0xa3, 0x4a], // C: 绿
    [0xc4, 0x4c, 0x4c], // D: 红
    [0x08, 0x91, 0xb2], // E: 青
    [0xdb, 0x27, 0x77], // F: 粉
];

const TOTAL_LINE_COLOR: [u8; 3] = [0x6d, 0x28, 0xd9]; // 总和合线：紫

pub fn group_color_rgb(index: usize) -> [u8; 3] {
    SERIES_COLORS[index % SERIES_COLORS.len()]
}

pub fn group_color_slint(index: usize) -> slint::Color {
    let [r, g, b] = group_color_rgb(index);
    slint::Color::from_rgb_u8(r, g, b)
}

/// 总和模式下把各分组参考线调淡，突出粗紫合线。
fn fade_color(rgb: [u8; 3]) -> [u8; 3] {
    let blend = |c: u8| -> u8 { ((c as u16 * 52 + 255 * 48) / 100) as u8 };
    [blend(rgb[0]), blend(rgb[1]), blend(rgb[2])]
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

fn window_label(secs: u64) -> String {
    if secs % 60 == 0 {
        format!("近 {} 分钟", secs / 60)
    } else {
        format!("近 {secs} 秒")
    }
}

const CHART_LOGICAL_W: u32 = 372;
const CHART_LOGICAL_H: u32 = 100;
const WINDOW_LOGICAL_W: f32 = 402.0;
const WINDOW_LOGICAL_H: f32 = 640.0;

/// 画一条对比曲线图（差值模式多组叠加；总和模式粗紫合线 + 淡色分组细线）。在后台线程调用。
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
            let stroke = s.stroke_width.max(1) * scale;
            if s.points.len() >= 2 {
                chart
                    .draw_series(LineSeries::new(
                        s.points.iter().copied(),
                        color.stroke_width(stroke),
                    ))
                    .ok();
            } else if let Some(p) = s.points.first() {
                chart
                    .draw_series(std::iter::once(Circle::new(
                        *p,
                        (stroke + 1) as i32,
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

#[derive(Debug, Clone, PartialEq)]
pub struct GroupPayload {
    pub group_id: String,
    pub name: String,
    pub sub: String,
    pub member_count: i32,
    pub alive: bool,
    pub color: [u8; 3],
    pub cpu: String,
    pub pws: String,
    pub mem: String,
    pub net: String,
    pub net_total: String,
    pub cpu_avg: String,
    pub cpu_peak: String,
    pub mem_avg: String,
    pub mem_peak: String,
    pub net_avg: String,
    pub net_peak: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MemberPayload {
    pub key: String,
    pub group_id: String,
    pub group_color: [u8; 3],
    pub name: String,
    pub sub: String,
    pub alive: bool,
    pub deduplicated: bool,
    pub can_split: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FrameTablePayload {
    pub paused: bool,
    pub window: String,
    pub show_summary: bool,
    pub show_total: bool,
    pub summary_label: String,
    pub groups: Vec<GroupPayload>,
    pub members: Vec<MemberPayload>,
    pub dedup_hint: String,
    pub summary_values: [String; 5],
    pub summary_hot: [bool; 5],
    pub summary_stats: [(String, String); 3],
    pub cpu_chart_title: String,
    pub memory_chart_title: String,
}

/// 纯函数：从共享引擎产出的 `CompareSessionSnapshot` 构造 UI 表格载荷（保证 UI 与 CLI 逐字段同源）。
pub fn frame_payload_from_snapshot(snap: &CompareSessionSnapshot) -> FrameTablePayload {
    let win = window_label(snap.window_secs);
    let show_total = snap.view_mode == CompareViewMode::Total;
    let show_summary = snap.groups.len() >= 2;

    let mut groups = Vec::with_capacity(snap.groups.len());
    let mut members = Vec::new();
    let mut total_dedup = 0usize;

    for (idx, g) in snap.groups.iter().enumerate() {
        let color = group_color_rgb(idx);
        let has = g.has_current;
        let has_samples = g.window_stats.sample_count > 0;
        total_dedup += g.deduplicated.len();

        groups.push(GroupPayload {
            group_id: g.id.clone(),
            name: g.name.clone(),
            sub: g.subtitle.clone(),
            member_count: g.total_member_count as i32,
            alive: g.alive,
            color,
            cpu: if has {
                fmt_cpu(g.current.cpu_pct)
            } else {
                "—".into()
            },
            pws: if has {
                fmt_mem(g.current.private_working_set as f64)
            } else {
                "—".into()
            },
            mem: if has {
                fmt_mem(g.current.commit as f64)
            } else {
                "—".into()
            },
            net: if has {
                fmt_rate(g.current.net_bps as f64)
            } else {
                "—".into()
            },
            net_total: if has {
                fmt_total(g.current.net_total)
            } else {
                "—".into()
            },
            cpu_avg: if has_samples {
                fmt_cpu(g.window_stats.cpu_avg)
            } else {
                "—".into()
            },
            cpu_peak: if has_samples {
                fmt_cpu(g.window_stats.cpu_peak)
            } else {
                "—".into()
            },
            mem_avg: if has_samples {
                fmt_mem(g.window_stats.memory_avg)
            } else {
                "—".into()
            },
            mem_peak: if has_samples {
                fmt_mem(g.window_stats.memory_peak)
            } else {
                "—".into()
            },
            net_avg: if has_samples {
                fmt_rate(g.window_stats.net_avg)
            } else {
                "—".into()
            },
            net_peak: if has_samples {
                fmt_rate(g.window_stats.net_peak)
            } else {
                "—".into()
            },
        });

        let can_split = g.members.len() > 1;
        for m in &g.members {
            let mut tags = Vec::new();
            if m.is_group {
                tags.push("整应用".to_string());
            } else {
                tags.push(format!("PID {}", m.pid));
            }
            if m.deduplicated_by.is_some() {
                tags.push("已去重".to_string());
            }
            if !m.alive {
                tags.push("已退出".to_string());
            }
            members.push(MemberPayload {
                key: m.key.clone(),
                group_id: g.id.clone(),
                group_color: color,
                name: m.name.clone(),
                sub: tags.join(" · "),
                alive: m.alive,
                deduplicated: m.deduplicated_by.is_some(),
                can_split,
            });
        }
    }

    let mut summary_values: [String; 5] = std::array::from_fn(|_| "—".to_string());
    let mut summary_hot = [false; 5];
    let mut summary_stats: [(String, String); 3] = [
        ("—".into(), "—".into()),
        ("—".into(), "—".into()),
        ("—".into(), "—".into()),
    ];
    let mut summary_label = if show_total {
        "总和".to_string()
    } else {
        "差值".to_string()
    };

    if show_summary {
        if show_total {
            if let Some(t) = &snap.total {
                summary_label = t.label.clone();
                if t.has_current {
                    summary_values = [
                        fmt_cpu(t.current.cpu_pct),
                        fmt_mem(t.current.private_working_set as f64),
                        fmt_mem(t.current.commit as f64),
                        fmt_rate(t.current.net_bps as f64),
                        fmt_total(t.current.net_total),
                    ];
                }
                if t.window_stats.sample_count > 0 {
                    summary_stats = [
                        (
                            fmt_cpu(t.window_stats.cpu_avg),
                            fmt_cpu(t.window_stats.cpu_peak),
                        ),
                        (
                            fmt_mem(t.window_stats.memory_avg),
                            fmt_mem(t.window_stats.memory_peak),
                        ),
                        (
                            fmt_rate(t.window_stats.net_avg),
                            fmt_rate(t.window_stats.net_peak),
                        ),
                    ];
                }
            }
        } else if let Some(d) = &snap.diff {
            summary_label = d.label.clone();
            if d.has_current {
                let vals = [
                    (d.current.cpu_pct, "%"),
                    (d.current.private_working_set as f64, "bytes"),
                    (d.current.commit as f64, "bytes"),
                    (d.current.net_bps as f64, "bps"),
                    (d.current.net_total as f64, "bytes"),
                ];
                for (i, (v, unit)) in vals.iter().enumerate() {
                    summary_values[i] = signed_diff_text(*v, unit);
                    summary_hot[i] = signed_diff_hot(*v, unit);
                }
            }
            if d.window_stats.sample_count > 0 {
                summary_stats = [
                    (
                        signed_diff_text(d.window_stats.cpu_avg, "%"),
                        signed_diff_text(d.window_stats.cpu_peak, "%"),
                    ),
                    (
                        signed_diff_text(d.window_stats.memory_avg, "bytes"),
                        signed_diff_text(d.window_stats.memory_peak, "bytes"),
                    ),
                    (
                        signed_diff_text(d.window_stats.net_avg, "bps"),
                        signed_diff_text(d.window_stats.net_peak, "bps"),
                    ),
                ];
            }
        }
    }

    let dedup_hint = if total_dedup > 0 {
        format!("同组重叠已自动去重 {total_dedup} 项，不重复计费")
    } else {
        String::new()
    };

    let (cpu_chart_title, memory_chart_title) = if show_total && show_summary {
        (
            format!("CPU 走势 · 总和与分组（{win}）"),
            format!("内存走势 · 总和与分组（{win}）"),
        )
    } else {
        (format!("CPU 走势（{win}）"), format!("内存走势（{win}）"))
    };

    FrameTablePayload {
        paused: snap.paused,
        window: win,
        show_summary,
        show_total,
        summary_label,
        groups,
        members,
        dedup_hint,
        summary_values,
        summary_hot,
        summary_stats,
        cpu_chart_title,
        memory_chart_title,
    }
}

struct Frame {
    epoch: u64,
    table: FrameTablePayload,
    cpu_chart: Option<SharedPixelBuffer<Rgb8Pixel>>,
    mem_chart: Option<SharedPixelBuffer<Rgb8Pixel>>,
}

struct Shared {
    selection: Mutex<CompareSelection>,
    engine: Mutex<CompareEngine>,
    pending_frame: Mutex<Option<Frame>>,
    pinned: AtomicBool,
    paused: AtomicBool,
    /// 0 = Diff, 1 = Total
    view_mode: AtomicU8,
    closed: AtomicBool,
    worker: OnceLock<Thread>,
    epoch: AtomicU64,
    scale: AtomicU64,
    on_selection_changed: Arc<dyn Fn(CompareSelection) + Send + Sync>,
}

impl Shared {
    fn view_mode(&self) -> CompareViewMode {
        if self.view_mode.load(Ordering::Acquire) == 1 {
            CompareViewMode::Total
        } else {
            CompareViewMode::Diff
        }
    }

    fn wake_worker(&self) {
        if let Some(worker) = self.worker.get() {
            worker.unpark();
        }
    }

    fn stop_worker(&self) {
        self.closed.store(true, Ordering::Release);
        self.wake_worker();
    }
}

fn close_compare(ui: &crate::CompareWindow, shared: &Shared, timer: &slint::Timer) {
    timer.stop();
    shared.stop_worker();
    shared.pending_frame.lock().take();
    shared.engine.lock().set_groups(Vec::new());
    remove_window_snapshot();
    ui.set_groups(Default::default());
    ui.set_members(Default::default());
    ui.set_cpu_chart(Default::default());
    ui.set_memory_chart(Default::default());
    ui.set_has_charts(false);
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

fn build_chart_series(
    engine: &CompareEngine,
    view_mode: CompareViewMode,
    now_ms: u64,
    pick: impl Fn(&find_stutter_core::compare::AlignedPoint) -> f64,
) -> Vec<ChartSeries> {
    let groups = engine.groups();
    let show_total = view_mode == CompareViewMode::Total && groups.len() >= 2;
    let mut out = Vec::with_capacity(groups.len() + usize::from(show_total));

    for (idx, g) in groups.iter().enumerate() {
        let base_color = group_color_rgb(idx);
        let (color, stroke_width) = if show_total {
            (fade_color(base_color), 1)
        } else {
            (base_color, 2)
        };
        out.push(ChartSeries {
            key: g.id.clone(),
            color,
            stroke_width,
            points: engine.group_chart_points(&g.id, now_ms, &pick),
        });
    }

    if show_total {
        out.push(ChartSeries {
            key: "__total__".to_string(),
            color: TOTAL_LINE_COLOR,
            stroke_width: 2,
            points: engine.total_chart_points(now_ms, &pick),
        });
    }

    out
}

fn build_frame(
    shared: &Shared,
    epoch: u64,
    now_ms: u64,
    scale: u32,
    charts: &mut [CachedChart; 2],
) -> Frame {
    let view_mode = shared.view_mode();
    let (snap, cpu_series, mem_series, window_secs) = {
        let engine = shared.engine.lock();
        let snap = engine.snapshot("window", view_mode, true, Some(std::process::id()));
        let cpu_s = build_chart_series(&engine, view_mode, now_ms, |p| p.cpu_pct);
        let mem_s = build_chart_series(&engine, view_mode, now_ms, |p| p.commit as f64);
        (snap, cpu_s, mem_s, engine.window_secs())
    };

    // C23: 原子落盘当前浮窗快照，供 `find-stutter compare --from-window` 读取
    if !snap.groups.is_empty() {
        let _ = save_window_snapshot(&snap);
    }

    let table = frame_payload_from_snapshot(&snap);
    let [cpu, mem] = charts;
    let cpu_chart = cpu.render(cpu_series, window_secs, scale, false);
    let mem_chart = mem.render(mem_series, window_secs, scale, true);

    Frame {
        epoch,
        table,
        cpu_chart,
        mem_chart,
    }
}

fn apply_frame(ui: &crate::CompareWindow, frame: Frame) {
    let t = frame.table;
    let group_rows: Vec<crate::CompareGroupRow> = t
        .groups
        .into_iter()
        .map(|g| crate::CompareGroupRow {
            group_id: SharedString::from(g.group_id),
            name: SharedString::from(g.name),
            sub: SharedString::from(g.sub),
            member_count: g.member_count,
            alive: g.alive,
            series_color: slint::Color::from_rgb_u8(g.color[0], g.color[1], g.color[2]),
            cpu: SharedString::from(g.cpu),
            private_working_set: SharedString::from(g.pws),
            memory: SharedString::from(g.mem),
            net: SharedString::from(g.net),
            net_total: SharedString::from(g.net_total),
            cpu_avg: SharedString::from(g.cpu_avg),
            cpu_peak: SharedString::from(g.cpu_peak),
            mem_avg: SharedString::from(g.mem_avg),
            mem_peak: SharedString::from(g.mem_peak),
            net_avg: SharedString::from(g.net_avg),
            net_peak: SharedString::from(g.net_peak),
        })
        .collect();

    let current_groups = ui.get_groups();
    match current_groups
        .as_any()
        .downcast_ref::<VecModel<crate::CompareGroupRow>>()
    {
        Some(model) if model.row_count() == group_rows.len() => {
            for (index, row) in group_rows.into_iter().enumerate() {
                if model.row_data(index).as_ref() != Some(&row) {
                    model.set_row_data(index, row);
                }
            }
        }
        _ => ui.set_groups(slint::ModelRc::new(VecModel::from(group_rows))),
    }

    let member_rows: Vec<crate::CompareMemberRow> = t
        .members
        .into_iter()
        .map(|m| crate::CompareMemberRow {
            key: SharedString::from(m.key),
            group_id: SharedString::from(m.group_id),
            group_color: slint::Color::from_rgb_u8(
                m.group_color[0],
                m.group_color[1],
                m.group_color[2],
            ),
            name: SharedString::from(m.name),
            sub: SharedString::from(m.sub),
            alive: m.alive,
            deduplicated: m.deduplicated,
            can_split: m.can_split,
        })
        .collect();

    let current_members = ui.get_members();
    match current_members
        .as_any()
        .downcast_ref::<VecModel<crate::CompareMemberRow>>()
    {
        Some(model) if model.row_count() == member_rows.len() => {
            for (index, row) in member_rows.into_iter().enumerate() {
                if model.row_data(index).as_ref() != Some(&row) {
                    model.set_row_data(index, row);
                }
            }
        }
        _ => ui.set_members(slint::ModelRc::new(VecModel::from(member_rows))),
    }

    ui.set_dedup_hint(SharedString::from(t.dedup_hint));
    ui.set_show_summary(t.show_summary);
    ui.set_show_total(t.show_total);
    ui.set_summary_label(SharedString::from(t.summary_label));
    let [cpu, pws, mem, net, net_total] = t.summary_values.map(SharedString::from);
    ui.set_summary_cpu(cpu);
    ui.set_summary_private_working_set(pws);
    ui.set_summary_memory(mem);
    ui.set_summary_net(net);
    ui.set_summary_net_total(net_total);
    ui.set_summary_cpu_hot(t.summary_hot[0]);
    ui.set_summary_private_working_set_hot(t.summary_hot[1]);
    ui.set_summary_memory_hot(t.summary_hot[2]);
    ui.set_summary_net_hot(t.summary_hot[3]);
    ui.set_summary_net_total_hot(t.summary_hot[4]);
    ui.set_summary_cpu_avg(SharedString::from(t.summary_stats[0].0.clone()));
    ui.set_summary_cpu_peak(SharedString::from(t.summary_stats[0].1.clone()));
    ui.set_summary_mem_avg(SharedString::from(t.summary_stats[1].0.clone()));
    ui.set_summary_mem_peak(SharedString::from(t.summary_stats[1].1.clone()));
    ui.set_summary_net_avg(SharedString::from(t.summary_stats[2].0.clone()));
    ui.set_summary_net_peak(SharedString::from(t.summary_stats[2].1.clone()));
    ui.set_paused(t.paused);
    ui.set_window_label(SharedString::from(t.window));
    ui.set_status_text(SharedString::from(if t.paused {
        "已暂停"
    } else {
        "采集中"
    }));
    ui.set_cpu_chart_title(SharedString::from(t.cpu_chart_title));
    ui.set_memory_chart_title(SharedString::from(t.memory_chart_title));
    ui.set_has_charts(frame.cpu_chart.is_some() || frame.mem_chart.is_some());
    ui.set_cpu_chart(
        frame
            .cpu_chart
            .map(slint::Image::from_rgb8)
            .unwrap_or_default(),
    );
    ui.set_memory_chart(
        frame
            .mem_chart
            .map(slint::Image::from_rgb8)
            .unwrap_or_default(),
    );
}

/// 紧凑、浅色、默认置顶的独立对比浮窗。
pub struct CompareFloatWindow {
    ui: crate::CompareWindow,
    shared: Arc<Shared>,
    timer: Rc<slint::Timer>,
}

impl CompareFloatWindow {
    pub fn show(
        selection: CompareSelection,
        source: Arc<dyn CompareSource>,
        on_back_to_detail: Arc<dyn Fn() + Send + Sync>,
        on_selection_changed: Arc<dyn Fn(CompareSelection) + Send + Sync>,
    ) -> anyhow::Result<Self> {
        let ui = crate::CompareWindow::new()?;

        let mut engine = CompareEngine::new();
        engine.set_groups(selection.groups().to_vec());
        let shared = Arc::new(Shared {
            selection: Mutex::new(selection),
            engine: Mutex::new(engine),
            pending_frame: Mutex::new(None),
            pinned: AtomicBool::new(true),
            paused: AtomicBool::new(false),
            view_mode: AtomicU8::new(0),
            closed: AtomicBool::new(false),
            worker: OnceLock::new(),
            epoch: AtomicU64::new(0),
            scale: AtomicU64::new(1),
            on_selection_changed,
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
            let shared_mode = shared.clone();
            ui.on_toggle_view_mode(move || {
                let cur = shared_mode.view_mode.load(Ordering::Acquire);
                shared_mode
                    .view_mode
                    .store(if cur == 0 { 1 } else { 0 }, Ordering::Release);
                shared_mode.epoch.fetch_add(1, Ordering::Release);
                shared_mode.wake_worker();
            });
        }

        {
            let shared_cycle = shared.clone();
            ui.on_member_cycle_group(move |key| {
                let next_sel = {
                    let mut sel = shared_cycle.selection.lock();
                    if sel.cycle_member_group(key.as_str()).is_none() {
                        return;
                    }
                    let snapshot = sel.clone();
                    shared_cycle
                        .engine
                        .lock()
                        .set_groups(snapshot.groups().to_vec());
                    snapshot
                };
                shared_cycle.epoch.fetch_add(1, Ordering::Release);
                shared_cycle.wake_worker();
                (shared_cycle.on_selection_changed)(next_sel);
            });
        }

        {
            let shared_new = shared.clone();
            ui.on_member_new_group(move |key| {
                let next_sel = {
                    let mut sel = shared_new.selection.lock();
                    if sel.move_to_new_group(key.as_str()).is_none() {
                        return;
                    }
                    let snapshot = sel.clone();
                    shared_new
                        .engine
                        .lock()
                        .set_groups(snapshot.groups().to_vec());
                    snapshot
                };
                shared_new.epoch.fetch_add(1, Ordering::Release);
                shared_new.wake_worker();
                (shared_new.on_selection_changed)(next_sel);
            });
        }

        {
            let shared_rm = shared.clone();
            ui.on_member_remove(move |key| {
                let next_sel = {
                    let mut sel = shared_rm.selection.lock();
                    sel.remove(key.as_str());
                    let snapshot = sel.clone();
                    shared_rm
                        .engine
                        .lock()
                        .set_groups(snapshot.groups().to_vec());
                    snapshot
                };
                shared_rm.epoch.fetch_add(1, Ordering::Release);
                shared_rm.wake_worker();
                (shared_rm.on_selection_changed)(next_sel);
            });
        }

        {
            let shared_reset = shared.clone();
            ui.on_reset_requested(move || {
                shared_reset.engine.lock().reset();
                shared_reset.epoch.fetch_add(1, Ordering::Release);
                shared_reset.wake_worker();
            });
        }

        {
            let weak = ui.as_weak();
            let shared_pause = shared.clone();
            ui.on_toggle_pause(move || {
                let next = !shared_pause.paused.load(Ordering::Relaxed);
                shared_pause.paused.store(next, Ordering::Relaxed);
                shared_pause.engine.lock().set_paused(next);
                if let Some(ui) = weak.upgrade() {
                    ui.set_paused(next);
                }
                shared_pause.wake_worker();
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
                    let mut last_sample_at: Option<Instant> = None;
                    let mut last_epoch = u64::MAX;

                    while !shared_worker.closed.load(Ordering::Acquire) {
                        let epoch = shared_worker.epoch.load(Ordering::Acquire);
                        let now_instant = Instant::now();
                        let should_sample = last_sample_at
                            .is_none_or(|t| now_instant.saturating_duration_since(t) >= interval)
                            || epoch != last_epoch;

                        if should_sample {
                            let need_fresh_sample = last_sample_at.is_none_or(|t| {
                                now_instant.saturating_duration_since(t) >= interval
                            });
                            let now_ms = started.elapsed().as_millis() as u64;
                            if need_fresh_sample {
                                let keys = shared_worker.selection.lock().all_keys();
                                let samples = source.sample(&keys);
                                {
                                    let mut engine = shared_worker.engine.lock();
                                    if !shared_worker.closed.load(Ordering::Relaxed)
                                        && shared_worker.epoch.load(Ordering::Acquire) == epoch
                                    {
                                        engine.set_paused(
                                            shared_worker.paused.load(Ordering::Relaxed),
                                        );
                                        engine.push(now_ms, &samples);
                                    }
                                }
                                last_sample_at = Some(now_instant);
                            }
                            last_epoch = epoch;

                            let scale = shared_worker.scale.load(Ordering::Relaxed).clamp(1, 3)
                                as u32;
                            let frame =
                                build_frame(&shared_worker, epoch, now_ms, scale, &mut charts);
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
                                            && shared_apply.epoch.load(Ordering::Acquire)
                                                == frame.epoch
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
                        }

                        // 等到下一次采样或被 epoch 变化唤醒（如点击切换差值/总和）
                        if !shared_worker.closed.load(Ordering::Acquire) {
                            if shared_worker.epoch.load(Ordering::Acquire) != last_epoch {
                                continue;
                            }
                            let remaining = last_sample_at
                                .map(|t| interval.saturating_sub(t.elapsed()))
                                .unwrap_or(Duration::ZERO);
                            if !remaining.is_zero() {
                                thread::park_timeout(remaining);
                            }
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
        if let Some((l, t, r, b)) = crate::window::monitor_work_area_at_cursor() {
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

    /// 对比条内容或分组变化时同步浮窗。
    pub fn set_selection(&self, selection: CompareSelection) {
        if self.shared.closed.load(Ordering::Relaxed) {
            return;
        }
        let mut current = self.shared.selection.lock();
        if *current == selection {
            return;
        }
        self.shared
            .engine
            .lock()
            .set_groups(selection.groups().to_vec());
        *current = selection;
        self.shared.epoch.fetch_add(1, Ordering::Release);
        self.shared.wake_worker();
    }

    pub fn reset(&self) {
        self.shared.engine.lock().reset();
        self.shared.epoch.fetch_add(1, Ordering::Release);
        self.shared.wake_worker();
    }

    pub fn set_window_secs(&self, secs: u64) {
        self.shared.engine.lock().set_window_secs(secs);
        self.shared.epoch.fetch_add(1, Ordering::Release);
        self.shared.wake_worker();
    }

    pub fn is_alive(&self) -> bool {
        !self.shared.closed.load(Ordering::Relaxed) && self.ui.window().is_visible()
    }
}

impl Drop for CompareFloatWindow {
    fn drop(&mut self) {
        self.timer.stop();
        self.shared.stop_worker();
        remove_window_snapshot();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target_app(key: &str, name: &str) -> CompareTarget {
        CompareTarget {
            key: key.to_string(),
            pid: 100,
            is_group: true,
            name: name.to_string(),
            app_name: name.to_string(),
            label: name.to_string(),
        }
    }

    fn target_proc(pid: u32, name: &str, app: &str) -> CompareTarget {
        CompareTarget {
            key: format!("p:{pid}"),
            pid,
            is_group: false,
            name: name.to_string(),
            app_name: app.to_string(),
            label: format!("{name}（{app} · PID {pid}）"),
        }
    }

    fn sample(
        key: &str,
        alive: bool,
        cpu: f32,
        pws: u64,
        commit: u64,
        net_bps: u64,
        net_total: u64,
        pids: Vec<u32>,
    ) -> CompareSample {
        CompareSample {
            key: key.to_string(),
            alive,
            cpu_pct: cpu,
            private_working_set: pws,
            commit,
            net_bps,
            net_total,
            disk_bps: 0,
            pids,
            pid_metrics: Vec::new(),
        }
    }

    // C18 & C21 & C23: UI 表格载荷与 CLI 共享快照在差值/总和两种模式下逐字段一致
    #[test]
    fn c18_c21_c23_ui_and_cli_snapshot_match_in_diff_and_total_modes() {
        let mib = 1024 * 1024;
        let mut engine = CompareEngine::with_window(60);
        engine.set_groups(vec![
            CompareGroup::new(
                "A",
                vec![
                    target_app("g:chrome", "Chrome"),
                    target_proc(101, "chrome.exe", "Chrome"), // 同组重叠，应被去重
                ],
            ),
            CompareGroup::new(
                "B",
                vec![
                    target_app("g:code", "VS Code"),
                    target_proc(201, "node.exe", "Node"),
                ],
            ),
        ]);

        // t=0: A=60% / 300MiB, B=20% / 100MiB -> sum=80% / 400MiB, diff=+40% / +200MiB
        engine.push(
            0,
            &[
                sample(
                    "g:chrome",
                    true,
                    60.0,
                    250 * mib,
                    300 * mib,
                    2 * mib,
                    10 * mib,
                    vec![100, 101],
                ),
                sample(
                    "p:101",
                    true,
                    15.0,
                    80 * mib,
                    90 * mib,
                    mib,
                    4 * mib,
                    vec![101],
                ),
                sample(
                    "g:code",
                    true,
                    12.0,
                    60 * mib,
                    70 * mib,
                    mib / 2,
                    2 * mib,
                    vec![200],
                ),
                sample(
                    "p:201",
                    true,
                    8.0,
                    20 * mib,
                    30 * mib,
                    mib / 2,
                    3 * mib,
                    vec![201],
                ),
            ],
        );

        // t=1000: A=10% / 300MiB, B=50% / 150MiB (node 退出但累计网络保留) -> sum=60% / 450MiB, diff=-40% / +150MiB
        engine.push(
            1_000,
            &[
                sample(
                    "g:chrome",
                    true,
                    10.0,
                    250 * mib,
                    300 * mib,
                    mib,
                    11 * mib,
                    vec![100, 101],
                ),
                sample(
                    "p:101",
                    true,
                    3.0,
                    80 * mib,
                    90 * mib,
                    0,
                    4 * mib,
                    vec![101],
                ),
                sample(
                    "g:code",
                    true,
                    50.0,
                    120 * mib,
                    150 * mib,
                    3 * mib,
                    6 * mib,
                    vec![200],
                ),
                sample("p:201", false, 0.0, 0, 0, 0, 0, vec![]),
            ],
        );

        let snap_total = engine.snapshot("headless", CompareViewMode::Total, true, None);
        let ui_total = frame_payload_from_snapshot(&snap_total);
        assert!(ui_total.show_total);
        assert_eq!(ui_total.summary_label, "总和 A+B");
        // 实时总和：10% + 50% = 60.0%；累计网络：11 MiB + (6 MiB + 退出前 3 MiB) = 20 MiB
        assert_eq!(ui_total.summary_values[0], "60.0%");
        assert_eq!(
            ui_total.summary_values[4],
            fmt_total(snap_total.total.as_ref().unwrap().current.net_total)
        );
        assert_eq!(
            snap_total.total.as_ref().unwrap().current.net_total,
            20 * mib
        );
        // 错峰总和均值 70.0%，同时峰值 80.0%（< 60% + 50% = 110%）
        assert_eq!(ui_total.summary_stats[0], ("70.0%".into(), "80.0%".into()));
        assert!(ui_total.dedup_hint.contains("去重 1 项"));
        assert!(ui_total.cpu_chart_title.contains("总和与分组"));

        let snap_diff = engine.snapshot("headless", CompareViewMode::Diff, true, None);
        let ui_diff = frame_payload_from_snapshot(&snap_diff);
        assert!(!ui_diff.show_total);
        assert_eq!(ui_diff.summary_label, "差值 A−B");
        assert_eq!(ui_diff.summary_values[0], "-40.0%");
        // 差值均值 (+40 + -40)/2 = 0 (持平)，最大绝对差 +40.0%
        assert_eq!(ui_diff.summary_stats[0], ("持平".into(), "+40.0%".into()));
    }

    // C21 & C12: 走势图在差值/总和模式都能产出图像，且总和模式画出分组淡线 + 粗紫合线
    #[test]
    fn c21_c12_charts_render_diff_and_total_modes() {
        let mut engine = CompareEngine::with_window(60);
        engine.set_groups(vec![
            CompareGroup::new("A", vec![target_app("g:a", "A")]),
            CompareGroup::new("B", vec![target_app("g:b", "B")]),
            CompareGroup::new("C", vec![target_app("g:c", "C")]),
        ]);
        engine.push(
            0,
            &[
                sample("g:a", true, 30.0, 100, 100, 10, 10, vec![1]),
                sample("g:b", true, 20.0, 200, 200, 20, 20, vec![2]),
                sample("g:c", true, 10.0, 50, 50, 5, 5, vec![3]),
            ],
        );
        engine.push(
            1_000,
            &[
                sample("g:a", true, 15.0, 100, 100, 10, 20, vec![1]),
                sample("g:b", true, 40.0, 200, 200, 20, 40, vec![2]),
                sample("g:c", true, 5.0, 50, 50, 5, 10, vec![3]),
            ],
        );

        let diff_series = build_chart_series(&engine, CompareViewMode::Diff, 1_000, |p| p.cpu_pct);
        assert_eq!(diff_series.len(), 3);
        let total_series =
            build_chart_series(&engine, CompareViewMode::Total, 1_000, |p| p.cpu_pct);
        assert_eq!(total_series.len(), 4);
        assert_eq!(total_series.last().unwrap().key, "__total__");
        assert_eq!(total_series.last().unwrap().color, TOTAL_LINE_COLOR);

        let mut cache = CachedChart::default();
        let img1 = cache.render(total_series.clone(), 60, 1, false).unwrap();
        let img2 = cache.render(total_series, 60, 1, false).unwrap();
        assert_eq!(img1.as_bytes().as_ptr(), img2.as_bytes().as_ptr());
        let img3 = cache.render(diff_series, 60, 1, false).unwrap();
        assert_ne!(img1.as_bytes().as_ptr(), img3.as_bytes().as_ptr());
    }

    // C21: 实机 Slint 软件渲染验收（402px 紧凑浮窗：2 组差值/展开、2 组总和、3 组多组纵排）
    #[test]
    fn c21_slint_software_render_compact_window_layouts() {
        use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
        use slint::platform::Platform;

        struct HeadlessSoftwarePlatform {
            window: std::rc::Rc<MinimalSoftwareWindow>,
        }
        impl Platform for HeadlessSoftwarePlatform {
            fn create_window_adapter(
                &self,
            ) -> Result<std::rc::Rc<dyn slint::platform::WindowAdapter>, slint::PlatformError>
            {
                Ok(self.window.clone())
            }
        }

        let sw_window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        sw_window.set_size(slint::PhysicalSize::new(402, 640));
        let _ = slint::platform::set_platform(Box::new(HeadlessSoftwarePlatform {
            window: sw_window.clone(),
        }));

        let ui = crate::CompareWindow::new().expect("CompareWindow 实例化失败");
        let mib = 1024 * 1024;
        let out_dir = std::env::var_os("COMPARE_RENDER_OUT").map(std::path::PathBuf::from);

        let save_png = |name: &str| {
            let mut buf = vec![slint::Rgb8Pixel::default(); 402 * 640];
            sw_window.draw_if_needed(|renderer| {
                renderer.render(&mut buf, 402);
            });
            assert!(buf.iter().any(|p| p.r != 0 || p.g != 0 || p.b != 0));
            if let Some(dir) = &out_dir {
                let _ = std::fs::create_dir_all(dir);
                let path = dir.join(name);
                let file = std::fs::File::create(&path).unwrap();
                let mut enc = png::Encoder::new(std::io::BufWriter::new(file), 402, 640);
                enc.set_color(png::ColorType::Rgb);
                enc.set_depth(png::BitDepth::Eight);
                let mut writer = enc.write_header().unwrap();
                let raw: Vec<u8> = buf.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
                writer.write_image_data(&raw).unwrap();
            }
        };

        // 场景 1 & 2: 2 组多对多（含同组父子去重 + 成员中途退出 + 错峰峰值）
        let mut engine = CompareEngine::with_window(60);
        engine.set_groups(vec![
            CompareGroup::new(
                "A",
                vec![
                    target_app("g:chrome", "Chrome"),
                    target_proc(101, "chrome.exe", "Chrome"),
                    target_app("g:edge", "Edge"),
                ],
            ),
            CompareGroup::new(
                "B",
                vec![
                    target_app("g:code", "VS Code"),
                    target_proc(201, "node.exe", "Node"),
                ],
            ),
        ]);
        for i in 0..20u64 {
            let t = i * 1_000;
            let a_cpu = if i < 10 { 20.0 + (i as f32) * 4.0 } else { 35.0 - ((i - 10) as f32) * 2.0 };
            let b_cpu = if i < 12 { 15.0 + (i as f32) * 3.0 } else { 52.0 - ((i - 12) as f32) * 3.0 };
            let node_alive = i < 14;
            engine.push(
                t,
                &[
                    sample("g:chrome", true, a_cpu * 0.7, 2100 * mib, 2600 * mib, 8 * mib, (100 + i * 8) * mib, vec![100, 101]),
                    sample("p:101", true, 5.0, 300 * mib, 350 * mib, 1 * mib, 20 * mib, vec![101]),
                    sample("g:edge", true, a_cpu * 0.3, 1200 * mib, 1500 * mib, 4 * mib, (60 + i * 4) * mib, vec![102]),
                    sample("g:code", true, b_cpu * 0.8, 1600 * mib, 2100 * mib, 2 * mib, (40 + i * 2) * mib, vec![200]),
                    sample("p:201", node_alive, if node_alive { b_cpu * 0.2 } else { 0.0 }, 400 * mib, 520 * mib, 1 * mib, (10 + i) * mib, if node_alive { vec![201] } else { vec![] }),
                ],
            );
        }

        let mut charts = [CachedChart::default(), CachedChart::default()];
        let snap_diff = engine.snapshot("window", CompareViewMode::Diff, true, None);
        let frame_diff = Frame {
            epoch: 1,
            table: frame_payload_from_snapshot(&snap_diff),
            cpu_chart: charts[0].render(build_chart_series(&engine, CompareViewMode::Diff, 19_000, |p| p.cpu_pct), 60, 1, false),
            mem_chart: charts[1].render(build_chart_series(&engine, CompareViewMode::Diff, 19_000, |p| p.commit as f64), 60, 1, true),
        };
        ui.set_members_expanded(true);
        apply_frame(&ui, frame_diff);
        save_png("compare_2g_diff_expanded.png");

        let snap_total = engine.snapshot("window", CompareViewMode::Total, true, None);
        let frame_total = Frame {
            epoch: 2,
            table: frame_payload_from_snapshot(&snap_total),
            cpu_chart: charts[0].render(build_chart_series(&engine, CompareViewMode::Total, 19_000, |p| p.cpu_pct), 60, 1, false),
            mem_chart: charts[1].render(build_chart_series(&engine, CompareViewMode::Total, 19_000, |p| p.commit as f64), 60, 1, true),
        };
        ui.set_members_expanded(false);
        apply_frame(&ui, frame_total);
        save_png("compare_2g_total.png");

        // 场景 3: 3 组（A、B、C）多组紧凑纵排 + 总和模式
        let mut engine3 = CompareEngine::with_window(60);
        engine3.set_groups(vec![
            CompareGroup::new("A", vec![target_app("g:chrome", "Chrome"), target_app("g:edge", "Edge")]),
            CompareGroup::new("B", vec![target_app("g:code", "VS Code")]),
            CompareGroup::new("C", vec![target_app("g:docker", "Docker"), target_proc(301, "wsl.exe", "WSL")]),
        ]);
        for i in 0..15u64 {
            let t = i * 1_000;
            engine3.push(
                t,
                &[
                    sample("g:chrome", true, 24.0 + (i % 5) as f32 * 3.0, 2200 * mib, 2800 * mib, 6 * mib, 800 * mib, vec![100]),
                    sample("g:edge", true, 8.0, 900 * mib, 1100 * mib, 2 * mib, 200 * mib, vec![102]),
                    sample("g:code", true, 18.0 + ((14 - i) % 4) as f32 * 4.0, 1800 * mib, 2300 * mib, 1 * mib, 320 * mib, vec![200]),
                    sample("g:docker", true, 12.0, 1100 * mib, 1400 * mib, 512 * 1024, 90 * mib, vec![300]),
                    sample("p:301", true, 6.0, 600 * mib, 800 * mib, 256 * 1024, 40 * mib, vec![301]),
                ],
            );
        }
        let snap3 = engine3.snapshot("window", CompareViewMode::Total, true, None);
        let frame3 = Frame {
            epoch: 3,
            table: frame_payload_from_snapshot(&snap3),
            cpu_chart: charts[0].render(build_chart_series(&engine3, CompareViewMode::Total, 14_000, |p| p.cpu_pct), 60, 1, false),
            mem_chart: charts[1].render(build_chart_series(&engine3, CompareViewMode::Total, 14_000, |p| p.commit as f64), 60, 1, true),
        };
        apply_frame(&ui, frame3);
        save_png("compare_3g_total.png");
    }
}
