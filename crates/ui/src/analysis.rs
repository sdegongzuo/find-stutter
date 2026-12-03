//! 卡顿分析窗口（PRD M1 / M2）。
//!
//! 复用 `ProcessListWindow` 的模式：独立置顶 slint 窗口 + 首次创建复用
//!（`Arc<Mutex<Option<Arc<AnalysisWindow>>>>`，见 `lib.rs`）。
//!
//! 与进程详情页的区别：本窗口是**只读分析**（打开/刷新时查询一次 stutter.db），
//! 不常驻采样线程、不 1Hz 轮询。窗口关闭（`ui.hide()`）不影响悬浮窗常驻监控。
//!
//! ## 渲染职责拆分
//!
//! 数据库查询和位图绘制由后台线程执行。界面线程回填仍与当前请求匹配的数据。

use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use slint::{Brush, Color, ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use find_stutter_core::{DetectionConfig, Sample, StutterEvent};

use crate::analytics::{
    self, parse_event_sort_column, EventRow, EventSnapshot, EventSort, ResourceView, TimeRange,
    TrendBucket,
};

/// 窗口初始尺寸（逻辑像素，与 `overlay.slint` 的 `Analysis` 声明同源）。
///
/// 只在「显示之前推算落点」时用：那一刻窗口还没创建，拿不到它自己的尺寸，
/// 只能拿声明值换算。改 .slint 里的 width/height 必须同步改这里，否则居中
/// 会算偏（贴边时露出一截）。
const ANALYSIS_LOGICAL_W: f32 = 880.0;
const ANALYSIS_LOGICAL_H: f32 = 720.0;

/// 卡顿分析窗口句柄。
pub struct AnalysisWindow {
    ui: crate::Analysis,
    refresh: Arc<AnalysisRefresh>,
    current_range: Arc<Mutex<TimeRange>>,
    advanced: Arc<Mutex<bool>>,
    bucket: Arc<Mutex<TrendBucket>>,
    auto_refresh_timer: Arc<Mutex<Timer>>,
    auto_interval: Arc<Mutex<Option<u64>>>,
}

impl AnalysisWindow {
    /// 按历史事件的可执行文件名称查看当前实例。
    pub fn on_open_current_process(&self, callback: impl Fn(String) + 'static) {
        self.ui.on_open_current_process(move |name| callback(name.to_string()));
    }

    /// 创建并显示卡顿分析窗口（首次调用；之后复用 `refresh()`）。
    pub fn show() -> anyhow::Result<Self> {
        let config = find_stutter_core::Config::load("config.toml").unwrap_or_else(|e| {
            log::warn!("analysis: config load failed ({}), using defaults", e);
            find_stutter_core::Config::default()
        });
        let db_path = PathBuf::from(config.storage.db_path);

        let ui = crate::Analysis::new()?;
        let range_index: Arc<Mutex<i32>> = Arc::new(Mutex::new(0));
        let advanced: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
        let custom_range: Arc<Mutex<Option<(String, String)>>> = Arc::new(Mutex::new(None));
        let current_range: Arc<Mutex<TimeRange>> = Arc::new(Mutex::new(TimeRange::Today));
        let bucket: Arc<Mutex<TrendBucket>> = Arc::new(Mutex::new(TrendBucket::Hour));
        let auto_refresh_timer: Arc<Mutex<Timer>> = Arc::new(Mutex::new(Timer::default()));
        // F7：自动刷新间隔（None=关闭，默认 30 秒）
        let auto_interval: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(Some(30)));
        let refresh = Arc::new(AnalysisRefresh::new(db_path.clone()));
        // F-RC10/12：当前钻取卡事件的资源快照（供 what-if 重算）
        let wi_sample: Arc<Mutex<Option<Sample>>> = Arc::new(Mutex::new(None));
        // F-RC15/16：当前钻取卡事件（id + 完整事件，供「保存结论 / 回溯结论」回调使用）
        let rc_current: Arc<Mutex<Option<(i64, StutterEvent)>>> = Arc::new(Mutex::new(None));
        // F-RC15：当前钻取卡「基线偏离」文本（保存结论时写入 baseline_delta）
        let rc_deviation_holder: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

        // 皮肤注入：让 Analysis 主框架跟随 skin.toml（与 Overlay/ProcessList 一致）
        apply_skin(&ui);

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

        // 关闭按钮 → 隐藏窗口（保留实例，下次打开复用）
        let weak_close = ui.as_weak();
        // F7：窗口关闭时停掉自动刷新定时器，避免隐藏期间仍后台轮询
        let timer_for_close = auto_refresh_timer.clone();
        ui.on_close_requested(move || {
            timer_for_close.lock().unwrap().stop();
            if let Some(ui) = weak_close.upgrade() {
                let _ = ui.hide();
            }
        });

        // 基础模式停掉自动刷新并清除钻取，高级模式恢复所选刷新节奏。
        let advanced_for_toggle = advanced.clone();
        let range_for_toggle = current_range.clone();
        let bucket_for_toggle = bucket.clone();
        let timer_for_toggle = auto_refresh_timer.clone();
        let interval_for_toggle = auto_interval.clone();
        let refresh_for_toggle = refresh.clone();
        let weak_toggle = ui.as_weak();
        ui.on_toggle_mode_changed(move |on| {
            *advanced_for_toggle.lock().unwrap() = on;
            let interval = *interval_for_toggle.lock().unwrap();
            timer_for_toggle.lock().unwrap().stop();
            if let Some(ui) = weak_toggle.upgrade() {
                if !on {
                    ui.set_period_filter(SharedString::default());
                    ui.set_drill_name(SharedString::default());
                }
                if let Some(secs) = interval.filter(|_| on) {
                    start_auto_refresh(
                        &ui,
                        &timer_for_toggle,
                        &refresh_for_toggle,
                        &range_for_toggle,
                        &bucket_for_toggle,
                        secs,
                    );
                }
                refresh_for_toggle.all(
                    &ui,
                    range_for_toggle.lock().unwrap().clone(),
                    on,
                    *bucket_for_toggle.lock().unwrap(),
                );
            }
        });

        let range_for_cb = range_index.clone();
        let custom_for_cb = custom_range.clone();
        let current_for_cb = current_range.clone();
        let advanced_for_range = advanced.clone();
        let bucket_for_range = bucket.clone();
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
                ui.set_period_filter(SharedString::default());
                refresh_for_range.all(
                    &ui,
                    range,
                    *advanced_for_range.lock().unwrap(),
                    *bucket_for_range.lock().unwrap(),
                );
            }
        });

        let bucket_for_cb = bucket.clone();
        let current_for_bucket = current_range.clone();
        let advanced_for_bucket = advanced.clone();
        let refresh_for_bucket = refresh.clone();
        let weak_bucket = ui.as_weak();
        ui.on_bucket_changed(move |value: SharedString| {
            let bucket = TrendBucket::from(value.as_str());
            *bucket_for_cb.lock().unwrap() = bucket;
            if let Some(ui) = weak_bucket.upgrade() {
                ui.set_period_filter(SharedString::default());
                refresh_for_bucket.all(
                    &ui,
                    current_for_bucket.lock().unwrap().clone(),
                    *advanced_for_bucket.lock().unwrap(),
                    bucket,
                );
            }
        });

        let timer_for_auto = auto_refresh_timer.clone();
        let interval_for_auto = auto_interval.clone();
        let range_for_auto = current_range.clone();
        let bucket_for_auto = bucket.clone();
        let advanced_for_auto = advanced.clone();
        let refresh_for_auto = refresh.clone();
        let weak_auto = ui.as_weak();
        ui.on_auto_refresh_changed(move |value: SharedString| {
            let interval = match value.as_str() {
                "60 秒" => Some(60),
                "5 分钟" => Some(300),
                "30 秒" => Some(30),
                _ => None,
            };
            *interval_for_auto.lock().unwrap() = interval;
            timer_for_auto.lock().unwrap().stop();
            if let (Some(ui), Some(secs)) = (weak_auto.upgrade(), interval) {
                if *advanced_for_auto.lock().unwrap() {
                    start_auto_refresh(
                        &ui,
                        &timer_for_auto,
                        &refresh_for_auto,
                        &range_for_auto,
                        &bucket_for_auto,
                        secs,
                    );
                }
            }
        });

        // F3（高级）：资源图 hover 看最近卡顿事件（按 X 比例定位 event_buckets 中最近事件）
        let weak_hover = ui.as_weak();
        let hover = refresh.hover.clone();
        ui.on_resource_hover(move |ratio: f32| {
            let hover = hover.lock().unwrap();
            let target = (ratio * (hover.bucket_count - 1).max(0) as f32).round() as i64;
            let Some((_, e, snapshot)) = hover
                .events
                .iter()
                .min_by_key(|(bucket, _, _)| (bucket - target).abs())
            else {
                if let Some(ui) = weak_hover.upgrade() {
                    ui.set_resource_hover_info(SharedString::from("无卡顿事件"));
                }
                return;
            };
            let mut info = format!(
                "{} | {} | 触发条件　{} | 关联进程　{}",
                e.time_local, e.severity_cn, e.causes_text, e.culprits_text
            );
            // 追加该次 snapshot 资源全字段（与 hover_events 同序，PRD §4 F3）
            if let Some(snap) = snapshot {
                info.push_str(&format!(
                    " | 采样 CPU {:.1}% 内存 {:.1}% 磁盘读 {} 写 {}",
                    snap.cpu,
                    snap.mem,
                    fmt_bytes(snap.disk_read),
                    fmt_bytes(snap.disk_write)
                ));
                if let Some(g) = snap.gpu {
                    info.push_str(&format!(" GPU {:.1}%", g));
                }
            }
            if let Some(ui) = weak_hover.upgrade() {
                ui.set_resource_hover_info(SharedString::from(info));
            }
        });

        // F3（高级）：点击原始事件表某行 → 加载该次卡顿的 snapshot 资源详情 + 根因钻取卡
        let weak_row = ui.as_weak();
        let te_for_row = refresh.table_events.clone();
        let db_for_row = db_path.clone();
        let current_for_row = current_range.clone();
        let custom_for_row = custom_range.clone();
        let wi_for_row = wi_sample.clone();
        let rc_current_for_row = rc_current.clone();
        let rc_deviation_for_row = rc_deviation_holder.clone();
        let weak_select = ui.as_weak();
        let refresh_select = refresh.clone();
        ui.on_row_clicked(move |idx| {
            let Some(ui) = weak_select.upgrade() else { return };
            let Some(event) = usize::try_from(idx).ok().and_then(|i| {
                refresh_select.table_events.lock().unwrap().get(i).cloned()
            }) else { return };
            ui.set_selected_event_key(event.id.to_string().into());
            let mut names: Vec<SharedString> = Vec::new();
            for name in &event.culprit_names {
                if !name.is_empty() && !names.iter().any(|n| n.as_str().eq_ignore_ascii_case(name)) {
                    names.push(name.as_str().into());
                }
            }
            ui.set_event_process_names(ModelRc::from(Rc::new(VecModel::from(names))));
            ui.set_event_detail(format!("{} · {} · {}\n触发条件　{}",
                event.time_local, event.severity_cn, analytics::format_duration(event.duration_ms),
                if event.causes_text.is_empty() { "未记录" } else { &event.causes_text }).into());
            ui.set_history_sample("正在读取事件快照…".into());
            set_resource_marker(&ui, &refresh_select.hover.lock().unwrap());
            let db = refresh_select.db.clone();
            let weak = ui.as_weak();
            refresh_select.evidence_queue.request(event.id, move |token| {
                let evidence = event_evidence(&db, event.id);
                token.post(weak, move |ui| {
                    if ui.get_selected_event_key().as_str() == event.id.to_string() {
                        ui.set_history_sample(evidence.into());
                    }
                });
            });
        });
        ui.on_open_event_report(move || {
            let Some(ui) = weak_row.upgrade() else { return };
            let selected = ui.get_selected_event_key().parse::<i64>().ok();
            let events = te_for_row.lock().unwrap().clone();
            let Some(e) = events.iter().find(|ev| Some(ev.id) == selected) else { return };
            *wi_for_row.lock().unwrap() = None;
            *rc_current_for_row.lock().unwrap() = None;
            let detail = ui.get_event_detail().to_string();
            // F-RC10/11/13：打开根因钻取卡（纯客户端计算，不改库）
            let mut rc_primary = String::from("未判定");
            let mut rc_confidence = 0.0f32;
            let mut rc_confidence_label = String::from("—");
            let mut rc_chain = String::new();
            let mut rc_deviation = String::from("（无元凶数据）");
            let mut rc_profile = String::from("（无画像数据）");
            // F-RC14/16：软件根因区块（元凶软件 / 事件日志 / 可疑模块 / 调用栈热点 / 结论状态）
            let mut rc_software_root = String::from("（未识别到软件级根因）");
            let mut rc_win_events = String::from("（无事件日志命中）");
            let mut rc_modules = String::from("（无可疑模块）");
            let mut rc_stack_hotspots = String::from("（无调用栈热点）");
            let mut rc_saved_version = String::from("尚未保存结论");
            if let Ok(conn) = analytics::open_readonly(&db_for_row) {
                // 回读完整事件（含结构化 cause_kinds / 基线 / 画像所需全部字段）
                let range = resolve_range(
                    current_for_row.lock().unwrap().clone(),
                    &custom_for_row.lock().unwrap(),
                );
                let all = analytics::load_full_events(&conn, &range)
                    .unwrap_or_default();
                if let Some(ev) = all.iter().find(|ev| ev.id == e.id) {
                    // 主因（F-RC5/11）
                    if let Some(pk) = ev.primary_cause {
                        rc_primary = analytics::cause_kind_label(pk).to_string();
                    }
                    // 置信度（F-RC11）
                    let (conf, label) = analytics::root_cause_confidence(ev);
                    rc_confidence = conf;
                    rc_confidence_label = label.to_string();
                    // 因果链（F-RC9）
                    let chain: Vec<String> = analytics::cause_chain(ev)
                        .iter()
                        .map(|k| analytics::cause_kind_label(*k).to_string())
                        .collect();
                    rc_chain = if chain.is_empty() {
                        "（无 cause）".to_string()
                    } else {
                        chain.join(" → ")
                    };
                    // 基线偏离（F-RC7）
                    let baseline = analytics::process_baseline(&all);
                    let flags = analytics::deviation_flags(ev, &baseline);
                    rc_deviation = if flags.is_empty() {
                        "（无元凶数据）".to_string()
                    } else {
                        flags
                            .iter()
                            .map(|(name, multiple, significant)| {
                                let tag = if *significant { " ⚠显著偏离" } else { "" };
                                format!("{}: 当前/典型 ≈ ×{:.1}{}", name, multiple, tag)
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    };
                    // 画像对比（F-RC13）
                    let profiles = analytics::cluster_profiles(&all);
                    rc_profile = match analytics::match_profile(ev, &profiles) {
                        Some(p) => p,
                        None => "新情况：未匹配已知画像".to_string(),
                    };
                    // 存储 snapshot 供 what-if 重算（F-RC12）
                    *wi_for_row.lock().unwrap() = Some(ev.snapshot.clone());
                    // 存储基线偏离文本（F-RC15 保存结论用）
                    *rc_deviation_for_row.lock().unwrap() = rc_deviation.clone();
                    // 存储当前事件供「保存结论 / 回溯结论」回调（F-RC15/16）
                    *rc_current_for_row.lock().unwrap() = Some((e.id, ev.clone()));
                    // F-RC15：打开钻取卡即自动落库结论（幂等 UPSERT，窄写权连接用完即弃）。
                    // 二次打开由「回溯结论」直接回读；算法版本变更后下次打开自动覆盖旧结论。
                    let auto_report = build_root_cause_report(e.id, ev, rc_confidence, &rc_deviation);
                    if let Ok(writer) = analytics::open_report_writer(&db_for_row) {
                        let _ = analytics::ensure_report_table(&writer)
                            .and_then(|_| analytics::save_root_cause_report(&writer, &auto_report));
                        let _ = writer.close();
                    }
                    // F-RC14/16：软件根因区块（元凶软件 + 事件日志 / 可疑模块 / 调用栈热点）
                    let srd = analytics::load_software_root_cause(&conn, e.id)
                        .unwrap_or_default();
                    // 软件级主因 + 元凶软件卡片（exe_path / 句柄 / GDI/USER / 进程级 IO 速率）
                    let sw_cause = ev.cause_kinds.iter().find(|k| k.is_software());
                    // F-RC14-b：进程级磁盘读写元凶判定——某进程 io_*_bps 显著高于其余
                    // culprit（≥3× 且非零）时标「磁盘狂读写元凶」（PRD §F-RC14-b）
                    let total_io = |c: &find_stutter_core::ProcessBrief| {
                        c.io_read_bps.unwrap_or(0) + c.io_write_bps.unwrap_or(0)
                    };
                    let max_io = ev.culprits.iter().map(total_io).max().unwrap_or(0);
                    let second_io = ev
                        .culprits
                        .iter()
                        .map(total_io)
                        .filter(|v| *v < max_io)
                        .max()
                        .unwrap_or(0);
                    let io_dominant = max_io > 0 && (second_io == 0 || max_io >= second_io * 3);
                    let culprit_desc: Vec<String> = ev
                        .culprits
                        .iter()
                        .map(|c| {
                            let mut parts = vec![format!("{} (PID {})", c.name, c.pid)];
                            if io_dominant && total_io(c) == max_io {
                                parts.insert(0, "⚠️ 磁盘狂读写元凶".to_string());
                            }
                            if let Some(exe) = &c.exe_path {
                                parts.push(format!("路径 {}", exe));
                            }
                            if let Some(h) = c.handle_count {
                                parts.push(format!("句柄 {}", h));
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
                            parts.join("；")
                        })
                        .collect();
                    rc_software_root = match sw_cause {
                        Some(k) => format!(
                            "{}（元凶软件）\n{}",
                            analytics::cause_kind_label(*k),
                            culprit_desc.join("\n")
                        ),
                        None if culprit_desc.is_empty() => "（未识别到软件级根因）".to_string(),
                        None => format!("（未识别到软件级主因）\n{}", culprit_desc.join("\n")),
                    };
                    // 事件日志命中（白名单，最多 4 条）
                    if !srd.win_events.is_empty() {
                        rc_win_events = srd
                            .win_events
                            .iter()
                            .take(4)
                            .map(|we| {
                                let msg: String = we
                                    .message
                                    .chars()
                                    .take(48)
                                    .collect();
                                format!(
                                    "[{}] {} 事件{} [{}] {}",
                                    we.channel, we.provider, we.win_event_id, we.level, msg
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                    }
                    // F-RC16：模块列表全部展示（不过滤），非系统目录模块加 ⚠️ 标记（验收 705）
                    if !srd.modules.is_empty() {
                        rc_modules = srd
                            .modules
                            .iter()
                            .map(|m| {
                                let name = std::path::Path::new(&m.module_path)
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or(&m.module_path);
                                let lower = m.module_path.to_lowercase();
                                let is_system = lower.starts_with("c:\\windows\\system32")
                                    || lower.starts_with("c:\\windows\\syswow64")
                                    || lower.starts_with("c:\\windows\\microsoft.net");
                                let warn = if is_system { "" } else { "⚠️ " };
                                format!("{}{} (0x{:X} B)", warn, name, m.module_size)
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                    }
                    // 调用栈热点（按采样数取前 5）
                    if !srd.stack_samples.is_empty() {
                        rc_stack_hotspots = srd
                            .stack_samples
                            .iter()
                            .take(5)
                            .map(|s| {
                                let name = std::path::Path::new(&s.module)
                                    .file_name()
                                    .and_then(|x| x.to_str())
                                    .unwrap_or(&s.module);
                                format!(
                                    "{}!{} +0x{:X} ×{}",
                                    s.process_name, name, s.rva, s.sample_count
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n");
                    }
                    // 已保存结论（回溯状态）
                    if let Some(rpt) = &srd.report {
                        rc_saved_version =
                            format!("已保存：v{} @ {}", rpt.algorithm_version, rpt.computed_at);
                    }
                }
            }
            if let Some(ui) = weak_row.upgrade() {
                ui.set_report_summary(SharedString::from(detail));
                // 钻取卡内容
                ui.set_rc_primary(SharedString::from(rc_primary));
                ui.set_rc_confidence(rc_confidence);
                ui.set_rc_confidence_label(SharedString::from(rc_confidence_label));
                ui.set_rc_chain(SharedString::from(rc_chain));
                ui.set_rc_deviation(SharedString::from(rc_deviation));
                ui.set_rc_profile(SharedString::from(rc_profile));
                // F-RC14/16：软件根因区块 + 结论状态
                ui.set_rc_software_root(SharedString::from(rc_software_root));
                ui.set_rc_win_events(SharedString::from(rc_win_events));
                ui.set_rc_modules(SharedString::from(rc_modules));
                ui.set_rc_stack_hotspots(SharedString::from(rc_stack_hotspots));
                ui.set_rc_saved_version(SharedString::from(rc_saved_version));
                ui.set_rc_saved_status(SharedString::from(""));
                // what-if 初值 = detector 默认阈值（不改 service）
                let dflt = DetectionConfig::default();
                ui.set_wi_cpu(SharedString::from(dflt.cpu_threshold.to_string()));
                ui.set_wi_mem_pct(SharedString::from(dflt.mem_threshold_percent.to_string()));
                ui.set_wi_disk_busy(SharedString::from(dflt.disk_busy_threshold_percent.to_string()));
                ui.set_wi_result(SharedString::from(""));
                // 前导曲线（事件 ±60s）后台渲染
                let weak_lead = ui.as_weak();
                let db_lead = db_for_row.clone();
                let ts = e.ts_secs;
                let report_id = e.id;
                ui.set_rc_has_leading(false);
                std::thread::Builder::new()
                    .name("rc-leading-chart".into())
                    .spawn(move || {
                        if let Ok(c) = analytics::open_readonly(&db_lead) {
                            if let Ok(data) =
                                analytics::load_resource_samples_window(&c, ts, 60, 780)
                            {
                                super::render_resource_chart(
                                    &data,
                                    780,
                                    150,
                                    &ResourceView::default(),
                                    move |image| {
                                        slint::invoke_from_event_loop(move || {
                                            if let Some(ui) = weak_lead.upgrade() {
                                                if ui.get_selected_event_key().parse::<i64>().ok() != Some(report_id) { return; }
                                                if let Some(buf) = image {
                                                    ui.set_rc_leading_image(slint::Image::from_rgba8(
                                                        buf,
                                                    ));
                                                    ui.set_rc_has_leading(true);
                                                } else {
                                                    ui.set_rc_has_leading(false);
                                                }
                                            }
                                        })
                                        .ok();
                                    },
                                );
                                return;
                            }
                        }
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = weak_lead.upgrade() {
                                if ui.get_selected_event_key().parse::<i64>().ok() != Some(report_id) { return; }
                                ui.set_rc_has_leading(false);
                            }
                        })
                        .ok();
                    })
                    .ok();
                // 显示钻取卡
                ui.set_root_cause_visible(true);
            }
        });

        // F-RC10/12/13：钻取卡「关闭」→ 隐藏模态
        let weak_close_rc = ui.as_weak();
        ui.on_root_cause_closed(move || {
            if let Some(ui) = weak_close_rc.upgrade() {
                ui.set_root_cause_visible(false);
            }
        });
        // F-RC15/16：钻取卡「保存结论」→ GUI 窄写权 UPSERT root_cause_reports（不改 service 数据）
        let rc_current_for_save = rc_current.clone();
        let rc_dev_for_save = rc_deviation_holder.clone();
        let weak_save = ui.as_weak();
        let db_for_save = db_path.clone();
        ui.on_rc_save_report(move || {
            let current = rc_current_for_save.lock().unwrap().clone();
            let deviation_text = rc_dev_for_save.lock().unwrap().clone();
            if let Some(ui) = weak_save.upgrade() {
                let status = match current {
                    None => "请先点选一条事件再保存".to_string(),
                    Some((event_id, ev)) => {
                        // F-RC15：结论以稳定 CauseKind key 落库（build_root_cause_report）
                        let report = build_root_cause_report(
                            event_id,
                            &ev,
                            ui.get_rc_confidence(),
                            &deviation_text,
                        );
                        match analytics::open_report_writer(&db_for_save) {
                            Ok(writer) => {
                                let r = analytics::ensure_report_table(&writer)
                                    .and_then(|_| analytics::save_root_cause_report(&writer, &report));
                                let _ = writer.close();
                                match r {
                                    Ok(()) => {
                                        let label = format!("v{} @ {}", report.algorithm_version, report.computed_at);
                                        ui.set_rc_saved_version(SharedString::from(format!("已保存：{}", label)));
                                        format!("✓ 已保存结论（{}）", label)
                                    }
                                    Err(e) => format!("保存失败：{}", e),
                                }
                            }
                            Err(e) => format!("打开写库连接失败：{}", e),
                        }
                    }
                };
                ui.set_rc_saved_status(SharedString::from(status));
            }
        });

        // F-RC15/16：钻取卡「回溯结论」→ 只读回读该事件已保存结论并覆盖展示
        let rc_current_for_load = rc_current.clone();
        let weak_load = ui.as_weak();
        let db_for_load = db_path.clone();
        ui.on_rc_load_report(move || {
            let current = rc_current_for_load.lock().unwrap().clone();
            if let Some(ui) = weak_load.upgrade() {
                let status = match current {
                    None => "请先点选一条事件再回溯".to_string(),
                    Some((event_id, _)) => {
                        match analytics::open_readonly(&db_for_load) {
                            Ok(reader) => match analytics::load_software_root_cause(&reader, event_id) {
                                Ok(srd) => match srd.report {
                                    Some(rpt) => {
                                        // F-RC15：落库存稳定 key，回溯展示转中文标签
                                        let primary_label = analytics::cause_kind_from_key(&rpt.primary_cause)
                                            .map(analytics::cause_kind_label)
                                            .unwrap_or(rpt.primary_cause.as_str());
                                        let chain_labels: Vec<String> = rpt
                                            .cause_chain
                                            .iter()
                                            .map(|k| {
                                                analytics::cause_kind_from_key(k)
                                                    .map(analytics::cause_kind_label)
                                                    .unwrap_or(k.as_str())
                                                    .to_string()
                                            })
                                            .collect();
                                        ui.set_rc_primary(SharedString::from(primary_label));
                                        ui.set_rc_confidence(rpt.confidence);
                                        ui.set_rc_confidence_label(SharedString::from(format!("{:.0}%", rpt.confidence * 100.0)));
                                        ui.set_rc_chain(SharedString::from(chain_labels.join(" → ")));
                                        if let Some(sw) = rpt
                                            .software_root_cause
                                            .get("software_cause")
                                            .and_then(|v| v.as_str())
                                        {
                                            let sw_label = analytics::cause_kind_from_key(sw)
                                                .map(analytics::cause_kind_label)
                                                .unwrap_or(sw)
                                                .to_string();
                                            ui.set_rc_software_root(SharedString::from(sw_label));
                                        }
                                        ui.set_rc_saved_version(SharedString::from(format!("已保存：v{} @ {}", rpt.algorithm_version, rpt.computed_at)));
                                        format!("✓ 已回溯：v{} @ {}", rpt.algorithm_version, rpt.computed_at)
                                    }
                                    None => "该事件尚无已保存结论".to_string(),
                                },
                                Err(e) => format!("回溯失败：{}", e),
                            },
                            Err(e) => format!("打开只读连接失败：{}", e),
                        }
                    }
                };
                ui.set_rc_saved_status(SharedString::from(status));
            }
        });
        // F-RC12：what-if「用当前阈值重算」→ 用滑块阈值对当前事件 snapshot 调 detect_core
        // （纯客户端模拟，不改 service / config）
        let wi_sample_for_wi = wi_sample.clone();
        let weak_wi = ui.as_weak();
        ui.on_what_if_requested(move || {
            let sample = wi_sample_for_wi.lock().unwrap().clone();
            if let Some(ui) = weak_wi.upgrade() {
                let result = match sample {
                    None => "请先点选一条事件再重算".to_string(),
                    Some(s) => {
                        // 用 what-if 阈值覆盖 detector 默认配置（仅客户端模拟）
                        let mut cfg = DetectionConfig::default();
                        cfg.cpu_threshold = ui
                            .get_wi_cpu()
                            .as_str()
                            .trim()
                            .parse()
                            .unwrap_or(90.0);
                        cfg.mem_threshold_percent = ui
                            .get_wi_mem_pct()
                            .as_str()
                            .trim()
                            .parse()
                            .unwrap_or(90.0);
                        cfg.disk_busy_threshold_percent = ui
                            .get_wi_disk_busy()
                            .as_str()
                            .trim()
                            .parse()
                            .unwrap_or(95.0);
                        let causes = analytics::detect_core(&s, &cfg);
                        if causes.is_empty() {
                            "未触发任何 cause（当前阈值下不卡顿）".to_string()
                        } else {
                            format!("若按此阈值，将触发：{}", causes.join("；"))
                        }
                    }
                };
                ui.set_wi_result(SharedString::from(result));
            }
        });

        // F3：指标显隐与对数轴共用资源图刷新入口。
        let weak_metric = ui.as_weak();
        let refresh_for_metric = refresh.clone();
        let range_for_metric = current_range.clone();
        ui.on_metric_toggled(move |name: SharedString, on: bool| {
            {
                let mut view = refresh_for_metric.resource_view.lock().unwrap();
                match name.as_str() {
                    "cpu" => view.cpu = on,
                    "mem" => view.mem = on,
                    "disk_read" => view.disk_read = on,
                    "disk_write" => view.disk_write = on,
                    "gpu" => view.gpu = on,
                    _ => return,
                }
            }
            if let Some(ui) = weak_metric.upgrade() {
                refresh_for_metric.resource(&ui, range_for_metric.lock().unwrap().clone());
            }
        });

        let weak_log = ui.as_weak();
        let refresh_for_log = refresh.clone();
        let range_for_log = current_range.clone();
        ui.on_log_axis_changed(move |on: bool| {
            refresh_for_log.resource_view.lock().unwrap().log_disk = on;
            if let Some(ui) = weak_log.upgrade() {
                refresh_for_log.resource(&ui, range_for_log.lock().unwrap().clone());
            }
        });

        // F8：导出 CSV（高级模式按钮）→ 写用户可写目录（桌面/CWD），不碰 stutter.db
        let db_for_export = db_path.clone();
        let current_for_export = current_range.clone();
        let custom_for_export = custom_range.clone();
        let range_index_for_export = range_index.clone();
        let weak_export = ui.as_weak();
        ui.on_export_csv_requested(move || {
            let base = TimeRange::from_index(*range_index_for_export.lock().unwrap());
            let range = resolve_range(base, &custom_for_export.lock().unwrap());
            *current_for_export.lock().unwrap() = range.clone();
            match export_current_range(&db_for_export, &range) {
                Ok(path) => {
                    log::info!("卡顿分析：已导出事件 CSV → {}", path);
                    if let Some(ui) = weak_export.upgrade() {
                        ui.set_export_status(SharedString::from(format!("已导出：{}", path)));
                    }
                }
                Err(e) => {
                    log::warn!("卡顿分析：导出 CSV 失败 ({})", e);
                    if let Some(ui) = weak_export.upgrade() {
                        ui.set_export_status(SharedString::from(format!("导出失败：{}", e)));
                    }
                }
            }
        });

        // F5：进程钻取、清除筛选和排序仅刷新事件表。
        let current_for_click = current_range.clone();
        let refresh_for_click = refresh.clone();
        let advanced_for_click = advanced.clone();
        let weak_click = ui.as_weak();
        ui.on_culprit_clicked(move |name: SharedString| {
            if *advanced_for_click.lock().unwrap() {
                if let Some(ui) = weak_click.upgrade() {
                    ui.set_drill_name(name);
                    refresh_for_click.table(&ui, current_for_click.lock().unwrap().clone(), true);
                }
            }
        });

        let weak_period = ui.as_weak();
        let range_period = current_range.clone();
        let refresh_period = refresh.clone();
        ui.on_period_clicked(move |period| {
            if let Some(ui) = weak_period.upgrade() {
                ui.set_period_filter(period);
                if ui.get_advanced_mode() {
                    refresh_period.table(&ui, range_period.lock().unwrap().clone(), true);
                } else {
                    ui.set_advanced_mode(true);
                    ui.invoke_toggle_mode_changed(true);
                }
            }
        });

        let custom_for_apply = custom_range.clone();
        let current_for_apply = current_range.clone();
        let advanced_for_apply = advanced.clone();
        let bucket_for_apply = bucket.clone();
        let refresh_for_apply = refresh.clone();
        let weak_apply = ui.as_weak();
        ui.on_custom_range_applied(move |from: SharedString, to: SharedString| {
            let range = TimeRange::Custom(from.to_string(), to.to_string());
            *custom_for_apply.lock().unwrap() = Some((from.to_string(), to.to_string()));
            *current_for_apply.lock().unwrap() = range.clone();
            if let Some(ui) = weak_apply.upgrade() {
                ui.set_period_filter(SharedString::default());
                refresh_for_apply.all(
                    &ui,
                    range,
                    *advanced_for_apply.lock().unwrap(),
                    *bucket_for_apply.lock().unwrap(),
                );
            }
        });

        let current_for_clear = current_range.clone();
        let refresh_for_clear = refresh.clone();
        let weak_clear = ui.as_weak();
        ui.on_clear_drill_requested(move || {
            if let Some(ui) = weak_clear.upgrade() {
                ui.set_period_filter(SharedString::default());
                ui.set_drill_name(SharedString::default());
                refresh_for_clear.table(&ui, current_for_clear.lock().unwrap().clone(), true);
            }
        });

        let current_for_sort = current_range.clone();
        let refresh_for_sort = refresh.clone();
        let weak_sort = ui.as_weak();
        ui.on_sort_requested(move |col: SharedString| {
            if let Some(ui) = weak_sort.upgrade() {
                let asc = if ui.get_sort_column() == col {
                    !ui.get_sort_ascending()
                } else {
                    !matches!(col.as_str(), "duration" | "severity")
                };
                ui.set_sort_column(col);
                ui.set_sort_ascending(asc);
                refresh_for_sort.table(&ui, current_for_sort.lock().unwrap().clone(), true);
            }
        });

        let weak_refresh = ui.as_weak();
        let current_for_refresh = current_range.clone();
        let advanced_for_refresh = advanced.clone();
        let bucket_for_refresh = bucket.clone();
        let refresh_for_button = refresh.clone();
        ui.on_refresh_requested(move || {
            if let Some(ui) = weak_refresh.upgrade() {
                refresh_for_button.all(
                    &ui,
                    current_for_refresh.lock().unwrap().clone(),
                    *advanced_for_refresh.lock().unwrap(),
                    *bucket_for_refresh.lock().unwrap(),
                );
            }
        });

        // 首帧即终态：显示之前把落点算好（光标所在显示器工作区居中）。
        // 放到 show 之后夹取的话，窗口会先按 winit 默认位置画一帧，
        // 用户看到「先露一截、再跳到完整位置」的闪动。
        // 只设位置不设尺寸——尺寸由 .slint 根组件声明（880×720 逻辑）决定。
        let planned = crate::window::plan_centered_rect(ANALYSIS_LOGICAL_W, ANALYSIS_LOGICAL_H);
        if let Some(rect) = planned {
            ui.window()
                .set_position(slint::PhysicalPosition::new(rect.0, rect.1));
        }
        ui.show()?;
        // 兜底夹取（无条件跑）：`fit_window_to_work` 幂等——窗口已完整落在
        // 工作区内时直接返回 false，不动窗口，成本几乎为零。推算落点若有
        // 一点偏差（多屏 DPI、工作区变化），这里是唯一能自动纠正的地方；
        // 不跑的话窗口会一直露一截在屏幕外，没有人管。
        crate::window::fit_window_to_work(ui.window());
        // 卡顿分析页是普通应用窗口（留在任务栏 / Alt-Tab），且不置顶
        crate::window::ensure_app_window_for(ui.window());
        // 打开即前置（不置顶的窗口在别的 APP 前台时可能被压在后面）
        crate::window::bring_to_front(ui.window());
        // winit 在 show 后重算样式 → 延迟补一次（与 ProcessList 一致）
        let weak_toolwin = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(500), move || {
            if let Some(ui) = weak_toolwin.upgrade() {
                crate::window::ensure_app_window_for(ui.window());
                // 500ms 再兜底夹取一次：show 瞬间 HWND/尺寸常未就绪（fit 空转），
                // 这里补做。窗口已可见时 fit 是纯比较，无操作、无跳动。
                crate::window::fit_window_to_work(ui.window());
            }
        });

        ui.set_kpi_today(SharedString::from("加载中"));
        refresh.all(&ui, TimeRange::Today, false, TrendBucket::Hour);

        Ok(Self {
            ui,
            refresh,
            current_range,
            advanced,
            bucket,
            auto_refresh_timer,
            auto_interval,
        })
    }

    /// 前置已有窗口，并在后台更新当前范围的数据。
    pub fn refresh(&self) {
        let advanced = *self.advanced.lock().unwrap();
        if !self.ui.window().is_visible() {
            let _ = self.ui.show();
            crate::window::ensure_app_window_for(self.ui.window());
            let interval = *self.auto_interval.lock().unwrap();
            if let Some(secs) = interval.filter(|_| advanced) {
                start_auto_refresh(
                    &self.ui,
                    &self.auto_refresh_timer,
                    &self.refresh,
                    &self.current_range,
                    &self.bucket,
                    secs,
                );
            }
        }
        crate::window::bring_to_front(self.ui.window());
        self.refresh.all(
            &self.ui,
            self.current_range.lock().unwrap().clone(),
            advanced,
            *self.bucket.lock().unwrap(),
        );
    }

    /// 底层 Slint 窗口（供 lib.rs 1Hz tick 守护窗口样式）。
    pub fn window(&self) -> &slint::Window {
        self.ui.window()
    }
}

/// F-RC15：从当前事件 + 实时分析结果组装落库结论。
/// primary_cause / cause_chain 存 CauseKind 枚举稳定 key（`{:?}` 即变体名，如 "CpuHigh"），
/// 不存中文显示标签——落库回读不丢类型，跨语言环境可稳定对比（PRD §5.1/R12）。
fn build_root_cause_report(
    event_id: i64,
    ev: &find_stutter_core::StutterEvent,
    confidence: f32,
    deviation_text: &str,
) -> find_stutter_core::RootCauseReport {
    let primary_key = ev
        .primary_cause
        .map(|k| format!("{:?}", k))
        .unwrap_or_else(|| "Unknown".to_string());
    let chain: Vec<String> = analytics::cause_chain(ev)
        .iter()
        .map(|k| format!("{:?}", k))
        .collect();
    let sw_key = ev
        .cause_kinds
        .iter()
        .find(|k| k.is_software())
        .map(|k| format!("{:?}", k));
    let sw = serde_json::json!({
        "software_cause": sw_key,
        "culprits": ev
            .culprits
            .iter()
            .map(|c| c.name.clone())
            .collect::<Vec<_>>(),
    });
    let baseline = serde_json::json!({ "deviation": deviation_text });
    find_stutter_core::RootCauseReport {
        event_id,
        algorithm_version: analytics::ANALYSIS_ALGO_VERSION.to_string(),
        primary_cause: primary_key,
        confidence,
        cause_chain: chain,
        software_root_cause: sw,
        baseline_delta: baseline,
        computed_at: chrono::Utc::now().to_rfc3339(),
    }
}

/// 从 Analysis 组件读取 db 路径（回调闭包内复用实例时用）。
///
/// 查询并刷新一个 Analysis 窗口的内容（KPI + 趋势图 + … + 事件表 + 资源图）。
///
type RefreshJob = Box<dyn FnOnce(RefreshToken) + Send>;

struct RefreshQueue<K> {
    state: Mutex<RefreshState<K>>,
    generation: Arc<AtomicU64>,
    thread_name: &'static str,
}

struct RefreshState<K> {
    key: Option<K>,
    pending: Option<(RefreshJob, RefreshToken)>,
    running: bool,
}

/// 同一类数据同时只执行一个请求。快速操作时，待处理位置始终留给最后一次请求。
impl<K: PartialEq + Send + 'static> RefreshQueue<K> {
    fn new(thread_name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(RefreshState {
                key: None,
                pending: None,
                running: false,
            }),
            generation: Arc::new(AtomicU64::new(0)),
            thread_name,
        })
    }

    fn request(self: &Arc<Self>, key: K, job: impl FnOnce(RefreshToken) + Send + 'static) -> bool {
        let mut state = self.state.lock().unwrap();
        let changed = state.key.as_ref() != Some(&key);
        if !changed && state.running {
            return false;
        }
        state.key = Some(key);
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
                log::warn!("卡顿分析：启动后台刷新失败 ({})", err);
                state.running = false;
                state.pending = None;
            }
        }
        changed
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

    fn invalidate(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.key.take().is_some() {
            self.generation.fetch_add(1, Ordering::Relaxed);
            state.pending = None;
            return true;
        }
        false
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
            if token.is_current() {
                if let Some(ui) = weak.upgrade() {
                    apply(&ui);
                }
            }
        });
    }
}

#[derive(Default)]
struct ResourceHover {
    bucket_count: i64,
    // 桶序号、事件和快照与资源图位图一同提交。
    events: Vec<(i64, EventRow, Option<EventSnapshot>)>,
}

#[derive(Clone, PartialEq, Eq)]
struct TableQuery {
    range: TimeRange,
    drill: Option<String>,
    period: String,
    bucket_index: i32,
    sort: EventSort,
}

struct AnalysisRefresh {
    db: PathBuf,
    overview_queue: Arc<RefreshQueue<(TimeRange, bool, TrendBucket)>>,
    resource_queue: Arc<RefreshQueue<(TimeRange, ResourceView)>>,
    table_queue: Arc<RefreshQueue<TableQuery>>,
    evidence_queue: Arc<RefreshQueue<i64>>,
    resource_view: Mutex<ResourceView>,
    hover: Arc<Mutex<ResourceHover>>,
    table_events: Arc<Mutex<Vec<EventRow>>>,
}

impl AnalysisRefresh {
    fn new(db: PathBuf) -> Self {
        Self {
            db,
            overview_queue: RefreshQueue::new("analysis-overview"),
            resource_queue: RefreshQueue::new("analysis-resource"),
            table_queue: RefreshQueue::new("analysis-events"),
            evidence_queue: RefreshQueue::new("analysis-event-evidence"),
            resource_view: Mutex::new(ResourceView::default()),
            hover: Arc::new(Mutex::new(ResourceHover::default())),
            table_events: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn all(&self, ui: &crate::Analysis, range: TimeRange, advanced: bool, bucket: TrendBucket) {
        let weak = ui.as_weak();
        let db = self.db.clone();
        let overview_range = range.clone();
        let changed = self
            .overview_queue
            .request((range.clone(), advanced, bucket), move |token| {
                load_overview(weak, db, overview_range, advanced, bucket, token)
            });
        if changed {
            ui.set_has_chart(false);
            ui.set_has_cause(false);
            ui.set_has_culprits(false);
            ui.set_culprit_conclusion(SharedString::from("加载中"));
        }

        self.table(ui, range.clone(), advanced);
        self.resource(ui, range);
    }

    fn table(&self, ui: &crate::Analysis, range: TimeRange, advanced: bool) {
        if !advanced {
            if self.table_queue.invalidate() {
                set_event_rows(ui, &self.table_events, Vec::new(), "");
            }
            return;
        }

        let drill = ui.get_drill_name().to_string();
        let query = TableQuery {
            range,
            drill: (!drill.is_empty()).then_some(drill),
            period: ui.get_period_filter().to_string(),
            bucket_index: ui.get_bucket_index(),
            sort: read_event_sort(ui),
        };
        let weak = ui.as_weak();
        let db = self.db.clone();
        let table_events = self.table_events.clone();
        let changed = self.table_queue.request(query.clone(), move |token| {
            let (events, text) = match analytics::open_readonly(&db) {
                Ok(conn) => match analytics::load_events_sorted(&conn, &query.range, &query.sort) {
                    Ok(mut events) => {
                        if let Some(name) = &query.drill {
                            events.retain(|event| event.culprit_names.iter().any(|n| n == name));
                        }
                        if !query.period.is_empty() {
                            events.retain(|event| in_period(&event.time_local, &query.period, query.bucket_index));
                        }
                        let total = events.len();
                        let text = match query.drill {
                            Some(_) => format!("已筛选 {total} 条"),
                            None if !query.period.is_empty() => format!("已筛选 {total} 条"),
                            None => format!("全部 {total} 条（含构建事件）"),
                        };
                        (events, text)
                    }
                    Err(err) => {
                        log::warn!("卡顿分析：事件表查询失败 ({})", err);
                        (Vec::new(), "事件查询失败".into())
                    }
                },
                Err(err) => {
                    log::warn!("卡顿分析：事件表打开数据库失败 ({})", err);
                    (Vec::new(), "无数据".into())
                }
            };
            token.post(weak, move |ui| {
                set_event_rows(ui, &table_events, events, &text)
            });
        });
        if changed {
            set_event_rows(ui, &self.table_events, Vec::new(), "加载中");
        }
    }

    fn resource(&self, ui: &crate::Analysis, range: TimeRange) {
        let view = *self.resource_view.lock().unwrap();
        let weak = ui.as_weak();
        let db = self.db.clone();
        let hover = self.hover.clone();
        let changed = self
            .resource_queue
            .request((range.clone(), view), move |token| {
                let (start, end) = range.bounds();
                let range = TimeRange::Custom(start, end);
                let loaded = analytics::open_readonly(&db).and_then(|mut conn| {
                    // 资源图的卡顿线和悬停事件使用同一个 SQLite 读快照。
                    let read = conn.transaction()?;
                    let data = analytics::load_resource_samples(&read, &range, 860)?;
                    if !token.is_current() {
                        return Ok(None);
                    }
                    let bucket_count =
                        (data.span_secs + data.bucket_secs - 1) / data.bucket_secs + 1;
                    let events = analytics::load_events(&read, &range)
                        .unwrap_or_default()
                        .into_iter()
                        .take_while(|_| token.is_current())
                        .map(|event| {
                            let bucket = ((event.ts_secs - data.base_secs) / data.bucket_secs)
                                .clamp(0, bucket_count - 1);
                            let snapshot = read_event_json(&read, event.id, "SELECT snapshot FROM stutter_events WHERE id = ?1")
                                .and_then(|sample| Some(EventSnapshot {
                                    cpu: sample.get("cpu_usage")?.as_f64()? as f32,
                                    mem: sample.get("mem_usage_percent")?.as_f64()? as f32,
                                    disk_read: sample.get("disk_read_bps")?.as_f64()?,
                                    disk_write: sample.get("disk_write_bps")?.as_f64()?,
                                    gpu: sample.get("gpu_usage").and_then(|v| v.as_f64()).map(|v| v as f32),
                                }));
                            (bucket, event, snapshot)
                        })
                        .collect();
                    Ok(Some((
                        data,
                        ResourceHover {
                            bucket_count,
                            events,
                        },
                    )))
                });
                if !token.is_current() {
                    return;
                }
                match loaded {
                    Ok(Some((data, next_hover))) => {
                        super::render_resource_chart(&data, 860, 220, &view, move |image| {
                            token.post(weak, move |ui| {
                                *hover.lock().unwrap() = if image.is_some() {
                                    next_hover
                                } else {
                                    ResourceHover::default()
                                };
                                set_resource_marker(ui, &hover.lock().unwrap());
                                ui.set_resource_hover_info(SharedString::default());
                                let has_resource = image.is_some();
                                if let Some(buf) = image {
                                    ui.set_resource_image(slint::Image::from_rgba8(buf));
                                }
                                ui.set_has_resource(has_resource);
                            });
                        });
                    }
                    Ok(None) => {}
                    Err(err) => {
                        log::warn!("卡顿分析：资源图查询失败 ({})", err);
                        token.post(weak, move |ui| {
                            *hover.lock().unwrap() = ResourceHover::default();
                            ui.set_resource_hover_info(SharedString::default());
                            ui.set_has_resource(false);
                        });
                    }
                }
            });
        if changed {
            *self.hover.lock().unwrap() = ResourceHover::default();
            ui.set_resource_hover_info(SharedString::default());
            ui.set_has_resource(false);
        }
    }
}

fn load_overview(
    weak: Weak<crate::Analysis>,
    db: PathBuf,
    range: TimeRange,
    advanced: bool,
    bucket: TrendBucket,
    token: RefreshToken,
) {
    let conn = match analytics::open_readonly(&db) {
        Ok(conn) => conn,
        Err(err) => {
            log::warn!("卡顿分析：打开数据库失败 ({})", err);
            token.post(weak, |ui| {
                set_kpi(ui, None, "无数据");
                ui.set_has_culprits(false);
                ui.set_culprit_conclusion(SharedString::from("无数据"));
                ui.set_has_chart(false);
                ui.set_has_cause(false);
            });
            return;
        }
    };
    if let Err(err) = analytics::ensure_indexes(&conn) {
        log::warn!("卡顿分析：检查索引失败 ({}), 大范围查询可能较慢", err);
    }

    let kpi = analytics::load_kpi(&conn, &range).map_err(|err| {
        log::warn!("卡顿分析：KPI 查询失败 ({})", err);
    });
    token.post(weak.clone(), move |ui| set_kpi(ui, kpi.ok(), "—"));

    if !token.is_current() {
        return;
    }
    let top_n = if advanced { 10 } else { 5 };
    let culprits = analytics::load_culprits(&conn, &range, top_n).map_err(|err| {
        log::warn!("卡顿分析：元凶聚合失败 ({})", err);
    });
    let label = range.label().to_string();
    token.post(weak.clone(), move |ui| {
        set_culprits(ui, culprits.ok(), &label)
    });

    if !token.is_current() {
        return;
    }
    let weak_trend = weak.clone();
    let trend_token = token.clone();
    let trend = analytics::load_trend(&conn, &range, bucket).unwrap_or_else(|err| {
        log::warn!("卡顿分析：趋势图查询失败 ({err})");
        Vec::new()
    });
    let periods: Vec<String> = trend.iter().map(|p| p.bucket.clone()).collect();
    let apply_trend = move |image: Option<slint::SharedPixelBuffer<slint::Rgba8Pixel>>| {
        trend_token.post(weak_trend, move |ui| {
            ui.set_trend_buckets(ModelRc::from(Rc::new(VecModel::from(
                periods.into_iter().map(SharedString::from).collect::<Vec<_>>()
            ))));
            let has_chart = image.is_some();
            if let Some(buf) = image {
                ui.set_trend_image(slint::Image::from_rgba8(buf));
            }
            ui.set_has_chart(has_chart);
        });
    };
    super::render_trend_chart(&trend, 860, 300, apply_trend);

    if !token.is_current() {
        return;
    }
    let types = analytics::load_cause_types(&conn, &range).unwrap_or_else(|err| {
        log::warn!("卡顿分析：原因分布查询失败 ({err})");
        Vec::new()
    });
    token.post(weak, move |ui| {
        let rows = types.into_iter().map(|item| crate::CauseBarRow {
            label: item.cause_type.into(),
            count: item.count.to_string().into(),
            fraction: item.percent / 100.0,
        }).collect::<Vec<_>>();
        ui.set_has_cause(!rows.is_empty());
        ui.set_cause_model(ModelRc::from(Rc::new(VecModel::from(rows))));
    });
}

fn in_period(time: &str, period: &str, bucket_index: i32) -> bool {
    match bucket_index {
        2 => time.get(..10) == Some(period),
        1 => {
            let minute = time.get(14..16).and_then(|v| v.parse::<u8>().ok());
            let start = period.get(14..16).and_then(|v| v.parse::<u8>().ok());
            time.get(..13) == period.get(..13)
                && minute.zip(start).is_some_and(|(m, s)| m / 15 * 15 == s)
        }
        _ => time.get(..13).zip(period.get(..13)).is_some_and(|(a, b)| a == b),
    }
}

fn set_kpi(ui: &crate::Analysis, kpi: Option<analytics::KpiSummary>, fallback: &str) {
    if let Some(kpi) = kpi {
        ui.set_kpi_today(SharedString::from(kpi.today_count.to_string()));
        ui.set_kpi_worst(SharedString::from(analytics::format_duration(
            kpi.worst_duration_ms,
        )));
        ui.set_kpi_peak(SharedString::from(kpi.peak_hour));
        ui.set_kpi_top(SharedString::from(kpi.top_culprit));
    } else {
        ui.set_kpi_today(SharedString::from(fallback));
        ui.set_kpi_worst(SharedString::from("—"));
        ui.set_kpi_peak(SharedString::from("—"));
        ui.set_kpi_top(SharedString::from("—"));
    }
}

fn set_culprits(ui: &crate::Analysis, culprits: Option<Vec<analytics::CulpritAgg>>, label: &str) {
    let Some(culprits) = culprits else {
        ui.set_has_culprits(false);
        ui.set_culprit_conclusion(SharedString::from("—"));
        return;
    };
    let max_count = culprits.iter().map(|c| c.count).max().unwrap_or(0).max(1);
    let rows: Vec<_> = culprits
        .iter()
        .map(|c| crate::CulpritRow {
            name: SharedString::from(c.name.clone()),
            count: SharedString::from(format!("{} 次", c.count)),
            duration: SharedString::from(analytics::format_duration(c.total_duration_ms)),
            max_cpu: SharedString::from(format!("{:.1}%", c.max_cpu)),
            max_mem: SharedString::from(format!("{} MB", c.max_mem_mb)),
            bar_fraction: c.count as f32 / max_count as f32,
        })
        .collect();
    let conclusion = if let Some(top) = culprits.first() {
        format!("{}的关联进程记录中，{} 出现 {} 次。", label, top.name, top.count)
    } else {
        format!("{}暂无关联进程记录", label)
    };
    ui.set_culprit_model(ModelRc::from(Rc::new(VecModel::from(rows))));
    ui.set_has_culprits(!culprits.is_empty());
    ui.set_culprit_conclusion(SharedString::from(conclusion));
}

fn set_event_rows(
    ui: &crate::Analysis,
    table_events: &Mutex<Vec<EventRow>>,
    events: Vec<EventRow>,
    text: &str,
) {
    let selected = ui.get_selected_event_key().parse::<i64>().ok();
    if !events.iter().any(|event| Some(event.id) == selected) {
        ui.set_selected_event_key(SharedString::default());
        ui.set_event_detail(SharedString::default());
        ui.set_history_sample(SharedString::default());
        ui.set_event_process_names(ModelRc::default());
        ui.set_resource_marker(-1.0);
    }
    let rows: Vec<_> = events
        .iter()
        .map(|event| crate::EventRow {
            id: event.id as i32,
            key: event.id.to_string().into(),
            time: SharedString::from(event.time_local.clone()),
            duration: SharedString::from(event.duration_ms.to_string()),
            duration_ms: event.duration_ms as i32,
            severity: SharedString::from(event.severity_cn.clone()),
            causes: SharedString::from(event.causes_text.clone()),
            culprits: SharedString::from(event.culprits_text.clone()),
        })
        .collect();
    *table_events.lock().unwrap() = events;
    ui.set_event_model(ModelRc::from(Rc::new(VecModel::from(rows))));
    ui.set_event_count_text(SharedString::from(text));
}

/// 按主键读取事件保存的字段。旧记录缺少的指标保留为未知。
fn event_evidence(db: &std::path::Path, id: i64) -> String {
    let Ok(conn) = analytics::open_readonly(db) else { return "事件快照读取失败".into() };
    let snapshot = read_event_json(&conn, id, "SELECT snapshot FROM stutter_events WHERE id = ?1");
    let culprits = read_event_json(&conn, id, "SELECT culprits FROM stutter_events WHERE id = ?1");
    format_event_evidence(snapshot.as_ref(), culprits.as_ref())
}

fn read_event_json(conn: &rusqlite::Connection, id: i64, sql: &str) -> Option<serde_json::Value> {
    let raw = conn.query_row(sql, [id], |row| row.get::<_, String>(0)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn format_event_evidence(snapshot: Option<&serde_json::Value>, culprits: Option<&serde_json::Value>) -> String {
    let metric = |field: &str| snapshot.and_then(|s| s.get(field)).and_then(|v| v.as_f64());
    let mut metrics = Vec::new();
    for (field, label) in [("cpu_usage", "CPU"), ("mem_usage_percent", "内存"), ("gpu_usage", "GPU")] {
        if let Some(value) = metric(field) { metrics.push(format!("{label} {value:.1}%")); }
    }
    for (field, label) in [("disk_read_bps", "磁盘读"), ("disk_write_bps", "磁盘写")] {
        if let Some(value) = metric(field) { metrics.push(format!("{label} {}/s", fmt_bytes(value))); }
    }
    let handles = culprits.and_then(|c| c.as_array()).into_iter().flatten().filter_map(|p| {
        Some(format!("{}（PID {}）{}", p.get("name")?.as_str()?, p.get("pid")?.as_u64()?,
            p.get("handle_count")?.as_u64()?))
    }).collect::<Vec<_>>();
    format!("当时采样　{}\n内核池及全机句柄　当时未采集\n已记录的进程句柄　{}",
        if metrics.is_empty() { "当时未采集".into() } else { metrics.join("  ") },
        if handles.is_empty() { "当时未采集".into() } else { handles.join("、") })
}

fn set_resource_marker(ui: &crate::Analysis, hover: &ResourceHover) {
    let selected = ui.get_selected_event_key().parse::<i64>().ok();
    let marker = hover.events.iter().find(|(_, e, _)| Some(e.id) == selected)
        .map(|(bucket, _, _)| *bucket as f32 / hover.bucket_count.max(1) as f32);
    ui.set_resource_marker(marker.unwrap_or(-1.0));
}

fn start_auto_refresh(
    ui: &crate::Analysis,
    timer: &Mutex<Timer>,
    refresh: &Arc<AnalysisRefresh>,
    range: &Arc<Mutex<TimeRange>>,
    bucket: &Arc<Mutex<TrendBucket>>,
    secs: u64,
) {
    let weak = ui.as_weak();
    let refresh = refresh.clone();
    let range = range.clone();
    let bucket = bucket.clone();
    timer
        .lock()
        .unwrap()
        .start(TimerMode::Repeated, Duration::from_secs(secs), move || {
            if let Some(ui) = weak.upgrade() {
                if ui.window().is_visible() {
                    refresh.all(
                        &ui,
                        range.lock().unwrap().clone(),
                        true,
                        *bucket.lock().unwrap(),
                    );
                }
            }
        });
}

/// 字节数（B/s）转人类可读短标签（供事件 snapshot 详情的磁盘读/写展示）。
fn fmt_bytes(b: f64) -> String {
    if b >= 1e9 {
        format!("{:.1}G", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1}M", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.1}K", b / 1e3)
    } else {
        format!("{:.0}", b)
    }
}

/// 把下拉索引推导出的 `TimeRange` 与已保存的自定义区间合并：
/// 仅当索引指向「自定义」且自定义区间已设置时，使用自定义区间；否则原样返回。
fn resolve_range(base: TimeRange, custom: &Option<(String, String)>) -> TimeRange {
    match (&base, custom) {
        (TimeRange::Custom(..), Some((from, to))) => {
            TimeRange::Custom(from.clone(), to.clone())
        }
        _ => base,
    }
}

/// 从 Analysis 组件读取当前事件表排序状态（slint 端列头箭头维护的同款来源）。
fn read_event_sort(ui: &crate::Analysis) -> EventSort {
    let col = ui.get_sort_column().to_string();
    EventSort {
        column: parse_event_sort_column(&col),
        asc: ui.get_sort_ascending(),
    }
}

/// F8：把当前时间范围事件导出为 CSV 到用户可写目录（桌面，回退 CWD）。
///
/// 不写 stutter.db 所在目录（PRD §8 / 硬约束）。文件名含范围标签，如
/// `卡顿事件_今日.csv`。返回最终路径（供 UI 提示）。
fn export_current_range(db_path: &PathBuf, range: &TimeRange) -> anyhow::Result<String> {
    // 用户可写目录：优先桌面（Windows USERPROFILE/Desktop），回退当前工作目录
    let dir = std::env::var("USERPROFILE")
        .map(|p| std::path::Path::new(&p).join("Desktop"))
        .ok()
        .filter(|d| d.exists())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let label = match range {
        TimeRange::Today => "今日",
        TimeRange::Last7 => "近7天",
        TimeRange::Last30 => "近30天",
        TimeRange::Custom(..) => "所选时段",
    };
    let filename = format!("卡顿事件_{}.csv", label);
    let path = dir.join(filename);

    let conn = analytics::open_readonly(db_path)?;
    analytics::ensure_indexes(&conn).ok();
    analytics::export_events_csv(&conn, range, &path)?;
    Ok(path.to_string_lossy().to_string())
}

/// 皮肤注入：让 Analysis 主框架跟随 skin.toml（与 Overlay/ProcessList 一致）。
///
/// 仅注入外框背景/边框/圆角与文字色；内部面板沿用固定浅色中性色（与进程详情页
/// 内部区域一致）。深色/浅色切换通过 config.ui.skin 指定的皮肤文件生效。
fn apply_skin(ui: &crate::Analysis) {
    let config = find_stutter_core::Config::load("config.toml").unwrap_or_else(|_| {
        find_stutter_core::Config::default()
    });
    let skin = crate::skin::SkinConfig::load(&config.ui.skin);
    ui.set_skin_bg(Brush::SolidColor(
        parse_color(&skin.background_color).unwrap_or(Color::from_rgb_u8(0xff, 0xff, 0xff)),
    ));
    ui.set_skin_border_color(
        parse_color(&skin.border_color).unwrap_or(Color::from_rgb_u8(0xc0, 0xc0, 0xc0)),
    );
    ui.set_skin_border_radius(skin.border_radius as f32);
    // 文字色：默认深色 #1e1e2e（与 ProcessList 文本色一致）；浅色皮肤下保持可读
    ui.set_skin_text_color(Color::from_rgb_u8(0x1e, 0x1e, 0x2e));
    ui.set_skin_subtext_color(Color::from_rgb_u8(0x60, 0x60, 0x66));
    ui.set_skin_panel_bg(Color::from_rgb_u8(0xfa, 0xfb, 0xfc));
    ui.set_skin_panel_border(Color::from_rgb_u8(0xe2, 0xe4, 0xea));
}

/// 解析 `#RRGGBB` 皮肤色为 slint `Color`（与 overlay.rs 同款逻辑）。
fn parse_color(s: &str) -> Option<Color> {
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
    use super::RefreshQueue;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn selected_period_uses_the_local_bucket_boundaries() {
        let time = "2026-12-03 12:29:59";
        assert!(super::in_period(time, "2026-12-03 12:15", 1));
        assert!(!super::in_period(time, "2026-12-03 12:30", 1));
        assert!(super::in_period(time, "2026-12-03 12:00", 0));
        assert!(!super::in_period(time, "2026-12-02 12:00", 0));
        assert!(super::in_period(time, "2026-12-03", 2));
        assert!(!super::in_period("", "2026-12-03", 2));
    }

    #[test]
    fn historical_evidence_preserves_zero_and_missing_fields() {
        let absent = super::format_event_evidence(None, None);
        assert!(absent.contains("当时采样　当时未采集"));
        assert!(absent.contains("进程句柄　当时未采集"));
        let sample = serde_json::json!({"cpu_usage": 0, "mem_usage_percent": 94.8});
        let processes = serde_json::json!([
            {"name": "a.exe", "pid": 40, "handle_count": 0},
            {"name": "a.exe", "pid": 41, "handle_count": 948000},
            {"name": "other.exe", "pid": 42}
        ]);
        let text = super::format_event_evidence(Some(&sample), Some(&processes));
        assert!(text.contains("CPU 0.0%"));
        assert!(text.contains("内存 94.8%"));
        assert!(text.contains("a.exe（PID 40）0"));
        assert!(text.contains("a.exe（PID 41）948000"));
        assert!(!text.contains("PID 42"));
    }

    #[test]
    fn analysis_refresh_queue_coalesces_replaced_requests() {
        let queue = RefreshQueue::new("analysis-test");
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (applied_tx, applied_rx) = mpsc::channel();
        let first_applied = applied_tx.clone();
        assert!(queue.request(1, move |token| {
            started_tx.send(()).unwrap();
            if release_rx.recv().is_ok() {
                first_applied.send((1, token.is_current())).unwrap();
            }
        }));
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let replaced = applied_tx.clone();
        assert!(queue.request(2, move |token| {
            replaced.send((2, token.is_current())).unwrap();
        }));
        let latest = applied_tx.clone();
        assert!(queue.request(3, move |token| {
            latest.send((3, token.is_current())).unwrap();
        }));
        assert!(!queue.request(3, move |token| {
            applied_tx.send((4, token.is_current())).unwrap();
        }));

        release_tx.send(()).unwrap();
        assert_eq!(
            applied_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (1, false)
        );
        assert_eq!(
            applied_rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            (3, true)
        );
        assert!(matches!(
            applied_rx.recv_timeout(Duration::from_secs(5)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        ));
    }
}
