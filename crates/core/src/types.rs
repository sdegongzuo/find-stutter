use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub timestamp: DateTime<Utc>,

    // C2: 保留原有 JSON 字段名以兼容既有 stutter.db 快照与 Agent 直接读取
    #[serde(rename = "cpu_usage")]
    pub cpu_usage_percent: f32,
    #[serde(rename = "cpu_per_core")]
    pub cpu_per_core_percent: Vec<f32>,
    pub cpu_freq_mhz: Option<f32>,


    pub mem_usage_percent: f32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub mem_available_mb: u64,
    pub swap_usage_percent: f32,


    pub commit_bytes: u64,
    #[serde(rename = "commit_limit")]
    pub commit_limit_bytes: u64,


    pub page_reads_per_sec: f32,


    pub disk_read_bps: u64,
    pub disk_write_bps: u64,


    #[serde(default)]
    pub disk_busy_percent: f32,


    #[serde(default)]
    pub disk_avg_io_ms: f32,


    #[serde(default)]
    pub dpc_percent: f32,


    #[serde(default)]
    pub interrupt_percent: f32,


    #[serde(default)]
    pub context_switches_per_sec: f32,


    pub net_sent_bps: u64,

    pub net_recv_bps: u64,


    #[serde(rename = "net_sent_bytes")]
    pub net_sent_delta_bytes: u64,

    #[serde(rename = "net_recv_bytes")]
    pub net_recv_delta_bytes: u64,
    #[serde(rename = "net_sent_total")]
    pub net_sent_cumulative_bytes: u64,
    #[serde(rename = "net_recv_total")]
    pub net_recv_cumulative_bytes: u64,


    #[serde(rename = "gpu_usage")]
    pub gpu_usage_percent: Option<f32>,


    #[serde(rename = "cpu_temp")]
    pub cpu_temp_celsius: Option<f32>,
    #[serde(rename = "gpu_temp")]
    pub gpu_temp_celsius: Option<f32>,


    pub process_count: usize,
    pub thread_count: usize,

    // C2: 内核池与全机句柄（当时值），与卡顿事件一起落库供 Agent 回看
    #[serde(default)]
    pub kernel_paged_bytes: u64,
    #[serde(default)]
    pub kernel_nonpaged_bytes: u64,
    #[serde(default)]
    pub handle_count: u32,


    #[serde(default)]
    pub top_processes: Vec<ProcessBrief>,
}

impl Default for Sample {
    fn default() -> Self {
        Self {
            timestamp: Utc::now(),
            cpu_usage_percent: 0.0,
            cpu_per_core_percent: Vec::new(),
            cpu_freq_mhz: None,
            mem_usage_percent: 0.0,
            mem_used_mb: 0,
            mem_total_mb: 0,
            mem_available_mb: 0,
            swap_usage_percent: 0.0,
            commit_bytes: 0,
            commit_limit_bytes: 0,
            page_reads_per_sec: 0.0,
            disk_read_bps: 0,
            disk_write_bps: 0,
            disk_busy_percent: 0.0,
            disk_avg_io_ms: 0.0,
            dpc_percent: 0.0,
            interrupt_percent: 0.0,
            context_switches_per_sec: 0.0,
            net_sent_bps: 0,
            net_recv_bps: 0,
            net_sent_delta_bytes: 0,
            net_recv_delta_bytes: 0,
            net_sent_cumulative_bytes: 0,
            net_recv_cumulative_bytes: 0,
            gpu_usage_percent: None,
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            process_count: 0,
            thread_count: 0,
            kernel_paged_bytes: 0,
            kernel_nonpaged_bytes: 0,
            handle_count: 0,
            top_processes: Vec::new(),
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessBrief {
    pub pid: u32,
    pub name: String,

    #[serde(rename = "cpu_usage")]
    pub cpu_usage_percent: f32,

    pub mem_used_mb: u64,


    #[serde(default)]
    pub exe_path: Option<String>,

    #[serde(default)]
    pub handle_count: Option<u32>,

    #[serde(default)]
    pub gdi_objects: Option<u32>,

    #[serde(default)]
    pub user_objects: Option<u32>,

    #[serde(default)]
    pub io_read_bps: Option<u64>,

    #[serde(default)]
    pub io_write_bps: Option<u64>,
}

impl ProcessBrief {


    pub fn merge_top(
        mut all: Vec<ProcessBrief>,
        cpu_take: usize,
        mem_take: usize,
        max: usize,
    ) -> Vec<ProcessBrief> {

        all.sort_by(|a, b| {
            b.cpu_usage_percent
                .partial_cmp(&a.cpu_usage_percent)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let cpu_top: Vec<ProcessBrief> = all.iter().take(cpu_take).cloned().collect();

        all.sort_by(|a, b| b.mem_used_mb.cmp(&a.mem_used_mb));
        let mem_top: Vec<ProcessBrief> = all.into_iter().take(mem_take).collect();


        let mut result: Vec<ProcessBrief> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for p in cpu_top.into_iter().chain(mem_top) {
            if seen.insert(p.pid) {
                result.push(p);
            }
            if result.len() >= max {
                break;
            }
        }
        result
    }
}


const BUILD_TOOL_STEMS: &[&str] = &[
    "link", "rustc", "cargo", "rustup", "cc1", "cc1plus", "cl", "clang", "clang-cl", "lld",
    "lld-link", "ld", "ld.lld", "as", "ml", "ml64", "mc", "mt", "rc", "msbuild", "ninja",
    "cmake", "gcc", "g++", "javac", "gradle", "mvn", "dotnet", "go",
];


pub const BUILD_INDUCED_CAUSE_PREFIX: &str = "本地构建自伤";

impl ProcessBrief {

    fn name_stem(&self) -> String {
        let base = self
            .name
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(self.name.as_str());
        base.to_ascii_lowercase()
            .strip_suffix(".exe")
            .map(str::to_string)
            .unwrap_or_else(|| base.to_ascii_lowercase())
    }


    pub fn is_build_tool(&self) -> bool {
        BUILD_TOOL_STEMS.contains(&self.name_stem().as_str())
    }


    pub fn is_build_significant(&self) -> bool {
        self.cpu_usage_percent >= 100.0 || self.mem_used_mb >= 300
    }
}


pub fn build_induced_tools(culprits: &[ProcessBrief]) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = Vec::new();
    for p in culprits {
        if !p.is_build_tool() || !p.is_build_significant() {
            continue;
        }
        if let Some(entry) = out.iter_mut().find(|(n, _)| n.eq_ignore_ascii_case(&p.name)) {
            entry.1 += 1;
        } else {
            out.push((p.name.clone(), 1));
        }
    }
    out
}


pub fn build_induced_note(tools: &[(String, usize)]) -> String {
    let list = tools
        .iter()
        .map(|(name, count)| {
            if *count > 1 {
                format!("{name} ×{count}")
            } else {
                name.clone()
            }
        })
        .collect::<Vec<_>>()
        .join("、");
    format!("{BUILD_INDUCED_CAUSE_PREFIX}：编译/链接进程 {list} 显著占用资源（不计入卡顿次数）")
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Severity {
    #[default]
    Minor,
    Major,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Minor => write!(f, "minor"),
            Severity::Major => write!(f, "major"),
            Severity::Critical => write!(f, "critical"),
        }
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum CauseKind {
    CpuHigh,

    CpuSpike,
    MemLow,
    DiskBusy,
    DiskSpike,
    GpuHigh,
    ThermalThrottle,
    DpcInterrupt,
    InterruptStorm,
    ContextSwitchStorm,
    NetSpike,
    UiFrozen,
    // C29, C30: 桌面消息泵或内核调度冻结（鼠标动不了/整机无法操作）
    SystemFreeze,


    ProcessHandleLeak,

    HandleHigh,
    GdiObjectLeak,
    DriverTimeout,
    ServiceCrash,
    DiskIoError,
    HardwareError,
}


const PREFIX_TO_KIND: &[(&str, CauseKind)] = &[
    ("CPU usage", CauseKind::CpuHigh),
    ("CPU spike", CauseKind::CpuSpike),
    ("Disk write", CauseKind::DiskSpike),
    ("Disk busy", CauseKind::DiskBusy),
    ("DPC time", CauseKind::DpcInterrupt),
    ("Interrupt time", CauseKind::InterruptStorm),
    ("Context switches", CauseKind::ContextSwitchStorm),
    ("Thermal throttle", CauseKind::ThermalThrottle),
    ("UI frozen", CauseKind::UiFrozen),
    ("System freeze", CauseKind::SystemFreeze),
    ("Network", CauseKind::NetSpike),
    ("Memory usage", CauseKind::MemLow),
    ("Memory available", CauseKind::MemLow),
    ("Available memory", CauseKind::MemLow),
    ("Commit charge", CauseKind::MemLow),
    ("Memory paging", CauseKind::MemLow),
    ("句柄泄漏", CauseKind::ProcessHandleLeak),
    ("句柄数偏高", CauseKind::HandleHigh),
    ("GDI 对象泄漏", CauseKind::GdiObjectLeak),
    ("显卡驱动 TDR 超时", CauseKind::DriverTimeout),
    ("服务崩溃", CauseKind::ServiceCrash),
    ("磁盘 IO 错误", CauseKind::DiskIoError),
    ("硬件错误", CauseKind::HardwareError),
];

impl CauseKind {


    pub fn from_cause(cause: &str) -> Option<CauseKind> {
        for (prefix, kind) in PREFIX_TO_KIND {
            if cause.starts_with(prefix) {
                return Some(*kind);
            }
        }
        None
    }


    pub fn is_software(self) -> bool {
        matches!(
            self,
            CauseKind::ProcessHandleLeak
                | CauseKind::HandleHigh
                | CauseKind::GdiObjectLeak
                | CauseKind::DriverTimeout
                | CauseKind::ServiceCrash
                | CauseKind::DiskIoError
                | CauseKind::HardwareError
        )
    }


    pub fn software_priority(self) -> Option<u8> {
        match self {
            CauseKind::HardwareError => Some(0),
            CauseKind::DriverTimeout => Some(1),
            CauseKind::ServiceCrash => Some(2),
            CauseKind::DiskIoError => Some(3),
            CauseKind::ProcessHandleLeak => Some(4),

            CauseKind::HandleHigh => Some(6),
            CauseKind::GdiObjectLeak => Some(5),
            _ => None,
        }
    }


    pub fn is_pressure(self) -> bool {
        // C29: 未影响操作的纯资源偏高（CPU 突增/高负载、上下文切换、降频等）仅作归因上下文，不得单独误报卡顿
        !matches!(
            self,
            CauseKind::CpuHigh
                | CauseKind::CpuSpike
                | CauseKind::ContextSwitchStorm
                | CauseKind::ThermalThrottle
                | CauseKind::NetSpike
                | CauseKind::DiskSpike
                | CauseKind::GpuHigh
                | CauseKind::HandleHigh
        )
    }

    // C29, C30: 直接代表“操作不了电脑”的冻结/阻塞信号，无需等待多秒资源持续门槛
    pub fn is_direct_freeze(self) -> bool {
        matches!(
            self,
            CauseKind::UiFrozen
                | CauseKind::SystemFreeze
                | CauseKind::DriverTimeout
                | CauseKind::DiskIoError
                | CauseKind::HardwareError
        )
    }
}


pub fn cause_key(cause: &str) -> &str {
    for (prefix, _) in PREFIX_TO_KIND {
        if cause.starts_with(prefix) {
            return prefix;
        }
    }
    cause
}


#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StutterEvent {


    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub duration_ms: u64,
    pub severity: Severity,

    pub causes: Vec<String>,

    pub cause_kinds: Vec<CauseKind>,

    pub primary_cause: Option<CauseKind>,


    pub cause_first_touch: HashMap<CauseKind, i64>,


    pub onset_ts: Option<i64>,
    pub snapshot: Sample,

    pub culprits: Vec<ProcessBrief>,


    #[serde(default)]
    pub build_induced: bool,

    // C2: 卡顿事件窗口内的资源峰值，Agent 与内置根因分析读事件时能看到「当时最坏」而不是结束瞬间
    #[serde(default)]
    pub peaks: Option<EventPeaks>,

    // C2: 事件发生时距本次开机的秒数，用于识别重启后的启动风暴并与日常卡顿区分；旧事件/旧 JSON 没有此字段时为 None
    #[serde(default)]
    pub since_boot_secs: Option<u64>,
}


// C2: 开机后这段时间内的卡顿属于启动风暴期（实测有重启后 58 秒、87 秒的事件混在日常卡顿里）
pub const BOOT_STORM_SECS: u64 = 120;


impl StutterEvent {

    // C2: Agent 与界面据此一眼判断该事件是否落在开机后的启动风暴期
    pub fn in_boot_storm(&self) -> bool {
        self.since_boot_secs.is_some_and(|s| s <= BOOT_STORM_SECS)
    }
}


#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventPeaks {
    #[serde(default)]
    pub max_cpu_percent: f32,
    #[serde(default)]
    pub max_mem_percent: f32,
    #[serde(default)]
    pub min_mem_available_mb: u64,
    #[serde(default)]
    pub max_commit_bytes: u64,
    #[serde(default)]
    pub max_disk_busy_percent: f32,
    #[serde(default)]
    pub max_disk_io_ms: f32,
    #[serde(default)]
    pub max_disk_read_bps: u64,
    #[serde(default)]
    pub max_disk_write_bps: u64,
    #[serde(default)]
    pub max_page_reads_per_sec: f32,
    #[serde(default)]
    pub max_dpc_percent: f32,
    #[serde(default)]
    pub max_interrupt_percent: f32,
    #[serde(default)]
    pub max_context_switches_per_sec: f32,
    #[serde(default)]
    pub max_net_sent_bps: u64,
    #[serde(default)]
    pub max_net_recv_bps: u64,
    #[serde(default)]
    pub max_gpu_usage_percent: Option<f32>,
    #[serde(default)]
    pub sample_count: u32,
}

impl EventPeaks {


    pub fn observe(&mut self, s: &Sample) {
        self.sample_count = self.sample_count.saturating_add(1);
        self.max_cpu_percent = self.max_cpu_percent.max(s.cpu_usage_percent);
        self.max_mem_percent = self.max_mem_percent.max(s.mem_usage_percent);


        if s.mem_available_mb > 0 {
            self.min_mem_available_mb = if self.min_mem_available_mb == 0 {
                s.mem_available_mb
            } else {
                self.min_mem_available_mb.min(s.mem_available_mb)
            };
        }
        self.max_commit_bytes = self.max_commit_bytes.max(s.commit_bytes);
        self.max_disk_busy_percent = self.max_disk_busy_percent.max(s.disk_busy_percent);
        self.max_disk_io_ms = self.max_disk_io_ms.max(s.disk_avg_io_ms);
        self.max_disk_read_bps = self.max_disk_read_bps.max(s.disk_read_bps);
        self.max_disk_write_bps = self.max_disk_write_bps.max(s.disk_write_bps);
        self.max_page_reads_per_sec = self.max_page_reads_per_sec.max(s.page_reads_per_sec);
        self.max_dpc_percent = self.max_dpc_percent.max(s.dpc_percent);
        self.max_interrupt_percent = self.max_interrupt_percent.max(s.interrupt_percent);
        self.max_context_switches_per_sec = self
            .max_context_switches_per_sec
            .max(s.context_switches_per_sec);
        self.max_net_sent_bps = self.max_net_sent_bps.max(s.net_sent_bps);
        self.max_net_recv_bps = self.max_net_recv_bps.max(s.net_recv_bps);
        if let Some(g) = s.gpu_usage_percent {
            self.max_gpu_usage_percent = Some(self.max_gpu_usage_percent.map_or(g, |p| p.max(g)));
        }
    }
}


#[cfg(test)]
mod event_peaks_tests {
    use super::*;

    // C2: 窗口峰值必须给出「窗口内最坏」而不是最后一个采样，Agent 才能据此定位卡顿原因
    #[test]
    fn c2_observe_keeps_window_maxima_and_ignores_unreported_minimum() {
        let mut peaks = EventPeaks::default();
        peaks.observe(&Sample {
            mem_available_mb: 0,
            ..Default::default()
        });
        assert_eq!(peaks.sample_count, 1);
        assert_eq!(peaks.min_mem_available_mb, 0);

        peaks.observe(&Sample {
            cpu_usage_percent: 21.4,
            mem_usage_percent: 62.0,
            mem_available_mb: 6_100,
            commit_bytes: 8_000_000_000,
            disk_busy_percent: 12.0,
            disk_avg_io_ms: 1.5,
            disk_read_bps: 900,
            disk_write_bps: 2_000,
            page_reads_per_sec: 1.0,
            dpc_percent: 2.0,
            interrupt_percent: 3.0,
            context_switches_per_sec: 1_400.0,
            net_sent_bps: 700,
            net_recv_bps: 9_000,
            gpu_usage_percent: Some(11.0),
            ..Default::default()
        });
        peaks.observe(&Sample {
            cpu_usage_percent: 84.0,
            mem_usage_percent: 71.0,
            mem_available_mb: 900,
            commit_bytes: 12_000_000_000,
            disk_busy_percent: 96.0,
            disk_avg_io_ms: 130.0,
            disk_read_bps: 20_000,
            disk_write_bps: 300,
            page_reads_per_sec: 15_769.0,
            dpc_percent: 21.0,
            interrupt_percent: 1.0,
            context_switches_per_sec: 90_000.0,
            net_sent_bps: 400,
            net_recv_bps: 60_000,
            gpu_usage_percent: Some(4.0),
            ..Default::default()
        });

        assert_eq!(peaks.sample_count, 3);
        assert_eq!(peaks.max_cpu_percent, 84.0);
        assert_eq!(peaks.max_mem_percent, 71.0);
        assert_eq!(peaks.min_mem_available_mb, 900);
        assert_eq!(peaks.max_commit_bytes, 12_000_000_000);
        assert_eq!(peaks.max_disk_busy_percent, 96.0);
        assert_eq!(peaks.max_disk_io_ms, 130.0);
        assert_eq!(peaks.max_disk_read_bps, 20_000);
        assert_eq!(peaks.max_disk_write_bps, 2_000);
        assert_eq!(peaks.max_page_reads_per_sec, 15_769.0);
        assert_eq!(peaks.max_dpc_percent, 21.0);
        assert_eq!(peaks.max_interrupt_percent, 3.0);
        assert_eq!(peaks.max_context_switches_per_sec, 90_000.0);
        assert_eq!(peaks.max_net_sent_bps, 700);
        assert_eq!(peaks.max_net_recv_bps, 60_000);
        assert_eq!(peaks.max_gpu_usage_percent, Some(11.0));
    }

    // C2: 旧库旧 JSON 没有 peaks 字段时必须仍能解析成无峰值，而不是解析失败丢事件
    #[test]
    fn c2_event_without_peaks_deserializes_as_none() {
        let mut old = serde_json::to_value(StutterEvent::default()).unwrap();
        old.as_object_mut().unwrap().remove("peaks");
        let event: StutterEvent = serde_json::from_value(old).unwrap();
        assert!(event.peaks.is_none());
    }

    // C2: 开机后 120 秒内（含 120）算启动风暴期，超过或旧事件无记录（None）都不算
    #[test]
    fn c2_in_boot_storm_checks_since_boot_threshold() {
        let at = |secs: Option<u64>| StutterEvent {
            since_boot_secs: secs,
            ..Default::default()
        };
        assert!(at(Some(0)).in_boot_storm());
        assert!(at(Some(58)).in_boot_storm());
        assert!(at(Some(87)).in_boot_storm());
        assert!(at(Some(BOOT_STORM_SECS)).in_boot_storm());
        assert!(!at(Some(BOOT_STORM_SECS + 1)).in_boot_storm());
        assert!(!at(None).in_boot_storm());
    }

    // C2: 旧 JSON 没有 since_boot_secs 字段时按 None 解析，不丢事件
    #[test]
    fn c2_event_without_since_boot_deserializes_as_none() {
        let mut old = serde_json::to_value(StutterEvent::default()).unwrap();
        old.as_object_mut().unwrap().remove("since_boot_secs");
        let event: StutterEvent = serde_json::from_value(old).unwrap();
        assert_eq!(event.since_boot_secs, None);
        assert!(!event.in_boot_storm());
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionConfig {
    pub cpu_threshold: f32,


    #[serde(default = "default_cpu_hysteresis")]
    pub cpu_hysteresis: f32,
    pub mem_threshold_percent: f32,
    pub mem_threshold_mb: u64,


    #[serde(default = "default_paging_min_available_mb")]
    pub paging_min_available_mb: u64,


    #[serde(default = "default_paging_mem_critical_percent")]
    pub paging_mem_critical_percent: f32,


    #[serde(default = "default_event_cooldown_secs")]
    pub event_cooldown_secs: u32,


    pub page_reads_threshold: f32,
    pub disk_rate_spike_ratio: f32,
    pub spike_ratio: f32,


    #[serde(default = "default_spike_min_bps")]
    pub spike_min_bps: u64,


    #[serde(default = "default_spike_min_cpu_percent")]
    pub spike_min_cpu_percent: f32,
    pub sustained_seconds: u32,


    #[serde(default = "default_mem_hysteresis_percent")]
    pub mem_hysteresis_percent: f32,


    #[serde(default = "default_mem_available_exit_ratio")]
    pub mem_available_exit_ratio: f32,


    #[serde(default = "default_mem_chronic_seconds")]
    pub mem_chronic_seconds: u32,


    #[serde(default = "default_hysteresis_hold_max_secs")]
    pub hysteresis_hold_max_secs: u32,


    #[serde(default = "default_max_tick_gap_secs")]
    pub max_tick_gap_secs: u32,


    #[serde(default = "default_win_event_backtrack_secs")]
    pub win_event_backtrack_secs: u32,


    #[serde(default = "default_disk_busy_threshold_percent")]
    pub disk_busy_threshold_percent: f32,


    #[serde(default = "default_disk_io_threshold_ms")]
    pub disk_io_threshold_ms: f32,


    #[serde(default = "default_disk_busy_confirm_io_ms")]
    pub disk_busy_confirm_io_ms: f32,

    #[serde(default = "default_dpc_threshold_percent")]
    pub dpc_threshold_percent: f32,

    #[serde(default = "default_interrupt_threshold_percent")]
    pub interrupt_threshold_percent: f32,


    #[serde(default = "default_context_switch_threshold_per_core")]
    pub context_switch_threshold_per_core: f32,


    #[serde(default = "default_context_switch_min_cpu_percent")]
    pub context_switch_min_cpu_percent: f32,


    #[serde(default = "default_sys_signal_hysteresis_ratio")]
    pub sys_signal_hysteresis_ratio: f32,


    #[serde(default = "default_ui_freeze_timeout_ms")]
    pub ui_freeze_timeout_ms: u32,

    // C29: 前台软件持续无响应达到该时长才确认「点击不了」，过滤打开弹窗等极短停顿
    #[serde(default = "default_ui_freeze_confirm_ms")]
    pub ui_freeze_confirm_ms: u32,

    // C29, C30: 桌面消息泵/交互冻结确认阈值（毫秒，按去休眠中断时间计量）
    #[serde(default = "default_desktop_freeze_threshold_ms")]
    pub desktop_freeze_threshold_ms: u32,

    // C29, C30: 后台服务调度冻结确认阈值（毫秒，按去休眠中断时间计量，远程/无 GUI 时仍能捕获整机卡死）
    #[serde(default = "default_scheduler_freeze_threshold_ms")]
    pub scheduler_freeze_threshold_ms: u32,

    // C29, C30: 真实冻结事件的短去重冷却（秒），避免连续两次真卡死被 60~90 秒长冷却吞掉
    #[serde(default = "default_freeze_event_cooldown_secs")]
    pub freeze_event_cooldown_secs: u32,


    #[serde(default = "default_thermal_threshold_celsius")]
    pub thermal_threshold_celsius: f32,


    #[serde(default = "default_thermal_freq_drop_ratio")]
    pub thermal_freq_drop_ratio: f32,


    #[serde(default = "default_thermal_freq_peak_decay")]
    pub thermal_freq_peak_decay: f32,


    #[serde(default = "default_handle_leak_threshold")]
    pub handle_leak_threshold: u32,


    #[serde(default = "default_handle_leak_growth_threshold")]
    pub handle_leak_growth_threshold: u32,


    #[serde(default = "default_gdi_leak_threshold")]
    pub gdi_leak_threshold: u32,
}

impl Default for DetectionConfig {
    fn default() -> Self {
        Self {
            cpu_threshold: 95.0,
            cpu_hysteresis: 10.0,
            mem_threshold_percent: 96.0,
            mem_threshold_mb: 300,
            paging_min_available_mb: default_paging_min_available_mb(),
            paging_mem_critical_percent: default_paging_mem_critical_percent(),
            event_cooldown_secs: default_event_cooldown_secs(),
            page_reads_threshold: 300.0,
            disk_rate_spike_ratio: 10.0,
            spike_ratio: 3.0,
            spike_min_bps: 2_000_000,
            spike_min_cpu_percent: default_spike_min_cpu_percent(),
            sustained_seconds: 4,
            mem_hysteresis_percent: default_mem_hysteresis_percent(),
            mem_available_exit_ratio: default_mem_available_exit_ratio(),
            mem_chronic_seconds: default_mem_chronic_seconds(),
            hysteresis_hold_max_secs: default_hysteresis_hold_max_secs(),
            max_tick_gap_secs: default_max_tick_gap_secs(),
            win_event_backtrack_secs: default_win_event_backtrack_secs(),
            disk_busy_threshold_percent: 95.0,
            disk_io_threshold_ms: 100.0,
            disk_busy_confirm_io_ms: default_disk_busy_confirm_io_ms(),
            dpc_threshold_percent: 15.0,
            interrupt_threshold_percent: 15.0,
            context_switch_threshold_per_core: 10_000.0,
            context_switch_min_cpu_percent: 85.0,
            sys_signal_hysteresis_ratio: 0.5,
            ui_freeze_timeout_ms: default_ui_freeze_timeout_ms(),
            ui_freeze_confirm_ms: default_ui_freeze_confirm_ms(),
            desktop_freeze_threshold_ms: default_desktop_freeze_threshold_ms(),
            scheduler_freeze_threshold_ms: default_scheduler_freeze_threshold_ms(),
            freeze_event_cooldown_secs: default_freeze_event_cooldown_secs(),
            thermal_threshold_celsius: 85.0,
            thermal_freq_drop_ratio: 0.85,
            thermal_freq_peak_decay: default_thermal_freq_peak_decay(),
            handle_leak_threshold: default_handle_leak_threshold(),
            handle_leak_growth_threshold: default_handle_leak_growth_threshold(),
            gdi_leak_threshold: default_gdi_leak_threshold(),
        }
    }
}

impl DetectionConfig {


    pub fn paging_has_pressure_evidence(&self, sample: &Sample) -> bool {
        sample.mem_available_mb < self.paging_min_available_mb
            || sample.mem_usage_percent >= self.paging_mem_critical_percent
    }


    pub fn disk_busy_saturated(&self, sample: &Sample) -> bool {
        sample.disk_avg_io_ms > self.disk_io_threshold_ms
            || (sample.disk_busy_percent > self.disk_busy_threshold_percent
                && sample.disk_avg_io_ms > self.disk_busy_confirm_io_ms)
    }


    pub fn ctx_switch_has_pressure_evidence(&self, sample: &Sample) -> bool {
        sample.cpu_usage_percent > self.context_switch_min_cpu_percent
            || sample.dpc_percent > self.dpc_threshold_percent
            || sample.interrupt_percent > self.interrupt_threshold_percent
    }
}


pub fn logical_core_count(sample: &Sample) -> u32 {
    let n = sample.cpu_per_core_percent.len() as u32;
    if n > 0 {
        n
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(1)
            .max(1)
    }
}

fn default_cpu_hysteresis() -> f32 {
    10.0
}

fn default_spike_min_bps() -> u64 {
    2_000_000
}


fn default_spike_min_cpu_percent() -> f32 {
    50.0
}
fn default_mem_hysteresis_percent() -> f32 {
    5.0
}
fn default_mem_available_exit_ratio() -> f32 {
    1.2
}
fn default_mem_chronic_seconds() -> u32 {
    60
}
fn default_hysteresis_hold_max_secs() -> u32 {
    15
}
fn default_max_tick_gap_secs() -> u32 {
    15
}
fn default_win_event_backtrack_secs() -> u32 {
    10
}
fn default_thermal_freq_peak_decay() -> f32 {
    0.995
}

fn default_paging_min_available_mb() -> u64 {
    2048
}
fn default_paging_mem_critical_percent() -> f32 {
    92.0
}
fn default_event_cooldown_secs() -> u32 {
    60
}


fn default_disk_busy_threshold_percent() -> f32 {
    95.0
}
fn default_disk_io_threshold_ms() -> f32 {
    100.0
}
fn default_disk_busy_confirm_io_ms() -> f32 {
    40.0
}
fn default_dpc_threshold_percent() -> f32 {
    15.0
}
fn default_interrupt_threshold_percent() -> f32 {
    15.0
}
fn default_context_switch_threshold_per_core() -> f32 {
    10_000.0
}
fn default_context_switch_min_cpu_percent() -> f32 {
    85.0
}
fn default_sys_signal_hysteresis_ratio() -> f32 {
    0.5
}
fn default_ui_freeze_timeout_ms() -> u32 {
    500
}
fn default_ui_freeze_confirm_ms() -> u32 {
    800
}
fn default_desktop_freeze_threshold_ms() -> u32 {
    500
}
fn default_scheduler_freeze_threshold_ms() -> u32 {
    800
}
fn default_freeze_event_cooldown_secs() -> u32 {
    8
}


fn default_thermal_threshold_celsius() -> f32 {
    85.0
}
fn default_thermal_freq_drop_ratio() -> f32 {
    0.85
}


fn default_handle_leak_threshold() -> u32 {
    10_000
}

fn default_handle_leak_growth_threshold() -> u32 {
    2_000
}
fn default_gdi_leak_threshold() -> u32 {
    10_000
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceTrackConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_resource_retain_secs")]
    pub retain_secs: u64,
    #[serde(default = "default_resource_post_secs")]
    pub post_secs: u64,
    #[serde(default = "default_system_handle_growth")]
    pub system_handle_growth: u32,
    #[serde(default = "default_window_5s")]
    pub system_handle_window_ms: u64,
    #[serde(default = "default_process_handle_growth")]
    pub process_handle_growth: u32,
    #[serde(default = "default_window_5s")]
    pub process_handle_window_ms: u64,
    #[serde(default = "default_process_handle_high")]
    pub process_handle_high: u32,
    #[serde(default = "default_commit_growth_bytes")]
    pub process_commit_growth_bytes: u64,
    #[serde(default = "default_window_10s")]
    pub process_commit_window_ms: u64,
    #[serde(default = "default_avail_drop_bytes")]
    pub system_avail_drop_bytes: u64,
    #[serde(default = "default_window_10s")]
    pub system_avail_window_ms: u64,
    #[serde(default = "default_thread_growth")]
    pub process_thread_growth: u32,
    #[serde(default = "default_window_5s")]
    pub process_thread_window_ms: u64,
    #[serde(default = "default_system_handle_drop")]
    pub system_handle_drop: u32,
    #[serde(default = "default_window_5s")]
    pub system_handle_drop_window_ms: u64,
    #[serde(default = "default_process_handle_growth")]
    pub app_handle_growth: u32,
    #[serde(default = "default_commit_growth_bytes")]
    pub app_commit_growth_bytes: u64,
    #[serde(default = "default_sustained_windows")]
    pub sustained_windows: u32,
    #[serde(default = "default_window_10s")]
    pub sustained_window_ms: u64,
    #[serde(default = "default_recovery_ratio")]
    pub recovery_ratio: f32,
    #[serde(default = "default_merge_gap_ms")]
    pub merge_gap_ms: u64,
    #[serde(default = "default_max_sample_gap_ms")]
    pub max_sample_gap_ms: u64,
    #[serde(default = "default_max_event_secs")]
    pub max_event_secs: u64,
    #[serde(default = "default_detail_retention_days")]
    pub detail_retention_days: u32,
    #[serde(default = "default_summary_retention_days")]
    pub summary_retention_days: u32,
    #[serde(default = "default_max_series_bytes")]
    pub max_series_bytes: u64,
    #[serde(default = "default_max_queue")]
    pub max_queue: u32,
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
    // C2: 没触发异常时也能回看。分钟块先按时间删，容量不够时再从最旧的分钟删，异常摘要留到最后。
    #[serde(default = "default_minute_retention_hours")]
    pub minute_retention_hours: u32,
    #[serde(default = "default_max_minute_bytes")]
    pub max_minute_bytes: u64,
}

fn default_resource_retain_secs() -> u64 { 120 }
fn default_resource_post_secs() -> u64 { 60 }
fn default_system_handle_growth() -> u32 { 20_000 }
fn default_window_5s() -> u64 { 5_000 }
fn default_process_handle_growth() -> u32 { 5_000 }
fn default_process_handle_high() -> u32 { 20_000 }
fn default_commit_growth_bytes() -> u64 { 512 * 1024 * 1024 }
fn default_window_10s() -> u64 { 10_000 }
fn default_avail_drop_bytes() -> u64 { 1024 * 1024 * 1024 }
fn default_thread_growth() -> u32 { 100 }
fn default_system_handle_drop() -> u32 { 100_000 }
fn default_sustained_windows() -> u32 { 3 }
fn default_recovery_ratio() -> f32 { 0.7 }
fn default_merge_gap_ms() -> u64 { 30_000 }
fn default_max_sample_gap_ms() -> u64 { 5_000 }
fn default_max_event_secs() -> u64 { 600 }
fn default_detail_retention_days() -> u32 { 7 }
fn default_summary_retention_days() -> u32 { 30 }
fn default_max_series_bytes() -> u64 { 64 * 1024 * 1024 }
fn default_max_queue() -> u32 { 8 }
fn default_flush_interval_ms() -> u64 { 120_000 }
fn default_minute_retention_hours() -> u32 { 72 }
fn default_max_minute_bytes() -> u64 { 192 * 1024 * 1024 }

impl Default for ResourceTrackConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retain_secs: default_resource_retain_secs(),
            post_secs: default_resource_post_secs(),
            system_handle_growth: default_system_handle_growth(),
            system_handle_window_ms: default_window_5s(),
            process_handle_growth: default_process_handle_growth(),
            process_handle_window_ms: default_window_5s(),
            process_handle_high: default_process_handle_high(),
            process_commit_growth_bytes: default_commit_growth_bytes(),
            process_commit_window_ms: default_window_10s(),
            system_avail_drop_bytes: default_avail_drop_bytes(),
            system_avail_window_ms: default_window_10s(),
            process_thread_growth: default_thread_growth(),
            process_thread_window_ms: default_window_5s(),
            system_handle_drop: default_system_handle_drop(),
            system_handle_drop_window_ms: default_window_5s(),
            app_handle_growth: default_process_handle_growth(),
            app_commit_growth_bytes: default_commit_growth_bytes(),
            sustained_windows: default_sustained_windows(),
            sustained_window_ms: default_window_10s(),
            recovery_ratio: default_recovery_ratio(),
            merge_gap_ms: default_merge_gap_ms(),
            max_sample_gap_ms: default_max_sample_gap_ms(),
            max_event_secs: default_max_event_secs(),
            detail_retention_days: default_detail_retention_days(),
            summary_retention_days: default_summary_retention_days(),
            max_series_bytes: default_max_series_bytes(),
            max_queue: default_max_queue(),
            flush_interval_ms: default_flush_interval_ms(),
            minute_retention_hours: default_minute_retention_hours(),
            max_minute_bytes: default_max_minute_bytes(),
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamplingConfig {
    pub interval_ms: u64,
    pub slow_interval_factor: u32,
}

impl Default for SamplingConfig {
    fn default() -> Self {
        Self {
            interval_ms: 1000,
            slow_interval_factor: 5,
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub db_path: String,
    pub retention_days: u32,


    #[serde(default = "default_event_retention_days")]
    pub event_retention_days: u32,


    #[serde(default = "default_hot_retention_days")]
    pub hot_retention_days: u32,
}

fn default_event_retention_days() -> u32 {
    7
}

fn default_hot_retention_days() -> u32 {
    1
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_path: "stutter.db".to_string(),
            retention_days: 30,
            event_retention_days: 7,
            hot_retention_days: default_hot_retention_days(),
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    pub skin: String,
    pub always_on_top: bool,
    pub show_upload: bool,
    pub show_download: bool,
    pub show_cpu: bool,
    pub show_memory: bool,
    pub show_gpu: bool,
    pub show_disk: bool,
    pub show_cpu_freq: bool,
    pub show_temperature: bool,
    pub mouse_transparent: bool,
    pub click_through: bool,


    #[serde(default = "default_true")]
    pub auto_start_service: bool,

    #[serde(default)]
    pub taskbar: bool,

    #[serde(default = "default_highlight_pct")]
    pub process_highlight_pct: f32,

    #[serde(default = "default_process_refresh_ms")]
    pub process_refresh_ms: u64,


    #[serde(default)]
    pub software_render: bool,


    #[serde(default = "default_true")]
    pub snap_enabled: bool,

    #[serde(default = "default_snap_threshold")]
    pub snap_threshold: f32,
}

fn default_true() -> bool { true }

fn default_highlight_pct() -> f32 { 30.0 }

fn default_process_refresh_ms() -> u64 { 30_000 }

fn default_snap_threshold() -> f32 { 16.0 }

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            skin: "frost".to_string(),
            always_on_top: true,
            show_upload: true,
            show_download: true,
            show_cpu: true,
            show_memory: true,
            show_gpu: true,
            show_disk: true,
            show_cpu_freq: false,
            show_temperature: false,
            mouse_transparent: false,
            click_through: false,
            auto_start_service: true,
            taskbar: false,
            process_highlight_pct: default_highlight_pct(),
            process_refresh_ms: default_process_refresh_ms(),
            software_render: false,
            snap_enabled: true,
            snap_threshold: default_snap_threshold(),
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationConfig {
    pub stutter_alert: bool,
    pub min_severity: String,
}

impl Default for NotificationConfig {
    fn default() -> Self {
        Self {
            stutter_alert: true,
            min_severity: "major".to_string(),
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub sampling: SamplingConfig,
    pub detection: DetectionConfig,
    pub ui: UiConfig,
    pub storage: StorageConfig,
    pub notifications: NotificationConfig,
    pub logging: LoggingConfig,
    #[serde(default)]
    pub resource_track: ResourceTrackConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            sampling: SamplingConfig::default(),
            detection: DetectionConfig::default(),
            ui: UiConfig::default(),
            storage: StorageConfig::default(),
            notifications: NotificationConfig::default(),
            logging: LoggingConfig::default(),
            resource_track: ResourceTrackConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let exe = std::env::current_exe().ok();
        let cwd = std::env::current_dir().ok();
        Self::load_with(path, exe.as_deref(), cwd.as_deref())
    }

    // C28: 缺少 config.toml 时默认数据库按主程序所在目录解析为绝对路径，避免 GUI、CLI 与服务漂移到不同目录或 System32
    pub fn load_or_default(path: &str) -> Self {
        let exe = std::env::current_exe().ok();
        let cwd = std::env::current_dir().ok();
        Self::load_or_default_with(path, exe.as_deref(), cwd.as_deref())
    }

    // C28: 无 config.toml 时构建以当前主程序目录为锚点的默认配置
    pub fn default_for_current_exe() -> Self {
        let exe = std::env::current_exe().ok();
        let cwd = std::env::current_dir().ok();
        Self::default_for_exe(exe.as_deref(), cwd.as_deref())
    }

    // C28: 把默认 stutter.db 解析到主程序所在目录（不可用时退回 cwd）
    pub fn resolve_default_db_path_for_exe(
        exe_path: Option<&std::path::Path>,
        fallback_cwd: Option<&std::path::Path>,
    ) -> std::path::PathBuf {
        Self::resolve_db_path_for_exe(std::path::Path::new("stutter.db"), exe_path, fallback_cwd)
    }

    // C28: 将相对 db_path 锚定到主程序所在目录（仅当无法获取主程序路径时退回 cwd），绝对路径保持不变
    pub fn resolve_db_path_for_exe(
        db_path: &std::path::Path,
        exe_path: Option<&std::path::Path>,
        fallback_cwd: Option<&std::path::Path>,
    ) -> std::path::PathBuf {
        if db_path.is_absolute() {
            return db_path.to_path_buf();
        }
        if let Some(dir) = exe_path
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty())
        {
            if dir.is_absolute() {
                return dir.join(db_path);
            }
            if let Some(cwd) = fallback_cwd {
                return cwd.join(dir).join(db_path);
            }
            return dir.join(db_path);
        }
        match fallback_cwd {
            Some(cwd) => cwd.join(db_path),
            None => db_path.to_path_buf(),
        }
    }

    // C28: 显式传入 exe/cwd 的加载与回退入口，供服务侧与单元测试复用
    pub fn load_or_default_with(
        path: &str,
        exe_path: Option<&std::path::Path>,
        cwd: Option<&std::path::Path>,
    ) -> Self {
        match Self::load_with(path, exe_path, cwd) {
            Ok(cfg) => cfg,
            Err(e) => {
                log::warn!("config load failed ({}), using exe-anchored defaults", e);
                Self::default_for_exe(exe_path, cwd)
            }
        }
    }

    fn default_for_exe(
        exe_path: Option<&std::path::Path>,
        cwd: Option<&std::path::Path>,
    ) -> Self {
        let mut cfg = Self::default();
        let resolved = Self::resolve_db_path_for_exe(
            std::path::Path::new(&cfg.storage.db_path),
            exe_path,
            cwd,
        );
        cfg.storage.db_path = resolved.to_string_lossy().to_string();
        cfg
    }

    fn load_with(
        path: &str,
        exe_path: Option<&std::path::Path>,
        cwd: Option<&std::path::Path>,
    ) -> anyhow::Result<Self> {
        let direct = {
            let p = std::path::Path::new(path);
            if p.is_absolute() {
                p.to_path_buf()
            } else if let Some(c) = cwd {
                c.join(p)
            } else {
                p.to_path_buf()
            }
        };
        if let Ok(content) = std::fs::read_to_string(&direct) {
            let base = direct
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            return Self::parse_with_base(&content, base, cwd);
        }

        if let Some(dir) = exe_path.and_then(|p| p.parent()) {
            let alt = dir.join(path);
            if let Ok(content) = std::fs::read_to_string(&alt) {
                log::info!("config 加载自 binary 同目录: {}", alt.display());
                return Self::parse_with_base(&content, dir, cwd);
            }

            for ancestor in dir.ancestors().skip(1) {
                let candidate = ancestor.join(path);
                if let Ok(content) = std::fs::read_to_string(&candidate) {
                    log::info!(
                        "config 加载自 binary 上级目录: {}",
                        candidate.display()
                    );
                    return Self::parse_with_base(&content, ancestor, cwd);
                }
            }
        }

        let content = std::fs::read_to_string(&direct)?;
        Self::parse_with_base(
            &content,
            direct
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new(".")),
            cwd,
        )
    }

    fn parse_with_base(
        content: &str,
        base: &std::path::Path,
        cwd: Option<&std::path::Path>,
    ) -> anyhow::Result<Self> {
        let mut config: Config = toml::from_str(content)?;
        let p = std::path::Path::new(&config.storage.db_path);
        if p.is_relative() {
            let base_abs = if base.is_absolute() {
                base.to_path_buf()
            } else {
                cwd.map(|c| c.to_path_buf())
                    .or_else(|| std::env::current_dir().ok())
                    .unwrap_or_else(|| std::path::PathBuf::from("."))
                    .join(base)
            };
            let abs = base_abs.join(p);
            config.storage.db_path = abs.to_string_lossy().to_string();
            log::info!("db_path 解析为绝对路径: {}", config.storage.db_path);
        }
        Ok(config)
    }

    pub fn save(&self, path: &str) -> anyhow::Result<()> {
        let content = toml::to_string_pretty(self)?;
        std::fs::write(path, content)?;
        Ok(())
    }
}

#[cfg(test)]
mod config_path_tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "find_stutter_c28_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // C28: 无 config.toml 时默认 db_path 必须解析为基于 exe 目录的绝对路径，不受当前工作目录影响
    #[test]
    fn c28_missing_config_anchors_default_db_to_exe_dir() {
        let root = temp_test_dir("no_cfg");
        let exe_dir = root.join("portable");
        let other_cwd = root.join("system32_like");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&other_cwd).unwrap();
        let exe = exe_dir.join("find-stutter.exe");

        let cfg = Config::load_or_default_with("config.toml", Some(&exe), Some(&other_cwd));
        let expected = exe_dir.join("stutter.db");
        assert_eq!(std::path::PathBuf::from(&cfg.storage.db_path), expected);
        assert!(std::path::Path::new(&cfg.storage.db_path).is_absolute());

        // 无法获取 exe 路径时才退回 cwd/stutter.db
        let fallback = Config::resolve_default_db_path_for_exe(None, Some(&other_cwd));
        assert_eq!(fallback, other_cwd.join("stutter.db"));

        let _ = std::fs::remove_dir_all(&root);
    }

    // C28: 存在 config.toml 时保持按 config.toml 所在目录解析（含开发期从 exe 上级目录找到仓库 config.toml）
    #[test]
    fn c28_existing_config_resolves_db_relative_to_config_dir() {
        let root = temp_test_dir("with_cfg");
        let exe_dir = root.join("target").join("release");
        let other_cwd = root.join("elsewhere");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&other_cwd).unwrap();

        let mut cfg_file = Config::default();
        cfg_file.storage.db_path = "data/custom.db".to_string();
        cfg_file
            .save(root.join("config.toml").to_str().unwrap())
            .unwrap();

        let exe = exe_dir.join("find-stutter.exe");
        let loaded = Config::load_or_default_with("config.toml", Some(&exe), Some(&other_cwd));
        assert_eq!(
            std::path::PathBuf::from(&loaded.storage.db_path),
            root.join("data/custom.db")
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessModule {

    pub pid: u32,

    pub process_name: String,

    pub module_path: String,

    pub module_size: u64,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsEventRecord {

    pub channel: String,

    pub provider: String,

    pub win_event_id: u32,

    pub level: String,

    pub message: String,

    pub ts: String,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackSample {

    pub pid: u32,

    pub process_name: String,

    pub module: String,

    pub rva: u64,

    pub sample_count: u64,
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootCauseReport {

    pub event_id: i64,

    pub algorithm_version: String,

    pub primary_cause: String,

    pub confidence: f32,

    pub cause_chain: Vec<String>,

    pub software_root_cause: serde_json::Value,

    pub baseline_delta: serde_json::Value,

    pub computed_at: String,
}
