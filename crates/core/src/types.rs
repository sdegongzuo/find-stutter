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
    ("Network", CauseKind::NetSpike),
    ("Memory usage", CauseKind::MemLow),
    ("Memory available", CauseKind::MemLow),
    ("Available memory", CauseKind::MemLow),
    ("Commit charge", CauseKind::MemLow),
    ("Memory paging", CauseKind::MemLow),
    ("句柄泄漏", CauseKind::ProcessHandleLeak),
    ("句柄数偏高", CauseKind::HandleHigh),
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
        !matches!(
            self,
            CauseKind::NetSpike
                | CauseKind::DiskSpike
                | CauseKind::GpuHigh
                | CauseKind::HandleHigh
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
            cpu_threshold: 90.0,
            cpu_hysteresis: 10.0,
            mem_threshold_percent: 90.0,
            mem_threshold_mb: 500,
            paging_min_available_mb: default_paging_min_available_mb(),
            paging_mem_critical_percent: default_paging_mem_critical_percent(),
            event_cooldown_secs: default_event_cooldown_secs(),
            page_reads_threshold: 300.0,
            disk_rate_spike_ratio: 10.0,
            spike_ratio: 3.0,
            spike_min_bps: 2_000_000,
            spike_min_cpu_percent: default_spike_min_cpu_percent(),
            sustained_seconds: 3,
            mem_hysteresis_percent: default_mem_hysteresis_percent(),
            mem_available_exit_ratio: default_mem_available_exit_ratio(),
            mem_chronic_seconds: default_mem_chronic_seconds(),
            hysteresis_hold_max_secs: default_hysteresis_hold_max_secs(),
            max_tick_gap_secs: default_max_tick_gap_secs(),
            win_event_backtrack_secs: default_win_event_backtrack_secs(),
            disk_busy_threshold_percent: 95.0,
            disk_io_threshold_ms: 50.0,
            disk_busy_confirm_io_ms: default_disk_busy_confirm_io_ms(),
            dpc_threshold_percent: 10.0,
            interrupt_threshold_percent: 10.0,
            context_switch_threshold_per_core: 10_000.0,
            context_switch_min_cpu_percent: 80.0,
            sys_signal_hysteresis_ratio: 0.5,
            ui_freeze_timeout_ms: 200,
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
    1024
}
fn default_paging_mem_critical_percent() -> f32 {
    95.0
}
fn default_event_cooldown_secs() -> u32 {
    90
}


fn default_disk_busy_threshold_percent() -> f32 {
    95.0
}
fn default_disk_io_threshold_ms() -> f32 {
    50.0
}
fn default_disk_busy_confirm_io_ms() -> f32 {
    10.0
}
fn default_dpc_threshold_percent() -> f32 {
    10.0
}
fn default_interrupt_threshold_percent() -> f32 {
    10.0
}
fn default_context_switch_threshold_per_core() -> f32 {
    10_000.0
}
fn default_context_switch_min_cpu_percent() -> f32 {
    80.0
}
fn default_sys_signal_hysteresis_ratio() -> f32 {
    0.5
}
fn default_ui_freeze_timeout_ms() -> u32 {
    200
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
    3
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
            skin: "default".to_string(),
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
        }
    }
}

impl Config {


    pub fn load(path: &str) -> anyhow::Result<Self> {

        if let Ok(content) = std::fs::read_to_string(path) {
            let base = std::path::Path::new(path)
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_default();
            return Self::parse_with_base(&content, &base);
        }

        if let Ok(me) = std::env::current_exe() {
            if let Some(dir) = me.parent() {

                let alt = dir.join(path);
                if let Ok(content) = std::fs::read_to_string(&alt) {
                    log::info!("config 加载自 binary 同目录: {}", alt.display());
                    return Self::parse_with_base(&content, dir);
                }

                for ancestor in dir.ancestors().skip(1) {
                    let candidate = ancestor.join(path);
                    if let Ok(content) = std::fs::read_to_string(&candidate) {
                        log::info!(
                            "config 加载自 binary 上级目录: {}",
                            candidate.display()
                        );
                        return Self::parse_with_base(&content, ancestor);
                    }
                }
            }
        }

        let content = std::fs::read_to_string(path)?;
        Self::parse_with_base(
            &content,
            std::path::Path::new(path)
                .parent()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )
    }


    fn parse_with_base(content: &str, base: &std::path::Path) -> anyhow::Result<Self> {
        let mut config: Config = toml::from_str(content)?;
        let p = std::path::Path::new(&config.storage.db_path);
        if p.is_relative() {


            let base_abs = if base.is_absolute() {
                base.to_path_buf()
            } else {
                std::env::current_dir()
                    .unwrap_or_else(|_| std::path::PathBuf::from("."))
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
