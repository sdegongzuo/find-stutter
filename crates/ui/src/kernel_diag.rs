use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::process_list::{ProcessRow, SystemMemSummary};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

// C6: Windows 内核宿主进程（System, PID 4）在多进程日常运行时常驻上万句柄属于正常基线
pub fn is_system_kernel_process(pid: u32, name: &str) -> bool {
    pid == 4 || name.eq_ignore_ascii_case("System")
}

// C6: System (PID 4) 的句柄基线与趋势状态，用于区分正常基线与真实泄漏
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemHandleStatus {
    Normal {
        count: u32,
        ceiling: u32,
    },
    HighSteady {
        count: u32,
        ceiling: u32,
    },
    Growing {
        count: u32,
        delta: u32,
        per_min: u32,
    },
}

impl SystemHandleStatus {
    pub fn is_alert(&self) -> bool {
        !matches!(self, Self::Normal { .. })
    }

    pub fn short_label(&self) -> String {
        match self {
            Self::Normal { .. } => "稳定正常".into(),
            Self::HighSteady { ceiling, .. } => {
                format!("超过系统基线（{}）", format_count_short(*ceiling))
            }
            Self::Growing { per_min, .. } => format!("持续上涨（+{}/分）", per_min),
        }
    }
}

// C6: 记录 System (PID 4) 历史句柄采样，用于识别持续单调上涨的真实泄漏
#[derive(Debug, Clone, Default)]
pub struct SystemHandleTrend {
    samples: Vec<(Instant, u32)>,
}

impl SystemHandleTrend {
    const WINDOW: Duration = Duration::from_secs(30 * 60);
    const MAX_SAMPLES: usize = 120;
    const MIN_GROWTH_SPAN: Duration = Duration::from_secs(120);
    const MIN_GROWTH_DELTA: u32 = 3_000;
    const MIN_GROWTH_PER_MIN: u32 = 500;
    const MIN_HALF_DIFF: f64 = 1_500.0;

    pub fn record(&mut self, at: Instant, handles: u32) {
        if let Some((last_at, last_val)) = self.samples.last_mut() {
            if at.saturating_duration_since(*last_at) < Duration::from_secs(5) {
                *last_at = at;
                *last_val = handles;
                return;
            }
        }
        self.samples.push((at, handles));
        if let Some(cutoff) = at.checked_sub(Self::WINDOW) {
            self.samples.retain(|(t, _)| *t >= cutoff);
        }
        if self.samples.len() > Self::MAX_SAMPLES {
            let drain = self.samples.len() - Self::MAX_SAMPLES;
            self.samples.drain(..drain);
        }
    }

    // C6: 综合动态系统基线与趋势增长率评估 System 句柄是否真正异常
    pub fn assess(
        &self,
        current: u32,
        process_count: usize,
        base_threshold: u32,
    ) -> SystemHandleStatus {
        let ceiling = system_handle_ceiling(process_count, base_threshold);
        if current > base_threshold {
            if let Some((delta, per_min)) = self.detect_growth(current) {
                return SystemHandleStatus::Growing {
                    count: current,
                    delta,
                    per_min,
                };
            }
        }
        if current >= ceiling {
            SystemHandleStatus::HighSteady {
                count: current,
                ceiling,
            }
        } else {
            SystemHandleStatus::Normal {
                count: current,
                ceiling,
            }
        }
    }

    fn detect_growth(&self, current: u32) -> Option<(u32, u32)> {
        if self.samples.len() < 4 {
            return None;
        }
        let (first_t, first_v) = self.samples.first().copied()?;
        let (last_t, _) = self.samples.last().copied()?;
        let span = last_t.saturating_duration_since(first_t);
        if span < Self::MIN_GROWTH_SPAN {
            return None;
        }
        let delta = current.saturating_sub(first_v);
        if delta < Self::MIN_GROWTH_DELTA {
            return None;
        }
        let mins = span.as_secs_f64() / 60.0;
        let per_min = (delta as f64 / mins.max(1.0)).round() as u32;
        if per_min < Self::MIN_GROWTH_PER_MIN {
            return None;
        }
        let half = self.samples.len() / 2;
        let first_avg = self.samples[..half]
            .iter()
            .map(|(_, v)| *v as f64)
            .sum::<f64>()
            / half as f64;
        let second_avg = self.samples[half..]
            .iter()
            .map(|(_, v)| *v as f64)
            .sum::<f64>()
            / (self.samples.len() - half) as f64;
        if second_avg - first_avg < Self::MIN_HALF_DIFF {
            return None;
        }
        Some((delta, per_min))
    }
}

pub fn system_handle_ceiling(process_count: usize, base_threshold: u32) -> u32 {
    base_threshold
        .saturating_mul(3)
        .max(30_000)
        .max((process_count as u32).saturating_mul(45))
}

// C6: 区分普通进程与 System (PID 4) 的句柄告警判定，避免把系统正常基线误报为高句柄
pub fn is_process_handle_high(
    pid: u32,
    name: &str,
    handles: u32,
    base_threshold: u32,
    process_count: usize,
    sys_status: Option<&SystemHandleStatus>,
) -> bool {
    if is_system_kernel_process(pid, name) {
        match sys_status {
            Some(status) => status.is_alert(),
            None => handles >= system_handle_ceiling(process_count, base_threshold),
        }
    } else {
        handles > base_threshold
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionCategory {
    SystemCache = 0,
    CloseApp = 1,
    RestartService = 2,
    ReloadDriver = 3,
    RebootOnly = 4,
}

impl ActionCategory {
    pub fn code(self) -> i32 {
        self as i32
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::SystemCache => "系统常规缓存",
            Self::CloseApp => "可关软件释放",
            Self::RestartService => "可重启服务",
            Self::ReloadDriver => "可重载驱动",
            Self::RebootOnly => "仅重启释放",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PoolTagEntry {
    pub tag: String,
    pub paged_bytes: u64,
    pub nonpaged_bytes: u64,
    pub paged_live_allocs: i64,
    pub nonpaged_live_allocs: i64,
    pub driver_file: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DiagFinding {
    pub title: String,
    pub metric: String,
    pub category: ActionCategory,
    pub action_text: String,
    pub locate_filter: Option<String>,
    pub restart_services: Vec<String>,
    pub restart_label: String,
    pub priority: u64,
}

#[derive(Debug, Clone)]
pub struct OverallVerdict {
    pub level: i32,
    pub headline: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SystemDiagReport {
    pub summary_line: String,
    pub verdict: OverallVerdict,
    pub findings: Vec<DiagFinding>,
    pub handle_breakdown: String,
    pub plain_text: String,
}

pub fn format_count_short(count: u32) -> String {
    if count < 10_000 {
        count.to_string()
    } else {
        format!("{:.1}万", count as f64 / 10_000.0)
    }
}

fn format_allocs_short(allocs: i64) -> String {
    if allocs <= 0 {
        String::new()
    } else if allocs < 10_000 {
        format!("{} 块", allocs)
    } else {
        format!("{:.1}万块", allocs as f64 / 10_000.0)
    }
}

fn format_bytes_mb_or_gb(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MB", (bytes + MIB / 2) / MIB)
    }
}

fn is_safe_restartable_service(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    !matches!(
        low.as_str(),
        "rpcss"
            | "dcomlaunch"
            | "lsm"
            | "samss"
            | "windefend"
            | "bfe"
            | "mpssvc"
            | "eventlog"
            | "schedule"
            | "plugplay"
            | "power"
            | "brokerinfrastructure"
            | "systemeventsbroker"
            | "coremessagingregistrar"
            | "gpsvc"
            | "profsvc"
            | "userprofsvc"
            | "findstutter"
            | "hipsdaemon"
            | "hrwscctrl"
    )
}

struct TagClassification {
    title: String,
    category: ActionCategory,
    action_text: String,
    locate_candidates: &'static [&'static str],
    is_notable_leak_candidate: bool,
}

fn classify_pool_tag(entry: &PoolTagEntry) -> Option<TagClassification> {
    let tag = entry.tag.as_str();
    let driver = entry.driver_file.as_deref().unwrap_or("");
    let driver_lower = driver.to_ascii_lowercase();

    if tag == "cckT" || driver_lower.contains("sysdiag") || driver_lower.starts_with("hr") {
        return Some(TagClassification {
            title: format!(
                "火绒安全核心驱动 ({})",
                if driver.is_empty() { "sysdiag.sys" } else { driver }
            ),
            category: ActionCategory::RebootOnly,
            action_text: "安全过滤驱动常驻内核，无法靠结束进程或单独卸载释放；当前若未明显卡顿可继续使用，若非分页池继续飙升则需重启电脑彻底清零。".into(),
            locate_candidates: &[],
            is_notable_leak_candidate: entry.nonpaged_bytes >= 100 * MIB
                || entry.nonpaged_live_allocs >= 200_000,
        });
    }

    if tag == "MPsc" || driver_lower.contains("wdfilter") {
        return Some(TagClassification {
            title: "Windows Defender 实时防护驱动 (WdFilter.sys)".into(),
            category: ActionCategory::RebootOnly,
            action_text: "系统内置安全过滤驱动不支持单独热卸载；通常随空闲自动回落，若持续占满只能通过重启电脑释放。".into(),
            locate_candidates: &[],
            is_notable_leak_candidate: entry.nonpaged_bytes >= 150 * MIB
                || entry.paged_bytes >= 300 * MIB,
        });
    }

    if tag == "GVM_" || driver_lower.contains("aehd") {
        return Some(TagClassification {
            title: "安卓模拟器/应用宝虚拟化驱动 (aehd.sys)".into(),
            category: ActionCategory::CloseApp,
            action_text: "不用安卓模拟器或应用宝时，关闭对应客户端及 AndrowsSvr 后台即可释放，无需重启电脑。".into(),
            locate_candidates: &["AndrowsSvr", "Tencent.Androws", "qemu", "emulator"],
            is_notable_leak_candidate: false,
        });
    }

    if matches!(tag, "Vi54" | "Vi55" | "DxgK" | "VidM")
        || driver_lower.contains("dxgmms")
        || driver_lower.contains("dxgkrnl")
    {
        return Some(TagClassification {
            title: "显卡图形内存管理 (dxgmms2.sys)".into(),
            category: ActionCategory::ReloadDriver,
            action_text: "多屏与大量浏览器/图形窗口会拉高显存映射池；关闭闲置图形窗口，或按 Win + Ctrl + Shift + B 重载显卡驱动可回收，无需重启电脑。".into(),
            locate_candidates: &[],
            is_notable_leak_candidate: false,
        });
    }

    if tag == "ConT" || driver_lower.contains("condrv") {
        return Some(TagClassification {
            title: "命令行/终端缓冲驱动 (condrv.sys)".into(),
            category: ActionCategory::CloseApp,
            action_text: "关闭不再使用的终端、PowerShell 或后台命令行窗口即可释放，无需重启电脑。".into(),
            locate_candidates: &["WindowsTerminal", "conhost", "pwsh", "powershell", "cmd"],
            is_notable_leak_candidate: false,
        });
    }

    if matches!(
        tag,
        "Ntff"
            | "NtfF"
            | "NtxF"
            | "FMfn"
            | "FMsl"
            | "FIcs"
            | "File"
            | "MmSt"
            | "MmCa"
            | "MmRe"
            | "EtwB"
            | "CM25"
            | "Gpbm"
            | "HalD"
            | "Thre"
            | "Toke"
            | "smNp"
            | "smCB"
    ) {
        let label = match tag {
            "Ntff" | "NtfF" | "NtxF" | "FMfn" | "FMsl" | "FIcs" | "File" => {
                "Windows 文件系统与过滤缓存"
            }
            "MmSt" | "MmCa" | "MmRe" => "Windows 内存映射与文件缓存",
            "EtwB" => "Windows 系统事件追踪缓冲 (ETW)",
            "CM25" => "Windows 注册表缓存",
            "Gpbm" => "桌面图形位图缓存",
            _ => "Windows 内核常规工作区",
        };
        let high_nonpaged = entry.nonpaged_bytes >= 300 * MIB;
        return Some(TagClassification {
            title: format!("{} ({})", label, tag),
            category: if high_nonpaged {
                ActionCategory::RebootOnly
            } else {
                ActionCategory::SystemCache
            },
            action_text: if high_nonpaged {
                "系统底层内核缓冲区占用偏大，属于内核常驻区域；若整体非分页池持续上涨，建议择机重启电脑释放。".into()
            } else {
                "Windows 正常运行时用于加速文件读写与多进程的缓存区，内存紧张时系统会自动回收，无需重启。".into()
            },
            locate_candidates: &[],
            is_notable_leak_candidate: high_nonpaged,
        });
    }

    if entry.nonpaged_bytes >= 60 * MIB || entry.paged_bytes >= 150 * MIB {
        let drv_label = if driver.is_empty() {
            format!("内核驱动标签 {}", tag)
        } else {
            format!("内核驱动 {} ({})", driver, tag)
        };
        let is_third_party = !driver.is_empty()
            && !matches!(
                driver_lower.as_str(),
                "ntfs.sys"
                    | "fltmgr.sys"
                    | "tcpip.sys"
                    | "ndis.sys"
                    | "http.sys"
                    | "wdf01000.sys"
            );
        return Some(TagClassification {
            title: drv_label,
            category: ActionCategory::RebootOnly,
            action_text: if is_third_party {
                "第三方内核驱动占用了较多内核池，若退出对应软件后未明显下降，通常需要重启电脑或更新该驱动才能彻底释放。".into()
            } else {
                "系统内核模块占用较高，若随使用继续上涨，重启电脑可彻底清零。".into()
            },
            locate_candidates: &[],
            is_notable_leak_candidate: entry.nonpaged_bytes >= 120 * MIB,
        });
    }

    None
}

fn find_live_process_name(rows: &[ProcessRow], candidates: &[&str]) -> Option<String> {
    for pat in candidates {
        let pat_low = pat.to_ascii_lowercase();
        if let Some(row) = rows
            .iter()
            .find(|r| r.name.to_ascii_lowercase().contains(&pat_low))
        {
            return Some(row.name.clone());
        }
    }
    None
}

// C7: 将实时内核池标签、System 句柄构成、后台服务与高占用进程综合为可执行归因报告与“关软件/重启服务/重启电脑”明确结论
pub fn build_diagnosis_report(
    summary: Option<SystemMemSummary>,
    pool_tags: &[PoolTagEntry],
    handle_types: &[(String, u32)],
    rows: &[ProcessRow],
    service_keys_by_pid: &HashMap<u32, Vec<String>>,
    sys_status: Option<&SystemHandleStatus>,
    base_handle_threshold: u32,
) -> SystemDiagReport {
    let mut findings: Vec<DiagFinding> = Vec::new();
    let mut seen_titles = HashSet::<String>::new();

    let all_active_services: HashSet<String> = service_keys_by_pid
        .values()
        .flatten()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    // 1. 音频增强与 Windows 音频服务（支持弹窗内一键重启）
    let nahimic = rows
        .iter()
        .find(|r| r.name.to_ascii_lowercase().contains("nahimic"));
    let audiodg = rows.iter().find(|r| {
        r.name.eq_ignore_ascii_case("audiodg.exe") || r.name.eq_ignore_ascii_case("audiodg")
    });
    let nahimic_handles = nahimic.and_then(|r| r.handle_count).unwrap_or(0);
    let audiodg_handles = audiodg.and_then(|r| r.handle_count).unwrap_or(0);
    let audiodg_threads = audiodg.and_then(|r| r.thread_count).unwrap_or(0);
    if nahimic_handles >= 2_000 || audiodg_handles >= 2_000 || audiodg_threads >= 180 {
        let mut parts = Vec::new();
        let mut restart_svcs = Vec::new();
        if let Some(r) = nahimic {
            if let Some(h) = r.handle_count {
                parts.push(format!("{} {} 句柄", r.name, h));
            }
            if let Some(svcs) = service_keys_by_pid.get(&r.pid) {
                for s in svcs {
                    if is_safe_restartable_service(s) && !restart_svcs.contains(s) {
                        restart_svcs.push(s.clone());
                    }
                }
            }
            if restart_svcs.is_empty() && all_active_services.contains("nahimicservice") {
                restart_svcs.push("NahimicService".into());
            }
        }
        if let Some(r) = audiodg {
            if let Some(h) = r.handle_count {
                if audiodg_threads >= 100 {
                    parts.push(format!("audiodg {} 句柄 / {} 线程", h, audiodg_threads));
                } else {
                    parts.push(format!("audiodg {} 句柄", h));
                }
            }
            if !restart_svcs
                .iter()
                .any(|s| s.eq_ignore_ascii_case("Audiosrv"))
            {
                restart_svcs.push("Audiosrv".into());
            }
        }
        let target = nahimic
            .map(|r| r.name.clone())
            .or_else(|| audiodg.map(|r| r.name.clone()));
        let title = "音频增强与系统音频服务 (Nahimic / audiodg)".to_string();
        seen_titles.insert(title.clone());
        findings.push(DiagFinding {
            title,
            metric: parts.join(" · "),
            category: ActionCategory::RestartService,
            action_text: "无需重启电脑：点右侧「一键重启服务」即可释放堆积的音频句柄与线程（声音会短暂中断 1~2 秒后自动恢复）。".into(),
            locate_filter: target,
            restart_services: restart_svcs,
            restart_label: "一键重启服务".into(),
            priority: 950,
        });
    }

    // 2. 扫描高句柄/高线程的普通应用或后台服务
    for r in rows {
        if is_system_kernel_process(r.pid, &r.name) {
            continue;
        }
        let h = r.handle_count.unwrap_or(0);
        let t = r.thread_count.unwrap_or(0);
        let low = r.name.to_ascii_lowercase();
        if low.contains("nahimic") || low == "audiodg" || low == "audiodg.exe" {
            continue;
        }
        let pid_restart_svcs: Vec<String> = service_keys_by_pid
            .get(&r.pid)
            .map(|svcs| {
                svcs.iter()
                    .filter(|s| is_safe_restartable_service(s))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        if low.contains("androws") && h >= 1_500 {
            let title = format!("腾讯应用宝/安卓后台组件 ({})", r.name);
            if seen_titles.insert(title.clone()) {
                let mut svcs = pid_restart_svcs;
                if svcs.is_empty() && all_active_services.contains("androwssvr") {
                    svcs.push("AndrowsSvr".into());
                }
                findings.push(DiagFinding {
                    title,
                    metric: format!("{} 句柄", h),
                    category: ActionCategory::CloseApp,
                    action_text: "无需重启电脑：平时不用安卓应用时点「定位」直接结束任务，或点「一键重启服务」重置后台。".into(),
                    locate_filter: Some(r.name.clone()),
                    restart_services: svcs,
                    restart_label: "一键重启服务".into(),
                    priority: 900,
                });
            }
            continue;
        }
        if h > base_handle_threshold {
            let is_svc = !pid_restart_svcs.is_empty();
            let title = format!("高句柄进程：{} (PID {})", r.name, r.pid);
            if seen_titles.insert(title.clone()) {
                findings.push(DiagFinding {
                    title,
                    metric: format!(
                        "{} 句柄（超过 {}）",
                        format_count_short(h),
                        format_count_short(base_handle_threshold)
                    ),
                    category: if is_svc {
                        ActionCategory::RestartService
                    } else {
                        ActionCategory::CloseApp
                    },
                    action_text: if is_svc {
                        "这是后台服务进程句柄异常偏高，点右侧「一键重启服务」即可释放，无需重启电脑。".into()
                    } else {
                        "这是普通应用进程句柄异常偏高，点右侧「定位」后直接关闭或重启该软件即可释放，无需重启电脑。".into()
                    },
                    locate_filter: Some(r.name.clone()),
                    restart_services: pid_restart_svcs,
                    restart_label: "一键重启服务".into(),
                    priority: 1000 + u64::from(h),
                });
            }
        } else if t >= 300
            && !low.contains("chrome")
            && !low.contains("edge")
            && !low.contains("code")
            && !low.contains("thorium")
        {
            let is_svc = !pid_restart_svcs.is_empty();
            let title = format!("高线程后台进程：{}", r.name);
            if seen_titles.insert(title.clone()) {
                findings.push(DiagFinding {
                    title,
                    metric: format!("{} 线程 · {} 句柄", t, h),
                    category: if is_svc {
                        ActionCategory::RestartService
                    } else {
                        ActionCategory::CloseApp
                    },
                    action_text: if is_svc {
                        "该服务累计了较多线程，点右侧「一键重启服务」即可释放，无需重启电脑。".into()
                    } else {
                        "该进程累计了较多线程，不用时点右侧「定位」关闭或重启它即可释放，无需重启电脑。".into()
                    },
                    locate_filter: Some(r.name.clone()),
                    restart_services: pid_restart_svcs,
                    restart_label: "一键重启服务".into(),
                    priority: 720,
                });
            }
        }
    }

    // 3. 归因内核池 Top 标签
    let mut cache_paged_sum = 0u64;
    let mut cache_nonpaged_sum = 0u64;
    let mut cache_tags: Vec<String> = Vec::new();
    let mut has_reboot_driver_pressure = false;

    for entry in pool_tags {
        let Some(cls) = classify_pool_tag(entry) else {
            continue;
        };
        if cls.category == ActionCategory::SystemCache {
            cache_paged_sum = cache_paged_sum.saturating_add(entry.paged_bytes);
            cache_nonpaged_sum = cache_nonpaged_sum.saturating_add(entry.nonpaged_bytes);
            if cache_tags.len() < 5 {
                cache_tags.push(entry.tag.clone());
            }
            continue;
        }
        if cls.is_notable_leak_candidate {
            has_reboot_driver_pressure = true;
        }
        if !seen_titles.insert(cls.title.clone()) {
            continue;
        }
        let mut mparts = Vec::new();
        if entry.nonpaged_bytes >= 15 * MIB {
            mparts.push(format!(
                "非分页池 {}",
                format_bytes_mb_or_gb(entry.nonpaged_bytes)
            ));
            let alloc_txt = format_allocs_short(entry.nonpaged_live_allocs);
            if !alloc_txt.is_empty() && entry.nonpaged_live_allocs >= 50_000 {
                mparts.push(alloc_txt);
            }
        }
        if entry.paged_bytes >= 15 * MIB {
            mparts.push(format!(
                "分页池 {}",
                format_bytes_mb_or_gb(entry.paged_bytes)
            ));
        }
        if mparts.is_empty() {
            continue;
        }
        let locate = find_live_process_name(rows, cls.locate_candidates);
        let metric_str = mparts.join(" · ");
        if let Some(loc) = locate.as_deref() {
            if let Some(existing) = findings
                .iter_mut()
                .find(|f| f.locate_filter.as_deref().is_some_and(|e| e.eq_ignore_ascii_case(loc)))
            {
                existing.metric = format!("{} · {}", existing.metric, metric_str);
                existing.priority = existing.priority.max(920);
                continue;
            }
        }
        let base_prio = match cls.category {
            ActionCategory::CloseApp => 860,
            ActionCategory::RestartService => 840,
            ActionCategory::ReloadDriver => 800,
            ActionCategory::RebootOnly => 780,
            ActionCategory::SystemCache => 200,
        };
        let bytes_weight = (entry.nonpaged_bytes.saturating_mul(2) + entry.paged_bytes) / MIB;
        findings.push(DiagFinding {
            title: cls.title,
            metric: metric_str,
            category: cls.category,
            action_text: cls.action_text,
            locate_filter: locate,
            restart_services: Vec::new(),
            restart_label: String::new(),
            priority: base_prio + bytes_weight.min(500),
        });
    }

    if cache_paged_sum + cache_nonpaged_sum >= 200 * MIB {
        let mut mparts = Vec::new();
        if cache_paged_sum >= 20 * MIB {
            mparts.push(format!("分页池 {}", format_bytes_mb_or_gb(cache_paged_sum)));
        }
        if cache_nonpaged_sum >= 20 * MIB {
            mparts.push(format!(
                "非分页池 {}",
                format_bytes_mb_or_gb(cache_nonpaged_sum)
            ));
        }
        findings.push(DiagFinding {
            title: format!("Windows 文件与内存常规缓存 ({})", cache_tags.join(" / ")),
            metric: mparts.join(" · "),
            category: ActionCategory::SystemCache,
            action_text: "多进程与长期开机后系统自动保留的缓存区，内存吃紧时会由 Windows 自动回收，不需要特意重启电脑。".into(),
            locate_filter: None,
            restart_services: Vec::new(),
            restart_label: String::new(),
            priority: 150,
        });
    }

    findings.sort_by(|a, b| b.priority.cmp(&a.priority));
    findings.truncate(8);

    // 4. 汇总整体结论（明确回答“能关软件/重启服务，还是只能重启电脑”）
    let pool_level = summary.map_or(0, |s| s.pool_level());
    let nonpaged_bytes = summary.map_or(0, |s| s.nonpaged);
    let sys_alert = sys_status.is_some_and(SystemHandleStatus::is_alert);
    let has_online_action = findings.iter().any(|f| {
        matches!(
            f.category,
            ActionCategory::CloseApp | ActionCategory::RestartService | ActionCategory::ReloadDriver
        )
    });

    let verdict = if pool_level >= 2
        || nonpaged_bytes >= 3 * GIB
        || matches!(sys_status, Some(SystemHandleStatus::Growing { .. }))
    {
        if has_online_action && !has_reboot_driver_pressure && nonpaged_bytes < 3 * GIB {
            OverallVerdict {
                level: 1,
                headline: "建议先关闭/重启下方软件与服务，暂不必立刻重启电脑".into(),
                detail: "发现可在线释放的高占用组件；先处理下方可操作项，若几分钟后内核池或系统句柄仍继续上涨，再保存工作重启电脑。".into(),
            }
        } else {
            OverallVerdict {
                level: 2,
                headline: "建议保存工作后重启电脑彻底释放".into(),
                detail: "内核非分页池或系统句柄已达较高水位且存在无法热卸载的底层驱动占用，仅靠关软件难以彻底清零；重启电脑是最稳妥的解法。".into(),
            }
        }
    } else if pool_level == 1 || sys_alert {
        if has_online_action {
            OverallVerdict {
                level: 1,
                headline: "暂无需重启电脑 —— 可先按下方建议关闭软件或一键重启服务缓解".into(),
                detail: "已定位到可直接在线释放的软件、服务与图形缓存；清理后若使用顺畅则无需重启（若内核池继续涨过 5 GiB 再考虑重启）。".into(),
            }
        } else if has_reboot_driver_pressure {
            OverallVerdict {
                level: 1,
                headline: "当前可继续使用；若内核池继续攀升，需通过重启电脑释放".into(),
                detail: "主要额外占用来自无法单独热卸载的底层安全/系统驱动，暂时不影响使用；等方便时重启电脑即可清零。".into(),
            }
        } else {
            OverallVerdict {
                level: 0,
                headline: "当前无需重启电脑 —— 大部分属于系统正常文件与内存缓存".into(),
                detail: "内核池虽略高但以可自动回收的系统缓存为主，未见明显失控泄漏，正常使用即可。".into(),
            }
        }
    } else {
        OverallVerdict {
            level: 0,
            headline: "目前无需重启电脑 —— 系统内核池与系统句柄均在正常范围".into(),
            detail: "System (PID 4) 当前句柄处于多进程正常基线内；如需进一步瘦身，可参考下方后台项按需处理。".into(),
        }
    };

    let sys_handles = rows
        .iter()
        .find(|r| is_system_kernel_process(r.pid, &r.name))
        .and_then(|r| r.handle_count);
    let summary_line = match (summary, sys_handles) {
        (Some(s), Some(sh)) => {
            let total = s.paged.saturating_add(s.nonpaged);
            let status_txt = sys_status
                .map(SystemHandleStatus::short_label)
                .unwrap_or_else(|| "正常".into());
            format!(
                "内核池 {:.1} GiB（分页 {:.1} / 非分页 {:.1}） · System 句柄 {}（{}）",
                total as f64 / GIB as f64,
                s.paged as f64 / GIB as f64,
                s.nonpaged as f64 / GIB as f64,
                format_count_short(sh),
                status_txt,
            )
        }
        (Some(s), None) => {
            let total = s.paged.saturating_add(s.nonpaged);
            format!(
                "内核池 {:.1} GiB（分页 {:.1} / 非分页 {:.1}）",
                total as f64 / GIB as f64,
                s.paged as f64 / GIB as f64,
                s.nonpaged as f64 / GIB as f64,
            )
        }
        (None, Some(sh)) => format!("System 句柄 {}", format_count_short(sh)),
        (None, None) => "系统内核实时诊断".into(),
    };

    let handle_breakdown = if handle_types.is_empty() {
        String::new()
    } else {
        let top: Vec<String> = handle_types
            .iter()
            .take(6)
            .map(|(k, v)| format!("{} {}", translate_object_type(k), v))
            .collect();
        format!("System (PID 4) 句柄构成：{}", top.join(" · "))
    };

    let mut plain_lines = vec![
        "=== 系统资源诊断与处理建议 ===".to_string(),
        summary_line.clone(),
        format!("结论：{}", verdict.headline),
        verdict.detail.clone(),
        String::new(),
    ];
    for (idx, f) in findings.iter().enumerate() {
        plain_lines.push(format!(
            "{}. [{}] {}（{}）",
            idx + 1,
            f.category.badge(),
            f.title,
            f.metric
        ));
        plain_lines.push(format!("   建议：{}", f.action_text));
    }
    if !handle_breakdown.is_empty() {
        plain_lines.push(String::new());
        plain_lines.push(handle_breakdown.clone());
    }

    SystemDiagReport {
        summary_line,
        verdict,
        findings,
        handle_breakdown,
        plain_text: plain_lines.join("\n"),
    }
}

fn translate_object_type(name: &str) -> &str {
    match name {
        "Process" => "进程",
        "Event" => "事件",
        "WaitCompletionPacket" => "异步等待",
        "IoCompletion" => "I/O 完成",
        "File" => "文件",
        "SymbolicLink" => "符号链接",
        "Key" => "注册表",
        "ALPC Port" => "通信端口",
        "Thread" => "线程",
        "Section" => "内存映射",
        "Token" => "安全令牌",
        "Directory" => "对象目录",
        "TmEn" => "事务",
        _ => name,
    }
}

pub fn collect_live_diagnosis(
    summary: Option<SystemMemSummary>,
    rows: &[ProcessRow],
    sys_status: Option<&SystemHandleStatus>,
    base_handle_threshold: u32,
) -> SystemDiagReport {
    let pool_tags = query_top_pool_tags();
    let handle_types = query_system_handle_types();
    let svc_keys = query_service_keys_by_pid();
    build_diagnosis_report(
        summary,
        &pool_tags,
        &handle_types,
        rows,
        &svc_keys,
        sys_status,
        base_handle_threshold,
    )
}

#[cfg(windows)]
fn query_service_keys_by_pid() -> HashMap<u32, Vec<String>> {
    use windows::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
        SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
    };
    let mut out: HashMap<u32, Vec<String>> = HashMap::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) else {
            return out;
        };
        let mut bytes_needed: u32 = 0;
        let mut returned: u32 = 0;
        let mut resume: u32 = 0;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            None,
            &mut bytes_needed,
            &mut returned,
            Some(&mut resume),
            None,
        );
        if bytes_needed > 0 {
            let mut buf = vec![0u8; bytes_needed as usize];
            let mut returned2 = 0u32;
            let mut resume2 = 0u32;
            if EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(&mut buf),
                &mut bytes_needed,
                &mut returned2,
                Some(&mut resume2),
                None,
            )
            .is_ok()
            {
                let base = buf.as_ptr() as usize;
                let item_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
                for i in 0..returned2 as usize {
                    let item = &*((base + i * item_size) as *const ENUM_SERVICE_STATUS_PROCESSW);
                    let pid = item.ServiceStatusProcess.dwProcessId;
                    if pid == 0 {
                        continue;
                    }
                    if let Ok(key) = item.lpServiceName.to_string() {
                        if !key.is_empty() {
                            out.entry(pid).or_default().push(key);
                        }
                    }
                }
            }
        }
        let _ = CloseServiceHandle(scm);
    }
    out
}

#[cfg(not(windows))]
fn query_service_keys_by_pid() -> HashMap<u32, Vec<String>> {
    HashMap::new()
}

#[cfg(windows)]
fn known_driver_for_tag(tag: &str) -> Option<Option<&'static str>> {
    match tag {
        "cckT" => Some(Some("sysdiag.sys")),
        "Vi54" | "Vi55" | "DxgK" | "VidM" => Some(Some("dxgmms2.sys")),
        "GVM_" => Some(Some("aehd.sys")),
        "MPsc" => Some(Some("WdFilter.sys")),
        "ConT" => Some(Some("condrv.sys")),
        "Ntff" | "NtfF" | "NtxF" => Some(Some("ntfs.sys")),
        "FMfn" | "FMsl" | "FIcs" => Some(Some("fltmgr.sys")),
        "File" | "MmSt" | "MmCa" | "MmRe" | "EtwB" | "CM25" | "Gpbm" | "HalD" | "Thre" | "Toke"
        | "smNp" | "smCB" => Some(None),
        _ => None,
    }
}

#[cfg(windows)]
fn resolve_drivers_for_tags(tags: &[(&str, bool)]) -> HashMap<String, Option<String>> {
    use std::sync::{Mutex, OnceLock};
    static CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

    let mut out = HashMap::new();
    let mut to_scan: Vec<String> = Vec::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    {
        let guard = cache.lock().unwrap();
        for &(tag, heavy) in tags {
            if let Some(known) = known_driver_for_tag(tag) {
                out.insert(tag.to_string(), known.map(str::to_string));
            } else if let Some(cached) = guard.get(tag) {
                out.insert(tag.to_string(), cached.clone());
            } else if heavy && tag.len() == 4 && !to_scan.iter().any(|t| t == tag) {
                to_scan.push(tag.to_string());
            }
        }
    }

    if !to_scan.is_empty() {
        let mut found: HashMap<String, Option<String>> =
            to_scan.iter().map(|t| (t.clone(), None)).collect();
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let drv_dir = std::path::PathBuf::from(sys_root)
            .join("System32")
            .join("drivers");
        if let Ok(entries) = std::fs::read_dir(drv_dir) {
            for entry in entries.flatten() {
                if to_scan.is_empty() {
                    break;
                }
                let path = entry.path();
                if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_none_or(|e| !e.eq_ignore_ascii_case("sys"))
                {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.len() > 25 * MIB {
                    continue;
                }
                if let Ok(bytes) = std::fs::read(&path) {
                    let fname = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|s| s.to_string());
                    to_scan.retain(|tag| {
                        let needle = tag.as_bytes();
                        if bytes.windows(4).any(|w| w == needle) {
                            found.insert(tag.clone(), fname.clone());
                            false
                        } else {
                            true
                        }
                    });
                }
            }
        }
        let mut guard = cache.lock().unwrap();
        for (k, v) in found {
            guard.insert(k.clone(), v.clone());
            out.insert(k, v);
        }
    }

    out
}

#[cfg(windows)]
fn query_top_pool_tags() -> Vec<PoolTagEntry> {
    use windows::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS,
    };

    const SYSTEM_POOLTAG_INFORMATION: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(22);
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SystemPoolTag {
        tag: [u8; 4],
        paged_allocs: u32,
        paged_frees: u32,
        paged_used: usize,
        nonpaged_allocs: u32,
        nonpaged_frees: u32,
        nonpaged_used: usize,
    }

    let mut buf_len: u32 = 512 * 1024;
    let mut buf = Vec::new();
    for _ in 0..4 {
        buf.resize(buf_len as usize, 0u8);
        let mut need: u32 = 0;
        let nt = unsafe {
            NtQuerySystemInformation(
                SYSTEM_POOLTAG_INFORMATION,
                buf.as_mut_ptr() as _,
                buf_len,
                &mut need,
            )
        };
        if nt.is_ok() {
            if buf.len() < std::mem::size_of::<usize>() {
                return Vec::new();
            }
            let count = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
            let header = std::mem::size_of::<usize>();
            let item_sz = std::mem::size_of::<SystemPoolTag>();
            let max_items = buf.len().saturating_sub(header) / item_sz;
            let n = count.min(max_items);

            let mut raw = Vec::new();
            for i in 0..n {
                let ptr = unsafe { buf.as_ptr().add(header + i * item_sz) as *const SystemPoolTag };
                let item = unsafe { ptr.read_unaligned() };
                let paged = item.paged_used as u64;
                let nonpaged = item.nonpaged_used as u64;
                let np_live = item.nonpaged_allocs as i64 - item.nonpaged_frees as i64;
                let p_live = item.paged_allocs as i64 - item.paged_frees as i64;
                if paged < 20 * MIB && nonpaged < 20 * MIB && np_live < 100_000 {
                    continue;
                }
                let tag: String = item
                    .tag
                    .iter()
                    .map(|&b| if b.is_ascii_graphic() { b as char } else { ' ' })
                    .collect::<String>()
                    .trim()
                    .to_string();
                if tag.is_empty() {
                    continue;
                }
                raw.push((tag, paged, nonpaged, p_live, np_live));
            }
            raw.sort_by_key(|(_, p, np, _, _)| std::cmp::Reverse(np.saturating_mul(2) + *p));
            raw.truncate(20);
            let tag_reqs: Vec<(&str, bool)> = raw
                .iter()
                .map(|(tag, paged, nonpaged, _, _)| {
                    (tag.as_str(), *nonpaged >= 60 * MIB || *paged >= 150 * MIB)
                })
                .collect();
            let resolved = resolve_drivers_for_tags(&tag_reqs);
            return raw
                .into_iter()
                .map(
                    |(tag, paged_bytes, nonpaged_bytes, paged_live_allocs, nonpaged_live_allocs)| {
                        let driver_file = resolved.get(&tag).cloned().flatten();
                        PoolTagEntry {
                            tag,
                            paged_bytes,
                            nonpaged_bytes,
                            paged_live_allocs,
                            nonpaged_live_allocs,
                            driver_file,
                        }
                    },
                )
                .collect();
        } else if nt.0 == STATUS_INFO_LENGTH_MISMATCH && need > 0 {
            buf_len = need.max(buf_len.saturating_mul(2)).min(8 * 1024 * 1024);
        } else {
            return Vec::new();
        }
    }
    Vec::new()
}

#[cfg(not(windows))]
fn query_top_pool_tags() -> Vec<PoolTagEntry> {
    Vec::new()
}

#[cfg(windows)]
fn query_object_type_names() -> HashMap<u16, String> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryObject(
            handle: *mut core::ffi::c_void,
            object_information_class: u32,
            object_information: *mut core::ffi::c_void,
            object_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    let mut out = HashMap::new();
    let mut buf = vec![0u8; 256 * 1024];
    let mut need = 0u32;
    let status = unsafe {
        NtQueryObject(
            std::ptr::null_mut(),
            3,
            buf.as_mut_ptr() as _,
            buf.len() as u32,
            &mut need,
        )
    };
    if status != 0 || buf.len() < std::mem::size_of::<usize>() {
        return out;
    }
    let count = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
    let base = buf.as_ptr() as usize;
    let end = base + buf.len();
    let mut ptr = base + std::mem::size_of::<usize>();
    let align = std::mem::size_of::<usize>();

    for _ in 0..count {
        if ptr + 104 > end {
            break;
        }
        let us = unsafe { (ptr as *const UnicodeString).read_unaligned() };
        let type_index = unsafe { *((ptr + 90) as *const u8) } as u16;
        let str_addr = us.buffer as usize;
        let len_bytes = us.length as usize;
        if str_addr >= base && str_addr + len_bytes <= end && len_bytes > 0 {
            let slice = unsafe { std::slice::from_raw_parts(us.buffer, len_bytes / 2) };
            let name = String::from_utf16_lossy(slice);
            out.insert(type_index, name);
        }
        let next_raw = str_addr.saturating_add(us.maximum_length as usize);
        let next = (next_raw + (align - 1)) & !(align - 1);
        if next <= ptr || next >= end {
            break;
        }
        ptr = next;
    }
    out
}

#[cfg(windows)]
fn query_system_handle_types() -> Vec<(String, u32)> {
    use windows::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS,
    };

    const SYSTEM_EXTENDED_HANDLE_INFORMATION: SYSTEM_INFORMATION_CLASS =
        SYSTEM_INFORMATION_CLASS(64);
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SystemHandleTableEntryInfoEx {
        object: *mut core::ffi::c_void,
        unique_process_id: usize,
        handle_value: usize,
        granted_access: u32,
        creator_back_trace_index: u16,
        object_type_index: u16,
        handle_attributes: u32,
        reserved: u32,
    }

    let type_names = query_object_type_names();
    let mut buf_len: u32 = 24 * 1024 * 1024;
    let mut buf = Vec::new();
    for _ in 0..3 {
        buf.resize(buf_len as usize, 0u8);
        let mut need: u32 = 0;
        let nt = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr() as _,
                buf_len,
                &mut need,
            )
        };
        if nt.is_ok() {
            let header = std::mem::size_of::<usize>() * 2;
            let item_sz = std::mem::size_of::<SystemHandleTableEntryInfoEx>();
            if buf.len() < header {
                return Vec::new();
            }
            let count = unsafe { (buf.as_ptr() as *const usize).read_unaligned() };
            let max_items = buf.len().saturating_sub(header) / item_sz;
            let n = count.min(max_items);
            let mut counts: HashMap<u16, u32> = HashMap::new();
            for i in 0..n {
                let ptr = unsafe {
                    buf.as_ptr().add(header + i * item_sz) as *const SystemHandleTableEntryInfoEx
                };
                let entry = unsafe { ptr.read_unaligned() };
                if entry.unique_process_id == 4 {
                    *counts.entry(entry.object_type_index).or_insert(0) += 1;
                }
            }
            let mut pairs: Vec<(String, u32)> = counts
                .into_iter()
                .filter(|(_, c)| *c >= 20)
                .map(|(idx, c)| {
                    let label = type_names
                        .get(&idx)
                        .cloned()
                        .unwrap_or_else(|| format!("Type#{idx}"));
                    (label, c)
                })
                .collect();
            pairs.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
            return pairs;
        } else if nt.0 == STATUS_INFO_LENGTH_MISMATCH && need > 0 {
            buf_len = need.saturating_add(4 * 1024 * 1024).min(96 * 1024 * 1024);
        } else {
            return Vec::new();
        }
    }
    Vec::new()
}

#[cfg(not(windows))]
fn query_system_handle_types() -> Vec<(String, u32)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_row(pid: u32, name: &str, handles: u32, threads: Option<u32>) -> ProcessRow {
        ProcessRow {
            pid,
            created_at: Some(1),
            handle_count: Some(handles),
            thread_count: threads,
            parent_pid: 0,
            name: name.into(),
            display_name: name.into(),
            exe_path: None,
            cpu_usage: 0.0,
            memory_bytes: 0,
            physical_mem_bytes: 0,
            memory_pct: 0.0,
            physical_mem_pct: 0.0,
            disk_read_bps: 0,
            disk_write_bps: 0,
            net_bps: 0,
            net_total_bytes: 0,
            net_known: false,
            ports: Vec::new(),
            status: "运行中".into(),
        }
    }

    // C6: System (PID 4) 在 500 进程日常运行时稳定在 1.1 万句柄不得触发误报，但普通应用超 1 万仍告警
    #[test]
    fn c6_system_steady_baseline_does_not_false_alarm() {
        let mut trend = SystemHandleTrend::default();
        let t0 = Instant::now();
        for i in 0..6 {
            trend.record(
                t0 + Duration::from_secs(i * 30),
                10_600 + (i as u32 % 2) * 40,
            );
        }
        let status = trend.assess(10_620, 500, 10_000);
        assert!(
            !status.is_alert(),
            "steady System 10.6k should not alert: {:?}",
            status
        );
        assert!(!is_process_handle_high(
            4,
            "System",
            10_620,
            10_000,
            500,
            Some(&status)
        ));
        assert!(is_process_handle_high(
            1234,
            "leaky.exe",
            11_000,
            10_000,
            500,
            Some(&status)
        ));
    }

    // C6: System (PID 4) 句柄持续单调上涨或远超系统基线时必须告警
    #[test]
    fn c6_system_growing_or_extreme_handles_triggers_alert() {
        let mut trend = SystemHandleTrend::default();
        let t0 = Instant::now();
        for i in 0..6 {
            trend.record(t0 + Duration::from_secs(i * 60), 11_000 + i as u32 * 900);
        }
        let growing = trend.assess(15_500, 500, 10_000);
        assert!(matches!(growing, SystemHandleStatus::Growing { .. }));
        assert!(is_process_handle_high(
            4,
            "System",
            15_500,
            10_000,
            500,
            Some(&growing)
        ));

        let steady_high = SystemHandleTrend::default().assess(35_000, 500, 10_000);
        assert!(matches!(steady_high, SystemHandleStatus::HighSteady { .. }));
        assert!(is_process_handle_high(
            4,
            "System",
            35_000,
            10_000,
            500,
            Some(&steady_high)
        ));
    }

    // C7: 高内核池场景下必须区分可一键重启服务/可关软件/可重载驱动与仅重启释放项并给出明确结论
    #[test]
    fn c7_diagnosis_distinguishes_actionable_items_and_reboot_only_drivers() {
        let summary = SystemMemSummary {
            total: 32 * GIB,
            available: 8 * GIB,
            paged: 2400 * MIB,
            nonpaged: 2050 * MIB,
            handles: 250_000,
        };
        let tags = vec![
            PoolTagEntry {
                tag: "cckT".into(),
                paged_bytes: 0,
                nonpaged_bytes: 157 * MIB,
                paged_live_allocs: 0,
                nonpaged_live_allocs: 596_000,
                driver_file: Some("sysdiag.sys".into()),
            },
            PoolTagEntry {
                tag: "Vi54".into(),
                paged_bytes: 272 * MIB,
                nonpaged_bytes: 0,
                paged_live_allocs: 34_000,
                nonpaged_live_allocs: 0,
                driver_file: Some("dxgmms2.sys".into()),
            },
            PoolTagEntry {
                tag: "GVM_".into(),
                paged_bytes: 0,
                nonpaged_bytes: 68 * MIB,
                paged_live_allocs: 0,
                nonpaged_live_allocs: 2,
                driver_file: Some("aehd.sys".into()),
            },
        ];
        let rows = vec![
            sample_row(4, "System", 10_620, Some(480)),
            sample_row(12956, "NahimicSvc64.exe", 3_877, Some(24)),
            sample_row(40500, "audiodg.exe", 2_818, Some(476)),
            sample_row(4728, "AndrowsSvr.exe", 3_737, Some(38)),
        ];
        let mut svc_keys = HashMap::new();
        svc_keys.insert(12956, vec!["NahimicService".into()]);
        svc_keys.insert(4728, vec!["AndrowsSvr".into()]);
        let handle_types = vec![("Process".into(), 2452), ("Event".into(), 1843)];
        let sys_status = SystemHandleStatus::Normal {
            count: 10_620,
            ceiling: 30_000,
        };

        let report = build_diagnosis_report(
            Some(summary),
            &tags,
            &handle_types,
            &rows,
            &svc_keys,
            Some(&sys_status),
            10_000,
        );

        assert_eq!(report.verdict.level, 1);
        assert!(report.verdict.headline.contains("暂无需重启电脑"));
        let audio = report
            .findings
            .iter()
            .find(|f| f.category == ActionCategory::RestartService)
            .expect("audio service finding");
        assert!(audio.restart_services.contains(&"NahimicService".to_string()));
        assert!(audio.restart_services.contains(&"Audiosrv".to_string()));
        let androws = report
            .findings
            .iter()
            .find(|f| f.locate_filter.as_deref() == Some("AndrowsSvr.exe"))
            .expect("androws finding");
        assert!(androws.restart_services.contains(&"AndrowsSvr".to_string()));
        assert!(report
            .findings
            .iter()
            .any(|f| f.category == ActionCategory::ReloadDriver));
        assert!(report
            .findings
            .iter()
            .any(|f| f.category == ActionCategory::RebootOnly && f.title.contains("sysdiag.sys")));
        assert!(report.handle_breakdown.contains("进程 2452"));
    }

    // C7: 真实 Windows 环境下能够通过原生 API 采集内核池标签与 System 句柄构成并生成可读报告
    #[cfg(windows)]
    #[test]
    fn c7_live_windows_diagnosis_collects_pool_and_handles() {
        let tags = query_top_pool_tags();
        let types = query_system_handle_types();
        let svcs = query_service_keys_by_pid();
        assert!(!tags.is_empty(), "live pool tags should not be empty");
        assert!(!types.is_empty(), "live System handle types should not be empty");
        assert!(!svcs.is_empty(), "live service keys should not be empty");
        let report = build_diagnosis_report(None, &tags, &types, &[], &svcs, None, 10_000);
        println!("{}", report.plain_text);
        assert!(!report.findings.is_empty());
        assert!(!report.handle_breakdown.is_empty());
    }
}
