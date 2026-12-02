use crate::types::{ProcessBrief, Sample};
use chrono::Utc;
use log::{error, warn};
use std::collections::HashMap;
use sysinfo::{Networks, System};
use wmi::{Variant, WMIConnection};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_SUCCESS, ERROR_TIMEOUT, GetLastError, HANDLE, LPARAM, SetLastError,
    WPARAM,
};
use windows::Win32::System::Threading::{
    GetGuiResources, GetProcessHandleCount, GetProcessIoCounters, OpenProcess, GR_GDIOBJECTS,
    GR_USEROBJECTS, IO_COUNTERS, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, SendMessageTimeoutW, SMTO_ABORTIFHUNG, SMTO_BLOCK, WM_NULL,
};
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData,     PdhGetFormattedCounterValue,
    PdhOpenQueryW, PDH_FMT_COUNTERVALUE, PDH_FMT_DOUBLE, PDH_FMT_LARGE, PDH_HCOUNTER,
    PDH_HQUERY,
};

/// 进程表低频刷新节拍（tick 数）：sysinfo 全量枚举进程是采集热路径上最贵的单项
/// （数百进程时每次数毫秒~十几毫秒）。平时每 5 tick（默认配置下约 5s）刷新一次，
/// 保持 sysinfo 的 per-process cpu_usage 增量基线新鲜；卡顿帧额外强制刷新，
/// 归因快照质量不劣化。process_count 允许 ≤5s 陈旧（仅落库展示，不参与判定）。
const PROCESS_REFRESH_EVERY_TICKS: u32 = 5;

/// 慢通道（CPU 频率 / 温度）节拍：单行 WMI 查询，开销小，保持约 5s 读一次。
const SLOW_FREQ_TEMP_TICKS: u32 = 5;
/// GPU 利用率慢通道节拍：GPU Engine 查询要枚举全部引擎实例（数百行），
/// 是慢通道里最贵的一条——放宽到约 15s 读一次；悬浮窗数字刷新粒度仍可接受。
const SLOW_GPU_TICKS: u32 = 15;

/// Windows PDH-based disk I/O sampler.
///
/// Holds the PDH query + counter handles for the `_Total` physical-disk
/// read/write bytes-per-second counters. The query is opened once and the
/// counters are sampled every tick so the values are always fresh (the old
/// WMI approach only ran every 5 ticks AND matched the wrong variant type,
/// which is why disk always showed `0 B/s`). In the windows 0.58 crate PDH
/// windows 0.62 起 PDH 句柄是 `PDH_HQUERY(*mut c_void)` 结构体（不再是 isize）。
struct DiskPdh {
    query: PDH_HQUERY,
    read_counter: PDH_HCOUNTER,
    write_counter: PDH_HCOUNTER,
}

impl DiskPdh {
    fn new() -> Option<Self> {
        unsafe {
            let mut query: PDH_HQUERY = PDH_HQUERY::default();
            if PdhOpenQueryW(PCWSTR::null(), 0, &mut query) != ERROR_SUCCESS.0 {
                warn!("PdhOpenQueryW failed");
                return None;
            }

            let mut read_counter: PDH_HCOUNTER = PDH_HCOUNTER::default();
            let mut write_counter: PDH_HCOUNTER = PDH_HCOUNTER::default();

            let read_path = w!(r"\PhysicalDisk(_Total)\Disk Read Bytes/sec");
            let write_path = w!(r"\PhysicalDisk(_Total)\Disk Write Bytes/sec");

            if PdhAddEnglishCounterW(query, read_path, 0, &mut read_counter) != ERROR_SUCCESS.0 {
                warn!("PdhAddEnglishCounterW (read) failed");
                PdhCloseQuery(query);
                return None;
            }
            if PdhAddEnglishCounterW(query, write_path, 0, &mut write_counter) != ERROR_SUCCESS.0 {
                warn!("PdhAddEnglishCounterW (write) failed");
                PdhCloseQuery(query);
                return None;
            }

            // Prime the query so the first real collect has a baseline for the
            // "bytes/sec" rate counter.
            PdhCollectQueryData(query);

            Some(Self {
                query,
                read_counter,
                write_counter,
            })
        }
    }

    /// Collect the current read/write bytes-per-second. Returns `(read_bps, write_bps)`.
    fn sample(&self) -> (u64, u64) {
        unsafe {
            if PdhCollectQueryData(self.query) != ERROR_SUCCESS.0 {
                return (0, 0);
            }

            let mut read_val: PDH_FMT_COUNTERVALUE = PDH_FMT_COUNTERVALUE::default();
            let mut write_val: PDH_FMT_COUNTERVALUE = PDH_FMT_COUNTERVALUE::default();

            if PdhGetFormattedCounterValue(self.read_counter, PDH_FMT_LARGE, None, &mut read_val)
                != ERROR_SUCCESS.0
            {
                return (0, 0);
            }
            if PdhGetFormattedCounterValue(self.write_counter, PDH_FMT_LARGE, None, &mut write_val)
                != ERROR_SUCCESS.0
            {
                return (0, 0);
            }

            // CStatus == 0 means valid data. The large value is an i64; clamp
            // negatives to 0 before casting to u64.
            let read = if read_val.CStatus == 0 {
                read_val.Anonymous.largeValue.max(0) as u64
            } else {
                0
            };
            let write = if write_val.CStatus == 0 {
                write_val.Anonymous.largeValue.max(0) as u64
            } else {
                0
            };

            (read, write)
        }
    }
}

impl Drop for DiskPdh {
    fn drop(&mut self) {
        unsafe {
            PdhCloseQuery(self.query);
        }
    }
}
/// F-RC14-a/b：进程指纹采样器（句柄 / GDI / USER / 进程级 IO 速率）。
///
/// 仅在卡顿帧（collect_with(true)）调用，进程打开开销一次性、限频；
/// 非卡顿帧完全跳过（对齐 top_processes 既有节制，PRD §3.4.2）。
///
/// IO 速率由 GetProcessIoCounters 的累积字节计数跨帧差分得到
/// （io_read_bps / io_write_bps），故需保留上次计数与采样时刻；
/// 句柄 / GDI / USER 为瞬时值，取当前读数即可。
struct ProcessFingerprintSampler {
    /// pid -> (read_bytes, write_bytes) 上次 IO 累积计数
    io_prev: HashMap<u32, (u64, u64)>,
    /// 上次 IO 采样时刻（首采为 None，不产出速率）
    io_last: Option<std::time::Instant>,
}

/// 单个进程的软件指纹（F-RC14-a/b 采集结果，合并进 ProcessBrief）。
#[derive(Debug, Clone, Default)]
struct ProcessFingerprint {
    exe_path: Option<String>,
    handle_count: Option<u32>,
    gdi_objects: Option<u32>,
    user_objects: Option<u32>,
    io_read_bps: Option<u64>,
    io_write_bps: Option<u64>,
}

impl ProcessFingerprint {
    /// 把指纹一次性合并进 ProcessBrief（六字段合并收拢到一处，避免散落拷贝）。
    fn apply_to(&self, p: &mut ProcessBrief) {
        p.exe_path = self.exe_path.clone();
        p.handle_count = self.handle_count;
        p.gdi_objects = self.gdi_objects;
        p.user_objects = self.user_objects;
        p.io_read_bps = self.io_read_bps;
        p.io_write_bps = self.io_write_bps;
    }
}

impl ProcessFingerprintSampler {
    fn new() -> Self {
        Self {
            io_prev: HashMap::new(),
            io_last: None,
        }
    }

    /// 打开进程句柄（只读、限权 PROCESS_QUERY_LIMITED_INFORMATION）。失败（如拒绝访问）返回 None。
    fn open_process(pid: u32) -> Option<HANDLE> {
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok() }
    }

    /// 句柄数（GetProcessHandleCount）
    fn handle_count(h: HANDLE) -> Option<u32> {
        unsafe {
            let mut n = 0u32;
            GetProcessHandleCount(h, &mut n).ok()?;
            Some(n)
        }
    }

    /// GDI 对象数（GetGuiResources GR_GDIOBJECTS）
    fn gdi_objects(h: HANDLE) -> u32 {
        unsafe { GetGuiResources(h, GR_GDIOBJECTS) }
    }

    /// USER 对象数（GetGuiResources GR_USEROBJECTS）
    fn user_objects(h: HANDLE) -> u32 {
        unsafe { GetGuiResources(h, GR_USEROBJECTS) }
    }

    /// IO 累积字节计数（读、写）
    fn io_bytes(h: HANDLE) -> Option<(u64, u64)> {
        unsafe {
            let mut io = IO_COUNTERS::default();
            GetProcessIoCounters(h, &mut io).ok()?;
            Some((io.ReadTransferCount, io.WriteTransferCount))
        }
    }

    /// 采样一组进程的软件指纹。仅对 pids 内进程打开句柄（限频）；
    /// IO 速率为跨帧差分，首采该 pid 时为 None。
    fn sample(&mut self, sys: &System, pids: &[u32]) -> HashMap<u32, ProcessFingerprint> {
        let now = std::time::Instant::now();
        let elapsed = self.io_last.map(|t| t.elapsed().as_secs_f64());
        let mut out = HashMap::new();
        for &pid in pids {
            let mut fp = ProcessFingerprint::default();
            // 可执行文件完整路径：来自 sysinfo（无需再打开进程）
            if let Some(proc) = sys.process(sysinfo::Pid::from_u32(pid)) {
                fp.exe_path = proc.exe().map(|p| p.to_string_lossy().into_owned());
            }
            // 打开进程一次，句柄 / GDI / USER / IO 一起取，随后关闭
            if let Some(h) = Self::open_process(pid) {
                fp.handle_count = Self::handle_count(h);
                fp.gdi_objects = Some(Self::gdi_objects(h));
                fp.user_objects = Some(Self::user_objects(h));
                if let Some((cur_r, cur_w)) = Self::io_bytes(h) {
                    if let (Some((pr, pw)), Some(dt)) = (self.io_prev.get(&pid), elapsed) {
                        let dt = dt.max(0.001);
                        fp.io_read_bps = Some((cur_r.saturating_sub(*pr) as f64 / dt) as u64);
                        fp.io_write_bps = Some((cur_w.saturating_sub(*pw) as f64 / dt) as u64);
                    }
                    self.io_prev.insert(pid, (cur_r, cur_w));
                }
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
            out.insert(pid, fp);
        }
        self.io_last = Some(now);
        out
    }
}

/// Windows PDH-based commit-charge sampler.
///
/// 采集 `\Memory\Committed Bytes` 与 `\Memory\Commit Limit`（均为瞬时计数，
/// 非速率计数器）。这两个值落库后只作展示与事后分析：2026-10-28 治理起 commit
/// 高不再参与任何卡顿判定（dev 机常年 90%+ 而系统不卡），分页的压力证据改看
/// 可用内存与使用率，见 `DetectionConfig::paging_has_pressure_evidence`。
struct CommitPdh {
    query: PDH_HQUERY,
    committed_counter: PDH_HCOUNTER,
    limit_counter: PDH_HCOUNTER,
}

impl CommitPdh {
    fn new() -> Option<Self> {
        unsafe {
            let mut query: PDH_HQUERY = PDH_HQUERY::default();
            if PdhOpenQueryW(PCWSTR::null(), 0, &mut query) != ERROR_SUCCESS.0 {
                warn!("PdhOpenQueryW (commit) failed");
                return None;
            }

            let mut committed_counter: PDH_HCOUNTER = PDH_HCOUNTER::default();
            let mut limit_counter: PDH_HCOUNTER = PDH_HCOUNTER::default();

            let committed_path = w!(r"\Memory\Committed Bytes");
            let limit_path = w!(r"\Memory\Commit Limit");

            if PdhAddEnglishCounterW(query, committed_path, 0, &mut committed_counter)
                != ERROR_SUCCESS.0
            {
                warn!("PdhAddEnglishCounterW (committed) failed");
                PdhCloseQuery(query);
                return None;
            }
            if PdhAddEnglishCounterW(query, limit_path, 0, &mut limit_counter) != ERROR_SUCCESS.0
            {
                warn!("PdhAddEnglishCounterW (limit) failed");
                PdhCloseQuery(query);
                return None;
            }

            // 预采一次，给瞬时计数器建立基线。
            PdhCollectQueryData(query);

            Some(Self {
                query,
                committed_counter,
                limit_counter,
            })
        }
    }

    /// 采集当前已提交字节数与提交上限（字节）。返回 `(committed, limit)`。
    fn sample(&self) -> (u64, u64) {
        unsafe {
            if PdhCollectQueryData(self.query) != ERROR_SUCCESS.0 {
                return (0, 0);
            }

            let mut committed_val: PDH_FMT_COUNTERVALUE = PDH_FMT_COUNTERVALUE::default();
            let mut limit_val: PDH_FMT_COUNTERVALUE = PDH_FMT_COUNTERVALUE::default();

            if PdhGetFormattedCounterValue(
                self.committed_counter,
                PDH_FMT_LARGE,
                None,
                &mut committed_val,
            ) != ERROR_SUCCESS.0
            {
                return (0, 0);
            }
            if PdhGetFormattedCounterValue(self.limit_counter, PDH_FMT_LARGE, None, &mut limit_val)
                != ERROR_SUCCESS.0
            {
                return (0, 0);
            }

            // CStatus == 0 表示数据有效；largeValue 为 i64，负数钳到 0 再转 u64。
            let committed = if committed_val.CStatus == 0 {
                committed_val.Anonymous.largeValue.max(0) as u64
            } else {
                0
            };
            let limit = if limit_val.CStatus == 0 {
                limit_val.Anonymous.largeValue.max(0) as u64
            } else {
                0
            };

            (committed, limit)
        }
    }
}

impl Drop for CommitPdh {
    fn drop(&mut self) {
        unsafe {
            PdhCloseQuery(self.query);
        }
    }
}

/// Windows PDH-based paging-activity sampler.
///
/// 采集 `\Memory\Page Reads/sec`（速率计数器）：每秒因硬页错误（hard page fault）
/// 而从磁盘（含 pagefile）读入的页数。它度量「换页活动强度」这一**流量**口径，
/// 而非 swap 已用存量——前者才是真正的 swap 卡顿信号（见
/// `docs/memory-stutter-detection.md` 阶段 C）。作为瞬时速率计数器，PDH 在两次
/// `PdhCollectQueryData` 之间自动计算每秒速率，故 `sample()` 返回的是 per-second 值。
struct PagingPdh {
    query: PDH_HQUERY,
    counter: PDH_HCOUNTER,
}

impl PagingPdh {
    fn new() -> Option<Self> {
        unsafe {
            let mut query: PDH_HQUERY = PDH_HQUERY::default();
            if PdhOpenQueryW(PCWSTR::null(), 0, &mut query) != ERROR_SUCCESS.0 {
                warn!("PdhOpenQueryW (paging) failed");
                return None;
            }

            let mut counter: PDH_HCOUNTER = PDH_HCOUNTER::default();
            let path = w!(r"\Memory\Page Reads/sec");

            if PdhAddEnglishCounterW(query, path, 0, &mut counter) != ERROR_SUCCESS.0 {
                warn!("PdhAddEnglishCounterW (page reads) failed");
                PdhCloseQuery(query);
                return None;
            }

            // 预采一次，给速率计数器建立基线（首个真实 sample 才能算出 per-second 速率）。
            PdhCollectQueryData(query);

            Some(Self { query, counter })
        }
    }

    /// 采集当前分页读取速率（页/秒）。返回 f32（低活动下可能为小数，用 DOUBLE 格式化保留精度）。
    fn sample(&self) -> f32 {
        unsafe {
            if PdhCollectQueryData(self.query) != ERROR_SUCCESS.0 {
                return 0.0;
            }

            let mut val: PDH_FMT_COUNTERVALUE = PDH_FMT_COUNTERVALUE::default();
            if PdhGetFormattedCounterValue(self.counter, PDH_FMT_DOUBLE, None, &mut val)
                != ERROR_SUCCESS.0
            {
                return 0.0;
            }

            // CStatus == 0 表示数据有效；doubleValue 已为每秒速率，负数钳到 0。
            if val.CStatus == 0 {
                val.Anonymous.doubleValue.max(0.0) as f32
            } else {
                0.0
            }
        }
    }
}

impl Drop for PagingPdh {
    fn drop(&mut self) {
        unsafe {
            PdhCloseQuery(self.query);
        }
    }
}

/// 系统级信号采样结果（F-RC2）。
///
/// 各字段含义见 `Sample` 对应字段与 `卡顿根因分析-PRD.md` §3.2。
pub struct SysSample {
    pub disk_busy_percent: f32,
    pub disk_avg_io_ms: f32,
    pub dpc_percent: f32,
    pub interrupt_percent: f32,
    pub context_switches_per_sec: f32,
}

impl Default for SysSample {
    fn default() -> Self {
        Self {
            disk_busy_percent: 0.0,
            disk_avg_io_ms: 0.0,
            dpc_percent: 0.0,
            interrupt_percent: 0.0,
            context_switches_per_sec: 0.0,
        }
    }
}

/// Windows PDH-based system-level signal sampler（F-RC2）。
///
/// 单个 PDH query 同时挂载 5 个计数器，每 tick 采样一次：
/// - `\PhysicalDisk(_Total)\% Disk Time`：磁盘繁忙度（%）
/// - `\PhysicalDisk(_Total)\Avg. Disk sec/Transfer`：单次 IO 延迟（秒，转 ms）
/// - `\Processor(_Total)\% DPC Time`：DPC 占用（%）
/// - `\Processor(_Total)\% Interrupt Time`：中断处理占用（%）
/// - `\System\Context Switches/sec`：上下文切换速率（/s）
///
/// 这些都是瞬时/速率型计数器，开销极低（与 `DiskPdh` 同为 PDH 句柄，不走 WMI）。
/// 数值全部用 `PDH_FMT_DOUBLE` 格式化以保留精度；CStatus != 0 或负数一律钳为 0。
///
/// **健壮性（修复前为「全有或全无」）**：任一计数器在本机不可用（如某些系统
/// `\PhysicalDisk(_Total)\Avg. Disk sec/Transfer` 找不到 `_Total` 实例）时，**仅禁用
/// 该字段**并打日志，其余计数器照常工作——避免单个计数器失败拖垮 DPC/中断/磁盘
/// 繁忙/上下文切换全部静默失效（此前因此导致 detector 的 DiskBusy/Dpc/Interrupt/
/// ContextSwitch 判定从未触发，属于假阴性）。
struct SysPdh {
    query: PDH_HQUERY,
    disk_time: Option<PDH_HCOUNTER>,
    disk_avg_io: Option<PDH_HCOUNTER>,
    dpc_time: Option<PDH_HCOUNTER>,
    interrupt_time: Option<PDH_HCOUNTER>,
    ctx_switch: Option<PDH_HCOUNTER>,
}

impl SysPdh {
    fn new() -> Option<Self> {
        unsafe {
            let mut query: PDH_HQUERY = PDH_HQUERY::default();
            if PdhOpenQueryW(PCWSTR::null(), 0, &mut query) != ERROR_SUCCESS.0 {
                error!("SysPdh: PdhOpenQueryW failed — 系统级信号采集整体不可用");
                return None;
            }

            // 逐计数器独立添加：失败的仅禁用该字段（记 warn），不影响其余计数器。
            // 修复此前「任一失败整体 return None」导致其余可用计数器也全被禁用的 bug。
            let mut disk_time: Option<PDH_HCOUNTER> = None;
            let mut disk_avg_io: Option<PDH_HCOUNTER> = None;
            let mut dpc_time: Option<PDH_HCOUNTER> = None;
            let mut interrupt_time: Option<PDH_HCOUNTER> = None;
            let mut ctx_switch: Option<PDH_HCOUNTER> = None;

            let mut c: PDH_HCOUNTER;
            c = PDH_HCOUNTER::default();
            if PdhAddEnglishCounterW(query, w!(r"\PhysicalDisk(_Total)\% Disk Time"), 0, &mut c)
                == ERROR_SUCCESS.0
            {
                disk_time = Some(c);
            } else {
                warn!("SysPdh: 计数器不可用（已禁用该字段）: \\PhysicalDisk(_Total)\\% Disk Time");
            }
            c = PDH_HCOUNTER::default();
            if PdhAddEnglishCounterW(query, w!(r"\PhysicalDisk(_Total)\Avg. Disk sec/Transfer"), 0, &mut c)
                == ERROR_SUCCESS.0
            {
                disk_avg_io = Some(c);
            } else {
                warn!("SysPdh: 计数器不可用（已禁用该字段）: \\PhysicalDisk(_Total)\\Avg. Disk sec/Transfer");
            }
            c = PDH_HCOUNTER::default();
            if PdhAddEnglishCounterW(query, w!(r"\Processor(_Total)\% DPC Time"), 0, &mut c)
                == ERROR_SUCCESS.0
            {
                dpc_time = Some(c);
            } else {
                warn!("SysPdh: 计数器不可用（已禁用该字段）: \\Processor(_Total)\\% DPC Time");
            }
            c = PDH_HCOUNTER::default();
            if PdhAddEnglishCounterW(query, w!(r"\Processor(_Total)\% Interrupt Time"), 0, &mut c)
                == ERROR_SUCCESS.0
            {
                interrupt_time = Some(c);
            } else {
                warn!("SysPdh: 计数器不可用（已禁用该字段）: \\Processor(_Total)\\% Interrupt Time");
            }
            c = PDH_HCOUNTER::default();
            if PdhAddEnglishCounterW(query, w!(r"\System\Context Switches/sec"), 0, &mut c)
                == ERROR_SUCCESS.0
            {
                ctx_switch = Some(c);
            } else {
                warn!("SysPdh: 计数器不可用（已禁用该字段）: \\System\\Context Switches/sec");
            }

            // 全部计数器都不可用 → 整体放弃（关闭 query，返回 None）
            if disk_time.is_none()
                && disk_avg_io.is_none()
                && dpc_time.is_none()
                && interrupt_time.is_none()
                && ctx_switch.is_none()
            {
                warn!("SysPdh: 所有系统级计数器均不可用，放弃采集");
                PdhCloseQuery(query);
                return None;
            }

            // 预采一次，给速率计数器（Context Switches/sec）建立基线。
            PdhCollectQueryData(query);

            Some(Self {
                query,
                disk_time,
                disk_avg_io,
                dpc_time,
                interrupt_time,
                ctx_switch,
            })
        }
    }

    /// 采集当前系统级信号快照。
    ///
    /// 每个计数器独立取数：未添加（`None`）或取数失败 / CStatus != 0 的字段返回 0，
    /// 不影响其他计数器——与 `new()` 的「逐计数器独立」策略一致。
    fn sample(&self) -> SysSample {
        unsafe {
            if PdhCollectQueryData(self.query) != ERROR_SUCCESS.0 {
                return SysSample::default();
            }

            let get = |c: Option<PDH_HCOUNTER>| -> f32 {
                let Some(c) = c else { return 0.0 };
                let mut v: PDH_FMT_COUNTERVALUE = PDH_FMT_COUNTERVALUE::default();
                if PdhGetFormattedCounterValue(c, PDH_FMT_DOUBLE, None, &mut v) != ERROR_SUCCESS.0 {
                    return 0.0;
                }
                if v.CStatus == 0 {
                    v.Anonymous.doubleValue.max(0.0) as f32
                } else {
                    0.0
                }
            };

            let dt = get(self.disk_time);
            let dio = get(self.disk_avg_io);
            let dpc = get(self.dpc_time);
            let intr = get(self.interrupt_time);
            let ctx = get(self.ctx_switch);

            SysSample {
                disk_busy_percent: dt,
                // Avg. Disk sec/Transfer 是秒，×1000 转毫秒（该计数器本机不可用时恒为 0）
                disk_avg_io_ms: (dio * 1000.0),
                dpc_percent: dpc,
                interrupt_percent: intr,
                context_switches_per_sec: ctx,
            }
        }
    }
}

impl Drop for SysPdh {
    fn drop(&mut self) {
        unsafe {
            PdhCloseQuery(self.query);
        }
    }
}

/// F-RC3：探测前台窗口是否真无响应（挂起）。
///
/// 通过 `SendMessageTimeout(WM_NULL, timeout_ms)` 向前台窗口投递一条空消息，
/// 若窗口消息循环挂起（`SMTO_ABORTIFHUNG` 命中）则在超时前返回 0（冻结）。
/// 无前台窗口（桌面 / 锁屏 / 无焦点）返回 `false`——无法判断时按「未冻结」处理，
/// 避免误报。此函数本身有 ~timeout_ms 的阻塞成本，**调用方必须限频、
/// 不得进入采集热路径**（PRD §F-RC3 / R5）。
pub(crate) fn probe_foreground_window_frozen(timeout_ms: u32) -> bool {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return false;
        }
        // 清空残留错误，避免上一次 API 的 ERROR_TIMEOUT 残留干扰「窗口是否挂起」判定
        SetLastError(ERROR_SUCCESS);
        let mut presult: usize = 0;
        let ret = SendMessageTimeoutW(
            hwnd,
            WM_NULL,
            WPARAM(0),
            LPARAM(0),
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            timeout_ms,
            Some(&mut presult),
        );
        if ret.0 == 0 {
            // 返回 0 可能是 WM_NULL 成功（DefWindowProc 返回 0）**或**超时/失败。
            // 仅靠 GetLastError == ERROR_TIMEOUT 区分：只有前台窗口真挂起才会置该错误；
            // 否则（窗口正常响应 WM_NULL 返回 0）GetLastError 非 ERROR_TIMEOUT → 视为未冻结。
            // 这是 SendMessageTimeout 的经典坑：不能仅凭 LRESULT==0 判冻结（违背 PRD §F-RC3
            // 「区分资源高但还能动与真卡死」的初衷，否则会大量误报）。
            return GetLastError() == ERROR_TIMEOUT;
        }
        // ret != 0：窗口正常响应消息（明确成功），未冻结
        false
    }
}

/// 网络速率归一化的最小分母（秒）。
///
/// 两次采集紧邻（间隔远小于 1 ms：刚建好 `Collector` 立刻补采、测试里连续调用等）时，
/// 极小的分母会把正常增量放大成离谱速率；取 1 ms 下限即可，正常 1s~5s 的采样周期
/// 完全不受影响。
const MIN_NET_SAMPLE_INTERVAL_SECS: f64 = 0.001;

/// 网络速率基线：按网卡身份差分累计计数，并按**实际采样间隔**归一化为 B/s。
///
/// 三件事各自修掉一个已知缺陷：
///
/// 1. **按实际间隔归一化**。服务 tick 周期 = `sampling.interval_ms` + 本轮采集耗时，
///    恒大于标称值（`config.toml` 里声明的空闲降频 `slow_interval_factor` 一旦
///    启用，间隔还会成倍放大）。把「本间隔字节增量」直接当 B/s 落库，
///    会把速率、网络突增判定与累计流量统计一起高估数倍（2 秒收到 2 MB 显示成 2 MB/s，
///    实际 1 MB/s）。间隔用 `Instant` 单调时钟测量，不受 NTP 校时 / 用户改表影响。
/// 2. **按网卡身份差分**，而不是「所有网卡加总后再做差」。新出现的网卡（VPN 拨号、
///    USB / 虚拟适配器上线）带着自开机以来的整块累计值，加总口径下会整段计入本次
///    增量，凭空产生一次与真实流量无关的跳涨。
/// 3. **网卡消失不影响其它网卡**。断线 / 适配器禁用会让加总口径的累计值突然下降，
///    `saturating_sub` 只能把增量截成 0——其它网卡这一秒真实发生的流量被丢掉。
///    按身份差分时消失的网卡只是不再出现，其基线随之丢弃，不影响仍在线的网卡。
struct NetRateBaseline {
    /// 上一次采样时刻；首采为 `None`（没有基线，速率记 0，不做除法）
    last_at: Option<std::time::Instant>,
    /// 网卡名 -> (上次累计发送字节, 上次累计接收字节)
    prev: HashMap<String, (u64, u64)>,
}

impl NetRateBaseline {
    fn new() -> Self {
        Self {
            last_at: None,
            prev: HashMap::new(),
        }
    }

    /// 用一次网卡快照推进基线，返回 `(发送 B/s, 接收 B/s, 发送字节增量, 接收字节增量)`。
    ///
    /// `cur` 为当前网卡列表 `(网卡名, 累计发送字节, 累计接收字节)`，即
    /// `Networks::iter()` 的取值。首次采样、间隔为 0 都没有可用的分母，速率记 0
    /// （不 panic、不除零），基线照常建立。
    ///
    /// **同时返回未归一化的字节增量**：速率用于展示与卡顿判定，字节增量用于
    /// 累计流量统计。两者不可互相换算——只有字节增量求和才能还原真实传输量，
    /// 而速率列求和只有在间隔恰好 1s 时才等于字节数。
    fn sample<'a, I>(&mut self, now: std::time::Instant, cur: I) -> (u64, u64, u64, u64)
    where
        I: IntoIterator<Item = (&'a str, u64, u64)>,
    {
        let mut sent = 0u64;
        let mut recv = 0u64;
        // 基线整体重建：当前列表即新基线，`refresh(true)` 移除的网卡自然被丢弃；
        // 新出现的网卡查不到旧值 → 本次不计增量，只建立基线。
        // 每次采样重建一张网卡表（通常不到 10 项），这点分配相对本函数每秒一次的
        // 调用频率可忽略，换来的是「基线始终等于上一帧网卡列表」这个不变量。
        let mut next: HashMap<String, (u64, u64)> = HashMap::new();
        for (name, cur_sent, cur_recv) in cur {
            if let Some(&(prev_sent, prev_recv)) = self.prev.get(name) {
                // 计数器回退（驱动重载 / 适配器重置）按 0 计，不产生反向或巨大增量。
                sent = sent.saturating_add(cur_sent.saturating_sub(prev_sent));
                recv = recv.saturating_add(cur_recv.saturating_sub(prev_recv));
            }
            next.insert(name.to_owned(), (cur_sent, cur_recv));
        }
        self.prev = next;

        let dt_secs = match self.last_at {
            Some(last) => now.saturating_duration_since(last).as_secs_f64(),
            None => 0.0,
        };
        self.last_at = Some(now);
        if dt_secs <= 0.0 {
            // 无分母：速率记 0，但字节增量照常上报（累计统计不依赖 dt）
            return (0, 0, sent, recv);
        }
        let dt_secs = dt_secs.max(MIN_NET_SAMPLE_INTERVAL_SECS);
        (
            (sent as f64 / dt_secs) as u64,
            (recv as f64 / dt_secs) as u64,
            sent,
            recv,
        )
    }
}

pub struct Collector {
    sys: System,
    networks: Networks,
    /// 网络速率基线（按网卡身份差分 + 实际间隔归一化，见 [`NetRateBaseline`]）
    net_baseline: NetRateBaseline,
    tick: u32,
    disk_pdh: Option<DiskPdh>,
    commit_pdh: Option<CommitPdh>,
    paging_pdh: Option<PagingPdh>,
    /// 系统级信号采样器（F-RC2）：磁盘繁忙度 + DPC/中断/上下文切换
    sys_pdh: Option<SysPdh>,
    /// F-RC14-a/b：进程指纹采样器（句柄/GDI/USER/进程级 IO 速率）
    fingerprint: ProcessFingerprintSampler,
    /// WMI 慢通道连接缓存：COM 初始化 + 名空间连接每次开销可观（毫秒级），
    /// 复用同一连接；初始化/查询失败时置 None，下个慢通道 tick 自动重连。
    wmi_con: Option<WMIConnection>,
}

impl Collector {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        sys.refresh_all();
        // 基线计时点取在网卡计数读取**之前**：分母略大于真实窗口（差异只是一次
        // 网卡刷新的耗时，毫秒级），宁可轻微低估速率，也不高估。
        let net_baseline_at = std::time::Instant::now();
        let networks = Networks::new_with_refreshed_list();
        // 预置网络速率基线：取刚刷新到的累计计数 + 此刻的 `Instant` 作起点，使首帧
        // collect 也有**可计时**的基线，按真实间隔归一化（`process` 子命令正是
        // new() 后睡 250ms 再采一帧；不预置的话这一帧只能报 0，白丢一次读数）。
        // 时间戳与计数在同一时刻取，故构造期后续初始化（WMI/COM 可能要几百毫秒到
        // 几秒）会正确地算进首帧的速率窗口，而不是被漏掉或放大。
        let mut net_baseline = NetRateBaseline::new();
        // 只建基线、不取速率（构造点没有"上一帧"可比较）
        let _ = net_baseline.sample(
            net_baseline_at,
            networks.iter().map(|(name, data)| {
                (
                    name.as_str(),
                    data.total_transmitted(),
                    data.total_received(),
                )
            }),
        );

        let disk_pdh = DiskPdh::new();
        let commit_pdh = CommitPdh::new();
        let paging_pdh = PagingPdh::new();
        let sys_pdh = SysPdh::new();

        // WMI 连接缓存：服务循环单线程持有；失败静默降级（None），慢通道按 tick 重试
        let wmi_con = match WMIConnection::new() {
            Ok(c) => Some(c),
            Err(e) => {
                warn!("WMI 连接初始化失败（慢通道降级，稍后自动重试）: {}", e);
                None
            }
        };

        Self {
            sys,
            networks,
            net_baseline,
            tick: 0,
            disk_pdh,
            commit_pdh,
            paging_pdh,
            sys_pdh,
            fingerprint: ProcessFingerprintSampler::new(),
            wmi_con,
        }
    }

    /// 兼容入口：完整采集（含 top_processes 快照）。
    /// 等价于 `collect_with(true)`，现有调用方（测试等）行为不变。
    pub fn collect(&mut self) -> Sample {
        self.collect_with(true)
    }

    /// 采集一帧系统指标。
    ///
    /// 资源优化：每 tick 只刷新本帧真正消费的轻量指标（CPU 使用率、内存、网卡速率），
    /// 不再调用 `refresh_all()`——后者每秒全量枚举全部进程 / 磁盘卷 / 网卡列表，
    /// 是常驻服务 CPU 占用的最大单项开销。
    ///
    /// 进程表按 [`PROCESS_REFRESH_EVERY_TICKS`] 低频节拍刷新，保持 per-process
    /// cpu_usage 增量基线新鲜；卡顿帧强制刷新一次。
    ///
    /// `need_processes == false` 时跳过全进程遍历构建 top_processes（空列表）——
    /// 平时（无卡顿）detector 不消费它，省掉每 tick 的进程排序开销；
    /// 卡顿进行中或刚结束一帧才需要快照（见 `Detector::needs_process_snapshot`）。
    pub fn collect_with(&mut self, need_processes: bool) -> Sample {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.networks.refresh(true);
        // 网速归一化的计时点：紧跟 refresh(true) 之后取，使「两次采集的实际间隔」
        // 与「两次网卡计数读取之间的窗口」对齐（放到 tick 末尾取会让分母少算本帧
        // 前面几项刷新耗时，速率被轻微高估）。
        let net_sampled_at = std::time::Instant::now();

        let tick = self.tick;
        self.tick = self.tick.wrapping_add(1);

        // 进程表低频刷新（维持 cpu_usage 基线）；卡顿帧强制刷新，归因取最新读数。
        if need_processes || tick % PROCESS_REFRESH_EVERY_TICKS == 0 {
            self.sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        }

        let cpu_usage = self.sys.global_cpu_usage();
        let cpu_per_core: Vec<f32> = self.sys.cpus().iter().map(|c| c.cpu_usage()).collect();

        let mem_total = self.sys.total_memory();
        let mem_used = self.sys.used_memory();
        let mem_available = self.sys.available_memory();
        let mem_total_mb = mem_total / (1024 * 1024);
        let mem_used_mb = mem_used / (1024 * 1024);
        let mem_available_mb = mem_available / (1024 * 1024);
        let mem_usage_percent = if mem_total > 0 {
            (mem_used as f32 / mem_total as f32) * 100.0
        } else {
            0.0
        };

        let swap_total = self.sys.total_swap();
        let swap_used = self.sys.used_swap();
        let swap_usage_percent = if swap_total > 0 {
            (swap_used as f32 / swap_total as f32) * 100.0
        } else {
            0.0
        };

        // 累计总量：所有网卡的「OS 自开机累计」加总，语义保持不变
        // （refresh(true) 已移除消失的网卡，故这里只统计当前在线网卡）。
        let mut net_sent_total = 0u64;
        let mut net_recv_total = 0u64;
        for (_name, data) in self.networks.iter() {
            net_sent_total += data.total_transmitted();
            net_recv_total += data.total_received();
        }
        // 速率：按网卡身份差分累计计数，再除以**实际**采样间隔归一化为 B/s
        // （见 [`NetRateBaseline`]）。基线复制出本轮网卡列表作为下一帧的差分起点，
        // 网卡表通常不到 10 项，这点分配相对 sysinfo 刷新开销可忽略。
        let (net_sent_bps, net_recv_bps, net_sent_bytes_delta, net_recv_bytes_delta) =
            self.net_baseline.sample(
            net_sampled_at,
            self.networks.iter().map(|(name, data)| {
                (
                    name.as_str(),
                    data.total_transmitted(),
                    data.total_received(),
                )
            }),
        );

        // 进程计数：读上次进程表刷新的缓存长度（≤ PROCESS_REFRESH_EVERY_TICKS 陈旧）。
        // 该字段只落库展示 / 快照输出，不参与检测判定，陈旧无害。
        let process_count = self.sys.processes().len();

        // Disk I/O: sampled every tick via PDH (accurate, never 0 due to the
        // old every-5-tick WMI bug).
        let (disk_read_bps, disk_write_bps) = match &self.disk_pdh {
            Some(d) => d.sample(),
            None => (0, 0),
        };

        // 提交电荷（commit charge）：瞬时计数器，每 tick 采样。
        let (commit_bytes, commit_limit) = match &self.commit_pdh {
            Some(c) => c.sample(),
            None => (0, 0),
        };

        // 分页活动速率（Page Reads/sec）：速率计数器，每 tick 采样。
        let page_reads_per_sec = match &self.paging_pdh {
            Some(p) => p.sample(),
            None => 0.0,
        };

        // 系统级信号（F-RC2）：磁盘繁忙度 + DPC/中断/上下文切换，每 tick 采样。
        let sys = match &self.sys_pdh {
            Some(s) => s.sample(),
            None => SysSample::default(),
        };

        // 慢通道（WMI）：频率/温度每 SLOW_FREQ_TEMP_TICKS 一次；GPU 查询最贵，
        // 单独放宽到 SLOW_GPU_TICKS。未到节拍的帧相应字段为 None（与既有行为一致）。
        let (cpu_freq, cpu_temp) = if tick % SLOW_FREQ_TEMP_TICKS == 0 {
            self.collect_wmi_freq_temp()
        } else {
            (None, None)
        };
        let gpu_usage = if tick % SLOW_GPU_TICKS == 0 {
            self.collect_wmi_gpu()
        } else {
            None
        };

        // 进程快照：取 top by CPU 与 top by 内存的并集（去重），最多 12 个，
        // 用于卡顿 culprit 归因（detector 在卡顿持续期间累积，结束时提取 top）。
        // 非卡顿时跳过（need_processes == false），省掉每 tick 的全进程遍历排序。
        let top_processes = if need_processes {
            self.collect_top_processes()
        } else {
            Vec::new()
        };

        Sample {
            timestamp: Utc::now(),
            cpu_usage,
            cpu_per_core,
            cpu_freq_mhz: cpu_freq,
            mem_usage_percent,
            mem_used_mb,
            mem_total_mb,
            mem_available_mb,
            swap_usage_percent,
            commit_bytes,
            commit_limit,
            page_reads_per_sec,
            disk_read_bps,
            disk_write_bps,
            disk_busy_percent: sys.disk_busy_percent,
            disk_avg_io_ms: sys.disk_avg_io_ms,
            dpc_percent: sys.dpc_percent,
            interrupt_percent: sys.interrupt_percent,
            context_switches_per_sec: sys.context_switches_per_sec,
            net_sent_bps,
            net_recv_bps,
            net_sent_bytes: net_sent_bytes_delta,
            net_recv_bytes: net_recv_bytes_delta,
            net_sent_total,
            net_recv_total,
            gpu_usage,
            cpu_temp,
            gpu_temp: None,
            process_count,
            thread_count: 0,
            top_processes,
        }
    }

    /// 从 `sysinfo::System` 取 top 进程快照（CPU / 内存维度各取前 8，去重合并最多 12）。
    ///
    /// 资源优化：先用轻量 `(pid, cpu, mem)` 三元组完成双维度选取，只为入选的 ≤12 个
    /// 进程物化 [`ProcessBrief`]（名字字符串分配是大头），不再为全部进程（数百个）
    /// 各建一份完整结构——消除卡顿帧的分配毛刺。
    ///
    /// sysinfo 0.39：`process.memory()` 返回字节，`/ (1024*1024)` 转 MB；
    /// `process.cpu_usage()` 为全局 CPU 百分比；`pid.as_u32()` 取进程 ID。
    fn collect_top_processes(&mut self) -> Vec<ProcessBrief> {
        let picks: Vec<(u32, f32, u64)> = self
            .sys
            .processes()
            .iter()
            .map(|(pid, p)| (pid.as_u32(), p.cpu_usage(), p.memory() / (1024 * 1024)))
            .collect();
        let chosen = select_top_pid_order(picks, 8, 8, 12);

        // 仅物化入选 pid 的 Brief（第二次查表只看 ≤12 个条目）
        let procs = self.sys.processes();
        let mut top: Vec<ProcessBrief> = chosen
            .iter()
            .filter_map(|&pid| {
                let p = procs.get(&sysinfo::Pid::from_u32(pid))?;
                Some(ProcessBrief {
                    pid,
                    name: p.name().to_string_lossy().into_owned(),
                    cpu_usage: p.cpu_usage(),
                    mem_used_mb: p.memory() / (1024 * 1024),
                    ..Default::default()
                })
            })
            .collect();

        // F-RC14-a/b：仅对进入 top 的进程采样软件指纹（限频、一次性打开）。
        // IO 速率需跨帧差分，故非卡顿帧（不调本函数）不更新基线，避免陈旧计数污染。
        let pids: Vec<u32> = top.iter().map(|p| p.pid).collect();
        let fps = self.fingerprint.sample(&self.sys, &pids);
        for p in top.iter_mut() {
            if let Some(fp) = fps.get(&p.pid) {
                fp.apply_to(p);
            }
        }
        top
    }

    /// 取缓存的 WMI 连接；缺失/失效时现场重建一次。返回 None 表示不可用。
    /// COM 初始化 + 名空间连接是毫秒级开销，复用同一连接是慢通道降耗的主体。
    fn wmi_conn(&mut self) -> Option<&WMIConnection> {
        if self.wmi_con.is_none() {
            self.wmi_con = WMIConnection::new().ok();
        }
        self.wmi_con.as_ref()
    }

    /// CPU 频率 + 温度（单行查询，每 SLOW_FREQ_TEMP_TICKS 采样一次）。
    fn collect_wmi_freq_temp(&mut self) -> (Option<f32>, Option<f32>) {
        let wmi_con = match self.wmi_conn() {
            Some(c) => c,
            None => {
                warn!("WMI connection unavailable (reconnect failed), freq/temp skipped");
                return (None, None);
            }
        };

        let cpu_freq = wmi_con
            .raw_query("SELECT CurrentClockSpeed FROM Win32_Processor")
            .ok()
            .and_then(|r: Vec<HashMap<String, Variant>>| r.first().cloned())
            .and_then(|row| {
                if let Some(Variant::UI4(v)) = row.get("CurrentClockSpeed") {
                    Some(*v as f32)
                } else {
                    None
                }
            });
        let cpu_temp = wmi_con
            .raw_query("SELECT CurrentTemperature FROM Win32_PerfFormattedData_ThermalZoneInformation")
            .ok()
            .and_then(|r: Vec<HashMap<String, Variant>>| r.first().cloned())
            .and_then(|row| {
                if let Some(Variant::UI4(v)) = row.get("CurrentTemperature") {
                    Some((*v as f32) / 10.0 - 273.15)
                } else {
                    None
                }
            });

        // 诊断：温度查询成功连接但无数据（本机无热区 / WMI 类不可用）时显式告警，
        // 避免 cpu_temp 静默恒为 None（此前无任何日志，属于假阴性）。
        if cpu_temp.is_none() {
            warn!("WMI 温度查询无数据：cpu_temp 将保持 None（连接成功但热区/WMI 类可能不可用）");
        }

        (cpu_freq, cpu_temp)
    }

    /// GPU 利用率（GPU Engine 多行聚合，最贵的慢通道查询，每 SLOW_GPU_TICKS 一次）。
    fn collect_wmi_gpu(&mut self) -> Option<f32> {
        let wmi_con = match self.wmi_conn() {
            Some(c) => c,
            None => {
                warn!("WMI connection unavailable (reconnect failed), gpu skipped");
                return None;
            }
        };

        // 正确的类是 Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine：
        // 每个 GPU 引擎一行，把 UtilizationPercentage 全部求和后封顶 100%。
        wmi_con
            .raw_query(
                "SELECT UtilizationPercentage \\
                 FROM Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine",
            )
            .ok()
            .and_then(|r: Vec<HashMap<String, Variant>>| {
                let per_engine: Vec<Option<u64>> = r
                    .iter()
                    .map(|row| match row.get("UtilizationPercentage") {
                        Some(Variant::UI8(v)) => Some(*v),
                        Some(Variant::UI4(v)) => Some(*v as u64),
                        _ => None,
                    })
                    .collect();
                aggregate_gpu_utilization(&per_engine)
            })
    }
}

/// 轻量双维度 top 选取：与 [`ProcessBrief::merge_top`] 的 pid 序列语义一致——
/// CPU 降序取前 `cpu_take`、内存降序取前 `mem_take`，按该顺序去重合并至 `max`。
/// 输入为 `(pid, cpu_usage, mem_mb)` 三元组，调用方无需先物化完整 Brief。
fn select_top_pid_order(
    mut picks: Vec<(u32, f32, u64)>,
    cpu_take: usize,
    mem_take: usize,
    max: usize,
) -> Vec<u32> {
    picks.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
    let mut chosen: Vec<u32> = picks.iter().take(cpu_take).map(|p| p.0).collect();
    picks.sort_by(|a, b| b.2.cmp(&a.2));
    for p in picks.iter().take(mem_take) {
        if !chosen.contains(&p.0) {
            chosen.push(p.0);
        }
        if chosen.len() >= max {
            break;
        }
    }
    chosen.truncate(max);
    chosen
}

/// 聚合各 GPU 引擎的利用率：累加并封顶 100%。
///
/// - 无引擎（空数组）→ `None`（无法从 WMI 拿到数据）
/// - 单引擎 → 该引擎值（封顶 100）
/// - 多引擎 → 求和（封顶 100），兼容 UI8 / UI4 混用
/// - 某引擎取不到值（`None`）→ 视作 0 参与累加，不丢弃其它引擎
pub fn aggregate_gpu_utilization(per_engine: &[Option<u64>]) -> Option<f32> {
    if per_engine.is_empty() {
        return None;
    }
    let sum: u64 = per_engine
        .iter()
        .fold(0u64, |acc, v| acc.saturating_add(v.unwrap_or(0)));
    Some((sum as f32).min(100.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 选取语义与 ProcessBrief::merge_top 对齐：CPU 维度优先、内存补位去重、上限截断。
    #[test]
    fn select_top_pid_order_matches_merge_top_semantics() {
        // CPU: p1(90) p2(80) p3(70)；内存: p3 最大 → p3 已在 CPU 位次中不重复
        let picks = vec![(1, 90.0, 100), (2, 80.0, 200), (3, 70.0, 900)];
        assert_eq!(select_top_pid_order(picks, 2, 2, 12), vec![1, 2, 3]);

        // 内存补位：p4/p5 不在 CPU 前二，按内存降序追加
        let picks = vec![(1, 90.0, 10), (2, 80.0, 20), (4, 5.0, 800), (5, 4.0, 700)];
        assert_eq!(select_top_pid_order(picks, 2, 2, 12), vec![1, 2, 4, 5]);

        // 上限截断：CPU 前 8 + 内存补位最多到 max=12
        let picks: Vec<(u32, f32, u64)> = (1..=20)
            .map(|i| (i as u32, 100.0 - i as f32, (i as u64) * 10))
            .collect();
        let out = select_top_pid_order(picks, 8, 8, 12);
        assert_eq!(out.len(), 12);
        // 前 8 个必为 CPU 位次（pid 1..=8）
        assert_eq!(&out[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    /// 空输入与不足额输入的退化行为。
    #[test]
    fn select_top_pid_order_handles_small_input() {
        assert!(select_top_pid_order(Vec::new(), 8, 8, 12).is_empty());
        let picks = vec![(7, 1.0, 1)];
        assert_eq!(select_top_pid_order(picks, 8, 8, 12), vec![7]);
    }

    #[test]
    fn collector_new() {
        let collector = Collector::new();
        assert_eq!(collector.tick, 0);
    }

    #[test]
    fn collector_collect_returns_valid_sample() {
        let mut collector = Collector::new();
        let sample = collector.collect();

        assert!(sample.cpu_usage >= 0.0 && sample.cpu_usage <= 100.0);
        assert!(sample.mem_total_mb > 0);
        assert!(sample.process_count > 0);
    }

    #[test]
    fn collector_collect_increments_tick() {
        let mut collector = Collector::new();
        assert_eq!(collector.tick, 0);
        collector.collect();
        assert_eq!(collector.tick, 1);
        collector.collect();
        assert_eq!(collector.tick, 2);
    }

    #[test]
    fn collector_collect_covers_per_core() {
        let mut collector = Collector::new();
        let sample = collector.collect();
        assert!(!sample.cpu_per_core.is_empty());
        for usage in &sample.cpu_per_core {
            assert!(*usage >= 0.0 && *usage <= 100.0);
        }
    }

    /// `collect_with(false)`：非卡顿时跳过 top_processes 构建（空列表）；
    /// `collect_with(true)`：完整快照（真实进程数 > 0）。
    #[test]
    fn collector_collect_with_controls_top_processes() {
        let mut collector = Collector::new();

        let sparse = collector.collect_with(false);
        assert!(sparse.top_processes.is_empty(), "非卡顿帧不应构建 top_processes");

        let full = collector.collect_with(true);
        assert!(
            !full.top_processes.is_empty(),
            "卡顿帧应构建 top_processes（真实进程数 > 0）"
        );
    }

    /// F-RC2：每 tick 采样的系统级信号字段应存在且为有限非负数
    /// （PDH 不可用时回落 0.0，不崩溃）。
    #[test]
    fn collector_collect_includes_sys_signals() {
        let mut collector = Collector::new();
        let sample = collector.collect();

        // 全部有限、非负（磁盘繁忙度/IO 延迟/DPC/中断/上下文切换）
        for v in [
            sample.disk_busy_percent,
            sample.disk_avg_io_ms,
            sample.dpc_percent,
            sample.interrupt_percent,
            sample.context_switches_per_sec,
        ] {
            assert!(v.is_finite(), "系统信号应为有限值，got: {}", v);
            assert!(v >= 0.0, "系统信号应非负，got: {}", v);
        }
        // 磁盘繁忙度上限 100%（% Disk Time 不可能超过 100）
        assert!(
            sample.disk_busy_percent <= 100.0,
            "磁盘繁忙度不应超过 100%，got: {}",
            sample.disk_busy_percent
        );
    }

    // ===== aggregate_gpu_utilization（P2 GPU 采集，纯逻辑）=====

    #[test]
    fn gpu_empty_returns_none() {
        assert_eq!(aggregate_gpu_utilization(&[]), None);
    }

    #[test]
    fn gpu_single_engine() {
        assert_eq!(aggregate_gpu_utilization(&[Some(42)]), Some(42.0));
    }

    #[test]
    fn gpu_multi_engine_sum() {
        // 两个引擎 30 + 40 = 70
        assert_eq!(aggregate_gpu_utilization(&[Some(30), Some(40)]), Some(70.0));
    }

    #[test]
    fn gpu_caps_at_100() {
        // 三个引擎 50 + 40 + 30 = 120 → 封顶 100
        assert_eq!(
            aggregate_gpu_utilization(&[Some(50), Some(40), Some(30)]),
            Some(100.0)
        );
    }

    #[test]
    fn gpu_missing_engine_treated_as_zero() {
        // 一个引擎取不到值（None）视作 0，不丢弃其它引擎
        assert_eq!(
            aggregate_gpu_utilization(&[Some(30), None, Some(40)]),
            Some(70.0)
        );
    }

    #[test]
    fn gpu_all_missing_returns_zero() {
        // 全部取不到值 → 0%（有引擎但无数据）
        assert_eq!(aggregate_gpu_utilization(&[None, None]), Some(0.0));
    }

    #[test]
    fn gpu_overflow_saturates() {
        // u64 溢出用 saturating 语义 → 封顶 100
        assert_eq!(
            aggregate_gpu_utilization(&[Some(u64::MAX), Some(u64::MAX)]),
            Some(100.0)
        );
    }

    // ===== NetRateBaseline：按身份差分 + 实际间隔归一化 =====

    /// 间隔归一化：2 秒内收到 2 MB 应为 1 MB/s，而不是把 2 MB 当 B/s 落库。
    #[test]
    fn net_rate_normalized_by_actual_interval() {
        use std::time::{Duration, Instant};

        let mut b = NetRateBaseline::new();
        let t0 = Instant::now();
        // 首采：只建基线，无分母 → 0
        let (sent, recv, ..) = b.sample(t0, [("eth0", 1_000_000u64, 10_000u64)]);
        assert_eq!((sent, recv), (0, 0), "首次采样无基线，速率应为 0");

        // 2 秒后：发送 +2MB、接收 +4MB → 1MB/s、2MB/s
        let t1 = t0 + Duration::from_secs(2);
        let (sent, recv, ..) = b.sample(t1, [("eth0", 3_000_000u64, 4_010_000u64)]);
        assert_eq!(sent, 1_000_000, "2s/2MB 应归一化为 1MB/s");
        assert_eq!(recv, 2_000_000, "2s/4MB 应归一化为 2MB/s");
    }

    /// 间隔为 0（同一时刻连采两次）不得除零 panic，速率记 0。
    #[test]
    fn net_rate_zero_interval_is_safe() {
        use std::time::Instant;

        let mut b = NetRateBaseline::new();
        let t0 = Instant::now();
        b.sample(t0, [("eth0", 1_000u64, 1_000u64)]);
        let (sent, recv, ..) = b.sample(t0, [("eth0", 9_000u64, 9_000u64)]);
        assert_eq!((sent, recv), (0, 0), "间隔为 0 时速率记 0，不除零");
    }

    /// 网卡新增：新网卡自开机累计的历史字节不得计入本次增量（旧加总口径会跳涨）。
    #[test]
    fn net_rate_new_interface_does_not_spike() {
        use std::time::{Duration, Instant};

        let mut b = NetRateBaseline::new();
        let t0 = Instant::now();
        b.sample(t0, [("eth0", 1_000u64, 1_000u64)]);

        // 1 秒后：eth0 只涨 500 B；新增 tap0 带着 100 MB 历史累计
        let t1 = t0 + Duration::from_secs(1);
        let (sent, recv, ..) = b.sample(
            t1,
            [
                ("eth0", 1_500u64, 2_500u64),
                ("tap0", 100_000_000u64, 100_000_000u64),
            ],
        );
        assert_eq!(sent, 500, "新网卡的历史累计不应计入增量");
        assert_eq!(recv, 1_500, "既有网卡的真实增量必须保留");
    }

    /// 网卡消失：不得因为总和下降把其余网卡的真实增量截成 0（旧 saturating_sub 行为）。
    #[test]
    fn net_rate_interface_disappear_does_not_truncate() {
        use std::time::{Duration, Instant};

        let mut b = NetRateBaseline::new();
        let t0 = Instant::now();
        b.sample(
            t0,
            [
                ("eth0", 1_000u64, 1_000u64),
                ("eth1", 1_000_000u64, 1_000_000u64),
            ],
        );

        // 1 秒后 eth1（大累计）消失，eth0 涨了 500 B：消失的网卡不再参与差分，
        // eth0 的增量应完整保留，而不是被总和下降截成 0。
        let t1 = t0 + Duration::from_secs(1);
        let (sent, recv, ..) = b.sample(t1, [("eth0", 1_500u64, 2_500u64)]);
        assert_eq!(sent, 500, "网卡消失不应截断其它网卡的增量");
        assert_eq!(recv, 1_500);
    }

    /// 计数器回退（驱动重载 / 适配器重置）：按 0 计，不产生反向或巨额增量。
    #[test]
    fn net_rate_counter_reset_clamped() {
        use std::time::{Duration, Instant};

        let mut b = NetRateBaseline::new();
        let t0 = Instant::now();
        b.sample(t0, [("eth0", 5_000_000u64, 5_000_000u64)]);
        let t1 = t0 + Duration::from_secs(1);
        let (sent, recv, ..) = b.sample(t1, [("eth0", 100u64, 100u64)]);
        assert_eq!((sent, recv), (0, 0), "计数回退应钳为 0");
    }

    /// 真实采集路径：`new()` 预置基线后连续采集不得 panic（分母是真实间隔，
    /// 不是标称周期），且归一化后的速率不会出现荒谬量级。
    ///
    /// 这里刻意不断言累计总量的单调性：总量语义是「当前在线网卡的 OS 自开机累计
    /// 加总」，测试期间若有虚拟适配器上下线，总量可以合法下降，断言单调会变成
    /// 偶发失败。
    #[test]
    fn collector_net_rate_sampling_is_stable() {
        let mut collector = Collector::new();
        let _first = collector.collect_with(false);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let second = collector.collect_with(false);

        // 50ms 窗口就算跑满万兆也只有约 1.25 GB/s，10 GB/s 是宽松的荒诞上限。
        for (name, v) in [("sent", second.net_sent_bps), ("recv", second.net_recv_bps)] {
            assert!(
                v < 10_000_000_000,
                "{} 速率不应出现荒谬量级，got: {} B/s",
                name,
                v
            );
        }
    }
}
