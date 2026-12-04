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


const PROCESS_REFRESH_EVERY_TICKS: u32 = 5;


const SLOW_FREQ_TEMP_TICKS: u32 = 5;


const SLOW_GPU_TICKS: u32 = 15;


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


            PdhCollectQueryData(query);

            Some(Self {
                query,
                read_counter,
                write_counter,
            })
        }
    }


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


struct ProcessFingerprintSampler {

    io_prev: HashMap<u32, (u64, u64)>,

    io_last: Option<std::time::Instant>,
}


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


    fn open_process(pid: u32) -> Option<HANDLE> {
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok() }
    }


    fn handle_count(h: HANDLE) -> Option<u32> {
        unsafe {
            let mut n = 0u32;
            GetProcessHandleCount(h, &mut n).ok()?;
            Some(n)
        }
    }


    fn gdi_objects(h: HANDLE) -> u32 {
        unsafe { GetGuiResources(h, GR_GDIOBJECTS) }
    }


    fn user_objects(h: HANDLE) -> u32 {
        unsafe { GetGuiResources(h, GR_USEROBJECTS) }
    }


    fn io_bytes(h: HANDLE) -> Option<(u64, u64)> {
        unsafe {
            let mut io = IO_COUNTERS::default();
            GetProcessIoCounters(h, &mut io).ok()?;
            Some((io.ReadTransferCount, io.WriteTransferCount))
        }
    }


    fn sample(&mut self, sys: &System, pids: &[u32]) -> HashMap<u32, ProcessFingerprint> {
        let now = std::time::Instant::now();
        let elapsed = self.io_last.map(|t| t.elapsed().as_secs_f64());
        let mut out = HashMap::new();
        for &pid in pids {
            let mut fp = ProcessFingerprint::default();

            if let Some(proc) = sys.process(sysinfo::Pid::from_u32(pid)) {
                fp.exe_path = proc.exe().map(|p| p.to_string_lossy().into_owned());
            }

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


            PdhCollectQueryData(query);

            Some(Self {
                query,
                committed_counter,
                limit_counter,
            })
        }
    }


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


            PdhCollectQueryData(query);

            Some(Self { query, counter })
        }
    }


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


pub(crate) fn probe_foreground_window_frozen(timeout_ms: u32) -> bool {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return false;
        }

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


            return GetLastError() == ERROR_TIMEOUT;
        }

        false
    }
}


const MIN_NET_SAMPLE_INTERVAL_SECS: f64 = 0.001;


struct NetRateBaseline {

    last_at: Option<std::time::Instant>,

    prev: HashMap<String, (u64, u64)>,
}

impl NetRateBaseline {
    fn new() -> Self {
        Self {
            last_at: None,
            prev: HashMap::new(),
        }
    }


    fn sample<'a, I>(&mut self, now: std::time::Instant, cur: I) -> (u64, u64, u64, u64)
    where
        I: IntoIterator<Item = (String, u64, u64)>,
    {
        let mut sent = 0u64;
        let mut recv = 0u64;


        let mut next: HashMap<String, (u64, u64)> = HashMap::new();
        for (name, cur_sent, cur_recv) in cur {
            if let Some(&(prev_sent, prev_recv)) = self.prev.get(&name) {

                sent = sent.saturating_add(cur_sent.saturating_sub(prev_sent));
                recv = recv.saturating_add(cur_recv.saturating_sub(prev_recv));
            }
            next.insert(name, (cur_sent, cur_recv));
        }
        self.prev = next;

        let dt_secs = match self.last_at {
            Some(last) => now.saturating_duration_since(last).as_secs_f64(),
            None => 0.0,
        };
        self.last_at = Some(now);
        if dt_secs <= 0.0 {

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

    net_baseline: NetRateBaseline,
    tick: u32,
    disk_pdh: Option<DiskPdh>,
    commit_pdh: Option<CommitPdh>,
    paging_pdh: Option<PagingPdh>,

    sys_pdh: Option<SysPdh>,

    fingerprint: ProcessFingerprintSampler,


    wmi_con: Option<WMIConnection>,
}

impl Collector {
    pub fn new() -> Self {
        let mut sys = System::new_all().expect("System 初始化失败");
        sys.refresh_all();


        let net_baseline_at = std::time::Instant::now();
        let networks = Networks::new_with_refreshed_list().expect("Networks 初始化失败");


        let mut net_baseline = NetRateBaseline::new();

        let _ = net_baseline.sample(
            net_baseline_at,
            networks.iter().map(|(name, data)| {
                (
                    name.to_string_lossy().into_owned(),
                    data.total_transmitted(),
                    data.total_received(),
                )
            }),
        );

        let disk_pdh = DiskPdh::new();
        let commit_pdh = CommitPdh::new();
        let paging_pdh = PagingPdh::new();
        let sys_pdh = SysPdh::new();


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


    pub fn collect(&mut self) -> Sample {
        self.collect_with(true)
    }


    pub fn collect_with(&mut self, need_processes: bool) -> Sample {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.networks.refresh(true);


        let net_sampled_at = std::time::Instant::now();

        let tick = self.tick;
        self.tick = self.tick.wrapping_add(1);


        if need_processes || tick % PROCESS_REFRESH_EVERY_TICKS == 0 {
            self.sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        }

        let cpu_usage = self.sys.global_cpu_usage();
        let cpu_per_core: Vec<f32> = self.sys.cpus().iter().map(|c| c.usage()).collect();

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


        let mut net_sent_total = 0u64;
        let mut net_recv_total = 0u64;
        for (_name, data) in self.networks.iter() {
            net_sent_total += data.total_transmitted();
            net_recv_total += data.total_received();
        }


        let (net_sent_bps, net_recv_bps, net_sent_bytes_delta, net_recv_bytes_delta) =
            self.net_baseline.sample(
            net_sampled_at,
            self.networks.iter().map(|(name, data)| {
                (
                    name.to_string_lossy().into_owned(),
                    data.total_transmitted(),
                    data.total_received(),
                )
            }),
        );


        let process_count = self.sys.processes().len();


        let (disk_read_bps, disk_write_bps) = match &self.disk_pdh {
            Some(d) => d.sample(),
            None => (0, 0),
        };


        let (commit_bytes, commit_limit) = match &self.commit_pdh {
            Some(c) => c.sample(),
            None => (0, 0),
        };


        let page_reads_per_sec = match &self.paging_pdh {
            Some(p) => p.sample(),
            None => 0.0,
        };


        let sys = match &self.sys_pdh {
            Some(s) => s.sample(),
            None => SysSample::default(),
        };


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


        let top_processes = if need_processes {
            self.collect_top_processes()
        } else {
            Vec::new()
        };

        Sample {
            timestamp: Utc::now(),
            cpu_usage_percent: cpu_usage,
            cpu_per_core_percent: cpu_per_core,
            cpu_freq_mhz: cpu_freq,
            mem_usage_percent,
            mem_used_mb,
            mem_total_mb,
            mem_available_mb,
            swap_usage_percent,
            commit_bytes,
            commit_limit_bytes: commit_limit,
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
            net_sent_delta_bytes: net_sent_bytes_delta,
            net_recv_delta_bytes: net_recv_bytes_delta,
            net_sent_cumulative_bytes: net_sent_total,
            net_recv_cumulative_bytes: net_recv_total,
            gpu_usage_percent: gpu_usage,
            cpu_temp_celsius: cpu_temp,
            gpu_temp_celsius: None,
            process_count,
            thread_count: 0,
            top_processes,
        }
    }


    fn collect_top_processes(&mut self) -> Vec<ProcessBrief> {
        let picks: Vec<(u32, f32, u64)> = self
            .sys
            .processes()
            .iter()
            .map(|(pid, p)| (pid.as_u32(), p.cpu_usage(), p.memory() / (1024 * 1024)))
            .collect();
        let chosen = select_top_pid_order(picks, 8, 8, 12);


        let procs = self.sys.processes();
        let mut top: Vec<ProcessBrief> = chosen
            .iter()
            .filter_map(|&pid| {
                let p = procs.get(&sysinfo::Pid::from_u32(pid))?;
                Some(ProcessBrief {
                    pid,
                    name: p.name().to_string_lossy().into_owned(),
                    cpu_usage_percent: p.cpu_usage(),
                    mem_used_mb: p.memory() / (1024 * 1024),
                    ..Default::default()
                })
            })
            .collect();


        let pids: Vec<u32> = top.iter().map(|p| p.pid).collect();
        let fps = self.fingerprint.sample(&self.sys, &pids);
        for p in top.iter_mut() {
            if let Some(fp) = fps.get(&p.pid) {
                fp.apply_to(p);
            }
        }
        top
    }


    fn wmi_conn(&mut self) -> Option<&WMIConnection> {
        if self.wmi_con.is_none() {
            self.wmi_con = WMIConnection::new().ok();
        }
        self.wmi_con.as_ref()
    }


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


        if cpu_temp.is_none() {
            warn!("WMI 温度查询无数据：cpu_temp 将保持 None（连接成功但热区/WMI 类可能不可用）");
        }

        (cpu_freq, cpu_temp)
    }


    fn collect_wmi_gpu(&mut self) -> Option<f32> {
        let wmi_con = match self.wmi_conn() {
            Some(c) => c,
            None => {
                warn!("WMI connection unavailable (reconnect failed), gpu skipped");
                return None;
            }
        };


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


pub fn aggregate_gpu_utilization(per_engine: &[Option<u64>]) -> Option<f32> {
    if per_engine.is_empty() {
        return None;
    }
    let sum: u64 = per_engine
        .iter()
        .fold(0u64, |acc, v| acc.saturating_add(v.unwrap_or(0)));
    Some((sum as f32).min(100.0))
}
