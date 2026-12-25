use crate::types::{ProcessBrief, Sample};
use crate::win32::{
    current_cpu_freq_mhz, interface_octets, processor_core_ticks, raw_disk_counters,
    system_memory_stats, system_perf_counters, system_pressure, CoreTick, CpuUsageTable,
    DriveDiskCounters, TableProcess,
};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::{
    GetGuiResources, GetProcessHandleCount, GetProcessIoCounters, OpenProcess,
    QueryFullProcessImageNameW, GR_GDIOBJECTS, GR_USEROBJECTS, IO_COUNTERS, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

const SLOW_FREQ_TEMP_TICKS: u32 = 5;
const MIN_NET_SAMPLE_INTERVAL_SECS: f64 = 0.001;

struct ProcessFingerprintSampler {
    io_prev: HashMap<u32, (u64, u64)>,
    io_last: Option<Instant>,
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

    fn exe_path(h: HANDLE) -> Option<String> {
        unsafe {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
                .ok()?;
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        }
    }

    fn io_bytes(h: HANDLE) -> Option<(u64, u64)> {
        unsafe {
            let mut io = IO_COUNTERS::default();
            GetProcessIoCounters(h, &mut io).ok()?;
            Some((io.ReadTransferCount, io.WriteTransferCount))
        }
    }

    fn sample(&mut self, pids: &[u32]) -> HashMap<u32, ProcessFingerprint> {
        let now = Instant::now();
        let elapsed = self.io_last.map(|t| t.elapsed().as_secs_f64());
        let mut out = HashMap::with_capacity(pids.len());
        for &pid in pids {
            let mut fp = ProcessFingerprint::default();
            if let Some(h) = Self::open_process(pid) {
                fp.exe_path = Self::exe_path(h);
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
        if self.io_prev.len() > 64 {
            self.io_prev.retain(|pid, _| out.contains_key(pid));
        }
        self.io_last = Some(now);
        out
    }
}

#[derive(Default)]
pub struct SysSample {
    pub disk_busy_percent: f32,
    pub disk_avg_io_ms: f32,
    pub dpc_percent: f32,
    pub interrupt_percent: f32,
    pub context_switches_per_sec: f32,
}

#[derive(Default)]
struct CpuBaseline {
    prev: Vec<CoreTick>,
}

impl CpuBaseline {
    fn new() -> Self {
        Self {
            prev: processor_core_ticks(),
        }
    }

    fn sample(&mut self) -> (f32, Vec<f32>, f32, f32) {
        let cur = processor_core_ticks();
        if cur.is_empty() {
            return (0.0, Vec::new(), 0.0, 0.0);
        }
        if self.prev.len() != cur.len() {
            let zeros = vec![0.0; cur.len()];
            self.prev = cur;
            return (0.0, zeros, 0.0, 0.0);
        }
        let mut per_core = Vec::with_capacity(cur.len());
        let mut total_busy = 0u64;
        let mut total_span = 0u64;
        let mut total_dpc = 0u64;
        let mut total_intr = 0u64;

        for (p, c) in self.prev.iter().zip(cur.iter()) {
            let dk = c.kernel.saturating_sub(p.kernel);
            let du = c.user.saturating_sub(p.user);
            let di = c.idle.saturating_sub(p.idle);
            let span = dk.saturating_add(du);
            let busy = span.saturating_sub(di);
            let pct = if span > 0 {
                ((busy as f64 / span as f64) * 100.0).clamp(0.0, 100.0) as f32
            } else {
                0.0
            };
            per_core.push(pct);
            total_busy = total_busy.saturating_add(busy);
            total_span = total_span.saturating_add(span);
            total_dpc = total_dpc.saturating_add(c.dpc.saturating_sub(p.dpc));
            total_intr = total_intr.saturating_add(c.intr.saturating_sub(p.intr));
        }

        self.prev = cur;
        if total_span == 0 {
            return (0.0, per_core, 0.0, 0.0);
        }
        let global = ((total_busy as f64 / total_span as f64) * 100.0).clamp(0.0, 100.0) as f32;
        let dpc_pct = ((total_dpc as f64 / total_span as f64) * 100.0).clamp(0.0, 100.0) as f32;
        let intr_pct = ((total_intr as f64 / total_span as f64) * 100.0).clamp(0.0, 100.0) as f32;
        (global, per_core, dpc_pct, intr_pct)
    }
}

#[derive(Default)]
struct DiskBaseline {
    prev: Option<Vec<DriveDiskCounters>>,
    at: Option<Instant>,
}

// C29: 按单盘 idle_time 计算真实磁盘繁忙率（避免 NVMe 并发队列把 read+write 累加虚高为 100%），并取最忙单盘的繁忙率与延迟
fn compute_disk_metrics(
    prev: &[DriveDiskCounters],
    cur: &[DriveDiskCounters],
    dt_secs: f64,
) -> (u64, u64, f32, f32) {
    if dt_secs <= 0.0 {
        return (0, 0, 0.0, 0.0);
    }
    let mut total_dr = 0u64;
    let mut total_dw = 0u64;
    let mut max_busy_pct = 0.0f32;
    let mut max_avg_io_ms = 0.0f32;
    let wall_100ns = dt_secs * 1e7;

    for c in cur {
        let Some(p) = prev.iter().find(|p| p.drive_index == c.drive_index) else {
            continue;
        };
        let dr = c.read_bytes.saturating_sub(p.read_bytes);
        let dw = c.write_bytes.saturating_sub(p.write_bytes);
        total_dr = total_dr.saturating_add(dr);
        total_dw = total_dw.saturating_add(dw);

        let d_rw = c.active_time_100ns.saturating_sub(p.active_time_100ns);
        let d_ops = c.transfer_count.saturating_sub(p.transfer_count);
        let d_query = c.query_time_100ns.saturating_sub(p.query_time_100ns);
        let d_idle = c.idle_time_100ns.saturating_sub(p.idle_time_100ns);

        let busy_pct = if d_query > 0 && (d_idle > 0 || d_ops > 0) {
            let idle_ratio = (d_idle as f64 / d_query as f64).clamp(0.0, 1.0);
            ((1.0 - idle_ratio) * 100.0) as f32
        } else if wall_100ns > 0.0 {
            ((d_rw as f64 / wall_100ns) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        };
        let avg_io_ms = if d_ops > 0 {
            (d_rw as f64 / 10_000.0 / d_ops as f64).max(0.0) as f32
        } else {
            0.0
        };
        max_busy_pct = max_busy_pct.max(busy_pct);
        max_avg_io_ms = max_avg_io_ms.max(avg_io_ms);
    }

    let r_bps = (total_dr as f64 / dt_secs) as u64;
    let w_bps = (total_dw as f64 / dt_secs) as u64;
    (r_bps, w_bps, max_busy_pct, max_avg_io_ms)
}

impl DiskBaseline {
    fn new() -> Self {
        Self {
            prev: raw_disk_counters(),
            at: Some(Instant::now()),
        }
    }

    fn sample(&mut self) -> (u64, u64, f32, f32) {
        let now = Instant::now();
        let Some(cur) = raw_disk_counters() else {
            return (0, 0, 0.0, 0.0);
        };
        let out = match (&self.prev, self.at) {
            (Some(prev), Some(at)) => {
                let dt = now.saturating_duration_since(at).as_secs_f64();
                compute_disk_metrics(prev, &cur, dt)
            }
            _ => (0, 0, 0.0, 0.0),
        };
        self.prev = Some(cur);
        self.at = Some(now);
        out
    }
}

#[derive(Default)]
struct PerfBaseline {
    prev: Option<(u32, u32)>,
    at: Option<Instant>,
}

impl PerfBaseline {
    fn new() -> Self {
        Self {
            prev: system_perf_counters(),
            at: Some(Instant::now()),
        }
    }

    fn sample(&mut self) -> (f32, f32) {
        let now = Instant::now();
        let Some(cur) = system_perf_counters() else {
            return (0.0, 0.0);
        };
        let out = match (self.prev, self.at) {
            (Some(prev), Some(at)) => {
                let dt = now.saturating_duration_since(at).as_secs_f64();
                if dt <= 0.0 {
                    (0.0, 0.0)
                } else {
                    let dp = cur.0.wrapping_sub(prev.0);
                    let dc = cur.1.wrapping_sub(prev.1);
                    ((dp as f64 / dt) as f32, (dc as f64 / dt) as f32)
                }
            }
            _ => (0.0, 0.0),
        };
        self.prev = Some(cur);
        self.at = Some(now);
        out
    }
}

struct NetRateBaseline {
    last_at: Option<Instant>,
    prev: HashMap<String, (u64, u64)>,
}

impl NetRateBaseline {
    fn new() -> Self {
        Self {
            last_at: None,
            prev: HashMap::new(),
        }
    }

    fn sample<I>(&mut self, now: Instant, cur: I) -> (u64, u64, u64, u64)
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
    cpu: CpuBaseline,
    disk: DiskBaseline,
    perf: PerfBaseline,
    process_table: CpuUsageTable,
    net_baseline: NetRateBaseline,
    tick: u32,
    fingerprint: ProcessFingerprintSampler,


    // C2: 最近一次选中的 top pid，用于卡顿发生前就建立 IO 基线（否则首个 tick 的 IO 速率必为 None）
    last_top_pids: Vec<u32>,
    last_fingerprint_refresh: Option<Instant>,
    last_processes_ok: bool,
    last_sys_handles: Option<u32>,
    last_sys_avail: Option<u64>,
    last_sys_commit: Option<u64>,
    last_process_count: u32,
}

impl Collector {
    pub fn new() -> Self {
        let cpu = CpuBaseline::new();
        let disk = DiskBaseline::new();
        let perf = PerfBaseline::new();
        let mut process_table = CpuUsageTable::default();
        process_table.refresh_counts_and_cpu();

        let net_baseline_at = Instant::now();
        let mut net_baseline = NetRateBaseline::new();
        let _ = net_baseline.sample(net_baseline_at, interface_octets());

        Self {
            cpu,
            disk,
            perf,
            process_table,
            net_baseline,
            tick: 0,
            fingerprint: ProcessFingerprintSampler::new(),
            last_top_pids: Vec::new(),
            last_fingerprint_refresh: None,
            last_processes_ok: false,
            last_sys_handles: None,
            last_sys_avail: None,
            last_sys_commit: None,
            last_process_count: 0,
        }
    }

    pub fn collect(&mut self) -> Sample {
        self.collect_with(true)
    }

    pub fn collect_with(&mut self, need_processes: bool) -> Sample {
        self.collect_with_process_refresh(need_processes, false)
    }

    pub fn collect_with_process_refresh(
        &mut self,
        need_processes: bool,
        refresh_process_table: bool,
    ) -> Sample {
        self.collect_inner(need_processes, refresh_process_table, false)
    }

    pub fn collect_tracking(
        &mut self,
        need_processes: bool,
        refresh_process_table: bool,
    ) -> Sample {
        self.collect_inner(need_processes, refresh_process_table, true)
    }

    pub fn process_rows(&self) -> &[TableProcess] {
        &self.process_table.rows
    }

    pub fn process_cpu(&self) -> &HashMap<u32, f32> {
        &self.process_table.cpu
    }

    pub fn process_cpu_known(&self) -> &HashSet<u32> {
        &self.process_table.cpu_known
    }

    pub fn processes_ok(&self) -> bool {
        self.last_processes_ok
    }

    pub fn sys_handles(&self) -> Option<u32> {
        self.last_sys_handles
    }

    pub fn sys_avail_bytes(&self) -> Option<u64> {
        self.last_sys_avail
    }

    pub fn sys_commit_bytes(&self) -> Option<u64> {
        self.last_sys_commit
    }

    pub fn sampled_process_count(&self) -> u32 {
        self.last_process_count
    }

    fn collect_inner(
        &mut self,
        need_processes: bool,
        refresh_process_table: bool,
        track_all: bool,
    ) -> Sample {
        let (cpu_usage, cpu_per_core, dpc_percent, interrupt_percent) = self.cpu.sample();
        let mem_stats = system_memory_stats();
        self.last_sys_avail = mem_stats.map(|m| m.available_bytes);
        let mem = mem_stats.unwrap_or_default();
        let interfaces = interface_octets();
        let net_sampled_at = Instant::now();

        let tick = self.tick;
        self.tick = self.tick.wrapping_add(1);

        let process_count = if need_processes || refresh_process_table || track_all {
            let ok = self.process_table.refresh();
            self.last_processes_ok = ok && track_all;
            if ok {
                self.process_table.rows.len()
            } else {
                self.process_table.last_count
            }
        } else if tick.is_multiple_of(5) {
            self.last_processes_ok = false;
            self.process_table.refresh_counts_and_cpu()
        } else {
            self.last_processes_ok = false;
            self.process_table.last_count
        };
        self.last_process_count = process_count as u32;

        let mem_total_mb = mem.total_bytes / (1024 * 1024);
        let mem_used_mb = mem.used_bytes / (1024 * 1024);
        let mem_available_mb = mem.available_bytes / (1024 * 1024);
        let mem_usage_percent = if mem.total_bytes > 0 {
            (mem.used_bytes as f32 / mem.total_bytes as f32) * 100.0
        } else {
            0.0
        };
        let swap_usage_percent = if mem.swap_total_bytes > 0 {
            (mem.swap_used_bytes as f32 / mem.swap_total_bytes as f32) * 100.0
        } else {
            0.0
        };

        let mut net_sent_total = 0u64;
        let mut net_recv_total = 0u64;
        for (_name, sent, recv) in &interfaces {
            net_sent_total += sent;
            net_recv_total += recv;
        }
        let (net_sent_bps, net_recv_bps, net_sent_bytes_delta, net_recv_bytes_delta) =
            self.net_baseline.sample(net_sampled_at, interfaces);

        let (disk_read_bps, disk_write_bps, disk_busy_percent, disk_avg_io_ms) = self.disk.sample();
        let pressure = system_pressure();
        self.last_sys_handles = pressure.map(|p| p.handle_count);
        self.last_sys_commit = pressure.map(|p| p.commit_bytes);
        let (commit, commit_limit, pool_paged, pool_nonpaged, pool_handles) = match pressure {
            Some(p) => (
                p.commit_bytes,
                p.commit_limit_bytes,
                p.paged_bytes,
                p.nonpaged_bytes,
                p.handle_count,
            ),
            None => (0, 0, 0, 0, 0),
        };
        let (page_reads_per_sec, context_switches_per_sec) = self.perf.sample();

        let cpu_freq = if tick.is_multiple_of(SLOW_FREQ_TEMP_TICKS) {
            current_cpu_freq_mhz()
        } else {
            None
        };

        let top_processes = if need_processes {
            self.collect_top_processes()
        } else {
            self.refresh_idle_fingerprints();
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
            commit_bytes: commit,
            commit_limit_bytes: commit_limit,
            page_reads_per_sec,
            disk_read_bps,
            disk_write_bps,
            disk_busy_percent,
            disk_avg_io_ms,
            dpc_percent,
            interrupt_percent,
            context_switches_per_sec,
            net_sent_bps,
            net_recv_bps,
            net_sent_delta_bytes: net_sent_bytes_delta,
            net_recv_delta_bytes: net_recv_bytes_delta,
            net_sent_cumulative_bytes: net_sent_total,
            net_recv_cumulative_bytes: net_recv_total,
            gpu_usage_percent: None,
            cpu_temp_celsius: None,
            gpu_temp_celsius: None,
            process_count,
            thread_count: 0,
            kernel_paged_bytes: pool_paged,
            kernel_nonpaged_bytes: pool_nonpaged,
            handle_count: pool_handles,
            top_processes,
        }
    }

    pub fn process_instances(&self) -> HashMap<u32, u64> {
        if self.process_table.rows.is_empty() {
            return crate::net_tracer::alive_instances();
        }
        self.process_table
            .rows
            .iter()
            .map(|row| (row.pid, row.start_time_unix().unwrap_or_default()))
            .collect()
    }

    fn collect_top_processes(&mut self) -> Vec<ProcessBrief> {
        let picks: Vec<(u32, f32, u64)> = self
            .process_table
            .rows
            .iter()
            .map(|r| {
                (
                    r.pid,
                    self.process_table.cpu.get(&r.pid).copied().unwrap_or(0.0),
                    r.working_set / (1024 * 1024),
                )
            })
            .collect();
        let chosen = select_top_pid_order(picks, 8, 8, 12);

        let table = &self.process_table;
        let mut top: Vec<ProcessBrief> = chosen
            .iter()
            .filter_map(|&pid| {
                let r = table.rows.iter().find(|r| r.pid == pid)?;
                Some(ProcessBrief {
                    pid,
                    name: r.name.clone(),
                    cpu_usage_percent: table.cpu.get(&pid).copied().unwrap_or(0.0),
                    mem_used_mb: r.working_set / (1024 * 1024),
                    ..Default::default()
                })
            })
            .collect();

        let pids: Vec<u32> = top.iter().map(|p| p.pid).collect();
        let fps = self.fingerprint.sample(&pids);
        for p in top.iter_mut() {
            if let Some(fp) = fps.get(&p.pid) {
                fp.apply_to(p);
            }
        }
        self.last_top_pids = pids;
        self.last_fingerprint_refresh = Some(Instant::now());
        top
    }


    // C2: 不采进程列表的 tick 也按约 1s 间隔刷新上次选中的 pid，卡顿一来就能算出真实 IO 速率
    fn refresh_idle_fingerprints(&mut self) {
        if self.last_top_pids.is_empty() {
            return;
        }
        if let Some(at) = self.last_fingerprint_refresh
            && at.elapsed() < Duration::from_secs(1) {
                return;
            }
        let pids = self.last_top_pids.clone();
        let _ = self.fingerprint.sample(&pids);
        self.last_fingerprint_refresh = Some(Instant::now());
    }
}

impl Default for Collector {
    fn default() -> Self {
        Self::new()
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
    picks.sort_by_key(|a| std::cmp::Reverse(a.2));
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


#[cfg(test)]
mod fingerprint_baseline_tests {
    use super::*;

    fn churn_io() {
        let path = std::env::temp_dir()
            .join(format!("find-stutter-io-probe-{}.tmp", std::process::id()));
        let buf = vec![7u8; 4 * 1024 * 1024];
        std::fs::write(&path, &buf).unwrap();
        let back = std::fs::read(&path).unwrap();
        assert_eq!(back.len(), buf.len());
        let _ = std::fs::remove_file(&path);
    }

    // C2: 首次采样某 pid 时没有 IO 基线（None），第二次采样必须给出真实速率，事件里才有 IO 可读
    #[test]
    fn c2_second_fingerprint_sample_reports_io_rates() {
        let pid = std::process::id();
        let mut sampler = ProcessFingerprintSampler::new();

        let first = sampler.sample(&[pid]);
        assert!(first.get(&pid).unwrap().io_read_bps.is_none());

        churn_io();
        let second = sampler.sample(&[pid]);
        let fp = second.get(&pid).unwrap();
        assert!(fp.io_read_bps.is_some(), "第二次采样必须已有读速率");
        assert!(fp.io_write_bps.is_some(), "第二次采样必须已有写速率");
        assert!(fp.io_read_bps.unwrap() > 0, "刚读过 4MB，读速率不应为 0");
    }

    // C2: 不采进程列表的 tick 也要刷新上次选中的 pid，卡顿到来时才有 IO 基线而不是 None
    #[test]
    fn c2_idle_tick_refreshes_remembered_pids() {
        let mut collector = Collector::new();
        let pid = std::process::id();
        collector.last_top_pids = vec![pid];
        collector.last_fingerprint_refresh = None;

        collector.refresh_idle_fingerprints();
        assert!(collector.fingerprint.io_prev.contains_key(&pid));
    }

    // C29: NVMe 高并发队列下 read_time+write_time 可能超过墙钟时间，但 idle_time 表明盘只忙了 20%，不得虚高为 100%
    #[test]
    fn c29_disk_busy_uses_idle_time_not_inflated_queue_sum() {
        let prev = vec![
            DriveDiskCounters {
                drive_index: 0,
                read_bytes: 0,
                write_bytes: 0,
                active_time_100ns: 0,
                idle_time_100ns: 0,
                query_time_100ns: 0,
                transfer_count: 0,
            },
            DriveDiskCounters {
                drive_index: 1,
                read_bytes: 0,
                write_bytes: 0,
                active_time_100ns: 0,
                idle_time_100ns: 0,
                query_time_100ns: 0,
                transfer_count: 0,
            },
        ];
        let cur = vec![
            DriveDiskCounters {
                drive_index: 0,
                read_bytes: 50_000_000,
                write_bytes: 0,
                active_time_100ns: 25_000_000,
                idle_time_100ns: 8_000_000,
                query_time_100ns: 10_000_000,
                transfer_count: 1000,
            },
            DriveDiskCounters {
                drive_index: 1,
                read_bytes: 0,
                write_bytes: 0,
                active_time_100ns: 0,
                idle_time_100ns: 10_000_000,
                query_time_100ns: 10_000_000,
                transfer_count: 0,
            },
        ];
        let (r_bps, _, busy_pct, avg_io_ms) = compute_disk_metrics(&prev, &cur, 1.0);
        assert_eq!(r_bps, 50_000_000);
        assert!((busy_pct - 20.0).abs() < 0.5, "got busy_pct={busy_pct}");
        assert!((avg_io_ms - 2.5).abs() < 0.1, "got avg_io_ms={avg_io_ms}");
    }
}
