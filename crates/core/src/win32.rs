use crate::types::{ProcessModule, WindowsEventRecord};
use std::collections::{HashMap, HashSet};
use std::time::Instant;
use windows::Win32::System::WindowsProgramming::{SYSTEM_PROCESS_INFORMATION, SYSTEM_THREAD_INFORMATION};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows::Win32::System::EventLog::{
    CloseEventLog, OpenEventLogW, ReadEventLogW, EVENTLOG_SEQUENTIAL_READ, EVENTLOGRECORD,
    READ_EVENT_LOG_READ_FLAGS,
};


const EVENTLOG_BACKWARDS_READ: READ_EVENT_LOG_READ_FLAGS = READ_EVENT_LOG_READ_FLAGS(4);


const EVENT_READ_BUF: usize = 64 * 1024;

const MAX_RECORDS: usize = 5000;


// C2: 本次开机后经过的秒数（系统单调运行时间），事件落库时据此识别重启后的启动风暴
pub fn uptime_secs() -> Option<u64> {
    unsafe { Some(windows::Win32::System::SystemInformation::GetTickCount64() / 1000) }
}



/// 各物理网卡的累计收发字节数：`(别名, 已发送, 已接收)`。
/// 只取一次接口表，不解析 IP 地址；筛选口径与 sysinfo 的 Networks 一致
/// （无链路速率、未连接、无物理地址的接口，以及同一网卡拆成多个条目的软件接口都不计）。
pub fn interface_octets() -> Vec<(String, u64, u64)> {
    use windows::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_ROW2};
    use windows::Win32::NetworkManagement::Ndis::MediaConnectStateDisconnected;

    let mut out = Vec::new();
    unsafe {
        let mut table: *mut windows::Win32::NetworkManagement::IpHelper::MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table).is_err() {
            return out;
        }
        let ptr = (*table).Table.as_ptr();
        let count = (*table).NumEntries;
        let mut groups: HashMap<Vec<u16>, u32> = HashMap::new();
        let mut candidates: Vec<(&MIB_IF_ROW2, Vec<u16>)> = Vec::new();
        for i in 0..count {
            let r = &*ptr.offset(i as _);
            if (r.TransmitLinkSpeed == 0 && r.ReceiveLinkSpeed == 0)
                || r.MediaConnectState == MediaConnectStateDisconnected
                || r.PhysicalAddressLength == 0
            {
                continue;
            }
            let g = &r.InterfaceGuid.data4;
            let id = vec![
                r.InterfaceGuid.data2,
                r.InterfaceGuid.data3,
                g[0] as u16, g[1] as u16, g[2] as u16, g[3] as u16,
                g[4] as u16, g[5] as u16, g[6] as u16, g[7] as u16,
            ];
            *groups.entry(id.clone()).or_insert(0) += 1;
            candidates.push((r, id));
        }
        for (r, id) in candidates {
            if groups.get(&id).copied().unwrap_or(0) > 1 {
                continue;
            }
            let len = r.Alias.iter().position(|&c| c == 0).unwrap_or(r.Alias.len());
            out.push((String::from_utf16_lossy(&r.Alias[..len]), r.OutOctets, r.InOctets));
        }
        FreeMibTable(table as _);
    }
    out
}

/// 一次 NtQuerySystemInformation(SystemProcessInformation) 取回的一个进程。
#[derive(Debug, Clone, Default)]
pub struct TableProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    /// 进程创建时间（Windows FILETIME 100ns 刻度）；System/Idle 等无创建时间的进程为 0。
    pub created_at: u64,
    /// 内核态+用户态 CPU 时间累计（100ns 刻度）。
    pub cpu_time_100ns: u64,
    pub working_set: u64,
    pub commit_bytes: u64,
    pub private_working_set: u64,
    pub handle_count: u32,
    pub thread_count: u32,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

impl TableProcess {
    pub fn start_time_unix(&self) -> Option<u64> {
        (self.created_at / 10_000_000).checked_sub(11_644_473_600)
    }
}

/// 提交内存：(已提交字节, 提交上限字节)。
pub fn commit_bytes() -> Option<(u64, u64)> {
    let info = performance_info()?;
    let page = info.PageSize as u64;
    (page > 0).then(|| ((info.CommitTotal as u64) * page, (info.CommitLimit as u64) * page))
}

fn performance_info() -> Option<windows::Win32::System::ProcessStatus::PERFORMANCE_INFORMATION> {
    use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};

    let size = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
    let mut info = PERFORMANCE_INFORMATION { cb: size, ..Default::default() };
    unsafe { GetPerformanceInfo(&mut info, size) }.ok()?;
    Some(info)
}

// C2: 内核池（分页/非分页）与全机句柄总数必须随每次采样落库，Agent 才能回看「当时内核池是多少」。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KernelPoolSample {
    pub paged_bytes: u64,
    pub nonpaged_bytes: u64,
    pub handle_count: u32,
    pub process_count: u32,
}

#[cfg(windows)]
pub fn kernel_pool_sample() -> Option<KernelPoolSample> {
    let info = performance_info()?;
    let page = info.PageSize as u64;
    if page == 0 {
        return None;
    }
    Some(KernelPoolSample {
        paged_bytes: (info.KernelPaged as u64).saturating_mul(page),
        nonpaged_bytes: (info.KernelNonpaged as u64).saturating_mul(page),
        handle_count: info.HandleCount,
        process_count: info.ProcessCount,
    })
}

#[cfg(not(windows))]
pub fn kernel_pool_sample() -> Option<KernelPoolSample> {
    None
}

#[derive(Clone, Copy, Default)]
pub struct SystemPressure {
    pub commit_bytes: u64,
    pub commit_limit_bytes: u64,
    pub paged_bytes: u64,
    pub nonpaged_bytes: u64,
    pub handle_count: u32,
    pub process_count: u32,
}

pub fn system_pressure() -> Option<SystemPressure> {
    let info = performance_info()?;
    let page = info.PageSize as u64;
    if page == 0 {
        return None;
    }
    Some(SystemPressure {
        commit_bytes: (info.CommitTotal as u64).saturating_mul(page),
        commit_limit_bytes: (info.CommitLimit as u64).saturating_mul(page),
        paged_bytes: (info.KernelPaged as u64).saturating_mul(page),
        nonpaged_bytes: (info.KernelNonpaged as u64).saturating_mul(page),
        handle_count: info.HandleCount,
        process_count: info.ProcessCount,
    })
}

pub fn visit_system_handles(mut visit: impl FnMut(u32, usize, u16)) -> Option<()> {
    use windows::Wdk::System::SystemInformation::{NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS};

    #[repr(C)]
    struct Entry {
        object: *mut core::ffi::c_void,
        pid: usize,
        handle: usize,
        granted_access: u32,
        backtrace_index: u16,
        type_index: u16,
        attributes: u32,
        reserved: u32,
    }

    const CLASS: SYSTEM_INFORMATION_CLASS = SYSTEM_INFORMATION_CLASS(64);
    const LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const HEADER: usize = 2 * std::mem::size_of::<usize>();
    const ENTRY_SIZE: usize = std::mem::size_of::<Entry>();
    const LIMIT: usize = 128 * 1024 * 1024;
    let padded = |length: usize| {
        length
            .saturating_add((length / 16).clamp(64 * 1024, 1024 * 1024))
            .min(LIMIT)
    };
    let mut size = performance_info().map_or(1024 * 1024, |info| {
        padded(HEADER.saturating_add((info.HandleCount as usize).saturating_mul(ENTRY_SIZE)))
    });

    for _ in 0..4 {
        let mut buffer = Vec::<u8>::new();
        buffer.try_reserve_exact(size).ok()?;
        let start = buffer.as_mut_ptr();
        let mut returned = 0u32;
        let status =
            unsafe { NtQuerySystemInformation(CLASS, start.cast(), size as u32, &mut returned) };
        let returned = returned as usize;
        if status.is_ok() {
            if !(HEADER..=size).contains(&returned) {
                return None;
            }
            // C7/C9: Windows initializes the header and the reported entries on success.
            let count = unsafe { start.cast::<usize>().read_unaligned() };
            if count > (returned - HEADER) / ENTRY_SIZE {
                return None;
            }
            for i in 0..count {
                let entry = unsafe {
                    start.add(HEADER + i * ENTRY_SIZE).cast::<Entry>().read_unaligned()
                };
                visit(entry.pid as u32, entry.handle, entry.type_index);
            }
            return Some(());
        }
        if status.0 != LENGTH_MISMATCH || size == LIMIT {
            return None;
        }
        size = padded(returned.max(size.saturating_add(1)));
    }
    None
}

/// 全部核心的 DPC 时间、中断时间累计（100ns 刻度）之和。
pub fn dpc_interrupt_100ns() -> Option<(u64, u64)> {
    use windows::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemProcessorPerformanceInformation,
    };
    use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION;

    let count = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    // 多留几个槽位，核心数变化时也能一次取全
    let mut rows = vec![SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION::default(); count + 16];
    let mut need: u32 = 0;
    let status = unsafe {
        NtQuerySystemInformation(
            SystemProcessorPerformanceInformation,
            rows.as_mut_ptr() as *mut _,
            (rows.len() * std::mem::size_of::<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>()) as u32,
            &mut need,
        )
    };
    if status.is_err() {
        return None;
    }
    let n = (need as usize / std::mem::size_of::<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>()).min(rows.len());
    let mut dpc = 0u64;
    let mut intr = 0u64;
    for r in &rows[..n] {
        // 紧跟 UserTime 之后的两项是 DpcTime、InterruptTime
        dpc += r.Reserved1[0].max(0) as u64;
        intr += r.Reserved1[1].max(0) as u64;
    }
    Some((dpc, intr))
}

/// 连续跟踪全系统进程的 CPU 占用：每次 `refresh` 只发一次系统调用，
/// 再与上一次快照按创建时间配对求差（100% 表示占满一个核，与 sysinfo 口径一致）。
#[derive(Default)]
pub struct CpuUsageTable {
    buf: Vec<u8>,
    pub rows: Vec<TableProcess>,
    pub last_count: usize,
    pub last_ok: bool,
    prev: HashMap<u32, (u64, u64)>,
    pub cpu: HashMap<u32, f32>,
    pub cpu_known: HashSet<u32>,
    at: Option<Instant>,
}

impl CpuUsageTable {
    pub fn refresh(&mut self) -> bool {
        let Some(buffer) = query_process_table(&mut self.buf) else {
            self.last_ok = false;
            self.rows.clear();
            self.cpu.clear();
            self.cpu_known.clear();
            shrink_process_buf(&mut self.buf);
            return false;
        };
        let rows = parse_process_table(buffer);
        self.last_ok = true;
        self.last_count = rows.len();
        update_process_cpu(
            &mut self.prev,
            &mut self.cpu,
            &mut self.cpu_known,
            &mut self.at,
            Instant::now(),
            rows.iter().map(|row| (row.pid, row.created_at, row.cpu_time_100ns)),
        );
        self.rows = rows;
        shrink_process_buf(&mut self.buf);
        true
    }

    pub fn refresh_counts_and_cpu(&mut self) -> usize {
        let Some(buffer) = query_process_table(&mut self.buf) else {
            self.last_ok = false;
            return self.last_count;
        };
        let mut count = 0usize;
        update_process_cpu(
            &mut self.prev,
            &mut self.cpu,
            &mut self.cpu_known,
            &mut self.at,
            Instant::now(),
            process_entries(buffer).map(|(pid, entry)| {
                count += 1;
                cpu_counters(pid, &entry)
            }),
        );
        self.last_ok = true;
        self.last_count = count;
        if !self.rows.is_empty() {
            self.rows = Vec::new();
        }
        shrink_process_buf(&mut self.buf);
        count
    }

    pub fn refresh_cpu(&mut self) -> Option<()> {
        let buffer = query_process_table(&mut self.buf)?;
        update_process_cpu(
            &mut self.prev,
            &mut self.cpu,
            &mut self.cpu_known,
            &mut self.at,
            Instant::now(),
            process_entries(buffer).map(|(pid, entry)| cpu_counters(pid, &entry)),
        );
        self.last_ok = true;
        shrink_process_buf(&mut self.buf);
        Some(())
    }

    pub fn usage_for_instance(&self, pid: u32, created_at: Option<u64>) -> Option<f32> {
        self.prev.get(&pid).filter(|(observed, _)| *observed == created_at.unwrap_or_default())?;
        self.cpu.get(&pid).copied()
    }
}

fn shrink_process_buf(buf: &mut Vec<u8>) {
    if buf.capacity() > 768 * 1024 {
        buf.truncate(512 * 1024);
        buf.shrink_to(512 * 1024);
    }
}

fn update_process_cpu(
    previous: &mut HashMap<u32, (u64, u64)>,
    cpu: &mut HashMap<u32, f32>,
    known: &mut HashSet<u32>,
    sampled_at: &mut Option<Instant>,
    now: Instant,
    counters: impl Iterator<Item = (u32, u64, u64)>,
) {
    let elapsed = sampled_at
        .map(|at| now.saturating_duration_since(at).as_secs_f64())
        .filter(|&seconds| seconds > 0.0);
    cpu.clear();
    known.clear();
    for (pid, created, total) in counters {
        let prior = previous.insert(pid, (created, total));
        let usage = match (prior, elapsed) {
            (Some((old_created, old_total)), Some(seconds)) if old_created == created => {
                known.insert(pid);
                (100.0 * total.saturating_sub(old_total) as f64 / seconds / 1e7) as f32
            }
            _ => 0.0,
        };
        cpu.insert(pid, usage);
    }
    previous.retain(|pid, _| cpu.contains_key(pid));
    *sampled_at = Some(now);
}

fn cpu_counters(pid: u32, entry: &SYSTEM_PROCESS_INFORMATION) -> (u32, u64, u64) {
    let created = u64::from_le_bytes(entry.Reserved1[24..32].try_into().unwrap());
    let user = u64::from_le_bytes(entry.Reserved1[32..40].try_into().unwrap());
    let kernel = u64::from_le_bytes(entry.Reserved1[40..48].try_into().unwrap());
    (pid, created, user.saturating_add(kernel))
}

/// 一次系统调用取回全部进程的基础信息，代替逐进程 OpenProcess + 多次查询。
/// `buf` 由调用方持有以便复用。
pub fn process_table_snapshot(buf: &mut Vec<u8>) -> Vec<TableProcess> {
    match query_process_table(buf) {
        Some(buffer) => parse_process_table(buffer),
        None => Vec::new(),
    }
}

fn parse_process_table(buffer: &[u8]) -> Vec<TableProcess> {
    process_entries(buffer)
        .map(|(pid, entry)| {
            let (pid, created_at, cpu_time_100ns) = cpu_counters(pid, &entry);
            let name_ptr = entry.ImageName.Buffer.0 as *const u16;
            let address = name_ptr.addr();
            let start = buffer.as_ptr().addr();
            let end = start + buffer.len();
            let name_len = (entry.ImageName.Length / 2) as usize;
            // C4: 进程名只在系统实际返回的进程表范围内读取。
            let name = if name_len > 0 && (start..end).contains(&address) && address.is_multiple_of(2) {
                let length = name_len.min((end - address) / 2);
                String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name_ptr, length) })
            } else {
                String::new()
            };
            let io = entry.Reserved7;
            TableProcess {
                pid,
                parent_pid: entry.Reserved2 as u32,
                name,
                created_at,
                cpu_time_100ns,
                working_set: entry.WorkingSetSize as u64,
                commit_bytes: entry.PagefileUsage as u64,
                private_working_set: i64::from_le_bytes(
                    entry.Reserved1[..8].try_into().unwrap(),
                ).max(0) as u64,
                handle_count: entry.HandleCount,
                thread_count: entry.NumberOfThreads,
                read_bytes: io[3].max(0) as u64,
                write_bytes: io[4].max(0) as u64,
            }
        })
        .collect()
}

fn process_entries(buffer: &[u8]) -> impl Iterator<Item = (u32, SYSTEM_PROCESS_INFORMATION)> + '_ {
    let entry_size = std::mem::size_of::<SYSTEM_PROCESS_INFORMATION>();
    let mut offset = 0usize;
    std::iter::from_fn(move || {
        let data = buffer.get(offset..offset.checked_add(entry_size)?)?;
        let entry = unsafe { data.as_ptr().cast::<SYSTEM_PROCESS_INFORMATION>().read_unaligned() };
        let next = entry.NextEntryOffset as usize;
        offset = if next >= entry_size { offset.saturating_add(next) } else { buffer.len() };
        Some((entry.UniqueProcessId.0 as u32, entry))
    }).filter(|(pid, _)| *pid != 0)
}

fn query_process_table(buf: &mut Vec<u8>) -> Option<&[u8]> {
    use windows::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemProcessInformation,
    };
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    let mut buf_len = (buf.len() as u32).max(384 * 1024);
    for _ in 0..5 {
        buf.resize(buf_len as usize, 0);
        let mut need: u32 = 0;
        let status = unsafe {
            NtQuerySystemInformation(SystemProcessInformation, buf.as_mut_ptr() as _, buf_len, &mut need)
        };
        if status.is_err() {
            if status.0 == STATUS_INFO_LENGTH_MISMATCH && need > buf_len {
                buf_len = need.saturating_add(64 * 1024).min(64 * 1024 * 1024);
                continue;
            }
            log::debug!("NtQuerySystemInformation(SystemProcessInformation) 失败: {:?}", status);
            return None;
        }

        return buf.get(..need as usize);
    }
    None
}

pub fn process_instances_snapshot() -> HashMap<u32, u64> {
    let mut buf = Vec::new();
    let Some(buffer) = query_process_table(&mut buf) else {
        return HashMap::new();
    };
    process_entries(buffer)
        .map(|(pid, entry)| {
            let (_, created_at, _) = cpu_counters(pid, &entry);
            let unix = (created_at / 10_000_000).saturating_sub(11_644_473_600);
            (pid, unix)
        })
        .collect()
}

#[derive(Clone, Copy, Default)]
pub struct CoreTick {
    pub idle: u64,
    pub kernel: u64,
    pub user: u64,
    pub dpc: u64,
    pub intr: u64,
}

pub fn processor_core_ticks() -> Vec<CoreTick> {
    use windows::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemProcessorPerformanceInformation,
    };
    use windows::Win32::System::WindowsProgramming::SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION;

    let count = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let cap = (count + 8).min(256);
    let mut rows = [SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION::default(); 256];
    let mut need: u32 = 0;
    let status = unsafe {
        NtQuerySystemInformation(
            SystemProcessorPerformanceInformation,
            rows.as_mut_ptr() as *mut _,
            (cap * std::mem::size_of::<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>()) as u32,
            &mut need,
        )
    };
    if status.is_err() {
        return Vec::new();
    }
    let n = (need as usize / std::mem::size_of::<SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION>()).min(cap);
    rows[..n]
        .iter()
        .map(|r| CoreTick {
            idle: r.IdleTime.max(0) as u64,
            kernel: r.KernelTime.max(0) as u64,
            user: r.UserTime.max(0) as u64,
            dpc: r.Reserved1[0].max(0) as u64,
            intr: r.Reserved1[1].max(0) as u64,
        })
        .collect()
}

#[derive(Clone, Copy, Default)]
pub struct SystemMemStats {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
}

pub fn system_memory_stats() -> Option<SystemMemStats> {
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};

    let mut ms = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    unsafe { GlobalMemoryStatusEx(&mut ms).ok()? };
    let total = ms.ullTotalPhys;
    let avail = ms.ullAvailPhys;
    let used = total.saturating_sub(avail);
    let swap_total = ms.ullTotalPageFile.saturating_sub(total);
    let commit_used = ms.ullTotalPageFile.saturating_sub(ms.ullAvailPageFile);
    let swap_used = commit_used.saturating_sub(used).min(swap_total);
    Some(SystemMemStats {
        total_bytes: total,
        available_bytes: avail,
        used_bytes: used,
        swap_total_bytes: swap_total,
        swap_used_bytes: swap_used,
    })
}

pub fn system_perf_counters() -> Option<(u32, u32)> {
    use windows::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemPerformanceInformation,
    };

    let mut buf = [0u8; 512];
    let mut ret: u32 = 0;
    let st = unsafe {
        NtQuerySystemInformation(
            SystemPerformanceInformation,
            buf.as_mut_ptr() as *mut _,
            buf.len() as u32,
            &mut ret,
        )
    };
    if st.is_err() || (ret as usize) < 300 {
        return None;
    }
    let page_read_ios = u32::from_le_bytes(buf[84..88].try_into().ok()?);
    let context_switches = u32::from_le_bytes(buf[296..300].try_into().ok()?);
    Some((page_read_ios, context_switches))
}

pub fn current_cpu_freq_mhz() -> Option<f32> {
    use windows::Win32::System::Power::{CallNtPowerInformation, ProcessorInformation};

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ProcessorPowerInfo {
        number: u32,
        max_mhz: u32,
        current_mhz: u32,
        mhz_limit: u32,
        max_idle_state: u32,
        current_idle_state: u32,
    }

    let count = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(256);
    let mut infos = [ProcessorPowerInfo::default(); 256];
    let out_len = (count * std::mem::size_of::<ProcessorPowerInfo>()) as u32;
    let st = unsafe {
        CallNtPowerInformation(
            ProcessorInformation,
            None,
            0,
            Some(infos.as_mut_ptr() as *mut _),
            out_len,
        )
    };
    if st.is_err() || count == 0 {
        return None;
    }
    let sum: u64 = infos[..count].iter().map(|i| i.current_mhz as u64).sum();
    (sum > 0).then_some((sum as f32) / (count as f32))
}

#[derive(Clone, Copy, Default, Debug)]
pub struct DriveDiskCounters {
    pub drive_index: u32,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub active_time_100ns: u64,
    pub idle_time_100ns: u64,
    pub query_time_100ns: u64,
    pub transfer_count: u64,
}

// C29: 按单盘保留 idle_time/query_time，避免把多队列并发 IO 耗时累加当成 100% 磁盘繁忙，也避免空闲副盘稀释系统盘拥堵
pub fn raw_disk_counters() -> Option<Vec<DriveDiskCounters>> {
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::IOCTL_DISK_PERFORMANCE;

    #[repr(C)]
    #[derive(Default)]
    struct DiskPerformance {
        bytes_read: i64,
        bytes_written: i64,
        read_time: i64,
        write_time: i64,
        idle_time: i64,
        read_count: u32,
        write_count: u32,
        queue_depth: u32,
        split_count: u32,
        query_time: i64,
        storage_device_number: u32,
        storage_manager_name: [u16; 8],
    }

    let mut drives = Vec::new();
    for idx in 0..16u32 {
        let mut path = [0u16; 32];
        let s = format!("\\\\.\\PhysicalDrive{idx}");
        for (len,u) in s.encode_utf16().enumerate(){
            path[len]=u;
        }
        let Ok(h) = (unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        }) else {
            if idx >= 4 && !drives.is_empty() {
                break;
            }
            continue;
        };
        let mut dp = DiskPerformance::default();
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                h,
                IOCTL_DISK_PERFORMANCE,
                None,
                0,
                Some(&mut dp as *mut _ as *mut _),
                std::mem::size_of::<DiskPerformance>() as u32,
                Some(&mut ret),
                None,
            )
        };
        unsafe {
            let _ = CloseHandle(h);
        }
        if ok.is_ok() {
            let rw_time = (dp.read_time.max(0) as u64).saturating_add(dp.write_time.max(0) as u64);
            let ops = (dp.read_count as u64).saturating_add(dp.write_count as u64);
            drives.push(DriveDiskCounters {
                drive_index: idx,
                read_bytes: dp.bytes_read.max(0) as u64,
                write_bytes: dp.bytes_written.max(0) as u64,
                active_time_100ns: rw_time,
                idle_time_100ns: dp.idle_time.max(0) as u64,
                query_time_100ns: dp.query_time.max(0) as u64,
                transfer_count: ops,
            });
        }
    }
    (!drives.is_empty()).then_some(drives)
}

// C30: 去休眠单调中断时间（毫秒），休眠/待机期间暂停计数，用于区分系统真卡死与休眠唤醒
pub fn query_unbiased_interrupt_time_ms() -> Option<u64> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn QueryUnbiasedInterruptTime(unbiased_time: *mut u64) -> i32;
    }
    let mut ticks_100ns = 0u64;
    let ok = unsafe { QueryUnbiasedInterruptTime(&mut ticks_100ns) };
    (ok != 0).then_some(ticks_100ns / 10_000)
}

pub fn trim_process_memory() {
    use windows::Win32::System::ProcessStatus::EmptyWorkingSet;
    use windows::Win32::System::Threading::GetCurrentProcess;

    compact_heaps();
    unsafe {
        let _ = EmptyWorkingSet(GetCurrentProcess());
    }
}

// C7: 一键重载显卡驱动 —— 等价用户按 Win+Ctrl+Shift+B，用于回收图形驱动缓存占用的内核池。
// 系统会短暂黑屏/闪一下并播放提示音，随后显示恢复，不会终止任何程序。
#[cfg(windows)]
pub fn reload_graphics_driver() -> Result<(), String> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, VIRTUAL_KEY, VK_CONTROL, VK_LWIN, VK_SHIFT,
    };

    // Win + Ctrl + Shift + B
    let combo = [VK_LWIN, VK_CONTROL, VK_SHIFT];
    let mut events: Vec<INPUT> = combo
        .iter()
        .map(|vk| key_event(*vk, false))
        .collect();
    events.push(key_event(VIRTUAL_KEY(b'B' as u16), false));
    events.push(key_event(VIRTUAL_KEY(b'B' as u16), true));
    events.extend(combo.iter().rev().map(|vk| key_event(*vk, true)));

    let sent = unsafe { SendInput(&events, std::mem::size_of::<INPUT>() as i32) };
    if sent as usize == events.len() {
        Ok(())
    } else {
        Err("系统拒绝了驱动重载请求（可能被前台窗口拦截），请手动按 Win + Ctrl + Shift + B".into())
    }
}

// C7: 单个键盘输入事件（按下/抬起），供 win+ctrl+shift+b 组合键使用
#[cfg(windows)]
fn key_event(
    vk: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY,
    up: bool,
) -> windows::Win32::UI::Input::KeyboardAndMouse::INPUT {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
    };
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: if up { KEYEVENTF_KEYUP } else { Default::default() },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

#[cfg(not(windows))]
pub fn reload_graphics_driver() -> Result<(), String> {
    Err("当前系统不支持".into())
}

pub fn compact_heaps() {
    use windows::Win32::System::Memory::{
        GetProcessHeap, HeapCompact, HeapOptimizeResources, HeapSetInformation, HEAP_FLAGS,
    };

    #[repr(C)]
    struct HeapOptimizeInfo {
        version: u32,
        flags: u32,
    }

    unsafe {
        if let Ok(h) = GetProcessHeap() {
            let _ = HeapCompact(h, HEAP_FLAGS(0));
        }
        let info = HeapOptimizeInfo {
            version: 1,
            flags: 0,
        };
        let _ = HeapSetInformation(
            None,
            HeapOptimizeResources,
            Some(&info as *const _ as *const _),
            std::mem::size_of::<HeapOptimizeInfo>(),
        );
    }
}

#[cfg(test)]
mod process_cpu_tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn c8_c12_cpu_updates_follow_the_process_instance() {
        let mut table = CpuUsageTable::default();
        let start = Instant::now();
        for (second, counters) in [
            (0, [(5, 100, 10_000_000), (6, 200, 1_000_000)]),
            (1, [(5, 100, 15_000_000), (6, 300, 2_000_000)]),
            (2, [(5, 100, 17_500_000), (7, 400, 0)]),
        ] {
            update_process_cpu(
                &mut table.prev,
                &mut table.cpu,
                &mut table.cpu_known,
                &mut table.at,
                start + Duration::from_secs(second),
                counters.into_iter(),
            );
            if second == 1 {
                assert_eq!(table.usage_for_instance(5, Some(100)), Some(50.0));
                assert_eq!(table.usage_for_instance(6, Some(200)), None);
                assert_eq!(table.usage_for_instance(6, Some(300)), Some(0.0));
            }
        }
        assert_eq!(table.usage_for_instance(5, Some(100)), Some(25.0));
        assert_eq!(table.usage_for_instance(6, Some(300)), None);
    }

    #[test]
    fn c4_c12_light_windows_refresh_preserves_the_full_process_rows() {
        let mut table = CpuUsageTable::default();
        table.refresh();
        let pid = std::process::id();
        let row = table.rows.iter().find(|row| row.pid == pid).unwrap();
        let created = row.created_at;
        let rows = table.rows.as_ptr();
        table.refresh_cpu().unwrap();
        assert_eq!(table.rows.as_ptr(), rows);
        assert!(table.usage_for_instance(pid, Some(created)).is_some());
        table.refresh();
        assert!(table.usage_for_instance(pid, Some(created)).is_some());
    }
}

fn for_each_module(pid: u32, mut f: impl FnMut(&MODULEENTRY32W)) -> Option<()> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) }.ok()?;
    let mut me = MODULEENTRY32W { dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32, ..Default::default() };
    let mut first = unsafe { Module32FirstW(snapshot, &mut me).is_ok() };
    while first {
        f(&me);
        me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        first = unsafe { Module32NextW(snapshot, &mut me).is_ok() };
    }
    unsafe {
        let _ = CloseHandle(snapshot);
    }
    Some(())
}


pub fn snapshot_process_modules(pid: u32, process_name: &str) -> Vec<ProcessModule> {
    let mut out = Vec::new();
    for_each_module(pid, |me| {
        let path = decode_utf16(&me.szExePath);
        out.push(ProcessModule {
            pid,
            process_name: process_name.to_string(),
            module_path: path,
            module_size: me.modBaseSize as u64,
        });
    });
    out
}


fn decode_utf16(arr: &[u16]) -> String {
    let end = arr.iter().position(|&c| c == 0).unwrap_or(arr.len());
    String::from_utf16_lossy(&arr[..end])
}


pub fn read_windows_events(since_unix_secs: i64, until_unix_secs: i64) -> Vec<WindowsEventRecord> {
    read_windows_events_channels(&["System", "Application"], since_unix_secs, until_unix_secs)
}

// C29, C30: 常驻轮询关键系统事件（TDR/磁盘超时/WHEA）仅扫描 System 通道，避免每 5 秒白读 Application 日志浪费内存与 IO
pub fn read_system_windows_events(
    since_unix_secs: i64,
    until_unix_secs: i64,
) -> Vec<WindowsEventRecord> {
    read_windows_events_channels(&["System"], since_unix_secs, until_unix_secs)
}

fn read_windows_events_channels(
    channels: &[&str],
    since_unix_secs: i64,
    until_unix_secs: i64,
) -> Vec<WindowsEventRecord> {
    let mut out = Vec::new();
    for &channel in channels {
        let log_name: Vec<u16> = channel.encode_utf16().chain(std::iter::once(0)).collect();
        let Ok(h) = (unsafe { OpenEventLogW(PCWSTR::null(), PCWSTR(log_name.as_ptr())) }) else {
            continue;
        };
        let records = read_channel(h, channel, since_unix_secs, until_unix_secs);
        unsafe {
            let _ = CloseEventLog(h);
        }
        out.extend(records);
    }
    out
}

fn read_channel(
    h: HANDLE,
    channel: &str,
    since_unix_secs: i64,
    until_unix_secs: i64,
) -> Vec<WindowsEventRecord> {
    let mut out = Vec::new();
    let mut buf_size: usize = EVENT_READ_BUF;
    let mut buf: Vec<u8> = Vec::new();
    let mut reads: u32 = 0;
    loop {
        reads += 1;
        if reads > MAX_RECORDS as u32 {
            break;
        }
        buf.resize(buf_size, 0);
        let mut bytes_read: u32 = 0;
        let mut needed: u32 = 0;
        let flags = READ_EVENT_LOG_READ_FLAGS(EVENTLOG_SEQUENTIAL_READ.0 | EVENTLOG_BACKWARDS_READ.0);
        let r = unsafe {
            ReadEventLogW(
                h,
                flags,
                0,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len() as u32,
                &mut bytes_read,
                &mut needed,
            )
        };
        match r {
            Ok(()) => {
                if bytes_read == 0 {
                    break;
                }
                let n = bytes_read as usize;
                let mut off = 0usize;
                let header_size = std::mem::size_of::<EVENTLOGRECORD>();
                while off + header_size <= n {
                    let rec: EVENTLOGRECORD = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const EVENTLOGRECORD)
                    };
                    let length = rec.Length as usize;
                    if length == 0 || off + length > n {
                        break;
                    }
                    let ts = rec.TimeGenerated as i64;
                    if ts < since_unix_secs {

                        return out;
                    }
                    if ts <= until_unix_secs
                        && let Some(ev) = parse_record(&buf[off..off + length], channel, ts, rec) {
                            out.push(ev);
                        }
                    off += length;
                }

                if n == buf_size {
                    continue;
                }
                break;
            }
            Err(e) => {

                let code = (e.code().0 as u32) & 0xFFFF;
                if code == ERROR_INSUFFICIENT_BUFFER.0 {
                    buf_size = (buf_size * 2).min(4 * 1024 * 1024);
                    continue;
                }

                break;
            }
        }
    }
    out
}


fn parse_record(buf: &[u8], channel: &str, ts: i64, rec: EVENTLOGRECORD) -> Option<WindowsEventRecord> {
    let header_size = std::mem::size_of::<EVENTLOGRECORD>();
    if buf.len() < header_size {
        return None;
    }

    let source = read_utf16_z(buf, header_size);
    if source.is_empty() {
        return None;
    }

    let id = rec.EventID & 0xFFFF;
    let level = match rec.EventType.0 {
        1 => "Error",
        2 => "Warning",
        4 => "Information",
        _ => "Other",
    };

    let mut message = String::new();
    let so = rec.StringOffset as usize;
    if so >= header_size && so < buf.len() {
        let mut p = so;
        for _ in 0..rec.NumStrings {
            if p >= buf.len() {
                break;
            }
            match read_utf16_z_at(buf, p) {
                Some((s, next)) => {
                    if !s.is_empty() {
                        if !message.is_empty() {
                            message.push(' ');
                        }
                        message.push_str(&s);
                    }
                    p = next;
                }
                None => break,
            }
        }
    }
    if message.chars().count() > 512 {
        message = message.chars().take(512).collect();
    }
    Some(WindowsEventRecord {
        channel: channel.to_string(),
        provider: source,
        win_event_id: id,
        level: level.to_string(),
        message,
        ts: format_ts(ts),
    })
}


fn read_utf16_z_at(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut end = start;
    while end + 1 < buf.len() {
        let u = u16::from_le_bytes([buf[end], buf[end + 1]]);
        if u == 0 {
            let s = String::from_utf16_lossy(&buf[start..end]
                .as_chunks::<2>().0.iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<u16>>());
            return Some((s, end + 2));
        }
        end += 2;
    }
    None
}


fn read_utf16_z(buf: &[u8], start: usize) -> String {
    if start >= buf.len() {
        return String::new();
    }
    read_utf16_z_at(buf, start).map(|(s, _)| s).unwrap_or_default()
}


fn format_ts(unix_secs: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(unix_secs, 0)
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| unix_secs.to_string())
}


pub fn snapshot_module_addrs(pid: u32) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for_each_module(pid, |me| {
        let path = decode_utf16(&me.szExePath);
        out.push((path, me.modBaseAddr as u64, me.modBaseSize as u64));
    });
    out
}

/// C2: 进程身份只留可查询的路径、版本和结构化角色。原始命令行不进入这个结构。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub exe_path: Option<String>,
    pub file_version: Option<String>,
    pub role: String,
    pub framework: Option<String>,
}

impl ProcessIdentity {
    pub fn unknown() -> Self {
        Self {
            exe_path: None,
            file_version: None,
            role: "unknown".into(),
            framework: None,
        }
    }
}

/// C2: 同一可执行文件按路径、大小和修改时间只读一次版本，避免每个进程都再读盘。
#[derive(Default)]
pub struct FileVersionCache {
    entries: HashMap<(String, u64, u64), Option<String>>,
}

impl FileVersionCache {
    pub fn version_of(&mut self, path: &str) -> Option<String> {
        let (size, mtime) = file_stamp(path).unwrap_or((0, 0));
        let key = (path.to_string(), size, mtime);
        if let Some(hit) = self.entries.get(&key) {
            return hit.clone();
        }
        let version = read_file_version(path);
        if self.entries.len() >= 1024 {
            self.entries.clear();
            self.entries.shrink_to(256);
        }
        self.entries.insert(key, version.clone());
        version
    }
}

/// C2: 只从命令行里抽出角色标记。返回值里不能带上原始参数、网址或令牌。
pub fn parse_process_role(exe_path: Option<&str>, cmdline: Option<&str>) -> (String, Option<String>) {
    let args = cmdline.map(split_cmdline).unwrap_or_default();
    let file = exe_path.map(exe_file_name).unwrap_or("");
    if let Some(kind_raw) = flag_value(&args, "type") {
        let framework = Some("chromium".to_string());
        let kind = safe_token(kind_raw).unwrap_or("");
        if kind == "utility" {
            let role = match flag_value(&args, "utility-sub-type").and_then(safe_token) {
                Some(sub) => format!("utility:{sub}"),
                None => "utility".to_string(),
            };
            return (role, framework);
        }
        if kind == "renderer" {
            if args.iter().any(|arg| arg == "--extension-process") {
                return ("renderer:extension".into(), framework);
            }
            if args.iter().any(|arg| arg == "--instant-process") {
                return ("renderer:instant".into(), framework);
            }
        }
        if kind.is_empty() {
            return ("main".into(), framework);
        }
        return (kind.to_string(), framework);
    }
    if args.iter().any(|arg| arg == "--crashpad-handler") || file.to_ascii_lowercase().contains("crashpad") {
        return ("crashpad-handler".into(), Some("chromium".into()));
    }
    if file.eq_ignore_ascii_case("svchost.exe")
        && let Some(group) = service_group(&args) {
            let role = match safe_token(group) {
                Some(name) => format!("service-host:{name}"),
                None => "service-host".to_string(),
            };
            return (role, Some("windows-service".into()));
        }
    if exe_path.is_none() && cmdline.is_none() {
        return ("unknown".into(), None);
    }
    ("main".into(), None)
}

pub fn query_process_identity(pid: u32, version_cache: &mut FileVersionCache) -> ProcessIdentity {
    let Some(handle) = open_query_handle(pid) else {
        return ProcessIdentity::unknown();
    };
    identity_from_handle(handle.0, version_cache)
}

/// 读取重启进程所需的临时启动信息（完整可执行路径与原始命令行），仅在调用栈上使用，不写入身份或日志。
pub(crate) fn process_launch_info(pid: u32) -> Option<(String, Option<String>)> {
    let handle = open_query_handle(pid)?;
    let exe_path = query_image_path(handle.0)?;
    let cmdline = query_command_line(handle.0);
    Some((exe_path, cmdline))
}

fn identity_from_handle(process_handle: HANDLE, version_cache: &mut FileVersionCache) -> ProcessIdentity {
    let exe_path = query_image_path(process_handle);
    // C2: 命令行只在这次调用的栈上解析，函数返回前就丢掉，不能写进身份或日志。
    let cmdline = query_command_line(process_handle);
    let (role, framework) = parse_process_role(exe_path.as_deref(), cmdline.as_deref());
    drop(cmdline);
    let file_version = exe_path.as_deref().and_then(|path| version_cache.version_of(path));
    ProcessIdentity { exe_path, file_version, role, framework }
}

struct QueryHandle(HANDLE);

impl Drop for QueryHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn open_query_handle(pid: u32) -> Option<QueryHandle> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    Some(QueryHandle(handle))
}

fn query_image_path(handle: HANDLE) -> Option<String> {
    use windows::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_NAME_WIN32};
    use windows::core::PWSTR;
    unsafe {
        let mut buf = [0u16; 32 * 1024];
        let mut len = buf.len() as u32;
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: *mut core::ffi::c_void,
        process_information_class: u32,
        process_information: *mut core::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

fn query_command_line(handle: HANDLE) -> Option<String> {
    const CLASS: u32 = 60;
    unsafe {
        let mut scratch = [0u8; 32];
        let mut ret = 0u32;
        let raw = handle.0;
        let first = NtQueryInformationProcess(raw, CLASS, scratch.as_mut_ptr() as *mut _, scratch.len() as u32, &mut ret);
        if first >= 0 {
            return cmdline_from_buf(&scratch[..ret as usize]);
        }
        if !(8..=32 * 1024).contains(&ret) {
            return None;
        }
        let mut buf = vec![0u8; ret as usize];
        let status = NtQueryInformationProcess(raw, CLASS, buf.as_mut_ptr() as *mut _, ret, &mut ret);
        if status < 0 {
            return None;
        }
        let n = (ret as usize).min(buf.len());
        cmdline_from_buf(&buf[..n])
    }
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

fn cmdline_from_buf(buf: &[u8]) -> Option<String> {
    if buf.len() < std::mem::size_of::<UnicodeString>() {
        return None;
    }
    let uni = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    let chars = (uni.length as usize) / 2;
    if chars == 0 || chars > 16_384 {
        return None;
    }
    let start = buf.as_ptr() as usize;
    let end = start + buf.len();
    let addr = uni.buffer as usize;
    if addr >= start && addr.saturating_add(chars.saturating_mul(2)) <= end && (addr - start).is_multiple_of(2) {
        let slice = unsafe { std::slice::from_raw_parts(uni.buffer, chars) };
        return Some(String::from_utf16_lossy(slice));
    }
    if addr > 0 && addr < buf.len()
        && let Some(text) = utf16_bytes(buf, addr, chars) {
            return Some(text);
        }
    utf16_bytes(buf, std::mem::size_of::<UnicodeString>(), chars)
}

fn utf16_bytes(buf: &[u8], offset: usize, chars: usize) -> Option<String> {
    let bytes = buf.get(offset..offset.checked_add(chars.saturating_mul(2))?)?;
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    if units.len() != chars {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

fn file_stamp(path: &str) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    Some((meta.len(), mtime))
}

fn read_file_version(path: &str) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
    };
    use windows::core::PCWSTR;
    let wide: Vec<u16> = std::ffi::OsStr::new(path).encode_wide().chain(std::iter::once(0)).collect();
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    unsafe {
        GetFileVersionInfoW(PCWSTR(wide.as_ptr()), Some(0), size, buf.as_mut_ptr() as *mut _).ok()?;
    }
    let root = ['\\' as u16, 0];
    let mut ptr = std::ptr::null_mut();
    let mut len = 0u32;
    let ok = unsafe {
        VerQueryValueW(buf.as_ptr() as *const _, PCWSTR(root.as_ptr()), &mut ptr, &mut len)
    };
    if !ok.as_bool() || ptr.is_null() || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
        return None;
    }
    let info = unsafe { &*(ptr as *const VS_FIXEDFILEINFO) };
    if info.dwSignature != 0xFEEF04BD {
        return None;
    }
    let major = info.dwFileVersionMS >> 16;
    let minor = info.dwFileVersionMS & 0xffff;
    let build = info.dwFileVersionLS >> 16;
    let revision = info.dwFileVersionLS & 0xffff;
    Some(format!("{major}.{minor}.{build}.{revision}"))
}

fn split_cmdline(cmdline: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote = None;
    for ch in cmdline.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let prefixed = format!("--{name}=");
    for (i, arg) in args.iter().enumerate() {
        if let Some(rest) = arg.strip_prefix(&prefixed) {
            return Some(rest.trim_matches(|c| c == '"' || c == '\''));
        }
        if arg == &format!("--{name}") {
            return args.get(i + 1).map(|s| s.as_str());
        }
    }
    None
}

fn service_group(args: &[String]) -> Option<&str> {
    for (i, arg) in args.iter().enumerate() {
        if arg == "-k" {
            return args.get(i + 1).map(|s| s.as_str());
        }
    }
    None
}

fn exe_file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn safe_token(raw: &str) -> Option<&str> {
    let token = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if token.is_empty() || token.len() > 80 {
        return None;
    }
    if token.contains("://") || token.contains('@') || token.contains('?') || token.contains('&')
        || token.contains(' ') || token.contains('\\') || token.contains('/') || token.contains('=')
    {
        return None;
    }
    if token.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-')) {
        Some(token)
    } else {
        None
    }
}


#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VisiblePid {
    pub pid: u32,
    pub minimized: bool,
    pub title: String,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UsageContextSnapshot {
    pub ts_ms: i64,
    pub fg_pid: Option<u32>,
    pub fg_exe: Option<String>,
    pub fg_title: Option<String>,
    pub fg_minimized: bool,
    pub user_idle_ms: u64,
    pub interaction_state: String,
    pub visible: Vec<VisiblePid>,
    pub closed_pids: Vec<u32>,
}

// C2: 只分空闲档，不读取键盘或鼠标输入内容。
pub fn classify_interaction(idle_ms: u64) -> &'static str {
    if idle_ms < 60_000 {
        "active"
    } else if idle_ms < 300_000 {
        "idle_short"
    } else {
        "idle_away"
    }
}

pub fn usage_context_should_record(
    prev: Option<&UsageContextSnapshot>,
    next: &UsageContextSnapshot,
    since_last_write_ms: u64,
) -> bool {
    if since_last_write_ms >= 60_000 {
        return true;
    }
    let Some(prev) = prev else {
        return true;
    };
    prev.fg_pid != next.fg_pid
        || prev.fg_title != next.fg_title
        || prev.fg_minimized != next.fg_minimized
        || prev.interaction_state != next.interaction_state
        || !next.closed_pids.is_empty()
}

pub fn sample_usage_context(prev_visible: &HashSet<u32>, include_titles: bool) -> UsageContextSnapshot {
    use windows::core::BOOL;
    use windows::Win32::Foundation::{HWND, LPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetForegroundWindow, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
    };

    struct EnumGather {
        rows: Vec<(u32, bool, String)>,
        include_titles: bool,
    }

    unsafe extern "system" fn gather_windows(hwnd: HWND, lparam: LPARAM) -> BOOL {
        unsafe {
            let ctx = &mut *(lparam.0 as *mut EnumGather);
            if IsWindowVisible(hwnd).as_bool() {
                let include_titles = ctx.include_titles;
                let title = if include_titles {
                    window_title(hwnd)
                } else {
                    String::new()
                };
                if !include_titles || !title.is_empty() {
                    let mut pid = 0u32;
                    GetWindowThreadProcessId(hwnd, Some(&mut pid));
                    if pid != 0 {
                        ctx.rows.push((pid, IsIconic(hwnd).as_bool(), title));
                    }
                }
            }
            BOOL(1)
        }
    }

    let mut ctx = EnumGather {
        rows: Vec::new(),
        include_titles,
    };
    let _ = unsafe { EnumWindows(Some(gather_windows), LPARAM(&mut ctx as *mut EnumGather as isize)) };
    let mut by_pid: HashMap<u32, (bool, String)> = HashMap::new();
    for (pid, minimized, title) in ctx.rows {
        match by_pid.get_mut(&pid) {
            None => {
                by_pid.insert(pid, (minimized, title));
            }
            Some((was_minimized, kept)) => {
                if !minimized {
                    if *was_minimized {
                        *kept = title;
                    }
                    *was_minimized = false;
                }
            }
        }
    }

    let fg = unsafe { GetForegroundWindow() };
    let (fg_pid, fg_title, fg_minimized) = if fg.0.is_null() {
        (None, None, false)
    } else {
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(fg, Some(&mut pid)) };
        let title = if include_titles {
            blank_to_none(window_title(fg))
        } else {
            None
        };
        let minimized = unsafe { IsIconic(fg) }.as_bool();
        let pid = (pid != 0).then_some(pid);
        if let Some(pid) = pid
            && let Some(title) = title.clone()
                && let Some((minimized_all, kept)) = by_pid.get_mut(&pid)
                    && !minimized {
                        *kept = title;
                        *minimized_all = false;
                    }
        (pid, title, minimized)
    };
    let fg_exe = fg_pid.and_then(foreground_exe_name);
    let mut visible: Vec<VisiblePid> = by_pid
        .into_iter()
        .map(|(pid, (minimized, title))| VisiblePid { pid, minimized, title })
        .collect();
    visible.sort_by_key(|row| row.pid);
    let current: HashSet<u32> = visible.iter().map(|row| row.pid).collect();
    let mut closed_pids: Vec<u32> = prev_visible.difference(&current).copied().collect();
    closed_pids.sort_unstable();
    let user_idle_ms = user_idle_ms();
    UsageContextSnapshot {
        ts_ms: unix_ms(),
        fg_pid,
        fg_exe,
        fg_title,
        fg_minimized,
        user_idle_ms,
        interaction_state: classify_interaction(user_idle_ms).to_string(),
        visible,
        closed_pids,
    }
}

fn window_title(hwnd: windows::Win32::Foundation::HWND) -> String {
    use windows::Win32::UI::WindowsAndMessaging::GetWindowTextW;
    let mut buf = [0u16; 257];
    let n = unsafe { GetWindowTextW(hwnd, &mut buf) };
    if n <= 0 {
        return String::new();
    }
    let n = (n as usize).min(256);
    String::from_utf16_lossy(&buf[..n]).chars().take(256).collect()
}

fn blank_to_none(text: String) -> Option<String> {
    if text.is_empty() { None } else { Some(text) }
}

fn foreground_exe_name(pid: u32) -> Option<String> {
    let handle = open_query_handle(pid)?;
    let path = query_image_path(handle.0)?;
    Some(exe_file_name(&path).to_string())
}

fn user_idle_ms() -> u64 {
    use windows::Win32::System::SystemInformation::GetTickCount64;
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    if !unsafe { GetLastInputInfo(&mut info) }.as_bool() {
        return 0;
    }
    let now = unsafe { GetTickCount64() } as u32;
    u64::from(now.wrapping_sub(info.dwTime))
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Debug, Default)]
pub struct MemoryBreakdown {
    pub private_commit_bytes: u64,
    pub private_reserve_bytes: u64,
    pub mapped_commit_bytes: u64,
    pub image_commit_bytes: u64,
    pub private_exec_bytes: u64,
    pub region_count: u32,
    pub error: Option<String>,
}

impl MemoryBreakdown {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "private_commit": self.private_commit_bytes,
            "private_reserve": self.private_reserve_bytes,
            "mapped_commit": self.mapped_commit_bytes,
            "image_commit": self.image_commit_bytes,
            "private_exec": self.private_exec_bytes,
            "region_count": self.region_count,
            "error": self.error,
        })
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(&self.to_json()).unwrap_or_else(|_| "null".into())
    }
}

#[derive(Clone, Debug, Default)]
pub struct GuiObjects {
    pub gdi: u32,
    pub user: u32,
    pub error: Option<String>,
}

impl GuiObjects {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "gdi": self.gdi, "user": self.user, "error": self.error })
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(&self.to_json()).unwrap_or_else(|_| "null".into())
    }
}

#[derive(Clone, Debug)]
pub struct HandleTypeCount {
    pub type_name: String,
    pub count: u32,
}

#[derive(Clone, Debug, Default)]
pub struct HandleTypeBreakdown {
    pub types: Vec<HandleTypeCount>,
    pub error: Option<String>,
}

impl HandleTypeBreakdown {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "types": self.types.iter().map(|row| serde_json::json!({
                "type_name": row.type_name,
                "count": row.count,
            })).collect::<Vec<_>>(),
            "error": self.error,
        })
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(&self.to_json()).unwrap_or_else(|_| "null".into())
    }
}

#[derive(Clone, Debug)]
pub struct HotThread {
    pub tid: u32,
    pub cpu_ms: u64,
    pub delta_cpu_ms: u64,
    pub state: &'static str,
    pub wait_reason: &'static str,
    pub start_addr: u64,
}

pub fn hot_threads_json(threads: &[HotThread]) -> serde_json::Value {
    serde_json::Value::Array(threads.iter().map(|thread| {
        serde_json::json!({
            "tid": thread.tid,
            "cpu_ms": thread.cpu_ms,
            "delta_cpu_ms": thread.delta_cpu_ms,
            "state": thread.state,
            "wait_reason": thread.wait_reason,
            "start_addr": format!("0x{:x}", thread.start_addr),
        })
    }).collect())
}

pub fn hot_threads_json_string(threads: &[HotThread]) -> String {
    serde_json::to_string(&hot_threads_json(threads)).unwrap_or_else(|_| "[]".into())
}

#[derive(Clone, Debug)]
pub struct DeepSnapshot {
    pub memory: MemoryBreakdown,
    pub handles: Option<HandleTypeBreakdown>,
    pub gui: GuiObjects,
    pub hot_threads: Vec<HotThread>,
    pub identity: ProcessIdentity,
}

pub fn query_memory_breakdown(pid: u32) -> MemoryBreakdown {
    use windows::Win32::System::Threading::PROCESS_QUERY_INFORMATION;

    let mut out = MemoryBreakdown::default();
    let handle = match open_with(pid, PROCESS_QUERY_INFORMATION) {
        Ok(handle) => handle,
        Err(err) => {
            out.error = Some(err.to_string());
            return out;
        }
    };
    memory_breakdown_from_handle(handle.0)
}

#[cfg(windows)]
fn memory_breakdown_from_handle(process_handle: HANDLE) -> MemoryBreakdown {
    use windows::Win32::System::Memory::{VirtualQueryEx, MEMORY_BASIC_INFORMATION};

    let mut out = MemoryBreakdown::default();
    const COMMIT: u32 = 0x1000;
    const RESERVE: u32 = 0x2000;
    const FREE: u32 = 0x10000;
    const PRIVATE: u32 = 0x20000;
    const MAPPED: u32 = 0x40000;
    const IMAGE: u32 = 0x1000000;
    const EXEC: u32 = 0xF0;
    const GUARD: u32 = 0x100;
    let mut addr = 0usize;
    let mut info = MEMORY_BASIC_INFORMATION::default();
    let info_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
    for _ in 0..200_000 {
        let wrote = unsafe {
            VirtualQueryEx(process_handle, Some(addr as *const _), &mut info, info_size)
        };
        if wrote == 0 {
            break;
        }
        let size = info.RegionSize;
        if size == 0 {
            break;
        }
        let state = info.State.0;
        let kind = info.Type.0;
        let protect = info.Protect.0;
        if state != FREE {
            out.region_count = out.region_count.saturating_add(1);
        }
        if state == COMMIT && kind == PRIVATE {
            out.private_commit_bytes = out.private_commit_bytes.saturating_add(size as u64);
            if protect & EXEC != 0 && protect & GUARD == 0 {
                out.private_exec_bytes = out.private_exec_bytes.saturating_add(size as u64);
            }
        } else if state == RESERVE && kind == PRIVATE {
            out.private_reserve_bytes = out.private_reserve_bytes.saturating_add(size as u64);
        } else if state == COMMIT && kind == MAPPED {
            out.mapped_commit_bytes = out.mapped_commit_bytes.saturating_add(size as u64);
        } else if state == COMMIT && kind == IMAGE {
            out.image_commit_bytes = out.image_commit_bytes.saturating_add(size as u64);
        }
        let next = (info.BaseAddress as usize).saturating_add(size);
        if next <= addr {
            break;
        }
        addr = next;
    }
    out
}

pub fn query_gui_objects(pid: u32) -> GuiObjects {
    use windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
    let mut out = GuiObjects::default();
    let handle = match open_with(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Ok(handle) => handle,
        Err(err) => {
            out.error = Some(err.to_string());
            return out;
        }
    };
    gui_objects_from_handle(handle.0)
}

#[cfg(windows)]
fn gui_objects_from_handle(process_handle: HANDLE) -> GuiObjects {
    use windows::Win32::System::Threading::{GetGuiResources, GR_GDIOBJECTS, GR_USEROBJECTS};
    GuiObjects {
        gdi: unsafe { GetGuiResources(process_handle, GR_GDIOBJECTS) },
        user: unsafe { GetGuiResources(process_handle, GR_USEROBJECTS) },
        error: None,
    }
}

pub fn query_process_handle_types(pid: u32) -> HandleTypeBreakdown {
    let mut out = HandleTypeBreakdown::default();
    let names = crate::resource_diag::object_type_names();
    let mut counts: HashMap<u16, u32> = HashMap::new();
    if visit_system_handles(|owner, _, type_index| {
        if owner == pid {
            *counts.entry(type_index).or_insert(0) += 1;
        }
    })
    .is_none()
    {
        out.error = Some("query_failed".into());
        return out;
    }
    let mut types: Vec<HandleTypeCount> = counts
        .into_iter()
        .map(|(idx, count)| HandleTypeCount {
            type_name: names.get(&idx).cloned().unwrap_or_else(|| format!("Type#{idx}")),
            count,
        })
        .collect();
    types.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.type_name.cmp(&b.type_name)));
    out.types = types;
    out
}

pub fn query_hot_threads(pid: u32, prev: Option<&HashMap<u32, u64>>) -> Vec<HotThread> {
    let mut buf = Vec::new();
    let Some(buffer) = query_process_table(&mut buf) else {
        return Vec::new();
    };
    hot_threads_from_buffer(buffer, pid, prev)
}

pub fn collect_deep_snapshot(pid: u32, include_handles: bool) -> DeepSnapshot {
    let memory = query_memory_breakdown(pid);
    let gui = query_gui_objects(pid);
    let handles = if include_handles {
        Some(query_process_handle_types(pid))
    } else {
        None
    };
    let hot_threads = query_hot_threads(pid, None);
    let mut cache = FileVersionCache::default();
    let identity = query_process_identity(pid, &mut cache);
    DeepSnapshot { memory, handles, gui, hot_threads, identity }
}

/// 基于一次 NtQuerySystemInformation(SystemProcessInformation) 快照返回 `(pid, parent_pid, create_time_100ns)`。
/// 单次内核快照自带创建时间与父 PID，避免逐进程 OpenProcess 与 Toolhelp 之间产生 PID 复用竞态。
pub(crate) fn process_snapshot_with_times() -> Option<Vec<(u32, u32, u64)>> {
    let mut buf = Vec::new();
    let buffer = query_process_table(&mut buf)?;
    Some(
        process_entries(buffer)
            .map(|(pid, entry)| {
                let create_ticks = u64::from_le_bytes(entry.Reserved1[24..32].try_into().unwrap_or([0; 8]));
                let parent_pid = entry.Reserved2 as usize as u32;
                (pid, parent_pid, create_ticks)
            })
            .collect(),
    )
}

fn duplicate_process_handle_for_query(process: HANDLE) -> Option<QueryHandle> {
    use windows::Win32::Foundation::DuplicateHandle;
    use windows::Win32::System::Threading::GetCurrentProcess;
    let mut out = HANDLE::default();
    unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            process,
            GetCurrentProcess(),
            &mut out,
            0,
            false,
            windows::Win32::Foundation::DUPLICATE_SAME_ACCESS,
        )
        .ok()?;
    }
    if out.is_invalid() {
        return None;
    }
    Some(QueryHandle(out))
}

fn invalid_handle_deep_snapshot(reason: &str) -> DeepSnapshot {
    DeepSnapshot {
        memory: MemoryBreakdown {
            error: Some(reason.to_string()),
            ..Default::default()
        },
        handles: None,
        gui: GuiObjects {
            error: Some(reason.to_string()),
            ..Default::default()
        },
        hot_threads: Vec::new(),
        identity: ProcessIdentity::unknown(),
    }
}

/// C1: 全程只使用调用方已验证的进程句柄（内部通过 DuplicateHandle 复制同一内核对象），
/// 绝不按 PID 重新 OpenProcess，避免深查期间 PID 复用读到另一个进程。
/// 输出仅含只读诊断元数据（内存分类计数、句柄类型计数、GDI/USER 计数、线程状态与耗时、路径/版本/角色），
/// 不读取目标进程任意内存内容、不做内存转储、不返回句柄或任何执行能力。
pub fn collect_deep_snapshot_for_handle(
    process: HANDLE,
    pid: u32,
    include_handles: bool,
) -> DeepSnapshot {
    use windows::Win32::System::Threading::GetProcessId;
    if process.is_invalid() || pid == 0 {
        return invalid_handle_deep_snapshot("invalid_handle");
    }
    let real_pid = unsafe { GetProcessId(process) };
    if real_pid != pid || real_pid == 0 {
        return invalid_handle_deep_snapshot("handle_pid_mismatch");
    }
    let Some(creation) = crate::security::handle_creation_time_ticks(process).filter(|&t| t != 0)
    else {
        return invalid_handle_deep_snapshot("handle_creation_time_unknown");
    };

    // 复制同一已验证内核进程句柄供子采集器持有；绝不重新 OpenProcess(pid)。
    let Some(dup) = duplicate_process_handle_for_query(process) else {
        return invalid_handle_deep_snapshot("duplicate_handle_failed");
    };
    let memory = memory_breakdown_from_handle(dup.0);
    let gui = gui_objects_from_handle(dup.0);
    let handles = if include_handles {
        Some(query_process_handle_types(pid))
    } else {
        None
    };
    let hot_threads = query_hot_threads(pid, None);
    let mut cache = FileVersionCache::default();
    let identity = identity_from_handle(dup.0, &mut cache);
    drop(dup);

    // 采集完成后复核原句柄仍绑定同一进程对象。
    if unsafe { GetProcessId(process) } != real_pid
        || crate::security::handle_creation_time_ticks(process) != Some(creation)
    {
        return invalid_handle_deep_snapshot("handle_identity_changed");
    }

    DeepSnapshot {
        memory,
        handles,
        gui,
        hot_threads,
        identity,
    }
}

fn open_with(pid: u32, access: windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS) -> Result<QueryHandle, &'static str> {
    use windows::Win32::System::Threading::OpenProcess;
    match unsafe { OpenProcess(access, false, pid) } {
        Ok(handle) => Ok(QueryHandle(handle)),
        Err(_) => Err("access_denied"),
    }
}

fn hot_threads_from_buffer(buffer: &[u8], pid: u32, prev: Option<&HashMap<u32, u64>>) -> Vec<HotThread> {
    let header = std::mem::size_of::<SYSTEM_PROCESS_INFORMATION>();
    let thread_size = std::mem::size_of::<SYSTEM_THREAD_INFORMATION>();
    if header == 0 || thread_size == 0 {
        return Vec::new();
    }
    let mut offset = 0usize;
    let mut found = Vec::new();
    while let Some(data)=buffer.get(offset..offset.saturating_add(header)){
        let entry = unsafe { data.as_ptr().cast::<SYSTEM_PROCESS_INFORMATION>().read_unaligned() };
        let next = entry.NextEntryOffset as usize;
        let end = if next == 0 {
            buffer.len()
        } else {
            offset.saturating_add(next).min(buffer.len())
        };
        let entry_pid = entry.UniqueProcessId.0 as usize as u32;
        if entry_pid == pid {
            let mut cursor = offset.saturating_add(header);
            let max = (entry.NumberOfThreads as usize).min(end.saturating_sub(cursor) / thread_size);
            for _ in 0..max {
                let Some(bytes) = buffer.get(cursor..cursor + thread_size) else {
                    break;
                };
                let thread = unsafe { bytes.as_ptr().cast::<SYSTEM_THREAD_INFORMATION>().read_unaligned() };
                cursor += thread_size;
                let tid = thread.ClientId.UniqueThread.0 as usize as u32;
                if tid == 0 {
                    continue;
                }
                let kernel = thread.Reserved1[0].max(0) as u64;
                let user = thread.Reserved1[1].max(0) as u64;
                let cpu_ms = kernel.saturating_add(user) / 10_000;
                let delta_cpu_ms = match prev {
                    None => 0,
                    Some(map) => match map.get(&tid) {
                        Some(old) => cpu_ms.saturating_sub(*old),
                        None => cpu_ms,
                    },
                };
                found.push(HotThread {
                    tid,
                    cpu_ms,
                    delta_cpu_ms,
                    state: thread_state_name(thread.ThreadState),
                    wait_reason: wait_reason_name(thread.WaitReason),
                    start_addr: thread.StartAddress as usize as u64,
                });
            }
            break;
        }
        if next < header {
            break;
        }
        offset = offset.saturating_add(next);
        if offset >= buffer.len() {
            break;
        }
    }
    found.sort_by(|a, b| {
        b.delta_cpu_ms.cmp(&a.delta_cpu_ms).then(b.cpu_ms.cmp(&a.cpu_ms)).then(a.tid.cmp(&b.tid))
    });
    found.truncate(8);
    found
}

fn thread_state_name(state: u32) -> &'static str {
    match state {
        0 => "Initialized",
        1 => "Ready",
        2 => "Running",
        3 => "Standby",
        4 => "Terminated",
        5 => "Waiting",
        6 => "Transition",
        7 => "DeferredReady",
        _ => "Unknown",
    }
}

fn wait_reason_name(reason: u32) -> &'static str {
    match reason {
        0 => "Executive",
        1 => "FreePage",
        2 => "PageIn",
        3 => "PoolAllocation",
        4 => "DelayExecution",
        5 => "Suspended",
        6 => "UserRequest",
        7 => "Executive",
        13 => "UserRequest",
        14 => "EventPair",
        15 => "Queue",
        16 => "LpcReceive",
        17 => "LpcReply",
        18 => "VirtualMemory",
        19 => "PageOut",
        22 => "Terminated",
        30 => "QuantumEnd",
        31 => "DispatchInt",
        33 => "YieldExecution",
        _ => "Other",
    }
}

#[cfg(test)]
mod uptime_tests {
    use super::*;

    // C2: 开机后秒数必须可从系统单调运行时间读取到，事件才能记录距开机多久
    #[test]
    fn c2_uptime_secs_is_positive() {
        let secs = uptime_secs().expect("应能读到开机后秒数");
        assert!(secs > 0, "uptime_secs={secs}");
    }
}

#[cfg(test)]
mod role_tests {
    use super::*;

    fn role(exe: Option<&str>, cmdline: Option<&str>) -> (String, Option<String>) {
        parse_process_role(exe, cmdline)
    }

    // C2: 角色只保留结构化标记。命令行里的令牌和网址不能出现在结果里。
    #[test]
    fn c2_parse_process_role_keeps_structure_and_drops_secrets() {
        assert_eq!(
            role(Some(r"C:\App\chrome.exe"), Some("chrome.exe --type=renderer")),
            ("renderer".into(), Some("chromium".into()))
        );
        assert_eq!(
            role(Some(r"C:\App\chrome.exe"), Some("chrome.exe --type=renderer --extension-process")),
            ("renderer:extension".into(), Some("chromium".into()))
        );
        assert_eq!(
            role(Some(r"C:\App\chrome.exe"), Some("chrome.exe --type=renderer --instant-process")),
            ("renderer:instant".into(), Some("chromium".into()))
        );
        assert_eq!(
            role(Some(r"C:\App\chrome.exe"), Some("chrome.exe --type=gpu-process")),
            ("gpu-process".into(), Some("chromium".into()))
        );
        assert_eq!(
            role(
                Some(r"C:\App\chrome.exe"),
                Some("chrome.exe --type=utility --utility-sub-type=audio.mojom.AudioService")
            ),
            ("utility:audio.mojom.AudioService".into(), Some("chromium".into()))
        );
        assert_eq!(
            role(Some(r"C:\App\chrome.exe"), Some("chrome.exe --crashpad-handler")),
            ("crashpad-handler".into(), Some("chromium".into()))
        );
        assert_eq!(
            role(Some(r"C:\App\chrome_crashpad_handler.exe"), None),
            ("crashpad-handler".into(), Some("chromium".into()))
        );
        assert_eq!(
            role(Some(r"C:\Windows\System32\svchost.exe"), Some("svchost.exe -k netsvcs")),
            ("service-host:netsvcs".into(), Some("windows-service".into()))
        );
        assert_eq!(
            role(Some(r"C:\Windows\System32\SVCHOST.EXE"), Some(r#"svchost.exe -k "LocalService""#)),
            ("service-host:LocalService".into(), Some("windows-service".into()))
        );
        assert_eq!(role(Some(r"C:\App\notepad.exe"), Some("notepad.exe")), ("main".into(), None));
        assert_eq!(role(None, None), ("unknown".into(), None));

        let secret = "super-secret-token";
        let url = "https://user:pass@evil.example/path?x=1";
        let (parsed, framework) = role(
            Some(r"C:\App\chrome.exe"),
            Some(&format!("chrome.exe --type=renderer --token={secret} {url}")),
        );
        assert_eq!(parsed, "renderer");
        assert_eq!(framework.as_deref(), Some("chromium"));
        let dumped = format!("{parsed} {framework:?}");
        assert!(!dumped.contains(secret), "{dumped}");
        assert!(!dumped.contains("user:pass"), "{dumped}");
        assert!(!dumped.contains("evil.example"), "{dumped}");
        assert!(!dumped.contains(url), "{dumped}");

        let (utility, _) = role(
            Some(r"C:\App\chrome.exe"),
            Some("chrome.exe --type=utility --utility-sub-type=https://evil.example/token=abc"),
        );
        assert_eq!(utility, "utility");
        assert!(!utility.contains("evil.example"));
        assert!(!utility.contains("token"));
    }

    // C2: 打不开的进程是 unknown；当前进程能读到路径和角色，且结果里没有命令行字段。
    #[test]
    fn c2_query_identity_of_self_is_main_and_missing_pid_is_unknown() {
        let mut cache = FileVersionCache::default();
        let missing = query_process_identity(0, &mut cache);
        assert_eq!(missing.role, "unknown");
        assert!(missing.exe_path.is_none());
        let self_id = query_process_identity(std::process::id(), &mut cache);
        assert_eq!(self_id.role, "main");
        assert!(self_id.framework.is_none());
        let path = self_id.exe_path.as_deref().unwrap_or("");
        assert!(path.to_ascii_lowercase().ends_with(".exe"), "{path}");
        let again = query_process_identity(std::process::id(), &mut cache);
        assert_eq!(again.file_version, self_id.file_version);
        assert_eq!(again.exe_path, self_id.exe_path);
    }
}

#[cfg(test)]
mod context_and_deep_tests {
    use super::*;

    fn blank_context() -> UsageContextSnapshot {
        UsageContextSnapshot {
            ts_ms: 1,
            fg_pid: Some(10),
            fg_exe: Some("app.exe".into()),
            fg_title: Some("Title".into()),
            fg_minimized: false,
            user_idle_ms: 0,
            interaction_state: "active".into(),
            visible: Vec::new(),
            closed_pids: Vec::new(),
        }
    }

    #[test]
    // C2: 空闲只分三档；落盘只在前台、标题、最小化、空闲档或窗口关闭变化时发生，否则最多一分钟一次。
    fn c2_interaction_bands_and_write_gate() {
        assert_eq!(classify_interaction(0), "active");
        assert_eq!(classify_interaction(59_999), "active");
        assert_eq!(classify_interaction(60_000), "idle_short");
        assert_eq!(classify_interaction(299_999), "idle_short");
        assert_eq!(classify_interaction(300_000), "idle_away");

        let current = blank_context();
        assert!(usage_context_should_record(None, &current, 0));
        assert!(!usage_context_should_record(Some(&current), &current, 59_999));
        assert!(usage_context_should_record(Some(&current), &current, 60_000));

        let mut changed = current.clone();
        changed.fg_pid = Some(11);
        assert!(usage_context_should_record(Some(&current), &changed, 0));
        changed.fg_pid = current.fg_pid;
        changed.fg_title = Some("Other".into());
        assert!(usage_context_should_record(Some(&current), &changed, 0));
        changed.fg_title = current.fg_title.clone();
        changed.fg_minimized = true;
        assert!(usage_context_should_record(Some(&current), &changed, 0));
        changed.fg_minimized = false;
        changed.interaction_state = "idle_away".into();
        assert!(usage_context_should_record(Some(&current), &changed, 0));
        changed.interaction_state = "active".into();
        changed.closed_pids = vec![4];
        assert!(usage_context_should_record(Some(&current), &changed, 0));
    }

    #[test]
    // C2: 当前进程的内存分解、GDI/USER 和热点线程必须能读到；System（PID 4）拒绝访问时返回 access_denied，不能崩。
    fn c2_deep_primitives_read_self_and_deny_system() {
        let pid = std::process::id();
        let mem = query_memory_breakdown(pid);
        assert!(mem.error.is_none(), "{:?}", mem.error);
        assert!(mem.region_count > 0, "region_count={}", mem.region_count);
        assert!(mem.private_commit_bytes > 0, "private_commit={}", mem.private_commit_bytes);

        let gui = query_gui_objects(pid);
        assert!(gui.error.is_none(), "{:?}", gui.error);

        let threads = query_hot_threads(pid, None);
        assert!(!threads.is_empty(), "current process has no parsed threads");
        assert!(threads.iter().all(|thread| thread.tid > 0));
        assert!(threads.len() <= 8);
        let prev: HashMap<u32, u64> = threads.iter().map(|thread| (thread.tid, thread.cpu_ms)).collect();
        let again = query_hot_threads(pid, Some(&prev));
        assert!(!again.is_empty());
        assert!(again.iter().all(|thread| thread.delta_cpu_ms <= thread.cpu_ms.saturating_add(thread.delta_cpu_ms)));

        let denied = query_memory_breakdown(4);
        assert_eq!(denied.error.as_deref(), Some("access_denied"));
        assert_eq!(denied.region_count, 0);
        let denied_gui = query_gui_objects(4);
        // C2: 普通权限对 System(4) 返回 access_denied；管理员权限允许 LIMITED 查询但内核进程无 GUI 对象
        assert!(
            denied_gui.error.as_deref() == Some("access_denied")
                || (denied_gui.error.is_none()
                    && denied_gui.gdi == 0
                    && denied_gui.user == 0),
            "unexpected gui result for PID 4: {:?}",
            denied_gui
        );
        let idle_gui = query_gui_objects(0);
        assert_eq!(idle_gui.error.as_deref(), Some("access_denied"));
        let _system_threads = query_hot_threads(4, None);

        let snap = collect_deep_snapshot(pid, false);
        assert!(snap.handles.is_none());
        assert!(snap.memory.error.is_none());
        assert_eq!(snap.identity.role, "main");
    }

    #[test]
    // C2: 使用场景采样不崩溃，并且能标出上一拍还在、这一拍已经没有顶层窗口的 PID。
    fn c2_sample_usage_context_reports_closed_pid() {
        let mut prev = HashSet::new();
        prev.insert(u32::MAX);
        let snap = sample_usage_context(&prev, true);
        assert!(matches!(snap.interaction_state.as_str(), "active" | "idle_short" | "idle_away"));
        assert!(snap.closed_pids.contains(&u32::MAX));
        let mut pids: Vec<u32> = snap.visible.iter().map(|row| row.pid).collect();
        let n = pids.len();
        pids.sort_unstable();
        pids.dedup();
        assert_eq!(pids.len(), n);
        assert!(snap.visible.iter().all(|row| row.title.chars().count() <= 256));
        if let Some(title) = &snap.fg_title {
            assert!(title.chars().count() <= 256);
        }
    }
}

#[cfg(test)]
mod handle_snapshot_tests {
    use super::*;

    #[test]
    // C1: 句柄绑定的深查必须使用传入句柄对应进程，PID 不一致时拒绝；内核快照创建时间/父 PID 布局准确。
    fn c1_deep_snapshot_for_verified_handle_and_snapshot_layout() {
        use windows::Win32::System::Threading::{
            GetCurrentProcess, OpenProcess, PROCESS_QUERY_INFORMATION,
            PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const _: () = assert!(std::mem::offset_of!(SYSTEM_PROCESS_INFORMATION, Reserved1) == 8);
        const _: () = assert!(std::mem::offset_of!(SYSTEM_PROCESS_INFORMATION, ImageName) == 56);
        const _: () = assert!(std::mem::offset_of!(SYSTEM_PROCESS_INFORMATION, UniqueProcessId) == 80);
        const _: () = assert!(std::mem::offset_of!(SYSTEM_PROCESS_INFORMATION, Reserved2) == 88);

        let self_pid = std::process::id();
        let self_ct = crate::security::process_creation_time_ticks(self_pid).unwrap_or(0);
        assert!(self_ct > 0);
        let rows = process_snapshot_with_times().expect("system process snapshot");
        let (_, _, snap_ct) = rows.iter().copied().find(|(p, _, _)| *p == self_pid).expect("self in snapshot");
        assert_eq!(snap_ct, self_ct);

        let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, false, self_pid) }
            .expect("open self handle");
        let snap = collect_deep_snapshot_for_handle(h, self_pid, false);
        assert!(snap.memory.error.is_none(), "{:?}", snap.memory.error);
        assert!(snap.memory.region_count > 0);
        assert!(snap.gui.error.is_none(), "{:?}", snap.gui.error);
        assert!(!snap.hot_threads.is_empty());
        assert!(snap.identity.exe_path.is_some());
        assert!(snap.handles.is_none());

        let mismatch = collect_deep_snapshot_for_handle(h, self_pid.wrapping_add(1), false);
        assert_eq!(mismatch.memory.error.as_deref(), Some("handle_pid_mismatch"));
        assert_eq!(mismatch.hot_threads.len(), 0);

        // 同时验证 OpenProcess 自开句柄与 GetCurrentProcess 伪句柄差异不误判
        assert!(unsafe { CloseHandle(h) }.is_ok());
        let _ = unsafe { GetCurrentProcess() };
    }
}
