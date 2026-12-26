use crate::logger::LatestSampleSummary;
use crate::net_tracer::NetRate;
use crate::types::Sample;
use chrono::{DateTime, Datelike, Local, TimeZone, Utc};
use std::path::Path;
use std::sync::atomic::{fence, AtomicU64, Ordering};

const LIVE_SHM_MAGIC: u32 = 0x4653_4C31; // "FSL1"
const LIVE_SHM_VERSION: u32 = 1;
pub const MAX_LIVE_PROC_NET: usize = 512;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveProcNetEntry {
    pub pid: u32,
    pub _pad: u32,
    pub pid_start: u64,
    pub sent_bps: u64,
    pub recv_bps: u64,
    pub sent_total: u64,
    pub recv_total: u64,
}

#[repr(C)]
struct LiveShmLayout {
    magic: u32,
    version: u32,
    seq: AtomicU64,
    db_hash: u64,
    service_pid: u32,
    net_enabled: u32,
    net_session_id: u64,
    heartbeat_ms: i64,
    sample_ts_ms: i64,
    cpu_usage_percent: f32,
    mem_usage_percent: f32,
    mem_available_mb: u64,
    net_sent_bps: u64,
    net_recv_bps: u64,
    disk_read_bps: u64,
    disk_write_bps: u64,
    has_gpu: u8,
    has_cpu_temp: u8,
    _pad1: [u8; 6],
    gpu_usage_percent: f32,
    cpu_temp_celsius: f32,
    unflushed_today_sent: u64,
    unflushed_today_recv: u64,
    unflushed_today_ymd: i32,
    proc_net_count: u32,
    proc_net_ts: i64,
    proc_net: [LiveProcNetEntry; MAX_LIVE_PROC_NET],
}

#[derive(Debug, Clone)]
pub struct LiveSnapshot {
    pub service_pid: u32,
    pub heartbeat_ms: i64,
    pub summary: LatestSampleSummary,
    pub unflushed_today_sent: u64,
    pub unflushed_today_recv: u64,
    pub unflushed_today_ymd: i32,
    pub net_enabled: bool,
    pub net_session_id: u64,
    pub proc_net_ts: i64,
    pub proc_net: Vec<LiveProcNetEntry>,
}

impl LiveSnapshot {
    pub fn heartbeat_rfc3339(&self) -> Option<String> {
        Utc.timestamp_millis_opt(self.heartbeat_ms)
            .single()
            .map(|dt| dt.to_rfc3339())
    }

    pub fn heartbeat_utc(&self) -> Option<DateTime<Utc>> {
        Utc.timestamp_millis_opt(self.heartbeat_ms).single()
    }
}

pub fn local_today_ymd() -> i32 {
    let today = Local::now().date_naive();
    today.year() * 10_000 + (today.month() as i32) * 100 + (today.day() as i32)
}

pub fn db_path_hash(path: &Path) -> u64 {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| {
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(path))
                .unwrap_or_else(|_| path.to_path_buf())
        }
    });
    let mut s = resolved.to_string_lossy().to_string();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_string();
    }
    #[cfg(windows)]
    {
        s = s.replace('/', "\\").to_ascii_lowercase();
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::path::PathBuf;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_ALL_ACCESS,
        FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
    };

    const GLOBAL_NAME: &str = "Global\\FindStutterLiveV1";
    const LOCAL_NAME: &str = "Local\\FindStutterLiveV1";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 共享内存 owner 只允许 GR（读），任何写/删除/改权限位都不应出现在 owner ACE 中。C1
    // C1: SECTION_MAP_READ (0x4) 在文件对象上是 FILE_APPEND_DATA，不能复用文件掩码。
    const SHM_OWNER_FORBIDDEN_MASK: u32 = !(0x8000_0000 | 0x0002_0000 | 0x1 | FILE_MAP_READ.0);

    pub struct LiveShmWriter {
        handle: HANDLE,
        view: MEMORY_MAPPED_VIEW_ADDRESS,
        db_hash: u64,
        db_path: PathBuf,
        owner_sid: String,
        last_owner_check_ms: i64,
        owner_valid: bool,
    }

    unsafe impl Send for LiveShmWriter {}

    impl LiveShmWriter {
        pub fn create(db_path: &Path) -> Option<Self> {
            let size = std::mem::size_of::<LiveShmLayout>() as u32;
            // 仅 SYSTEM、Administrators 与持久化 owner 可读；拿不到持久化 owner 不创建。C1
            let owner_sid = crate::security::read_service_owner_sid(db_path).ok()??;
            let sddl = wide(&crate::security::owner_shm_sddl(db_path)?);
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let sd_ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    PCWSTR(sddl.as_ptr()),
                    SDDL_REVISION_1,
                    &mut sd,
                    None,
                )
                .is_ok()
            };
            if !sd_ok || sd.0.is_null() {
                return None;
            }
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };
            let mut chosen: Option<HANDLE> = None;
            for name in [GLOBAL_NAME, LOCAL_NAME] {
                let w = wide(&format!("{name}-{}", std::process::id()));
                let raw = unsafe {
                    CreateFileMappingW(
                        INVALID_HANDLE_VALUE,
                        Some(&sa),
                        PAGE_READWRITE,
                        0,
                        size,
                        PCWSTR(w.as_ptr()),
                    )
                };
                let last_err = unsafe { GetLastError() };
                if let Ok(h) = raw {
                    if h.is_invalid() {
                        continue;
                    }
                    // 已存在同名对象绝不盲目接管写入：避免向伪造对象写数据或共享旧 ACL。
                    if last_err == ERROR_ALREADY_EXISTS {
                        unsafe {
                            let _ = CloseHandle(h);
                        }
                        continue;
                    }
                    if !crate::security::verify_kernel_object_security(
                        h,
                        &owner_sid,
                        SHM_OWNER_FORBIDDEN_MASK,
                    ) {
                        unsafe {
                            let _ = CloseHandle(h);
                        }
                        continue;
                    }
                    chosen = Some(h);
                    break;
                }
            }
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
            let handle = chosen?;
            let view = unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, size as usize) };
            if view.Value.is_null() {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return None;
            }
            let db_hash = db_path_hash(db_path);
            unsafe {
                std::ptr::write_bytes(view.Value as *mut u8, 0, size as usize);
                let layout = &mut *(view.Value as *mut LiveShmLayout);
                layout.magic = LIVE_SHM_MAGIC;
                layout.version = LIVE_SHM_VERSION;
                layout.db_hash = db_hash;
                layout.service_pid = std::process::id();
                layout.seq.store(0, Ordering::Release);
            }
            Some(Self {
                handle,
                view,
                db_hash,
                db_path: db_path.to_path_buf(),
                owner_sid,
                last_owner_check_ms: Utc::now().timestamp_millis(),
                owner_valid: true,
            })
        }

        /// C1: 持久化 owner 变更后旧 writer 已作废，供服务主循环判断并重建映射。
        pub fn is_owner_valid(&self) -> bool {
            self.owner_valid
        }

        #[expect(clippy::too_many_arguments)]
        pub fn publish(
            &mut self,
            sample: &Sample,
            net_enabled: bool,
            net_session_id: u64,
            unflushed_today_sent: u64,
            unflushed_today_recv: u64,
            unflushed_today_ymd: i32,
            proc_net_ts: i64,
            rates: &[NetRate],
        ) {
            if self.owner_valid {
                let now_ms = Utc::now().timestamp_millis();
                if now_ms.saturating_sub(self.last_owner_check_ms) >= 2_000 {
                    self.last_owner_check_ms = now_ms;
                    if crate::security::read_service_owner_sid(&self.db_path).ok().flatten().as_deref()
                        != Some(self.owner_sid.as_str())
                    {
                        self.owner_valid = false;
                        // 归属已变更：作废旧映射魔数并停止发布，后续由服务重建映射。
                        unsafe {
                            (*(self.view.Value as *mut LiveShmLayout)).magic = 0;
                        }
                    }
                }
            }
            if !self.owner_valid {
                return;
            }
            let layout = unsafe { &mut *(self.view.Value as *mut LiveShmLayout) };
            let cur = layout.seq.load(Ordering::Relaxed);
            layout.seq.store(cur.wrapping_add(1) | 1, Ordering::Release);
            fence(Ordering::SeqCst);

            layout.magic = LIVE_SHM_MAGIC;
            layout.version = LIVE_SHM_VERSION;
            layout.db_hash = self.db_hash;
            layout.service_pid = std::process::id();
            layout.net_enabled = u32::from(net_enabled);
            layout.net_session_id = net_session_id;
            layout.heartbeat_ms = Utc::now().timestamp_millis();
            layout.sample_ts_ms = sample.timestamp.timestamp_millis();
            layout.cpu_usage_percent = sample.cpu_usage_percent;
            layout.mem_usage_percent = sample.mem_usage_percent;
            layout.mem_available_mb = sample.mem_available_mb;
            layout.net_sent_bps = sample.net_sent_bps;
            layout.net_recv_bps = sample.net_recv_bps;
            layout.disk_read_bps = sample.disk_read_bps;
            layout.disk_write_bps = sample.disk_write_bps;
            layout.has_gpu = u8::from(sample.gpu_usage_percent.is_some());
            layout.gpu_usage_percent = sample.gpu_usage_percent.unwrap_or(0.0);
            layout.has_cpu_temp = u8::from(sample.cpu_temp_celsius.is_some());
            layout.cpu_temp_celsius = sample.cpu_temp_celsius.unwrap_or(0.0);
            layout.unflushed_today_sent = unflushed_today_sent;
            layout.unflushed_today_recv = unflushed_today_recv;
            layout.unflushed_today_ymd = unflushed_today_ymd;
            layout.proc_net_ts = proc_net_ts;

            let mut count = 0usize;
            for r in rates.iter().take(MAX_LIVE_PROC_NET) {
                layout.proc_net[count] = LiveProcNetEntry {
                    pid: r.pid,
                    _pad: 0,
                    pid_start: r.process_start_100ns,
                    sent_bps: r.sent_bps,
                    recv_bps: r.recv_bps,
                    sent_total: r.sent_session_total_bytes,
                    recv_total: r.recv_session_total_bytes,
                };
                count += 1;
            }
            layout.proc_net_count = count as u32;

            fence(Ordering::SeqCst);
            let next_even = (cur.wrapping_add(2)) & !1;
            layout.seq.store(if next_even == 0 { 2 } else { next_even }, Ordering::Release);
        }
    }

    impl Drop for LiveShmWriter {
        fn drop(&mut self) {
            unsafe {
                let _ = UnmapViewOfFile(self.view);
                let _ = CloseHandle(self.handle);
            }
        }
    }

    pub struct LiveShmReader {
        handle: HANDLE,
        view: MEMORY_MAPPED_VIEW_ADDRESS,
        expected_db_hash: u64,
    }

    unsafe impl Send for LiveShmReader {}

    impl LiveShmReader {
        pub fn open(db_path: &Path) -> Option<Self> {
            let owner_sid = crate::security::ipc_owner_sid(db_path)?;
            let size = std::mem::size_of::<LiveShmLayout>();
            let service = crate::service_check::query_service_status("FindStutter").ok()??;
            if !service.running || service.pid == 0 { return None; }
            let handle = [GLOBAL_NAME, LOCAL_NAME].iter().find_map(|name| {
                let w = wide(&format!("{name}-{}", service.pid));
                unsafe {
                    // C1: 后续 GetSecurityInfo 读取 owner/DACL 需要 READ_CONTROL，仅 FILE_MAP_READ 会让合法 owner 也校验失败。
                    let raw = OpenFileMappingW(FILE_MAP_READ.0 | 0x0002_0000, false, PCWSTR(w.as_ptr()));
                    match raw {
                        Ok(h) if !h.is_invalid() => {
                            // 打开后核对对象所有者与 DACL，拒绝伪造或宽松 ACL 的共享内存。
                            if crate::security::verify_kernel_object_security(
                                h,
                                &owner_sid,
                                SHM_OWNER_FORBIDDEN_MASK,
                            ) {
                                Some(h)
                            } else {
                                let _ = CloseHandle(h);
                                None
                            }
                        }
                        _ => None,
                    }
                }
            })?;
            let view = unsafe { MapViewOfFile(handle, FILE_MAP_READ, 0, 0, size) };
            if view.Value.is_null() {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return None;
            }
            Some(Self {
                handle,
                view,
                expected_db_hash: db_path_hash(db_path),
            })
        }

        pub fn read(&self) -> Option<LiveSnapshot> {
            let layout = unsafe { &*(self.view.Value as *const LiveShmLayout) };
            for _ in 0..4 {
                let seq1 = layout.seq.load(Ordering::Acquire);
                if seq1 == 0 || (seq1 & 1) == 1 {
                    std::hint::spin_loop();
                    continue;
                }
                if layout.magic != LIVE_SHM_MAGIC || layout.version != LIVE_SHM_VERSION {
                    return None;
                }
                if layout.db_hash != self.expected_db_hash {
                    return None;
                }
                let service_pid = layout.service_pid;
                let net_enabled = layout.net_enabled != 0;
                let net_session_id = layout.net_session_id;
                let heartbeat_ms = layout.heartbeat_ms;
                let sample_ts_ms = layout.sample_ts_ms;
                let cpu_usage_percent = layout.cpu_usage_percent;
                let mem_usage_percent = layout.mem_usage_percent;
                let mem_available_mb = layout.mem_available_mb;
                let net_sent_bps = layout.net_sent_bps;
                let net_recv_bps = layout.net_recv_bps;
                let disk_read_bps = layout.disk_read_bps;
                let disk_write_bps = layout.disk_write_bps;
                let gpu_usage_percent = (layout.has_gpu != 0).then_some(layout.gpu_usage_percent);
                let cpu_temp_celsius = (layout.has_cpu_temp != 0).then_some(layout.cpu_temp_celsius);
                let unflushed_today_sent = layout.unflushed_today_sent;
                let unflushed_today_recv = layout.unflushed_today_recv;
                let unflushed_today_ymd = layout.unflushed_today_ymd;
                let proc_net_ts = layout.proc_net_ts;
                let count = (layout.proc_net_count as usize).min(MAX_LIVE_PROC_NET);
                let mut proc_net = Vec::with_capacity(count);
                proc_net.extend_from_slice(&layout.proc_net[..count]);

                fence(Ordering::Acquire);
                let seq2 = layout.seq.load(Ordering::Acquire);
                if seq1 == seq2 {
                    let ts_str = Utc
                        .timestamp_millis_opt(sample_ts_ms)
                        .single()
                        .map(|dt| dt.to_rfc3339())
                        .unwrap_or_default();
                    return Some(LiveSnapshot {
                        service_pid,
                        heartbeat_ms,
                        summary: LatestSampleSummary {
                            timestamp: ts_str,
                            cpu_usage_percent,
                            mem_usage_percent,
                            mem_available_mb,
                            net_sent_bps,
                            net_recv_bps,
                            disk_read_bps,
                            disk_write_bps,
                            gpu_usage_percent,
                            cpu_temp_celsius,
                        },
                        unflushed_today_sent,
                        unflushed_today_recv,
                        unflushed_today_ymd,
                        net_enabled,
                        net_session_id,
                        proc_net_ts,
                        proc_net,
                    });
                }
            }
            None
        }
    }

    // C1: 真实 section 上 GR 展开后的权限应可读，且可查询 DACL。
    #[test]
    fn c1_readonly_mapping_passes_owner_check() {
        let sid = crate::security::current_user_sid_string().unwrap();
        let name = wide(&format!("Local\\FindStutterAclTest-{}", std::process::id()));
        let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;{sid})"));
        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut sd, None,
            ).unwrap();
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };
            let writer = CreateFileMappingW(INVALID_HANDLE_VALUE, Some(&sa), PAGE_READWRITE, 0, 4096, PCWSTR(name.as_ptr()));
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            let writer = writer.unwrap();
            let reader = OpenFileMappingW(FILE_MAP_READ.0 | 0x0002_0000, false, PCWSTR(name.as_ptr())).unwrap();
            let trusted = crate::security::verify_kernel_object_security(reader, &sid, SHM_OWNER_FORBIDDEN_MASK);
            let _ = CloseHandle(reader);
            let _ = CloseHandle(writer);
            assert!(trusted);
        }
    }

    impl Drop for LiveShmReader {
        fn drop(&mut self) {
            unsafe {
                let _ = UnmapViewOfFile(self.view);
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub struct LiveShmWriter;
    impl LiveShmWriter {
        pub fn create(_db_path: &Path) -> Option<Self> {
            None
        }
        pub fn is_owner_valid(&self) -> bool { false }
        #[allow(clippy::too_many_arguments)]
        pub fn publish(
            &mut self,
            _sample: &Sample,
            _net_enabled: bool,
            _net_session_id: u64,
            _unflushed_today_sent: u64,
            _unflushed_today_recv: u64,
            _unflushed_today_ymd: i32,
            _proc_net_ts: i64,
            _rates: &[NetRate],
        ) {
        }
    }

    pub struct LiveShmReader;
    impl LiveShmReader {
        pub fn open(_db_path: &Path) -> Option<Self> {
            None
        }
        pub fn read(&self) -> Option<LiveSnapshot> {
            None
        }
    }
}

pub use platform::{LiveShmReader, LiveShmWriter};

pub fn read_live_snapshot(db_path: &Path) -> Option<LiveSnapshot> {
    LiveShmReader::open(db_path).and_then(|r| r.read())
}
