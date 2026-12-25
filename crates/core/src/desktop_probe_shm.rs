use crate::live_shm::db_path_hash;
use chrono::Utc;
use std::path::Path;
use std::sync::atomic::{fence, AtomicU64, Ordering};

// C29, C30, C32, C33: Session 1 桌面交互探针与 Session 0 后台服务之间的无锁共享内存桥，
// 用于把真实“鼠标动不了 / 桌面消息冻结 / 前台软件点击不了”事件跨会话传给服务统一落库，并同步探针开关与纯净暂停态。
const DESKTOP_SHM_MAGIC: u32 = 0x4653_4431;
const DESKTOP_SHM_VERSION: u32 = 1;
pub const DESKTOP_INCIDENT_RING: usize = 8;
const PROC_NAME_BYTES: usize = 64;
const WINDOW_TITLE_BYTES: usize = 128;

const CTRL_HAS_PREFS: u32 = 1 << 0;
const CTRL_PROBE_ENABLED: u32 = 1 << 1;
const CTRL_PROBE_AC_ONLY: u32 = 1 << 2;
const CTRL_CLEAN_PAUSED: u32 = 1 << 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopControlFlags {
    pub has_prefs: bool,
    pub probe_enabled: bool,
    pub probe_ac_only: bool,
    pub clean_paused: bool,
}

impl Default for DesktopControlFlags {
    fn default() -> Self {
        Self {
            has_prefs: false,
            probe_enabled: true,
            probe_ac_only: true,
            clean_paused: false,
        }
    }
}

impl DesktopControlFlags {
    pub fn to_bits(self) -> u32 {
        let mut bits = 0u32;
        if self.has_prefs {
            bits |= CTRL_HAS_PREFS;
        }
        if self.probe_enabled {
            bits |= CTRL_PROBE_ENABLED;
        }
        if self.probe_ac_only {
            bits |= CTRL_PROBE_AC_ONLY;
        }
        if self.clean_paused {
            bits |= CTRL_CLEAN_PAUSED;
        }
        bits
    }

    pub fn from_bits(bits: u32) -> Self {
        if (bits & CTRL_HAS_PREFS) == 0 {
            return Self::default();
        }
        Self {
            has_prefs: true,
            probe_enabled: (bits & CTRL_PROBE_ENABLED) != 0,
            probe_ac_only: (bits & CTRL_PROBE_AC_ONLY) != 0,
            clean_paused: (bits & CTRL_CLEAN_PAUSED) != 0,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopIncidentKind {
    UiFrozen = 1,
    DesktopFreeze = 2,
}

impl DesktopIncidentKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::UiFrozen),
            2 => Some(Self::DesktopFreeze),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopIncident {
    pub seq: u64,
    pub kind: DesktopIncidentKind,
    pub onset_unix_ms: i64,
    pub duration_ms: u64,
    pub pid: u32,
    pub proc_name: String,
    pub window_title: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesktopActiveState {
    pub kind: Option<DesktopIncidentKind>,
    pub onset_unix_ms: i64,
    pub duration_ms: u64,
    pub pid: u32,
    pub proc_name: String,
    pub window_title: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesktopProbeSnapshot {
    pub heartbeat_ms: i64,
    pub probe_pid: u32,
    pub control: DesktopControlFlags,
    pub active: DesktopActiveState,
    pub incidents: Vec<DesktopIncident>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawIncidentSlot {
    seq: u64,
    onset_unix_ms: i64,
    duration_ms: u64,
    pid: u32,
    kind: u8,
    proc_name_len: u8,
    window_title_len: u8,
    _pad: u8,
    proc_name: [u8; PROC_NAME_BYTES],
    window_title: [u8; WINDOW_TITLE_BYTES],
}

impl Default for RawIncidentSlot {
    fn default() -> Self {
        Self {
            seq: 0,
            onset_unix_ms: 0,
            duration_ms: 0,
            pid: 0,
            kind: 0,
            proc_name_len: 0,
            window_title_len: 0,
            _pad: 0,
            proc_name: [0; PROC_NAME_BYTES],
            window_title: [0; WINDOW_TITLE_BYTES],
        }
    }
}

#[repr(C)]
struct DesktopProbeShmLayout {
    magic: u32,
    version: u32,
    seq: AtomicU64,
    db_hash: u64,
    probe_pid: u32,
    control_flags: u32,
    heartbeat_ms: i64,
    active_kind: u8,
    active_proc_name_len: u8,
    active_window_title_len: u8,
    _pad1: [u8; 5],
    active_onset_unix_ms: i64,
    active_duration_ms: u64,
    active_pid: u32,
    _pad2: u32,
    active_proc_name: [u8; PROC_NAME_BYTES],
    active_window_title: [u8; WINDOW_TITLE_BYTES],
    incidents: [RawIncidentSlot; DESKTOP_INCIDENT_RING],
}

fn write_utf8_buf<const N: usize>(src: &str, dst: &mut [u8; N]) -> u8 {
    dst.fill(0);
    let mut end = 0usize;
    for (idx, ch) in src.char_indices() {
        let next = idx + ch.len_utf8();
        if next > N {
            break;
        }
        end = next;
    }
    dst[..end].copy_from_slice(&src.as_bytes()[..end]);
    end as u8
}

fn read_utf8_buf(buf: &[u8], len: u8) -> String {
    let n = (len as usize).min(buf.len());
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

fn encode_into_layout(
    layout: &mut DesktopProbeShmLayout,
    db_hash: u64,
    probe_pid: u32,
    control: DesktopControlFlags,
    heartbeat_ms: i64,
    active: &DesktopActiveState,
    incidents: &[DesktopIncident],
) {
    let cur = layout.seq.load(Ordering::Relaxed);
    layout.seq.store(cur.wrapping_add(1) | 1, Ordering::Release);
    fence(Ordering::SeqCst);

    layout.magic = DESKTOP_SHM_MAGIC;
    layout.version = DESKTOP_SHM_VERSION;
    layout.db_hash = db_hash;
    layout.probe_pid = probe_pid;
    layout.control_flags = control.to_bits();
    layout.heartbeat_ms = heartbeat_ms;
    layout.active_kind = active.kind.map_or(0, |k| k as u8);
    layout.active_onset_unix_ms = active.onset_unix_ms;
    layout.active_duration_ms = active.duration_ms;
    layout.active_pid = active.pid;
    layout.active_proc_name_len = write_utf8_buf(&active.proc_name, &mut layout.active_proc_name);
    layout.active_window_title_len =
        write_utf8_buf(&active.window_title, &mut layout.active_window_title);

    let start = incidents.len().saturating_sub(DESKTOP_INCIDENT_RING);
    for (slot, item) in layout
        .incidents
        .iter_mut()
        .zip(incidents[start..].iter().map(Some).chain(std::iter::repeat(None)))
    {
        if let Some(inc) = item {
            slot.seq = inc.seq;
            slot.onset_unix_ms = inc.onset_unix_ms;
            slot.duration_ms = inc.duration_ms;
            slot.pid = inc.pid;
            slot.kind = inc.kind as u8;
            slot.proc_name_len = write_utf8_buf(&inc.proc_name, &mut slot.proc_name);
            slot.window_title_len = write_utf8_buf(&inc.window_title, &mut slot.window_title);
        } else {
            *slot = RawIncidentSlot::default();
        }
    }

    fence(Ordering::SeqCst);
    let next_even = cur.wrapping_add(2) & !1;
    layout
        .seq
        .store(if next_even == 0 { 2 } else { next_even }, Ordering::Release);
}

fn decode_from_layout(
    layout: &DesktopProbeShmLayout,
    expected_db_hash: u64,
) -> Option<DesktopProbeSnapshot> {
    for _ in 0..4 {
        let seq1 = layout.seq.load(Ordering::Acquire);
        if seq1 == 0 || (seq1 & 1) == 1 {
            std::hint::spin_loop();
            continue;
        }
        if layout.magic != DESKTOP_SHM_MAGIC || layout.version != DESKTOP_SHM_VERSION {
            return None;
        }
        if layout.db_hash != expected_db_hash {
            return None;
        }
        let heartbeat_ms = layout.heartbeat_ms;
        let probe_pid = layout.probe_pid;
        let control = DesktopControlFlags::from_bits(layout.control_flags);
        let active = DesktopActiveState {
            kind: DesktopIncidentKind::from_u8(layout.active_kind),
            onset_unix_ms: layout.active_onset_unix_ms,
            duration_ms: layout.active_duration_ms,
            pid: layout.active_pid,
            proc_name: read_utf8_buf(&layout.active_proc_name, layout.active_proc_name_len),
            window_title: read_utf8_buf(
                &layout.active_window_title,
                layout.active_window_title_len,
            ),
        };
        let mut incidents = Vec::with_capacity(DESKTOP_INCIDENT_RING);
        for slot in &layout.incidents {
            if slot.seq > 0 {
                if let Some(kind) = DesktopIncidentKind::from_u8(slot.kind) {
                    incidents.push(DesktopIncident {
                        seq: slot.seq,
                        kind,
                        onset_unix_ms: slot.onset_unix_ms,
                        duration_ms: slot.duration_ms,
                        pid: slot.pid,
                        proc_name: read_utf8_buf(&slot.proc_name, slot.proc_name_len),
                        window_title: read_utf8_buf(&slot.window_title, slot.window_title_len),
                    });
                }
            }
        }

        fence(Ordering::Acquire);
        let seq2 = layout.seq.load(Ordering::Acquire);
        if seq1 == seq2 {
            incidents.sort_by_key(|i| i.seq);
            return Some(DesktopProbeSnapshot {
                heartbeat_ms,
                probe_pid,
                control,
                active,
                incidents,
            });
        }
    }
    None
}

mod platform {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_ALL_ACCESS,
        FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
    };

    const GLOBAL_NAME: &str = "Global\\FindStutterDesktopV1";
    const LOCAL_NAME: &str = "Local\\FindStutterDesktopV1";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub struct DesktopProbeShmHost {
        handle: HANDLE,
        view: MEMORY_MAPPED_VIEW_ADDRESS,
        db_hash: u64,
    }

    unsafe impl Send for DesktopProbeShmHost {}

    impl DesktopProbeShmHost {
        pub fn create(db_path: &Path) -> Option<Self> {
            Self::create_named(db_path, &[GLOBAL_NAME, LOCAL_NAME])
        }

        pub(crate) fn create_named(db_path: &Path, names: &[&str]) -> Option<Self> {
            let size = std::mem::size_of::<DesktopProbeShmLayout>() as u32;
            // C29, C30: 允许已登录用户（Session 1 GUI）读写该共享内存以回传真实交互卡死信号
            let sddl = wide("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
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
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: if sd_ok { sd.0 } else { std::ptr::null_mut() },
                bInheritHandle: false.into(),
            };
            let handle = names.iter().find_map(|name| {
                let w = wide(name);
                unsafe {
                    CreateFileMappingW(
                        INVALID_HANDLE_VALUE,
                        Some(&sa),
                        PAGE_READWRITE,
                        0,
                        size,
                        PCWSTR(w.as_ptr()),
                    )
                    .ok()
                    .filter(|h| !h.is_invalid())
                }
            });
            if sd_ok && !sd.0.is_null() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(sd.0)));
                }
            }
            let handle = handle?;
            let view =
                unsafe { MapViewOfFile(handle, FILE_MAP_ALL_ACCESS, 0, 0, size as usize) };
            if view.Value.is_null() {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return None;
            }
            let db_hash = db_path_hash(db_path);
            unsafe {
                std::ptr::write_bytes(view.Value as *mut u8, 0, size as usize);
                let layout = &mut *(view.Value as *mut DesktopProbeShmLayout);
                layout.magic = DESKTOP_SHM_MAGIC;
                layout.version = DESKTOP_SHM_VERSION;
                layout.db_hash = db_hash;
                layout.seq.store(0, Ordering::Release);
            }
            Some(Self {
                handle,
                view,
                db_hash,
            })
        }

        pub fn read(&self) -> Option<DesktopProbeSnapshot> {
            let layout = unsafe { &*(self.view.Value as *const DesktopProbeShmLayout) };
            decode_from_layout(layout, self.db_hash)
        }
    }

    impl Drop for DesktopProbeShmHost {
        fn drop(&mut self) {
            unsafe {
                let _ = UnmapViewOfFile(self.view);
                let _ = CloseHandle(self.handle);
            }
        }
    }

    pub struct DesktopProbeShmClient {
        handle: HANDLE,
        view: MEMORY_MAPPED_VIEW_ADDRESS,
        db_hash: u64,
    }

    unsafe impl Send for DesktopProbeShmClient {}

    impl DesktopProbeShmClient {
        pub fn open(db_path: &Path) -> Option<Self> {
            Self::open_named(db_path, &[GLOBAL_NAME, LOCAL_NAME])
        }

        pub(crate) fn open_named(db_path: &Path, names: &[&str]) -> Option<Self> {
            let size = std::mem::size_of::<DesktopProbeShmLayout>();
            let access = (FILE_MAP_READ | FILE_MAP_WRITE).0;
            let handle = names.iter().find_map(|name| {
                let w = wide(name);
                unsafe {
                    OpenFileMappingW(access, false, PCWSTR(w.as_ptr()))
                        .ok()
                        .filter(|h| !h.is_invalid())
                }
            })?;
            let view = unsafe {
                MapViewOfFile(handle, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, size)
            };
            if view.Value.is_null() {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return None;
            }
            let expected_hash = db_path_hash(db_path);
            let layout = unsafe { &*(view.Value as *const DesktopProbeShmLayout) };
            if layout.magic != DESKTOP_SHM_MAGIC
                || layout.version != DESKTOP_SHM_VERSION
                || layout.db_hash != expected_hash
            {
                unsafe {
                    let _ = UnmapViewOfFile(view);
                    let _ = CloseHandle(handle);
                }
                return None;
            }
            Some(Self {
                handle,
                view,
                db_hash: expected_hash,
            })
        }

        pub fn publish(
            &mut self,
            control: DesktopControlFlags,
            active: &DesktopActiveState,
            incidents: &[DesktopIncident],
        ) {
            let layout = unsafe { &mut *(self.view.Value as *mut DesktopProbeShmLayout) };
            encode_into_layout(
                layout,
                self.db_hash,
                std::process::id(),
                control,
                Utc::now().timestamp_millis(),
                active,
                incidents,
            );
        }
    }

    impl Drop for DesktopProbeShmClient {
        fn drop(&mut self) {
            unsafe {
                let _ = UnmapViewOfFile(self.view);
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

pub use platform::{DesktopProbeShmClient, DesktopProbeShmHost};

#[cfg(test)]
mod tests {
    use super::*;

    // C29, C30: 验证中文窗口标题/进程名截断不会破坏 UTF-8 边界，且共享内存可双向传递实时卡死与短事件环
    #[test]
    fn c29_c30_desktop_probe_shm_roundtrip_and_utf8_truncation() {
        let mut buf = [0u8; 10];
        let len = write_utf8_buf("浏览器卡死测试", &mut buf);
        assert_eq!(read_utf8_buf(&buf, len), "浏览器");

        let name = format!("Local\\FindStutterDesktopTest_{}", std::process::id());
        let db = std::path::PathBuf::from("stutter.db");
        let host = DesktopProbeShmHost::create_named(&db, &[name.as_str()])
            .expect("create local test shm");
        let mut client = DesktopProbeShmClient::open_named(&db, &[name.as_str()])
            .expect("open local test shm");

        let active = DesktopActiveState {
            kind: Some(DesktopIncidentKind::UiFrozen),
            onset_unix_ms: 1_700_000_000_000,
            duration_ms: 1400,
            pid: 4242,
            proc_name: "chrome.exe".into(),
            window_title: "测试标签页 - Google Chrome".into(),
        };
        let incidents: Vec<DesktopIncident> = (1..=10)
            .map(|seq| DesktopIncident {
                seq,
                kind: if seq % 2 == 0 {
                    DesktopIncidentKind::DesktopFreeze
                } else {
                    DesktopIncidentKind::UiFrozen
                },
                onset_unix_ms: 1_700_000_000_000 + seq as i64 * 1000,
                duration_ms: 850 + seq * 10,
                pid: 1000 + seq as u32,
                proc_name: format!("app{seq}.exe"),
                window_title: format!("窗口{seq}"),
            })
            .collect();

        let ctrl = DesktopControlFlags {
            has_prefs: true,
            probe_enabled: true,
            probe_ac_only: false,
            clean_paused: true,
        };
        client.publish(ctrl, &active, &incidents);
        let snap = host.read().expect("read desktop shm");
        assert_eq!(snap.control, ctrl);
        assert_eq!(snap.active, active);
        assert_eq!(snap.incidents.len(), DESKTOP_INCIDENT_RING);
        assert_eq!(snap.incidents.first().unwrap().seq, 3);
        assert_eq!(snap.incidents.last().unwrap().seq, 10);
    }
}
