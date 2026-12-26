use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

// C3: 单次 UAC 拉起的会话级短生命周期提权助手标识参数（上限 15 分钟，随界面退出即失效）
pub const ELEVATED_HELPER_ARG: &str = "--elevated-kill-helper";

// C3: 提权助手授权有效期
pub const HELPER_TTL: Duration = Duration::from_secs(15 * 60);
// 管道单次读写超时：阻塞/异常客户端不得长期占用助手
pub(crate) const PIPE_IO_TIMEOUT_MS: u32 = 3000;
pub(crate) const PIPE_CONNECT_POLL_MS: u32 = 300;
pub(crate) const PIPE_MAX_PAYLOAD: usize = 65536;

// C3: 目标进程身份 = PID + 创建时间，防止 PID 复用后误结束新进程
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct KillTarget {
    pub pid: u32,
    #[serde(default)]
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KillRequest {
    #[serde(default)]
    pub targets: Vec<KillTarget>,
    #[serde(default)]
    pub tree: bool,
    // C7: 支持通过同一提权控制通道一键重启指定 Windows 后台服务
    #[serde(default)]
    pub restart_services: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillStatus {
    Killed,
    Partial,
    NotFound,
    Protected,
    UacDenied,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillResponse {
    pub status: KillStatus,
    pub killed_count: usize,
    pub protected_pids: Vec<u32>,
    pub error_pids: Vec<u32>,
    pub message: String,
}

impl KillResponse {
    pub fn is_ok(&self) -> bool {
        matches!(self.status, KillStatus::Killed | KillStatus::NotFound)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleKillErr {
    NotFound,
    AccessDenied,
    Other(u32),
}

#[cfg(windows)]
pub(crate) fn hresult_to_win32(hr: i32) -> u32 {
    let u = hr as u32;
    if u >> 16 == 0x8007 {
        u & 0xFFFF
    } else {
        u
    }
}

#[cfg(windows)]
pub fn enable_debug_privilege() {
    use windows::core::w;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
        TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .is_err()
        {
            return;
        }
        let mut luid = LUID::default();
        if LookupPrivilegeValueW(None, w!("SeDebugPrivilege"), &mut luid).is_ok() {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let _ = AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None);
        }
        let _ = CloseHandle(token);
    }
}

#[cfg(not(windows))]
pub fn enable_debug_privilege() {}

#[cfg(windows)]
fn snapshot_parent_map() -> HashMap<u32, Vec<u32>> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return children;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                if entry.th32ProcessID != 0 {
                    children
                        .entry(entry.th32ParentProcessID)
                        .or_default()
                        .push(entry.th32ProcessID);
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    children
}

#[cfg(windows)]
fn expand_targets(roots: &[KillTarget], tree: bool) -> Vec<KillTarget> {
    let mut seen: HashSet<u32> = HashSet::new();
    let mut ordered: Vec<(KillTarget, u32)> = Vec::new();
    // 高权限操作必须有有效创建时间并核对当前进程身份；缺失或不匹配直接拒绝。
    let mut valid_roots: Vec<KillTarget> = Vec::new();
    for &target in roots {
        if target.pid == 0 || target.created_at == 0 || !seen.insert(target.pid) {
            continue;
        }
        let actual = crate::security::process_creation_time_ticks(target.pid).unwrap_or(0);
        if actual != target.created_at {
            continue;
        }
        valid_roots.push(target);
        ordered.push((target, 0));
    }
    if valid_roots.is_empty() {
        return Vec::new();
    }
    if !tree {
        return ordered.into_iter().map(|(t, _)| t).collect();
    }

    let children_map = snapshot_parent_map();
    let mut stack: Vec<(KillTarget, u32)> = valid_roots.into_iter().map(|t| (t, 0)).collect();
    while let Some((parent, depth)) = stack.pop() {
        if let Some(kids) = children_map.get(&parent.pid) {
            for &kid in kids {
                if kid == 0 || kid == parent.pid || seen.contains(&kid) {
                    continue;
                }
                let created = crate::security::process_creation_time_ticks(kid).unwrap_or(0);
                if created == 0 || created < parent.created_at {
                    continue;
                }
                seen.insert(kid);
                let target = KillTarget { pid: kid, created_at: created };
                ordered.push((target, depth + 1));
                stack.push((target, depth + 1));
            }
        }
    }
    ordered.sort_by_key(|a| std::cmp::Reverse(a.1));
    ordered.into_iter().map(|(t, _)| t).collect()
}


#[cfg(windows)]
fn snapshot_alive_pids() -> HashSet<u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut alive = HashSet::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return alive;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                if entry.th32ProcessID != 0 {
                    alive.insert(entry.th32ProcessID);
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    alive
}

#[cfg(windows)]
fn is_pid_still_active(pid: u32, snap_alive: &HashSet<u32>) -> bool {
    use windows::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if !snap_alive.contains(&pid) {
        return false;
    }
    unsafe {
        if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code).is_ok();
            let _ = CloseHandle(h);
            if ok {
                return code == STILL_ACTIVE.0 as u32;
            }
        }
    }
    true
}

// C3: 进程树终止时子进程常在退出瞬间返回 ERROR_ACCESS_DENIED，轮询确认其真实存活状态避免误报“无法结束”
#[cfg(windows)]
fn wait_for_exits(pids: &[u32], max_wait: Duration) -> Vec<u32> {
    if pids.is_empty() {
        return Vec::new();
    }
    let deadline = Instant::now() + max_wait;
    loop {
        let alive = snapshot_alive_pids();
        let still_running: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|&pid| is_pid_still_active(pid, &alive))
            .collect();
        if still_running.is_empty() || Instant::now() >= deadline {
            return still_running;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(windows)]
fn terminate_single_pid(target: KillTarget, wait_ms: u32) -> Result<(), SingleKillErr> {
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, STILL_ACTIVE,
    };
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, TerminateProcess, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    let pid = target.pid;
    unsafe {
        let handle = match OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
        .or_else(|_| OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, false, pid))
        {
            Ok(h) => h,
            Err(e) => {
                let code = hresult_to_win32(e.code().0);
                if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_NOT_FOUND.0 {
                    return Err(SingleKillErr::NotFound);
                }
                if code == ERROR_ACCESS_DENIED.0 {
                    if let Ok(qh) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                        let mut ec = 0u32;
                        let ok = GetExitCodeProcess(qh, &mut ec).is_ok();
                        let _ = CloseHandle(qh);
                        if ok && ec != STILL_ACTIVE.0 as u32 {
                            return Err(SingleKillErr::NotFound);
                        }
                    }
                    return Err(SingleKillErr::AccessDenied);
                }
                return Err(SingleKillErr::Other(code));
            }
        };

        // C3: PID 复用防护：创建时间缺失或与当前进程不一致时一律拒绝结束
        if target.created_at == 0 {
            let _ = CloseHandle(handle);
            return Err(SingleKillErr::NotFound);
        }
        let actual = crate::security::handle_creation_time_ticks(handle);
        if actual != Some(target.created_at) {
            let _ = CloseHandle(handle);
            return Err(SingleKillErr::NotFound);
        }

        let res = TerminateProcess(handle, 1);
        if res.is_ok() {
            if wait_ms > 0 {
                let _ = WaitForSingleObject(handle, wait_ms);
            }
            let _ = CloseHandle(handle);
            return Ok(());
        }

        let code = res.err().map(|e| hresult_to_win32(e.code().0)).unwrap_or(0);
        let _ = CloseHandle(handle);
        if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_NOT_FOUND.0 {
            Err(SingleKillErr::NotFound)
        } else if code == ERROR_ACCESS_DENIED.0 {
            if let Ok(qh) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                let mut ec = 0u32;
                let ok = GetExitCodeProcess(qh, &mut ec).is_ok();
                let _ = CloseHandle(qh);
                if ok && ec != STILL_ACTIVE.0 as u32 {
                    return Err(SingleKillErr::NotFound);
                }
            }
            Err(SingleKillErr::AccessDenied)
        } else {
            Err(SingleKillErr::Other(code))
        }
    }
}

#[cfg(windows)]
pub fn execute_kill_privileged(req: &KillRequest) -> KillResponse {
    enable_debug_privilege();
    let targets = expand_targets(&req.targets, req.tree);
    if targets.is_empty() {
        return KillResponse {
            status: KillStatus::NotFound,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "未找到需要结束的目标进程".to_string(),
        };
    }

    let mut killed = 0usize;
    let mut not_found = 0usize;
    let mut protected = Vec::new();
    let mut errors = Vec::new();

    for target in &targets {
        match terminate_single_pid(*target, 200) {
            Ok(()) => killed += 1,
            Err(SingleKillErr::NotFound) => not_found += 1,
            Err(SingleKillErr::AccessDenied) => protected.push(target.pid),
            Err(SingleKillErr::Other(_)) => errors.push(target.pid),
        }
    }

    if !protected.is_empty() || !errors.is_empty() {
        let mut check_pids = protected.clone();
        check_pids.extend_from_slice(&errors);
        let still_alive: HashSet<u32> = wait_for_exits(&check_pids, Duration::from_millis(600))
            .into_iter()
            .collect();
        let gone_protected = protected.iter().filter(|p| !still_alive.contains(p)).count();
        let gone_errors = errors.iter().filter(|p| !still_alive.contains(p)).count();
        killed += gone_protected + gone_errors;
        protected.retain(|p| still_alive.contains(p));
        errors.retain(|p| still_alive.contains(p));
    }

    summarize_kill_result(targets.len(), killed, not_found, protected, errors)
}

#[cfg(not(windows))]
pub fn execute_kill_privileged(_req: &KillRequest) -> KillResponse {
    KillResponse {
        status: KillStatus::Error,
        killed_count: 0,
        protected_pids: Vec::new(),
        error_pids: Vec::new(),
        message: "当前系统不支持".to_string(),
    }
}

fn summarize_kill_result(
    total: usize,
    killed: usize,
    not_found: usize,
    protected_pids: Vec<u32>,
    error_pids: Vec<u32>,
) -> KillResponse {
    if protected_pids.is_empty() && error_pids.is_empty() {
        if killed > 0 {
            let msg = if killed > 1 {
                format!("已结束 {} 个进程", killed)
            } else {
                "进程已结束".to_string()
            };
            KillResponse {
                status: KillStatus::Killed,
                killed_count: killed,
                protected_pids,
                error_pids,
                message: msg,
            }
        } else if not_found == total {
            KillResponse {
                status: KillStatus::NotFound,
                killed_count: 0,
                protected_pids,
                error_pids,
                message: "进程已自行退出".to_string(),
            }
        } else {
            KillResponse {
                status: KillStatus::Error,
                killed_count: 0,
                protected_pids,
                error_pids,
                message: "未能结束目标进程".to_string(),
            }
        }
    } else if killed > 0 {
        let remain = protected_pids.len() + error_pids.len();
        KillResponse {
            status: KillStatus::Partial,
            killed_count: killed,
            protected_pids,
            error_pids,
            message: format!("已结束 {} 个进程，另有 {} 个受系统保护未能结束", killed, remain),
        }
    } else if !protected_pids.is_empty() {
        KillResponse {
            status: KillStatus::Protected,
            killed_count: 0,
            protected_pids,
            error_pids,
            message: "受 Windows 系统保护，无法结束".to_string(),
        }
    } else {
        KillResponse {
            status: KillStatus::Error,
            killed_count: 0,
            protected_pids,
            error_pids,
            message: "结束进程失败".to_string(),
        }
    }
}

#[cfg(windows)]
pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn parent_alive(parent_pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };

    unsafe {
        let Ok(h) = OpenProcess(PROCESS_SYNCHRONIZE, false, parent_pid) else {
            return false;
        };
        let alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
        let _ = CloseHandle(h);
        alive
    }
}
#[cfg(windows)]
pub(crate) struct OverlappedIo {
    pub(crate) event: windows::Win32::Foundation::HANDLE,
    pub(crate) ov: Box<windows::Win32::System::IO::OVERLAPPED>,
}

#[cfg(windows)]
impl OverlappedIo {
    pub(crate) fn new() -> Option<Self> {
        use windows::Win32::System::IO::OVERLAPPED;
        use windows::Win32::System::Threading::CreateEventW;
        let event = unsafe { CreateEventW(None, true, false, None) }.ok()?;
        let mut ov = Box::new(OVERLAPPED::default());
        ov.hEvent = event;
        Some(Self { event, ov })
    }

    pub(crate) fn reset(&mut self) {
        use windows::Win32::System::IO::OVERLAPPED;
        use windows::Win32::System::Threading::ResetEvent;
        unsafe {
            let _ = ResetEvent(self.event);
        }
        let event = self.event;
        *self.ov = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
    }

    pub(crate) fn wait(&mut self, handle: windows::Win32::Foundation::HANDLE, timeout_ms: u32) -> Option<u32> {
        use windows::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
        use windows::Win32::System::Threading::WaitForSingleObject;
        let w = unsafe { WaitForSingleObject(self.event, timeout_ms) };
        if w == WAIT_OBJECT_0 {
            let mut n = 0u32;
            if unsafe { GetOverlappedResult(handle, &*self.ov, &mut n, false) }.is_ok() {
                return Some(n);
            }
            return None;
        }
        // 超时或等待失败必须取消并等待最终完成（含 ERROR_OPERATION_ABORTED）后才能复用 OVERLAPPED/缓冲区
        if w == WAIT_TIMEOUT || w.0 != 0 {
            unsafe {
                let _ = CancelIoEx(handle, Some(&*self.ov));
            }
            let mut n = 0u32;
            // bWait=true 会等到内核确认该次 I/O 真正结束（正常是取消完成），保证缓冲区生命周期安全
            unsafe {
                let _ = GetOverlappedResult(handle, &*self.ov, &mut n, true);
            }
        }
        None
    }
}

#[cfg(windows)]
impl Drop for OverlappedIo {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.event);
        }
    }
}

#[cfg(windows)]
pub(crate) fn overlapped_connect(
    pipe: windows::Win32::Foundation::HANDLE,
    io: &mut OverlappedIo,
    timeout_ms: u32,
) -> bool {
    use windows::Win32::Foundation::{ERROR_IO_PENDING, ERROR_PIPE_CONNECTED};
    use windows::Win32::System::Pipes::ConnectNamedPipe;
    io.reset();
    match unsafe { ConnectNamedPipe(pipe, Some(&mut *io.ov)) } {
        Ok(()) => true,
        Err(e) => {
            let code = hresult_to_win32(e.code().0);
            if code == ERROR_PIPE_CONNECTED.0 {
                true
            } else if code == ERROR_IO_PENDING.0 {
                io.wait(pipe, timeout_ms).is_some()
            } else {
                false
            }
        }
    }
}

#[cfg(windows)]
pub(crate) fn overlapped_read(
    pipe: windows::Win32::Foundation::HANDLE,
    io: &mut OverlappedIo,
    buf: &mut [u8],
    timeout_ms: u32,
) -> Option<u32> {
    use windows::Win32::Foundation::ERROR_IO_PENDING;
    use windows::Win32::Storage::FileSystem::ReadFile;
    io.reset();
    let mut n = 0u32;
    match unsafe { ReadFile(pipe, Some(buf), Some(&mut n), Some(&mut *io.ov)) } {
        Ok(()) => Some(n),
        Err(e) => {
            let code = hresult_to_win32(e.code().0);
            if code == ERROR_IO_PENDING.0 {
                io.wait(pipe, timeout_ms)
            } else {
                None
            }
        }
    }
}

#[cfg(windows)]
pub(crate) fn overlapped_write(
    pipe: windows::Win32::Foundation::HANDLE,
    io: &mut OverlappedIo,
    data: &[u8],
    timeout_ms: u32,
) -> Option<u32> {
    use windows::Win32::Foundation::ERROR_IO_PENDING;
    use windows::Win32::Storage::FileSystem::WriteFile;
    io.reset();
    let mut n = 0u32;
    match unsafe { WriteFile(pipe, Some(data), Some(&mut n), Some(&mut *io.ov)) } {
        Ok(()) => Some(n),
        Err(e) => {
            let code = hresult_to_win32(e.code().0);
            if code == ERROR_IO_PENDING.0 {
                io.wait(pipe, timeout_ms)
            } else {
                None
            }
        }
    }
}

#[cfg(windows)]
struct ExpectedClient {
    pid: u32,
    created_at: u64,
    exe_path: std::path::PathBuf,
    exe_hash: [u8; 32],
    session_id: u32,
    user_sid: String,
}

#[cfg(windows)]
fn capture_expected_client(parent_pid: u32) -> Option<ExpectedClient> {
    let created_at = crate::security::process_creation_time_ticks(parent_pid)?;
    let exe_path = crate::security::process_exe_path(parent_pid)?;
    let exe_hash = crate::security::sha256_file(&exe_path).ok()?;
    let session_id = crate::security::process_session_id(parent_pid)?;
    let user_sid = crate::security::process_user_sid_string(parent_pid)?;
    Some(ExpectedClient {
        pid: parent_pid,
        created_at,
        exe_path,
        exe_hash,
        session_id,
        user_sid,
    })
}

#[cfg(windows)]
fn verify_helper_client(
    pipe: windows::Win32::Foundation::HANDLE,
    expected: Option<&ExpectedClient>,
) -> bool {
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let mut pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) }.is_err() || pid == 0 {
        return false;
    }
    let Some(expected) = expected else {
        // 仅测试路径（无父进程绑定）：至少要求同一用户
        return crate::security::process_user_sid_string(pid)
            == crate::security::current_user_sid_string();
    };
    if pid != expected.pid {
        return false;
    }
    if crate::security::process_creation_time_ticks(pid) != Some(expected.created_at) {
        return false;
    }
    let Some(path) = crate::security::process_exe_path(pid) else {
        return false;
    };
    if !crate::security::paths_eq_ci(&path, &expected.exe_path) {
        return false;
    }
    if crate::security::sha256_file(&path).ok() != Some(expected.exe_hash) {
        return false;
    }
    crate::security::process_session_id(pid) == Some(expected.session_id)
        && crate::security::process_user_sid_string(pid).as_deref()
            == Some(expected.user_sid.as_str())
}

// C3: 会话级短生命周期提权助手管道：首实例、仅当前用户可连、对端身份校验、带超时的 overlapped I/O
#[cfg(windows)]
pub fn serve_helper_pipe(pipe_name: &str, parent_pid: Option<u32>, stop: Arc<AtomicBool>) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, HLOCAL, INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    enable_debug_privilege();

    if let Some(ppid) = parent_pid {
        let stop_watch = stop.clone();
        let pipe_wake = pipe_name.to_string();
        let _ = std::thread::Builder::new()
            .name("kill-helper-parent-watch".into())
            .spawn(move || {
                while !stop_watch.load(Ordering::Relaxed) {
                    if !parent_alive(ppid) {
                        stop_watch.store(true, Ordering::SeqCst);
                        let _ = wake_pipe_for_shutdown(&pipe_wake);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            });
    }

    let expected_client = parent_pid.and_then(capture_expected_client);
    let sddl = crate::security::current_user_sddl_wide();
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
    let pipe_w = wide(pipe_name);
    let ttl_deadline = Instant::now() + HELPER_TTL;
    let Some(mut io) = OverlappedIo::new() else {
        if sd_ok && !sd.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
        }
        return;
    };

    while !stop.load(Ordering::Relaxed) && Instant::now() < ttl_deadline {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: if sd_ok { sd.0 } else { std::ptr::null_mut() },
            bInheritHandle: false.into(),
        };
        let pipe = unsafe {
            CreateNamedPipeW(
                PCWSTR(pipe_w.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                8192,
                8192,
                0,
                Some(&sa),
            )
        };
        if pipe == INVALID_HANDLE_VALUE || pipe.is_invalid() {
            std::thread::sleep(Duration::from_millis(u64::from(PIPE_CONNECT_POLL_MS)));
            continue;
        }
        let connected = overlapped_connect(pipe, &mut io, PIPE_CONNECT_POLL_MS);
        if !connected {
            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
            continue;
        }
        if !verify_helper_client(pipe, expected_client.as_ref()) {
            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
            continue;
        }
        let mut buf = vec![0u8; PIPE_MAX_PAYLOAD];
        if let Some(read_n) = overlapped_read(pipe, &mut io, &mut buf, PIPE_IO_TIMEOUT_MS)
            && read_n > 0
        {
            let slice = &buf[..(read_n as usize).min(PIPE_MAX_PAYLOAD)];
            let resp = match serde_json::from_slice::<KillRequest>(slice) {
                Ok(req) if !req.restart_services.is_empty() => {
                    execute_restart_services_privileged(&req.restart_services)
                }
                Ok(req) => execute_kill_privileged(&req),
                Err(e) => KillResponse {
                    status: KillStatus::Error,
                    killed_count: 0,
                    protected_pids: Vec::new(),
                    error_pids: Vec::new(),
                    message: format!("控制请求格式无效: {}", e),
                },
            };
            if let Ok(mut bytes) = serde_json::to_vec(&resp) {
                bytes.push(b'\n');
                let _ = overlapped_write(pipe, &mut io, &bytes, PIPE_IO_TIMEOUT_MS);
            }
        }
        unsafe {
            let _ = DisconnectNamedPipe(pipe);
            let _ = CloseHandle(pipe);
        }
    }

    if sd_ok && !sd.0.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
    }
}

#[cfg(windows)]
fn wake_pipe_for_shutdown(pipe_name: &str) -> Result<(), ()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_SHARE_NONE, OPEN_EXISTING,
    };

    let pipe_w = wide(pipe_name);
    let h = unsafe {
        CreateFileW(
            PCWSTR(pipe_w.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|_| ())?;
    unsafe {
        let _ = CloseHandle(h);
    }
    Ok(())
}

// 客户端校验服务端：必须是同一程序文件、已提权、同会话同用户的进程
#[cfg(windows)]
fn verify_pipe_server(handle: windows::Win32::Foundation::HANDLE) -> bool {
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) }.is_err() || pid == 0 {
        return false;
    }
    let Some(server_exe) = crate::security::process_exe_path(pid) else {
        return false;
    };
    let Ok(own_exe) = std::env::current_exe() else {
        return false;
    };
    if !crate::security::paths_eq_ci(&server_exe, &own_exe)
        || (pid != std::process::id() && !crate::security::process_is_elevated(pid))
        || crate::security::process_session_id(pid) != crate::security::current_session_id()
        || crate::security::process_user_sid_string(pid) != crate::security::current_user_sid_string()
    {
        return false;
    }
    match (
        crate::security::sha256_file(&server_exe),
        crate::security::sha256_file(&own_exe),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

#[cfg(windows)]
pub fn send_kill_via_pipe(pipe_name: &str, req: &KillRequest, wait_ms: u32) -> Option<KillResponse> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
        OPEN_EXISTING,
    };
    use windows::Win32::System::Pipes::WaitNamedPipeW;

    let pipe_w = wide(pipe_name);
    let open = || unsafe {
        CreateFileW(
            PCWSTR(pipe_w.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
    };

    let handle = match open() {
        Ok(h) => h,
        Err(_) => {
            if wait_ms == 0 {
                return None;
            }
            let waited = unsafe { WaitNamedPipeW(PCWSTR(pipe_w.as_ptr()), wait_ms).as_bool() };
            if !waited {
                return None;
            }
            match open() {
                Ok(h) => h,
                Err(_) => return None,
            }
        }
    };

    if !verify_pipe_server(handle) {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }

    let Ok(mut payload) = serde_json::to_vec(req) else {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    };
    payload.push(b'\n');
    let Some(mut io) = OverlappedIo::new() else {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    };
    if overlapped_write(handle, &mut io, &payload, PIPE_IO_TIMEOUT_MS).is_none() {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }
    let mut buf = vec![0u8; PIPE_MAX_PAYLOAD];
    let read = overlapped_read(handle, &mut io, &mut buf, 60_000);
    unsafe {
        let _ = CloseHandle(handle);
    }
    let read_n = read?;
    if read_n == 0 {
        return None;
    }
    serde_json::from_slice::<KillResponse>(&buf[..(read_n as usize).min(PIPE_MAX_PAYLOAD)]).ok()
}

#[cfg(not(windows))]
pub fn send_kill_via_pipe(_pipe_name: &str, _req: &KillRequest, _wait_ms: u32) -> Option<KillResponse> {
    None
}

#[cfg(windows)]
fn session_helper_pipe_name() -> String {
    format!(r"\\.\pipe\find-stutter-elev-helper-{}", std::process::id())
}

#[cfg(windows)]
static HELPER_LOCK: OnceLock<Mutex<bool>> = OnceLock::new();

#[cfg(windows)]
fn spawn_elevated_helper(pipe_name: &str) -> Result<(), KillStatus> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HWND};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe().map_err(|_| KillStatus::Error)?;
    let verb = wide("runas");
    let file: Vec<u16> = {
        use std::os::windows::ffi::OsStrExt;
        exe.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let params = wide(&format!(
        "{} {} {}",
        ELEVATED_HELPER_ARG,
        pipe_name,
        std::process::id()
    ));

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI,
        hwnd: HWND(std::ptr::null_mut()),
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        lpDirectory: PCWSTR::null(),
        nShow: SW_HIDE.0,
        lpClass: PCWSTR::null(),
        ..Default::default()
    };

    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        let code = e.code().0;
        if code == 1223 || code == 0x800704C7u32 as i32 {
            return Err(KillStatus::UacDenied);
        }
        return Err(KillStatus::Error);
    }

    if !info.hProcess.is_invalid() {
        unsafe {
            let _ = CloseHandle(info.hProcess);
        }
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        use windows::Win32::System::Pipes::WaitNamedPipeW;
        let pw = wide(pipe_name);
        if unsafe { WaitNamedPipeW(PCWSTR(pw.as_ptr()), 150).as_bool() } {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(80));
    }
    Err(KillStatus::Error)
}

fn merge_privileged_response(
    total: usize,
    base_killed: usize,
    base_not_found: usize,
    mut base_errors: Vec<u32>,
    mut resp: KillResponse,
) -> KillResponse {
    let mut killed = base_killed + resp.killed_count;
    let not_found = base_not_found + if resp.status == KillStatus::NotFound { 1 } else { 0 };
    base_errors.append(&mut resp.error_pids);

    #[cfg(windows)]
    if !resp.protected_pids.is_empty() || !base_errors.is_empty() {
        let mut remaining = resp.protected_pids.clone();
        remaining.extend_from_slice(&base_errors);
        let still_alive: HashSet<u32> = wait_for_exits(&remaining, Duration::from_millis(450))
            .into_iter()
            .collect();
        let gone = remaining.iter().filter(|p| !still_alive.contains(p)).count();
        killed += gone;
        resp.protected_pids.retain(|p| still_alive.contains(p));
        base_errors.retain(|p| still_alive.contains(p));
    }

    summarize_kill_result(total, killed, not_found, resp.protected_pids, base_errors)
}

// C3: 普通权限直接结束；权限不足时走单次 UAC 会话短生命周期助手（不再经过 SYSTEM 服务）
#[cfg(windows)]
pub fn kill_processes_smart(targets: &[KillTarget], tree: bool) -> KillResponse {
    let targets = expand_targets(targets, tree);
    if targets.is_empty() {
        return KillResponse {
            status: KillStatus::NotFound,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "未找到需要结束的目标进程".to_string(),
        };
    }

    let mut killed = 0usize;
    let mut not_found = 0usize;
    let mut denied: Vec<KillTarget> = Vec::new();
    let mut errors = Vec::new();

    for target in &targets {
        match terminate_single_pid(*target, 200) {
            Ok(()) => killed += 1,
            Err(SingleKillErr::NotFound) => not_found += 1,
            Err(SingleKillErr::AccessDenied) => denied.push(*target),
            Err(SingleKillErr::Other(_)) => errors.push(target.pid),
        }
    }

    if killed > 0 && !denied.is_empty() {
        let denied_pids: Vec<u32> = denied.iter().map(|t| t.pid).collect();
        let still_alive: HashSet<u32> =
            wait_for_exits(&denied_pids, Duration::from_millis(350)).into_iter().collect();
        let gone = denied.iter().filter(|t| !still_alive.contains(&t.pid)).count();
        killed += gone;
        denied.retain(|t| still_alive.contains(&t.pid));
    }

    if denied.is_empty() {
        return summarize_kill_result(targets.len(), killed, not_found, denied_pids(&[]), errors);
    }

    let priv_req = KillRequest {
        targets: denied.clone(),
        tree: false,
        restart_services: Vec::new(),
    };

    let helper_pipe = session_helper_pipe_name();
    let lock = HELPER_LOCK.get_or_init(|| Mutex::new(false));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(resp) = send_kill_via_pipe(&helper_pipe, &priv_req, 150) {
        return merge_privileged_response(targets.len(), killed, not_found, errors, resp);
    }

    match spawn_elevated_helper(&helper_pipe) {
        Ok(()) => {
            *guard = true;
            if let Some(resp) = send_kill_via_pipe(&helper_pipe, &priv_req, 1500) {
                return merge_privileged_response(targets.len(), killed, not_found, errors, resp);
            }
            KillResponse {
                status: KillStatus::Error,
                killed_count: killed,
                protected_pids: denied.iter().map(|t| t.pid).collect(),
                error_pids: errors,
                message: "提权助手未响应，未能结束进程".to_string(),
            }
        }
        Err(KillStatus::UacDenied) => KillResponse {
            status: KillStatus::UacDenied,
            killed_count: killed,
            protected_pids: denied.iter().map(|t| t.pid).collect(),
            error_pids: errors,
            message: "已取消管理员授权，进程未被结束".to_string(),
        },
        Err(_) => KillResponse {
            status: KillStatus::Error,
            killed_count: killed,
            protected_pids: denied.iter().map(|t| t.pid).collect(),
            error_pids: errors,
            message: "启动管理员助手失败，未能结束进程".to_string(),
        },
    }
}

#[cfg(windows)]
fn denied_pids(targets: &[KillTarget]) -> Vec<u32> {
    targets.iter().map(|t| t.pid).collect()
}

#[cfg(not(windows))]
pub fn kill_processes_smart(_targets: &[KillTarget], _tree: bool) -> KillResponse {
    KillResponse {
        status: KillStatus::Error,
        killed_count: 0,
        protected_pids: Vec::new(),
        error_pids: Vec::new(),
        message: "当前系统不支持".to_string(),
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum SingleServiceRestartErr {
    NotFound,
    AccessDenied,
    Failed(String),
}

#[cfg(windows)]
fn wait_service_state(
    svc: windows::Win32::System::Services::SC_HANDLE,
    target: u32,
    timeout: Duration,
) -> bool {
    use windows::Win32::System::Services::{QueryServiceStatus, SERVICE_STATUS};

    let deadline = Instant::now() + timeout;
    loop {
        let mut st = SERVICE_STATUS::default();
        if unsafe { QueryServiceStatus(svc, &mut st) }.is_ok() && st.dwCurrentState.0 == target {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
}

#[cfg(windows)]
fn restart_single_service(name: &str) -> Result<(), SingleServiceRestartErr> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST,
        ERROR_SERVICE_NOT_ACTIVE,
    };
    use windows::Win32::System::Services::{
        CloseServiceHandle, ControlService, EnumDependentServicesW, OpenSCManagerW, OpenServiceW,
        QueryServiceStatus, StartServiceW, ENUM_SERVICE_STATUSW, SC_MANAGER_CONNECT,
        SERVICE_ACTIVE, SERVICE_CONTROL_STOP, SERVICE_ENUMERATE_DEPENDENTS, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
    };

    let scm = match unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) } {
        Ok(h) => h,
        Err(e) => {
            let code = hresult_to_win32(e.code().0);
            if code == ERROR_ACCESS_DENIED.0 {
                return Err(SingleServiceRestartErr::AccessDenied);
            }
            return Err(SingleServiceRestartErr::Failed(format!("无法连接服务管理器 ({code})")));
        }
    };

    let name_w = wide(name);
    let access = SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS;
    let svc = match unsafe { OpenServiceW(scm, PCWSTR(name_w.as_ptr()), access) } {
        Ok(h) => h,
        Err(e) => {
            unsafe {
                let _ = CloseServiceHandle(scm);
            }
            let code = hresult_to_win32(e.code().0);
            if code == ERROR_ACCESS_DENIED.0 {
                return Err(SingleServiceRestartErr::AccessDenied);
            }
            if code == ERROR_SERVICE_DOES_NOT_EXIST.0 {
                return Err(SingleServiceRestartErr::NotFound);
            }
            return Err(SingleServiceRestartErr::Failed(format!("打开服务失败 ({code})")));
        }
    };

    let mut stopped_dependents: Vec<String> = Vec::new();
    let mut bytes_needed = 0u32;
    let mut deps_returned = 0u32;
    let _ = unsafe {
        EnumDependentServicesW(
            svc,
            SERVICE_ACTIVE,
            None,
            0,
            &mut bytes_needed,
            &mut deps_returned,
        )
    };
    if bytes_needed > 0 {
        let mut buf = vec![0u8; bytes_needed as usize];
        if unsafe {
            EnumDependentServicesW(
                svc,
                SERVICE_ACTIVE,
                Some(buf.as_mut_ptr() as *mut ENUM_SERVICE_STATUSW),
                bytes_needed,
                &mut bytes_needed,
                &mut deps_returned,
            )
        }
        .is_ok()
        {
            let base = buf.as_ptr() as usize;
            let stride = std::mem::size_of::<ENUM_SERVICE_STATUSW>();
            for i in 0..deps_returned as usize {
                let dep = unsafe { &*((base + i * stride) as *const ENUM_SERVICE_STATUSW) };
                if let Ok(dep_name) = unsafe { dep.lpServiceName.to_string() } {
                    let dep_w = wide(&dep_name);
                    if let Ok(dh) = unsafe {
                        OpenServiceW(
                            scm,
                            PCWSTR(dep_w.as_ptr()),
                            SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS,
                        )
                    } {
                        let mut dst = SERVICE_STATUS::default();
                        let _ = unsafe { ControlService(dh, SERVICE_CONTROL_STOP, &mut dst) };
                        let _ = wait_service_state(dh, SERVICE_STOPPED.0, Duration::from_secs(8));
                        unsafe {
                            let _ = CloseServiceHandle(dh);
                        }
                        stopped_dependents.push(dep_name);
                    }
                }
            }
        }
    }

    let mut st = SERVICE_STATUS::default();
    let mut need_stop = true;
    if unsafe { QueryServiceStatus(svc, &mut st) }.is_ok() && st.dwCurrentState == SERVICE_STOPPED {
        need_stop = false;
    }

    if need_stop {
        let stop_res = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut st) };
        if let Err(e) = stop_res {
            let code = hresult_to_win32(e.code().0);
            if code != ERROR_SERVICE_NOT_ACTIVE.0 {
                unsafe {
                    let _ = CloseServiceHandle(svc);
                    let _ = CloseServiceHandle(scm);
                }
                if code == ERROR_ACCESS_DENIED.0 {
                    return Err(SingleServiceRestartErr::AccessDenied);
                }
                return Err(SingleServiceRestartErr::Failed(format!("停止服务失败 ({code})")));
            }
        }
        if !wait_service_state(svc, SERVICE_STOPPED.0, Duration::from_secs(12)) {
            unsafe {
                let _ = CloseServiceHandle(svc);
                let _ = CloseServiceHandle(scm);
            }
            return Err(SingleServiceRestartErr::Failed("等待服务停止超时".into()));
        }
    }

    let start_res = unsafe { StartServiceW(svc, None) };
    if let Err(e) = start_res {
        let code = hresult_to_win32(e.code().0);
        if code != ERROR_SERVICE_ALREADY_RUNNING.0 {
            unsafe {
                let _ = CloseServiceHandle(svc);
                let _ = CloseServiceHandle(scm);
            }
            if code == ERROR_ACCESS_DENIED.0 {
                return Err(SingleServiceRestartErr::AccessDenied);
            }
            return Err(SingleServiceRestartErr::Failed(format!("重新启动服务失败 ({code})")));
        }
    }
    let started = wait_service_state(svc, SERVICE_RUNNING.0, Duration::from_secs(12));

    for dep_name in stopped_dependents.into_iter().rev() {
        let dep_w = wide(&dep_name);
        if let Ok(dh) =
            unsafe { OpenServiceW(scm, PCWSTR(dep_w.as_ptr()), SERVICE_START | SERVICE_QUERY_STATUS) }
        {
            let _ = unsafe { StartServiceW(dh, None) };
            let _ = wait_service_state(dh, SERVICE_RUNNING.0, Duration::from_secs(6));
            unsafe {
                let _ = CloseServiceHandle(dh);
            }
        }
    }

    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }

    if started {
        Ok(())
    } else {
        Err(SingleServiceRestartErr::Failed("等待服务恢复运行超时".into()))
    }
}

#[cfg(windows)]
fn execute_restart_services_privileged(names: &[String]) -> KillResponse {
    let mut restarted = Vec::new();
    let mut not_found = Vec::new();
    let mut failed = Vec::new();
    let mut denied = Vec::new();

    for name in names {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            continue;
        }
        match restart_single_service(trimmed) {
            Ok(()) => restarted.push(trimmed.to_string()),
            Err(SingleServiceRestartErr::NotFound) => not_found.push(trimmed.to_string()),
            Err(SingleServiceRestartErr::AccessDenied) => denied.push(trimmed.to_string()),
            Err(SingleServiceRestartErr::Failed(msg)) => failed.push(format!("{trimmed}: {msg}")),
        }
    }

    if !restarted.is_empty() && failed.is_empty() && denied.is_empty() {
        KillResponse {
            status: KillStatus::Killed,
            killed_count: restarted.len(),
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: format!("已重启服务：{}", restarted.join("、")),
        }
    } else if !restarted.is_empty() {
        let mut detail = Vec::new();
        if !denied.is_empty() {
            detail.push(format!("权限不足：{}", denied.join("、")));
        }
        if !failed.is_empty() {
            detail.push(failed.join("；"));
        }
        KillResponse {
            status: KillStatus::Partial,
            killed_count: restarted.len(),
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: format!("已重启 {}，部分失败（{}）", restarted.join("、"), detail.join("；")),
        }
    } else if !denied.is_empty() {
        KillResponse {
            status: KillStatus::Protected,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: format!("需要管理员权限才能重启：{}", denied.join("、")),
        }
    } else if !failed.is_empty() {
        KillResponse {
            status: KillStatus::Error,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: format!("重启服务失败：{}", failed.join("；")),
        }
    } else {
        KillResponse {
            status: KillStatus::NotFound,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: if not_found.is_empty() {
                "未指定需要重启的服务".to_string()
            } else {
                format!("未找到对应服务：{}", not_found.join("、"))
            },
        }
    }
}

// C3 / C7: 优先按当前权限直接重启服务，权限不足时走单次 UAC 会话短生命周期助手（不再经过 SYSTEM 服务）
#[cfg(windows)]
pub fn restart_services_smart(names: &[String]) -> KillResponse {
    let clean: Vec<String> = names
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if clean.is_empty() {
        return KillResponse {
            status: KillStatus::NotFound,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "未指定需要重启的服务".to_string(),
        };
    }

    let direct = execute_restart_services_privileged(&clean);
    if direct.status != KillStatus::Protected {
        return direct;
    }

    let req = KillRequest {
        targets: Vec::new(),
        tree: false,
        restart_services: clean.clone(),
    };

    let helper_pipe = session_helper_pipe_name();
    let lock = HELPER_LOCK.get_or_init(|| Mutex::new(false));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(resp) = send_kill_via_pipe(&helper_pipe, &req, 150) {
        return resp;
    }

    match spawn_elevated_helper(&helper_pipe) {
        Ok(()) => {
            *guard = true;
            send_kill_via_pipe(&helper_pipe, &req, 1500).unwrap_or(KillResponse {
                status: KillStatus::Error,
                killed_count: 0,
                protected_pids: Vec::new(),
                error_pids: Vec::new(),
                message: "提权助手未响应，未能重启服务".to_string(),
            })
        }
        Err(KillStatus::UacDenied) => KillResponse {
            status: KillStatus::UacDenied,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "已取消管理员授权，服务未被重启".to_string(),
        },
        Err(_) => KillResponse {
            status: KillStatus::Error,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "启动管理员助手失败，未能重启服务".to_string(),
        },
    }
}

#[cfg(not(windows))]
pub fn restart_services_smart(_names: &[String]) -> KillResponse {
    KillResponse {
        status: KillStatus::Error,
        killed_count: 0,
        protected_pids: Vec::new(),
        error_pids: Vec::new(),
        message: "当前系统不支持".to_string(),
    }
}

#[cfg(windows)]
pub fn run_elevated_helper_from_args(args: &[std::ffi::OsString]) -> bool {
    if args.len() >= 3 && args[0] == ELEVATED_HELPER_ARG {
        let pipe_name = args[1].to_string_lossy().into_owned();
        let parent_pid = args[2].to_string_lossy().parse::<u32>().ok();
        let stop = Arc::new(AtomicBool::new(false));
        serve_helper_pipe(&pipe_name, parent_pid, stop);
        return true;
    }
    false
}

#[cfg(not(windows))]
pub fn run_elevated_helper_from_args(_args: &[std::ffi::OsString]) -> bool {
    false
}

// C3: 验证提权助手管道能够接收终止请求、结束目标进程并返回明确结果
#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn spawn_sleeper() -> std::process::Child {
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .spawn()
            .expect("spawn dummy child")
    }

    #[test]
    fn c3_helper_pipe_kills_child_process_with_clear_result() {
        let pipe = format!(r"\\.\pipe\find-stutter-test-c3-{}", std::process::id());
        let stop = Arc::new(AtomicBool::new(false));
        let pipe_srv = pipe.clone();
        let stop_srv = stop.clone();
        std::thread::spawn(move || serve_helper_pipe(&pipe_srv, None, stop_srv));
        std::thread::sleep(Duration::from_millis(150));

        let mut child = spawn_sleeper();
        let pid = child.id();
        let created_at = crate::security::process_creation_time_ticks(pid).unwrap_or(0);

        let resp = send_kill_via_pipe(
            &pipe,
            &KillRequest {
                targets: vec![KillTarget { pid, created_at }],
                tree: true,
                restart_services: Vec::new(),
            },
            2000,
        )
        .expect("pipe response");
        assert_eq!(resp.status, KillStatus::Killed);
        assert!(resp.killed_count >= 1);
        assert!(!resp.message.is_empty());
        let _ = child.wait();

        stop.store(true, Ordering::SeqCst);
        let _ = wake_pipe_for_shutdown(&pipe);
    }

    #[test]
    fn c3_exited_pid_is_not_reported_as_protected() {
        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "exit 0"])
            .spawn()
            .expect("spawn short child");
        let exited_pid = child.id();
        let _ = child.wait();

        let fake_resp = KillResponse {
            status: KillStatus::Protected,
            killed_count: 0,
            protected_pids: vec![exited_pid],
            error_pids: Vec::new(),
            message: "受 Windows 系统保护，无法结束".into(),
        };
        let merged = merge_privileged_response(2, 1, 0, Vec::new(), fake_resp);
        assert_eq!(merged.status, KillStatus::Killed);
        assert!(merged.protected_pids.is_empty());
        assert_eq!(merged.killed_count, 2);
    }

    #[test]
    fn c3_pid_reuse_created_at_mismatch_does_not_kill() {
        let mut child = spawn_sleeper();
        let pid = child.id();
        let real = crate::security::process_creation_time_ticks(pid).expect("creation time");
        let stale = KillTarget {
            pid,
            created_at: real ^ 1,
        };
        assert!(matches!(
            terminate_single_pid(stale, 200),
            Err(SingleKillErr::NotFound)
        ));
        assert!(child.try_wait().unwrap().is_none(), "新进程不得被误杀");
        let fresh = KillTarget {
            pid,
            created_at: real,
        };
        assert!(terminate_single_pid(fresh, 200).is_ok());
        let _ = child.wait();
    }

    #[test]
    fn c3_helper_pipe_rejects_unrelated_client() {
        let pipe = format!(r"\\.\pipe\find-stutter-test-c3-unauth-{}", std::process::id());
        let stop = Arc::new(AtomicBool::new(false));
        let mut parent = spawn_sleeper();
        let parent_pid = parent.id();
        let pipe_srv = pipe.clone();
        let stop_srv = stop.clone();
        std::thread::spawn(move || serve_helper_pipe(&pipe_srv, Some(parent_pid), stop_srv));
        std::thread::sleep(Duration::from_millis(200));

        let req = KillRequest {
            targets: vec![KillTarget {
                pid: parent.id(),
                created_at: crate::security::process_creation_time_ticks(parent.id()).unwrap_or(0),
            }],
            tree: false,
            restart_services: Vec::new(),
        };
        assert!(
            send_kill_via_pipe(&pipe, &req, 2000).is_none(),
            "非父进程客户端必须被拒绝"
        );
        assert!(parent.try_wait().unwrap().is_none());
        stop.store(true, Ordering::SeqCst);
        let _ = wake_pipe_for_shutdown(&pipe);
        let _ = parent.kill();
        let _ = parent.wait();
    }

    #[test]
    fn c3_blocked_client_does_not_block_later_client() {
        let pipe = format!(r"\\.\pipe\find-stutter-test-c3-block-{}", std::process::id());
        let stop = Arc::new(AtomicBool::new(false));
        let pipe_srv = pipe.clone();
        let stop_srv = stop.clone();
        std::thread::spawn(move || serve_helper_pipe(&pipe_srv, None, stop_srv));
        std::thread::sleep(Duration::from_millis(150));

        // 先连一个只占位不发送请求的客户端，等它被读超时断开
        {
            use windows::core::PCWSTR;
            use windows::Win32::Storage::FileSystem::{
                CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
                FILE_SHARE_NONE, OPEN_EXISTING,
            };
            use windows::Win32::System::Pipes::WaitNamedPipeW;
            let pw = wide(&pipe);
            let ok = unsafe { WaitNamedPipeW(PCWSTR(pw.as_ptr()), 2000).as_bool() };
            assert!(ok, "等待管道超时");
            let h = unsafe {
                CreateFileW(
                    PCWSTR(pw.as_ptr()),
                    (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    None,
                )
            }
            .expect("connect blocked client");
            std::thread::sleep(Duration::from_millis(PIPE_IO_TIMEOUT_MS as u64 + 600));
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(h);
            }
        }

        let mut child = spawn_sleeper();
        let pid = child.id();
        let req = KillRequest {
            targets: vec![KillTarget {
                pid,
                created_at: crate::security::process_creation_time_ticks(pid).unwrap_or(0),
            }],
            tree: false,
            restart_services: Vec::new(),
        };
        let resp = send_kill_via_pipe(&pipe, &req, 3000).expect("阻塞客户端后正常客户端仍可用");
        assert_eq!(resp.status, KillStatus::Killed);
        let _ = child.wait();

        stop.store(true, Ordering::SeqCst);
        let _ = wake_pipe_for_shutdown(&pipe);
    }

    #[test]
    fn pid_reuse_guard_rejects_missing_or_mismatched_creation_time() {
        let pid = std::process::id();
        let actual = crate::security::process_creation_time_ticks(pid).expect("self creation time");
        assert!(expand_targets(&[KillTarget { pid, created_at: 0 }], false).is_empty());
        assert!(expand_targets(&[KillTarget { pid, created_at: 0 }], true).is_empty());
        assert!(expand_targets(&[KillTarget { pid, created_at: actual ^ 1 }], false).is_empty());
        assert!(expand_targets(&[KillTarget { pid, created_at: actual ^ 1 }], true).is_empty());
        assert_eq!(
            expand_targets(&[KillTarget { pid, created_at: actual }], false),
            vec![KillTarget { pid, created_at: actual }]
        );
        assert_eq!(
            terminate_single_pid(KillTarget { pid, created_at: 0 }, 0),
            Err(SingleKillErr::NotFound)
        );
        assert_eq!(
            terminate_single_pid(KillTarget { pid, created_at: actual ^ 1 }, 0),
            Err(SingleKillErr::NotFound)
        );
    }

    #[test]
    fn overlapped_io_cancellation_allows_storage_reuse() {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
            WriteFile,
        };
        use windows::Win32::System::Pipes::{
            CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
            PIPE_WAIT,
        };
        let name = format!(r"\\.\pipe\find-stutter-test-overlap-{}", std::process::id());
        let pw = wide(&name);
        let pipe = unsafe {
            CreateNamedPipeW(
                PCWSTR(pw.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(pipe != INVALID_HANDLE_VALUE && !pipe.is_invalid());
        let mut io = OverlappedIo::new().expect("overlapped io");
        // 连接多次超时取消后继续复用同一 OVERLAPPED 存储
        assert!(!overlapped_connect(pipe, &mut io, 20));
        assert!(!overlapped_connect(pipe, &mut io, 20));
        let client = unsafe {
            CreateFileW(
                PCWSTR(pw.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            )
        }
        .expect("connect client");
        assert!(overlapped_connect(pipe, &mut io, 1000));
        let mut written = 0u32;
        let mut buf = [0u8; 8];
        unsafe { WriteFile(client, Some(b"ping"), Some(&mut written), None) }.unwrap();
        assert_eq!(overlapped_read(pipe, &mut io, &mut buf, 1000), Some(4));
        assert_eq!(&buf[..4], b"ping");
        // 读超时取消后同一 OVERLAPPED/缓冲区再次读取新数据
        assert_eq!(overlapped_read(pipe, &mut io, &mut buf, 20), None);
        unsafe { WriteFile(client, Some(b"pong"), Some(&mut written), None) }.unwrap();
        assert_eq!(overlapped_read(pipe, &mut io, &mut buf, 1000), Some(4));
        assert_eq!(&buf[..4], b"pong");
        assert_eq!(overlapped_write(pipe, &mut io, b"ok", 1000), Some(2));
        unsafe {
            let _ = CloseHandle(client);
            let _ = CloseHandle(pipe);
        }
    }
}
