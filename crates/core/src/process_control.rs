use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

// C3: LocalSystem 后台服务控制管道，供普通权限 UI 免重复 UAC 结束高权限进程
pub const SERVICE_CONTROL_PIPE: &str = r"\\.\pipe\find-stutter-service-ctrl";

// C3: 当后台服务不可用时，单次 UAC 拉起的会话级常驻提权助手标识参数
pub const ELEVATED_HELPER_ARG: &str = "--elevated-kill-helper";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillRequest {
    pub pids: Vec<u32>,
    pub tree: bool,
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
fn hresult_to_win32(hr: i32) -> u32 {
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
fn expand_targets(roots: &[u32], tree: bool) -> Vec<u32> {
    let mut seen: HashSet<u32> = HashSet::new();
    let mut ordered: Vec<(u32, u32)> = Vec::new();
    if !tree {
        for &pid in roots {
            if pid > 0 && seen.insert(pid) {
                ordered.push((pid, 0));
            }
        }
        return ordered.into_iter().map(|(pid, _)| pid).collect();
    }

    let children_map = snapshot_parent_map();
    let mut stack: Vec<(u32, u32)> = Vec::new();
    for &pid in roots {
        if pid > 0 && seen.insert(pid) {
            ordered.push((pid, 0));
            stack.push((pid, 0));
        }
    }
    while let Some((pid, depth)) = stack.pop() {
        if let Some(kids) = children_map.get(&pid) {
            for &kid in kids {
                if kid > 0 && seen.insert(kid) {
                    ordered.push((kid, depth + 1));
                    stack.push((kid, depth + 1));
                }
            }
        }
    }
    ordered.sort_by(|a, b| b.1.cmp(&a.1));
    ordered.into_iter().map(|(pid, _)| pid).collect()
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
fn terminate_single_pid(pid: u32, wait_ms: u32) -> Result<(), SingleKillErr> {
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, STILL_ACTIVE,
    };
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, TerminateProcess, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    unsafe {
        let handle = match OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid)
            .or_else(|_| OpenProcess(PROCESS_TERMINATE, false, pid))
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
                    return Ok(());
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
    let targets = expand_targets(&req.pids, req.tree);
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

    for &pid in &targets {
        match terminate_single_pid(pid, 200) {
            Ok(()) => killed += 1,
            Err(SingleKillErr::NotFound) => not_found += 1,
            Err(SingleKillErr::AccessDenied) => protected.push(pid),
            Err(SingleKillErr::Other(_)) => errors.push(pid),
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
fn wide(s: &str) -> Vec<u16> {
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
pub fn serve_control_pipe(
    pipe_name: &str,
    parent_pid: Option<u32>,
    stop: Arc<AtomicBool>,
) {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_PIPE_CONNECTED, HLOCAL, INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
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

    let pipe_w = wide(pipe_name);
    // C3: 仅允许本机 SYSTEM、管理员及当前交互登录用户访问控制管道
    let sddl = wide("D:(A;;GRGW;;;SY)(A;;GRGW;;;BA)(A;;GRGW;;;IU)");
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

    while !stop.load(Ordering::Relaxed) {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: if sd_ok { sd.0 } else { std::ptr::null_mut() },
            bInheritHandle: false.into(),
        };
        let pipe = unsafe {
            CreateNamedPipeW(
                PCWSTR(pipe_w.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                4,
                8192,
                8192,
                1000,
                if sd_ok { Some(&sa) } else { None },
            )
        };
        if pipe == INVALID_HANDLE_VALUE || pipe.is_invalid() {
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }

        let connected = unsafe {
            match ConnectNamedPipe(pipe, None) {
                Ok(()) => true,
                Err(e) => hresult_to_win32(e.code().0) == ERROR_PIPE_CONNECTED.0,
            }
        };

        if connected && !stop.load(Ordering::Relaxed) {
            let mut buf = vec![0u8; 8192];
            let mut read_n = 0u32;
            let read_ok = unsafe { ReadFile(pipe, Some(&mut buf), Some(&mut read_n), None).is_ok() };
            if read_ok && read_n > 0 {
                let slice = &buf[..read_n as usize];
                let resp = match serde_json::from_slice::<KillRequest>(slice) {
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
                    let mut written = 0u32;
                    unsafe {
                        let _ = WriteFile(pipe, Some(&bytes), Some(&mut written), None);
                        let _ = FlushFileBuffers(pipe);
                    }
                }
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

#[cfg(windows)]
pub fn send_kill_via_pipe(pipe_name: &str, req: &KillRequest, wait_ms: u32) -> Option<KillResponse> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAGS_AND_ATTRIBUTES,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING,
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
            FILE_FLAGS_AND_ATTRIBUTES(0),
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
            open().ok()?
        }
    };

    let Ok(mut payload) = serde_json::to_vec(req) else {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    };
    payload.push(b'\n');

    let mut written = 0u32;
    let write_ok = unsafe { WriteFile(handle, Some(&payload), Some(&mut written), None).is_ok() };
    if !write_ok {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }
    unsafe {
        let _ = FlushFileBuffers(handle);
    }

    let mut buf = vec![0u8; 8192];
    let mut read_n = 0u32;
    let read_ok = unsafe { ReadFile(handle, Some(&mut buf), Some(&mut read_n), None).is_ok() };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if !read_ok || read_n == 0 {
        return None;
    }
    serde_json::from_slice::<KillResponse>(&buf[..read_n as usize]).ok()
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

// C3: 按普通权限 → 后台 LocalSystem 服务管道 → 单次 UAC 会话常驻助手三级降级结束进程，避免每次重复弹出管理员确认
#[cfg(windows)]
pub fn kill_processes_smart(pids: &[u32], tree: bool) -> KillResponse {
    let targets = expand_targets(pids, tree);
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
    let mut denied = Vec::new();
    let mut errors = Vec::new();

    for &pid in &targets {
        match terminate_single_pid(pid, 200) {
            Ok(()) => killed += 1,
            Err(SingleKillErr::NotFound) => not_found += 1,
            Err(SingleKillErr::AccessDenied) => denied.push(pid),
            Err(SingleKillErr::Other(_)) => errors.push(pid),
        }
    }

    if killed > 0 && !denied.is_empty() {
        let still_alive: HashSet<u32> = wait_for_exits(&denied, Duration::from_millis(350))
            .into_iter()
            .collect();
        let gone = denied.iter().filter(|p| !still_alive.contains(p)).count();
        killed += gone;
        denied.retain(|p| still_alive.contains(p));
    }

    if denied.is_empty() {
        return summarize_kill_result(targets.len(), killed, not_found, denied, errors);
    }

    let priv_req = KillRequest {
        pids: denied.clone(),
        tree: false,
    };

    if let Some(resp) = send_kill_via_pipe(SERVICE_CONTROL_PIPE, &priv_req, 400) {
        return merge_privileged_response(targets.len(), killed, not_found, errors, resp);
    }

    let helper_pipe = session_helper_pipe_name();
    let lock = HELPER_LOCK.get_or_init(|| Mutex::new(false));
    let mut guard = lock.lock().unwrap();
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
                protected_pids: denied,
                error_pids: errors,
                message: "提权助手未响应，未能结束进程".to_string(),
            }
        }
        Err(KillStatus::UacDenied) => KillResponse {
            status: KillStatus::UacDenied,
            killed_count: killed,
            protected_pids: denied,
            error_pids: errors,
            message: "已取消管理员授权，进程未被结束".to_string(),
        },
        Err(_) => KillResponse {
            status: KillStatus::Error,
            killed_count: killed,
            protected_pids: denied,
            error_pids: errors,
            message: "启动管理员助手失败，未能结束进程".to_string(),
        },
    }
}

#[cfg(not(windows))]
pub fn kill_processes_smart(_pids: &[u32], _tree: bool) -> KillResponse {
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
        serve_control_pipe(&pipe_name, parent_pid, stop);
        return true;
    }
    false
}

#[cfg(not(windows))]
pub fn run_elevated_helper_from_args(_args: &[std::ffi::OsString]) -> bool {
    false
}

// C3: 验证本地控制管道能够接收终止请求、结束目标进程并返回明确结果
#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn c3_control_pipe_kills_child_process_with_clear_result() {
        let pipe = format!(r"\\.\pipe\find-stutter-test-c3-{}", std::process::id());
        let stop = Arc::new(AtomicBool::new(false));
        let pipe_srv = pipe.clone();
        let stop_srv = stop.clone();
        std::thread::spawn(move || serve_control_pipe(&pipe_srv, None, stop_srv));
        std::thread::sleep(Duration::from_millis(120));

        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .spawn()
            .expect("spawn dummy child");
        let pid = child.id();

        let resp = send_kill_via_pipe(
            &pipe,
            &KillRequest {
                pids: vec![pid],
                tree: true,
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
}
