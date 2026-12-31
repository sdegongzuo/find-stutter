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
    // 重启目标进程：由同一提权助手先读取启动信息，再结束并重新拉起（不在协议里信任任意启动路径）
    #[serde(default)]
    pub restart: bool,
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
    Timeout,
    Other(u32),
}

// C1: 句柄绑定只读深查入口同步在 process_control 下导出，便于调用方就近复用 open_process_handle 结果。
pub use crate::win32::collect_deep_snapshot_for_handle;

/// C1: 按指定访问权限打开进程句柄；调用方负责 CloseHandle。失败返回 None（绝不伪装成功）。
#[cfg(windows)]
pub fn open_process_handle(pid: u32, access: u32) -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_ACCESS_RIGHTS};
    if pid == 0 {
        return None;
    }
    unsafe { OpenProcess(PROCESS_ACCESS_RIGHTS(access), false, pid).ok() }
        .filter(|h| !h.is_invalid())
}

#[cfg(not(windows))]
pub fn open_process_handle(_pid: u32, _access: u32) -> Option<windows::Win32::Foundation::HANDLE> {
    None
}

/// C1: 通过已打开的进程句柄读取真实 PID 与非零创建时间（100ns FILETIME 刻度），不重新按 PID 打开进程。
#[cfg(windows)]
pub fn handle_process_identity(
    process: windows::Win32::Foundation::HANDLE,
) -> Option<(u32, u64)> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetProcessId, GetProcessTimes};
    if process.is_invalid() {
        return None;
    }
    unsafe {
        let pid = GetProcessId(process);
        if pid == 0 {
            return None;
        }
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user).ok()?;
        let ticks = ((creation.dwHighDateTime as u64) << 32) | u64::from(creation.dwLowDateTime);
        (ticks != 0).then_some((pid, ticks))
    }
}

#[cfg(not(windows))]
pub fn handle_process_identity(
    _process: windows::Win32::Foundation::HANDLE,
) -> Option<(u32, u64)> {
    None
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
fn snapshot_alive_pids() -> Option<HashSet<u32>> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut alive = HashSet::new();
    unsafe {
        // C3: 快照创建失败必须返回 None（未知），绝不返回空集合让调用方误判全部进程已退出。
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return None;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_err() {
            let _ = CloseHandle(snap);
            return None;
        }
        {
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
    Some(alive)
}

// C3: 存活查询失败/句柄打不开/退出码读取失败均返回 None（unknown），只有句柄明确非 STILL_ACTIVE 或快照明确不含该 PID 才返回 Some(false)。
#[cfg(windows)]
fn is_pid_still_active(pid: u32, snap_alive: Option<&HashSet<u32>>) -> Option<bool> {
    use windows::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let snap = snap_alive?;
    if !snap.contains(&pid) {
        return Some(false);
    }
    unsafe {
        if let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code).is_ok();
            let _ = CloseHandle(h);
            if ok {
                return Some(code == STILL_ACTIVE.0 as u32);
            }
        }
    }
    None
}

#[cfg(windows)]
struct OwnedHandle(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn open_process_with_access(pid: u32, access: u32) -> Result<OwnedHandle, u32> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_ACCESS_RIGHTS};
    if pid == 0 {
        return Err(windows::Win32::Foundation::ERROR_INVALID_PARAMETER.0);
    }
    match unsafe { OpenProcess(PROCESS_ACCESS_RIGHTS(access), false, pid) } {
        Ok(h) if !h.is_invalid() => Ok(OwnedHandle(h)),
        Ok(_) => Err(windows::Win32::Foundation::ERROR_INVALID_HANDLE.0),
        Err(e) => Err(hresult_to_win32(e.code().0)),
    }
}

#[cfg(windows)]
fn term_access_mask() -> u32 {
    use windows::Win32::System::Threading::{
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    (PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE).0
}

#[cfg(windows)]
fn handle_exit_code(
    process: windows::Win32::Foundation::HANDLE,
) -> Option<u32> {
    use windows::Win32::System::Threading::GetExitCodeProcess;
    let mut code = 0u32;
    unsafe { GetExitCodeProcess(process, &mut code) }.ok().map(|_| code)
}

// C3: 只有退出码非 STILL_ACTIVE(259) 才认定进程已退出。
#[cfg(windows)]
fn process_handle_exited(process: windows::Win32::Foundation::HANDLE) -> bool {
    use windows::Win32::Foundation::STILL_ACTIVE;
    handle_exit_code(process).is_some_and(|c| c != STILL_ACTIVE.0 as u32)
}

#[cfg(windows)]
fn confirm_handle_exited(
    process: windows::Win32::Foundation::HANDLE,
    timeout_ms: u32,
) -> bool {
    use windows::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::WaitForSingleObject;
    if process_handle_exited(process) {
        return true;
    }
    let w = unsafe { WaitForSingleObject(process, timeout_ms) };
    if w == WAIT_OBJECT_0 {
        return process_handle_exited(process) || handle_exit_code(process).is_some();
    }
    if w == WAIT_TIMEOUT {
        return process_handle_exited(process);
    }
    false
}

#[cfg(windows)]
fn terminate_single_pid(target: KillTarget, wait_ms: u32) -> Result<(), SingleKillErr> {
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND};
    use windows::Win32::System::Threading::TerminateProcess;

    let pid = target.pid;
    let handle = match open_process_with_access(pid, term_access_mask())
        .or_else(|_| open_process_with_access(pid, term_access_mask()))
    {
        Ok(h) => h,
        Err(code) => {
            if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_NOT_FOUND.0 {
                return Err(SingleKillErr::NotFound);
            }
            if code == ERROR_ACCESS_DENIED.0 {
                if let Ok(qh) = open_process_with_access(
                    pid,
                    windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION.0,
                ) && process_handle_exited(qh.0) {
                    return Err(SingleKillErr::NotFound);
                }
                return Err(SingleKillErr::AccessDenied);
            }
            return Err(SingleKillErr::Other(code));
        }
    };

    // C3: PID 复用防护：创建时间缺失或与该句柄进程不一致时一律拒绝结束
    let Some((hpid, actual)) = handle_process_identity(handle.0) else {
        return Err(SingleKillErr::NotFound);
    };
    if hpid != pid || target.created_at == 0 || actual != target.created_at {
        return Err(SingleKillErr::NotFound);
    }
    if process_handle_exited(handle.0) {
        return Err(SingleKillErr::NotFound);
    }

    let res = unsafe { TerminateProcess(handle.0, 1) };
    if res.is_ok() {
        let budget = if wait_ms == 0 { 5000 } else { wait_ms.max(2000) };
        if confirm_handle_exited(handle.0, budget) {
            return Ok(());
        }
        return Err(SingleKillErr::Timeout);
    }

    let code = res.err().map(|e| hresult_to_win32(e.code().0)).unwrap_or(0);
    if process_handle_exited(handle.0) {
        return Err(SingleKillErr::NotFound);
    }
    if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_NOT_FOUND.0 {
        Err(SingleKillErr::NotFound)
    } else if code == ERROR_ACCESS_DENIED.0 {
        Err(SingleKillErr::AccessDenied)
    } else {
        Err(SingleKillErr::Other(code))
    }
}

#[cfg(windows)]
#[derive(Default)]
struct KillRunStats {
    confirmed_killed: usize,
    already_gone: usize,
    access_denied: Vec<u32>,
    timed_out: Vec<u32>,
    other_failed: Vec<u32>,
    skipped_notes: Vec<String>,
}

#[cfg(windows)]
impl KillRunStats {
    fn record_single(&mut self, target: KillTarget, res: Result<(), SingleKillErr>) {
        match res {
            Ok(()) => self.confirmed_killed += 1,
            Err(SingleKillErr::NotFound) => self.already_gone += 1,
            Err(SingleKillErr::AccessDenied) => self.access_denied.push(target.pid),
            Err(SingleKillErr::Timeout) => self.timed_out.push(target.pid),
            Err(SingleKillErr::Other(_)) => self.other_failed.push(target.pid),
        }
    }

    fn into_response(self) -> KillResponse {
        let mut error_pids = self.timed_out.clone();
        error_pids.extend_from_slice(&self.other_failed);
        let has_protected = !self.access_denied.is_empty();
        let has_errors = !error_pids.is_empty();
        let has_skipped = !self.skipped_notes.is_empty();

        let status = if !has_protected && !has_errors && !has_skipped {
            if self.confirmed_killed > 0 {
                KillStatus::Killed
            } else {
                KillStatus::NotFound
            }
        } else if self.confirmed_killed > 0 || has_protected {
            if self.confirmed_killed > 0 {
                KillStatus::Partial
            } else {
                KillStatus::Protected
            }
        } else if has_errors || has_skipped {
            KillStatus::Error
        } else {
            KillStatus::Partial
        };

        let mut parts = Vec::new();
        if self.confirmed_killed > 0 {
            parts.push(format!("已确认结束 {} 个进程", self.confirmed_killed));
        } else {
            parts.push("未确认结束任何目标进程".to_string());
        }
        if self.already_gone > 0 {
            parts.push(format!("{} 个原本已退出或不存在", self.already_gone));
        }
        if has_protected {
            parts.push(format!("{} 个权限不足/被拒绝仍在运行", self.access_denied.len()));
        }
        if !self.timed_out.is_empty() {
            parts.push(format!("{} 个结束请求后超时仍未退出", self.timed_out.len()));
        }
        if !self.other_failed.is_empty() {
            parts.push(format!("{} 个结束调用失败", self.other_failed.len()));
        }
        if !self.skipped_notes.is_empty() {
            let shown: Vec<&str> = self.skipped_notes.iter().take(6).map(String::as_str).collect();
            let more = if self.skipped_notes.len() > 6 {
                format!("等 {} 条", self.skipped_notes.len())
            } else {
                String::new()
            };
            parts.push(format!("跳过原因：{}{}（{}）", shown.join("、"), more, self.skipped_notes.len()));
        }

        KillResponse {
            status,
            killed_count: self.confirmed_killed,
            protected_pids: self.access_denied,
            error_pids,
            message: parts.join("；"),
        }
    }
}

#[cfg(windows)]
struct HeldProc {
    pid: u32,
    cticks: u64,
    handle: OwnedHandle,
}

/// C3 / C1: 进程树防 PID 复用终止：内核单次快照 + 根句柄全程持有 + 子进程句柄创建时间与快照 CreateTime 比对 + 父链核对，
/// 所有目标句柄保持到终止与确认全部完成后再关闭；每个目标必须 WaitForSingleObject/退出码确认非 STILL_ACTIVE。
#[cfg(windows)]
fn execute_tree_terminate(roots: &[KillTarget], allow_denied_retry: bool) -> (KillRunStats, Vec<KillTarget>) {
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND};
    use windows::Win32::System::Threading::{PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE};

    let mut stats = KillRunStats::default();
    let mut retryable: Vec<KillTarget> = Vec::new();
    let term_access = term_access_mask();
    let query_sync_access = (PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE).0;

    let mut held: Vec<HeldProc> = Vec::new();
    let mut held_index: HashMap<u32, usize> = HashMap::new();
    let mut kill_order: Vec<(u32, usize)> = Vec::new(); // (depth, held index)

    let mut valid_roots: Vec<u32> = Vec::new();
    let mut seen_roots = HashSet::new();
    for root in roots {
        if root.pid == 0 || root.created_at == 0 {
            if root.pid != 0 {
                stats.skipped_notes.push(format!("根 PID {} 缺少有效创建时间，跳过", root.pid));
            }
            continue;
        }
        if !seen_roots.insert(root.pid) {
            continue;
        }
        match open_process_with_access(root.pid, term_access) {
            Ok(h) => {
                let ident_ok = matches!(
                    handle_process_identity(h.0),
                    Some((hpid, ct)) if hpid == root.pid && ct == root.created_at
                );
                if !ident_ok {
                    stats.skipped_notes.push(format!(
                        "根 PID {} 句柄身份/创建时间不符，已跳过（防 PID 复用）",
                        root.pid
                    ));
                    if crate::security::process_user_sid_string(root.pid).is_some() && !process_handle_exited(h.0) {
                        stats.other_failed.push(root.pid);
                    }
                    continue;
                }
                let exited = process_handle_exited(h.0);
                let hi = held.len();
                held.push(HeldProc { pid: root.pid, cticks: root.created_at, handle: h });
                held_index.insert(root.pid, hi);
                if exited {
                    stats.already_gone += 1;
                } else {
                    kill_order.push((0, hi));
                }
                valid_roots.push(root.pid);
            }
            Err(code) if code == ERROR_ACCESS_DENIED.0 => {
                // 先用只读句柄核实根创建时间与请求一致，核实通过才允许提权助手重试；绝不凭裸 PID 转交。
                if let Ok(qh) = open_process_with_access(root.pid, query_sync_access)
                    && handle_process_identity(qh.0) == Some((root.pid, root.created_at))
                {
                    let hi = held.len();
                    held.push(HeldProc { pid: root.pid, cticks: root.created_at, handle: qh });
                    held_index.insert(root.pid, hi);
                    valid_roots.push(root.pid);
                    if allow_denied_retry {
                        retryable.push(*root);
                    } else {
                        stats.access_denied.push(root.pid);
                    }
                } else {
                    stats.skipped_notes.push(format!(
                        "根 PID {} 句柄权限不足且无法核实创建时间，已跳过",
                        root.pid
                    ));
                }
            }
            Err(code) if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_NOT_FOUND.0 => {
                stats.already_gone += 1;
                stats.skipped_notes.push(format!("根 PID {} 已退出或不存在", root.pid));
            }
            Err(code) => {
                stats.other_failed.push(root.pid);
                stats.skipped_notes.push(format!("打开根 PID {} 句柄失败（错误 {code}），已跳过", root.pid));
            }
        }
    }

    if valid_roots.is_empty() {
        execute_terminate_held(&held, &kill_order, &mut stats);
        return (stats, retryable);
    }

    if let Some(rows) = crate::win32::process_snapshot_with_times() {
        let mut snap_map: HashMap<u32, (u32, u64)> = HashMap::new();
        let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
        for (pid, ppid, ct) in rows {
            if pid == 0 {
                continue;
            }
            snap_map.insert(pid, (ppid, ct));
            if ppid != 0 && ppid != pid {
                children_map.entry(ppid).or_default().push(pid);
            }
        }

        let mut seen_candidate: HashSet<u32> = valid_roots.iter().copied().collect();
        for &root_pid in &valid_roots {
            // 队列广度优先收集后代；每个候选独立沿快照父链回溯到本次根。
            let mut queue: std::collections::VecDeque<(u32, u32)> =
                std::collections::VecDeque::new();
            let mut bfs_seen: HashSet<u32> = HashSet::new();
            bfs_seen.insert(root_pid);
            queue.push_back((root_pid, 0));
            let mut root_children_order: Vec<(u32, u32)> = Vec::new();
            while let Some((cur, depth)) = queue.pop_front() {
                if let Some(kids) = children_map.get(&cur) {
                    for &kid in kids {
                        if kid == 0 || !bfs_seen.insert(kid) {
                            continue;
                        }
                        root_children_order.push((kid, depth + 1));
                        queue.push_back((kid, depth + 1));
                    }
                }
            }
            for (kid, depth) in root_children_order {
                if !seen_candidate.insert(kid) {
                    continue;
                }
                let Some(&(ppid, kid_snap_ct)) = snap_map.get(&kid) else {
                    stats.skipped_notes.push(format!("子进程 PID {kid} 不在内核快照中，跳过"));
                    continue;
                };
                if kid_snap_ct == 0 || ppid == 0 {
                    stats.skipped_notes.push(format!("子进程 PID {kid} 快照创建时间无效，跳过"));
                    continue;
                }

                // 沿快照父链追溯到本次根，逐级核对创建时间单调递增与已持有祖先句柄身份。
                let mut chain_ok = false;
                let mut cur = kid;
                let mut child_ct = kid_snap_ct;
                for _ in 0..512 {
                    if cur == root_pid {
                        chain_ok = true;
                        break;
                    }
                    let Some(&(anc_pid, anc_ct)) = snap_map.get(&cur) else {
                        break;
                    };
                    if anc_pid == 0 || anc_pid == cur || anc_ct == 0 || child_ct < anc_ct {
                        break;
                    }
                    if let Some(&ahi) = held_index.get(&anc_pid)
                        && (held[ahi].cticks != anc_ct
                            || handle_process_identity(held[ahi].handle.0) != Some((anc_pid, anc_ct)))
                    {
                        break;
                    }
                    cur = anc_pid;
                    child_ct = anc_ct;
                }
                if !chain_ok {
                    stats.skipped_notes.push(format!(
                        "子进程 PID {kid} 快照父链未确认连到根 {root_pid}，跳过"
                    ));
                    continue;
                }

                match open_process_with_access(kid, term_access) {
                    Ok(ch) => {
                        let Some((hpid, hct)) = handle_process_identity(ch.0) else {
                            stats.skipped_notes.push(format!("子进程 PID {kid} 无法读取句柄身份，跳过"));
                            continue;
                        };
                        if hpid != kid || hct != kid_snap_ct {
                            stats.skipped_notes.push(format!(
                                "子进程 PID {kid} 句柄创建时间与快照不符（疑似 PID 复用），跳过"
                            ));
                            continue;
                        }
                        let exited = process_handle_exited(ch.0);
                        let hi = held.len();
                        held.push(HeldProc { pid: kid, cticks: hct, handle: ch });
                        held_index.insert(kid, hi);
                        if exited {
                            stats.already_gone += 1;
                        } else {
                            kill_order.push((depth, hi));
                        }
                    }
                    Err(code) if code == ERROR_ACCESS_DENIED.0 => {
                        // 先用只读句柄核实与快照一致的创建时间，核实通过才允许走提权助手；绝不凭裸 PID 提权结束。
                        let verified_q = open_process_with_access(kid, query_sync_access).ok().filter(|qh| {
                            handle_process_identity(qh.0) == Some((kid, kid_snap_ct)) && !process_handle_exited(qh.0)
                        });
                        if let Some(qh) = verified_q {
                            if allow_denied_retry {
                                retryable.push(KillTarget { pid: kid, created_at: kid_snap_ct });
                            } else {
                                stats.access_denied.push(kid);
                            }
                            let hi = held.len();
                            held.push(HeldProc { pid: kid, cticks: kid_snap_ct, handle: qh });
                            held_index.insert(kid, hi);
                        } else {
                            stats.skipped_notes.push(format!(
                                "子进程 PID {kid} 句柄打不开且无法核实创建时间，跳过（不凭裸 PID 结束）"
                            ));
                        }
                    }
                    Err(code) if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_NOT_FOUND.0 => {
                        stats.already_gone += 1;
                    }
                    Err(code) => {
                        stats.skipped_notes.push(format!("子进程 PID {kid} 打开句柄失败（错误 {code}），跳过"));
                    }
                }
            }
        }
    } else {
        stats.skipped_notes.push("内核进程快照查询失败，仅处理已验证的根进程句柄".to_string());
    }

    execute_terminate_held(&held, &kill_order, &mut stats);
    if allow_denied_retry && !stats.access_denied.is_empty() {
        let denied_pids = std::mem::take(&mut stats.access_denied);
        for pid in denied_pids {
            if retryable.iter().any(|t| t.pid == pid) {
                continue;
            }
            if let Some(entry) = held.iter().find(|e| e.pid == pid && e.cticks > 0) {
                retryable.push(KillTarget { pid, created_at: entry.cticks });
            } else {
                stats.access_denied.push(pid);
            }
        }
    }
    (stats, retryable)
}

#[cfg(windows)]
fn execute_terminate_held(
    held: &[HeldProc],
    kill_order: &[(u32, usize)],
    stats: &mut KillRunStats,
) {
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};

    let mut ordered = kill_order.to_vec();
    ordered.sort_by_key(|(depth, idx)| (std::cmp::Reverse(*depth), *idx));

    let mut pending: Vec<usize> = Vec::new();
    for (_, hi) in ordered {
        let Some(entry) = held.get(hi) else { continue };
        if process_handle_exited(entry.handle.0) {
            stats.already_gone += 1;
            continue;
        }
        match unsafe { TerminateProcess(entry.handle.0, 1) } {
            Ok(()) => pending.push(hi),
            Err(e) => {
                let code = hresult_to_win32(e.code().0);
                if process_handle_exited(entry.handle.0) {
                    stats.already_gone += 1;
                } else if code == ERROR_ACCESS_DENIED.0 {
                    stats.access_denied.push(entry.pid);
                } else {
                    stats.other_failed.push(entry.pid);
                }
            }
        }
    }

    if pending.is_empty() {
        return;
    }
    // C3: 统一截止时间内逐个确认所有目标句柄真实退出，防止单个进程超时累加成超长阻塞。
    let deadline = Instant::now() + Duration::from_millis(5000);
    let mut confirmed = 0usize;
    let mut remaining = pending;
    loop {
        let mut next = Vec::with_capacity(remaining.len());
        for hi in remaining {
            let h = held[hi].handle.0;
            let signaled = unsafe { WaitForSingleObject(h, 0) } == WAIT_OBJECT_0;
            if signaled || process_handle_exited(h) {
                confirmed += 1;
            } else {
                next.push(hi);
            }
        }
        if next.is_empty() || Instant::now() >= deadline {
            remaining = next;
            break;
        }
        remaining = next;
        std::thread::sleep(Duration::from_millis(25));
    }
    for hi in remaining {
        if process_handle_exited(held[hi].handle.0) {
            confirmed += 1;
        } else {
            stats.timed_out.push(held[hi].pid);
        }
    }
    stats.confirmed_killed += confirmed;

}

#[cfg(windows)]
pub fn execute_kill_privileged(req: &KillRequest) -> KillResponse {
    enable_debug_privilege();
    if req.tree {
        let (stats, _) = execute_tree_terminate(&req.targets, false);
        if stats.confirmed_killed == 0
            && stats.already_gone == 0
            && stats.access_denied.is_empty()
            && stats.other_failed.is_empty()
            && stats.timed_out.is_empty()
            && stats.skipped_notes.is_empty()
        {
            return KillResponse {
                status: KillStatus::NotFound,
                killed_count: 0,
                protected_pids: Vec::new(),
                error_pids: Vec::new(),
                message: "未找到需要结束的目标进程".to_string(),
            };
        }
        return stats.into_response();
    }

    let targets = expand_targets(&req.targets, false);
    if targets.is_empty() {
        return KillResponse {
            status: KillStatus::NotFound,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "未找到需要结束的目标进程".to_string(),
        };
    }
    let mut stats = KillRunStats::default();
    for target in &targets {
        stats.record_single(*target, terminate_single_pid(*target, 1500));
    }
    stats.into_response()
}

#[cfg(windows)]
#[derive(Debug, Clone)]
struct ProcessLaunchSpec {
    exe_path: String,
    command_line: String,
    cwd: Option<String>,
}

#[cfg(windows)]
fn restart_error(message: String) -> KillResponse {
    KillResponse {
        status: KillStatus::Error,
        killed_count: 0,
        protected_pids: Vec::new(),
        error_pids: Vec::new(),
        message,
    }
}

#[cfg(windows)]
fn query_process_cwd(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows::Win32::System::Threading::{
        IsWow64Process, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };
    use windows::core::BOOL;

    #[repr(C)]
    struct ProcessBasicInformation {
        exit_status: isize,
        peb_base_address: *mut core::ffi::c_void,
        affinity_mask: usize,
        base_priority: isize,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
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

    if pid == 0 {
        return None;
    }
    let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid) }.ok()?;
    let result = (|| -> Option<String> {
        let mut wow64 = BOOL(0);
        let _ = unsafe { IsWow64Process(h, &mut wow64) };
        let is_wow64 = wow64.as_bool();
        let mut pbi = ProcessBasicInformation {
            exit_status: 0,
            peb_base_address: std::ptr::null_mut(),
            affinity_mask: 0,
            base_priority: 0,
            unique_process_id: 0,
            inherited_from_unique_process_id: 0,
        };
        let mut ret = 0u32;
        let status = unsafe {
            NtQueryInformationProcess(
                h.0,
                0,
                &mut pbi as *mut ProcessBasicInformation as *mut core::ffi::c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret,
            )
        };
        if status < 0 || pbi.peb_base_address.is_null() {
            return None;
        }
        let peb = pbi.peb_base_address as usize;
        let read_remote = |addr: usize, buf: &mut [u8]| -> bool {
            if addr == 0 {
                return false;
            }
            let mut got = 0usize;
            unsafe {
                ReadProcessMemory(
                    h,
                    addr as *const core::ffi::c_void,
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    buf.len(),
                    Some(&mut got),
                )
            }
            .is_ok()
                && got == buf.len()
        };
        let (params_off, curdir_off, ptr_bytes) = if is_wow64 {
            (0x10usize, 0x24usize, 4usize)
        } else {
            (0x20usize, 0x38usize, 8usize)
        };
        let mut pp_buf = [0u8; 8];
        if !read_remote(peb + params_off, &mut pp_buf[..ptr_bytes]) {
            return None;
        }
        let params = if ptr_bytes == 4 {
            u32::from_le_bytes(pp_buf[..4].try_into().ok()?) as usize
        } else {
            u64::from_le_bytes(pp_buf) as usize
        };
        if params == 0 {
            return None;
        }
        let mut cur_buf = [0u8; 16];
        let curdir_len = if ptr_bytes == 4 { 8 } else { 16 };
        if !read_remote(params + curdir_off, &mut cur_buf[..curdir_len]) {
            return None;
        }
        let byte_len = u16::from_le_bytes([cur_buf[0], cur_buf[1]]) as usize;
        let buffer = if ptr_bytes == 4 {
            u32::from_le_bytes(cur_buf[4..8].try_into().ok()?) as usize
        } else {
            u64::from_le_bytes(cur_buf[8..16].try_into().ok()?) as usize
        };
        if buffer == 0 || byte_len == 0 || byte_len > 32 * 1024 || !byte_len.is_multiple_of(2) {
            return None;
        }
        let mut raw = vec![0u8; byte_len];
        if !read_remote(buffer, &mut raw) {
            return None;
        }
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        if units.is_empty() {
            return None;
        }
        let path = String::from_utf16_lossy(&units);
        (!path.trim().is_empty()).then_some(path)
    })();
    unsafe {
        let _ = CloseHandle(h);
    }
    result
}

#[cfg(windows)]
fn query_launch_spec(pid: u32, expected_created_at: u64) -> Option<ProcessLaunchSpec> {
    if pid == 0 {
        return None;
    }
    if expected_created_at != 0 {
        let actual = crate::security::process_creation_time_ticks(pid)?;
        if actual != expected_created_at {
            return None;
        }
    }
    let (exe_path, cmdline) = crate::win32::process_launch_info(pid)?;
    if exe_path.trim().is_empty() || !std::path::Path::new(&exe_path).is_file() {
        return None;
    }
    let command_line = match cmdline.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(c) => c,
        None => crate::elevate::quote_windows_arg(&exe_path),
    };
    let cwd = query_process_cwd(pid).filter(|d| std::path::Path::new(d).is_dir());
    Some(ProcessLaunchSpec { exe_path, command_line, cwd })
}

#[cfg(windows)]
fn launch_process_locally(spec: &ProcessLaunchSpec) -> Result<u32, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        CreateProcessW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows::core::{PCWSTR, PWSTR};

    let exe_w = wide(&spec.exe_path);
    let mut cmd_w = wide(&spec.command_line);
    let cwd_owned = spec
        .cwd
        .clone()
        .or_else(|| {
            std::path::Path::new(&spec.exe_path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
        });
    let cwd_w = cwd_owned.as_deref().map(wide);
    let cwd_ptr = cwd_w
        .as_ref()
        .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    let created = unsafe {
        CreateProcessW(
            PCWSTR(exe_w.as_ptr()),
            Some(PWSTR(cmd_w.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_UNICODE_ENVIRONMENT,
            None,
            cwd_ptr,
            &si,
            &mut pi,
        )
    };
    match created {
        Ok(()) => {
            let new_pid = pi.dwProcessId;
            unsafe {
                let _ = CloseHandle(pi.hProcess);
                let _ = CloseHandle(pi.hThread);
            }
            Ok(new_pid)
        }
        Err(e) => {
            let code = hresult_to_win32(e.code().0);
            if code == 740 {
                Err("需要管理员权限".to_string())
            } else {
                Err(format!("Windows 错误 {code}"))
            }
        }
    }
}

// 提权助手内执行的重启：启动信息必须从仍存活且身份匹配的目标进程读取，读取失败就不结束也不启动。
#[cfg(windows)]
pub fn execute_restart_privileged(req: &KillRequest) -> KillResponse {
    enable_debug_privilege();
    let Some(primary) = req.targets.first().copied() else {
        return restart_error("未找到需要重启的目标进程".to_string());
    };
    let Some(spec) = query_launch_spec(primary.pid, primary.created_at) else {
        return restart_error("无法读取该进程的启动信息，未结束也未重启".to_string());
    };
    let kill_req = KillRequest {
        targets: req.targets.clone(),
        tree: req.tree,
        restart_services: Vec::new(),
        restart: false,
    };
    let kill_resp = execute_kill_privileged(&kill_req);
    if !matches!(kill_resp.status, KillStatus::Killed | KillStatus::NotFound) {
        return KillResponse {
            status: kill_resp.status,
            killed_count: kill_resp.killed_count,
            protected_pids: kill_resp.protected_pids,
            error_pids: kill_resp.error_pids,
            message: format!("未能结束原进程，未重启：{}", kill_resp.message),
        };
    }
    match launch_process_locally(&spec) {
        Ok(new_pid) => KillResponse {
            status: KillStatus::Killed,
            killed_count: kill_resp.killed_count,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: format!("新 PID {new_pid}"),
        },
        Err(e) => restart_error(format!("原进程已结束，但重新启动失败：{e}")),
    }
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

#[cfg(windows)]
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
fn remaining_timeout_ms(start: Instant, timeout_ms: u32) -> Option<u32> {
    let budget = Duration::from_millis(u64::from(timeout_ms));
    let elapsed = start.elapsed();
    if elapsed >= budget {
        return None;
    }
    let rem = (budget - elapsed).as_millis();
    Some((rem as u32).max(1))
}

// C3: 单次 overlapped 读写完成后才能复用同一 OVERLAPPED；overlapped_write/read 内部在超时取消后已阻塞确认完成。
#[cfg(windows)]
pub(crate) fn overlapped_write_all(
    handle: windows::Win32::Foundation::HANDLE,
    io: &mut OverlappedIo,
    mut data: &[u8],
    timeout_ms: u32,
) -> bool {
    let start = Instant::now();
    while !data.is_empty() {
        let Some(rem) = remaining_timeout_ms(start, timeout_ms) else {
            return false;
        };
        let Some(n) = overlapped_write(handle, io, data, rem) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        let step = (n as usize).min(data.len());
        data = &data[step..];
    }
    true
}

#[cfg(windows)]
pub(crate) fn overlapped_read_exact(
    handle: windows::Win32::Foundation::HANDLE,
    io: &mut OverlappedIo,
    mut buf: &mut [u8],
    timeout_ms: u32,
) -> bool {
    let start = Instant::now();
    while !buf.is_empty() {
        let Some(rem) = remaining_timeout_ms(start, timeout_ms) else {
            return false;
        };
        let Some(n) = overlapped_read(handle, io, buf, rem) else {
            return false;
        };
        if n == 0 {
            // byte-mode 管道返回 0 表示 EOF / 连接断开，绝不把半截数据当成功。
            return false;
        }
        let step = (n as usize).min(buf.len());
        buf = &mut buf[step..];
    }
    true
}

#[cfg(windows)]
pub(crate) fn write_frame(
    handle: windows::Win32::Foundation::HANDLE,
    io: &mut OverlappedIo,
    payload: &[u8],
    max_payload: usize,
    timeout_ms: u32,
) -> bool {
    if payload.is_empty() || payload.len() > max_payload || payload.len() > u32::MAX as usize {
        return false;
    }
    let start = Instant::now();
    let prefix = (payload.len() as u32).to_le_bytes();
    let Some(rem1) = remaining_timeout_ms(start, timeout_ms) else {
        return false;
    };
    if !overlapped_write_all(handle, io, &prefix, rem1) {
        return false;
    }
    let Some(rem2) = remaining_timeout_ms(start, timeout_ms) else {
        return false;
    };
    overlapped_write_all(handle, io, payload, rem2)
}

#[cfg(windows)]
pub(crate) fn read_frame(
    handle: windows::Win32::Foundation::HANDLE,
    io: &mut OverlappedIo,
    max_payload: usize,
    timeout_ms: u32,
) -> Option<Vec<u8>> {
    let start = Instant::now();
    let mut prefix = [0u8; 4];
    let rem1 = remaining_timeout_ms(start, timeout_ms)?;
    if !overlapped_read_exact(handle, io, &mut prefix, rem1) {
        return None;
    }
    let len = u32::from_le_bytes(prefix) as usize;
    if len == 0 || len > max_payload {
        return None;
    }
    let mut payload = vec![0u8; len];
    let rem2 = remaining_timeout_ms(start, timeout_ms)?;
    if !overlapped_read_exact(handle, io, &mut payload, rem2) {
        return None;
    }
    Some(payload)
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

// C3: 跨管理员 UAC（标准用户输入另一管理员凭据）时，客户端与 helper 自身 SID 不同；
// 通过受限 ACL 的 launch 文件与一次性 launch token 将 helper 绑定到发起者 gui_sid 与 pipe_name。
#[cfg(windows)]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct HelperLaunchRecord {
    gui_pid: u32,
    gui_sid: String,
    #[serde(default)]
    helper_pid: u32,
    #[serde(default)]
    gui_created_at_100ns: u64,
    #[serde(default)]
    helper_created_at_100ns: u64,
    launch_token: String,
    session_id: u32,
    pipe_name: String,
}

#[cfg(windows)]
#[derive(serde::Serialize, serde::Deserialize)]
struct HelperWireRequest {
    #[serde(default)]
    token: Option<String>,
    request: KillRequest,
}

#[cfg(windows)]
struct HelperClientLaunch {
    token: String,
    helper_pid: u32,
    helper_created_at: u64,
}

#[cfg(windows)]
static HELPER_LAUNCHES: OnceLock<Mutex<HashMap<String, HelperClientLaunch>>> = OnceLock::new();

#[cfg(windows)]
fn helper_launches_map() -> &'static Mutex<HashMap<String, HelperClientLaunch>> {
    HELPER_LAUNCHES.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(windows)]
#[link(name = "advapi32")]
unsafe extern "system" {
    fn SystemFunction036(random_buffer: *mut core::ffi::c_void, random_buffer_length: u32) -> u8;
}

#[cfg(windows)]
fn random_launch_token_hex() -> Option<String> {
    let mut bytes = [0u8; 16];
    let ok = unsafe { SystemFunction036(bytes.as_mut_ptr() as *mut _, 16) };
    if ok == 0 {
        return None;
    }
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(windows)]
fn valid_launch_token_hex(token: &str) -> bool {
    token.len() == 32 && token.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(windows)]
fn token_sid_string(token: windows::Win32::Foundation::HANDLE) -> Option<String> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};
    unsafe {
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
        let min_sz = std::mem::size_of::<TOKEN_USER>() as u32;
        if needed < min_sz || needed > 64 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), needed, &mut needed).ok()?;
        if needed < min_sz || (needed as usize) > buf.len() {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut out = windows::core::PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut out).ok()?;
        let text = out.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(out.0.cast())));
        text
    }
}

#[cfg(windows)]
fn handle_exe_path(process: windows::Win32::Foundation::HANDLE) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_NAME_WIN32};
    unsafe {
        let mut buf = [0u16; 32768];
        let mut len = buf.len() as u32;
        QueryFullProcessImageNameW(process, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

#[cfg(windows)]
struct ClientAuthPolicy {
    gui_sid: String,
    session_id: u32,
    expected_pid: Option<u32>,
    expected_created_at: Option<u64>,
    expected_exe_path: Option<std::path::PathBuf>,
    expected_exe_hash: Option<[u8; 32]>,
    deny_all: bool,
}

// C1: 通过已连接管道客户端的真实进程句柄打开其 token 读取 TokenUser SID，并核对会话与创建时间防 PID 复用。
#[cfg(windows)]
// C1: 校验通过后返回已验证的客户端进程句柄，由调用方持有到本次响应发送完毕，防止句柄外进程退出/PID 复用。
fn verify_helper_client(
    pipe: windows::Win32::Foundation::HANDLE,
    policy: &ClientAuthPolicy,
) -> Option<OwnedHandle> {
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows::Win32::System::Threading::{OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};
    use windows::Win32::Security::TOKEN_QUERY;

    if policy.deny_all {
        return None;
    }
    let mut pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) }.is_err() || pid == 0 {
        return None;
    }
    if let Some(expected_pid) = policy.expected_pid && expected_pid != pid {
        return None;
    }
    let Ok(proc_h) = open_process_with_access(pid, PROCESS_QUERY_LIMITED_INFORMATION.0) else {
        return None;
    };
    let (hpid, ct1) = handle_process_identity(proc_h.0)?;
    if hpid != pid || ct1 == 0 || process_handle_exited(proc_h.0) {
        return None;
    }
    if let Some(expected_ct) = policy.expected_created_at && ct1 != expected_ct {
        return None;
    }

    let mut token = windows::Win32::Foundation::HANDLE::default();
    if unsafe { OpenProcessToken(proc_h.0, TOKEN_QUERY, &mut token) }.is_err() {
        return None;
    }
    let token_guard = OwnedHandle(token);
    let client_sid = token_sid_string(token_guard.0);
    let client_sid = client_sid?;
    if client_sid != policy.gui_sid {
        return None;
    }
    if crate::security::process_session_id(pid) != Some(policy.session_id) {
        return None;
    }

    if let Some(expected_path) = &policy.expected_exe_path {
        let path_str = handle_exe_path(proc_h.0)?;
        let path = std::path::PathBuf::from(path_str);
        if !crate::security::paths_eq_ci(&path, expected_path)
            || policy.expected_exe_hash.is_some_and(|hash| crate::security::sha256_file(&path).ok() != Some(hash))
        {
            return None;
        }
    }

    // 句柄持有期间再次核对创建时间一致，确认不是同一 PID 被复用后的新进程。
    if handle_process_identity(proc_h.0) == Some((pid, ct1)) && !process_handle_exited(proc_h.0) {
        Some(proc_h)
    } else {
        None
    }
}

#[cfg(windows)]
fn user_pipe_sddl_for_sid(sid: &str) -> Vec<u16> {
    wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"))
}

// C1: 由发起方在握手结束后清理临时 launch 文件，避免凭据长期残留磁盘。
#[cfg(windows)]
struct LaunchFileCleanup(Option<std::path::PathBuf>);

#[cfg(windows)]
impl Drop for LaunchFileCleanup {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(windows)]
struct HelperServerLaunch {
    record: HelperLaunchRecord,
    gui_proc: OwnedHandle,
}

// C3: 会话级短生命周期提权助手管道：首实例、发起者 SID 受限 SDDL、对端 token/会话/创建时间校验、完整帧 I/O。
#[cfg(windows)]
pub fn serve_helper_pipe(pipe_name: &str, parent_pid: Option<u32>, stop: Arc<AtomicBool>) {
    serve_helper_pipe_inner(pipe_name, parent_pid, stop, None);
}

#[cfg(windows)]
fn serve_helper_pipe_inner(
    pipe_name: &str,
    parent_pid: Option<u32>,
    stop: Arc<AtomicBool>,
    launch: Option<HelperServerLaunch>,
) {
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
        CreateNamedPipeW, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    enable_debug_privilege();

    let expected_token = launch.as_ref().map(|l| l.record.launch_token.clone());
    let (policy, sddl) = if let Some(l) = &launch {
        let rec = &l.record;
        // C1 / C3: launch 分支同样绑定精确 gui_pid 与句柄核实到的创建时间、exe 路径；
        // gui_proc 句柄由 l 全程持有，覆盖整个助手服务生命周期。
        let gui_ident_ok = handle_process_identity(l.gui_proc.0)
            == Some((rec.gui_pid, rec.gui_created_at_100ns));
        if crate::security::validate_sid_text(&rec.gui_sid).is_err()
            || crate::security::current_session_id() != Some(rec.session_id)
            || rec.gui_created_at_100ns == 0
            || !gui_ident_ok
            || process_handle_exited(l.gui_proc.0)
        {
            return;
        }
        let exe_path = handle_exe_path(l.gui_proc.0).map(std::path::PathBuf::from);
        let deny_all = exe_path.is_none();
        (
            ClientAuthPolicy {
                gui_sid: rec.gui_sid.clone(),
                session_id: rec.session_id,
                expected_pid: Some(rec.gui_pid),
                expected_created_at: Some(rec.gui_created_at_100ns),
                expected_exe_path: exe_path,
                expected_exe_hash: None,
                deny_all,
            },
            user_pipe_sddl_for_sid(&rec.gui_sid),
        )
    } else if let Some(ppid) = parent_pid {
        // C1: 父客户端身份采集失败时绝不放宽为同用户校验，一律拒绝所有客户端。
        match capture_expected_client(ppid) {
            Some(exp) => (
                ClientAuthPolicy {
                    gui_sid: exp.user_sid.clone(),
                    session_id: exp.session_id,
                    expected_pid: Some(exp.pid),
                    expected_created_at: Some(exp.created_at),
                    expected_exe_path: Some(exp.exe_path),
                    expected_exe_hash: Some(exp.exe_hash),
                    deny_all: false,
                },
                user_pipe_sddl_for_sid(&exp.user_sid),
            ),
            None => (
                ClientAuthPolicy {
                    gui_sid: String::new(),
                    session_id: 0,
                    expected_pid: None,
                    expected_created_at: None,
                    expected_exe_path: None,
                    expected_exe_hash: None,
                    deny_all: true,
                },
                crate::security::current_user_sddl_wide(),
            ),
        }
    } else {
        #[cfg(not(test))]
        {
            // 非测试构建下没有父进程/launch 绑定的匿名助手直接拒绝运行。
            return;
        }
        #[cfg(test)]
        {
            let test_sid = crate::security::current_user_sid_string().unwrap_or_default();
            let test_sess = crate::security::current_session_id().unwrap_or(0);
            (
                ClientAuthPolicy {
                    gui_sid: test_sid.clone(),
                    session_id: test_sess,
                    expected_pid: None,
                    expected_created_at: None,
                    expected_exe_path: None,
                    expected_exe_hash: None,
                    deny_all: test_sid.is_empty(),
                },
                user_pipe_sddl_for_sid(&test_sid),
            )
        }
    };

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
        if !sd.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
        }
        return;
    }
    let pipe_w = wide(pipe_name);
    let ttl_deadline = Instant::now() + HELPER_TTL;
    let Some(mut io) = OverlappedIo::new() else {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        return;
    };

    while !stop.load(Ordering::Relaxed) && Instant::now() < ttl_deadline {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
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
        let client_proc = if connected { verify_helper_client(pipe, &policy) } else { None };
        let Some(client_proc) = client_proc else {
            unsafe {
                let _ = CloseHandle(pipe);
            }
            continue;
        };

        if let Some(raw) = read_frame(pipe, &mut io, PIPE_MAX_PAYLOAD, PIPE_IO_TIMEOUT_MS) {
            let (req_opt, token_opt) = match serde_json::from_slice::<HelperWireRequest>(&raw) {
                Ok(env) => (Some(env.request), env.token),
                Err(_) => (serde_json::from_slice::<KillRequest>(&raw).ok(), None),
            };
            let token_ok = match &expected_token {
                Some(tok) => token_opt.as_deref() == Some(tok.as_str()),
                None => true,
            };
            let resp = if !token_ok {
                Some(KillResponse {
                    status: KillStatus::Error,
                    killed_count: 0,
                    protected_pids: Vec::new(),
                    error_pids: Vec::new(),
                    message: "提权助手握手令牌校验失败，请求已拒绝".to_string(),
                })
            } else {
                match req_opt {
                    Some(req) if !req.restart_services.is_empty() => {
                        Some(execute_restart_services_privileged(&req.restart_services))
                    }
                    Some(req) if req.restart => Some(execute_restart_privileged(&req)),
                    Some(req) => Some(execute_kill_privileged(&req)),
                    None => Some(KillResponse {
                        status: KillStatus::Error,
                        killed_count: 0,
                        protected_pids: Vec::new(),
                        error_pids: Vec::new(),
                        message: "控制请求格式无效".to_string(),
                    }),
                }
            };
            if let Some(resp) = resp
                && let Ok(bytes) = serde_json::to_vec(&resp)
            {
                // C3: write_frame 的 overlapped 写完成已确认字节写入管道，不调用无界同步 FlushFileBuffers；
                // 写完直接 CloseHandle，且不调用 DisconnectNamedPipe 以免旧实例回到可连接池引发重连竞态。
                let _ = write_frame(pipe, &mut io, &bytes, PIPE_MAX_PAYLOAD, PIPE_IO_TIMEOUT_MS);
            }
        }
        // 已验证的客户端进程句柄 client_proc 在 CloseHandle(pipe) 之后才释放，句柄生命周期覆盖整个响应过程。
        unsafe {
            let _ = CloseHandle(pipe);
        }
        drop(client_proc);
    }

    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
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

// 客户端校验服务端：必须是同一程序文件、同会话；跨管理员 launch 分支按本次 launch 记录的 helper_pid、
// 进程句柄创建时间与 exe 哈希核对，绝不调用 OpenProcessToken 读取另一管理员 token。成功返回持有的服务端进程句柄。
#[cfg(windows)]
fn verify_pipe_server(handle: windows::Win32::Foundation::HANDLE, pipe_name: &str) -> Option<OwnedHandle> {
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) }.is_err() || pid == 0 {
        return None;
    }
    let launch_binding = {
        let map = helper_launches_map().lock().unwrap_or_else(|e| e.into_inner());
        map.get(pipe_name)
            .map(|ctx| (ctx.helper_pid, ctx.helper_created_at))
    };
    let Ok(proc_h) = open_process_with_access(pid, PROCESS_QUERY_LIMITED_INFORMATION.0) else {
        return None;
    };
    if let Some((expected_helper_pid, expected_helper_ct)) = launch_binding {
        let (hpid, ct) = handle_process_identity(proc_h.0)?;
        if hpid != expected_helper_pid || ct == 0 || process_handle_exited(proc_h.0) {
            return None;
        }
        if expected_helper_ct != 0 && ct != expected_helper_ct {
            return None;
        }
        let path_str = handle_exe_path(proc_h.0)?;
        let server_exe = std::path::PathBuf::from(path_str);
        let Ok(own_exe) = std::env::current_exe() else {
            return None;
        };
        if !crate::security::paths_eq_ci(&server_exe, &own_exe) {
            return None;
        }
        if crate::security::process_session_id(pid) != crate::security::current_session_id() {
            return None;
        }
        let mut pid_again = 0u32;
        if unsafe { GetNamedPipeServerProcessId(handle, &mut pid_again) }.is_err()
            || pid_again != expected_helper_pid
            || handle_process_identity(proc_h.0) != Some((expected_helper_pid, ct))
            || process_handle_exited(proc_h.0)
        {
            return None;
        }
        return Some(proc_h);
    }
    let server_exe = crate::security::process_exe_path(pid)?;
    let Ok(own_exe) = std::env::current_exe() else {
        return None;
    };
    if !crate::security::paths_eq_ci(&server_exe, &own_exe)
        || (pid != std::process::id() && !crate::security::process_is_elevated(pid))
        || crate::security::process_session_id(pid) != crate::security::current_session_id()
    {
        return None;
    }
    match (
        crate::security::sha256_file(&server_exe),
        crate::security::sha256_file(&own_exe),
    ) {
        (Ok(a), Ok(b)) if a == b => {}
        _ => return None,
    }

    if matches!(
        (crate::security::process_user_sid_string(pid), crate::security::current_user_sid_string()),
        (Some(a), Some(b)) if a == b
    ) {
        return Some(proc_h);
    }
    None
}

#[cfg(windows)]
pub fn send_kill_via_pipe(pipe_name: &str, req: &KillRequest, wait_ms: u32) -> Option<KillResponse> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
        OPEN_EXISTING,
    };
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

    let token = {
        let map = helper_launches_map().lock().unwrap_or_else(|e| e.into_inner());
        map.get(pipe_name).map(|ctx| ctx.token.clone())
    };
    let wire = HelperWireRequest { token, request: req.clone() };
    let Ok(payload) = serde_json::to_vec(&wire) else { return None };

    // 仅对尚未完整写出请求的失败做有限重连重试；一旦 write_frame 完整写出即只等响应不重发，
    // 避免助手响应途中断线导致重复结束进程或重复重启服务。
    let deadline = Instant::now() + Duration::from_millis(u64::from(wait_ms));
    for _ in 0..3 {
        // C3: 旧连接关闭到新实例创建之间可能暂时没有管道。
        let handle = loop {
            match open() {
                Ok(h) => break h,
                Err(e) if matches!(hresult_to_win32(e.code().0), 2 | 231) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() { return None; }
                    std::thread::sleep(left.min(Duration::from_millis(20)));
                }
                Err(_) => return None,
            }
        };

        let Some(_server_proc) = verify_pipe_server(handle, pipe_name) else {
            unsafe { let _ = CloseHandle(handle); }
            return None;
        };
        let Some(mut io) = OverlappedIo::new() else {
            unsafe { let _ = CloseHandle(handle); }
            return None;
        };
        if write_frame(handle, &mut io, &payload, PIPE_MAX_PAYLOAD, PIPE_IO_TIMEOUT_MS) {
            let result = read_frame(handle, &mut io, PIPE_MAX_PAYLOAD, 60_000)
                .and_then(|bytes| serde_json::from_slice::<KillResponse>(&bytes).ok());
            unsafe { let _ = CloseHandle(handle); }
            // C3: 请求已交付时禁止上层再次提权重发，重启服务尤其不能重复执行。
            return Some(result.unwrap_or_else(|| KillResponse {
                status: KillStatus::Error,
                killed_count: 0,
                protected_pids: Vec::new(),
                error_pids: req.targets.iter().map(|target| target.pid).collect(),
                message: "助手已接收请求但结果无法确认，未重复执行".into(),
            }));
        }
        unsafe { let _ = CloseHandle(handle); }
        std::thread::sleep(Duration::from_millis(40));
    }
    None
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

// C1 / C3: 创建受 SDDL 保护（仅发起用户 SID + SYSTEM + Administrators）的随机 launch 文件（独占创建，防覆盖/预植）。
#[cfg(windows)]
fn create_launch_file(path: &std::path::Path, record: &HelperLaunchRecord, gui_sid: &str) -> Option<windows::Win32::Foundation::HANDLE> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, WriteFile, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
        FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{gui_sid})"));
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let ok_sd = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut sd, None,
        ).is_ok()
    };
    if !ok_sd || sd.0.is_null() {
        return None;
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: false.into(),
    };
    let path_w = wide(&path.to_string_lossy());
    let h = unsafe {
        CreateFileW(
            PCWSTR(path_w.as_ptr()),
            (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            Some(&sa),
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    };
    unsafe {
        let _ = LocalFree(Some(HLOCAL(sd.0)));
    }
    let Ok(h) = h else { return None };
    let guard = OwnedHandle(h);
    let Ok(bytes) = serde_json::to_vec(record) else { return None };
    let mut written_total = 0usize;
    while written_total < bytes.len() {
        let mut written = 0u32;
        if unsafe { WriteFile(guard.0, Some(&bytes[written_total..]), Some(&mut written), None) }.is_err() || written == 0 {
            return None;
        }
        written_total += written as usize;
    }
    if unsafe { FlushFileBuffers(guard.0) }.is_err() {
        return None;
    }
    std::mem::forget(guard);
    Some(h)
}

#[cfg(windows)]
fn write_launch_record_to_handle(
    h: windows::Win32::Foundation::HANDLE,
    record: &HelperLaunchRecord,
) -> bool {
    use windows::Win32::Storage::FileSystem::{FlushFileBuffers, SetEndOfFile, SetFilePointer, WriteFile, FILE_BEGIN};
    let Ok(bytes) = serde_json::to_vec(record) else { return false };
    unsafe {
        if SetFilePointer(h, 0, None, FILE_BEGIN) == u32::MAX {
            return false;
        }
        let mut offset = 0usize;
        while offset < bytes.len() {
            let mut written = 0u32;
            if WriteFile(h, Some(&bytes[offset..]), Some(&mut written), None).is_err() || written == 0 {
                return false;
            }
            offset += written as usize;
        }
        if SetEndOfFile(h).is_err() || FlushFileBuffers(h).is_err() {
            return false;
        }
    }
    true
}

// C3: 终止刚拉起但 launch 绑定未完成的 helper，有界等待退出后由调用方关闭句柄。
#[cfg(windows)]
fn terminate_unbound_helper(process_h: windows::Win32::Foundation::HANDLE) {
    use windows::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
    if process_h.is_invalid() {
        return;
    }
    unsafe {
        let _ = TerminateProcess(process_h, 1);
        let _ = WaitForSingleObject(process_h, 5000);
    }
}

#[cfg(windows)]
fn spawn_elevated_helper(pipe_name: &str) -> Result<(), KillStatus> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::Threading::GetProcessId;
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe().map_err(|_| KillStatus::Error)?;
    let gui_sid = crate::security::current_user_sid_string().ok_or(KillStatus::Error)?;
    crate::security::validate_sid_text(&gui_sid).map_err(|_| KillStatus::Error)?;
    let session_id = crate::security::current_session_id().ok_or(KillStatus::Error)?;
    let token = random_launch_token_hex().ok_or(KillStatus::Error)?;
    let dir = crate::security::app_state_dir();
    std::fs::create_dir_all(&dir).map_err(|_| KillStatus::Error)?;
    crate::elevate::ensure_no_reparse_in_chain(&dir).map_err(|_| KillStatus::Error)?;

    // C3: 用父进程自身句柄 GetProcessTimes 读取真实 GUI 创建时间，写入 launch 供 helper 核对防 PID 复用。
    let (self_pid, gui_created_at_100ns) = unsafe {
        handle_process_identity(windows::Win32::System::Threading::GetCurrentProcess())
    }
    .ok_or(KillStatus::Error)?;
    if self_pid != std::process::id() || gui_created_at_100ns == 0 {
        return Err(KillStatus::Error);
    }

    let mut record = HelperLaunchRecord {
        gui_pid: std::process::id(),
        gui_sid: gui_sid.clone(),
        helper_pid: 0,
        gui_created_at_100ns,
        helper_created_at_100ns: 0,
        launch_token: token.clone(),
        session_id,
        pipe_name: pipe_name.to_string(),
    };
    let file_path = dir.join(format!("helper-launch-{token}.json"));
    let launch_h = create_launch_file(&file_path, &record, &gui_sid).ok_or(KillStatus::Error)?;
    let _cleanup = LaunchFileCleanup(Some(file_path.clone()));
    let launch_guard = OwnedHandle(launch_h);

    let params = wide(&format!(
        "{} {} {} --launch-file {} --launch-token {}",
        ELEVATED_HELPER_ARG,
        crate::elevate::quote_windows_arg(pipe_name),
        std::process::id(),
        crate::elevate::quote_windows_arg(&file_path.to_string_lossy()),
        token,
    ));
    let verb = wide("runas");
    let file: Vec<u16> = {
        use std::os::windows::ffi::OsStrExt;
        exe.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };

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
        drop(launch_guard);
        let code = e.code().0;
        if code == 1223 || code == 0x800704C7u32 as i32 {
            return Err(KillStatus::UacDenied);
        }
        return Err(KillStatus::Error);
    }

    if info.hProcess.is_invalid() {
        drop(launch_guard);
        return Err(KillStatus::Error);
    }
    // C1 / C3: ShellExecuteExW 返回的 hProcess 由 OwnedHandle 持有，写回失败时用于立即终止未绑定 helper。
    let helper_proc = OwnedHandle(info.hProcess);
    let helper_pid = unsafe { GetProcessId(helper_proc.0) };
    let helper_created_at = handle_process_identity(helper_proc.0)
        .filter(|(hpid, ct)| *hpid == helper_pid && helper_pid != 0 && *ct != 0)
        .map(|(_, ct)| ct);
    let Some(helper_created_at) = helper_created_at else {
        terminate_unbound_helper(helper_proc.0);
        drop(helper_proc);
        drop(launch_guard);
        return Err(KillStatus::Error);
    };
    record.helper_pid = helper_pid;
    record.helper_created_at_100ns = helper_created_at;
    if !write_launch_record_to_handle(launch_h, &record) {
        terminate_unbound_helper(helper_proc.0);
        drop(helper_proc);
        drop(launch_guard);
        return Err(KillStatus::Error);
    }
    drop(helper_proc);
    drop(launch_guard);

    {
        let mut map = helper_launches_map().lock().unwrap_or_else(|e| e.into_inner());
        map.insert(pipe_name.to_string(), HelperClientLaunch { token, helper_pid, helper_created_at });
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

#[cfg(windows)]
#[derive(Debug, Clone, Default)]
struct LocalKillSummary {
    total: usize,
    confirmed_killed: usize,
    already_gone: usize,
    denied_pids: Vec<u32>,
    timed_out: Vec<u32>,
    other_failed: Vec<u32>,
    skipped_notes: Vec<String>,
}

#[cfg(windows)]
fn push_unique(list: &mut Vec<u32>, pid: u32) {
    if !list.contains(&pid) {
        list.push(pid);
    }
}

// C3: 纯合并本地与提权助手结果：killed_count 只累计双方持有句柄确认退出的数量；
// already_gone 只累计打开/核实时确认不存在的目标；denied/超时/错误/未确认目标绝不因裸 PID 消失被折算成 killed。
#[cfg(windows)]
fn merge_confirmed_kill_results(local: &LocalKillSummary, resp: &KillResponse) -> KillResponse {
    let killed = local.confirmed_killed + resp.killed_count;
    let mut protected: Vec<u32> = Vec::new();
    for &pid in &resp.protected_pids {
        push_unique(&mut protected, pid);
    }
    let mut errors: Vec<u32> = Vec::new();
    for &pid in local.timed_out.iter().chain(&local.other_failed).chain(&resp.error_pids) {
        if !protected.contains(&pid) {
            push_unique(&mut errors, pid);
        }
    }

    let mut unmatched_denied: Vec<u32> = Vec::new();
    for &pid in &local.denied_pids {
        if !protected.contains(&pid) && !errors.contains(&pid) {
            push_unique(&mut unmatched_denied, pid);
        }
    }

    let mut not_found = local.already_gone;
    if resp.status == KillStatus::NotFound && resp.killed_count == 0 {
        // 助手通过句柄核实目标原本不存在/已退出并整体返回 NotFound。
        not_found += unmatched_denied.len();
    } else {
        // 助手未在 protected/error 列表中列出的 denied 目标，扣除其句柄确认 killed 数后仍有剩余的，
        // 继续保留在 protected（未确认结束）中，绝不静默丢失或算作已结束。
        let excess = unmatched_denied.len().saturating_sub(resp.killed_count);
        for &pid in unmatched_denied.iter().take(excess) {
            push_unique(&mut protected, pid);
        }
    }

    let total = local.total.max(killed + not_found + protected.len() + errors.len());
    let mut out = summarize_kill_result(total, killed, not_found, protected, errors);
    if !local.skipped_notes.is_empty() && out.status == KillStatus::Killed {
        out.status = KillStatus::Partial;
    }

    let mut parts = Vec::new();
    if out.killed_count > 0 {
        parts.push(format!("已确认结束 {} 个进程", out.killed_count));
    } else {
        parts.push("未确认结束任何目标进程".to_string());
    }
    if not_found > 0 {
        parts.push(format!("{not_found} 个原本已退出或不存在"));
    }
    if !out.protected_pids.is_empty() {
        parts.push(format!("{} 个权限不足或未确认结束（保留未确认状态）", out.protected_pids.len()));
    }
    if !out.error_pids.is_empty() {
        parts.push(format!("{} 个超时/出错或状态未知", out.error_pids.len()));
    }
    if !local.skipped_notes.is_empty() {
        let shown: Vec<&str> = local.skipped_notes.iter().take(5).map(String::as_str).collect();
        parts.push(format!("跳过原因：{}", shown.join("、")));
    }
    if !resp.message.is_empty() {
        parts.push(format!("助手详情：{}", resp.message));
    }
    out.message = parts.join("；");
    out
}

// C3: 存活快照核对只用于补充 message 中的未确认原因说明；快照失败归为未知，绝不改变 killed/protected/error 归属。
#[cfg(windows)]
fn unconfirmed_presence_note(
    pids: &[u32],
    snap: Option<&HashSet<u32>>,
    mut probe: impl FnMut(u32, &HashSet<u32>) -> Option<bool>,
) -> String {
    if pids.is_empty() {
        return String::new();
    }
    let Some(snap) = snap else {
        return "；存活快照查询失败，未确认目标状态归为未知/错误，不计入已结束".to_string();
    };
    let mut alive = 0usize;
    let mut not_in_snap = 0usize;
    let mut unknown = 0usize;
    for &pid in pids {
        match probe(pid, snap) {
            Some(true) => alive += 1,
            Some(false) => not_in_snap += 1,
            None => unknown += 1,
        }
    }
    format!("；未确认目标存活核对：仍存活 {alive}、快照未列出 {not_in_snap}、查询未知 {unknown}（均无持有句柄退出确认，不计入已结束）")
}

#[cfg(windows)]
fn merge_privileged_response(local: &LocalKillSummary, resp: &KillResponse) -> KillResponse {
    let mut merged = merge_confirmed_kill_results(local, resp);
    let mut unconfirmed: Vec<u32> = Vec::new();
    for &pid in merged.protected_pids.iter().chain(&merged.error_pids) {
        push_unique(&mut unconfirmed, pid);
    }
    if !unconfirmed.is_empty() {
        let snap = snapshot_alive_pids();
        let note = unconfirmed_presence_note(&unconfirmed, snap.as_ref(), |pid, s| is_pid_still_active(pid, Some(s)));
        merged.message.push_str(&note);
    }
    merged
}

fn local_stats_summary_text(stats: &KillRunStats, denied_count: usize) -> String {
    let mut text = format!(
        "本地已确认结束 {} 个、原本已退出 {} 个、待结束/需提权 {} 个",
        stats.confirmed_killed, stats.already_gone, denied_count
    );
    if !stats.skipped_notes.is_empty() {
        let shown: Vec<&str> = stats.skipped_notes.iter().take(5).map(String::as_str).collect();
        text.push_str(&format!("；跳过原因：{}", shown.join("、")));
    }
    text
}

// C3: 普通权限直接结束；权限不足时走单次 UAC 会话短生命周期助手（不再经过 SYSTEM 服务）。
// 每次反馈均区分已确认退出、原本已退出/不存在、权限拒绝与等待超时。
#[cfg(windows)]
pub fn kill_processes_smart(targets: &[KillTarget], tree: bool) -> KillResponse {
    let (stats, denied) = if tree {
        execute_tree_terminate(targets, true)
    } else {
        let expanded = expand_targets(targets, false);
        if expanded.is_empty() {
            return KillResponse {
                status: KillStatus::NotFound,
                killed_count: 0,
                protected_pids: Vec::new(),
                error_pids: Vec::new(),
                message: "未找到需要结束的目标进程".to_string(),
            };
        }
        let mut s = KillRunStats::default();
        let mut d = Vec::new();
        for t in &expanded {
            match terminate_single_pid(*t, 1500) {
                Ok(()) => s.confirmed_killed += 1,
                Err(SingleKillErr::NotFound) => s.already_gone += 1,
                Err(SingleKillErr::AccessDenied) => d.push(*t),
                Err(SingleKillErr::Timeout) => s.timed_out.push(t.pid),
                Err(SingleKillErr::Other(_)) => s.other_failed.push(t.pid),
            }
        }
        (s, d)
    };

    if denied.is_empty() {
        return stats.into_response();
    }

    let denied_pids: Vec<u32> = denied.iter().map(|t| t.pid).collect();
    let local_errors: Vec<u32> = stats.timed_out.iter().chain(&stats.other_failed).copied().collect();
    let detail = local_stats_summary_text(&stats, denied.len());

    let priv_req = KillRequest {
        targets: denied.clone(),
        tree: false,
        restart_services: Vec::new(),
        restart: false,
    };

    let helper_pipe = session_helper_pipe_name();
    let lock = HELPER_LOCK.get_or_init(|| Mutex::new(false));
    let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let merge_ok = |resp: KillResponse, stats_ref: &KillRunStats| -> KillResponse {
        let local_summary = LocalKillSummary {
            total: stats_ref.confirmed_killed
                + stats_ref.already_gone
                + denied_pids.len()
                + stats_ref.timed_out.len()
                + stats_ref.other_failed.len(),
            confirmed_killed: stats_ref.confirmed_killed,
            already_gone: stats_ref.already_gone,
            denied_pids: denied_pids.clone(),
            timed_out: stats_ref.timed_out.clone(),
            other_failed: stats_ref.other_failed.clone(),
            skipped_notes: stats_ref.skipped_notes.clone(),
        };
        merge_privileged_response(&local_summary, &resp)
    };

    if let Some(resp) = send_kill_via_pipe(&helper_pipe, &priv_req, 150) {
        return merge_ok(resp, &stats);
    }

    match spawn_elevated_helper(&helper_pipe) {
        Ok(()) => {
            *guard = true;
            if let Some(resp) = send_kill_via_pipe(&helper_pipe, &priv_req, 1500) {
                return merge_ok(resp, &stats);
            }
            KillResponse {
                status: if stats.confirmed_killed > 0 { KillStatus::Partial } else { KillStatus::Error },
                killed_count: stats.confirmed_killed,
                protected_pids: denied_pids,
                error_pids: local_errors,
                message: format!("提权助手未响应，剩余目标未能确认结束（{detail}）"),
            }
        }
        Err(KillStatus::UacDenied) => KillResponse {
            status: if stats.confirmed_killed > 0 { KillStatus::Partial } else { KillStatus::UacDenied },
            killed_count: stats.confirmed_killed,
            protected_pids: denied_pids,
            error_pids: local_errors,
            message: format!("已取消管理员授权（{detail}）"),
        },
        Err(_) => KillResponse {
            status: if stats.confirmed_killed > 0 { KillStatus::Partial } else { KillStatus::Error },
            killed_count: stats.confirmed_killed,
            protected_pids: denied_pids,
            error_pids: local_errors,
            message: format!("启动管理员助手失败（{detail}）"),
        },
    }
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
        restart: false,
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
fn restart_via_helper(targets: &[KillTarget], tree: bool) -> KillResponse {
    let req = KillRequest {
        targets: targets.to_vec(),
        tree,
        restart_services: Vec::new(),
        restart: true,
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
            send_kill_via_pipe(&helper_pipe, &req, 1500)
                .unwrap_or_else(|| restart_error("提权助手未响应，未重启".to_string()))
        }
        Err(KillStatus::UacDenied) => KillResponse {
            status: KillStatus::UacDenied,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "已取消管理员授权，未结束也未重启".to_string(),
        },
        Err(_) => restart_error("启动管理员助手失败，未重启".to_string()),
    }
}

// C3: 重启普通权限程序直接本地完成；需要提权的程序交给会话级助手读取启动信息后结束并拉起。
#[cfg(windows)]
pub fn restart_processes_smart(targets: &[KillTarget], tree: bool) -> KillResponse {
    if targets.is_empty() {
        return restart_error("未找到需要重启的目标进程".to_string());
    }
    let primary = targets[0];
    let local_spec = query_launch_spec(primary.pid, primary.created_at);
    let self_elevated = crate::security::process_is_elevated(std::process::id());
    let target_elevated = crate::security::process_is_elevated(primary.pid);
    if local_spec.is_none() || (target_elevated && !self_elevated) {
        return restart_via_helper(targets, tree);
    }
    let spec = local_spec.unwrap();
    let kill_req = KillRequest {
        targets: targets.to_vec(),
        tree,
        restart_services: Vec::new(),
        restart: false,
    };
    let kill_resp = execute_kill_privileged(&kill_req);
    if matches!(kill_resp.status, KillStatus::Killed | KillStatus::NotFound) {
        return match launch_process_locally(&spec) {
            Ok(new_pid) => KillResponse {
                status: KillStatus::Killed,
                killed_count: kill_resp.killed_count,
                protected_pids: Vec::new(),
                error_pids: Vec::new(),
                message: format!("新 PID {new_pid}"),
            },
            Err(e) => restart_error(format!("原进程已结束，但重新启动失败：{e}")),
        };
    }
    if crate::security::process_creation_time_ticks(primary.pid) == Some(primary.created_at) {
        return restart_via_helper(targets, tree);
    }
    restart_error(format!(
        "原进程已结束，但未能结束其余进程，未重新启动：{}",
        kill_resp.message
    ))
}

#[cfg(not(windows))]
pub fn restart_processes_smart(_targets: &[KillTarget], _tree: bool) -> KillResponse {
    KillResponse {
        status: KillStatus::Error,
        killed_count: 0,
        protected_pids: Vec::new(),
        error_pids: Vec::new(),
        message: "当前系统不支持".to_string(),
    }
}

#[cfg(windows)]
const LAUNCH_MAX_BYTES: u64 = 64 * 1024;

// C1: gui_sid 在 launch DACL 中只允许读或 GRGW；禁止 GENERIC_ALL / 改 ACL / 改 owner / DELETE 等危险权限。
#[cfg(windows)]
const GUI_LAUNCH_FORBIDDEN_MASK: u32 =
    0x1000_0000 | 0x0001_0000 | 0x0004_0000 | 0x0008_0000 | 0x0100_0000;

#[cfg(windows)]
fn sid_string_from_psid(psid: windows::Win32::Security::PSID) -> Option<String> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
    if psid.0.is_null() {
        return None;
    }
    unsafe {
        let mut out = windows::core::PWSTR::null();
        ConvertSidToStringSidW(psid, &mut out).ok()?;
        let text = out.to_string().ok();
        let _ = LocalFree(Some(HLOCAL(out.0.cast())));
        text
    }
}

// C1: 安全描述符校验：SE_DACL_PROTECTED 必须置位，owner 只能为 SY/BA/gui_sid（或显式允许的额外测试 owner），
// DACL 仅允许 ACCESS_ALLOWED_ACE 且 SID 仅限 SY/BA/gui_sid；SY/BA 可全权，gui_sid 只允许读或 GRGW。
#[cfg(windows)]
fn launch_security_descriptor_ok(
    sd: windows::Win32::Security::PSECURITY_DESCRIPTOR,
    gui_sid: &str,
    extra_owner_sid: Option<&str>,
) -> bool {
    use windows::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, GetAce, GetSecurityDescriptorControl,
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, PSID, SE_DACL_PROTECTED,
    };
    if sd.0.is_null() || crate::security::validate_sid_text(gui_sid).is_err() {
        return false;
    }
    unsafe {
        let mut control = 0u16;
        let mut revision = 0u32;
        if GetSecurityDescriptorControl(sd, &mut control, &mut revision).is_err()
            || (control & SE_DACL_PROTECTED.0) == 0
        {
            return false;
        }
        let mut owner = PSID::default();
        let mut owner_defaulted = windows::core::BOOL(0);
        if GetSecurityDescriptorOwner(sd, &mut owner, &mut owner_defaulted).is_err()
            || owner.0.is_null()
        {
            return false;
        }
        let Some(owner_sid) = sid_string_from_psid(owner) else {
            return false;
        };
        let owner_ok = owner_sid == "S-1-5-18"
            || owner_sid == "S-1-5-32-544"
            || owner_sid == gui_sid
            || extra_owner_sid.is_some_and(|extra| !extra.is_empty() && extra == owner_sid);
        if !owner_ok {
            return false;
        }
        let mut present = windows::core::BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = windows::core::BOOL(0);
        if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted).is_err()
            || !present.as_bool()
            || dacl.is_null()
        {
            return false;
        }
        let count = u32::from((*dacl).AceCount);
        if count == 0 {
            return false;
        }
        for idx in 0..count {
            let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
            if GetAce(dacl, idx, &mut ace_ptr).is_err() || ace_ptr.is_null() {
                return false;
            }
            let header = &*(ace_ptr as *const ACE_HEADER);
            // 0 = ACCESS_ALLOWED_ACE_TYPE；拒绝 DENY / 回调 / 对象 ACE 等其它类型，避免规则歧义。
            if header.AceType != 0 {
                return false;
            }
            let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
            let sid_ptr = PSID(std::ptr::addr_of!(ace.SidStart) as *mut core::ffi::c_void);
            let Some(sid) = sid_string_from_psid(sid_ptr) else {
                return false;
            };
            if sid == "S-1-5-18" || sid == "S-1-5-32-544" {
                continue;
            }
            if sid == gui_sid {
                if (ace.Mask & GUI_LAUNCH_FORBIDDEN_MASK) != 0 {
                    return false;
                }
                continue;
            }
            // 除 SY/BA/gui_sid 外任何其它账户的授权一律拒绝。
            return false;
        }
    }
    true
}

#[cfg(windows)]
fn launch_file_handle_security_ok(
    h: windows::Win32::Foundation::HANDLE,
    gui_sid: &str,
    extra_owner_sid: Option<&str>,
) -> bool {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = GetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut sd),
        );
        if err.0 != 0 || sd.0.is_null() {
            if !sd.0.is_null() {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
            return false;
        }
        let ok = launch_security_descriptor_ok(sd, gui_sid, extra_owner_sid);
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        ok
    }
}

// C1: 打开并核实 launch 文件本体：普通磁盘文件、非重解析点（以 OPEN_REPARSE_POINT 打开自身后核实属性）、
// 非目录、硬链接数恰为 1、大小合法；返回持有句柄供同一文件对象读取与 ACL 校验。
#[cfg(windows)]
fn open_verified_launch_handle(
    path: &std::path::Path,
) -> Option<(OwnedHandle, u64)> {
    use std::os::windows::fs::MetadataExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
        GetFileInformationByHandle, GetFileType, OPEN_EXISTING,
    };

    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file()
        || meta.is_dir()
        || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
    {
        return None;
    }
    let path_w = wide(&path.to_string_lossy());
    let h = unsafe {
        CreateFileW(
            PCWSTR(path_w.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .ok()?;
    let guard = OwnedHandle(h);
    if unsafe { GetFileType(h) } != FILE_TYPE_DISK {
        return None;
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    unsafe { GetFileInformationByHandle(h, &mut info) }.ok()?;
    if info.nNumberOfLinks != 1
        || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
        || info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0
    {
        return None;
    }
    let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
    if size == 0 || size > LAUNCH_MAX_BYTES {
        return None;
    }
    Some((guard, size))
}

#[cfg(windows)]
fn read_launch_record_from_handle(
    h: windows::Win32::Foundation::HANDLE,
    size: u64,
) -> Option<HelperLaunchRecord> {
    use windows::Win32::Storage::FileSystem::{FILE_BEGIN, ReadFile, SetFilePointer};
    if size == 0 || size > LAUNCH_MAX_BYTES {
        return None;
    }
    unsafe {
        if SetFilePointer(h, 0, None, FILE_BEGIN) == u32::MAX {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let mut offset = 0usize;
        while offset < buf.len() {
            let mut n = 0u32;
            if ReadFile(h, Some(&mut buf[offset..]), Some(&mut n), None).is_err() || n == 0 {
                return None;
            }
            offset += n as usize;
        }
        serde_json::from_slice(&buf).ok()
    }
}

#[cfg(windows)]
fn read_verified_launch_record_once(
    path: &std::path::Path,
    token_arg: &str,
    pipe_name: &str,
    parent_pid: Option<u32>,
) -> Option<HelperLaunchRecord> {
    let (fh, size) = open_verified_launch_handle(path)?;
    let record = read_launch_record_from_handle(fh.0, size)?;
    if !valid_launch_token_hex(token_arg) || record.launch_token != token_arg {
        return None;
    }
    if record.pipe_name != pipe_name || record.gui_pid == 0 || parent_pid != Some(record.gui_pid) {
        return None;
    }
    if crate::security::validate_sid_text(&record.gui_sid).is_err() {
        return None;
    }
    // 通过打开的文件句柄本身校验 DACL / owner，全程不重新按路径打开文件。
    if !launch_file_handle_security_ok(fh.0, &record.gui_sid, None) {
        return None;
    }
    Some(record)
}

#[cfg(windows)]
fn launch_process_binding_ok(
    record: &HelperLaunchRecord,
    self_pid: u32,
    gui_handle: windows::Win32::Foundation::HANDLE,
) -> bool {
    if record.helper_pid == 0
        || record.helper_pid != self_pid
        || record.gui_created_at_100ns == 0
        || process_handle_exited(gui_handle)
    {
        return false;
    }
    matches!(
        handle_process_identity(gui_handle),
        Some((pid, ct)) if pid == record.gui_pid && ct == record.gui_created_at_100ns
    )
}

// C1 / C3: 读取并校验可信 launch 记录，返回记录与全程持有的 GUI 进程句柄（句柄生命周期覆盖到助手服务结束）。
#[cfg(windows)]
fn load_validated_launch_record(
    path: &std::path::Path,
    token_arg: &str,
    pipe_name: &str,
    parent_pid: Option<u32>,
) -> Option<(HelperLaunchRecord, OwnedHandle)> {
    use windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;

    // C3: 父进程拉起 helper 后需用 ShellExecuteExW 的 PID 覆写 helper_pid；helper 最多等 3 秒、每 100ms 重读一次。
    let deadline = Instant::now() + Duration::from_secs(3);
    let record = loop {
        if let Some(rec) = read_verified_launch_record_once(path, token_arg, pipe_name, parent_pid)
            && rec.helper_pid != 0
        {
            break rec;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let rem = deadline.saturating_duration_since(now);
        std::thread::sleep(rem.min(Duration::from_millis(100)));
    };

    if record.helper_pid != std::process::id() || record.gui_created_at_100ns == 0
        || Some(record.helper_created_at_100ns) != crate::security::process_creation_time_ticks(std::process::id())
    {
        return None;
    }
    let gui_h = open_process_with_access(record.gui_pid, PROCESS_QUERY_LIMITED_INFORMATION.0).ok()?;
    if !launch_process_binding_ok(&record, std::process::id(), gui_h.0) {
        return None;
    }
    // launch 文件必须与当前仍存活的 GUI 进程 SID / 会话一致，防止跨会话或伪造记录绑定。
    if crate::security::process_session_id(record.gui_pid) != Some(record.session_id) {
        return None;
    }
    if crate::security::process_user_sid_string(record.gui_pid).as_deref()
        != Some(record.gui_sid.as_str())
    {
        return None;
    }
    if !launch_process_binding_ok(&record, std::process::id(), gui_h.0) {
        return None;
    }
    Some((record, gui_h))
}

#[cfg(windows)]
pub fn run_elevated_helper_from_args(args: &[std::ffi::OsString]) -> bool {
    if args.len() < 3 || args[0] != ELEVATED_HELPER_ARG {
        return false;
    }
    enable_debug_privilege();
    let pipe_name = args[1].to_string_lossy().into_owned();
    let parent_pid = args[2].to_string_lossy().parse::<u32>().ok();
    let mut launch_file_arg: Option<std::path::PathBuf> = None;
    let mut launch_token_arg: Option<String> = None;
    let mut i = 3;
    while i + 1 < args.len() {
        let flag = args[i].to_string_lossy();
        let val = args[i + 1].to_string_lossy().into_owned();
        match flag.as_ref() {
            "--launch-file" => launch_file_arg = Some(std::path::PathBuf::from(val)),
            "--launch-token" => launch_token_arg = Some(val),
            _ => {}
        }
        i += 2;
    }

    let Some(launch_path) = launch_file_arg else {
        // C1: 非测试构建下没有 launch 文件与一次性令牌绑定的匿名提权助手一律拒绝运行。
        #[cfg(not(test))]
        {
            return true;
        }
        #[cfg(test)]
        {
            let stop = Arc::new(AtomicBool::new(false));
            serve_helper_pipe(&pipe_name, parent_pid, stop);
            return true;
        }
    };
    let Some(token_arg) = launch_token_arg else {
        return true;
    };
    let Some((record, gui_proc)) = load_validated_launch_record(&launch_path, &token_arg, &pipe_name, parent_pid) else {
        return true;
    };
    let stop = Arc::new(AtomicBool::new(false));
    serve_helper_pipe_inner(
        &pipe_name,
        Some(record.gui_pid),
        stop,
        Some(HelperServerLaunch { record, gui_proc }),
    );
    true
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
                restart: false,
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
    // C3: denied/未确认目标即便裸 PID 已不在运行，也绝不计入 killed，仍保留在未确认列表并说明原因。
    fn c3_unconfirmed_denied_pid_never_counted_as_killed() {
        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "exit 0"])
            .spawn()
            .expect("spawn short child");
        let exited_pid = child.id();
        let _ = child.wait();

        let local = LocalKillSummary {
            total: 2,
            confirmed_killed: 1,
            already_gone: 0,
            denied_pids: vec![exited_pid],
            ..Default::default()
        };
        let fake_resp = KillResponse {
            status: KillStatus::Protected,
            killed_count: 0,
            protected_pids: vec![exited_pid],
            error_pids: Vec::new(),
            message: "权限不足".into(),
        };
        let merged = merge_privileged_response(&local, &fake_resp);
        assert_eq!(merged.killed_count, 1, "只保留本地句柄确认结束的 1 个，denied 目标不得加 killed");
        assert_eq!(merged.status, KillStatus::Partial);
        assert_eq!(merged.protected_pids, vec![exited_pid]);

        // 纯合并 + 模拟存活核对：denied PID 不在存活集也不增加 killed。
        let pure = merge_confirmed_kill_results(&local, &fake_resp);
        assert_eq!(pure.killed_count, 1);
        assert!(pure.protected_pids.contains(&exited_pid));
        let empty_snap: HashSet<u32> = HashSet::new();
        let note = unconfirmed_presence_note(&[exited_pid], Some(&empty_snap), |_, _| Some(false));
        assert!(note.contains("快照未列出 1") && note.contains("不计入已结束"), "{note}");
    }

    #[test]
    // C3: 存活快照查询失败归为 unknown，绝不误判已退出或增加 killed_count。
    fn c3_snapshot_failure_unknown_never_adds_killed() {
        assert_eq!(is_pid_still_active(1234, None), None);
        let note = unconfirmed_presence_note(&[111, 222], None, |_, _| Some(false));
        assert!(note.contains("快照查询失败") && note.contains("未知"), "{note}");

        let local = LocalKillSummary {
            total: 3,
            confirmed_killed: 0,
            already_gone: 0,
            denied_pids: vec![111, 222],
            timed_out: vec![333],
            ..Default::default()
        };
        let resp = KillResponse {
            status: KillStatus::Protected,
            killed_count: 0,
            protected_pids: vec![111, 222],
            error_pids: Vec::new(),
            message: "denied".into(),
        };
        let merged = merge_confirmed_kill_results(&local, &resp);
        assert_eq!(merged.killed_count, 0);
        assert_eq!(merged.protected_pids.len(), 2);
        assert_eq!(merged.error_pids, vec![333]);
    }

    #[test]
    // C3: 正常句柄确认结束的本地与助手数量准确累加；助手句柄确认原本不存在的目标计入 already_gone 而非 killed。
    fn c3_confirmed_kills_and_already_gone_merge_accurately() {
        let local = LocalKillSummary {
            total: 5,
            confirmed_killed: 2,
            already_gone: 0,
            denied_pids: vec![10, 11, 12],
            ..Default::default()
        };
        let resp = KillResponse {
            status: KillStatus::Killed,
            killed_count: 3,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "已确认结束 3 个进程".into(),
        };
        let merged = merge_confirmed_kill_results(&local, &resp);
        assert_eq!(merged.killed_count, 5);
        assert_eq!(merged.status, KillStatus::Killed);
        assert!(merged.protected_pids.is_empty());

        let local_all_denied = LocalKillSummary {
            total: 2,
            confirmed_killed: 0,
            already_gone: 0,
            denied_pids: vec![21, 22],
            ..Default::default()
        };
        let nf = KillResponse {
            status: KillStatus::NotFound,
            killed_count: 0,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "原本不存在".into(),
        };
        let merged_nf = merge_confirmed_kill_results(&local_all_denied, &nf);
        assert_eq!(merged_nf.killed_count, 0);
        assert_eq!(merged_nf.status, KillStatus::NotFound);
        assert!(merged_nf.message.contains("2 个原本已退出或不存在"));

        // 助手只确认杀了 1 个，另一个 denied PID 未出现在任何返回列表中：剩余 1 个必须保留为未确认。
        let partial_resp = KillResponse {
            status: KillStatus::Partial,
            killed_count: 1,
            protected_pids: Vec::new(),
            error_pids: Vec::new(),
            message: "部分结束".into(),
        };
        let merged_p = merge_confirmed_kill_results(&local_all_denied, &partial_resp);
        assert_eq!(merged_p.killed_count, 1);
        assert_eq!(merged_p.protected_pids.len(), 1, "未确认目标不得凭空丢失");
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
            restart: false,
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
            restart: false,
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
    // C1/C3: 进程树模式同样拒绝根句柄创建时间与请求不符的目标，绝不误杀复用该 PID 的新进程。
    fn tree_kill_rejects_stale_root_and_confirms_real_exit() {
        let mut child = spawn_sleeper();
        let pid = child.id();
        let real = crate::security::process_creation_time_ticks(pid).expect("creation time");
        let (stale_stats, _) = execute_tree_terminate(&[KillTarget { pid, created_at: real ^ 1 }], true);
        assert_eq!(stale_stats.confirmed_killed, 0);
        assert!(child.try_wait().unwrap().is_none(), "创建时间不符的进程树目标不得被结束");

        let (ok_stats, _) = execute_tree_terminate(&[KillTarget { pid, created_at: real }], true);
        assert!(ok_stats.confirmed_killed >= 1, "消息={}", ok_stats.into_response().message);
        assert_eq!(child.wait().unwrap().code(), Some(1));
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

    #[cfg(windows)]
    fn make_byte_pipe_pair() -> (windows::Win32::Foundation::HANDLE, windows::Win32::Foundation::HANDLE) {
        use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{INVALID_HANDLE_VALUE};
        use windows::Win32::Storage::FileSystem::{
            CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        };
        use windows::Win32::System::Pipes::{
            CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
        };
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let name = format!(r"\\.\pipe\find-stutter-frame-test-{}-{seq}", std::process::id());
        let pw = wide(&name);
        unsafe {
            let server = CreateNamedPipeW(
                PCWSTR(pw.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                None,
            );
            assert!(server != INVALID_HANDLE_VALUE && !server.is_invalid());
            let client = CreateFileW(
                PCWSTR(pw.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            ).expect("connect test pipe client");
            let mut io = OverlappedIo::new().expect("io");
            assert!(overlapped_connect(server, &mut io, 2000));
            (server, client)
        }
    }

    #[test]
    // C3: 大于管道缓冲区的多帧完整往返、byte-mode 半包拼接读取均不丢字节。
    fn frame_write_all_and_read_exact_roundtrip_large() {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        let (server, client) = make_byte_pipe_pair();
        let p1 = b"hello-frame".to_vec();
        let p2: Vec<u8> = (0..48_000u32).map(|i| (i % 251) as u8).collect();
        let p3 = b"\xe7\xac\xac\xe4\xb8\x89\xe5\xb8\xa7".to_vec();
        let w1 = p1.clone();
        let w2 = p2.clone();
        let w3 = p3.clone();
        let client_addr = client.0 as usize;
        let writer = std::thread::spawn(move || -> bool {
            let client = windows::Win32::Foundation::HANDLE(client_addr as *mut core::ffi::c_void);
            let mut io = OverlappedIo::new().expect("writer io");
            let ok = write_frame(client, &mut io, &w1, PIPE_MAX_PAYLOAD, 5000)
                && write_frame(client, &mut io, &w2, PIPE_MAX_PAYLOAD, 5000)
                && write_frame(client, &mut io, &w3, PIPE_MAX_PAYLOAD, 5000);
            unsafe { let _ = CloseHandle(client); }
            ok
        });

        let mut io = OverlappedIo::new().expect("reader io");
        assert_eq!(read_frame(server, &mut io, PIPE_MAX_PAYLOAD, 5000), Some(p1));
        assert_eq!(read_frame(server, &mut io, PIPE_MAX_PAYLOAD, 5000), Some(p2));
        assert_eq!(read_frame(server, &mut io, PIPE_MAX_PAYLOAD, 5000), Some(p3));
        assert!(writer.join().expect("writer thread"));
        unsafe { let _ = CloseHandle(server); }

        // 手工按小碎片写入，验证 overlapped_read_exact 在 byte-mode 下循环推进剩余 buf。
        let (server2, client2): (HANDLE, HANDLE) = make_byte_pipe_pair();
        let mut wio = OverlappedIo::new().unwrap();
        assert!(overlapped_write_all(client2, &mut wio, b"abcdefgh", 2000));
        let mut rio = OverlappedIo::new().unwrap();
        let mut buf = [0u8; 8];
        assert!(overlapped_read_exact(server2, &mut rio, &mut buf, 2000));
        assert_eq!(&buf, b"abcdefgh");
        unsafe { let _ = CloseHandle(client2); let _ = CloseHandle(server2); }
    }

    #[test]
    // C1 / C3: 空帧、超长帧与恶意长度前缀一律拒绝，绝不按恶意长度分配内存或写出超长内容。
    fn frame_rejects_empty_and_oversize_payload() {
        use windows::Win32::Foundation::CloseHandle;
        let (server, client) = make_byte_pipe_pair();
        let mut wio = OverlappedIo::new().unwrap();
        assert!(!write_frame(client, &mut wio, b"", 1024, 500));
        assert!(!write_frame(client, &mut wio, &vec![7u8; 1025], 1024, 500));

        // 直接向服务端写 len=0 前缀与 len=999999（超过 max=1024）前缀，read_frame 立即拒绝且不分配大内存。
        assert_eq!(overlapped_write(client, &mut wio, &0u32.to_le_bytes(), 1000), Some(4));
        let mut rio = OverlappedIo::new().unwrap();
        assert_eq!(read_frame(server, &mut rio, 1024, 1000), None);

        assert_eq!(overlapped_write(client, &mut wio, &999_999u32.to_le_bytes(), 1000), Some(4));
        let t0 = Instant::now();
        assert_eq!(read_frame(server, &mut rio, 1024, 1000), None);
        assert!(t0.elapsed() < Duration::from_millis(500), "超长前缀应立即拒绝而非等待负载");

        unsafe { let _ = CloseHandle(client); }
        // 对端关闭后完整读失败且旧 OVERLAPPED 可继续安全复用尝试。
        assert!(!overlapped_read_exact(server, &mut rio, &mut [0u8; 4], 200));
        unsafe { let _ = CloseHandle(server); }
    }

    #[test]
    // C3: 半包/仅头发送一半即断开连接时 read_frame 必须返回 None，绝不把半截数据当成功。
    fn frame_partial_payload_or_header_disconnect_returns_none() {
        use windows::Win32::Foundation::CloseHandle;
        for case in 0..2u8 {
            let (server, client) = make_byte_pipe_pair();
            let client_addr = client.0 as usize;
            let writer = std::thread::spawn(move || {
                let client = windows::Win32::Foundation::HANDLE(client_addr as *mut core::ffi::c_void);
                let mut io = OverlappedIo::new().unwrap();
                if case == 0 {
                    // 声明 200 字节，仅发送 4 字节头 + 50 字节负载后关闭管道。
                    assert_eq!(overlapped_write(client, &mut io, &200u32.to_le_bytes(), 1000), Some(4));
                    assert!(overlapped_write_all(client, &mut io, &[0x5a; 50], 1000));
                } else {
                    // 4 字节长度前缀本身只发 2 字节就断开。
                    assert_eq!(overlapped_write(client, &mut io, &123u32.to_le_bytes()[..2], 1000), Some(2));
                }
                unsafe { let _ = CloseHandle(client); }
            });
            let mut rio = OverlappedIo::new().unwrap();
            assert_eq!(read_frame(server, &mut rio, PIPE_MAX_PAYLOAD, 3000), None, "case={case}");
            writer.join().unwrap();
            unsafe { let _ = CloseHandle(server); }
        }
    }

    #[test]
    // C1: open_process_handle 与 handle_process_identity 返回真实 PID 与非零创建时间，坏 PID 返回 None。
    fn open_process_handle_and_identity_read_self() {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
        let pid = std::process::id();
        let h = open_process_handle(pid, PROCESS_QUERY_LIMITED_INFORMATION.0).expect("open self");
        let (hpid, ct) = handle_process_identity(h).expect("identity from handle");
        assert_eq!(hpid, pid);
        assert!(ct > 0);
        assert_eq!(Some(ct), crate::security::process_creation_time_ticks(pid));
        unsafe { let _ = CloseHandle(h); }
        assert!(open_process_handle(0, 0x1000).is_none());
        assert!(open_process_handle(u32::MAX, 0x1000).is_none());
    }

    #[test]
    // C3: launch 令牌握手：匹配则结束目标；错误令牌被拒绝且不杀目标；令牌恢复后无需新 UAC 仍可继续用同一助手。
    fn c3_helper_launch_token_and_session_binding() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pipe = format!(r"\\.\pipe\find-stutter-test-token-{}-{nonce}", std::process::id());
        let sid = crate::security::current_user_sid_string().expect("gui sid");
        let session_id = crate::security::current_session_id().expect("session");
        let token = random_launch_token_hex().expect("random token");
        let file_path = std::env::temp_dir().join(format!("fs-test-launch-{}-{token}.json", std::process::id()));
        let self_ct = crate::security::process_creation_time_ticks(std::process::id()).expect("self ct");
        let record = HelperLaunchRecord {
            gui_pid: std::process::id(),
            gui_sid: sid.clone(),
            helper_pid: std::process::id(),
            gui_created_at_100ns: self_ct,
            helper_created_at_100ns: self_ct,
            launch_token: token.clone(),
            session_id,
            pipe_name: pipe.clone(),
        };
        let h = create_launch_file(&file_path, &record, &sid).expect("create launch file");
        unsafe { let _ = windows::Win32::Foundation::CloseHandle(h); }
        assert!(load_validated_launch_record(&file_path, &token, &pipe, Some(std::process::id())).is_some());
        assert!(load_validated_launch_record(&file_path, "00000000000000000000000000000000", &pipe, Some(std::process::id())).is_none());
        assert!(load_validated_launch_record(&file_path, &token, &format!("{pipe}-other"), Some(std::process::id())).is_none());

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = stop.clone();
        let pipe_srv = pipe.clone();
        let cleanup = LaunchFileCleanup(Some(file_path.clone()));
        let gui_h = open_process_with_access(
            std::process::id(),
            windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION.0,
        )
        .expect("open self gui handle");
        let gui_h_raw = gui_h.0.0 as usize;
        std::mem::forget(gui_h);
        let handle = std::thread::spawn(move || {
            let gui_proc = OwnedHandle(windows::Win32::Foundation::HANDLE(gui_h_raw as *mut core::ffi::c_void));
            serve_helper_pipe_inner(
                &pipe_srv,
                Some(std::process::id()),
                stop_srv,
                Some(HelperServerLaunch { record, gui_proc }),
            );
        });
        std::thread::sleep(Duration::from_millis(200));

        {
            let mut map = helper_launches_map().lock().unwrap();
            map.insert(pipe.clone(), HelperClientLaunch { token: token.clone(), helper_pid: std::process::id(), helper_created_at: self_ct });
        }
        // 先放一个不匹配令牌的客户端请求：服务端返回 Error 且不杀子进程。
        let mut child = spawn_sleeper();
        let pid = child.id();
        let ct = crate::security::process_creation_time_ticks(pid).unwrap_or(0);
        let req = KillRequest {
            targets: vec![KillTarget { pid, created_at: ct }],
            tree: false,
            restart_services: Vec::new(),
            restart: false,
        };
        {
            let mut map = helper_launches_map().lock().unwrap();
            map.insert(pipe.clone(), HelperClientLaunch { token: "f".repeat(32), helper_pid: std::process::id(), helper_created_at: self_ct });
        }
        let bad_resp = send_kill_via_pipe(&pipe, &req, 3000).expect("token mismatch returns explicit error response");
        assert_eq!(bad_resp.status, KillStatus::Error);
        assert!(child.try_wait().unwrap().is_none(), "令牌不匹配不得结束目标");

        {
            let mut map = helper_launches_map().lock().unwrap();
            map.insert(pipe.clone(), HelperClientLaunch { token: token.clone(), helper_pid: std::process::id(), helper_created_at: self_ct });
        }
        let ok_resp = send_kill_via_pipe(&pipe, &req, 3000).expect("valid token response");
        assert_eq!(ok_resp.status, KillStatus::Killed, "{}", ok_resp.message);
        assert_eq!(ok_resp.killed_count, 1);
        let _ = child.wait();

        helper_launches_map().lock().unwrap().remove(&pipe);
        stop.store(true, Ordering::SeqCst);
        let _ = wake_pipe_for_shutdown(&pipe);
        handle.join().expect("server thread join");
        assert!(file_path.exists());
        drop(cleanup);
        assert!(!file_path.exists());
    }

    #[test]
    // C1: launch 文件安全规则：句柄 ACL/owner/SE_DACL_PROTECTED/硬链接数/重解析点校验与非提权可测核心规则。
    fn c1_launch_file_security_and_acl_rules() {
        use windows::Win32::Foundation::{CloseHandle, HLOCAL, LocalFree};
        use windows::Win32::Security::{
            PSECURITY_DESCRIPTOR,
        };
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW,
        };

        let sid = crate::security::current_user_sid_string().expect("self sid");
        let self_pid = std::process::id();
        let self_ct = crate::security::process_creation_time_ticks(self_pid).expect("self ct");
        let session_id = crate::security::current_session_id().expect("session");
        let token = random_launch_token_hex().expect("token");
        let pipe = format!(r"\\.\pipe\find-stutter-test-launch-acl-{self_pid}");
        let file_path = std::env::temp_dir().join(format!("fs-test-launch-acl-{}-{token}.json", self_pid));
        let link_path = std::env::temp_dir().join(format!("fs-test-launch-link-{}-{token}.json", self_pid));
        let plain_path = std::env::temp_dir().join(format!("fs-test-launch-plain-{}-{token}.json", self_pid));

        let record = HelperLaunchRecord {
            gui_pid: self_pid,
            gui_sid: sid.clone(),
            helper_pid: self_pid,
            gui_created_at_100ns: self_ct,
            helper_created_at_100ns: self_ct,
            launch_token: token.clone(),
            session_id,
            pipe_name: pipe.clone(),
        };
        let h = create_launch_file(&file_path, &record, &sid).expect("create launch file");
        unsafe { let _ = CloseHandle(h); }

        // 正向：普通用户创建的文件 owner 通常是 gui_sid 自身（或 BA），应通过校验。
        assert!(load_validated_launch_record(&file_path, &token, &pipe, Some(self_pid)).is_some());
        {
            let (fh, _) = open_verified_launch_handle(&file_path).expect("verified handle");
            assert!(launch_file_handle_security_ok(fh.0, &sid, None));
            assert!(launch_file_handle_security_ok(fh.0, &sid, Some("S-1-5-19")));
        }

        // 硬链接数 > 1 必须拒绝（含 load_validated_launch_record 整体拒绝）。
        std::fs::hard_link(&file_path, &link_path).expect("create hard link");
        assert!(open_verified_launch_handle(&file_path).is_none(), "硬链接数 2 必须拒绝");
        assert!(load_validated_launch_record(&file_path, &token, &pipe, Some(self_pid)).is_none());
        std::fs::remove_file(&link_path).expect("remove hard link");
        assert!(open_verified_launch_handle(&file_path).is_some(), "移除多余硬链接后恢复可校验");

        // 普通继承 ACL 文件没有 SE_DACL_PROTECTED 且含其它账户 ACE，必须拒绝。
        std::fs::write(&plain_path, b"{}").expect("write plain file");
        if let Some((fh, _)) = open_verified_launch_handle(&plain_path) {
            assert!(!launch_file_handle_security_ok(fh.0, &sid, None), "未保护 DACL 必须拒绝");
        }

        // 直接对内存安全描述符验证 DACL / owner / mask 规则。
        let check_sddl = |sddl: &str, extra_owner: Option<&str>, change_owner_to: Option<&str>| -> bool {
            let w = wide(&change_owner_to.map_or_else(|| sddl.to_owned(), |owner| sddl.replacen("O:BA", &format!("O:{owner}"), 1)));
            unsafe {
                let mut sd = PSECURITY_DESCRIPTOR::default();
                assert!(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    windows::core::PCWSTR(w.as_ptr()),
                    1,
                    &mut sd,
                    None,
                )
                .is_ok());
                let ok = launch_security_descriptor_ok(sd, &sid, extra_owner);
                let _ = LocalFree(Some(HLOCAL(sd.0)));
                ok
            }
        };
        assert!(check_sddl(&format!("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"), None, None));
        assert!(check_sddl(&format!("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;{sid})"), None, None), "gui_sid 只读 GR 应允许");
        assert!(!check_sddl(&format!("O:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"), None, None), "缺少 SE_DACL_PROTECTED 应拒绝");
        assert!(!check_sddl(&format!("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})(A;;GW;;;WD)"), None, None), "其它账户写权限应拒绝");
        assert!(!check_sddl(&format!("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})"), None, None), "gui_sid GA 完全控制应拒绝");
        let base_sddl = format!("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})");
        assert!(!check_sddl(&base_sddl, None, Some("S-1-5-19")), "非授权 owner 应拒绝");
        assert!(check_sddl(&base_sddl, Some("S-1-5-19"), Some("S-1-5-19")), "显式额外允许 owner 可测通过");

        // 纯绑定规则：helper_pid 与 gui_created_at_100ns 任一不符即拒绝。
        let self_h = open_process_with_access(
            self_pid,
            windows::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION.0,
        )
        .expect("open self");
        assert!(launch_process_binding_ok(&record, self_pid, self_h.0));
        let mut wrong_helper = record.clone();
        wrong_helper.helper_pid = self_pid.wrapping_add(1);
        assert!(!launch_process_binding_ok(&wrong_helper, self_pid, self_h.0));
        let mut zero_helper = record.clone();
        zero_helper.helper_pid = 0;
        assert!(!launch_process_binding_ok(&zero_helper, self_pid, self_h.0));
        let mut wrong_ct = record.clone();
        wrong_ct.gui_created_at_100ns = self_ct ^ 1;
        assert!(!launch_process_binding_ok(&wrong_ct, self_pid, self_h.0));
        let mut zero_ct = record.clone();
        zero_ct.gui_created_at_100ns = 0;
        assert!(!launch_process_binding_ok(&zero_ct, self_pid, self_h.0));
        unsafe { let _ = CloseHandle(self_h.0); }

        let _ = std::fs::remove_file(&file_path);
        let _ = std::fs::remove_file(&link_path);
        let _ = std::fs::remove_file(&plain_path);
    }

    #[test]
    // C3: helper_pid 初始为 0 占位时，helper 轮询重读直到父进程补写完成并验证真实身份；超时或 PID 不符则拒绝。
    fn c3_launch_helper_pid_poll_and_binding_checks() {
        let sid = crate::security::current_user_sid_string().expect("self sid");
        let self_pid = std::process::id();
        let self_ct = crate::security::process_creation_time_ticks(self_pid).expect("self ct");
        let session_id = crate::security::current_session_id().expect("session");
        let token = random_launch_token_hex().expect("token");
        let pipe = format!(r"\\.\pipe\find-stutter-test-launch-poll-{self_pid}");
        let file_path = std::env::temp_dir().join(format!("fs-test-launch-poll-{}-{token}.json", self_pid));

        let record = HelperLaunchRecord {
            gui_pid: self_pid,
            gui_sid: sid.clone(),
            helper_pid: 0,
            gui_created_at_100ns: self_ct,
            helper_created_at_100ns: 0,
            launch_token: token.clone(),
            session_id,
            pipe_name: pipe.clone(),
        };
        let h = create_launch_file(&file_path, &record, &sid).expect("create launch file");
        let h_raw = h.0 as usize;
        let record_for_writer = record.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(350));
            let handle = windows::Win32::Foundation::HANDLE(h_raw as *mut core::ffi::c_void);
            let mut updated = record_for_writer.clone();
            updated.helper_pid = self_pid;
            updated.helper_created_at_100ns = self_ct;
            let ok = write_launch_record_to_handle(handle, &updated);
            unsafe { let _ = windows::Win32::Foundation::CloseHandle(handle); }
            ok
        });

        let t0 = Instant::now();
        let loaded = load_validated_launch_record(&file_path, &token, &pipe, Some(self_pid));
        let elapsed = t0.elapsed();
        assert!(writer.join().expect("writer join"), "后台补写 helper_pid 应成功");
        let (loaded_rec, _gui_proc) = loaded.expect("helper_pid 补写后应校验通过");
        assert_eq!(loaded_rec.helper_pid, self_pid);
        assert!(elapsed >= Duration::from_millis(250) && elapsed < Duration::from_secs(3), "应在补写后轮询命中，实际耗时 {elapsed:?}");
        let _ = std::fs::remove_file(&file_path);

        // 非 0 但与本进程 PID 不符立即拒绝，绝不接受其它 helper 的 launch。
        let token2 = random_launch_token_hex().expect("token2");
        let file2 = std::env::temp_dir().join(format!("fs-test-launch-mismatch-{}-{token2}.json", self_pid));
        let mut rec2 = record.clone();
        rec2.helper_pid = self_pid.wrapping_add(1);
        rec2.launch_token = token2.clone();
        let h2 = create_launch_file(&file2, &rec2, &sid).expect("create mismatch launch");
        unsafe { let _ = windows::Win32::Foundation::CloseHandle(h2); }
        assert!(load_validated_launch_record(&file2, &token2, &pipe, Some(self_pid)).is_none());
        let _ = std::fs::remove_file(&file2);
    }

    #[test]
    // C3: 重启普通进程会按原路径、命令行参数与工作目录拉起新进程，并返回新 PID
    fn c3_restart_local_process_keeps_args_cwd_and_reports_new_pid() {
        let cwd = std::env::temp_dir();
        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .current_dir(&cwd)
            .spawn()
            .expect("spawn sleeper");
        let pid = child.id();
        let created = crate::security::process_creation_time_ticks(pid).expect("created");
        let spec = query_launch_spec(pid, created).expect("launch spec");
        assert!(spec.exe_path.to_ascii_lowercase().contains("powershell"));
        assert!(spec.command_line.to_ascii_lowercase().contains("start-sleep"));
        let c = spec.cwd.as_deref().expect("cwd should be readable");
        assert!(
            c.trim_end_matches('\\').eq_ignore_ascii_case(cwd.to_string_lossy().trim_end_matches('\\')),
            "cwd {c} != {:?}",
            cwd
        );

        let resp = restart_processes_smart(&[KillTarget { pid, created_at: created }], false);
        assert_eq!(resp.status, KillStatus::Killed, "resp: {}", resp.message);
        let new_pid = resp
            .message
            .rsplit(' ')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .expect("new pid in message");
        assert_ne!(new_pid, pid);
        let new_created = crate::security::process_creation_time_ticks(new_pid).expect("new process alive");
        let _ = child.wait();
        assert!(terminate_single_pid(KillTarget { pid: new_pid, created_at: new_created }, 2000).is_ok());
    }

    #[test]
    // C3: 提权重启路径先从存活目标读取启动信息再结束并拉起；读不到启动信息时不得结束或启动
    fn c3_restart_privileged_reads_live_spec_and_refuses_invalid_target() {
        let mut child = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"])
            .spawn()
            .expect("spawn sleeper");
        let pid = child.id();
        let created = crate::security::process_creation_time_ticks(pid).expect("created");
        let req = KillRequest {
            targets: vec![KillTarget { pid, created_at: created }],
            tree: false,
            restart_services: Vec::new(),
            restart: true,
        };
        let resp = execute_restart_privileged(&req);
        assert_eq!(resp.status, KillStatus::Killed, "resp: {}", resp.message);
        let new_pid = resp
            .message
            .rsplit(' ')
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .expect("new pid in message");
        let new_created = crate::security::process_creation_time_ticks(new_pid).expect("new process alive");
        let _ = child.wait();
        assert!(terminate_single_pid(KillTarget { pid: new_pid, created_at: new_created }, 2000).is_ok());

        let bad = execute_restart_privileged(&KillRequest {
            targets: vec![KillTarget { pid: u32::MAX, created_at: 1 }],
            tree: false,
            restart_services: Vec::new(),
            restart: true,
        });
        assert_eq!(bad.status, KillStatus::Error);
        assert!(bad.message.contains("未结束也未重启"), "{}", bad.message);
    }
}
