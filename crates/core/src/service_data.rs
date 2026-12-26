// 界面 → 服务的数据写入管道：界面只读受保护数据库，使用记录/偏好等写入经此受校验通道由服务落库。
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DataRequest {
    AppendUsage {
        events: Vec<crate::win32::UsageContextSnapshot>,
        #[serde(default)]
        retention_days: u32,
    },
    ClearUsage,
    PurgeUsage {
        retention_days: u32,
    },
    SetProbePrefs {
        enabled: bool,
        ac_only: bool,
    },
    InspectLive {
        event_id: i64,
        #[serde(default)]
        instance_id: Option<i64>,
    },
    InspectManual {
        pid: u32,
        handles: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DataResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub snapshot_id: Option<i64>,
}

pub fn pipe_name(db_path: &Path) -> String {
    format!(
        r"\\.\pipe\FindStutterDataV1-{:016x}",
        crate::live_shm::db_path_hash(db_path)
    )
}

#[derive(Debug, Clone)]
struct ClientAuth {
    pid: u32,
    sid: String,
    session: Option<u32>,
    elevated: bool,
}

const MAX_USAGE_EVENTS: usize = 64;
const MAX_RETENTION_DAYS: u32 = 3650;
const MAX_VISIBLE_WINDOWS: usize = 512;
const MAX_TEXT_CHARS: usize = 1024;
const MAX_CLOSED_PIDS: usize = 512;

fn validate_text(value: &Option<String>, field: &str) -> anyhow::Result<()> {
    if let Some(text) = value {
        anyhow::ensure!(
            text.chars().count() <= MAX_TEXT_CHARS,
            "{field} 超过最大长度 {MAX_TEXT_CHARS}"
        );
    }
    Ok(())
}

// 每条命令独立校验请求形状与边界，不把客户端 EXE 哈希当成操作权限。
fn validate_request(req: &DataRequest) -> anyhow::Result<()> {
    match req {
        DataRequest::AppendUsage { events, retention_days } => {
            anyhow::ensure!(events.len() <= MAX_USAGE_EVENTS, "单次使用记录条数超过上限");
            anyhow::ensure!(
                *retention_days <= MAX_RETENTION_DAYS,
                "保留期限超过上限 {MAX_RETENTION_DAYS} 天"
            );
            for event in events {
                anyhow::ensure!(
                    event.visible.len() <= MAX_VISIBLE_WINDOWS,
                    "可见窗口数量超过上限"
                );
                anyhow::ensure!(
                    event.closed_pids.len() <= MAX_CLOSED_PIDS,
                    "关闭进程数量超过上限"
                );
                validate_text(&event.fg_exe, "fg_exe")?;
                validate_text(&event.fg_title, "fg_title")?;
                anyhow::ensure!(
                    event.interaction_state.chars().count() <= 64,
                    "interaction_state 过长"
                );
                for row in &event.visible {
                    validate_text(&Some(row.title.clone()), "visible.title")?;
                }
            }
        }
        DataRequest::PurgeUsage { retention_days } => {
            anyhow::ensure!(
                *retention_days <= MAX_RETENTION_DAYS,
                "保留期限超过上限 {MAX_RETENTION_DAYS} 天"
            );
        }
        DataRequest::ClearUsage | DataRequest::SetProbePrefs { .. } => {}
        DataRequest::InspectLive { event_id, .. } => {
            anyhow::ensure!(*event_id > 0, "异常记录 ID 无效");
        }
        DataRequest::InspectManual { pid, .. } => {
            anyhow::ensure!(*pid > 0, "PID 无效");
        }
    }
    Ok(())
}

// 普通权限调用者只能诊断同用户、同会话的进程；管理员/提权调用者才允许全系统深查。
fn authorize_target_pid(auth: &ClientAuth, pid: u32) -> anyhow::Result<()> {
    anyhow::ensure!(pid > 0, "PID 无效");
    if auth.elevated {
        return Ok(());
    }
    let Some(target_sid) = crate::security::process_user_sid_string(pid) else {
        anyhow::bail!("无法确认目标进程身份，拒绝诊断");
    };
    anyhow::ensure!(
        target_sid == auth.sid,
        "调用者进程 {} 无权诊断其他用户的进程（需要管理员权限）",
        auth.pid
    );
    anyhow::ensure!(
        crate::security::process_session_id(pid) == auth.session,
        "无权诊断其他登录会话的进程（需要管理员权限）"
    );
    Ok(())
}

struct CommandLimiter {
    last: std::collections::HashMap<&'static str, std::time::Instant>,
}

impl CommandLimiter {
    fn new() -> Self {
        Self { last: std::collections::HashMap::new() }
    }

    fn allow(&mut self, class: &'static str, min_gap_ms: u64) -> bool {
        let now = std::time::Instant::now();
        match self.last.get(class) {
            Some(prev) if now.duration_since(*prev).as_millis() < u128::from(min_gap_ms) => false,
            _ => {
                self.last.insert(class, now);
                true
            }
        }
    }
}

fn command_class(req: &DataRequest) -> (&'static str, u64) {
    match req {
        DataRequest::AppendUsage { .. } => ("append_usage", 100),
        DataRequest::ClearUsage => ("clear_usage", 500),
        DataRequest::PurgeUsage { .. } => ("purge_usage", 200),
        DataRequest::SetProbePrefs { .. } => ("probe_prefs", 100),
        DataRequest::InspectLive { .. } => ("inspect_live", 1500),
        DataRequest::InspectManual { .. } => ("inspect_manual", 1500),
    }
}

fn handle_request(db_path: &str, req: DataRequest, auth: &ClientAuth) -> DataResponse {
    match handle_inner(db_path, req, auth) {
        Ok((message, snapshot_id)) => DataResponse { ok: true, message, snapshot_id },
        Err(e) => DataResponse {
            ok: false,
            message: e.to_string(),
            snapshot_id: None,
        },
    }
}

fn open_conn(db_path: &str) -> anyhow::Result<rusqlite::Connection> {
    let conn = rusqlite::Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    crate::resource_store::ensure_schema(&conn)?;
    Ok(conn)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn purge_before(conn: &rusqlite::Connection, before_ms: i64) -> anyhow::Result<usize> {
    let n = conn.execute(
        "DELETE FROM usage_context_events WHERE ts_ms < ?1",
        [before_ms],
    )?;
    Ok(n)
}

fn flag(value: &serde_json::Value, key: &str) -> bool {
    value.get(key).and_then(|item| item.as_bool()).unwrap_or(false)
}

fn snapshot_failure(snap: &crate::win32::DeepSnapshot) -> Option<String> {
    let memory_ok = snap.memory.error.is_none();
    let handles_ok = snap.handles.as_ref().is_some_and(|row| row.error.is_none() && !row.types.is_empty());
    let gui_ok = snap.gui.error.is_none();
    let threads_ok = !snap.hot_threads.is_empty();
    if memory_ok || handles_ok || gui_ok || threads_ok {
        return None;
    }
    snap.memory
        .error
        .clone()
        .or_else(|| snap.handles.as_ref().and_then(|row| row.error.clone()))
        .or_else(|| snap.gui.error.clone())
        .or_else(|| Some("empty".into()))
}

fn pick_subject_actor(actors: &[serde_json::Value], instance: Option<i64>) -> anyhow::Result<serde_json::Value> {
    if let Some(id) = instance {
        let actor = actors
            .iter()
            .find(|actor| actor.pointer("/identity/instance_id").and_then(|item| item.as_i64()) == Some(id))
            .ok_or_else(|| anyhow::anyhow!("没有找到选中的进程。"))?;
        anyhow::ensure!(flag(actor, "subject"), "现场深查只采样这次异常的主体进程。");
        return Ok(actor.clone());
    }
    let mut subjects = actors.iter().filter(|actor| flag(actor, "subject"));
    let Some(first) = subjects.next() else {
        anyhow::bail!("这次异常没有记下主体进程，无法现场深查。");
    };
    anyhow::ensure!(subjects.next().is_none(), "这次异常有多个主体。点下面某一行后再现场深查。");
    Ok(first.clone())
}

fn inspect_live_in_db(
    conn: &rusqlite::Connection,
    event_id: i64,
    instance: Option<i64>,
    auth: &ClientAuth,
) -> anyhow::Result<i64> {
    let detail = crate::resource_store::event_detail_json(conn, event_id)?;
    let actors = detail
        .get("actors")
        .and_then(|item| item.as_array())
        .cloned()
        .unwrap_or_default();
    let actor = pick_subject_actor(&actors, instance)?;
    anyhow::ensure!(!flag(&actor, "exited"), "主体进程已经退出，无法补采深层快照。");
    let pid = actor
        .pointer("/identity/pid")
        .and_then(|item| item.as_i64())
        .unwrap_or(0);
    anyhow::ensure!(pid > 0 && pid <= u32::MAX as i64, "主体进程没有记下 PID，无法现场深查。");
    let pid = pid as u32;
    authorize_target_pid(auth, pid)?;
    // 校验 PID 仍是同一次进程实例，防止 PID 复用后采到别的进程
    let current_created = crate::security::process_creation_time_ticks(pid)
        .ok_or_else(|| anyhow::anyhow!("主体进程已经退出，无法补采深层快照。"))?;
    if let Some(created) = actor
        .pointer("/identity/created_at_100ns")
        .and_then(|item| item.as_i64())
        .filter(|value| *value >= 0)
    {
        anyhow::ensure!(
            current_created == created as u64,
            "主体进程已变化（PID 被复用），未写入深层快照。"
        );
    }
    if let Some(recorded) = actor
        .pointer("/identity/exe_path")
        .and_then(|item| item.as_str())
        .filter(|text| !text.is_empty())
        && let Some(current) = crate::security::process_exe_path(pid)
    {
        anyhow::ensure!(
            crate::security::paths_eq_ci(&current, Path::new(recorded)),
            "主体进程可执行文件已变化，未写入深层快照。"
        );
    }
    let snap = crate::win32::collect_deep_snapshot(pid, true);
    if let Some(err) = snapshot_failure(&snap) {
        anyhow::bail!("现场深查没有采到可用数据：{err}");
    }
    let instance_id = actor.pointer("/identity/instance_id").and_then(|item| item.as_i64());
    let created = actor
        .pointer("/identity/created_at_100ns")
        .and_then(|item| item.as_i64())
        .filter(|value| *value >= 0);
    let generation = actor
        .pointer("/identity/generation")
        .and_then(|item| item.as_i64())
        .filter(|value| *value >= 0);
    let write = crate::resource_store::DeepSnapshotWrite {
        track_key: None,
        event_id: Some(event_id),
        instance_id,
        pid,
        created_at: created.map(|value| value as u64),
        generation: generation.map(|value| value as u32),
        ts_ms: now_ms(),
        phase: "inspect".into(),
        mem_breakdown_json: snap.memory.to_json_string(),
        handle_types_json: snap.handles.as_ref().map(|row| row.to_json_string()),
        gui_objects_json: snap.gui.to_json_string(),
        hot_threads_json: crate::win32::hot_threads_json_string(&snap.hot_threads),
    };
    match crate::resource_store::apply_deep_snapshot(conn, &write)? {
        crate::resource_store::DeepApply::Stored(id) => Ok(id),
        crate::resource_store::DeepApply::WaitingForEvent => {
            anyhow::bail!("异常记录还没落库，深层快照没有写入。")
        }
    }
}

fn save_manual_snapshot(
    conn: &rusqlite::Connection,
    pid: u32,
    include_handles: bool,
    auth: &ClientAuth,
) -> anyhow::Result<i64> {
    anyhow::ensure!(pid > 0, "PID 无效");
    authorize_target_pid(auth, pid)?;
    let snap = crate::win32::collect_deep_snapshot(pid, include_handles);
    let write = crate::resource_store::DeepSnapshotWrite {
        track_key: None,
        event_id: None,
        instance_id: None,
        pid,
        created_at: None,
        generation: None,
        ts_ms: now_ms(),
        phase: "manual".into(),
        mem_breakdown_json: snap.memory.to_json_string(),
        handle_types_json: snap.handles.as_ref().map(|row| row.to_json_string()),
        gui_objects_json: snap.gui.to_json_string(),
        hot_threads_json: crate::win32::hot_threads_json_string(&snap.hot_threads),
    };
    match crate::resource_store::apply_deep_snapshot(conn, &write)? {
        crate::resource_store::DeepApply::Stored(id) => Ok(id),
        crate::resource_store::DeepApply::WaitingForEvent => {
            anyhow::bail!("manual snapshot was not stored")
        }
    }
}

fn handle_inner(db_path: &str, req: DataRequest, auth: &ClientAuth) -> anyhow::Result<(String, Option<i64>)> {
    validate_request(&req)?;
    match req {
        DataRequest::AppendUsage {
            events,
            retention_days,
        } => {
            let mut conn = open_conn(db_path)?;
            let tx = conn.transaction()?;
            for item in &events {
                crate::resource_store::insert_usage_context(&tx, item)?;
            }
            tx.commit()?;
            if retention_days > 0 {
                let cutoff = now_ms() - i64::from(retention_days) * 86_400_000;
                let _ = purge_before(&conn, cutoff);
            }
            Ok((format!("已写入 {} 条使用记录", events.len()), None))
        }
        DataRequest::ClearUsage => {
            let conn = open_conn(db_path)?;
            let n = conn.execute("DELETE FROM usage_context_events", [])?;
            Ok((format!("已清除 {} 条使用记录", n), None))
        }
        DataRequest::PurgeUsage { retention_days } => {
            if retention_days == 0 {
                return Ok(("未设置保留期限".to_string(), None));
            }
            let conn = open_conn(db_path)?;
            let cutoff = now_ms() - i64::from(retention_days) * 86_400_000;
            let n = purge_before(&conn, cutoff)?;
            Ok((format!("已清理 {} 条过期使用记录", n), None))
        }
        DataRequest::SetProbePrefs { enabled, ac_only } => {
            let prefs = crate::power::ProbePrefs { enabled, ac_only };
            crate::power::write_persisted_probe_prefs(Path::new(db_path), &prefs)?;
            Ok(("已保存探针偏好".to_string(), None))
        }
        DataRequest::InspectLive { event_id, instance_id } => {
            let conn = open_conn(db_path)?;
            let id = inspect_live_in_db(&conn, event_id, instance_id, auth)?;
            Ok(("已补采现场深层快照".to_string(), Some(id)))
        }
        DataRequest::InspectManual { pid, handles } => {
            let conn = open_conn(db_path)?;
            let id = save_manual_snapshot(&conn, pid, handles, auth)?;
            Ok(("已保存手动深层快照".to_string(), Some(id)))
        }
    }
}

#[cfg(windows)]
pub fn serve_data_pipe(db_path: &str, stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use crate::process_control::{
        PIPE_CONNECT_POLL_MS, PIPE_IO_TIMEOUT_MS, PIPE_MAX_PAYLOAD, OverlappedIo,
        overlapped_connect, overlapped_read, overlapped_write, wide,
    };
    use std::sync::atomic::Ordering;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, INVALID_HANDLE_VALUE, LocalFree, HLOCAL,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let Ok(own_hash) = std::env::current_exe()
        .and_then(|p| crate::security::sha256_file(&p).map_err(std::io::Error::other))
    else {
        log::warn!("data pipe: cannot hash service exe");
        return;
    };
    let pipe_w = wide(&pipe_name(Path::new(db_path)));
    let Some(mut io) = OverlappedIo::new() else {
        return;
    };
    let mut limiter = CommandLimiter::new();

    while !stop.load(Ordering::Relaxed) {
        let Some(interactive_sid) = crate::security::interactive_user_sid_string() else {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(PIPE_CONNECT_POLL_MS)));
            continue;
        };
        // 数据归属隔离：只服务已登记的授权用户；首次登录时自动登记该交互用户并收紧 ACL。
        let db_path_obj = Path::new(db_path);
        let owner_sid = match crate::security::read_service_owner_sid(db_path_obj) {
            Ok(Some(owner)) => owner,
            Ok(None) => {
                if let Err(e) = crate::security::ensure_service_owner(db_path_obj, &interactive_sid) {
                    log::warn!("data pipe: claim owner failed: {e}");
                    std::thread::sleep(std::time::Duration::from_millis(u64::from(PIPE_CONNECT_POLL_MS)));
                    continue;
                }
                interactive_sid.clone()
            }
            Err(e) => {
                log::warn!("data pipe: read owner failed: {e}");
                std::thread::sleep(std::time::Duration::from_millis(u64::from(PIPE_CONNECT_POLL_MS)));
                continue;
            }
        };
        if owner_sid != interactive_sid {
            // 其他账户登录时不得打开数据管道（等待授权用户会话重新成为交互用户）
            std::thread::sleep(std::time::Duration::from_millis(u64::from(PIPE_CONNECT_POLL_MS)));
            continue;
        }
        let sid = interactive_sid;
        let sddl = wide(&format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"
        ));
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
        if sd_ok && !sd.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
        }
        if pipe == INVALID_HANDLE_VALUE || pipe.is_invalid() {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(PIPE_CONNECT_POLL_MS)));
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

        let mut client_pid = 0u32;
        let client_ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) }.is_ok()
            && client_pid != 0
            && crate::security::process_user_sid_string(client_pid).as_deref() == Some(sid.as_str())
            && crate::security::process_session_id(client_pid)
                == crate::security::interactive_session_id()
            && crate::security::process_exe_path(client_pid)
                .and_then(|p| crate::security::sha256_file(&p).ok())
                .is_some_and(|h| h == own_hash);
        if !client_ok {
            log::warn!("data pipe: rejected client pid={client_pid}");
            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
            continue;
        }

        let mut buf = vec![0u8; PIPE_MAX_PAYLOAD];
        if let Some(n) = overlapped_read(pipe, &mut io, &mut buf, PIPE_IO_TIMEOUT_MS)
            && n > 0
        {
            let slice = &buf[..(n as usize).min(PIPE_MAX_PAYLOAD)];
            let resp = match serde_json::from_slice::<DataRequest>(slice) {
                Ok(req) => {
                    let (class, min_gap) = command_class(&req);
                    if !limiter.allow(class, min_gap) {
                        DataResponse {
                            ok: false,
                            message: "请求过于频繁，请稍后再试".into(),
                            snapshot_id: None,
                        }
                    } else if let Err(e) = validate_request(&req) {
                        DataResponse { ok: false, message: e.to_string(), snapshot_id: None }
                    } else {
                        let auth = ClientAuth {
                            pid: client_pid,
                            sid: sid.clone(),
                            session: crate::security::process_session_id(client_pid),
                            elevated: crate::security::process_is_elevated(client_pid),
                        };
                        handle_request(db_path, req, &auth)
                    }
                }
                Err(e) => DataResponse {
                    ok: false,
                    message: format!("请求格式无效: {e}"),
                    snapshot_id: None,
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
}

#[cfg(not(windows))]
pub fn serve_data_pipe(_db_path: &str, _stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {}

#[cfg(windows)]
fn verify_data_server(handle: windows::Win32::Foundation::HANDLE) -> bool {
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) }.is_err() || pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }
    let Some(server_exe) = crate::security::process_exe_path(pid) else {
        return false;
    };
    let Ok(own_exe) = std::env::current_exe() else {
        return false;
    };
    let same_service_copy = crate::security::paths_eq_ci(
        &server_exe,
        &crate::elevate::service_copy_path(),
    ) || crate::security::paths_eq_ci(&server_exe, &own_exe);
    if !same_service_copy || !crate::security::process_is_elevated(pid) {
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
pub fn send_data_request(db_path: &Path, req: &DataRequest, wait_ms: u32) -> Option<DataResponse> {
    use crate::process_control::{
        PIPE_IO_TIMEOUT_MS, PIPE_MAX_PAYLOAD, OverlappedIo, overlapped_read, overlapped_write, wide,
    };
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE,
        OPEN_EXISTING,
    };
    use windows::Win32::System::Pipes::WaitNamedPipeW;

    let pipe_w = wide(&pipe_name(db_path));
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
    if !verify_data_server(handle) {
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
    let read = overlapped_read(handle, &mut io, &mut buf, 30_000);
    unsafe {
        let _ = CloseHandle(handle);
    }
    let n = read?;
    if n == 0 {
        return None;
    }
    serde_json::from_slice::<DataResponse>(&buf[..(n as usize).min(PIPE_MAX_PAYLOAD)]).ok()
}

#[cfg(not(windows))]
pub fn send_data_request(_db_path: &Path, _req: &DataRequest, _wait_ms: u32) -> Option<DataResponse> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win32::{UsageContextSnapshot, VisiblePid};

    fn event() -> UsageContextSnapshot {
        UsageContextSnapshot {
            ts_ms: 1,
            fg_pid: None,
            fg_exe: None,
            fg_title: None,
            fg_minimized: false,
            user_idle_ms: 0,
            interaction_state: "active".into(),
            visible: Vec::new(),
            closed_pids: Vec::new(),
        }
    }

    #[test]
    fn validate_request_enforces_limits_and_ids() {
        assert!(validate_request(&DataRequest::ClearUsage).is_ok());
        assert!(validate_request(&DataRequest::SetProbePrefs { enabled: true, ac_only: true }).is_ok());
        assert!(validate_request(&DataRequest::AppendUsage { events: vec![event(); MAX_USAGE_EVENTS], retention_days: MAX_RETENTION_DAYS }).is_ok());
        assert!(validate_request(&DataRequest::AppendUsage { events: vec![event(); MAX_USAGE_EVENTS + 1], retention_days: 1 }).is_err());
        assert!(validate_request(&DataRequest::AppendUsage { events: vec![event()], retention_days: MAX_RETENTION_DAYS + 1 }).is_err());
        assert!(validate_request(&DataRequest::PurgeUsage { retention_days: MAX_RETENTION_DAYS + 1 }).is_err());
        assert!(validate_request(&DataRequest::InspectLive { event_id: 0, instance_id: None }).is_err());
        assert!(validate_request(&DataRequest::InspectLive { event_id: 1, instance_id: None }).is_ok());
        assert!(validate_request(&DataRequest::InspectManual { pid: 0, handles: false }).is_err());
        assert!(validate_request(&DataRequest::InspectManual { pid: 1, handles: false }).is_ok());

        let mut too_many_visible = event();
        too_many_visible.visible = vec![VisiblePid { pid: 1, minimized: false, title: "a".into() }; MAX_VISIBLE_WINDOWS + 1];
        assert!(validate_request(&DataRequest::AppendUsage { events: vec![too_many_visible], retention_days: 1 }).is_err());

        let mut too_many_closed = event();
        too_many_closed.closed_pids = vec![1; MAX_CLOSED_PIDS + 1];
        assert!(validate_request(&DataRequest::AppendUsage { events: vec![too_many_closed], retention_days: 1 }).is_err());

        let mut long_title = event();
        long_title.fg_title = Some("x".repeat(MAX_TEXT_CHARS + 1));
        assert!(validate_request(&DataRequest::AppendUsage { events: vec![long_title], retention_days: 1 }).is_err());
    }

    #[test]
    fn command_limiter_rate_limits_per_command_class() {
        let mut limiter = CommandLimiter::new();
        assert!(limiter.allow("inspect_live", 40));
        assert!(!limiter.allow("inspect_live", 40));
        assert!(limiter.allow("clear_usage", 40), "不同命令类别独立限频");
        std::thread::sleep(std::time::Duration::from_millis(60));
        assert!(limiter.allow("inspect_live", 40));
    }

    #[cfg(windows)]
    #[test]
    fn authorize_target_pid_binds_non_elevated_callers_to_self() {
        let pid = std::process::id();
        let sid = crate::security::current_user_sid_string().expect("current sid");
        let session = crate::security::process_session_id(pid);
        let auth = ClientAuth { pid, sid: sid.clone(), session, elevated: false };
        assert!(authorize_target_pid(&auth, pid).is_ok());

        let other_sid = if sid == "S-1-5-18" { "S-1-5-21-0-0-0-1001" } else { "S-1-5-18" };
        let wrong_user = ClientAuth { sid: other_sid.into(), ..auth.clone() };
        assert!(authorize_target_pid(&wrong_user, pid).is_err());

        let wrong_session = ClientAuth {
            session: Some(session.unwrap_or(0).wrapping_add(1)),
            ..auth.clone()
        };
        assert!(authorize_target_pid(&wrong_session, pid).is_err());

        assert!(authorize_target_pid(&auth, 0).is_err());
        let elevated = ClientAuth { elevated: true, ..auth };
        assert!(authorize_target_pid(&elevated, pid).is_ok());
    }
}
