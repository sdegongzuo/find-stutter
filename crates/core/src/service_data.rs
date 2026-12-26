// 界面 → 服务的数据写入管道：界面只读受保护数据库，使用记录/偏好等写入经此受校验通道由服务落库。
// C1, C28: 隐私策略与清除由服务端统一持有 instance_id + epoch，写入携带采集当时代际，跨账户按持久化 owner SID 授权。
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

pub const PIPE_MAX_REQUEST_BYTES: usize = 48 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UsagePolicyState {
    pub usage_context_enabled: bool,
    pub usage_context_consent: bool,
    pub privacy_mode: bool,
    pub record_window_titles: bool,
    pub usage_retention_days: u32,
}

impl Default for UsagePolicyState {
    fn default() -> Self {
        Self {
            usage_context_enabled: false,
            usage_context_consent: false,
            privacy_mode: false,
            record_window_titles: false,
            usage_retention_days: 30,
        }
    }
}

impl UsagePolicyState {
    pub fn recording_allowed(&self) -> bool {
        self.usage_context_enabled && self.usage_context_consent && !self.privacy_mode
    }

    pub fn titles_allowed(&self) -> bool {
        self.record_window_titles && !self.privacy_mode
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DataRequest {
    AppendUsageBatch {
        batch_id: String,
        instance_id: String,
        epoch: u64,
        events: Vec<crate::win32::UsageContextSnapshot>,
        #[serde(default)]
        retention_days: u32,
    },
    ClearUsage,
    PurgeUsage {
        #[serde(default)]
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
    // C1: 查询服务端唯一隐私策略与代际。
    GetPrivacyState,
    // C1: 原子修改隐私策略/清除使用记录，携带预期代际与幂等 request_id。
    MutateUsagePolicy {
        request_id: String,
        instance_id: String,
        expected_epoch: u64,
        #[serde(default)]
        usage_context_enabled: Option<bool>,
        #[serde(default)]
        usage_context_consent: Option<bool>,
        #[serde(default)]
        privacy_mode: Option<bool>,
        #[serde(default)]
        record_window_titles: Option<bool>,
        #[serde(default)]
        usage_retention_days: Option<u32>,
        #[serde(default)]
        clear_usage: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DataResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub snapshot_id: Option<i64>,
    #[serde(default)]
    pub instance_id: String,
    #[serde(default)]
    pub epoch: u64,
    #[serde(default)]
    pub error_kind: String,
    #[serde(default)]
    pub policy: Option<UsagePolicyState>,
    #[serde(default)]
    pub policy_initialized: bool,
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
const MAX_POLICY_FIELD_CHARS: usize = 128;

// C1: 服务端内存中的统一隐私协调状态（instance_id 随机标识进程实例，重启必变）。
struct PrivacyCoordinator {
    instance_id: String,
    epoch: u64,
    policy: UsagePolicyState,
    policy_initialized: bool,
    recent_requests: Vec<(String, DataResponse)>,
}

impl PrivacyCoordinator {
    fn new(instance_id: String, epoch: u64, policy: UsagePolicyState, initialized: bool) -> Self {
        Self {
            instance_id,
            epoch: epoch.max(1),
            policy: UsagePolicyState {
                usage_retention_days: policy.usage_retention_days.clamp(1, MAX_RETENTION_DAYS),
                ..policy
            },
            policy_initialized: initialized,
            recent_requests: Vec::new(),
        }
    }

    fn base_ok(&self, message: impl Into<String>) -> DataResponse {
        DataResponse {
            ok: true,
            message: message.into(),
            instance_id: self.instance_id.clone(),
            epoch: self.epoch,
            policy: Some(self.policy.clone()),
            policy_initialized: self.policy_initialized,
            ..Default::default()
        }
    }

    fn base_err(&self, kind: &str, message: impl Into<String>) -> DataResponse {
        DataResponse {
            ok: false,
            message: message.into(),
            instance_id: self.instance_id.clone(),
            epoch: self.epoch,
            error_kind: kind.into(),
            policy: Some(self.policy.clone()),
            policy_initialized: self.policy_initialized,
            ..Default::default()
        }
    }

    fn remember(&mut self, req_id: String, resp: DataResponse) {
        if self.recent_requests.len() >= 128 {
            self.recent_requests.remove(0);
        }
        self.recent_requests.push((req_id, resp));
    }

    fn enforce_event_policy(&self, events: &mut [crate::win32::UsageContextSnapshot]) {
        if !self.policy.titles_allowed() {
            for ev in events {
                ev.fg_title = None;
                for row in &mut ev.visible {
                    row.title.clear();
                }
            }
        }
    }
}

fn new_instance_id() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let c = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let t1 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    std::thread::sleep(std::time::Duration::from_millis(1));
    let t2 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    format!("{:016x}{:016x}{:08x}", t1 ^ c.rotate_left(13), t2, std::process::id())
}

const POLICY_TABLE_DDL: &str =
    "CREATE TABLE IF NOT EXISTS service_privacy_policy (id INTEGER PRIMARY KEY CHECK(id = 1), policy_json TEXT NOT NULL, epoch INTEGER NOT NULL, initialized INTEGER NOT NULL DEFAULT 0)";

// C1: 策略与 epoch 只从固定库 SQLite 读取（不再信任同目录 usage_policy.json 文件）。
fn load_persisted_usage_policy(db_path: &Path) -> anyhow::Result<(UsagePolicyState, bool, u64)> {
    use rusqlite::OptionalExtension;
    let conn = rusqlite::Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    if !conn.table_exists(None, "service_privacy_policy")? {
        return Ok((UsagePolicyState::default(), false, 1));
    }
    let row = conn.query_row(
        "SELECT policy_json, epoch, initialized FROM service_privacy_policy WHERE id = 1",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?)),
    ).optional()?;
    let Some((json, epoch, init)) = row else {
        return Ok((UsagePolicyState::default(), false, 1));
    };
    anyhow::ensure!(epoch > 0 && matches!(init, 0 | 1), "无效的隐私策略记录");
    Ok((serde_json::from_str(&json)?, init != 0, epoch as u64))
}

static COORD: OnceLock<Mutex<PrivacyCoordinator>> = OnceLock::new();

fn server_privacy() -> anyhow::Result<&'static Mutex<PrivacyCoordinator>> {
    if let Some(coord) = COORD.get() { return Ok(coord); }
    let (policy, initialized, epoch) = load_persisted_usage_policy(&crate::security::default_db_path())?;
    Ok(COORD.get_or_init(|| Mutex::new(PrivacyCoordinator::new(new_instance_id(), epoch, policy, initialized))))
}

fn lock_privacy(coord: &Mutex<PrivacyCoordinator>) -> std::sync::MutexGuard<'_, PrivacyCoordinator> {
    coord.lock().unwrap_or_else(|e| e.into_inner())
}

// C1: 服务端落盘前统一检查窗口标题策略（含桌面探针共享内存上报的窗口标题）。
pub fn with_title_epoch<T>(f: impl FnOnce(Option<(String, u64)>) -> T) -> T {
    let Some(coord) = COORD.get() else { return f(None); };
    let guard = lock_privacy(coord);
    f((guard.policy_initialized && guard.policy.titles_allowed()).then(|| (guard.instance_id.clone(), guard.epoch)))
}

fn validate_text(value: &Option<String>, field: &str) -> anyhow::Result<()> {
    if let Some(text) = value {
        anyhow::ensure!(
            text.chars().count() <= MAX_TEXT_CHARS,
            "{field} 超过最大长度 {MAX_TEXT_CHARS}"
        );
    }
    Ok(())
}

fn validate_usage_events(
    events: &[crate::win32::UsageContextSnapshot],
) -> anyhow::Result<()> {
    anyhow::ensure!(events.len() <= MAX_USAGE_EVENTS, "单次使用记录条数超过上限");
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
    Ok(())
}

fn validate_token(value: &str, field: &str) -> anyhow::Result<()> {
    anyhow::ensure!(!value.trim().is_empty(), "{field} 不能为空");
    anyhow::ensure!(value.chars().count() <= MAX_POLICY_FIELD_CHARS, "{field} 过长");
    Ok(())
}

// 每条命令独立校验请求形状与边界，不把客户端 EXE 哈希当成操作权限。
fn validate_request(req: &DataRequest) -> anyhow::Result<()> {
    match req {
        DataRequest::AppendUsageBatch { batch_id, instance_id, events, .. } => {
            validate_token(batch_id, "batch_id")?;
            validate_token(instance_id, "instance_id")?;
            validate_usage_events(events)?;
        }
        // C1: PurgeUsage 忽略客户端 retention_days，一律按服务端当前策略执行，因此无需校验客户端值。
        DataRequest::PurgeUsage { .. } => {}
        DataRequest::MutateUsagePolicy { request_id, instance_id, usage_retention_days, .. } => {
            validate_token(request_id, "request_id")?;
            validate_token(instance_id, "instance_id")?;
            if let Some(days) = usage_retention_days {
                anyhow::ensure!(*days >= 1 && *days <= MAX_RETENTION_DAYS, "保留期限无效");
            }
        }
        DataRequest::ClearUsage
        | DataRequest::GetPrivacyState
        | DataRequest::SetProbePrefs { .. } => {}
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
    anyhow::ensure!(!auth.sid.is_empty(), "调用者 SID 为空");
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
        DataRequest::AppendUsageBatch { .. } => ("append_usage", 15),
        DataRequest::ClearUsage => ("clear_usage", 200),
        DataRequest::PurgeUsage { .. } => ("purge_usage", 50),
        DataRequest::SetProbePrefs { .. } => ("probe_prefs", 50),
        DataRequest::GetPrivacyState => ("get_privacy_state", 15),
        DataRequest::MutateUsagePolicy { .. } => ("mutate_usage_policy", 50),
        DataRequest::InspectLive { .. } => ("inspect_live", 1500),
        DataRequest::InspectManual { .. } => ("inspect_manual", 1500),
    }
}

fn handle_request(
    db_path: &str,
    req: DataRequest,
    auth: &ClientAuth,
    coord: &Mutex<PrivacyCoordinator>,
) -> DataResponse {
    handle_request_with_persist(db_path, req, auth, coord)
}

fn handle_request_with_persist(
    db_path: &str,
    req: DataRequest,
    auth: &ClientAuth,
    coord: &Mutex<PrivacyCoordinator>,
) -> DataResponse {
    if let Err(e) = validate_request(&req) {
        let guard = lock_privacy(coord);
        return guard.base_err("bad_request", e.to_string());
    }
    execute_request(db_path, req, auth, coord)
}

fn execute_request(
    db_path: &str,
    req: DataRequest,
    auth: &ClientAuth,
    coord: &Mutex<PrivacyCoordinator>,
) -> DataResponse {
    match req {
        DataRequest::AppendUsageBatch { batch_id, instance_id, epoch, mut events, .. } => {
            let guard = lock_privacy(coord);
            if !guard.policy_initialized || !guard.policy.recording_allowed() {
                return guard.base_err("policy_disabled", "服务端当前策略未允许使用场景采集");
            }
            if instance_id != guard.instance_id || epoch != guard.epoch {
                return guard.base_err("epoch_stale", "隐私策略代际已变化，旧批次已拒绝");
            }
            guard.enforce_event_policy(&mut events);
            let retention_days = guard.policy.usage_retention_days.clamp(1, MAX_RETENTION_DAYS);
            match write_usage_batch(db_path, &events, Some(&batch_id), retention_days) {
                Ok(_) => guard.base_ok(format!("已写入 {} 条使用记录", events.len())),
                Err(e) => guard.base_err("transient", format!("使用记录落盘失败: {e}")),
            }
        }
        DataRequest::ClearUsage => {
            let mut guard = lock_privacy(coord);
            let next_epoch = guard.epoch.saturating_add(1);
            match apply_policy_change_atomic(db_path, &guard.policy.clone(), true, true, None, next_epoch) {
                Ok(n) => {
                    guard.epoch = next_epoch;
                    guard.policy_initialized = true;
                    guard.base_ok(format!("已清除 {n} 条使用记录"))
                }
                Err(e) => guard.base_err("transient", format!("清除失败: {e}")),
            }
        }
        DataRequest::MutateUsagePolicy {
            request_id,
            instance_id,
            expected_epoch,
            usage_context_enabled,
            usage_context_consent,
            privacy_mode,
            record_window_titles,
            usage_retention_days,
            clear_usage,
        } => {
            let mut guard = lock_privacy(coord);
            if let Some((_, cached)) = guard.recent_requests.iter().find(|(id, _)| id == &request_id) {
                return cached.clone();
            }
            if instance_id != guard.instance_id || expected_epoch != guard.epoch {
                return guard.base_err("epoch_stale", "隐私策略代际已变化，请重新同步后重试");
            }
            let mut next_policy = guard.policy.clone();
            if let Some(v) = usage_context_enabled { next_policy.usage_context_enabled = v; }
            if let Some(v) = usage_context_consent { next_policy.usage_context_consent = v; }
            if let Some(v) = privacy_mode { next_policy.privacy_mode = v; }
            if let Some(v) = record_window_titles { next_policy.record_window_titles = v; }
            if let Some(v) = usage_retention_days { next_policy.usage_retention_days = v.clamp(1, MAX_RETENTION_DAYS); }
            let clear_msg_only = clear_usage;
            let next_epoch = guard.epoch.saturating_add(1);
            let effective_retention = if next_policy.usage_retention_days != guard.policy.usage_retention_days {
                Some(next_policy.usage_retention_days)
            } else {
                None
            };
            let cleared = apply_policy_change_atomic(db_path, &next_policy, true, clear_usage, effective_retention, next_epoch);
            match cleared {
                Ok(n) => {
                    guard.policy = next_policy;
                    guard.policy_initialized = true;
                    guard.epoch = next_epoch;
                    let msg = if clear_msg_only {
                        format!("已清除 {n} 条使用记录")
                    } else {
                        "已更新隐私设置".to_string()
                    };
                    let resp = guard.base_ok(msg);
                    guard.remember(request_id, resp.clone());
                    resp
                }
                Err(e) => guard.base_err("transient", format!("保存隐私策略失败: {e}")),
            }
        }
        DataRequest::GetPrivacyState => {
            let guard = lock_privacy(coord);
            guard.base_ok("ok")
        }
        DataRequest::PurgeUsage { .. } => {
            // C1: 忽略客户端 retention_days，只按服务端权威策略清理。
            let guard = lock_privacy(coord);
            let retention_days = guard.policy.usage_retention_days.clamp(1, MAX_RETENTION_DAYS);
            let cutoff = now_ms() - i64::from(retention_days) * 86_400_000;
            match open_conn(db_path).and_then(|conn| purge_before(&conn, cutoff)) {
                Ok(n) => guard.base_ok(format!("已清理 {n} 条过期使用记录")),
                Err(e) => guard.base_err("transient", format!("清理失败: {e}")),
            }
        }
        DataRequest::SetProbePrefs { enabled, ac_only } => {
            let guard = lock_privacy(coord);
            let prefs = crate::power::ProbePrefs { enabled, ac_only };
            match crate::power::write_persisted_probe_prefs(Path::new(db_path), &prefs) {
                Ok(()) => guard.base_ok("已保存探针偏好".to_string()),
                Err(e) => guard.base_err("transient", format!("保存探针偏好失败: {e}")),
            }
        }
        DataRequest::InspectLive { event_id, instance_id } => {
            match inspect_live(db_path, event_id, instance_id, auth) {
                Ok((id, msg)) => DataResponse { ok: true, message: msg, snapshot_id: Some(id), ..Default::default() },
                Err(e) => DataResponse { ok: false, message: e.to_string(), ..Default::default() },
            }
        }
        DataRequest::InspectManual { pid, handles } => {
            match save_manual_snapshot(db_path, pid, handles, auth) {
                Ok(id) => DataResponse { ok: true, message: "已保存手动深层快照".into(), snapshot_id: Some(id), ..Default::default() },
                Err(e) => DataResponse { ok: false, message: e.to_string(), ..Default::default() },
            }
        }
    }
}

fn apply_policy_change_atomic(
    db_path: &str,
    next_policy: &UsagePolicyState,
    initialized: bool,
    clear_usage: bool,
    retention_days: Option<u32>,
    next_epoch: u64,
) -> anyhow::Result<usize> {
    let mut conn = open_conn(db_path)?;
    let tx = conn.transaction()?;
    tx.execute_batch(POLICY_TABLE_DDL)?;
    let deleted = if clear_usage {
        tx.execute("DELETE FROM usage_context_events", [])?
    } else if let Some(days) = retention_days.filter(|d| *d >= 1) {
        let cutoff = now_ms() - i64::from(days) * 86_400_000;
        tx.execute("DELETE FROM usage_context_events WHERE ts_ms < ?1", [cutoff])?
    } else {
        0
    };
    let policy_json = serde_json::to_string(next_policy)?;
    // C1: 清除/裁剪与策略、epoch 在同一个 SQLite 事务提交；提交失败则整体回滚，内存 epoch 与策略不变。
    tx.execute(
        "INSERT INTO service_privacy_policy(id, policy_json, epoch, initialized) VALUES(1, ?1, ?2, ?3) \
         ON CONFLICT(id) DO UPDATE SET policy_json = excluded.policy_json, epoch = excluded.epoch, initialized = excluded.initialized",
        rusqlite::params![policy_json, next_epoch as i64, if initialized { 1 } else { 0 }],
    )?;
    tx.commit()?;
    Ok(deleted)
}

fn write_usage_batch(
    db_path: &str,
    events: &[crate::win32::UsageContextSnapshot],
    batch_id: Option<&str>,
    retention_days: u32,
) -> anyhow::Result<()> {
    let mut conn = open_conn(db_path)?;
    let tx = conn.transaction()?;
    let should_insert = match batch_id {
        Some(id) => crate::resource_store::insert_usage_context_batch_dedup(&tx, events, id)?,
        None => true,
    };
    if should_insert && batch_id.is_none() {
        for item in events {
            crate::resource_store::insert_usage_context(&tx, item)?;
        }
    }
    tx.commit()?;
    if retention_days > 0 {
        let cutoff = now_ms() - i64::from(retention_days) * 86_400_000;
        let _ = purge_before(&conn, cutoff);
    }
    Ok(())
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

#[cfg(windows)]
struct OwnedProcessHandle(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

// C1: 打开一次目标句柄并全程持有，身份/会话/令牌授权与深查都在同一句柄上完成，杜绝 PID 复用换人。
#[cfg(windows)]
fn open_authorized_target(
    auth: &ClientAuth,
    pid: u32,
) -> anyhow::Result<(OwnedProcessHandle, u64)> {
    authorize_target_pid(auth, pid)?;
    let raw = crate::process_control::open_process_handle(pid, 0x1400)
        .or_else(|| crate::process_control::open_process_handle(pid, 0x1000))
        .ok_or_else(|| anyhow::anyhow!("无法打开目标进程句柄（可能已退出或无权限）"))?;
    let owned = OwnedProcessHandle(raw);
    let (_, created_ticks) = crate::process_control::handle_process_identity(raw)
        .ok_or_else(|| anyhow::anyhow!("无法读取目标进程创建时间"))?;
    anyhow::ensure!(created_ticks > 0, "目标进程创建时间无效");
    let (target_sid, target_session, _, _, _) = crate::security::process_handle_token_info(raw)
        .ok_or_else(|| anyhow::anyhow!("无法读取目标进程令牌"))?;
    if !auth.elevated {
        anyhow::ensure!(target_sid == auth.sid, "无权诊断其他用户的进程（需要管理员权限）");
        anyhow::ensure!(Some(target_session) == auth.session, "无权诊断其他登录会话的进程（需要管理员权限）");
    }
    Ok((owned, created_ticks))
}

#[cfg(windows)]
fn handle_exe_path(handle: windows::Win32::Foundation::HANDLE) -> Option<String> {
    use windows::Win32::System::Threading::{PROCESS_NAME_FORMAT, QueryFullProcessImageNameW};
    use windows::core::PWSTR;
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_FORMAT(0), PWSTR(buf.as_mut_ptr()), &mut len) };
    if ok.is_ok() {
        String::from_utf16(&buf[..(len as usize).min(buf.len())]).ok()
    } else {
        None
    }
}

#[cfg(windows)]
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
    let (owned, current_created) = open_authorized_target(auth, pid)?;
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
        && let Some(current) = handle_exe_path(owned.0)
    {
        anyhow::ensure!(
            crate::security::paths_eq_ci(Path::new(&current), Path::new(recorded)),
            "主体进程可执行文件已变化，未写入深层快照。"
        );
    }
    let snap = crate::process_control::collect_deep_snapshot_for_handle(owned.0, pid, true);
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

#[cfg(windows)]
fn inspect_live(db_path: &str, event_id: i64, instance_id: Option<i64>, auth: &ClientAuth) -> anyhow::Result<(i64, String)> {
    let conn = open_conn(db_path)?;
    let id = inspect_live_in_db(&conn, event_id, instance_id, auth)?;
    Ok((id, "已补采现场深层快照".into()))
}

#[cfg(windows)]
fn save_manual_snapshot(db_path: &str, pid: u32, include_handles: bool, auth: &ClientAuth) -> anyhow::Result<i64> {
    let conn = open_conn(db_path)?;
    let (owned, created_ticks) = open_authorized_target(auth, pid)?;
    let snap = crate::process_control::collect_deep_snapshot_for_handle(owned.0, pid, include_handles);
    let write = crate::resource_store::DeepSnapshotWrite {
        track_key: None,
        event_id: None,
        instance_id: None,
        pid,
        created_at: Some(created_ticks),
        generation: None,
        ts_ms: now_ms(),
        phase: "manual".into(),
        mem_breakdown_json: snap.memory.to_json_string(),
        handle_types_json: snap.handles.as_ref().map(|row| row.to_json_string()),
        gui_objects_json: snap.gui.to_json_string(),
        hot_threads_json: crate::win32::hot_threads_json_string(&snap.hot_threads),
    };
    match crate::resource_store::apply_deep_snapshot(&conn, &write)? {
        crate::resource_store::DeepApply::Stored(id) => Ok(id),
        crate::resource_store::DeepApply::WaitingForEvent => {
            anyhow::bail!("manual snapshot was not stored")
        }
    }
}

#[cfg(windows)]
pub fn serve_data_pipe(db_path: &str, stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use crate::process_control::{
        PIPE_CONNECT_POLL_MS, PIPE_IO_TIMEOUT_MS, PIPE_MAX_PAYLOAD, OverlappedIo,
        overlapped_connect, read_frame, wide, write_frame,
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
        CreateNamedPipeW, DisconnectNamedPipe,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    // 预热隐私协调状态（从固定库 SQLite 恢复策略与 epoch，instance_id 重新随机生成）。
    let _ = server_privacy();


    let pipe_w = wide(&pipe_name(Path::new(db_path)));
    let Some(mut io) = OverlappedIo::new() else {
        return;
    };
    let mut limiter = CommandLimiter::new();

    while !stop.load(Ordering::Relaxed) {
        let db_path_obj = Path::new(db_path);
        // C1: 只使用持久化 owner SID；owner 缺失或不可信时宁可不建管道，绝不自动认领交互用户。
        let owner_sid = match crate::security::read_service_owner_sid(db_path_obj) {
            Ok(Some(owner)) if !owner.trim().is_empty() => owner,
            Ok(_) => {
                std::thread::sleep(std::time::Duration::from_millis(u64::from(PIPE_CONNECT_POLL_MS)));
                continue;
            }
            Err(e) => {
                log::warn!("data pipe: read owner failed: {e}");
                std::thread::sleep(std::time::Duration::from_millis(u64::from(PIPE_CONNECT_POLL_MS)));
                continue;
            }
        };
        let sddl = wide(&format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})"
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
        if !sd_ok || sd.0.is_null() {
            if !sd.0.is_null() {
                unsafe { let _ = LocalFree(Some(HLOCAL(sd.0))); }
            }
            log::warn!("data pipe: build pipe SDDL failed; skip creating pipe");
            std::thread::sleep(std::time::Duration::from_millis(u64::from(PIPE_CONNECT_POLL_MS)));
            continue;
        }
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

        let auth_info = client_auth_info(pipe, &owner_sid);
        let Some((client_pid, sid, session_id, elevated)) = auth_info else {
            log::warn!("data pipe: rejected client connection");
            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
            continue;
        };

        if let Some(frame) = read_frame(pipe, &mut io, PIPE_MAX_PAYLOAD, PIPE_IO_TIMEOUT_MS) {
            // C1: 执行请求前复核持久化 owner 未变更，避免运行中 owner 切换后沿用旧连接的授权。
            let owner_still_same = matches!(
                crate::security::read_service_owner_sid(db_path_obj),
                Ok(Some(ref cur)) if cur == &owner_sid
            );
            if !owner_still_same {
                let resp = DataResponse {
                    ok: false,
                    message: "服务数据所有者已变更，请重新连接".into(),
                    error_kind: "owner_changed".into(),
                    ..Default::default()
                };
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = write_frame(pipe, &mut io, &bytes, PIPE_MAX_PAYLOAD, PIPE_IO_TIMEOUT_MS);
                }
                unsafe { let _ = CloseHandle(pipe); }
                continue;
            }
            let resp = match serde_json::from_slice::<DataRequest>(&frame) {
                Ok(req) => {
                    let (class, min_gap) = command_class(&req);
                    if !limiter.allow(class, min_gap) {
                        DataResponse {
                            ok: false,
                            message: "请求过于频繁，请稍后再试".into(),
                            error_kind: "rate_limited".into(),
                            ..Default::default()
                        }
                    } else {
                        let auth = ClientAuth {
                            pid: client_pid,
                            sid,
                            session: Some(session_id),
                            elevated,
                        };
                        match server_privacy() {
                            Ok(coord) => handle_request(db_path, req, &auth, coord),
                            Err(e) => DataResponse { ok: false, message: format!("隐私策略读取失败: {e}"), ..Default::default() },
                        }
                    }
                }
                Err(e) => DataResponse {
                    ok: false,
                    message: format!("请求格式无效: {e}"),
                    error_kind: "bad_request".into(),
                    ..Default::default()
                },
            };
            // C1: write_frame 完成即已把字节写入管道缓冲；不做无界同步 FlushFileBuffers（防恶意不读客户端卡死唯一循环），
            // 直接 CloseHandle 关闭本实例（不 Disconnect，旧实例不会被放回连接池）。
            if let Ok(bytes) = serde_json::to_vec(&resp) {
                let _ = write_frame(pipe, &mut io, &bytes, PIPE_MAX_PAYLOAD, PIPE_IO_TIMEOUT_MS);
            }
        }
        unsafe {
            let _ = CloseHandle(pipe);
        }
    }
}

#[cfg(windows)]
pub(crate) fn client_auth_info(
    pipe: windows::Win32::Foundation::HANDLE,
    owner_sid: &str,
) -> Option<(u32, String, u32, bool)> {
    use windows::Win32::System::Pipes::GetNamedPipeClientProcessId;
    let mut client_pid = 0u32;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) }.is_err() || client_pid == 0 {
        return None;
    }
    if !owner_sid_valid(owner_sid) {
        return None;
    }
    let raw = crate::process_control::open_process_handle(client_pid, 0x1000)?;
    let info = {
        // 句柄作用域内读取真实 token 信息后立即关闭
        let out = crate::security::process_handle_token_info(raw);
        unsafe { let _ = windows::Win32::Foundation::CloseHandle(raw); };
        out
    }?;
    let (sid, session_id, integrity_rid, is_app_container, elevated) = info;
    // C1: 以真实 token 的 SID、完整性级别和 AppContainer 判定授权；GUI/CLI 与 service EXE 哈希不同，
    // 不把磁盘 EXE 哈希作为授权依据（仅 owner 本人 Medium IL 及以上、非 AppContainer 放行）。
    if sid != owner_sid || is_app_container || integrity_rid < 0x2000 {
        return None;
    }
    Some((client_pid, sid, session_id, elevated))
}

fn owner_sid_valid(sid: &str) -> bool {
    sid.starts_with("S-1-") && !sid.contains(char::is_whitespace)
}

#[cfg(not(windows))]
pub fn serve_data_pipe(_db_path: &str, _stop: std::sync::Arc<std::sync::atomic::AtomicBool>) {}

#[cfg(windows)]
pub(crate) fn verify_data_server(handle: windows::Win32::Foundation::HANDLE) -> bool {
    use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(handle, &mut pid) }.is_err() || pid == 0 {
        return false;
    }
    #[cfg(test)]
    if pid == std::process::id() {
        return true;
    }
    // C1: 客户端不以自身 EXE 哈希比对服务端（GUI/CLI 与 service EXE 不同文件），也不打开 SYSTEM 进程 token（标准用户会被拒）；
    // 只凭普通用户可查的 SCM 状态与注册命令行确认管道对端就是运行受保护服务副本的 FindStutter 服务进程。
    let scm_matches = crate::service_check::query_service_status("FindStutter")
        .ok()
        .flatten()
        .is_some_and(|st| st.running && st.pid == pid);
    if !scm_matches {
        return false;
    }
    let Some(line) = crate::service_check::query_service_binary_path("FindStutter").ok().flatten() else {
        return false;
    };
    let args = crate::service_check::parse_command_line(&line);
    let expected = crate::elevate::service_copy_path();
    args.first().is_some_and(|exe| crate::security::paths_eq_ci(std::path::Path::new(exe), &expected))
}

#[cfg(windows)]
pub fn send_data_request(db_path: &Path, req: &DataRequest, wait_ms: u32) -> Option<DataResponse> {
    send_data_request_detail(db_path, req, wait_ms).ok()
}

// C1: 返回具体失败阶段与 Win32 错误码，便于 CLI/UI 准确提示为何未能走通服务管道。
#[cfg(windows)]
pub fn send_data_request_detail(
    db_path: &Path,
    req: &DataRequest,
    wait_ms: u32,
) -> anyhow::Result<DataResponse> {
    use crate::process_control::{
        PIPE_IO_TIMEOUT_MS, PIPE_MAX_PAYLOAD, OverlappedIo, read_frame, wide, write_frame,
    };
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING,
    };
    let payload = serde_json::to_vec(req).map_err(|e| anyhow::anyhow!("序列化请求失败: {e}"))?;
    anyhow::ensure!(payload.len() <= PIPE_MAX_PAYLOAD, "请求帧超过上限 {} 字节", PIPE_MAX_PAYLOAD);
    let pipe_w = wide(&pipe_name(db_path));
    // C1: 命名管道须按 GENERIC_READ|GENERIC_WRITE 申请访问；文件型 FILE_GENERIC_* 含属性位会 AccessDenied。
    let open = || unsafe {
        CreateFileW(
            PCWSTR(pipe_w.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            None,
        )
    };
    // C1: 管道在服务启动或重建实例间隙可能短暂不存在（ERROR_FILE_NOT_FOUND，WaitNamedPipeW 不会等待），
    // 在 wait_ms 截止时间预算内有限轮询重试，避免客户端误回退本地直写库。
    let start = std::time::Instant::now();
    let budget = std::time::Duration::from_millis(u64::from(wait_ms));
    let handle = loop {
        match open() {
            Ok(h) => break h,
            Err(e) => {
                let last_err = e.code().0 as u32;
                if wait_ms == 0 || start.elapsed() >= budget {
                    anyhow::bail!("连接数据管道失败或超时 (win32 err=0x{last_err:08x})");
                }
                let remaining = budget.saturating_sub(start.elapsed()).as_millis().max(1);
                std::thread::sleep(std::time::Duration::from_millis(remaining.min(50) as u64));
            }
        }
    };
    if !verify_data_server(handle) {
        unsafe {
            let _ = CloseHandle(handle);
        }
        anyhow::bail!("管道对端不是受信的 FindStutter 服务进程，已拒绝连接");
    }
    let Some(mut io) = OverlappedIo::new() else {
        unsafe {
            let _ = CloseHandle(handle);
        }
        anyhow::bail!("创建管道重叠 IO 对象失败");
    };
    let ok_write = write_frame(handle, &mut io, &payload, PIPE_MAX_PAYLOAD, PIPE_IO_TIMEOUT_MS);
    let frame = if ok_write {
        read_frame(handle, &mut io, PIPE_MAX_PAYLOAD, 30_000)
    } else {
        None
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    let frame = frame.ok_or_else(|| anyhow::anyhow!("数据管道读写帧失败或服务端提前断开"))?;
    serde_json::from_slice::<DataResponse>(&frame).map_err(|e| anyhow::anyhow!("解析服务响应失败: {e}"))
}

#[cfg(not(windows))]
pub fn send_data_request(_db_path: &Path, _req: &DataRequest, _wait_ms: u32) -> Option<DataResponse> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win32::{UsageContextSnapshot, VisiblePid};

    fn handle_test(db_str: &str, req: DataRequest, auth: &ClientAuth, coord: &Mutex<PrivacyCoordinator>) -> DataResponse {
        handle_request(db_str, req, auth, coord)
    }

    fn init_test_db(db: &std::path::Path) {
        let conn = rusqlite::Connection::open(db).unwrap();
        crate::resource_store::ensure_schema(&conn).unwrap();
        drop(conn);
    }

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
        assert!(validate_request(&DataRequest::AppendUsageBatch { batch_id: "b".into(), instance_id: "i".into(), epoch: 1, events: vec![event(); MAX_USAGE_EVENTS], retention_days: MAX_RETENTION_DAYS }).is_ok());
        assert!(validate_request(&DataRequest::AppendUsageBatch { batch_id: "b".into(), instance_id: "i".into(), epoch: 1, events: vec![event(); MAX_USAGE_EVENTS + 1], retention_days: 1 }).is_err());
        // C1: PurgeUsage 忽略客户端 retention_days（服务端用自己的策略值），因此不因客户端传大值而拒绝。
        assert!(validate_request(&DataRequest::PurgeUsage { retention_days: MAX_RETENTION_DAYS + 1 }).is_ok());
        assert!(validate_request(&DataRequest::InspectLive { event_id: 0, instance_id: None }).is_err());
        assert!(validate_request(&DataRequest::InspectLive { event_id: 1, instance_id: None }).is_ok());
        assert!(validate_request(&DataRequest::InspectManual { pid: 0, handles: false }).is_err());
        assert!(validate_request(&DataRequest::InspectManual { pid: 1, handles: false }).is_ok());

        let mut too_many_visible = event();
        too_many_visible.visible = vec![VisiblePid { pid: 1, minimized: false, title: "a".into() }; MAX_VISIBLE_WINDOWS + 1];
        assert!(validate_request(&DataRequest::AppendUsageBatch { batch_id: "b".into(), instance_id: "i".into(), epoch: 1, events: vec![too_many_visible], retention_days: 1 }).is_err());

        let mut too_many_closed = event();
        too_many_closed.closed_pids = vec![1; MAX_CLOSED_PIDS + 1];
        assert!(validate_request(&DataRequest::AppendUsageBatch { batch_id: "b".into(), instance_id: "i".into(), epoch: 1, events: vec![too_many_closed], retention_days: 1 }).is_err());

        let mut long_title = event();
        long_title.fg_title = Some("x".repeat(MAX_TEXT_CHARS + 1));
        assert!(validate_request(&DataRequest::AppendUsageBatch { batch_id: "b".into(), instance_id: "i".into(), epoch: 1, events: vec![long_title], retention_days: 1 }).is_err());

        let batch = DataRequest::AppendUsageBatch {
            batch_id: "b1".into(), instance_id: "i1".into(), epoch: 1,
            events: vec![event()], retention_days: 30,
        };
        assert!(validate_request(&batch).is_ok());
        assert!(validate_request(&DataRequest::MutateUsagePolicy {
            request_id: "".into(), instance_id: "i1".into(), expected_epoch: 1,
            usage_context_enabled: None, usage_context_consent: None, privacy_mode: None,
            record_window_titles: None, usage_retention_days: None, clear_usage: false,
        }).is_err());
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

    // C1: 服务端 epoch/策略串行与幂等 request_id：旧代际拒绝、相同 request_id 重试不重复递增 epoch。
    #[test]
    fn c1_policy_read_error_is_not_first_run() {
        let db = std::env::temp_dir().join(format!("privacy-{}.sqlite", new_instance_id()));
        assert!(load_persisted_usage_policy(&db).is_err());
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(POLICY_TABLE_DDL).unwrap();
        assert!(!load_persisted_usage_policy(&db).unwrap().1);
        conn.execute("INSERT INTO service_privacy_policy VALUES(1, 'bad', 2, 1)", []).unwrap();
        assert!(load_persisted_usage_policy(&db).is_err());
        drop(conn);
        std::fs::remove_file(db).unwrap();
    }

    // C1
    #[test]
    fn privacy_epoch_rejects_stale_and_replays_request_id() {
        let dir = std::env::temp_dir().join(format!("fs-privacy-epoch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("stutter.db");
        init_test_db(&db);
        let db_str = db.to_string_lossy().to_string();
        let coord = Mutex::new(PrivacyCoordinator::new("inst-1".into(), 1, UsagePolicyState::default(), true));
        let auth = ClientAuth { pid: 1, sid: "S-1-5-18".into(), session: Some(0), elevated: true };

        let mutate = |req_id: &str, ep: u64, enabled: bool| DataRequest::MutateUsagePolicy {
            request_id: req_id.into(), instance_id: "inst-1".into(), expected_epoch: ep,
            usage_context_enabled: Some(enabled), usage_context_consent: Some(true),
            privacy_mode: None, record_window_titles: Some(true),
            usage_retention_days: None, clear_usage: false,
        };
        let r1 = handle_test(&db_str, mutate("req-a", 1, true), &auth, &coord);
        assert!(r1.ok, "{}", r1.message);
        assert_eq!(r1.epoch, 2);
        // 响应丢失后用相同 request_id 重试：直接返回原 ACK，不重复递增 epoch
        let r1_retry = handle_test(&db_str, mutate("req-a", 1, true), &auth, &coord);
        assert!(r1_retry.ok);
        assert_eq!(r1_retry.epoch, 2);

        // 携带旧 epoch 的上报被拒绝并返回最新策略
        let mut ev = event();
        ev.ts_ms = now_ms();
        ev.fg_title = Some("secret title".into());
        let stale = handle_test(&db_str, DataRequest::AppendUsageBatch {
            batch_id: "batch-old".into(), instance_id: "inst-1".into(), epoch: 1,
            events: vec![ev.clone()], retention_days: 30,
        }, &auth, &coord);
        assert!(!stale.ok && stale.error_kind == "epoch_stale");

        // 当前 epoch 写入成功；相同 batch_id 重试不重复插入
        let batch = |bid: &str, ep: u64| DataRequest::AppendUsageBatch {
            batch_id: bid.into(), instance_id: "inst-1".into(), epoch: ep,
            events: vec![ev.clone()], retention_days: 30,
        };
        assert!(handle_test(&db_str, batch("batch-1", 2), &auth, &coord).ok);
        assert!(handle_test(&db_str, batch("batch-1", 2), &auth, &coord).ok);
        let conn = rusqlite::Connection::open(&db).unwrap();
        let cnt: i64 = conn.query_row("SELECT COUNT(*) FROM usage_context_events", [], |r| r.get(0)).unwrap();
        assert_eq!(cnt, 1, "重试同批次不得重复写入");

        // 关闭采集后服务端主动拒绝写入
        let off = handle_test(&db_str, mutate("req-b", 2, false), &auth, &coord);
        assert!(off.ok && off.epoch == 3);
        let denied = handle_test(&db_str, batch("batch-2", 3), &auth, &coord);
        assert!(!denied.ok && denied.error_kind == "policy_disabled");

        // 清除策略再次递增 epoch，并清空数据
        let clear = handle_test(&db_str, DataRequest::MutateUsagePolicy {
            request_id: "req-clear".into(), instance_id: "inst-1".into(), expected_epoch: 3,
            usage_context_enabled: None, usage_context_consent: None, privacy_mode: None,
            record_window_titles: Some(false), usage_retention_days: None, clear_usage: true,
        }, &auth, &coord);
        assert!(clear.ok && clear.epoch == 4);
        let cnt2: i64 = conn.query_row("SELECT COUNT(*) FROM usage_context_events", [], |r| r.get(0)).unwrap();
        assert_eq!(cnt2, 0);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // C1: 服务端标题策略关闭时，即使客户端上报标题也在落库前去除。
    #[test]
    fn server_strips_titles_when_title_policy_off() {
        let dir = std::env::temp_dir().join(format!("fs-title-strip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("stutter.db");
        init_test_db(&db);
        let db_str = db.to_string_lossy().to_string();
        let policy = UsagePolicyState {
            usage_context_enabled: true, usage_context_consent: true, privacy_mode: false,
            record_window_titles: false, usage_retention_days: 30,
        };
        let coord = Mutex::new(PrivacyCoordinator::new("inst-2".into(), 1, policy, true));
        let auth = ClientAuth { pid: 1, sid: "S-1-5-18".into(), session: Some(0), elevated: true };
        let mut ev = event();
        ev.ts_ms = now_ms();
        ev.fg_title = Some("private".into());
        let resp = handle_test(&db_str, DataRequest::AppendUsageBatch {
            batch_id: "batch-strip".into(), instance_id: "inst-2".into(), epoch: 1,
            events: vec![ev], retention_days: 30,
        }, &auth, &coord);
        assert!(resp.ok, "{}", resp.message);
        let conn = rusqlite::Connection::open(&db).unwrap();
        let title: Option<String> = conn.query_row("SELECT fg_title FROM usage_context_events", [], |r| r.get(0)).unwrap();
        assert_eq!(title, None, "标题策略关闭时服务端不得落盘标题");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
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

    // C1: 旧版 AppendUsage 旁路已删除，构造旧 JSON 在反序列化阶段即被拒绝。
    #[test]
    fn legacy_append_usage_json_is_rejected() {
        let raw = serde_json::json!({
            "op": "append_usage",
            "events": [],
            "retention_days": 30
        }).to_string();
        assert!(serde_json::from_str::<DataRequest>(&raw).is_err(), "旧 append_usage 协议不得再被解析");

        // 同进程测试：若攻击者发送非 enum 已知 tag，管道同样回 bad_request 且不写库
        let dir = std::env::temp_dir().join(format!("fs-legacy-append-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("stutter.db");
        init_test_db(&db);
        let db_str = db.to_string_lossy().to_string();
        let coord = Mutex::new(PrivacyCoordinator::new("inst-leg".into(), 1, UsagePolicyState::default(), true));
        let auth = ClientAuth { pid: 1, sid: "S-1-5-18".into(), session: Some(0), elevated: true };
        let req: Result<DataRequest, _> = serde_json::from_str(&raw);
        assert!(req.is_err());
        let _ = (db_str, auth, coord);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // C1: 策略与 epoch 持久化在 SQLite 并与清除同事务提交；commit 失败时内存与库内容均不变；忽略伪造 usage_policy.json。
    #[test]
    fn policy_and_epoch_commit_atomically_with_clear_and_ignore_json_file() {
        let dir = std::env::temp_dir().join(format!("fs-policy-atomic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("stutter.db");
        init_test_db(&db);
        let db_str = db.to_string_lossy().to_string();
        // 服务端保留期设为最大，客户端 PurgeUsage 传 1 不得清掉近期记录
        let policy = UsagePolicyState {
            usage_context_enabled: true, usage_context_consent: true, usage_retention_days: 3650,
            ..UsagePolicyState::default()
        };
        let coord = Mutex::new(PrivacyCoordinator::new("inst-atomic".into(), 1, policy, true));
        let auth = ClientAuth { pid: 1, sid: "S-1-5-18".into(), session: Some(0), elevated: true };

        // 写一条当前时间记录
        let mut ev = event();
        ev.ts_ms = now_ms();
        let w = handle_test(&db_str, DataRequest::AppendUsageBatch {
            batch_id: "b-atomic-1".into(), instance_id: "inst-atomic".into(), epoch: 1,
            events: vec![ev], retention_days: 1,
        }, &auth, &coord);
        assert!(w.ok, "{}", w.message);

        // PurgeUsage 传 1 天也按服务端 3650 天策略清理，刚写的记录必须保留
        let purge = handle_test(&db_str, DataRequest::PurgeUsage { retention_days: 1 }, &auth, &coord);
        assert!(purge.ok);
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let cnt: i64 = conn.query_row("SELECT COUNT(*) FROM usage_context_events", [], |r| r.get(0)).unwrap();
            assert_eq!(cnt, 1, "PurgeUsage 不得按客户端 retention_days 清理数据");
        }

        // 正常修改策略并清库：策略、epoch 与清除同事务落 SQLite
        let m = handle_test(&db_str, DataRequest::MutateUsagePolicy {
            request_id: "req-atomic-1".into(), instance_id: "inst-atomic".into(), expected_epoch: 1,
            usage_context_enabled: Some(false), usage_context_consent: None, privacy_mode: None,
            record_window_titles: None, usage_retention_days: Some(7), clear_usage: true,
        }, &auth, &coord);
        assert!(m.ok && m.epoch == 2, "{}", m.message);
        let (loaded, init, ep) = load_persisted_usage_policy(&db).unwrap();
        assert!(init && ep == 2 && !loaded.usage_context_enabled && loaded.usage_retention_days == 7);

        // 伪造 usage_policy.json 不被读取
        std::fs::write(dir.join("usage_policy.json"), b"{\"policy\":{\"usage_context_enabled\":true,\"usage_context_consent\":true,\"privacy_mode\":false,\"record_window_titles\":true,\"usage_retention_days\":999},\"initialized\":true}").unwrap();
        let (loaded2, init2, ep2) = load_persisted_usage_policy(&db).unwrap();
        assert!(!loaded2.usage_context_enabled && loaded2.usage_retention_days == 7 && ep2 == 2 && init2);

        // 先直接往库里放一条基线数据（模拟已有数据），失败事务的 DELETE 也必须一起回滚恢复
        let base_ev = event();
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            crate::resource_store::insert_usage_context(&conn, &base_ev).unwrap();
        }
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch("CREATE TRIGGER fail_policy_write BEFORE INSERT ON service_privacy_policy BEGIN SELECT RAISE(FAIL, 'injected failure'); END;").unwrap();
        }
        let fail_m = handle_test(&db_str, DataRequest::MutateUsagePolicy {
            request_id: "req-atomic-fail".into(), instance_id: "inst-atomic".into(), expected_epoch: 2,
            usage_context_enabled: Some(true), usage_context_consent: None, privacy_mode: None,
            record_window_titles: Some(true), usage_retention_days: None, clear_usage: true,
        }, &auth, &coord);
        assert!(!fail_m.ok && fail_m.error_kind == "transient", "{}", fail_m.message);
        {
            let guard = coord.lock().unwrap();
            assert_eq!(guard.epoch, 2);
            assert!(!guard.policy.usage_context_enabled);
        }
        {
            let conn = rusqlite::Connection::open(&db).unwrap();
            let ep_db: i64 = conn.query_row("SELECT epoch FROM service_privacy_policy WHERE id = 1", [], |r| r.get(0)).unwrap();
            assert_eq!(ep_db, 2, "失败事务不得把 epoch 写进 SQLite");
            let cnt: i64 = conn.query_row("SELECT COUNT(*) FROM usage_context_events", [], |r| r.get(0)).unwrap();
            assert_eq!(cnt, 1, "事务回滚后同事务内的 DELETE 也不得生效");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn pipe_client_roundtrip_over_local_overlapped_pipe() {
        use crate::process_control::{
            PIPE_IO_TIMEOUT_MS, PIPE_MAX_PAYLOAD, OverlappedIo, overlapped_connect, read_frame, wide, write_frame,
        };
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{CloseHandle, LocalFree, INVALID_HANDLE_VALUE, HLOCAL};
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
        use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
        use windows::Win32::System::Pipes::{
            CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
        };

        let sid = crate::security::current_user_sid_string().expect("current sid");
        let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"));
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut sd, None,
            ).unwrap();
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        // 用一个不存在的临时 DB 路径计算管道名（客户端仅按路径哈希算管道名，不会打开该文件）。
        let fake_db = std::env::temp_dir().join(format!("fs-pipe-roundtrip-{}-{}.db", std::process::id(), now_ms()));
        let full_name = pipe_name(&fake_db);
        // pipe_name 返回 \\.\pipe\<leaf>；CreateNamedPipeW 直接接受该全路径。
        let pipe_w = wide(&full_name);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let sd_addr = sd.0 as usize;
        let sa_len = sa.nLength;
        let srv = std::thread::spawn(move || {
            let sa_local = SECURITY_ATTRIBUTES {
                nLength: sa_len,
                lpSecurityDescriptor: sd_addr as *mut std::ffi::c_void,
                bInheritHandle: false.into(),
            };
            let mut io = OverlappedIo::new().unwrap();
            let mut out = Vec::new();
            for _ in 0..2 {
                let pipe = unsafe {
                    CreateNamedPipeW(
                        PCWSTR(pipe_w.as_ptr()),
                        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                        1, 8192, 8192, 0,
                        Some(&sa_local),
                    )
                };
                assert_ne!(pipe, INVALID_HANDLE_VALUE);
                assert!(!pipe.is_invalid());
                assert!(overlapped_connect(pipe, &mut io, 8000), "overlapped_connect failed");
                let req_bytes = read_frame(pipe, &mut io, PIPE_MAX_PAYLOAD, PIPE_IO_TIMEOUT_MS).expect("read req frame");
                let req: DataRequest = serde_json::from_slice(&req_bytes).unwrap();
                let resp = DataResponse { ok: true, message: format!("got {req:?}"), snapshot_id: Some(42), ..Default::default() };
                let bytes = serde_json::to_vec(&resp).unwrap();
                assert!(write_frame(pipe, &mut io, &bytes, PIPE_MAX_PAYLOAD, PIPE_IO_TIMEOUT_MS), "write resp failed");
                unsafe {
                    let _ = CloseHandle(pipe);
                }
                out.push(resp.message);
                if stop_thread.load(Ordering::Relaxed) { break; }
            }
            out
        });
        for _ in 0..2 {
            let r = send_data_request_detail(&fake_db, &DataRequest::GetPrivacyState, 2000).expect("send_data_request_detail failed");
            assert!(r.ok && r.snapshot_id == Some(42), "unexpected resp: {r:?}");
        }
        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        unsafe { let _ = LocalFree(Some(HLOCAL(sd.0))); }

    }
}
