// C1: 使用记录采集与批量上报：服务端统一 epoch/策略，客户端只上报采集时同代际数据并按条数/字节双限分批。
use crate::desktop_probe::DesktopProbeController;
use crate::skin;
use find_stutter_core::power::WaitOutcome;
use find_stutter_core::service_data::{
    DataRequest, DataResponse, PIPE_MAX_REQUEST_BYTES, UsagePolicyState, send_data_request,
};
use find_stutter_core::win32::{UsageContextSnapshot, sample_usage_context, usage_context_should_record};
use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_BATCH_EVENTS: usize = 64;
const MAX_BATCH_BYTES: usize = PIPE_MAX_REQUEST_BYTES;
const MAX_PENDING_EVENTS: usize = 512;
const MAX_PENDING_AGE_MS: i64 = 10 * 60 * 1000;

static USAGE_IO_LOCK: Mutex<()> = Mutex::new(());
static LOCAL_POLICY_SEQ: AtomicU64 = AtomicU64::new(1);
static BATCH_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
struct CachedServer {
    instance_id: String,
    epoch: u64,
    policy: UsagePolicyState,
}

fn shared_server() -> &'static Mutex<Option<CachedServer>> {
    static SHARED: OnceLock<Mutex<Option<CachedServer>>> = OnceLock::new();
    SHARED.get_or_init(|| Mutex::new(None))
}

fn store_shared(server: &CachedServer) {
    let mut g = shared_server().lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(server.clone());
    LOCAL_POLICY_SEQ.fetch_add(1, Ordering::SeqCst);
}

fn load_shared() -> Option<CachedServer> {
    shared_server().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn lock_usage_io() -> std::sync::MutexGuard<'static, ()> {
    USAGE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
fn begin_clear_epoch() -> u64 {
    LOCAL_POLICY_SEQ.fetch_add(1, Ordering::SeqCst) + 1
}

#[cfg(test)]
fn usage_still_current(recording: bool, observed_epoch: u64, latest_epoch: u64) -> bool {
    recording && observed_epoch == latest_epoch
}

#[derive(Debug, Default, Clone)]
pub struct PolicyEdit {
    pub usage_context_enabled: Option<bool>,
    pub usage_context_consent: Option<bool>,
    pub privacy_mode: Option<bool>,
    pub record_window_titles: Option<bool>,
    pub usage_retention_days: Option<u32>,
    pub clear_usage: bool,
}

fn new_token(prefix: &str) -> String {
    let c = BATCH_COUNTER.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    format!("{prefix}{:x}{c:x}{:x}", std::process::id(), t ^ (c.wrapping_mul(0x9e3779b97f4a7c15)))
}

fn policy_prefs_apply_local(policy: &UsagePolicyState) {
    let mut p = skin::saved_privacy_prefs();
    p.usage_context_enabled = policy.usage_context_enabled;
    p.usage_context_consent = policy.usage_context_consent;
    p.privacy_mode = policy.privacy_mode;
    p.record_window_titles = policy.record_window_titles;
    p.usage_retention_days = policy.usage_retention_days.clamp(1, 3650);
    let _ = skin::save_privacy_prefs(p);
}

pub(crate) fn title_generation() -> Option<(String, u64)> {
    let state = load_shared()?;
    state.policy.titles_allowed().then_some((state.instance_id, state.epoch))
}

fn get_privacy_state(db_path: &Path, wait_ms: u32) -> Option<CachedServer> {
    let r = send_data_request(db_path, &DataRequest::GetPrivacyState, wait_ms)?;
    if !r.ok {
        return None;
    }
    Some(CachedServer {
        instance_id: r.instance_id,
        epoch: r.epoch,
        policy: r.policy.unwrap_or_default(),
    })
}

fn mutate_server(
    db_path: &Path,
    cur: &CachedServer,
    req_id: &str,
    edit: &PolicyEdit,
) -> Option<DataResponse> {
    send_data_request(
        db_path,
        &DataRequest::MutateUsagePolicy {
            request_id: req_id.into(),
            instance_id: cur.instance_id.clone(),
            expected_epoch: cur.epoch,
            usage_context_enabled: edit.usage_context_enabled,
            usage_context_consent: edit.usage_context_consent,
            privacy_mode: edit.privacy_mode,
            record_window_titles: edit.record_window_titles,
            usage_retention_days: edit.usage_retention_days,
            clear_usage: edit.clear_usage,
        },
        900,
    )
}

// C1: 修改策略/清除必须经服务端确认后才更新本地状态并返回成功；响应丢失用同一 request_id 重试不重复改 epoch。
fn apply_policy_from_ui(db_path: &Path, edit: PolicyEdit) -> Result<DataResponse, String> {
    let mut cur = get_privacy_state(db_path, 500)
        .or_else(load_shared)
        .ok_or_else(|| "无法连接后台服务同步隐私策略".to_string())?;

    'retry: for _outer in 0..3 {
        let req_id = new_token("req-");
        // 同一 request_id 在响应丢失时重试：若服务端已提交，直接返回缓存 ACK，不再次递增 epoch。
        for _lost_ack_retry in 0..3 {
            match mutate_server(db_path, &cur, &req_id, &edit) {
                Some(resp) if resp.ok => {
                    if let Some(policy) = &resp.policy {
                        policy_prefs_apply_local(policy);
                    }
                    store_shared(&CachedServer {
                        instance_id: resp.instance_id.clone(),
                        epoch: resp.epoch,
                        policy: resp.policy.clone().unwrap_or(cur.policy.clone()),
                    });
                    return Ok(resp);
                }
                Some(resp) if resp.error_kind == "rate_limited" => {
                    std::thread::sleep(Duration::from_millis(60));
                }
                Some(resp) if resp.error_kind == "epoch_stale" => {
                    // 别的实例先改了策略：本轮未提交，拉取最新代际后换新的 request_id 重试
                    if let Some(fresh) = resp.policy.map(|policy| CachedServer {
                        instance_id: resp.instance_id, epoch: resp.epoch, policy,
                    }).or_else(|| get_privacy_state(db_path, 500)) {
                        cur = fresh;
                    } else {
                        return Err("隐私策略已被其他界面更新且服务暂时不可用，请重试".into());
                    }
                    continue 'retry;
                }
                Some(resp) => {
                    return Err(if resp.message.is_empty() {
                        "服务端拒绝了隐私策略修改".into()
                    } else {
                        resp.message
                    });
                }
                None => {
                    std::thread::sleep(Duration::from_millis(60));
                }
            }
        }
        break;
    }
    Err("隐私策略未能与服务端确认，请稍后重试".into())
}

// C1: 修改、清除与权威回读串行执行，按点击顺序处理。
pub fn enqueue_policy_edit(db: std::path::PathBuf, edit: PolicyEdit) {
    type Job = (std::path::PathBuf, PolicyEdit);
    static EDITS: OnceLock<std::sync::mpsc::Sender<Job>> = OnceLock::new();
    let tx = EDITS.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        std::thread::spawn(move || {
            for (db, edit) in rx {
                let _guard = lock_usage_io();
                let clear = edit.clear_usage;
                let result = apply_policy_from_ui(&db, edit);
                if let Some(state) = get_privacy_state(&db, 500) {
                    accept_server(&state);
                }
                let msg = match result {
                    Ok(r) if clear => r.message,
                    Ok(_) => String::new(),
                    Err(e) if clear => format!("清除失败：{e}"),
                    Err(e) => format!("隐私设置未确认：{e}"),
                };
                refresh_settings(Some(msg));
            }
        });
        tx
    });
    if tx.send((db, edit)).is_err() {
        refresh_settings(Some("隐私设置线程已停止，未保存".into()));
    }
}

fn accept_server(state: &CachedServer) {
    policy_prefs_apply_local(&state.policy);
    store_shared(state);
}

fn refresh_settings(msg: Option<String>) {
    let _ = slint::invoke_from_event_loop(move || {
        crate::UI_PRIVACY_STATUS.with(|slot| {
            if let Some(ui) = slot.borrow().as_ref().and_then(|w| w.upgrade()) {
                let status = msg.unwrap_or_else(|| ui.get_privacy_status_text().to_string());
                let mut state = crate::build_privacy_settings_state(status);
                if let Some(s) = load_shared() {
                    state.record_window_titles = s.policy.record_window_titles;
                    state.usage_context_enabled = s.policy.usage_context_enabled;
                    state.privacy_mode = s.policy.privacy_mode;
                    state.usage_retention_days = s.policy.usage_retention_days as i32;
                }
                crate::settings::sync_privacy_state(&ui, &state);
            }
        });
    });
}

struct PendingUsage {
    snap: UsageContextSnapshot,
    instance_id: String,
    epoch: u64,
}

struct PendingBatch {
    attempts: u32,
    batch_id: String,
    instance_id: String,
    epoch: u64,
    events: Vec<UsageContextSnapshot>,
}

fn truncate_chars(s: &mut String, max_chars: usize) {
    if s.chars().count() > max_chars {
        *s = s.chars().take(max_chars).collect();
    }
}

// 单条过大时先裁减窗口数与字段长度，保证正常窗口事件不因个别超长标题卡死整批。
fn shrink_event(ev: &UsageContextSnapshot) -> UsageContextSnapshot {
    let mut out = ev.clone();
    if let Some(t) = out.fg_title.as_mut() {
        truncate_chars(t, 200);
    }
    if let Some(e) = out.fg_exe.as_mut() {
        truncate_chars(e, 200);
    }
    truncate_chars(&mut out.interaction_state, 32);
    out.visible.truncate(64);
    for row in &mut out.visible {
        truncate_chars(&mut row.title, 120);
    }
    out.closed_pids.truncate(128);
    out
}

fn batch_request_bytes(batch_id: &str, events: &[UsageContextSnapshot]) -> usize {
    let req = DataRequest::AppendUsageBatch {
        batch_id: batch_id.into(),
        instance_id: "0".repeat(48),
        epoch: u64::MAX,
        events: events.to_vec(),
        retention_days: u32::MAX,
    };
    serde_json::to_vec(&req).map(|v| v.len()).unwrap_or(usize::MAX)
}

// C1: 按 ≤64 条且序列化后 ≤48KB 双限制切批；单条超限先裁剪，裁剪后仍超则丢弃并返回丢弃数。
fn build_batches(items: &[PendingUsage]) -> (VecDeque<PendingBatch>, usize) {
    let mut out = VecDeque::new();
    let mut dropped = 0usize;
    let mut cur: Vec<UsageContextSnapshot> = Vec::new();
    let mut cur_iid = String::new();
    let mut cur_epoch = 0u64;

    let flush_cur = |out: &mut VecDeque<PendingBatch>, cur: &mut Vec<UsageContextSnapshot>, iid: &mut String, ep: &mut u64| {
        if cur.is_empty() {
            return;
        }
        let bid = new_token("batch-");
        out.push_back(PendingBatch {
            attempts: 0,
            batch_id: bid,
            instance_id: std::mem::take(iid),
            epoch: std::mem::take(ep),
            events: std::mem::take(cur),
        });
    };

    for item in items {
        if !cur.is_empty() && (cur.len() >= MAX_BATCH_EVENTS || cur_iid != item.instance_id || cur_epoch != item.epoch) {
            flush_cur(&mut out, &mut cur, &mut cur_iid, &mut cur_epoch);
        }
        if cur.is_empty() {
            cur_iid = item.instance_id.clone();
            cur_epoch = item.epoch;
        }
        let fits = |ev: &UsageContextSnapshot, existing: &[UsageContextSnapshot]| {
            let mut trial = existing.to_vec();
            trial.push(ev.clone());
            batch_request_bytes("batch-0000000000000000-12345678", &trial) <= MAX_BATCH_BYTES
        };
        if fits(&item.snap, &cur) {
            cur.push(item.snap.clone());
        } else {
            let shrunk = shrink_event(&item.snap);
            if fits(&shrunk, &cur) {
                cur.push(shrunk);
            } else if !cur.is_empty() {
                flush_cur(&mut out, &mut cur, &mut cur_iid, &mut cur_epoch);
                cur_iid = item.instance_id.clone();
                cur_epoch = item.epoch;
                if fits(&shrunk, &[]) {
                    cur.push(shrunk);
                } else {
                    dropped += 1;
                }
            } else {
                dropped += 1;
            }
        }
    }
    flush_cur(&mut out, &mut cur, &mut cur_iid, &mut cur_epoch);
    (out, dropped)
}

// C1: 已组批和未组批事件共用容量和有效期。
fn trim_queue(pending: &mut Vec<PendingUsage>, ready: &mut VecDeque<PendingBatch>, now: i64) -> usize {
    let before = pending.len() + ready.iter().map(|b| b.events.len()).sum::<usize>();
    let fresh = |s: &UsageContextSnapshot| now.saturating_sub(s.ts_ms) <= MAX_PENDING_AGE_MS;
    pending.retain(|p| fresh(&p.snap));
    ready.retain(|b| !b.events.is_empty() && b.events.iter().all(fresh));
    let total = pending.len() + ready.iter().map(|b| b.events.len()).sum::<usize>();
    let mut excess = total.saturating_sub(MAX_PENDING_EVENTS);
    while excess > 0 {
        let Some(b) = ready.pop_front() else {
            pending.drain(..excess);
            break;
        };
        excess = excess.saturating_sub(b.events.len());
    }
    before - pending.len() - ready.iter().map(|b| b.events.len()).sum::<usize>()
}

fn local_recording(p: &skin::PrivacyPrefs) -> bool {
    p.usage_context_enabled && p.usage_context_consent && !p.privacy_mode
}

fn init_server_policy_if_needed(db_path: &Path) -> Option<CachedServer> {
    let resp = send_data_request(db_path, &DataRequest::GetPrivacyState, 600)?;
    if !resp.ok {
        return None;
    }
    if !resp.policy_initialized {
        let local = skin::saved_privacy_prefs();
        let edit = PolicyEdit {
            usage_context_enabled: Some(local.usage_context_enabled),
            usage_context_consent: Some(local.usage_context_consent),
            privacy_mode: Some(local.privacy_mode),
            record_window_titles: Some(local.record_window_titles),
            usage_retention_days: Some(local.usage_retention_days),
            clear_usage: false,
        };
        let req_id = new_token("init-");
        if let Some(r2) = send_data_request(
            db_path,
            &DataRequest::MutateUsagePolicy {
                request_id: req_id,
                instance_id: resp.instance_id.clone(),
                expected_epoch: resp.epoch,
                usage_context_enabled: edit.usage_context_enabled,
                usage_context_consent: edit.usage_context_consent,
                privacy_mode: edit.privacy_mode,
                record_window_titles: edit.record_window_titles,
                usage_retention_days: edit.usage_retention_days,
                clear_usage: false,
            },
            900,
        ) && r2.ok
        {
            let cs = CachedServer {
                instance_id: r2.instance_id,
                epoch: r2.epoch,
                policy: r2.policy.clone().unwrap_or_default(),
            };
            store_shared(&cs);
            return Some(cs);
        }
    }
    let cs = CachedServer {
        instance_id: resp.instance_id,
        epoch: resp.epoch,
        policy: resp.policy.unwrap_or_default(),
    };
    store_shared(&cs);
    Some(cs)
}

pub fn start(db_path: String, controller: Arc<DesktopProbeController>) {
    let spawned = std::thread::Builder::new()
        .name("usage-context".into())
        .spawn(move || collect_loop(&db_path, controller));
    if let Err(err) = spawned {
        log::warn!("使用场景采集线程没有启动: {err}");
    }
}

fn collect_loop(db_path: &str, controller: Arc<DesktopProbeController>) {
    let db_path = Path::new(db_path);
    let mut prev_visible = HashSet::new();
    let mut last = None;
    let mut last_record = Instant::now() - Duration::from_secs(120);
    let mut last_flush = Instant::now();
    let mut next_retry_at = Instant::now();
    let mut retry_delay = Duration::from_secs(5);
    let mut pending: Vec<PendingUsage> = Vec::new();
    let mut ready: VecDeque<PendingBatch> = VecDeque::new();
    let mut dropped_total: u64 = 0;
    let mut reported = false;
    let mut last_probe_prefs: Option<find_stutter_core::power::ProbePrefs> = None;
    let mut last_purge_days: Option<u32> = None;
    let mut sync: Option<CachedServer> = None;
    let mut last_sync = Instant::now();

    loop {
        let probe_prefs = skin::saved_stutter_probe_prefs();
        if last_probe_prefs != Some(probe_prefs) {
            let req = DataRequest::SetProbePrefs {
                enabled: probe_prefs.enabled,
                ac_only: probe_prefs.ac_only,
            };
            if send_data_request(db_path, &req, 150).is_some_and(|r| r.ok) {
                last_probe_prefs = Some(probe_prefs);
            }
        }

        {
            let _guard = lock_usage_io();
            let mut latest = load_shared();
            if latest.is_none() {
                latest = init_server_policy_if_needed(db_path);
            } else if last_sync.elapsed() >= Duration::from_secs(10) {
                last_sync = Instant::now();
                if let Some(server) = get_privacy_state(db_path, 300) {
                    latest = Some(server);
                }
            }
            if let Some(server) = latest
                && sync.as_ref().is_none_or(|s| s.instance_id != server.instance_id || s.epoch != server.epoch)
            {
                accept_server(&server);
                ready.retain(|b| b.instance_id == server.instance_id && b.epoch == server.epoch);
                pending.retain(|p| p.instance_id == server.instance_id && p.epoch == server.epoch);
                last = None;
                prev_visible.clear();
                next_retry_at = Instant::now();
                retry_delay = Duration::from_secs(5);
                sync = Some(server);
                refresh_settings(None);
            }
        }

        let cur_prefs = skin::saved_privacy_prefs();
        let recording = local_recording(&cur_prefs)
            && sync.as_ref().is_some_and(|s| s.policy.recording_allowed());
        if recording {
            let titles_ok = cur_prefs.record_window_titles
                && sync.as_ref().is_some_and(|s| s.policy.titles_allowed());
            let snap = sample_usage_context(&prev_visible, titles_ok);
            let next_visible: HashSet<u32> = snap.visible.iter().map(|row| row.pid).collect();
            let elapsed = last_record.elapsed().as_millis() as u64;
            if usage_context_should_record(last.as_ref(), &snap, elapsed) {
                prev_visible = next_visible;
                last = Some(snap.clone());
                last_record = Instant::now();
                if let Some(s) = &sync {
                    pending.push(PendingUsage { snap, instance_id: s.instance_id.clone(), epoch: s.epoch });
                }
            } else {
                prev_visible = next_visible;
            }
        } else {
            prev_visible.clear();
            last = None;
            pending.clear();
            ready.clear();
            last_flush = Instant::now();
        }

        // C1: 内存积压上限与时长上限，超出丢弃最旧记录并累计丢失计数。
        let now_wall_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        dropped_total = dropped_total.saturating_add(trim_queue(&mut pending, &mut ready, now_wall_ms) as u64);

        let flush_due = (!ready.is_empty() || !pending.is_empty())
            && Instant::now() >= next_retry_at
            && (pending.len() >= 32 || ready.len() >= 4 || last_flush.elapsed() >= Duration::from_secs(60));
        if flush_due {
            let _guard = lock_usage_io();
            let latest_prefs = skin::saved_privacy_prefs();
            if !local_recording(&latest_prefs) {
                pending.clear();
                ready.clear();
                last_flush = Instant::now();
            } else if let Some(s) = &sync {
                // 先把当前 pending 中同代际的部分建成批次并入 ready 队尾，旧代际丢弃
                let (matching, stale_count) = partition_pending(&pending, &s.instance_id, s.epoch);
                if stale_count > 0 {
                    dropped_total = dropped_total.saturating_add(stale_count as u64);
                    log::warn!("使用场景丢弃 {stale_count} 条旧隐私代际缓存（累计丢失 {dropped_total}）");
                }
                pending.clear();
                if !matching.is_empty() {
                    let (built, dropped_oversize) = build_batches(&matching);
                    if dropped_oversize > 0 {
                        dropped_total = dropped_total.saturating_add(dropped_oversize as u64);
                        log::warn!("使用场景丢弃 {dropped_oversize} 条超大单记录（累计丢失 {dropped_total}）");
                    }
                    ready.extend(built);
                }

                let mut sent_batches = 0usize;
                let mut need_resync = None;
                while sent_batches < 8 {
                    let Some(front) = ready.front() else { break };
                    // 策略/代际在 flush 锁内再次核对
                    if front.instance_id != s.instance_id || front.epoch != s.epoch {
                        ready.pop_front();
                        continue;
                    }
                    let req = DataRequest::AppendUsageBatch {
                        batch_id: front.batch_id.clone(),
                        instance_id: front.instance_id.clone(),
                        epoch: front.epoch,
                        events: front.events.clone(),
                        retention_days: latest_prefs.usage_retention_days,
                    };
                    match send_data_request(db_path, &req, 500) {
                        Some(r) if r.ok => {
                            ready.pop_front();
                            sent_batches += 1;
                            next_retry_at = Instant::now();
                            last_flush = Instant::now();
                            reported = false;
                            retry_delay = Duration::from_secs(5);
                        }
                        Some(r) if r.error_kind == "epoch_stale" || r.error_kind == "policy_disabled" => {
                            need_resync = Some(r);
                            break;
                        }
                        Some(r) if r.error_kind == "bad_request" => {
                            // 参数类永久错误：丢弃该坏批并继续后续批次，不卡死队列
                            let n = front.events.len();
                            ready.pop_front();
                            dropped_total = dropped_total.saturating_add(n as u64);
                            log::warn!("使用场景丢弃服务端拒收的坏批次 {n} 条: {}（累计丢失 {dropped_total}）", r.message);
                        }
                        _ => {
                            let batch = ready.front_mut().unwrap();
                            batch.attempts += 1;
                            if batch.attempts >= 8 {
                                dropped_total += batch.events.len() as u64;
                                ready.pop_front();
                                log::warn!("使用场景重试耗尽，累计丢失 {dropped_total} 条");
                                retry_delay = Duration::from_secs(5);
                                continue;
                            }
                            // 临时失败/超时：保留队首且 batch_id 不变，退避后原样重试（服务端去重）
                            next_retry_at = Instant::now() + retry_delay;
                            retry_delay = (retry_delay * 2).min(Duration::from_secs(60));
                            if !reported {
                                log::warn!("使用场景落盘失败：后台服务未就绪或暂时不可用，将按原批次重试");
                                reported = true;
                            }
                            break;
                        }
                    }
                }
                if let Some(r) = need_resync {
                    ready.clear();
                    pending.clear();
                    sync = r.policy.map(|policy| CachedServer {
                        policy, instance_id: r.instance_id, epoch: r.epoch,
                    }).or_else(|| get_privacy_state(db_path, 300));
                    if let Some(server) = &sync {
                        accept_server(server);
                        refresh_settings(None);
                    }
                }
            }
        }

        if last_purge_days != Some(cur_prefs.usage_retention_days) {
            let req = DataRequest::PurgeUsage {
                retention_days: cur_prefs.usage_retention_days,
            };
            if send_data_request(db_path, &req, 150).is_some_and(|r| r.ok) {
                last_purge_days = Some(cur_prefs.usage_retention_days);
            }
        }

        let gate = controller.power_gate();
        match gate.wait_or_block(Duration::from_secs(2), || {
            gate.in_standby() || controller.is_clean_paused()
        }) {
            WaitOutcome::Stopped => {
                if !ready.is_empty() || !pending.is_empty() {
                    let _guard = lock_usage_io();
                    if local_recording(&skin::saved_privacy_prefs())
                        && let Some(s) = &sync
                        && s.policy.recording_allowed()
                    {
                        let (matching, _) = partition_pending(&pending, &s.instance_id, s.epoch);
                        let (extra, _) = build_batches(&matching);
                        ready.extend(extra);
                        if let Some(front) = ready.front() {
                            let req = DataRequest::AppendUsageBatch {
                                batch_id: front.batch_id.clone(),
                                instance_id: front.instance_id.clone(),
                                epoch: front.epoch,
                                events: front.events.clone(),
                                retention_days: skin::saved_privacy_prefs().usage_retention_days,
                            };
                            let _ = send_data_request(db_path, &req, 500);
                        }
                    }
                }
                break;
            }
            WaitOutcome::ResumedFromBlock | WaitOutcome::Elapsed => {}
        }
    }
}

fn partition_pending(
    items: &[PendingUsage],
    instance_id: &str,
    epoch: u64,
) -> (Vec<PendingUsage>, usize) {
    let mut keep = Vec::new();
    let mut stale = 0usize;
    for p in items {
        if p.instance_id == instance_id && p.epoch == epoch {
            keep.push(PendingUsage {
                snap: p.snap.clone(),
                instance_id: p.instance_id.clone(),
                epoch: p.epoch,
            });
        } else {
            stale += 1;
        }
    }
    (keep, stale)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_epoch_or_privacy_off_discards_pending_usage() {
        let before = LOCAL_POLICY_SEQ.load(Ordering::Acquire);
        let next = begin_clear_epoch();
        assert!(next > before);
        assert_eq!(LOCAL_POLICY_SEQ.load(Ordering::Acquire), next);
        assert!(usage_still_current(true, next, next));
        assert!(!usage_still_current(false, next, next));
        assert!(!usage_still_current(true, next, next + 1));
    }

    fn sample_with_title(n: usize, title_len: usize) -> PendingUsage {
        let mut visible = Vec::new();
        for i in 0..n {
            visible.push(find_stutter_core::win32::VisiblePid {
                pid: i as u32 + 1,
                minimized: false,
                title: "窗".repeat(title_len),
            });
        }
        PendingUsage {
            snap: UsageContextSnapshot {
                ts_ms: 1000,
                fg_pid: Some(1),
                fg_exe: Some("app.exe".into()),
                fg_title: Some("标题".repeat(title_len)),
                fg_minimized: false,
                user_idle_ms: 0,
                interaction_state: "active".into(),
                visible,
                closed_pids: vec![1, 2, 3],
            },
            instance_id: "srv-1".into(),
            epoch: 7,
        }
    }

    // C1: 积压超过 64 条时分批且每批不超过 48KB，能逐批恢复落盘。
    #[test]
    fn backlog_splits_by_count_and_bytes_without_stuck_batches() {
        let items: Vec<PendingUsage> = (0..150).map(|_| sample_with_title(20, 100)).collect();
        let (batches, dropped) = build_batches(&items);
        assert_eq!(dropped, 0, "正常事件不应被裁剪丢弃");
        assert!(batches.len() >= 3);
        let total: usize = batches.iter().map(|b| b.events.len()).sum();
        assert_eq!(total, 150);
        for b in &batches {
            assert!(b.events.len() <= MAX_BATCH_EVENTS);
            assert!(batch_request_bytes(&b.batch_id, &b.events) <= MAX_BATCH_BYTES);
            assert_eq!(b.epoch, 7);
        }
    }

    // C1: 已组批和未组批事件共用容量和有效期。
    #[test]
    fn shared_queue_bound_and_expiry() {
        let (mut ready, _) = build_batches(&[sample_with_title(1, 1), sample_with_title(1, 2)]);
        let mut pending: Vec<_> = (0..511).map(|_| sample_with_title(1, 1)).collect();
        assert_eq!(trim_queue(&mut pending, &mut ready, 1000), 2);
        assert!(ready.is_empty());
        assert_eq!(trim_queue(&mut pending, &mut ready, 1001 + MAX_PENDING_AGE_MS), 511);
        assert!(ready.is_empty() && pending.is_empty());
    }

    // C1: 单条窗口标题极多时裁剪窗口数和标题长度后仍能装进批次；超大字段不造成永久卡死。
    #[test]
    fn oversized_event_is_shrunk_or_counted_not_stuck() {
        let huge = sample_with_title(512, 1024);
        let (batches, dropped) = build_batches(std::slice::from_ref(&huge));
        assert_eq!(batches.iter().map(|b| b.events.len()).sum::<usize>() + dropped, 1);
        for b in &batches {
            assert!(batch_request_bytes(&b.batch_id, &b.events) <= MAX_BATCH_BYTES);
            assert!(b.events[0].visible.len() <= 64);
        }
    }

    // C1: 采集时 epoch 被记录并保留，epoch 不同的缓存与当前代际分区时不混入。
    #[test]
    fn stale_generation_items_partitioned_out_not_retagged() {
        let mut old = sample_with_title(1, 10);
        old.epoch = 6;
        let cur = sample_with_title(1, 10);
        let (keep, stale) = partition_pending(&[old, cur], "srv-1", 7);
        assert_eq!(stale, 1);
        assert_eq!(keep.len(), 1);
        assert_eq!(keep[0].epoch, 7);
    }
}
