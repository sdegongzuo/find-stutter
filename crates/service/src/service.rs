use find_stutter_core::desktop_probe_shm::{
    DesktopControlFlags, DesktopIncidentKind, DesktopHost, DesktopProbeSnapshot,
};
use find_stutter_core::detector::{ExternalFreezeInput, ExternalFreezeSignal};
use find_stutter_core::power::{
    read_persisted_probe_prefs, PowerGate, ProbePolicy, ProbePrefs, WaitOutcome,
};
use find_stutter_core::software_root_cause::{
    enrich_software_causes, is_whitelisted_win_event, map_win_event, merge_software_causes,
    software_cause_text,
};
use find_stutter_core::win32::{
    query_unbiased_interrupt_time_ms, read_system_windows_events, read_windows_events,
    snapshot_process_modules,
};
use find_stutter_core::types::{CauseKind, ProcessModule, WindowsEventRecord};
use find_stutter_core::resource_history::{ClosedMinute, MinuteHistory};
use find_stutter_core::resource_store::{
    cleanup_db_file, write_deep_batch, write_minute_with_cache, write_snapshots_with_cache,
    DeepSnapshotGate, DeepSnapshotWrite, InstanceWriteCache,
};
use find_stutter_core::resource_track::{IngestInput, PersistSnapshot, ResourceTracker};
use find_stutter_core::{Collector, Config, Detector, Logger, StackSampler};
use log::{error, info, warn};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
#[cfg(windows)]
use std::sync::{Arc, Mutex};

#[cfg(windows)]
use std::ffi::OsString;
#[cfg(windows)]
use windows_service::define_windows_service;
#[cfg(windows)]
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
    ServiceType,
};
#[cfg(windows)]
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
#[cfg(windows)]
use windows_service::service_dispatcher;


pub const SERVICE_NAME: &str = "FindStutter";

// C28: SCM 服务的固定数据库由 default_db_path() 决定，不保留也不应用外部 --db 覆盖。

pub const SERVICE_DISPLAY_NAME: &str = "Find Stutter Monitor";

static RUNNING: AtomicBool = AtomicBool::new(true);
static ACTIVE_POWER_GATE: OnceLock<Mutex<Option<Arc<PowerGate>>>> = OnceLock::new();

fn active_power_gate_slot() -> &'static Mutex<Option<Arc<PowerGate>>> {
    ACTIVE_POWER_GATE.get_or_init(|| Mutex::new(None))
}

// C32, C33: 服务侧运行期高频探针策略（从持久化偏好初始化，并实时同步 GUI 共享内存控制位）
struct ServiceProbeState {
    enabled: AtomicBool,
    ac_only: AtomicBool,
    clean_paused: AtomicBool,
}

impl ServiceProbeState {
    fn new(prefs: ProbePrefs) -> Self {
        Self {
            enabled: AtomicBool::new(prefs.enabled),
            ac_only: AtomicBool::new(prefs.ac_only),
            clean_paused: AtomicBool::new(false),
        }
    }

    fn policy(&self) -> ProbePolicy {
        ProbePolicy {
            enabled: self.enabled.load(Ordering::Acquire),
            ac_only: self.ac_only.load(Ordering::Acquire),
            clean_paused: self.clean_paused.load(Ordering::Acquire),
        }
    }

    fn apply_control(&self, ctrl: DesktopControlFlags, probe_alive: bool) -> bool {
        if !ctrl.has_prefs {
            return false;
        }
        let target_clean = ctrl.clean_paused && probe_alive;
        let changed_en = self.enabled.swap(ctrl.probe_enabled, Ordering::AcqRel) != ctrl.probe_enabled;
        let changed_ac = self.ac_only.swap(ctrl.probe_ac_only, Ordering::AcqRel) != ctrl.probe_ac_only;
        let changed_clean = self.clean_paused.swap(target_clean, Ordering::AcqRel) != target_clean;
        changed_en || changed_ac || changed_clean
    }
}

fn net_status_change(prev: bool, now: bool) -> Option<bool> {
    (prev != now).then_some(now)
}


const NET_IDLE_KEEPALIVE_SECS: i64 = 120;

fn filter_net_rows(
    now_ts: i64,
    rates: &[find_stutter_core::NetRate],
    last_written: &mut HashMap<(u32, u64), (i64, bool)>,
) -> Vec<find_stutter_core::logger::ProcessNetRow> {
    let mut out = Vec::new();
    for r in rates {
        let active = r.sent_bps > 0 || r.recv_bps > 0;
        let key = (r.pid, r.process_start_100ns);
        let (prev_ts, was_active) = last_written.get(&key).copied().unwrap_or((i64::MIN, false));
        let due = active
            || was_active
            || prev_ts == i64::MIN
            || now_ts.saturating_sub(prev_ts) >= NET_IDLE_KEEPALIVE_SECS;
        if due {
            last_written.insert(key, (now_ts, active));
            out.push(find_stutter_core::logger::ProcessNetRow {
                pid: r.pid,
                session_id: r.session_id,
                process_start_100ns: r.process_start_100ns,
                sent_bps: r.sent_bps,
                recv_bps: r.recv_bps,
                sent_session_total_bytes: r.sent_session_total_bytes,
                recv_session_total_bytes: r.recv_session_total_bytes,
            });
        }
    }
    out
}


pub fn diag_log(msg: &str) {
    use std::io::Write;
    let dir = match std::env::current_exe() {
        Ok(me) => me.parent().map(|p| p.to_path_buf()),
        Err(_) => None,
    };
    let path = match dir {
        Some(d) => d.join("find-stutter-service.diag.log"),
        None => return,
    };
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(
            f,
            "[{}] [{}] {}",
            chrono::Utc::now().to_rfc3339(),
            std::process::id(),
            msg
        );
    }
}


const DESKTOP_PROBE_STALE_MS: i64 = 5_000;
const DESKTOP_INCIDENT_MAX_AGE_MS: i64 = 30_000;
const WIN_EVENT_POLL_INTERVAL_TICKS: u64 = 5;
const WIN_EVENT_POLL_MAX_LOOKBACK_SECS: i64 = 30;

fn format_ui_frozen_detail(proc_name: &str, window_title: &str, duration_ms: u64) -> String {
    let name = if proc_name.is_empty() {
        "前台窗口"
    } else {
        proc_name
    };
    let secs = duration_ms as f64 / 1000.0;
    let title = window_title.trim();
    if title.is_empty() {
        format!("UI frozen: {name} 无响应 {secs:.1}s")
    } else {
        let short: String = title.chars().take(36).collect();
        format!("UI frozen: {name} 无响应 {secs:.1}s（{short}）")
    }
}

fn format_desktop_freeze_detail(duration_ms: u64) -> String {
    let secs = duration_ms as f64 / 1000.0;
    format!("System freeze: 桌面交互冻结 {secs:.1}s（鼠标/窗口消息阻塞）")
}

fn build_desktop_signal(
    kind: DesktopIncidentKind,
    onset_unix_ms: i64,
    duration_ms: u64,
    pid: u32,
    proc_name: &str,
    window_title: &str,
) -> ExternalFreezeSignal {
    match kind {
        DesktopIncidentKind::UiFrozen => ExternalFreezeSignal {
            kind: CauseKind::UiFrozen,
            onset_unix_ms,
            duration_ms,
            detail: format_ui_frozen_detail(proc_name, window_title, duration_ms),
            pid: (pid > 0).then_some(pid),
            proc_name: (!proc_name.is_empty()).then(|| proc_name.to_string()),
        },
        DesktopIncidentKind::DesktopFreeze => ExternalFreezeSignal {
            kind: CauseKind::SystemFreeze,
            onset_unix_ms,
            duration_ms,
            detail: format_desktop_freeze_detail(duration_ms),
            pid: None,
            proc_name: None,
        },
    }
}

// C29, C30: 将 Session 1 共享内存里的桌面冻结与前台无响应信号转为检测器统一输入
fn extract_desktop_signals(
    snap: &DesktopProbeSnapshot,
    now_unix_ms: i64,
    last_probe_pid: &mut u32,
    last_seq: &mut u64,
    allow_title: bool,
) -> (Option<ExternalFreezeSignal>, Vec<ExternalFreezeSignal>) {
    if snap.probe_pid != 0 && snap.probe_pid != *last_probe_pid {
        *last_probe_pid = snap.probe_pid;
        *last_seq = 0;
    }

    let fresh = now_unix_ms.saturating_sub(snap.heartbeat_ms) <= DESKTOP_PROBE_STALE_MS;
    let active = if fresh {
        snap.active.kind.map(|kind| {
            build_desktop_signal(
                kind,
                snap.active.onset_unix_ms,
                snap.active.duration_ms,
                snap.active.pid,
                &snap.active.proc_name,
                if allow_title { &snap.active.window_title } else { "" },
            )
        })
    } else {
        None
    };

    let mut completed = Vec::new();
    for inc in &snap.incidents {
        if inc.seq <= *last_seq {
            continue;
        }
        *last_seq = inc.seq;
        if now_unix_ms.saturating_sub(inc.onset_unix_ms) > DESKTOP_INCIDENT_MAX_AGE_MS {
            continue;
        }
        completed.push(build_desktop_signal(
            inc.kind,
            inc.onset_unix_ms,
            inc.duration_ms,
            inc.pid,
            &inc.proc_name,
            if allow_title { &inc.window_title } else { "" },
        ));
    }
    (active, completed)
}

// C29, C30, C31, C32, C33: 后台服务侧独立调度看门狗（现代待机、电池自动停、手动关闭或纯净模式时零唤醒阻塞）
fn start_scheduler_watchdog(
    threshold_ms: u64,
    power_gate: Arc<PowerGate>,
    probe_state: Arc<ServiceProbeState>,
) -> std::sync::mpsc::Receiver<(i64, u64)> {
    let (tx, rx) = std::sync::mpsc::sync_channel::<(i64, u64)>(8);
    let threshold = threshold_ms.max(400);
    let _ = std::thread::Builder::new()
        .name("service-sched-watchdog".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            const STEP_MS: u64 = 200;
            let mut prev = query_unbiased_interrupt_time_ms();
            while RUNNING.load(Ordering::SeqCst) {
                match power_gate.wait_or_block(Duration::from_millis(STEP_MS), || {
                    !power_gate.should_run_probe(probe_state.policy())
                }) {
                    WaitOutcome::Stopped => break,
                    WaitOutcome::ResumedFromBlock => {
                        prev = query_unbiased_interrupt_time_ms();
                        continue;
                    }
                    WaitOutcome::Elapsed => {}
                }
                if !RUNNING.load(Ordering::SeqCst) {
                    break;
                }
                let cur = query_unbiased_interrupt_time_ms();
                if let (Some(p), Some(c)) = (prev, cur) {
                    let actual = c.saturating_sub(p);
                    let stall = actual.saturating_sub(STEP_MS);
                    if stall >= threshold {
                        let onset_ms = chrono::Utc::now()
                            .timestamp_millis()
                            .saturating_sub(stall as i64);
                        let _ = tx.try_send((onset_ms, stall));
                    }
                }
                prev = cur;
            }
        });
    rx
}

// C29, C30: 将主动轮询到的严重 Windows 系统事件（显卡驱动 TDR / 磁盘 IO 超时 / WHEA）转为直接卡顿信号
fn critical_win_events_to_signals(
    events: &[WindowsEventRecord],
    service_start_secs: i64,
    seen: &mut std::collections::HashSet<(String, u32, i64)>,
) -> Vec<ExternalFreezeSignal> {
    let mut out = Vec::new();
    for ev in events {
        let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&ev.ts) else {
            continue;
        };
        let ts_secs = dt.timestamp();
        if ts_secs < service_start_secs {
            continue;
        }
        let Some(kind) = map_win_event(ev) else {
            continue;
        };
        if !matches!(
            kind,
            CauseKind::DriverTimeout | CauseKind::DiskIoError | CauseKind::HardwareError
        ) {
            continue;
        }
        // C29: 排除开机崩溃补记的 Kernel-Power 41，避免把上次异常断电算作本次卡顿
        if ev.provider.contains("Kernel-Power") && ev.win_event_id == 41 {
            continue;
        }
        let key = (ev.provider.clone(), ev.win_event_id, ts_secs);
        if !seen.insert(key) {
            continue;
        }
        let duration_ms = match kind {
            CauseKind::DriverTimeout => 2_000,
            CauseKind::DiskIoError => 3_000,
            _ => 1_500,
        };
        out.push(ExternalFreezeSignal {
            kind,
            onset_unix_ms: dt.timestamp_millis(),
            duration_ms,
            detail: software_cause_text(kind, &[]),
            pid: None,
            proc_name: None,
        });
    }
    if seen.len() > 128 {
        let cutoff = chrono::Utc::now().timestamp() - 3600;
        seen.retain(|(_, _, ts)| *ts >= cutoff);
    }
    out
}

fn start_deep_worker(
    done_tx: std::sync::mpsc::SyncSender<DeepSnapshotWrite>,
) -> Option<(
    std::sync::mpsc::SyncSender<find_stutter_core::resource_store::DeepSnapshotRequest>,
    std::thread::JoinHandle<()>,
)> {
    let (job_tx, job_rx) = std::sync::mpsc::sync_channel::<
        find_stutter_core::resource_store::DeepSnapshotRequest,
    >(8);
    let handle = std::thread::Builder::new()
        .name("deep-snapshot".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            while let Ok(req) = job_rx.recv() {
                for target in req.targets {
                    let collected = find_stutter_core::win32::collect_deep_snapshot(target.pid, req.include_handles);
                    let ts_ms = chrono::Utc::now().timestamp_millis();
                    let row = find_stutter_core::resource_store::deep_write_from_collect(
                        &req.track_key,
                        &target,
                        req.phase,
                        ts_ms,
                        &collected,
                    );
                    let _ = done_tx.try_send(row);
                }
            }
        })
        .ok()?;
    Some((job_tx, handle))
}

pub fn run_foreground(config: Config) -> anyhow::Result<()> {
    run_foreground_inner(config, None::<fn() -> anyhow::Result<()>>)
}

fn run_foreground_inner<F: FnMut() -> anyhow::Result<()>>(
    config: Config,
    mut on_db_ready: Option<F>,
) -> anyhow::Result<()> {
    RUNNING.store(true, Ordering::SeqCst);
    info!(
        "find-stutter-service starting (interval={}ms, db={})",
        config.sampling.interval_ms, config.storage.db_path
    );
    diag_log(&format!(
        "run_foreground: starting, db={}, interval={}ms",
        config.storage.db_path, config.sampling.interval_ms
    ));

    diag_log("run_foreground: creating Collector");
    let mut collector = Collector::new();
    diag_log("run_foreground: Collector created");
    let mut detector = Detector::new(&config.detection);
    diag_log("run_foreground: Detector created");
    if let Err(e) = find_stutter_core::security::secure_service_db_path(std::path::Path::new(
        &config.storage.db_path,
    )) {
        diag_log(&format!(
            "run_foreground: refuse unprotected db path: {} ({e})",
            config.storage.db_path
        ));
        return Err(e);
    }
    let mut logger = match Logger::new(&config.storage) {
        Ok(l) => {
            diag_log(&format!("run_foreground: Logger created, db={}", config.storage.db_path));
            l
        }
        Err(e) => {
            diag_log(&format!("run_foreground: Logger::new FAILED: {}", e));
            return Err(e);
        }
    };

    // C3/C28: SQLite 打开与 schema 初始化成功后，必须先写入属于本实例的 seq=1 心跳，再向 SCM 报 Running。
    let instance_id = generate_instance_id();
    logger.write_instance_heartbeat(&instance_id, 1)?;
    diag_log(&format!("run_foreground: initial seq=1 heartbeat ok, instance_id={instance_id}"));
    if let Some(cb) = on_db_ready.as_mut() {
        cb()?;
    }


    diag_log("run_foreground: creating StackSampler（按需探测，首个卡顿事件时才启动内核会话）");
    let stack_sampler = std::sync::Arc::new(StackSampler::new());
    diag_log(&format!("run_foreground: StackSampler created, enabled={}", stack_sampler.enabled()));
    let worker_db = config.storage.db_path.clone();



    let next_net_session = find_stutter_core::net_tracer::NetSession::with_id(logger.next_net_session_id());


    if let Err(e) = logger.write_net_tracer_status_with_session(false, Some(next_net_session.id)) {
        warn!("persist net session before start failed: {}", e);
    }
    let mut net_tracer = find_stutter_core::NetTracer::start_with_session(next_net_session);

    let mut net_process_names = HashMap::new();

    let mut net_pid_names: HashMap<u32, String> = HashMap::new();
    let mut net_last_written: HashMap<(u32, u64), (i64, bool)> = HashMap::new();
    let mut latest_net_rates: Vec<find_stutter_core::NetRate> = Vec::new();
    let mut latest_net_ts: i64 = 0;
    let mut live_shm =
        find_stutter_core::live_shm::LiveShmWriter::create(std::path::Path::new(&config.storage.db_path));
    // 界面写入使用记录/偏好通过服务端数据管道落库，界面自身只读数据库
    let data_pipe_stop = std::sync::Arc::new(AtomicBool::new(false));
    {
        let db = config.storage.db_path.clone();
        let stop = data_pipe_stop.clone();
        let _ = std::thread::Builder::new()
            .name("service-data-pipe".into())
            .spawn(move || {
                find_stutter_core::service_data::serve_data_pipe(&db, stop);
            });
    }
    // C31, C32: 注册现代待机（S0）与插电/电池状态监听，确保待机零唤醒且电池模式自动停高频探针
    let (power_gate, _power_guard) = PowerGate::start_monitor();
    *active_power_gate_slot().lock().unwrap() = Some(Arc::clone(&power_gate));
    let init_probe_prefs = read_persisted_probe_prefs(std::path::Path::new(&config.storage.db_path));
    let probe_state = Arc::new(ServiceProbeState::new(init_probe_prefs));
    diag_log(&format!(
        "run_foreground: PowerGate active (on_battery={}, probe_enabled={}, probe_ac_only={})",
        power_gate.on_battery(),
        init_probe_prefs.enabled,
        init_probe_prefs.ac_only
    ));

    let desktop_host = {
        let state = Arc::clone(&probe_state);
        let gate = Arc::clone(&power_gate);
        DesktopHost::create(std::path::Path::new(&config.storage.db_path), move |ctrl, alive| {
            if state.apply_control(ctrl, alive) {
                gate.notify();
            }
        })?
    };
    let sched_watchdog_rx = start_scheduler_watchdog(
        config.detection.scheduler_freeze_threshold_ms as u64,
        Arc::clone(&power_gate),
        Arc::clone(&probe_state),
    );
    let mut last_desktop_probe_pid: u32 = 0;
    let mut last_desktop_seq: u64 = 0;
    let mut prev_unbiased_ms = query_unbiased_interrupt_time_ms();
    let service_start_secs = chrono::Utc::now().timestamp();
    let mut last_win_poll_secs = service_start_secs;
    let mut seen_critical_win_events: std::collections::HashSet<(String, u32, i64)> =
        std::collections::HashSet::new();


    let mut net_enabled = net_tracer.enabled();
    if let Err(e) = logger.write_net_tracer_status_with_session(net_enabled, Some(net_tracer.session().id)) {
        warn!("write_net_tracer_status failed: {}", e);
    }
    let net_session = net_tracer.session();
    diag_log(&format!(
        "run_foreground: NetTracer enabled={} session={} started_at={}",
        net_enabled, net_session.id, net_session.started_at_unix_secs
    ));


    let tick_ms = config.sampling.interval_ms.max(1);


    let net_instance_every = (60_000 / tick_ms).max(1);


    let net_status_every = (60_000 / tick_ms).max(1);


    let mut startup_seq: i64 = 1;
    find_stutter_core::win32::trim_process_memory();

    let tick = Duration::from_millis(config.sampling.interval_ms);
    let mut count: u64 = 0;
    let track_enabled = config.resource_track.enabled;
    if track_enabled
        && let Err(e) = logger.prepare_resource_track() {
            warn!("prepare resource track failed: {}", e);
        }
    let mut resource_cache = InstanceWriteCache::default();
    let mut pending_anomalies: Vec<PersistSnapshot> = Vec::new();
    let mut pending_deep: Vec<DeepSnapshotWrite> = Vec::new();
    let mut anomaly_reported = false;
    let (deep_done_tx, deep_done_rx) = std::sync::mpsc::sync_channel::<DeepSnapshotWrite>(16);
    let mut resource_tracker = ResourceTracker::new(config.resource_track.clone());
    let mut deep_gate = DeepSnapshotGate::default();
    let mut deep_job: Option<(
        std::sync::mpsc::SyncSender<find_stutter_core::resource_store::DeepSnapshotRequest>,
        std::thread::JoinHandle<()>,
    )> = None;
    let mut minute_history = MinuteHistory::new(
        config.sampling.interval_ms.max(1).min(u64::from(u32::MAX)) as u32,
        config.resource_track.max_sample_gap_ms.min(u64::from(u32::MAX)) as u32,
    );
    let mut held_minute: Option<ClosedMinute> = None;


    let mut handle_history: std::collections::HashMap<u32, Vec<u32>> = std::collections::HashMap::new();

    while RUNNING.load(Ordering::SeqCst) {
        count += 1;
        if count == 1 {
            diag_log("run_foreground: entering main loop, count=1");
        }


        if let Err(e) = logger.touch_heartbeat() {
            warn!("touch_heartbeat failed: {}", e);
            if count <= 3 {
                diag_log(&format!("run_foreground: tick={} touch_heartbeat failed: {}", count, e));
            }
        }


        // C29, C30: 先汇总本 tick 的桌面冻结、调度看门狗与关键系统事件信号，若刚发生短冻结则立刻触发进程快照采集
        let now_unix_ms = chrono::Utc::now().timestamp_millis();
        let cur_unbiased_ms = query_unbiased_interrupt_time_ms();
        let unbiased_dt_ms = match (prev_unbiased_ms, cur_unbiased_ms) {
            (Some(p), Some(c)) => Some(c.saturating_sub(p)),
            _ => None,
        };
        prev_unbiased_ms = cur_unbiased_ms;

        let mut active_freeze: Option<ExternalFreezeSignal> = None;
        let mut completed_freezes: Vec<ExternalFreezeSignal> = Vec::new();
        let title_epoch = find_stutter_core::service_data::with_title_epoch(|epoch| epoch);
        if let Some(snap) = desktop_host.read() {
            let allow_title = title_epoch.is_some() && snap.title_generation == title_epoch;
            let (act, done) = extract_desktop_signals(
                &snap,
                now_unix_ms,
                &mut last_desktop_probe_pid,
                &mut last_desktop_seq,
                allow_title,
            );
            active_freeze = act;
            completed_freezes.extend(done);
        }
        let clean_paused = probe_state.policy().clean_paused;
        if clean_paused {
            // C33: 纯净暂停模式下跳过全量采集、卡顿检测、网络聚合与写库，仅保活心跳与控制位同步，恢复时零延迟
            while sched_watchdog_rx.try_recv().is_ok() {}
            if power_gate.wait_or_block(tick, || {
                power_gate.in_standby() || probe_state.policy().clean_paused
            }) == WaitOutcome::Stopped {
                break;
            }
            last_win_poll_secs = chrono::Utc::now().timestamp();
            prev_unbiased_ms = query_unbiased_interrupt_time_ms();
            continue;
        }

        while let Ok((onset_ms, stall_ms)) = sched_watchdog_rx.try_recv() {
            let secs = stall_ms as f64 / 1000.0;
            completed_freezes.push(ExternalFreezeSignal {
                kind: CauseKind::SystemFreeze,
                onset_unix_ms: onset_ms,
                duration_ms: stall_ms,
                detail: format!("System freeze: 系统调度冻结 {secs:.1}s（整机无响应）"),
                pid: None,
                proc_name: None,
            });
        }
        if count.is_multiple_of(WIN_EVENT_POLL_INTERVAL_TICKS) {
            let now_secs = now_unix_ms / 1000;
            // C30: 回看窗口封顶 30 秒且仅扫 System 通道，避免休眠数小时唤醒后重扫整段休眠日志
            let poll_since = last_win_poll_secs
                .saturating_sub(2)
                .max(now_secs.saturating_sub(WIN_EVENT_POLL_MAX_LOOKBACK_SECS));
            let polled = read_system_windows_events(poll_since, now_secs);
            last_win_poll_secs = now_secs;
            completed_freezes.extend(critical_win_events_to_signals(
                &polled,
                service_start_secs,
                &mut seen_critical_win_events,
            ));
        }

        let need_proc_now = detector.needs_process_snapshot()
            || active_freeze.is_some()
            || !completed_freezes.is_empty();
        let refresh_net_instances = count.is_multiple_of(net_instance_every);
        let sample = if track_enabled {
            collector.collect_tracking(need_proc_now, refresh_net_instances)
        } else {
            collector.collect_with_process_refresh(need_proc_now, refresh_net_instances)
        };
        if track_enabled {
            resource_tracker.ingest(IngestInput {
                ts_ms: sample.timestamp.timestamp_millis(),
                processes_ok: collector.processes_ok(),
                rows: collector.process_rows(),
                cpu: collector.process_cpu(),
                cpu_known: collector.process_cpu_known(),
                sys_handles: collector.sys_handles(),
                sys_avail_bytes: collector.sys_avail_bytes(),
                sys_commit_bytes: collector.sys_commit_bytes(),
                process_count: collector.sampled_process_count(),
            });
            let batch = resource_tracker.take_snapshots();
            let now_ms = sample.timestamp.timestamp_millis();
            for snap in &batch {
                if let Some(req) = deep_gate.decide(snap, now_ms) {
                    if deep_job.is_none() {
                        deep_job = start_deep_worker(deep_done_tx.clone());
                    }
                    if let Some((job_tx, _)) = &deep_job
                        && job_tx.try_send(req).is_ok() {
                            deep_gate.mark(snap, now_ms);
                        }
                }
            }
            if !batch.is_empty() {
                pending_anomalies.extend(batch);
            }
            if !pending_anomalies.is_empty() {
                let written = write_snapshots_with_cache(
                    logger.conn(),
                    &mut pending_anomalies,
                    &mut anomaly_reported,
                    &mut resource_cache,
                );
                if !written.is_empty() {
                    resource_tracker.ack_sent(&written);
                }
            }
            while let Ok(row) = deep_done_rx.try_recv() {
                pending_deep.push(row);
            }
            if !pending_deep.is_empty() {
                write_deep_batch(logger.conn(), &mut pending_deep);
            }
            // C2: 只在整分钟封口时写库。进行中的这一分钟留在内存里，退出时再补写。
            if let Some(closed) = resource_tracker.feed_history(&mut minute_history) {
                if let Some(prev) = &held_minute
                    && prev.complete && prev.start_ms != closed.start_ms {
                        warn!("minute {} was not written before the next minute closed", prev.start_ms);
                    }
                held_minute = Some(closed);
            }
            if let Some(minute) = held_minute.take()
                && let Err(err) = write_minute_with_cache(logger.conn(), &minute, &mut resource_cache) {
                    warn!("minute history write failed: {err}");
                    held_minute = Some(minute);
                }
        }


        for p in &sample.top_processes {
            handle_history.entry(p.pid).or_default().push(p.handle_count.unwrap_or(0));
        }

        // C1: 检测器跨采样缓存原因，只允许当前代际在写库时补回当前信号的标题。
        let mut titled = Vec::new();
        for sig in active_freeze.iter_mut().chain(&mut completed_freezes) {
            if sig.kind == CauseKind::UiFrozen {
                let plain = format_ui_frozen_detail(sig.proc_name.as_deref().unwrap_or(""), "", sig.duration_ms);
                if plain != sig.detail {
                    titled.push((plain.clone(), std::mem::replace(&mut sig.detail, plain)));
                }
            }
        }
        let freeze_input = ExternalFreezeInput {
            active: active_freeze,
            completed: completed_freezes,
            unbiased_dt_ms,
        };
        for event in detector.analyze_with_signals(&sample, &freeze_input) {
            let culprits = event.culprits.clone();
            let onset_secs = event.onset_ts.map(|ms| ms / 1000).unwrap_or_else(|| {
                event.timestamp.timestamp()
            });

            let now_secs = chrono::Utc::now().timestamp();
            let since = onset_secs - config.detection.win_event_backtrack_secs as i64;
            let win_events: Vec<WindowsEventRecord> = read_windows_events(since, now_secs)
                .into_iter()
                .filter(is_whitelisted_win_event)
                .collect();
            let mut modules: Vec<ProcessModule> = Vec::new();
            for c in &culprits {
                modules.extend(snapshot_process_modules(c.pid, &c.name));
            }
            let sw = enrich_software_causes(
                &culprits,
                &win_events,
                &handle_history,
                config.detection.handle_leak_threshold,
                config.detection.handle_leak_growth_threshold,
                config.detection.gdi_leak_threshold,
            );
            let mut merged = merge_software_causes(event, sw);
            // C2: 记录事件起始时刻距本次开机的秒数（检测器不持有开机时间，由服务在落库前补齐）；读不到则保持 None
            merged.since_boot_secs = find_stutter_core::win32::uptime_secs()
                .map(|now_uptime| now_uptime.saturating_sub(merged.duration_ms / 1000));
            info!(
                "stutter detected: {:?} — {}",
                merged.severity,
                merged.causes.join(", ")
            );
            let result = find_stutter_core::service_data::with_title_epoch(|epoch| {
                if epoch.is_some() && epoch == title_epoch {
                    for cause in &mut merged.causes {
                        if let Some((_, full)) = titled.iter().find(|(plain, _)| plain == cause) {
                            cause.clone_from(full);
                        }
                    }
                }
                logger.write_event(&merged)
            });
            match result {
                Ok(event_id) => {
                    let sampler = std::sync::Arc::clone(&stack_sampler);
                    let db_for_etw = worker_db.clone();
                    let _ = std::thread::Builder::new()
                        .name("etw-sample".into())
                        .stack_size(256 * 1024)
                        .spawn(move || {
                            let (samples, stats) = sampler.sample_with_stats(&culprits);
                            let mut line = format!(
                                "etw-worker: event={} culprits={} raw_frames={} hotspots={}",
                                event_id, stats.culprits, stats.raw_frames, stats.hotspots
                            );
                            if let Some(reason) = sampler.disabled_reason() {
                                line.push_str(&format!(" reason={}", reason));
                            }
                            diag_log(&line);
                            if !samples.is_empty()
                                && let Err(e) =
                                    Logger::write_stack_samples(&db_for_etw, event_id, &samples)
                                {
                                    warn!("ETW worker: write_stack_samples failed: {}", e);
                                }
                        });
                    if let Err(e) = logger.write_software_root_cause_data(
                        event_id,
                        &modules,
                        &win_events,
                        &Vec::new(),
                    ) {
                        warn!("write_software_root_cause_data failed: {}", e);
                    }
                }
                Err(e) => warn!("write_event failed: {}", e),
            }
        }
        if !detector.needs_process_snapshot() {
            handle_history.clear();
        }


        let net_now_enabled = net_tracer.enabled();
        if let Some(now_enabled) = net_status_change(net_enabled, net_now_enabled) {

            net_enabled = now_enabled;
            if let Err(e) = logger.write_net_tracer_status(net_enabled) {
                warn!("write_net_tracer_status failed: {}", e);
            }
            if net_enabled {
                diag_log(&format!("run_foreground: tick={} NetTracer 恢复可用", count));
            } else {
                warn!("ETW 网络采集已中断（消费线程退出），网络列改为「—」");
                diag_log(&format!(
                    "run_foreground: tick={} NetTracer 不可用（会话中断或初始化失败）",
                    count
                ));
            }
        }
        if net_enabled {


            let instance_snapshot = refresh_net_instances.then(|| collector.process_instances());


            let net_tick = net_tracer.take_rates(instance_snapshot.as_ref());
            if !net_tick.reused_pids.is_empty() {
                net_process_names.retain(|(pid, _), _| !net_tick.reused_pids.contains(pid));
                net_last_written.retain(|(pid, _), _| !net_tick.reused_pids.contains(pid));
                for pid in &net_tick.reused_pids {
                    net_pid_names.remove(pid);
                }
                diag_log(&format!(
                    "run_foreground: tick={} 检测到 pid 复用（{} 个），已重置累计基线",
                    count,
                    net_tick.reused_pids.len()
                ));
            }
            if !net_tick.rates.is_empty() {
                let ts = sample.timestamp.timestamp();
                latest_net_ts = ts;
                latest_net_rates = net_tick.rates.clone();
                let rows = filter_net_rows(ts, &net_tick.rates, &mut net_last_written);
                if !rows.is_empty() {
                    logger.write_process_net(ts, &rows);
                }
                let active: Vec<_> = net_tick
                    .rates
                    .iter()
                    .filter(|rate| {
                        rate.sent_delta_bytes != 0
                            || rate.recv_delta_bytes != 0
                            || rate.local_sent_delta_bytes != 0
                            || rate.local_recv_delta_bytes != 0
                    })
                    .collect();
                let unnamed: Vec<_> = active
                    .iter()
                    .filter(|rate| {
                        !net_process_names.contains_key(&(rate.pid, rate.process_start_100ns))
                            && !net_pid_names.contains_key(&rate.pid)
                    })
                    .map(|rate| rate.pid)
                    .collect();
                let resolved = find_stutter_core::net_tracer::process_names_for(&unnamed);
                for ((pid, _), name) in resolved.iter() {
                    net_pid_names.insert(*pid, name.clone());
                }
                net_process_names.extend(resolved);
                let day = sample.timestamp.with_timezone(&chrono::Local).date_naive();
                let local_sent: u64 = active.iter().map(|r| r.local_sent_delta_bytes).sum();
                let local_recv: u64 = active.iter().map(|r| r.local_recv_delta_bytes).sum();
                for rate in active {
                    let name = net_process_names
                        .get(&(rate.pid, rate.process_start_100ns))
                        .or_else(|| net_pid_names.get(&rate.pid))
                        .map_or("", String::as_str);
                    logger.record_daily_process_traffic(day, name, rate.sent_delta_bytes, rate.recv_delta_bytes);
                }
                logger.record_daily_local_traffic(day, local_sent, local_recv);
            }
            if let Some(alive) = instance_snapshot.as_ref() {


                net_tracer.retain_alive(&|pid| alive.contains_key(&pid));
                net_process_names.retain(|(pid, start), _| alive.get(pid) == Some(start));
                net_last_written.retain(|(pid, start), _| alive.get(pid) == Some(start));
                net_pid_names.retain(|pid, _| alive.contains_key(pid));
            }
            if count.is_multiple_of(net_status_every)
                && let Err(e) = logger.write_net_tracer_status(net_enabled) {
                    warn!("write_net_tracer_status failed: {}", e);
                }
        } else if refresh_net_instances {

            let alive = collector.process_instances();
            net_tracer.retain_alive(&|pid| alive.contains_key(&pid));
            net_process_names.retain(|(pid, start), _| alive.get(pid) == Some(start));
            net_last_written.retain(|(pid, start), _| alive.get(pid) == Some(start));
            net_pid_names.retain(|pid, _| alive.contains_key(pid));
        }


        let mut live_sample = sample.clone();
        live_sample.top_processes = Vec::new();
        if let Err(e) = logger.write_sample(sample) {
            warn!("write_sample failed: {}", e);
            if count <= 3 {
                diag_log(&format!("run_foreground: tick={} write_sample failed: {}", count, e));
            }
        }

        // 启动确认第二阶段：第一轮真实采集落库后推进 startup_seq 到 2；不新增常驻定时器，纯净暂停/S0 时不触发。
        if startup_seq < 2 && !power_gate.in_standby() {
            match logger
                .flush()
                .and_then(|_| logger.write_instance_heartbeat(&instance_id, 2))
            {
                Ok(()) => {
                    startup_seq = 2;
                    diag_log("run_foreground: startup heartbeat advanced to seq=2");
                }
                Err(e) => {
                    warn!("advance startup heartbeat to seq=2 failed: {}", e);
                    diag_log(&format!("run_foreground: startup_seq=2 failed: {}", e));
                }
            }
        }
        if live_shm.as_ref().is_some_and(|writer| !writer.is_owner_valid()) {
            live_shm = None;
        }
        if live_shm.is_none() {
            // 登录前无交互用户 SID 时暂不创建共享内存，登录后自动补建
            live_shm = find_stutter_core::live_shm::LiveShmWriter::create(std::path::Path::new(
                &config.storage.db_path,
            ));
        }
        if let Some(shm) = live_shm.as_mut() {
            let (ymd, u_sent, u_recv) = logger.unflushed_today_traffic();
            shm.publish(
                &live_sample,
                net_enabled,
                net_tracer.session().id,
                u_sent,
                u_recv,
                ymd,
                latest_net_ts,
                &latest_net_rates,
            );
        }

        if count == 150 || count.is_multiple_of(600) {
            find_stutter_core::win32::trim_process_memory();
        }
        if count.is_multiple_of(3600) {
            if let Err(e) = logger.cleanup() {
                warn!("cleanup failed: {}", e);
            }
            if track_enabled {
                resource_cache.prune(logger.conn(), chrono::Utc::now().timestamp_millis());
                // C14: 资源库容量清理改由短命后台线程执行，既不阻塞主采样与心跳循环，也不常驻第二条 SQLite 连接。
                let cleanup_db = worker_db.clone();
                let cleanup_cfg = config.resource_track.clone();
                let _ = std::thread::Builder::new()
                    .name("resource-cleanup".into())
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        if let Err(e) = cleanup_db_file(&cleanup_db, &cleanup_cfg) {
                            warn!("resource cleanup failed: {}", e);
                        }
                    });
            }
            find_stutter_core::win32::trim_process_memory();
        }

        match power_gate.wait_or_block(tick, || power_gate.in_standby() || probe_state.policy().clean_paused) {
            WaitOutcome::Stopped => break,
            WaitOutcome::ResumedFromBlock => {
                // C31: 退出 S0 现代待机或休眠后重置去休眠计时基线与系统事件回看游标，防止唤醒误报卡顿
                prev_unbiased_ms = query_unbiased_interrupt_time_ms();
                last_win_poll_secs = chrono::Utc::now().timestamp();
                while sched_watchdog_rx.try_recv().is_ok() {}
                diag_log("run_foreground: resumed from S0 standby/suspend, baselines reset");
            }
            WaitOutcome::Elapsed => {}
        }
    }

    diag_log(&format!("run_foreground: exiting main loop, count={}", count));
    power_gate.stop();
    *active_power_gate_slot().lock().unwrap() = None;
    data_pipe_stop.store(true, Ordering::SeqCst);


    if track_enabled {
        resource_tracker.shutdown(chrono::Utc::now().timestamp_millis());
        let final_snaps = resource_tracker.take_snapshots();
        let now_ms = chrono::Utc::now().timestamp_millis();
        if let Some((job_tx, _)) = &deep_job {
            for snap in &final_snaps {
                if let Some(req) = deep_gate.decide(snap, now_ms)
                    && job_tx.try_send(req).is_ok() {
                        deep_gate.mark(snap, now_ms);
                    }
            }
        }
        if let Some((job_tx, handle)) = deep_job {
            drop(job_tx);
            let _ = handle.join();
        }
        pending_anomalies.extend(final_snaps);
        if !pending_anomalies.is_empty() {
            let _ = write_snapshots_with_cache(
                logger.conn(),
                &mut pending_anomalies,
                &mut anomaly_reported,
                &mut resource_cache,
            );
        }
        while let Ok(row) = deep_done_rx.try_recv() {
            pending_deep.push(row);
        }
        if !pending_deep.is_empty() {
            write_deep_batch(logger.conn(), &mut pending_deep);
        }
        // C2: 退出时先送出还没写进去的整分钟，再补写当前未封口的半分钟。
        let held = held_minute.take();
        let held_start = held.as_ref().map(|minute| minute.start_ms);
        if let Some(minute) = held
            && let Err(err) = write_minute_with_cache(logger.conn(), &minute, &mut resource_cache) {
                warn!("final held minute write failed: {err}");
            }
        if let Some(minute) = minute_history.preview()
            && minute.ticks > 0 && Some(minute.start_ms) != held_start
                && let Err(err) = write_minute_with_cache(logger.conn(), &minute, &mut resource_cache) {
                    warn!("final preview minute write failed: {err}");
                }
        if let Err(err) = resource_cache.flush_dirty(logger.conn()) {
            warn!("resource instance flush failed: {err}");
        }
        if let Err(e) = logger.cleanup_resource(&config.resource_track) {
            warn!("resource cleanup failed: {}", e);
        }
    }
    logger.flush()?;
    logger.cleanup()?;
    info!("find-stutter-service stopped");
    diag_log("run_foreground: cleanup done, returning Ok");
    Ok(())
}


pub fn request_stop() {
    RUNNING.store(false, Ordering::SeqCst);
    if let Ok(guard) = active_power_gate_slot().lock()
        && let Some(gate) = guard.as_ref() {
            gate.stop();
        }
}


#[cfg(windows)]
define_windows_service!(ffi_service_main, scm_service_entry);

fn generate_instance_id() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let seed = format!("{}:{nanos}:{count}:{}", std::process::id(), line!());
    let mut hasher = find_stutter_core::security::Sha256::new();
    hasher.update(seed.as_bytes());
    let digest = hasher.finish();
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(windows)]
fn scm_service_entry(arguments: Vec<OsString>) {
    diag_log("scm_service_entry: entered");
    // C28: SCM 进入 ServiceMain 后一律使用固定库 default_db_path()，忽略任何 --db / config.toml db_path 覆盖。
    diag_log(&format!("scm_service_entry: args={:?}", arguments));
    if let Err(e) = scm_loop() {
        error!("SCM service entry failed: {}", e);
        diag_log(&format!("scm_service_entry: FAILED: {}", e));
    }
}

#[cfg(windows)]
fn parse_scm_db_override(arguments: &[OsString]) -> Option<String> {
    let mut it = arguments.iter();
    while let Some(a) = it.next() {
        let a = a.to_string_lossy();
        if a == "--db" {
            return it.next().map(|v| v.to_string_lossy().into_owned());
        }
        if let Some(v) = a.strip_prefix("--db=") {
            return Some(v.to_string());
        }
    }
    None
}

#[cfg(windows)]
fn set_scm_status(
    handler: &ServiceStatusHandle,
    state: ServiceState,
    checkpoint: u32,
    wait_hint: Duration,
    exit_code: ServiceExitCode,
) -> anyhow::Result<()> {
    handler.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP
        } else {
            ServiceControlAccept::empty()
        },
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    })?;
    Ok(())
}

#[cfg(windows)]
fn scm_loop() -> anyhow::Result<()> {
    diag_log("scm_loop: entering");

    let handle_slot: Arc<Mutex<Option<ServiceStatusHandle>>> = Arc::new(Mutex::new(None));
    let handle_slot_for_handler = Arc::clone(&handle_slot);

    let handler = service_control_handler::register(SERVICE_NAME, move |control_event| {
        diag_log(&format!("scm_loop: control_event = {:?}", control_event));
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                info!("SCM Stop/Shutdown received");
                if let Some(h) = handle_slot_for_handler.lock().unwrap().as_ref() {
                    let _ = h.set_service_status(ServiceStatus {
                        service_type: ServiceType::OWN_PROCESS,
                        current_state: ServiceState::StopPending,
                        controls_accepted: ServiceControlAccept::empty(),
                        exit_code: ServiceExitCode::NO_ERROR,
                        checkpoint: 1,
                        wait_hint: Duration::from_secs(30),
                        process_id: None,
                    });
                }
                request_stop();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })?;

    *handle_slot.lock().unwrap() = Some(handler);

    // StartPending checkpoint 1：控制处理器已注册，开始加载服务配置。
    set_scm_status(
        &handler,
        ServiceState::StartPending,
        1,
        Duration::from_secs(60),
        ServiceExitCode::NO_ERROR,
    )?;

    let exe = std::env::current_exe().ok();
    let copy_dir = crate::service_copy_dir();
    let config = resolve_scm_service_config(exe.as_deref(), Some(copy_dir.as_path()));
    diag_log(&format!(
        "scm_loop: fixed config loaded, db={}, interval={}ms",
        config.storage.db_path, config.sampling.interval_ms
    ));

    // StartPending checkpoint 2：配置已就绪，进入 SQLite/schema 初始化与首次实例心跳写入。
    set_scm_status(
        &handler,
        ServiceState::StartPending,
        2,
        Duration::from_secs(60),
        ServiceExitCode::NO_ERROR,
    )?;

    let report_running = || -> anyhow::Result<()> {
        diag_log("scm_loop: db init and seq=1 heartbeat done, reporting SERVICE_RUNNING");
        set_scm_status(
            &handler,
            ServiceState::Running,
            0,
            Duration::default(),
            ServiceExitCode::NO_ERROR,
        )
    };

    let result = run_foreground_inner(config, Some(report_running));
    diag_log(&format!("scm_loop: run_foreground returned: {:?}", result));

    let stop_report = set_scm_status(
        &handler,
        ServiceState::Stopped,
        0,
        Duration::default(),
        if result.is_ok() {
            ServiceExitCode::NO_ERROR
        } else {
            ServiceExitCode::ServiceSpecific(1)
        },
    );
    match (result, stop_report) {
        (Err(e), _) => Err(e),
        (Ok(()), Err(e)) => Err(e),
        (Ok(()), Ok(())) => Ok(()),
    }
}

#[cfg(windows)]
pub fn run_scm() -> anyhow::Result<()> {
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => Ok(()),
        Err(_) => {
            info!("Not in SCM context, falling back to foreground");
            let config = Config::load_or_default("config.toml");
            run_foreground(config)
        }
    }
}

/// 带 launch 参数的 SCM 入口：进入 dispatcher 后强制固定库；非 SCM 手动调试才允许 --db 覆盖前台路径。
#[cfg(windows)]
pub fn run_scm_with_args(arguments: Vec<std::ffi::OsString>) -> anyhow::Result<()> {
    let launch_db = parse_scm_db_override(&arguments);
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => Ok(()),
        Err(_) => {
            // 非 SCM 上下文(手动运行调试):按前台跑,尊重 --db 且把相对路径锚定到主程序目录
            let db_override = launch_db;
            let exe = std::env::current_exe().ok();
            let cwd = std::env::current_dir().ok();
            let mut config = Config::load_or_default_with("config.toml", exe.as_deref(), cwd.as_deref());
            if let Some(db) = db_override.filter(|s| !s.trim().is_empty()) {
                config.storage.db_path = Config::resolve_db_path_for_exe(
                    std::path::Path::new(&db),
                    exe.as_deref(),
                    cwd.as_deref(),
                )
                .to_string_lossy()
                .into_owned();
            }
            run_foreground(config)
        }
    }
}
// C28: SCM 服务的配置加载后强制固定库路径，config.toml 的 db_path 与历史 --db 均不得改变服务库目标。
pub(crate) fn resolve_scm_service_config(
    exe_path: Option<&std::path::Path>,
    fallback_dir: Option<&std::path::Path>,
) -> Config {
    let mut config = resolve_scm_config(None, exe_path, fallback_dir);
    config.storage.db_path = find_stutter_core::security::default_db_path()
        .to_string_lossy()
        .into_owned();
    config
}

// C28: 解析 SCM 进程的配置与数据库路径，不依赖进程 cwd（System32），无 config.toml 或相对 --db 时锚定到 exe/服务副本目录
pub(crate) fn resolve_scm_config(
    db_override: Option<&str>,
    exe_path: Option<&std::path::Path>,
    fallback_dir: Option<&std::path::Path>,
) -> Config {
    let anchor_dir = exe_path
        .and_then(|p| p.parent())
        .filter(|p| !p.as_os_str().is_empty())
        .or(fallback_dir);
    let mut config = Config::load_or_default_with("config.toml", exe_path, anchor_dir);
    if let Some(db) = db_override.filter(|s| !s.trim().is_empty()) {
        config.storage.db_path = Config::resolve_db_path_for_exe(
            std::path::Path::new(db),
            exe_path,
            fallback_dir,
        )
        .to_string_lossy()
        .into_owned();
    } else if std::path::Path::new(&config.storage.db_path).is_relative() {
        config.storage.db_path = Config::resolve_db_path_for_exe(
            std::path::Path::new(&config.storage.db_path),
            exe_path,
            fallback_dir,
        )
        .to_string_lossy()
        .into_owned();
    }
    if let Some(dir) = std::path::Path::new(&config.storage.db_path).parent()
        && let Some(path) = dir.join("config.toml").to_str()
        && let Ok(local) = Config::load(path)
    {
        config.detection.commit_threshold_percent = local.detection.commit_threshold_percent;
        config.detection.handle_leak_threshold = local.detection.handle_leak_threshold;
    }
    config
}

#[cfg(not(windows))]
pub fn run_scm_with_args(_arguments: Vec<std::ffi::OsString>) -> anyhow::Result<()> {
    run_scm()
}

#[cfg(not(windows))]
pub fn run_scm() -> anyhow::Result<()> {
    Err(anyhow::anyhow!(
        "Windows service mode is only available on Windows; use `run` instead"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(pid: u32, sent: u64, recv: u64, total: u64) -> find_stutter_core::NetRate {
        find_stutter_core::NetRate {
            pid,
            session_id: 1,
            process_start_100ns: 100,
            sent_bps: sent,
            recv_bps: recv,
            sent_delta_bytes: sent,
            recv_delta_bytes: recv,
            local_sent_delta_bytes: 0,
            local_recv_delta_bytes: 0,
            sent_session_total_bytes: total,
            recv_session_total_bytes: 0,
        }
    }

    #[test]
    // C2: 空闲进程在补一条零速率行后不再每秒重写，超过保活窗口再刷新一次以保住累计流量。
    fn filter_net_rows_skips_idle_until_keepalive() {
        let mut last = HashMap::new();
        assert_eq!(filter_net_rows(1000, &[rate(1, 500, 0, 500)], &mut last).len(), 1);
        assert_eq!(filter_net_rows(1001, &[rate(1, 0, 0, 500)], &mut last).len(), 1);
        assert_eq!(filter_net_rows(1002, &[rate(1, 0, 0, 500)], &mut last).len(), 0);
        assert_eq!(filter_net_rows(1120, &[rate(1, 0, 0, 500)], &mut last).len(), 0);
        assert_eq!(filter_net_rows(1121, &[rate(1, 0, 0, 500)], &mut last).len(), 1);
        assert_eq!(filter_net_rows(1122, &[rate(1, 0, 0, 500)], &mut last).len(), 0);
    }

    // 安全边界：SCM 服务在无 config.toml 且未带 --db 或带相对 --db 时，绝不落到相对路径/System32，统一锚定到 ProgramData
    #[test]
    fn c28_resolve_scm_config_anchors_missing_and_relative_db_to_service_dir() {
        let svc_dir = std::env::temp_dir().join("find_stutter_scm_c28_copy");
        let svc_exe = svc_dir.join("find-stutter-service.exe");

        let no_arg = resolve_scm_config(None, Some(&svc_exe), Some(&svc_dir));
        assert!(std::path::Path::new(&no_arg.storage.db_path).is_absolute());
        assert_eq!(
            std::path::PathBuf::from(&no_arg.storage.db_path),
            find_stutter_core::security::default_db_path()
        );

        let rel_arg = resolve_scm_config(Some("stutter.db"), Some(&svc_exe), Some(&svc_dir));
        assert!(std::path::Path::new(&rel_arg.storage.db_path).is_absolute());
        assert_eq!(
            std::path::PathBuf::from(&rel_arg.storage.db_path),
            find_stutter_core::security::default_db_path()
        );

        let abs_target = std::env::temp_dir().join("find_stutter_user_dir").join("stutter.db");
        let abs_arg = resolve_scm_config(
            Some(abs_target.to_str().unwrap()),
            Some(&svc_exe),
            Some(&svc_dir),
        );
        assert_eq!(std::path::PathBuf::from(&abs_arg.storage.db_path), abs_target);
        assert!(
            find_stutter_core::security::validate_service_db_location(&abs_target).is_err(),
            "受保护目录之外的绝对数据库路径必须被拒绝"
        );
    }

    #[test]
    fn c28_scm_service_config_always_uses_fixed_programdata_db() {
        let svc_dir = std::env::temp_dir().join("find_stutter_scm_c28_fixed_svc");
        let svc_exe = svc_dir.join("find-stutter-service.exe");
        let cfg = resolve_scm_service_config(Some(&svc_exe), Some(&svc_dir));
        assert_eq!(
            std::path::PathBuf::from(&cfg.storage.db_path),
            find_stutter_core::security::default_db_path()
        );
    }

    // C29, C30: 主动轮询 Windows 系统日志时，只将服务启动后新出现的显卡驱动 TDR / 磁盘 IO 超时转为卡顿信号，不重放历史日志且去重
    #[test]
    fn c29_c30_critical_win_events_filter_and_dedup() {
        let start_secs = 1_700_000_000i64;
        let fmt = |s: i64| {
            chrono::DateTime::<chrono::Utc>::from_timestamp(s, 0)
                .unwrap()
                .to_rfc3339()
        };
        let records = vec![
            WindowsEventRecord {
                channel: "System".into(),
                provider: "Display".into(),
                win_event_id: 4101,
                level: "Warning".into(),
                message: "old tdr".into(),
                ts: fmt(start_secs - 10),
            },
            WindowsEventRecord {
                channel: "System".into(),
                provider: "Display".into(),
                win_event_id: 4101,
                level: "Warning".into(),
                message: "new tdr".into(),
                ts: fmt(start_secs + 5),
            },
            WindowsEventRecord {
                channel: "System".into(),
                provider: "Microsoft-Windows-Kernel-Power".into(),
                win_event_id: 41,
                level: "Critical".into(),
                message: "reboot".into(),
                ts: fmt(start_secs + 6),
            },
            WindowsEventRecord {
                channel: "System".into(),
                provider: "disk".into(),
                win_event_id: 153,
                level: "Warning".into(),
                message: "io retry".into(),
                ts: fmt(start_secs + 8),
            },
        ];
        let mut seen = std::collections::HashSet::new();
        let first = critical_win_events_to_signals(&records, start_secs, &mut seen);
        assert_eq!(first.len(), 2);
        assert_eq!(first[0].kind, CauseKind::DriverTimeout);
        assert_eq!(first[1].kind, CauseKind::DiskIoError);

        let second = critical_win_events_to_signals(&records, start_secs, &mut seen);
        assert!(second.is_empty(), "相同系统事件不得重复产出");
    }

    // C29, C30: Session 1 共享内存里过期心跳不产生残留 active，旧环事件不重放，新完成事件按 seq 消费一次
    #[test]
    fn c29_c30_extract_desktop_signals_handles_fresh_stale_and_dedup() {
        let now = 1_700_000_100_000i64;
        let snap = DesktopProbeSnapshot {
            title_generation: None,
            heartbeat_ms: now - 500,
            probe_pid: 1234,
            control: DesktopControlFlags::default(),
            active: find_stutter_core::desktop_probe_shm::DesktopActiveState {
                kind: Some(DesktopIncidentKind::UiFrozen),
                onset_unix_ms: now - 1_200,
                duration_ms: 1_200,
                pid: 5555,
                proc_name: "code.exe".into(),
                window_title: "main.rs".into(),
            },
            incidents: vec![
                find_stutter_core::desktop_probe_shm::DesktopIncident {
                    seq: 1,
                    kind: DesktopIncidentKind::DesktopFreeze,
                    onset_unix_ms: now - 60_000,
                    duration_ms: 900,
                    pid: 0,
                    proc_name: String::new(),
                    window_title: String::new(),
                },
                find_stutter_core::desktop_probe_shm::DesktopIncident {
                    seq: 2,
                    kind: DesktopIncidentKind::DesktopFreeze,
                    onset_unix_ms: now - 2_000,
                    duration_ms: 850,
                    pid: 0,
                    proc_name: String::new(),
                    window_title: String::new(),
                },
            ],
        };
        let mut last_pid = 0;
        let mut last_seq = 0;
        let (act, done) = extract_desktop_signals(&snap, now, &mut last_pid, &mut last_seq, true);
        assert!(act.is_some());
        assert_eq!(act.unwrap().kind, CauseKind::UiFrozen);
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].kind, CauseKind::SystemFreeze);
        assert_eq!(last_seq, 2);

        let (_, done2) = extract_desktop_signals(&snap, now + 1000, &mut last_pid, &mut last_seq, true);
        assert!(done2.is_empty());

        let (act_stale, _) =
            extract_desktop_signals(&snap, now + 20_000, &mut last_pid, &mut last_seq, true);
        assert!(act_stale.is_none());

        // 关闭完整窗口标题时，detail 不含标题，但归属 pid / 进程名保留。
        let mut pid_reset = 0;
        let mut seq_reset = 0;
        let (act_no_title, _) =
            extract_desktop_signals(&snap, now, &mut pid_reset, &mut seq_reset, false);
        let act_no_title = act_no_title.expect("active ui frozen signal");
        assert!(!act_no_title.detail.contains("main.rs"));
        assert_eq!(act_no_title.pid, Some(5555));
        assert_eq!(act_no_title.proc_name.as_deref(), Some("code.exe"));
    }

    // C32, C33: 服务同步 GUI 探针偏好与纯净模式开关；GUI 异常退出时自动解除纯净暂停避免服务长期失明
    #[test]
    fn c32_c33_service_probe_state_syncs_control_and_recovers_on_gui_exit() {
        let state = ServiceProbeState::new(ProbePrefs::default());
        assert_eq!(state.policy(), ProbePolicy::default());

        assert!(!state.apply_control(DesktopControlFlags::default(), true));
        assert!(state.apply_control(
            DesktopControlFlags {
                has_prefs: true,
                probe_enabled: false,
                probe_ac_only: false,
                clean_paused: true,
            },
            true
        ));
        assert_eq!(
            state.policy(),
            ProbePolicy {
                enabled: false,
                ac_only: false,
                clean_paused: true,
            }
        );

        assert!(state.apply_control(
            DesktopControlFlags {
                has_prefs: true,
                probe_enabled: false,
                probe_ac_only: false,
                clean_paused: true,
            },
            false
        ));
        assert!(!state.policy().clean_paused);
        assert!(!state.policy().enabled);
    }
}
