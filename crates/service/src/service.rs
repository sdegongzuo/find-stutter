use find_stutter_core::software_root_cause::{
    enrich_software_causes, is_whitelisted_win_event, merge_software_causes,
};
use find_stutter_core::win32::{read_windows_events, snapshot_process_modules};
use find_stutter_core::types::{ProcessModule, WindowsEventRecord};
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


pub const SERVICE_DISPLAY_NAME: &str = "Find Stutter Monitor";

static RUNNING: AtomicBool = AtomicBool::new(true);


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


    diag_log("run_foreground: creating StackSampler（按需探测，首个卡顿事件时才启动内核会话）");
    let stack_sampler = std::sync::Arc::new(StackSampler::new());
    diag_log(&format!("run_foreground: StackSampler created, enabled={}", stack_sampler.enabled()));
    let worker_db = config.storage.db_path.clone();

    // C3: 启动 LocalSystem 进程终止控制管道，使 UI 结束高权限进程免重复 UAC
    let ctrl_stop = std::sync::Arc::new(AtomicBool::new(false));
    #[cfg(windows)]
    {
        let stop_flag = ctrl_stop.clone();
        let _ = std::thread::Builder::new()
            .name("service-control-pipe".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                find_stutter_core::process_control::serve_control_pipe(
                    find_stutter_core::process_control::SERVICE_CONTROL_PIPE,
                    None,
                    stop_flag,
                );
            });
    }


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


    let mut net_enabled = net_tracer.enabled();
    if let Err(e) = logger.write_net_tracer_status_with_session(net_enabled, Some(net_tracer.session().id)) {
        warn!("write_net_tracer_status failed: {}", e);
    }
    let net_session = net_tracer.session();
    diag_log(&format!(
        "run_foreground: NetTracer enabled={} session={} started_at={}",
        net_enabled, net_session.id, net_session.started_at_unix_secs
    ));


    let tick_ms = config.sampling.interval_ms.max(1) as u64;


    let net_instance_every = (60_000 / tick_ms).max(1);


    let net_status_every = (60_000 / tick_ms).max(1);


    if let Err(e) = logger.touch_heartbeat() {
        warn!("initial touch_heartbeat failed: {}", e);
        diag_log(&format!("run_foreground: initial touch_heartbeat failed: {}", e));
    } else {
        diag_log("run_foreground: initial touch_heartbeat ok");
    }
    find_stutter_core::win32::trim_process_memory();

    let tick = Duration::from_millis(config.sampling.interval_ms);
    let mut count: u64 = 0;
    let track_enabled = config.resource_track.enabled;
    if track_enabled {
        if let Err(e) = logger.prepare_resource_track() {
            warn!("prepare resource track failed: {}", e);
        }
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


        let refresh_net_instances = count % net_instance_every == 0;
        let sample = if track_enabled {
            collector.collect_tracking(detector.needs_process_snapshot(), refresh_net_instances)
        } else {
            collector.collect_with_process_refresh(
                detector.needs_process_snapshot(),
                refresh_net_instances,
            )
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
                    if let Some((job_tx, _)) = &deep_job {
                        if job_tx.try_send(req).is_ok() {
                            deep_gate.mark(snap, now_ms);
                        }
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
                if let Some(prev) = &held_minute {
                    if prev.complete && prev.start_ms != closed.start_ms {
                        warn!("minute {} was not written before the next minute closed", prev.start_ms);
                    }
                }
                held_minute = Some(closed);
            }
            if let Some(minute) = held_minute.take() {
                if let Err(err) = write_minute_with_cache(logger.conn(), &minute, &mut resource_cache) {
                    warn!("minute history write failed: {err}");
                    held_minute = Some(minute);
                }
            }
        }


        for p in &sample.top_processes {
            handle_history.entry(p.pid).or_default().push(p.handle_count.unwrap_or(0));
        }

        if let Some(event) = detector.analyze(&sample) {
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
            match logger.write_event(&merged) {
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
                            if !samples.is_empty() {
                                if let Err(e) =
                                    Logger::write_stack_samples(&db_for_etw, event_id, &samples)
                                {
                                    warn!("ETW worker: write_stack_samples failed: {}", e);
                                }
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
            if count % net_status_every == 0 {
                if let Err(e) = logger.write_net_tracer_status(net_enabled) {
                    warn!("write_net_tracer_status failed: {}", e);
                }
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

        if count == 150 || count % 600 == 0 {
            find_stutter_core::win32::trim_process_memory();
        }
        if count % 3600 == 0 {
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

        std::thread::sleep(tick);
    }

    diag_log(&format!("run_foreground: exiting main loop, count={}", count));
    ctrl_stop.store(true, Ordering::SeqCst);


    if track_enabled {
        resource_tracker.shutdown(chrono::Utc::now().timestamp_millis());
        let final_snaps = resource_tracker.take_snapshots();
        let now_ms = chrono::Utc::now().timestamp_millis();
        if let Some((job_tx, _)) = &deep_job {
            for snap in &final_snaps {
                if let Some(req) = deep_gate.decide(snap, now_ms) {
                    if job_tx.try_send(req).is_ok() {
                        deep_gate.mark(snap, now_ms);
                    }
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
        if let Some(minute) = held {
            if let Err(err) = write_minute_with_cache(logger.conn(), &minute, &mut resource_cache) {
                warn!("final held minute write failed: {err}");
            }
        }
        if let Some(minute) = minute_history.preview() {
            if minute.ticks > 0 && Some(minute.start_ms) != held_start {
                if let Err(err) = write_minute_with_cache(logger.conn(), &minute, &mut resource_cache) {
                    warn!("final preview minute write failed: {err}");
                }
            }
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
}


#[cfg(windows)]
define_windows_service!(ffi_service_main, scm_service_entry);

#[cfg(windows)]
fn scm_service_entry(arguments: Vec<OsString>) {
    diag_log("scm_service_entry: entered");
    // 单 exe 发行:SCM 拉起参数可带 --db <绝对路径> 覆盖 db 位置
    // (服务进程 cwd=System32,相对 db_path 无法定位用户配置的 db)
    let db_override = parse_scm_db_override(&arguments);
    diag_log(&format!("scm_service_entry: db_override={:?}", db_override));
    if let Err(e) = scm_loop(db_override.as_deref()) {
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
fn scm_loop(db_override: Option<&str>) -> anyhow::Result<()> {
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


    *handle_slot.lock().unwrap() = Some(handler.clone());

    handler.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP,
        exit_code: ServiceExitCode::NO_ERROR,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    // C28: 服务在 SCM 下 cwd 为 C:\Windows\System32；无 config.toml 或 --db 为相对路径时必须锚定到服务 exe/副本目录
    let exe = std::env::current_exe().ok();
    let copy_dir = crate::service_copy_dir();
    let config = resolve_scm_config(db_override, exe.as_deref(), Some(copy_dir.as_path()));
    if db_override.is_some() {
        log::info!(
            "scm_loop: db resolved from launch argument: {}",
            config.storage.db_path
        );
    }
    diag_log(&format!(
        "scm_loop: config loaded, db={}, interval={}ms",
        config.storage.db_path, config.sampling.interval_ms
    ));

    let result = run_foreground(config);
    diag_log(&format!("scm_loop: run_foreground returned: {:?}", result));


    handler.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: if result.is_ok() {
            ServiceExitCode::NO_ERROR
        } else {
            ServiceExitCode::ServiceSpecific(1)
        },
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    result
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

/// 带 launch 参数的 SCM 入口(单 exe 发行:参数里可带 --db <绝对路径>)
#[cfg(windows)]
pub fn run_scm_with_args(arguments: Vec<std::ffi::OsString>) -> anyhow::Result<()> {
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => Ok(()),
        Err(_) => {
            // 非 SCM 上下文(手动运行调试):按前台跑,尊重 --db 且把相对路径锚定到主程序目录
            let db_override = parse_scm_db_override(&arguments);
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

    // C28: SCM 服务在无 config.toml 且未带 --db 或带相对 --db 时，绝不落到相对路径/System32
    #[test]
    fn c28_resolve_scm_config_anchors_missing_and_relative_db_to_service_dir() {
        let svc_dir = std::env::temp_dir().join("find_stutter_scm_c28_copy");
        let svc_exe = svc_dir.join("find-stutter-service.exe");

        let no_arg = resolve_scm_config(None, Some(&svc_exe), Some(&svc_dir));
        assert!(std::path::Path::new(&no_arg.storage.db_path).is_absolute());
        assert_eq!(
            std::path::PathBuf::from(&no_arg.storage.db_path),
            svc_dir.join("stutter.db")
        );

        let rel_arg = resolve_scm_config(Some("stutter.db"), Some(&svc_exe), Some(&svc_dir));
        assert!(std::path::Path::new(&rel_arg.storage.db_path).is_absolute());
        assert_eq!(
            std::path::PathBuf::from(&rel_arg.storage.db_path),
            svc_dir.join("stutter.db")
        );

        let abs_target = std::env::temp_dir().join("find_stutter_user_dir").join("stutter.db");
        let abs_arg = resolve_scm_config(
            Some(abs_target.to_str().unwrap()),
            Some(&svc_exe),
            Some(&svc_dir),
        );
        assert_eq!(std::path::PathBuf::from(&abs_arg.storage.db_path), abs_target);
    }
}
