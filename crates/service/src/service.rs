//! 服务循环 + Windows service 入口。
//!
//! 设计：
//! - `run_foreground(config)`：在前台跑主循环（开发/调试 / `Run` 子命令用）。
//! - `run_scm()`：通过 `service_dispatcher::start` 让 SCM 调用我们
//!   （仅 Windows，且只在「已被 SCM 启动」时成功；非 SCM 上下文返回错误，
//!   提示用 `Run` 子命令）。
//!
//! 主循环：每秒 tick
//! 1. `Collector::collect()` 抓一次系统指标
//! 2. `Detector::analyze()` 检测卡顿
//! 3. `Logger::touch_heartbeat()` 写心跳（GUI 用此探活）
//! 4. `Logger::write_sample(&sample)` 缓冲写库
//! 5. 检测到事件 → `Logger::write_event(&event)`
//! 6. 每 10 ticks 调 `flush()` 刷盘
//! 7. 每 3600 ticks（约 1 小时）调 `cleanup()` 清理过期数据

use find_stutter_core::software_root_cause::{
    enrich_software_causes, is_whitelisted_win_event, merge_software_causes,
};
use find_stutter_core::win32::{read_windows_events, snapshot_process_modules};
use find_stutter_core::types::{ProcessBrief, ProcessModule, WindowsEventRecord};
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

/// SCM 注册的服务名（也用于查询 / 启停）
pub const SERVICE_NAME: &str = "FindStutter";

/// SCM 显示名（用户友好）
pub const SERVICE_DISPLAY_NAME: &str = "Find Stutter Monitor";

static RUNNING: AtomicBool = AtomicBool::new(true);

/// 采集状态翻转检测：返回需要**立即落库**的新状态，未翻转返回 `None`。
///
/// 为什么单独抽出来：`net_tracer_status` 只在启动和每 `net_status_every`
/// （1 分钟）各写一次，而 ETW 会话可能在任意一拍断掉。翻转必须立刻落库，
/// 否则 GUI 在最坏情况下要多显示 1 分钟的「0 B/s」才改成「—」——正是这次要修的
/// 「采不到被伪装成没流量」。逻辑足够纯，抽出来可以直接断言。
fn net_status_change(prev: bool, now: bool) -> Option<bool> {
    (prev != now).then_some(now)
}

/// 把采集侧读数映射成落库行。
///
/// 单独抽出来的两个理由：
/// 1. `session_id` / `pid_start` 必须**逐行**带下去——读取侧靠这两个字段判定
///    会话换代与进程实例替换，漏填就等于退回「用累计值回落猜换代」；
/// 2. 映射是纯函数，可以直接断言字段没被漏填/填错，不必拉起整个服务循环。
fn net_rows(
    rates: &[find_stutter_core::NetRate],
) -> Vec<find_stutter_core::logger::ProcessNetRow> {
    rates
        .iter()
        .map(|r| find_stutter_core::logger::ProcessNetRow {
            pid: r.pid,
            // 实例标识随行落库：读取侧靠它判定换代，不再靠「累计值回落」猜
            session_id: r.session_id,
            pid_start: r.pid_start,
            sent_bps: r.sent_bps,
            recv_bps: r.recv_bps,
            sent_total: r.sent_total,
            recv_total: r.recv_total,
        })
        .collect()
}

/// 追加一行到 binary 同目录的 `find-stutter-service.diag.log`（用于 SCM 启动调试）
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

/// 前台运行服务循环（开发 / 调试 / `Run` 子命令）。
///
/// 阻塞当前线程，按 `config.sampling.interval_ms` 周期采集。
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

    // F-RC14-d：ETW 调用栈采样器（按需探测，首个卡顿事件时才启动内核会话）。
    // 不在启动时探测：`StartTraceW` 会占用系统唯一的 NT Kernel Logger，探测本身拖慢
    // 启动（实测 258ms），还会和 WPR / xperf 抢会话（对方临时占用不该让我们整场失效）。
    // 采样窗口在独立后台线程执行（PRD §F-RC14-d / 验收 687：绝不阻塞采集热路径）：
    // 主循环只把 (event_id, culprits) 塞进通道即返回，worker 线程完成采样后补写库。
    diag_log("run_foreground: creating StackSampler（按需探测，首个卡顿事件时才启动内核会话）");
    let stack_sampler = StackSampler::new();
    diag_log(&format!("run_foreground: StackSampler created, enabled={}", stack_sampler.enabled()));
    let (etw_tx, etw_rx) = std::sync::mpsc::channel::<(i64, Vec<ProcessBrief>)>();
    let worker_db = config.storage.db_path.clone();
    std::thread::Builder::new()
        .name("etw-worker".into())
        .spawn(move || {
            // 后台线程独占 StackSampler：慢速采样与落库都在这里，每次事件限频一轮
            while let Ok((event_id, culprits)) = etw_rx.recv() {
                let (samples, stats) = stack_sampler.sample_with_stats(&culprits);
                // 落一行证据：raw_frames 与 hotspots 分别对应
                // 「有没有采到栈」和「栈能不能解析成模块热点」，排查时一眼区分；
                // reason= 是「栈采样为什么不工作」唯一不用提权排查的证据，有就带上。
                let mut line = format!(
                    "etw-worker: event={} culprits={} raw_frames={} hotspots={}",
                    event_id, stats.culprits, stats.raw_frames, stats.hotspots
                );
                if let Some(reason) = stack_sampler.disabled_reason() {
                    line.push_str(&format!(" reason={}", reason));
                }
                diag_log(&line);
                if samples.is_empty() {
                    continue;
                }
                if let Err(e) = Logger::write_stack_samples(&worker_db, event_id, &samples) {
                    warn!("ETW worker: write_stack_samples failed: {}", e);
                }
            }
        })
        .map_err(|e| anyhow::anyhow!("ETW worker thread spawn failed: {}", e))?;
    diag_log("run_foreground: ETW worker started");

    // 进程级网络流量采集（ETW Microsoft-Windows-Kernel-Network）。
    //
    // 为什么放服务侧：该 provider 属于内核侧，普通用户进程启用会被拒
    // （实测 EnableTraceEx2 返回 ERROR_ACCESS_DENIED=0x5）。服务以 LocalSystem
    // 运行，才有权限开这个会话。前台 `Run` 调试时通常降级（enabled=false），
    // 此时 GUI 的网络列显示「—」而不是 0——不把「采不到」伪装成「没流量」。
    let next_net_session = find_stutter_core::net_tracer::NetSession::with_id(logger.next_net_session_id());
    // 先持久化分配结果，再尝试启动 ETW。启动失败也必须保留这个高水位，
    // 否则下次服务重启会重新分配到旧行仍在保留期内的 session_id。
    if let Err(e) = logger.write_net_tracer_status_with_session(false, Some(next_net_session.id)) {
        warn!("persist net session before start failed: {}", e);
    }
    let mut net_tracer = find_stutter_core::NetTracer::start_with_session(next_net_session);
    // 名称按实例缓存，避免每个采样周期重新枚举进程。
    let mut net_process_names = HashMap::new();
    // 采集可用性是运行期可变的（消费线程退出会把 enabled 翻成 false，见
    // `NetTracer` 注释），所以 `net_enabled` 只是「上一拍看到的值」，用来在
    // **状态翻转的那一刻**补写一次 status，让 GUI 立刻从「有数」切到「—」，
    // 而不是干等 `net_status_every`（1 分钟）那一拍。
    let mut net_enabled = net_tracer.enabled();
    if let Err(e) = logger.write_net_tracer_status_with_session(net_enabled, Some(net_tracer.session().id)) {
        warn!("write_net_tracer_status failed: {}", e);
    }
    let net_session = net_tracer.session();
    diag_log(&format!(
        "run_foreground: NetTracer enabled={} session={} started_at={}",
        net_enabled, net_session.id, net_session.started_at
    ));

    // 存活进程清理 / 实例同步 / 采集状态心跳间隔：按 interval_ms 换算成 tick 数。
    // 实际单 tick 周期 = interval_ms + 本轮采集耗时，故真实间隔略大于标称值，
    // 对「1 分钟一次」这类粗粒度节拍无影响。
    let tick_ms = config.sampling.interval_ms.max(1) as u64;
    // 实例同步与存活清理合并成同一拍、间隔从 5 分钟收紧到 1 分钟：
    // pid 复用窗口直接等于这个间隔（期间新进程会继承旧进程的累计值），5 分钟
    // 太长——机器上每分钟都有进程起落，撞 pid 的概率不低。成本是一次全进程
    // 枚举（几十毫秒 / 分钟），且这份快照同时供实例判别和存活判定复用。
    let net_instance_every = (60_000 / tick_ms).max(1);
    // 采集状态必须定期刷新：GUI 用「enabled=1 且 updated_at 在 5 分钟内」判定可用，
    // 只在启动写一次的话 5 分钟后网络列会集体变成「—」。
    let net_status_every = (60_000 / tick_ms).max(1);

    // 启动时立即写一次心跳，让 GUI 一启动就能看到「服务在跑」
    if let Err(e) = logger.touch_heartbeat() {
        warn!("initial touch_heartbeat failed: {}", e);
        diag_log(&format!("run_foreground: initial touch_heartbeat failed: {}", e));
    } else {
        diag_log("run_foreground: initial touch_heartbeat ok");
    }

    let tick = Duration::from_millis(config.sampling.interval_ms);
    let mut count: u64 = 0;
    // F-RC14-a 方案 B：累积卡顿窗口内各 pid 的句柄数采样序列，供句柄「趋势」判定
    // （绝对值高但无增长 = 中性提示，持续增长 = 真泄漏）。事件结束后清空。
    let mut handle_history: std::collections::HashMap<u32, Vec<u32>> = std::collections::HashMap::new();

    while RUNNING.load(Ordering::SeqCst) {
        count += 1;
        if count == 1 {
            diag_log("run_foreground: entering main loop, count=1");
        }

        // 心跳：每 tick 一次，GUI 探活用。
        // 注意：必须在 collect() 之前写——首次 collect() 要初始化
        // WMI/COM（慢通道），可能耗时数秒；若先 collect 再写心跳，
        // GUI 启动后的前几秒会误判为 Stopped/Stale。
        if let Err(e) = logger.touch_heartbeat() {
            warn!("touch_heartbeat failed: {}", e);
            if count <= 3 {
                diag_log(&format!("run_foreground: tick={} touch_heartbeat failed: {}", count, e));
            }
        }

        // 非卡顿时跳过 top_processes 构建（collect_with(false)），
        // 卡顿进行中/刚结束一帧时才构建（detector.needs_process_snapshot()）。
        let sample = collector.collect_with(detector.needs_process_snapshot());

        // 累积本帧 top 进程句柄数（卡顿窗口内多次采样，供句柄趋势判定）
        for p in &sample.top_processes {
            handle_history.entry(p.pid).or_default().push(p.handle_count.unwrap_or(0));
        }

        if let Some(event) = detector.analyze(&sample) {
            let culprits = event.culprits.clone();
            let onset_secs = event.onset_ts.map(|ms| ms / 1000).unwrap_or_else(|| {
                event.timestamp.timestamp()
            });
            // F-RC14-b/c/d：卡顿触发后（限频）回溯事件日志 / 模块 / 调用栈。
            // 阶段 E：回溯窗口可配置（win_event_backtrack_secs，默认 10s，原固定
            // 30s）——TDR/崩溃/磁盘错误都在卡顿当下记录，收窄窗口避免无关噪音
            // 事件注入软件级 cause 并抢走主因归因。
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
            let merged = merge_software_causes(event, sw);
            info!(
                "stutter detected: {:?} — {}",
                merged.severity,
                merged.causes.join(", ")
            );
            match logger.write_event(&merged) {
                Ok(event_id) => {
                    // F-RC14-d：后台 ETW worker 异步采样并补写 stack_samples（不阻塞热路径）
                    if etw_tx.send((event_id, culprits)).is_err() {
                        warn!("ETW worker 通道已关闭，跳过本次调用栈采样");
                    }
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
            // 事件已结束：清空句柄历史，避免跨事件污染下一轮趋势判定
            handle_history.clear();
        }

        // 进程级网络：每 tick 写**全部**有累计记录的 pid（含 0 速率的静默行）。
        // 必须写 0 行，否则 UI 用「窗口内行数」求平均时，缺行会让静默 pid 的
        // 累计值过期、速率窗口失真。
        //
        // 注意 `enabled()` 每拍都要重新取：消费线程中途退出时它会翻成 false，
        // 此时**一条行都不能写**——写 0 速率行会让 GUI 端「最新行是否还在更新」
        // 的陈旧判定永远命中，把「采不到」显示成「没流量」。
        let net_now_enabled = net_tracer.enabled();
        if let Some(now_enabled) = net_status_change(net_enabled, net_now_enabled) {
            // 状态翻转（尤其是可用 → 不可用）必须立刻落库，不等 1 分钟的节拍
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
            // 进程实例快照只在同步节拍上取（全表 sysinfo 枚举是几十毫秒级）：
            // 一份快照同时喂给「换代判定」「落库的 pid_start」和「存活清理」，
            // 不再像旧实现那样每次枚举一遍。
            let instance_snapshot = if count % net_instance_every == 0 {
                Some(find_stutter_core::net_tracer::alive_instances())
            } else {
                None
            };
            // **顺序硬约束**（SPEC-process-net-instance §语义约定 4）：先 sync_instances
            // 识别换代、再 take_rates 取数落库。
            //
            // 反过来（先取数、后同步）的后果：识别出 pid 复用的那一拍，已经先用上一代
            // 的 diff 基线把「新进程 + 旧进程累计」算成一行写进库；新进程的首笔数据就此
            // 继承旧累计。`take_rates` 内部已经把「先 sync 再取快照」固化下来（快照由
            // 闭包提供），这里只需把实例快照按时喂进去。
            let net_tick = net_tracer.take_rates(instance_snapshot.as_ref());
            if !net_tick.reused_pids.is_empty() {
                diag_log(&format!(
                    "run_foreground: tick={} 检测到 pid 复用（{} 个），已重置累计基线",
                    count,
                    net_tick.reused_pids.len()
                ));
            }
            if !net_tick.rates.is_empty() {
                let rows = net_rows(&net_tick.rates);
                logger.write_process_net(sample.timestamp.timestamp(), &rows);
                let active: Vec<_> = net_tick
                    .rates
                    .iter()
                    .filter(|rate| rate.sent_bytes != 0 || rate.recv_bytes != 0)
                    .collect();
                let unnamed: Vec<_> = active
                    .iter()
                    .filter(|rate| {
                        rate.pid_start != 0
                            && !net_process_names.contains_key(&(rate.pid, rate.pid_start))
                    })
                    .map(|rate| rate.pid)
                    .collect();
                net_process_names.extend(find_stutter_core::net_tracer::process_names_for(&unnamed));
                let day = sample.timestamp.with_timezone(&chrono::Local).date_naive();
                for rate in active {
                    let name = net_process_names
                        .get(&(rate.pid, rate.pid_start))
                        .map_or("", String::as_str);
                    logger.record_daily_process_traffic(day, name, rate.sent_bytes, rate.recv_bytes);
                }
            }
            if let Some(alive) = instance_snapshot.as_ref() {
                // 存活清理放在取数之后：先 sync 已经处理了「换了实例」的 pid，这里再剔掉
                // 彻底退出的 pid（含其 ETW 侧累计值），避免表随运行时长无限增长。
                net_tracer.retain_alive(&|pid| alive.contains_key(&pid));
                net_process_names.retain(|(pid, start), _| alive.get(pid) == Some(start));
            }
            if count % net_status_every == 0 {
                if let Err(e) = logger.write_net_tracer_status(net_enabled) {
                    warn!("write_net_tracer_status failed: {}", e);
                }
            }
        } else if count % net_instance_every == 0 {
            // 采集不可用期间也要清理本地表：否则断流期间旧基线一直占内存。
            let alive = find_stutter_core::net_tracer::alive_instances();
            net_tracer.retain_alive(&|pid| alive.contains_key(&pid));
            net_process_names.retain(|(pid, start), _| alive.get(pid) == Some(start));
        }

        // write_sample 可能触发自动刷盘，先收齐同一拍的整机和进程数据。
        if let Err(e) = logger.write_sample(&sample) {
            warn!("write_sample failed: {}", e);
            if count <= 3 {
                diag_log(&format!("run_foreground: tick={} write_sample failed: {}", count, e));
            }
        }

        if count % 10 == 0 {
            if let Err(e) = logger.flush() {
                warn!("flush failed: {}", e);
                diag_log(&format!("run_foreground: tick={} flush failed: {}", count, e));
            }
        }
        if count % 3600 == 0 {
            if let Err(e) = logger.cleanup() {
                warn!("cleanup failed: {}", e);
            }
        }

        std::thread::sleep(tick);
    }

    diag_log(&format!("run_foreground: exiting main loop, count={}", count));

    // 退出前 flush + cleanup，保证数据不丢
    logger.flush()?;
    logger.cleanup()?;
    info!("find-stutter-service stopped");
    diag_log("run_foreground: cleanup done, returning Ok");
    Ok(())
}

/// 通知主循环退出（Ctrl-C / SCM Stop 都会调它）
pub fn request_stop() {
    RUNNING.store(false, Ordering::SeqCst);
}

// =====================================================================
// Windows SCM 集成
// =====================================================================

#[cfg(windows)]
define_windows_service!(ffi_service_main, scm_service_entry);

#[cfg(windows)]
fn scm_service_entry(_arguments: Vec<OsString>) {
    diag_log("scm_service_entry: entered");
    if let Err(e) = scm_loop() {
        error!("SCM service entry failed: {}", e);
        diag_log(&format!("scm_service_entry: FAILED: {}", e));
    }
}

/// SCM 入口：被 SCM 启动时调用。
/// 注册 control handler → 把状态推到 Running → 跑主循环 → Stop 时退出。
#[cfg(windows)]
fn scm_loop() -> anyhow::Result<()> {
    diag_log("scm_loop: entering");

    // 共享句柄槽：register 返回的 ServiceStatusHandle 需要 clone 一份给 control handler，
    // 以便收到 Stop 时能立即上报 StopPending。否则从 `sc stop` 到主循环退出前，
    // SCM 状态一直停在 Running，用户会看到 `sc stop` 后仍是 RUNNING、紧接着
    // `sc start` 报 1056（instance already running）。
    let handle_slot: Arc<Mutex<Option<ServiceStatusHandle>>> = Arc::new(Mutex::new(None));
    let handle_slot_for_handler = Arc::clone(&handle_slot);

    let handler = service_control_handler::register(SERVICE_NAME, move |control_event| {
        diag_log(&format!("scm_loop: control_event = {:?}", control_event));
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                info!("SCM Stop/Shutdown received");
                // 立即上报 StopPending，让 `sc stop` / `sc query` 立刻反映「正在停止」，
                // 而不是继续显示 Running（否则 `sc start` 会撞 1056）。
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

    // 把 handler 塞进槽，供 control handler 上报状态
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

    let config = Config::load("config.toml").unwrap_or_else(|e| {
        warn!("config load failed ({}), using defaults", e);
        diag_log(&format!("scm_loop: config load failed: {}", e));
        Config::default()
    });
    diag_log(&format!(
        "scm_loop: config loaded, db={}, interval={}ms",
        config.storage.db_path, config.sampling.interval_ms
    ));

    let result = run_foreground(config);
    diag_log(&format!("scm_loop: run_foreground returned: {:?}", result));

    // 把状态推到 Stopped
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

/// 入口：SCM 启动我们。
///
/// 只有在「被 SCM 启动」（即作为服务跑）的上下文中才能成功；
/// 终端里直接 `find-stutter-service.exe run` 调到这里会失败，
/// 因此失败时 fallback 到 `run_foreground`（便于开发 / 调试）。
#[cfg(windows)]
pub fn run_scm() -> anyhow::Result<()> {
    match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        Ok(()) => Ok(()),
        Err(_) => {
            // 不是 SCM 上下文：fallback 到前台运行
            info!("Not in SCM context, falling back to foreground");
            let config = Config::load("config.toml").unwrap_or_default();
            run_foreground(config)
        }
    }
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
    use find_stutter_core::{Sample, StorageConfig};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// 验证心跳写入 + 最近心跳读取（与 UI 端探活逻辑对齐）
    #[test]
    fn touch_and_read_heartbeat_roundtrip() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db_path = std::env::temp_dir()
            .join(format!("fs_service_hb_{}.db", nanos))
            .to_str()
            .unwrap()
            .to_string();
        let config = StorageConfig {
            db_path: db_path.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let logger = Logger::new(&config).unwrap();
        // 新建后应无心跳
        assert!(logger.latest_heartbeat().unwrap().is_none());

        logger.touch_heartbeat().unwrap();
        let hb = logger.latest_heartbeat().unwrap();
        assert!(hb.is_some(), "心跳写入后必须能读到");

        std::fs::remove_file(&db_path).ok();
    }

    /// 验证：tick 一次后 latest_sample_summary 立即可读（GUI 启动后立刻有数据）
    #[test]
    fn write_sample_then_read_summary() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let db_path = std::env::temp_dir()
            .join(format!("fs_service_sum_{}.db", nanos))
            .to_str()
            .unwrap()
            .to_string();
        let config = StorageConfig {
            db_path: db_path.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let mut logger = Logger::new(&config).unwrap();
        let mut s = Sample::default();
        s.cpu_usage = 42.5;
        s.mem_usage_percent = 58.3;
        s.mem_available_mb = 8192;
        s.net_sent_bps = 1024;
        logger.write_sample(&s).unwrap();
        logger.flush().unwrap();

        let summary = logger.latest_sample_summary().unwrap();
        assert!(summary.is_some());
        let s = summary.unwrap();
        assert!((s.cpu_usage - 42.5).abs() < 0.01);
        assert!((s.mem_usage_percent - 58.3).abs() < 0.01);
        assert_eq!(s.mem_available_mb, 8192);
        assert_eq!(s.net_sent_bps, 1024);

        std::fs::remove_file(&db_path).ok();
    }

    /// 验证：服务名常量
    #[test]
    fn service_name_is_stable() {
        // GUI 端可能依赖此名做日志提示，必须稳定
        assert_eq!(SERVICE_NAME, "FindStutter");
        assert!(!SERVICE_DISPLAY_NAME.is_empty());
    }

    /// 采集状态翻转必须被识别：可用 → 不可用要在**当拍**落库，
    /// 不能等 1 分钟的状态刷新节拍（否则 GUI 会多显示一分钟的「0 B/s」）。
    #[test]
    fn net_status_change_detects_flip() {
        // 可用 → 不可用：断开，必须立即写 enabled=0
        assert_eq!(net_status_change(true, false), Some(false));
        // 不可用 → 可用：恢复，同样立即写
        assert_eq!(net_status_change(false, true), Some(true));
        // 状态没变：不重复写（避免每拍都打库）
        assert_eq!(net_status_change(true, true), None);
        assert_eq!(net_status_change(false, false), None);
    }

    /// 落库映射必须逐行带上 session_id / pid_start。
    ///
    /// 这两个字段是读取侧判定「会话换代」「进程实例替换」的唯一依据：漏填
    /// （或填成默认值）会让 UI 退回「累计值回落」那套猜测——新一代首笔累计 ≥ 旧值
    /// 时识别失败，正是本轮要修的 bug。
    #[test]
    fn net_rows_carry_instance_identity() {
        let rates = vec![
            find_stutter_core::NetRate {
                pid: 1_234,
                session_id: 7,
                pid_start: 1_650_000_000,
                sent_bps: 100,
                recv_bps: 200,
                sent_bytes: 100,
                recv_bytes: 200,
                sent_total: 300,
                recv_total: 400,
            },
            find_stutter_core::NetRate {
                pid: 5_678,
                session_id: 7,
                // 未知实例：按契约写 0，读取侧据此判为不可信
                pid_start: 0,
                sent_bps: 0,
                recv_bps: 0,
                sent_bytes: 0,
                recv_bytes: 0,
                sent_total: 0,
                recv_total: 0,
            },
        ];
        let rows = net_rows(&rates);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].pid, 1_234);
        assert_eq!(rows[0].session_id, 7, "session_id 必须逐行带下去");
        assert_eq!(
            rows[0].pid_start, 1_650_000_000,
            "pid_start 必须逐行带下去"
        );
        assert_eq!(
            (
                rows[0].sent_bps,
                rows[0].recv_bps,
                rows[0].sent_total,
                rows[0].recv_total
            ),
            (100, 200, 300, 400)
        );
        assert_eq!(rows[1].pid, 5_678);
        assert_eq!(rows[1].pid_start, 0, "未知实例写 0，不能填成看似可信的值");
        assert_eq!(rows[1].sent_total, 0, "静默 pid 也要落库（0 速率行）");
    }

    /// 验证：request_stop 能让循环退出
    #[test]
    fn request_stop_sets_flag() {
        // RUNNING 初始为 true
        request_stop(); // 把它设 false
        assert!(!RUNNING.load(Ordering::SeqCst));
        // 恢复 true 以免影响其它测试
        RUNNING.store(true, Ordering::SeqCst);
    }
}
