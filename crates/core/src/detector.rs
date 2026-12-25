use crate::types::{
    build_induced_note, build_induced_tools, cause_key, CauseKind, DetectionConfig, EventPeaks,
    ProcessBrief, Sample, Severity, StutterEvent,
};
use chrono::Utc;
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const THERMAL_LOAD_MIN_USAGE: f32 = 50.0;
const CTX_CONFIRM_WINDOW: usize = 10;
const CTX_CONFIRM_MIN: usize = 6;


fn is_hysteresis_hold(cause: &str) -> bool {
    cause.contains("滞回保持")
}

// C29, C30: 来自 Session 1 桌面探针、服务调度看门狗或 Windows 关键错误日志的真实“操作受阻”信号
#[derive(Debug, Clone)]
pub struct ExternalFreezeSignal {
    pub kind: CauseKind,
    pub onset_unix_ms: i64,
    pub duration_ms: u64,
    pub detail: String,
    pub pid: Option<u32>,
    pub proc_name: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ExternalFreezeInput {
    pub active: Option<ExternalFreezeSignal>,
    pub completed: Vec<ExternalFreezeSignal>,
    pub unbiased_dt_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct DirectFreezeSession {
    kind: CauseKind,
    onset_unix_ms: i64,
    duration_ms: u64,
    pinned_culprit: Option<(u32, String)>,
}

pub struct Detector {
    config: DetectionConfig,
    history: Vec<Sample>,
    stutter_start: Option<SystemTime>,
    current_causes: Vec<String>,

    cpu_active: bool,
    cpu_spike_active: bool,
    net_spike_active: bool,
    mem_spike_active: bool,

    disk_busy_active: bool,
    dpc_active: bool,
    interrupt_active: bool,
    ctx_switch_active: bool,
    thermal_active: bool,

    last_tick: Option<SystemTime>,

    mem_level_active: bool,
    mem_level_suppressed: bool,
    mem_active_since: Option<SystemTime>,

    cpu_band_since: Option<Instant>,
    mem_band_since: Option<Instant>,
    disk_band_since: Option<Instant>,
    dpc_band_since: Option<Instant>,
    interrupt_band_since: Option<Instant>,
    ctx_band_since: Option<Instant>,

    ctx_over_recent: Vec<bool>,

    session_confirmed_ms: u64,
    direct_session: Option<DirectFreezeSession>,

    current_culprits: HashMap<u32, ProcessBrief>,
    current_cause_first_touch: HashMap<CauseKind, SystemTime>,
    current_cause_real_text: HashMap<String, String>,

    need_process_snapshot: bool,

    last_event_at: Option<SystemTime>,
    last_event_primary: Option<CauseKind>,
    // C29, C30: 按 (主因, pid) 跟踪直接冻结信号的短去重与冷却，防止连续不同窗口卡死被吞，也不重复记同一次冻结
    last_direct_events: HashMap<(CauseKind, u32), (SystemTime, i64)>,

    freq_peak: Option<f32>,

    // C2: 事件窗口内逐 tick 累积的峰值，事件生成时随事件落库供 Agent 与根因分析读「当时最坏」
    current_peaks: EventPeaks,
}

impl Detector {
    pub fn new(config: &DetectionConfig) -> Self {
        Self {
            config: config.clone(),
            history: Vec::new(),
            stutter_start: None,
            current_causes: Vec::new(),
            cpu_active: false,
            cpu_spike_active: false,
            net_spike_active: false,
            mem_spike_active: false,
            disk_busy_active: false,
            dpc_active: false,
            interrupt_active: false,
            ctx_switch_active: false,
            thermal_active: false,
            last_tick: None,
            mem_level_active: false,
            mem_level_suppressed: false,
            mem_active_since: None,
            cpu_band_since: None,
            mem_band_since: None,
            disk_band_since: None,
            dpc_band_since: None,
            interrupt_band_since: None,
            ctx_band_since: None,
            ctx_over_recent: Vec::new(),
            session_confirmed_ms: 0,
            direct_session: None,
            current_culprits: HashMap::new(),
            current_cause_first_touch: HashMap::new(),
            current_cause_real_text: HashMap::new(),
            need_process_snapshot: false,
            last_event_at: None,
            last_event_primary: None,
            last_direct_events: HashMap::new(),
            freq_peak: None,
            current_peaks: EventPeaks::default(),
        }
    }

    pub fn needs_process_snapshot(&self) -> bool {
        self.need_process_snapshot
    }

    fn in_resource_cooldown(&self, primary: Option<CauseKind>) -> bool {
        let secs = self.config.event_cooldown_secs as u64;
        if secs == 0 {
            return false;
        }
        match (self.last_event_at, self.last_event_primary, primary) {
            (Some(at), Some(prev), Some(cur)) if prev == cur => at
                .elapsed()
                .map(|d| d < Duration::from_secs(secs))
                .unwrap_or(false),
            _ => false,
        }
    }

    fn in_direct_cooldown(&self, kind: CauseKind, pid: u32, onset_unix_ms: i64) -> bool {
        let Some(&(at, prev_onset)) = self.last_direct_events.get(&(kind, pid)) else {
            return false;
        };
        if (onset_unix_ms - prev_onset).abs() <= 3_000 {
            return true;
        }
        let secs = self.config.freeze_event_cooldown_secs as u64;
        if secs == 0 {
            return false;
        }
        at.elapsed()
            .map(|d| d < Duration::from_secs(secs))
            .unwrap_or(false)
    }

    fn record_direct_emitted(&mut self, kind: CauseKind, pid: u32, onset_unix_ms: i64) {
        self.last_direct_events
            .insert((kind, pid), (SystemTime::now(), onset_unix_ms));
        if self.last_direct_events.len() > 64 {
            let cutoff =
                Duration::from_secs((self.config.freeze_event_cooldown_secs as u64).max(60));
            self.last_direct_events
                .retain(|_, (at, _)| at.elapsed().is_ok_and(|d| d < cutoff));
        }
    }

    pub fn analyze(&mut self, sample: &Sample) -> Option<StutterEvent> {
        self.analyze_with_signals(sample, &ExternalFreezeInput::default())
            .into_iter()
            .next()
    }

    // C29, C30: 融合 Session 1 桌面卡死、服务调度冻结、Windows 关键系统事件与资源阻塞指标
    pub fn analyze_with_signals(
        &mut self,
        sample: &Sample,
        input: &ExternalFreezeInput,
    ) -> Vec<StutterEvent> {
        let tick_now = SystemTime::now();
        let max_gap = Duration::from_secs(self.config.max_tick_gap_secs as u64);

        let mut frame_dt = Duration::ZERO;
        if let Some(last) = self.last_tick {
            match tick_now.duration_since(last) {
                Ok(gap) if gap > max_gap => {
                    // C30: 用去休眠中断时间区分真休眠与真卡死；真休眠时重置并丢弃唤醒同 tick 的假信号
                    let is_sleep = input
                        .unbiased_dt_ms
                        .is_none_or(|dt| dt <= max_gap.as_millis() as u64);
                    if is_sleep {
                        self.reset_after_gap();
                        self.last_tick = Some(tick_now);
                        return Vec::new();
                    }
                    if let Some(dt_ms) = input.unbiased_dt_ms {
                        frame_dt = Duration::from_millis(dt_ms);
                    }
                }
                Ok(gap) => {
                    frame_dt = input
                        .unbiased_dt_ms
                        .map(Duration::from_millis)
                        .unwrap_or(gap);
                }
                Err(_) => {}
            }
        }
        self.last_tick = Some(tick_now);

        self.history.push(sample.clone());
        if self.history.len() > 120 {
            self.history.remove(0);
        }

        if let Some(f) = sample.cpu_freq_mhz {
            self.freq_peak = Some(
                self.freq_peak
                    .map_or(f, |p| (p * self.config.thermal_freq_peak_decay).max(f)),
            );
        }

        let mut causes = Vec::new();
        causes.extend(self.check_hard_thresholds(sample));
        causes.extend(self.check_spike());

        if let Some(active) = &input.active {
            causes.push(active.detail.clone());
        }

        let has_any_pressure = causes
            .iter()
            .any(|c| CauseKind::from_cause(c).is_some_and(|k| k.is_pressure()));

        let mut events = Vec::new();
        let mut remaining_completed: Vec<&ExternalFreezeSignal> = input.completed.iter().collect();

        if has_any_pressure {
            // C2: 本 tick 已进入卡顿（含刚触发这次），把它计入窗口峰值；结束 tick 不计入
            self.current_peaks.observe(sample);

            let frame_confirmed = causes.iter().any(|c| {
                !is_hysteresis_hold(c)
                    && matches!(CauseKind::from_cause(c), Some(k) if k.is_pressure())
            });
            if self.stutter_start.is_none() {
                self.session_confirmed_ms = 0;
                self.direct_session = None;
            }
            if frame_confirmed {
                self.session_confirmed_ms += frame_dt.as_millis() as u64;
            }

            if let Some(active) = &input.active {
                let pinned = active
                    .pid
                    .zip(active.proc_name.as_ref())
                    .filter(|(p, n)| *p > 0 && !n.is_empty())
                    .map(|(p, n)| (p, n.clone()));
                match self.direct_session.as_mut() {
                    Some(sess) => {
                        sess.duration_ms = sess.duration_ms.max(active.duration_ms);
                        if pinned.is_some() {
                            sess.pinned_culprit = pinned;
                        }
                    }
                    None => {
                        self.direct_session = Some(DirectFreezeSession {
                            kind: active.kind,
                            onset_unix_ms: active.onset_unix_ms,
                            duration_ms: active.duration_ms,
                            pinned_culprit: pinned,
                        });
                    }
                }
            }

            self.need_process_snapshot = true;
            let now = SystemTime::now();

            for p in &sample.top_processes {
                let entry = self
                    .current_culprits
                    .entry(p.pid)
                    .or_insert_with(|| p.clone());
                Self::accumulate_culprit(entry, p);
            }

            if self.stutter_start.is_none() {
                self.stutter_start = Some(now);
                self.current_causes = causes;
                self.current_cause_real_text.clear();

                for c in &self.current_causes {
                    if let Some(k) = CauseKind::from_cause(c) {
                        self.current_cause_first_touch.entry(k).or_insert(now);
                    }
                    if !is_hysteresis_hold(c) {
                        self.current_cause_real_text
                            .insert(cause_key(c).to_string(), c.clone());
                    }
                }
            } else {
                for c in causes {
                    let key = cause_key(&c);
                    if !is_hysteresis_hold(&c) {
                        self.current_cause_real_text
                            .insert(key.to_string(), c.clone());
                    }
                    if let Some(pos) = self
                        .current_causes
                        .iter()
                        .position(|x| cause_key(x) == key)
                    {
                        self.current_causes[pos] = c;
                    } else {
                        let k = CauseKind::from_cause(&c);
                        self.current_causes.push(c);
                        if let Some(k) = k {
                            self.current_cause_first_touch.entry(k).or_insert(now);
                        }
                    }
                }
            }
        } else if let Some(start) = self.stutter_start {
            let wall_duration_ms = start.elapsed().map(|d| d.as_millis() as u64).unwrap_or(0);
            self.stutter_start = None;

            // C29, C30: 持续冻结刚结束时合并同一冻结的 completed 精确信息，避免重复生成两条事件
            let mut matched_completed: Option<&ExternalFreezeSignal> = None;
            if let Some(sess) = &self.direct_session
                && let Some(pos) = remaining_completed.iter().position(|sig| {
                    sig.kind == sess.kind && (sig.onset_unix_ms - sess.onset_unix_ms).abs() <= 3_000
                }) {
                    matched_completed = Some(remaining_completed.remove(pos));
                }

            let qualified = self.direct_session.is_some()
                || self.session_confirmed_ms >= self.config.sustained_seconds as u64 * 1000;

            if qualified {
                let has_pressure = self
                    .current_causes
                    .iter()
                    .any(|c| CauseKind::from_cause(c).is_some_and(|k| k.is_pressure()));
                if has_pressure {
                    if let (Some(sess), Some(sig)) = (self.direct_session.as_mut(), matched_completed)
                    {
                        let key = cause_key(&sig.detail);
                        self.current_cause_real_text
                            .insert(key.to_string(), sig.detail.clone());
                        if let Some(pos) = self
                            .current_causes
                            .iter()
                            .position(|x| cause_key(x) == key)
                        {
                            self.current_causes[pos] = sig.detail.clone();
                        } else {
                            self.current_causes.push(sig.detail.clone());
                        }
                        sess.duration_ms = sess.duration_ms.max(sig.duration_ms);
                        if let (Some(pid), Some(name)) = (sig.pid, sig.proc_name.as_ref())
                            && pid > 0 && !name.is_empty() {
                                sess.pinned_culprit = Some((pid, name.clone()));
                            }
                    }

                    let cause_first_touch: HashMap<CauseKind, i64> = self
                        .current_cause_first_touch
                        .iter()
                        .map(|(k, t)| {
                            let off = t
                                .duration_since(start)
                                .map(|d| d.as_millis() as i64)
                                .unwrap_or(0);
                            (*k, off)
                        })
                        .collect();

                    let mut cause_kinds: Vec<CauseKind> = Vec::new();
                    for c in &self.current_causes {
                        if let Some(k) = CauseKind::from_cause(c)
                            && !cause_kinds.contains(&k) {
                                cause_kinds.push(k);
                            }
                    }
                    // C29: 直接冻结信号优先排在主因首位，其余按首次触发时间排序
                    cause_kinds.sort_by_key(|k| {
                        (
                            if k.is_direct_freeze() { 0u8 } else { 1u8 },
                            cause_first_touch.get(k).copied().unwrap_or(0),
                        )
                    });
                    let primary_cause = cause_kinds.first().copied();

                    let onset_ts = self
                        .direct_session
                        .as_ref()
                        .map(|s| s.onset_unix_ms)
                        .unwrap_or_else(|| {
                            start
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_millis() as i64)
                                .unwrap_or(0)
                        });
                    let duration_ms = match &self.direct_session {
                        Some(s) => s.duration_ms.max(wall_duration_ms),
                        None => wall_duration_ms,
                    };
                    let pinned_pid = self
                        .direct_session
                        .as_ref()
                        .and_then(|s| s.pinned_culprit.as_ref())
                        .map_or(0, |(p, _)| *p);
                    let has_direct = self.direct_session.is_some();

                    let blocked = match primary_cause {
                        Some(k) if k.is_direct_freeze() => {
                            self.in_direct_cooldown(k, pinned_pid, onset_ts)
                        }
                        other => self.in_resource_cooldown(other),
                    };

                    if !blocked {
                        let culprits = self.extract_culprits(sample);
                        let mut stored_causes: Vec<String> = self
                            .current_causes
                            .iter()
                            .map(|c| {
                                if is_hysteresis_hold(c) {
                                    self.current_cause_real_text
                                        .get(cause_key(c))
                                        .cloned()
                                        .unwrap_or_else(|| c.clone())
                                } else {
                                    c.clone()
                                }
                            })
                            .collect();

                        // C29: 真实冻结事件（鼠标/软件无响应）即使当时在编译也不隐藏，仅纯资源事件标记本地构建自伤
                        let build_tools = if has_direct {
                            Vec::new()
                        } else {
                            build_induced_tools(&culprits)
                        };
                        let build_induced = !build_tools.is_empty();
                        if build_induced {
                            stored_causes.push(build_induced_note(&build_tools));
                        }

                        let severity = Self::determine_severity(
                            &self.current_causes,
                            duration_ms.max(self.session_confirmed_ms),
                            primary_cause,
                        );
                        let event = StutterEvent {
                            id: 0,
                            timestamp: Utc::now(),
                            duration_ms,
                            severity,
                            causes: stored_causes,
                            cause_kinds,
                            primary_cause,
                            cause_first_touch,
                            onset_ts: Some(onset_ts),
                            snapshot: sample.clone(),
                            culprits,
                            build_induced,
                            peaks: Some(self.current_peaks.clone()),
                            // C2: 开机时刻由 service 侧在事件生成后补齐，检测器本身不持有开机时间
                            since_boot_secs: None,
                        };
                        if let Some(k) = primary_cause {
                            if k.is_direct_freeze() {
                                self.record_direct_emitted(k, pinned_pid, onset_ts);
                            } else {
                                self.last_event_at = Some(SystemTime::now());
                                self.last_event_primary = primary_cause;
                            }
                        }
                        events.push(event);
                    }
                }
            }

            self.clear_session();
        }

        // C29, C30: 处理在两次 tick 之间已完成（或独立触发）的真实冻结信号
        for sig in remaining_completed {
            let pid = sig.pid.unwrap_or(0);
            if self.in_direct_cooldown(sig.kind, pid, sig.onset_unix_ms) {
                continue;
            }
            if let Some(ev) = self.build_direct_signal_event(sig, sample) {
                self.record_direct_emitted(sig.kind, pid, sig.onset_unix_ms);
                events.push(ev);
            }
        }

        events
    }

    fn build_direct_signal_event(
        &self,
        sig: &ExternalFreezeSignal,
        sample: &Sample,
    ) -> Option<StutterEvent> {
        let mut causes = vec![sig.detail.clone()];
        let mut cause_kinds = vec![sig.kind];
        let mut cause_first_touch = HashMap::new();
        cause_first_touch.insert(sig.kind, 0);

        // C2: 附带发生冻结时的资源上下文供 Agent 定位根因
        if sample.cpu_usage_percent >= self.config.cpu_threshold {
            causes.push(format!(
                "CPU usage {:.1}% > {}%",
                sample.cpu_usage_percent, self.config.cpu_threshold
            ));
            if !cause_kinds.contains(&CauseKind::CpuHigh) {
                cause_kinds.push(CauseKind::CpuHigh);
                cause_first_touch.insert(CauseKind::CpuHigh, 0);
            }
        }
        if sample.page_reads_per_sec > self.config.page_reads_threshold
            && self.config.paging_has_pressure_evidence(sample)
        {
            causes.push(format!(
                "Memory paging {:.1}/s > {}/s",
                sample.page_reads_per_sec, self.config.page_reads_threshold
            ));
            if !cause_kinds.contains(&CauseKind::MemLow) {
                cause_kinds.push(CauseKind::MemLow);
                cause_first_touch.insert(CauseKind::MemLow, 0);
            }
        }
        if self.config.disk_busy_saturated(sample) {
            causes.push(format!(
                "Disk busy {:.1}% (IO {:.1}ms)",
                sample.disk_busy_percent, sample.disk_avg_io_ms
            ));
            if !cause_kinds.contains(&CauseKind::DiskBusy) {
                cause_kinds.push(CauseKind::DiskBusy);
                cause_first_touch.insert(CauseKind::DiskBusy, 0);
            }
        }

        let pinned = sig
            .pid
            .zip(sig.proc_name.as_ref())
            .filter(|(p, n)| *p > 0 && !n.is_empty())
            .map(|(p, n)| (p, n.clone()));
        let culprits =
            merge_culprits_with_pinned(pinned, sample.top_processes.clone(), &sample.top_processes);

        let mut peaks = EventPeaks::default();
        peaks.observe(sample);

        let severity = Self::determine_severity(&causes, sig.duration_ms, Some(sig.kind));
        Some(StutterEvent {
            id: 0,
            timestamp: Utc::now(),
            duration_ms: sig.duration_ms,
            severity,
            causes,
            cause_kinds,
            primary_cause: Some(sig.kind),
            cause_first_touch,
            onset_ts: Some(sig.onset_unix_ms),
            snapshot: sample.clone(),
            culprits,
            build_induced: false,
            peaks: Some(peaks),
            since_boot_secs: None,
        })
    }

    fn clear_session(&mut self) {
        self.current_causes.clear();
        self.current_culprits.clear();
        self.current_cause_first_touch.clear();
        self.current_cause_real_text.clear();
        self.session_confirmed_ms = 0;
        self.direct_session = None;
        self.need_process_snapshot = false;
        self.current_peaks = EventPeaks::default();
    }

    fn reset_after_gap(&mut self) {
        self.stutter_start = None;
        self.clear_session();
        self.cpu_active = false;
        self.cpu_spike_active = false;
        self.net_spike_active = false;
        self.mem_spike_active = false;
        self.disk_busy_active = false;
        self.dpc_active = false;
        self.interrupt_active = false;
        self.ctx_switch_active = false;
        self.thermal_active = false;
        self.mem_level_active = false;
        self.mem_level_suppressed = false;
        self.mem_active_since = None;
        self.cpu_band_since = None;
        self.mem_band_since = None;
        self.disk_band_since = None;
        self.dpc_band_since = None;
        self.interrupt_band_since = None;
        self.ctx_band_since = None;
        self.ctx_over_recent.clear();
        self.history.clear();
    }

    fn check_hard_thresholds(&mut self, sample: &Sample) -> Vec<String> {
        let mut causes = Vec::new();

        if sample.cpu_usage_percent > self.config.cpu_threshold {
            self.cpu_active = true;
        } else if sample.cpu_usage_percent <= self.config.cpu_threshold - self.config.cpu_hysteresis
        {
            self.cpu_active = false;
        }

        band_hold_step(
            &mut self.cpu_active,
            &mut self.cpu_band_since,
            sample.cpu_usage_percent > self.config.cpu_threshold,
            self.config.hysteresis_hold_max_secs,
        );
        if self.cpu_active {
            if sample.cpu_usage_percent > self.config.cpu_threshold {
                causes.push(format!(
                    "CPU usage {:.1}% > {}%",
                    sample.cpu_usage_percent, self.config.cpu_threshold
                ));
            } else {
                causes.push(format!(
                    "CPU usage {:.1}%（滞回保持，阈值 {}%）",
                    sample.cpu_usage_percent, self.config.cpu_threshold
                ));
            }
        }

        // C29: 仅在真正会导致分配/换页阻塞（可用物理内存枯竭或提交上限逼近 98%）时触发内存硬阈值，避免静态高占用但流畅操作时误报
        let avail_under_entry = sample.mem_total_mb > 0
            && (sample.mem_available_mb as f32) < self.config.mem_threshold_mb as f32;
        let threshold = self.config.commit_threshold_percent.clamp(98.0, 100.0);
        let commit_over_entry = sample.commit_limit_bytes > 0
            && (sample.commit_bytes as f64 / sample.commit_limit_bytes as f64)
                >= threshold / 100.0;
        let any_entry = avail_under_entry || commit_over_entry;

        let all_exit = (sample.mem_total_mb == 0
            || (sample.mem_available_mb as f32)
                >= self.config.mem_threshold_mb as f32 * self.config.mem_available_exit_ratio)
            && !commit_over_entry;

        if self.mem_level_suppressed {
            if all_exit {
                self.mem_level_suppressed = false;
            }
        } else if !self.mem_level_active {
            if any_entry {
                self.mem_level_active = true;
                self.mem_active_since = Some(SystemTime::now());
            }
        } else if all_exit {
            self.mem_level_active = false;
            self.mem_active_since = None;
        } else {
            let chronic = self
                .mem_active_since
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|d| {
                    d >= Duration::from_secs(self.config.mem_chronic_seconds as u64)
                });
            if chronic {
                self.mem_level_active = false;
                self.mem_level_suppressed = true;
                self.mem_active_since = None;
            }
        }

        band_hold_step(
            &mut self.mem_level_active,
            &mut self.mem_band_since,
            any_entry,
            self.config.hysteresis_hold_max_secs,
        );

        if !self.mem_level_active {
            self.mem_active_since = None;
        }
        if self.mem_level_active {
            let avail_exit_line =
                self.config.mem_threshold_mb as f32 * self.config.mem_available_exit_ratio;
            if avail_under_entry {
                causes.push(format!(
                    "Available memory {}MB < {}MB",
                    sample.mem_available_mb, self.config.mem_threshold_mb
                ));
            } else if sample.mem_total_mb > 0 && (sample.mem_available_mb as f32) < avail_exit_line
            {
                causes.push(format!(
                    "Available memory {}MB（滞回保持，退出线 {}MB）",
                    sample.mem_available_mb, avail_exit_line as u64
                ));
            }

            if commit_over_entry {
                let pct = (sample.commit_bytes as f64 / sample.commit_limit_bytes as f64) * 100.0;
                causes.push(format!("Commit charge {:.1}% >= {threshold}%", pct));
            }
        }

        // C29: 硬缺页风暴直接造成交互卡死，即使静态高内存已被慢性静默，也不得屏蔽硬缺页检测
        let paging_has_pressure_evidence = self.config.paging_has_pressure_evidence(sample);
        if sample.page_reads_per_sec > self.config.page_reads_threshold
            && paging_has_pressure_evidence
        {
            causes.push(format!(
                "Memory paging {:.1}/s > {}/s",
                sample.page_reads_per_sec, self.config.page_reads_threshold
            ));
        }

        let disk_busy = self.config.disk_busy_saturated(sample);
        if disk_busy {
            self.disk_busy_active = true;
        } else if sample.disk_busy_percent
            <= self.config.disk_busy_threshold_percent * self.config.sys_signal_hysteresis_ratio
            && sample.disk_avg_io_ms
                <= self.config.disk_io_threshold_ms * self.config.sys_signal_hysteresis_ratio
        {
            self.disk_busy_active = false;
        }

        band_hold_step(
            &mut self.disk_busy_active,
            &mut self.disk_band_since,
            disk_busy,
            self.config.hysteresis_hold_max_secs,
        );
        if self.disk_busy_active {
            if disk_busy {
                causes.push(format!(
                    "Disk busy {:.1}% (IO {:.1}ms)",
                    sample.disk_busy_percent, sample.disk_avg_io_ms
                ));
            } else {
                causes.push(format!(
                    "Disk busy {:.1}% (IO {:.1}ms)（滞回保持，阈值 {}% / {}ms）",
                    sample.disk_busy_percent,
                    sample.disk_avg_io_ms,
                    self.config.disk_busy_threshold_percent,
                    self.config.disk_io_threshold_ms
                ));
            }
        }

        self.dpc_active = sys_signal_hysteresis(
            self.dpc_active,
            sample.dpc_percent,
            self.config.dpc_threshold_percent,
            self.config.sys_signal_hysteresis_ratio,
        );
        band_hold_step(
            &mut self.dpc_active,
            &mut self.dpc_band_since,
            sample.dpc_percent > self.config.dpc_threshold_percent,
            self.config.hysteresis_hold_max_secs,
        );
        if self.dpc_active {
            if sample.dpc_percent > self.config.dpc_threshold_percent {
                causes.push(format!(
                    "DPC time {:.1}% > {}%",
                    sample.dpc_percent, self.config.dpc_threshold_percent
                ));
            } else {
                causes.push(format!(
                    "DPC time {:.1}%（滞回保持，阈值 {}%）",
                    sample.dpc_percent, self.config.dpc_threshold_percent
                ));
            }
        }

        self.interrupt_active = sys_signal_hysteresis(
            self.interrupt_active,
            sample.interrupt_percent,
            self.config.interrupt_threshold_percent,
            self.config.sys_signal_hysteresis_ratio,
        );
        band_hold_step(
            &mut self.interrupt_active,
            &mut self.interrupt_band_since,
            sample.interrupt_percent > self.config.interrupt_threshold_percent,
            self.config.hysteresis_hold_max_secs,
        );
        if self.interrupt_active {
            if sample.interrupt_percent > self.config.interrupt_threshold_percent {
                causes.push(format!(
                    "Interrupt time {:.1}% > {}%",
                    sample.interrupt_percent, self.config.interrupt_threshold_percent
                ));
            } else {
                causes.push(format!(
                    "Interrupt time {:.1}%（滞回保持，阈值 {}%）",
                    sample.interrupt_percent, self.config.interrupt_threshold_percent
                ));
            }
        }

        let ctx_cores = crate::types::logical_core_count(sample) as f32;
        let ctx_per_core = sample.context_switches_per_sec / ctx_cores;
        let ctx_over_entry = ctx_per_core > self.config.context_switch_threshold_per_core;

        self.ctx_over_recent.push(ctx_over_entry);
        if self.ctx_over_recent.len() > CTX_CONFIRM_WINDOW {
            self.ctx_over_recent.remove(0);
        }
        let ctx_confirmed = self.ctx_over_recent.iter().filter(|&&b| b).count() >= CTX_CONFIRM_MIN;
        let ctx_want_active = sys_signal_hysteresis(
            self.ctx_switch_active,
            ctx_per_core,
            self.config.context_switch_threshold_per_core,
            self.config.sys_signal_hysteresis_ratio,
        );

        self.ctx_switch_active = ctx_want_active
            && (self.ctx_switch_active
                || (ctx_over_entry
                    && ctx_confirmed
                    && self.config.ctx_switch_has_pressure_evidence(sample)));

        band_hold_step(
            &mut self.ctx_switch_active,
            &mut self.ctx_band_since,
            ctx_confirmed,
            self.config.hysteresis_hold_max_secs,
        );
        if self.ctx_switch_active {
            if ctx_over_entry {
                causes.push(format!(
                    "Context switches {:.0}/s = {:.0}/core > {:.0}/core",
                    sample.context_switches_per_sec,
                    ctx_per_core,
                    self.config.context_switch_threshold_per_core
                ));
            } else {
                causes.push(format!(
                    "Context switches {:.0}/s（滞回保持，{:.0}/core，阈值 {:.0}/core）",
                    sample.context_switches_per_sec,
                    ctx_per_core,
                    self.config.context_switch_threshold_per_core
                ));
            }
        }

        let has_thermal = sample.cpu_temp_celsius.is_some() && sample.cpu_freq_mhz.is_some();
        if has_thermal {
            let t = sample.cpu_temp_celsius.unwrap();
            let f = sample.cpu_freq_mhz.unwrap();
            let load = sample.cpu_usage_percent > THERMAL_LOAD_MIN_USAGE;
            let hot = t > self.config.thermal_threshold_celsius;
            let dropped = self
                .freq_peak
                .is_some_and(|peak| peak > 0.0 && f < peak * self.config.thermal_freq_drop_ratio);
            self.thermal_active = hot && dropped && load;
        }
        if self.thermal_active && let Some(t)=sample.cpu_temp_celsius {
            let f = sample.cpu_freq_mhz.unwrap_or(0.0);
            let peak = self.freq_peak.unwrap_or(f);
            let drop = if peak > 0.0 {
                ((1.0 - f / peak) * 100.0) as i32
            } else {
                0
            };
            causes.push(format!(
                "Thermal throttle: CPU {:.0}°C, freq {:.0}MHz < {:.0}MHz (drop {}%)",
                t, f, peak, drop
            ));
        }

        causes
    }

    fn check_spike(&mut self) -> Vec<String> {
        let mut causes = Vec::new();
        let len = self.history.len();
        if len < 70 {
            return causes;
        }

        let recent = &self.history[len - 10..];
        let baseline = &self.history[len - 70..len - 10];

        // C29: CPU/网络突增仅作辅助归因（CauseKind::is_pressure() == false），不会单独触发卡顿事件
        let cpu_r: Vec<f32> = recent.iter().map(|s| s.cpu_usage_percent).collect();
        let cpu_b: Vec<f32> = baseline.iter().map(|s| s.cpu_usage_percent).collect();
        Self::spike_check(
            &mut causes,
            "CPU",
            "%",
            &cpu_r,
            &cpu_b,
            self.config.spike_ratio,
            self.config.spike_min_cpu_percent,
            &mut self.cpu_spike_active,
        );

        let net_r: Vec<f32> = recent
            .iter()
            .map(|s| (s.net_sent_bps + s.net_recv_bps) as f32)
            .collect();
        let net_b: Vec<f32> = baseline
            .iter()
            .map(|s| (s.net_sent_bps + s.net_recv_bps) as f32)
            .collect();
        Self::spike_check(
            &mut causes,
            "Network",
            "B/s",
            &net_r,
            &net_b,
            self.config.spike_ratio,
            self.config.spike_min_bps as f32,
            &mut self.net_spike_active,
        );

        let mem_r: Vec<f32> = recent.iter().map(|s| s.mem_available_mb as f32).collect();
        let mem_b: Vec<f32> = baseline.iter().map(|s| s.mem_available_mb as f32).collect();
        let r_avg = avg(&mem_r);
        let b_avg = avg(&mem_b);
        if b_avg > 1.0 && r_avg < self.config.mem_threshold_mb as f32 {
            let ratio = (b_avg - r_avg).max(0.0) / b_avg;
            if ratio > self.config.spike_ratio {
                self.mem_spike_active = true;
            } else if ratio < self.config.spike_ratio * 0.5 {
                self.mem_spike_active = false;
            }
            if self.mem_spike_active {
                causes.push(format!(
                    "Memory available spike: {:.0}MB → {:.0}MB",
                    b_avg, r_avg
                ));
            }
        } else {
            self.mem_spike_active = false;
        }

        causes
    }

    #[expect(clippy::too_many_arguments)]
    fn spike_check(
        causes: &mut Vec<String>,
        name: &str,
        unit: &str,
        recent: &[f32],
        baseline: &[f32],
        threshold: f32,
        min_abs: f32,
        active: &mut bool,
    ) {
        const CONFIRM_MIN: usize = 6;
        let r_avg = avg(recent);
        let b_avg = avg(baseline);
        let over = recent
            .iter()
            .filter(|&&v| {
                v >= min_abs && b_avg > 1.0 && v > b_avg && (v - b_avg) / b_avg > threshold
            })
            .count();
        if over >= CONFIRM_MIN {
            *active = true;
        } else if b_avg <= 1.0 || (r_avg - b_avg).max(0.0) / b_avg < threshold * 0.5 {
            *active = false;
        }
        if *active {
            causes.push(format!(
                "{} spike: {:.1}{} → {:.1}{}",
                name, b_avg, unit, r_avg, unit
            ));
        }
    }

    fn determine_severity(
        causes: &[String],
        duration_ms: u64,
        primary: Option<CauseKind>,
    ) -> Severity {
        let mut seen_kinds: Vec<CauseKind> = Vec::new();
        let count = causes
            .iter()
            .filter(|c| match CauseKind::from_cause(c) {
                Some(k) => {
                    if !k.is_pressure() {
                        return false;
                    }
                    if seen_kinds.contains(&k) {
                        return false;
                    }
                    seen_kinds.push(k);
                    true
                }
                None => true,
            })
            .count();
        if let Some(pk) = primary.filter(|k| k.is_direct_freeze()) {
            if matches!(pk, CauseKind::DriverTimeout | CauseKind::HardwareError)
                || duration_ms >= 5_000
                || count >= 3
            {
                return Severity::Critical;
            }
            if pk == CauseKind::SystemFreeze || duration_ms >= 1_500 || count >= 2 {
                return Severity::Major;
            }
            return Severity::Minor;
        }
        if count >= 3 || duration_ms > 30_000 {
            Severity::Critical
        } else if count >= 2 || duration_ms > 10_000 {
            Severity::Major
        } else {
            Severity::Minor
        }
    }

    fn extract_culprits(&mut self, sample: &Sample) -> Vec<ProcessBrief> {
        let pinned = self
            .direct_session
            .as_mut()
            .and_then(|s| s.pinned_culprit.take());
        let all: Vec<ProcessBrief> = self.current_culprits.values().cloned().collect();
        self.current_culprits.clear();
        merge_culprits_with_pinned(pinned, all, &sample.top_processes)
    }

    // C2: 违规进程按事件窗口内的最坏占用累积。首个 tick 的指纹还没有 IO 基线（None），
    // 若只保留首个 clone，后续 tick 拿到的真实读写速率会被永久丢掉，事件里 IO 恒为 None
    fn accumulate_culprit(entry: &mut ProcessBrief, p: &ProcessBrief) {
        entry.cpu_usage_percent = entry.cpu_usage_percent.max(p.cpu_usage_percent);
        entry.mem_used_mb = entry.mem_used_mb.max(p.mem_used_mb);
        entry.io_read_bps = max_option(entry.io_read_bps, p.io_read_bps);
        entry.io_write_bps = max_option(entry.io_write_bps, p.io_write_bps);
        entry.handle_count = max_option(entry.handle_count, p.handle_count);
        entry.gdi_objects = max_option(entry.gdi_objects, p.gdi_objects);
    }
}

fn merge_culprits_with_pinned(
    pinned: Option<(u32, String)>,
    candidates: Vec<ProcessBrief>,
    fallback_top: &[ProcessBrief],
) -> Vec<ProcessBrief> {
    let merged = ProcessBrief::merge_top(candidates, 3, 3, 6);
    let Some((pid, name)) = pinned.filter(|(p, _)| *p > 0) else {
        return merged;
    };
    let mut out = Vec::with_capacity(6);
    if let Some(existing) = merged
        .iter()
        .find(|p| p.pid == pid)
        .or_else(|| fallback_top.iter().find(|p| p.pid == pid))
    {
        out.push(existing.clone());
    } else {
        out.push(ProcessBrief {
            pid,
            name,
            ..Default::default()
        });
    }
    for p in merged {
        if !out.iter().any(|c| c.pid == p.pid) {
            out.push(p);
        }
        if out.len() >= 6 {
            break;
        }
    }
    out
}

fn avg(v: &[f32]) -> f32 {
    if v.is_empty() {
        0.0
    } else {
        v.iter().sum::<f32>() / v.len() as f32
    }
}

// C2: 峰值累积要能跨越「首个 tick 没采到」的 None：任一时刻采到值就留下，之后取较大者
fn max_option<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    }
}

fn sys_signal_hysteresis(active: bool, value: f32, threshold: f32, ratio: f32) -> bool {
    if value > threshold {
        true
    } else if value <= threshold * ratio {
        false
    } else {
        active
    }
}

fn band_hold_step(
    active: &mut bool,
    band_since: &mut Option<Instant>,
    over_entry: bool,
    max_hold_secs: u32,
) {
    if !*active {
        *band_since = None;
        return;
    }
    if over_entry {
        *band_since = None;
    } else if band_since
        .get_or_insert_with(Instant::now)
        .elapsed()
        >= Duration::from_secs(max_hold_secs as u64)
    {
        *active = false;
        *band_since = None;
    }
}

#[cfg(test)]
mod peaks_tests {
    use super::*;

    // C2: 事件必须带上窗口内峰值而不是结束瞬间的采样，Agent 才能据此判断真实根因
    #[test]
    fn c2_event_peaks_cover_window_not_exit_sample() {
        let config = DetectionConfig {
            sustained_seconds: 0,
            event_cooldown_secs: 0,
            ..Default::default()
        };
        let mut detector = Detector::new(&config);

        let first = Sample {
            cpu_usage_percent: 96.0,
            mem_usage_percent: 97.0,
            mem_total_mb: 32_768,
            mem_available_mb: 200,
            page_reads_per_sec: 120.0,
            ..Default::default()
        };
        assert!(detector.analyze(&first).is_none());

        let hotter = Sample {
            cpu_usage_percent: 84.0,
            mem_usage_percent: 97.5,
            mem_total_mb: 32_768,
            mem_available_mb: 180,
            page_reads_per_sec: 15_769.0,
            commit_bytes: 12_000_000_000,
            disk_busy_percent: 97.0,
            disk_avg_io_ms: 130.0,
            ..Default::default()
        };
        assert!(detector.analyze(&hotter).is_none());

        let recovered = Sample {
            cpu_usage_percent: 5.0,
            mem_usage_percent: 40.0,
            mem_total_mb: 32_768,
            mem_available_mb: 8_000,
            ..Default::default()
        };
        let event = detector.analyze(&recovered).expect("卡顿结束时必须生成事件");

        let peaks = event.peaks.expect("事件必须带窗口峰值");
        assert_eq!(peaks.sample_count, 2);
        assert_eq!(peaks.max_cpu_percent, 96.0);
        assert_eq!(peaks.max_mem_percent, 97.5);
        assert_eq!(peaks.min_mem_available_mb, 180);
        assert_eq!(peaks.max_page_reads_per_sec, 15_769.0);
        assert_eq!(peaks.max_commit_bytes, 12_000_000_000);
        assert_eq!(peaks.max_disk_busy_percent, 97.0);
        assert_eq!(peaks.max_disk_io_ms, 130.0);

        assert_eq!(event.snapshot.cpu_usage_percent, 5.0);
        assert_eq!(event.snapshot.mem_available_mb, 8_000);

        assert_eq!(detector.current_peaks.sample_count, 0);
        assert_eq!(detector.current_peaks.max_cpu_percent, 0.0);
    }

    // C2: 被冷却丢弃的事件不能把上一轮的峰值漏进下一次事件
    #[test]
    fn c2_discarded_cooldown_event_resets_peaks() {
        let config = DetectionConfig {
            sustained_seconds: 0,
            event_cooldown_secs: 90,
            ..Default::default()
        };
        let mut detector = Detector::new(&config);

        let hot = Sample {
            cpu_usage_percent: 96.0,
            dpc_percent: 25.0,
            mem_total_mb: 32_768,
            mem_available_mb: 8_000,
            ..Default::default()
        };
        let calm = Sample {
            cpu_usage_percent: 5.0,
            dpc_percent: 0.5,
            mem_usage_percent: 40.0,
            mem_total_mb: 32_768,
            mem_available_mb: 8_000,
            ..Default::default()
        };

        assert!(detector.analyze(&hot).is_none());
        let first = detector.analyze(&calm).expect("第一轮必须生成事件");
        assert_eq!(first.peaks.unwrap().max_cpu_percent, 96.0);

        assert!(detector.analyze(&hot).is_none());
        assert!(
            detector.analyze(&calm).is_none(),
            "同一首要原因的冷却期内应丢弃事件"
        );
        assert_eq!(detector.current_peaks.sample_count, 0);
        assert_eq!(detector.current_peaks.max_cpu_percent, 0.0);
    }

    // C2: 首个 tick 的指纹还没建立 IO 基线（None），后续 tick 采到的读写速率必须补进 culprits
    #[test]
    fn c2_accumulate_culprit_keeps_later_io_and_maxima() {
        let mut entry = ProcessBrief {
            pid: 7,
            name: "app".into(),
            cpu_usage_percent: 10.0,
            mem_used_mb: 100,
            ..Default::default()
        };
        assert!(entry.io_read_bps.is_none());

        let later = ProcessBrief {
            pid: 7,
            name: "app".into(),
            cpu_usage_percent: 5.0,
            mem_used_mb: 80,
            io_read_bps: Some(1_000),
            io_write_bps: Some(2_000),
            handle_count: Some(300),
            gdi_objects: Some(20),
            ..Default::default()
        };
        Detector::accumulate_culprit(&mut entry, &later);
        assert_eq!(entry.cpu_usage_percent, 10.0);
        assert_eq!(entry.mem_used_mb, 100);
        assert_eq!(entry.io_read_bps, Some(1_000));
        assert_eq!(entry.io_write_bps, Some(2_000));
        assert_eq!(entry.handle_count, Some(300));
        assert_eq!(entry.gdi_objects, Some(20));

        let lower = ProcessBrief {
            pid: 7,
            name: "app".into(),
            cpu_usage_percent: 96.0,
            mem_used_mb: 400,
            io_read_bps: Some(500),
            io_write_bps: None,
            handle_count: Some(250),
            gdi_objects: None,
            ..Default::default()
        };
        Detector::accumulate_culprit(&mut entry, &lower);
        assert_eq!(entry.cpu_usage_percent, 96.0);
        assert_eq!(entry.mem_used_mb, 400);
        assert_eq!(entry.io_read_bps, Some(1_000));
        assert_eq!(entry.io_write_bps, Some(2_000));
        assert_eq!(entry.handle_count, Some(300));
        assert_eq!(entry.gdi_objects, Some(20));
    }

    // C29: 正常高负载（CPU 突增、纯 CPU 满载无冻结、无缺页的静态高内存）不得误报卡顿
    #[test]
    fn c29_normal_high_load_never_emits_stutter_event() {
        let config = DetectionConfig {
            sustained_seconds: 0,
            ..Default::default()
        };
        let mut detector = Detector::new(&config);

        let idle = Sample {
            cpu_usage_percent: 12.0,
            mem_usage_percent: 60.0,
            mem_total_mb: 32_768,
            mem_available_mb: 12_000,
            ..Default::default()
        };
        for _ in 0..65 {
            assert!(detector.analyze(&idle).is_none());
        }

        let heavy_smooth = Sample {
            cpu_usage_percent: 98.0,
            mem_usage_percent: 96.5,
            mem_total_mb: 32_768,
            mem_available_mb: 1_200,
            page_reads_per_sec: 15.0,
            ..Default::default()
        };
        for _ in 0..12 {
            assert!(detector.analyze(&heavy_smooth).is_none());
        }
        for _ in 0..5 {
            assert!(
                detector.analyze(&idle).is_none(),
                "未造成操作阻塞的纯高 CPU/静态高内存不得生成卡顿事件"
            );
        }
    }

    // C29: 静态内存慢性高占用后，一旦出现硬缺页风暴仍必须捕获卡顿
    #[test]
    fn c29_chronic_high_mem_does_not_suppress_hard_paging_storm() {
        let config = DetectionConfig {
            sustained_seconds: 0,
            event_cooldown_secs: 0,
            ..Default::default()
        };
        let mut detector = Detector::new(&config);
        detector.mem_level_suppressed = true;

        let paging = Sample {
            cpu_usage_percent: 25.0,
            mem_usage_percent: 94.0,
            mem_total_mb: 32_768,
            mem_available_mb: 1_500,
            page_reads_per_sec: 1_200.0,
            ..Default::default()
        };
        let calm = Sample {
            cpu_usage_percent: 15.0,
            mem_usage_percent: 94.0,
            mem_total_mb: 32_768,
            mem_available_mb: 1_500,
            page_reads_per_sec: 10.0,
            ..Default::default()
        };

        assert!(detector.analyze(&paging).is_none());
        let ev = detector
            .analyze(&calm)
            .expect("慢性高内存下硬缺页风暴必须触发卡顿事件");
        assert_eq!(ev.primary_cause, Some(CauseKind::MemLow));
        assert!(ev.causes.iter().any(|c| c.starts_with("Memory paging")));
    }

    // C29, C30: 低 CPU 下前台软件无响应 950ms（在两个 tick 之间完成）必须立即捕获并把该进程置顶为罪魁祸首
    #[test]
    fn c29_c30_short_ui_freeze_captured_without_high_cpu() {
        let config = DetectionConfig::default();
        let mut detector = Detector::new(&config);

        let calm = Sample {
            cpu_usage_percent: 8.0,
            mem_usage_percent: 55.0,
            mem_total_mb: 32_768,
            mem_available_mb: 14_000,
            top_processes: vec![ProcessBrief {
                pid: 99,
                name: "other.exe".into(),
                cpu_usage_percent: 12.0,
                mem_used_mb: 500,
                ..Default::default()
            }],
            ..Default::default()
        };
        let input = ExternalFreezeInput {
            active: None,
            completed: vec![ExternalFreezeSignal {
                kind: CauseKind::UiFrozen,
                onset_unix_ms: 1_700_000_000_000,
                duration_ms: 950,
                detail: "UI frozen: chrome.exe 无响应 1.0s（测试页面）".into(),
                pid: Some(4242),
                proc_name: Some("chrome.exe".into()),
            }],
            unbiased_dt_ms: Some(1_000),
        };

        let events = detector.analyze_with_signals(&calm, &input);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.primary_cause, Some(CauseKind::UiFrozen));
        assert_eq!(ev.duration_ms, 950);
        assert_eq!(ev.culprits[0].pid, 4242);
        assert_eq!(ev.culprits[0].name, "chrome.exe");
        assert!(!ev.build_induced);
    }

    // C29, C30: 跨多秒的持续前台冻结结束时，合并 completed 精确时长且只产出一条事件
    #[test]
    fn c29_c30_ongoing_direct_freeze_merges_completed_without_duplicate() {
        let config = DetectionConfig::default();
        let mut detector = Detector::new(&config);

        let calm = Sample {
            cpu_usage_percent: 10.0,
            mem_usage_percent: 50.0,
            mem_total_mb: 32_768,
            mem_available_mb: 15_000,
            ..Default::default()
        };
        let sig = ExternalFreezeSignal {
            kind: CauseKind::SystemFreeze,
            onset_unix_ms: 1_700_000_010_000,
            duration_ms: 1_200,
            detail: "System freeze: 桌面交互冻结 1.2s（鼠标/窗口消息阻塞）".into(),
            pid: None,
            proc_name: None,
        };
        let events1 = detector.analyze_with_signals(
            &calm,
            &ExternalFreezeInput {
                active: Some(sig.clone()),
                completed: vec![],
                unbiased_dt_ms: Some(1_000),
            },
        );
        assert!(events1.is_empty());

        let mut done_sig = sig;
        done_sig.duration_ms = 2_400;
        done_sig.detail = "System freeze: 桌面交互冻结 2.4s（鼠标/窗口消息阻塞）".into();
        let events2 = detector.analyze_with_signals(
            &calm,
            &ExternalFreezeInput {
                active: None,
                completed: vec![done_sig],
                unbiased_dt_ms: Some(1_000),
            },
        );
        assert_eq!(events2.len(), 1, "持续冻结结束合并后只应产出一条事件");
        assert_eq!(events2[0].primary_cause, Some(CauseKind::SystemFreeze));
        assert!(events2[0].duration_ms >= 2_400);
        assert_eq!(events2[0].severity, Severity::Major);
    }

    // C30: 电脑休眠唤醒（墙钟跳变但去休眠中断时间很小）必须静默重置并丢弃唤醒同 tick 的残留信号，不得误报
    #[test]
    fn c30_sleep_wakeup_resets_and_discards_same_tick_signals() {
        let config = DetectionConfig {
            sustained_seconds: 0,
            max_tick_gap_secs: 10,
            ..Default::default()
        };
        let mut detector = Detector::new(&config);

        let hot = Sample {
            dpc_percent: 25.0,
            mem_total_mb: 32_768,
            mem_available_mb: 8_000,
            ..Default::default()
        };
        detector.analyze(&hot);
        detector.last_tick = Some(SystemTime::now() - Duration::from_secs(3600));

        let calm = Sample {
            cpu_usage_percent: 5.0,
            mem_total_mb: 32_768,
            mem_available_mb: 8_000,
            ..Default::default()
        };
        let wakeup_signal = ExternalFreezeSignal {
            kind: CauseKind::SystemFreeze,
            onset_unix_ms: 1_700_000_099_000,
            duration_ms: 1_000,
            detail: "System freeze: 唤醒瞬间残留信号".into(),
            pid: None,
            proc_name: None,
        };
        let events = detector.analyze_with_signals(
            &calm,
            &ExternalFreezeInput {
                active: None,
                completed: vec![wakeup_signal],
                unbiased_dt_ms: Some(1_000),
            },
        );
        assert!(events.is_empty(), "休眠唤醒同 tick 必须静默重置，不得误报");
    }
}
