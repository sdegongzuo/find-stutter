use crate::collector::probe_foreground_window_frozen;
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


    ui_freeze_active: bool,

    last_ui_probe: Option<Instant>,

    ui_probe: Box<dyn Fn(u32) -> bool + Send>,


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


    current_culprits: HashMap<u32, ProcessBrief>,


    current_cause_first_touch: HashMap<CauseKind, SystemTime>,


    current_cause_real_text: HashMap<String, String>,


    need_process_snapshot: bool,


    last_event_at: Option<SystemTime>,
    last_event_primary: Option<CauseKind>,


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
            ui_freeze_active: false,
            last_ui_probe: None,
            ui_probe: Self::default_ui_probe(),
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
            current_culprits: HashMap::new(),
            current_cause_first_touch: HashMap::new(),
            current_cause_real_text: HashMap::new(),
            need_process_snapshot: false,
            last_event_at: None,
            last_event_primary: None,
            freq_peak: None,
            current_peaks: EventPeaks::default(),
        }
    }


    pub fn needs_process_snapshot(&self) -> bool {
        self.need_process_snapshot
    }


    fn in_event_cooldown(&self, primary: Option<CauseKind>) -> bool {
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


    fn default_ui_probe() -> Box<dyn Fn(u32) -> bool + Send> {
        Box::new(probe_foreground_window_frozen)
    }


    pub fn analyze(&mut self, sample: &Sample) -> Option<StutterEvent> {


        let tick_now = SystemTime::now();


        let mut frame_dt = Duration::ZERO;
        if let Some(last) = self.last_tick {
            match tick_now.duration_since(last) {
                Ok(gap)
                    if gap > Duration::from_secs(self.config.max_tick_gap_secs as u64) =>
                {
                    self.reset_after_gap();
                }
                Ok(gap) => frame_dt = gap,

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

        if !causes.is_empty() {


            // C2: 本 tick 已进入卡顿（含刚触发这次），把它计入窗口峰值；结束 tick 不计入
            self.current_peaks.observe(sample);


            let frame_confirmed = causes.iter().any(|c| {
                !is_hysteresis_hold(c)
                    && matches!(CauseKind::from_cause(c), Some(k) if k.is_pressure())
            });
            if self.stutter_start.is_none() {
                self.session_confirmed_ms = 0;
            }
            if frame_confirmed {
                self.session_confirmed_ms += frame_dt.as_millis() as u64;
            }


            self.maybe_probe_ui_freeze();
            if self.ui_freeze_active {
                causes.push(format!(
                    "UI frozen (前台窗口无响应 {}ms)",
                    self.config.ui_freeze_timeout_ms
                ));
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
                        self.current_cause_real_text.insert(key.to_string(), c.clone());
                    }
                    if let Some(pos) =
                        self.current_causes.iter().position(|x| cause_key(x) == key)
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
            None
        } else if let Some(start) = self.stutter_start {
            let duration_ms = start.elapsed().map(|d| d.as_millis() as u64).unwrap_or(0);
            self.stutter_start = None;


            if self.session_confirmed_ms >= self.config.sustained_seconds as u64 * 1000 {


                let has_pressure = self
                    .current_causes
                    .iter()
                    .any(|c| CauseKind::from_cause(c).map_or(false, |k| k.is_pressure()));
                if !has_pressure {
                    self.current_causes.clear();
                    self.current_culprits.clear();
                    self.current_cause_first_touch.clear();
                    self.current_cause_real_text.clear();
                    self.need_process_snapshot = false;
                    self.current_peaks = EventPeaks::default();
                    return None;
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
                    if let Some(k) = CauseKind::from_cause(c) {
                        if !cause_kinds.contains(&k) {
                            cause_kinds.push(k);
                        }
                    }
                }


                cause_kinds.sort_by_key(|k| cause_first_touch.get(k).copied().unwrap_or(0));
                let primary_cause = cause_kinds.first().copied();


                if self.in_event_cooldown(primary_cause) {
                    self.current_causes.clear();
                    self.current_culprits.clear();
                    self.current_cause_first_touch.clear();
                    self.current_cause_real_text.clear();
                    self.session_confirmed_ms = 0;
                    self.need_process_snapshot = false;
                    self.current_peaks = EventPeaks::default();
                    return None;
                }

                let culprits = self.extract_culprits();
                let onset_ts = start
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);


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


                let build_tools = build_induced_tools(&culprits);
                let build_induced = !build_tools.is_empty();
                if build_induced {
                    stored_causes.push(build_induced_note(&build_tools));
                }
                let event = StutterEvent {
                    id: 0,
                    timestamp: Utc::now(),
                    duration_ms,


                    severity: Self::determine_severity(
                        &self.current_causes,
                        self.session_confirmed_ms,
                    ),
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
                self.current_causes.clear();
                self.current_cause_first_touch.clear();
                self.current_cause_real_text.clear();
                self.session_confirmed_ms = 0;
                self.current_peaks = EventPeaks::default();

                self.last_event_at = Some(SystemTime::now());
                self.last_event_primary = primary_cause;


                self.need_process_snapshot = false;
                return Some(event);
            }
            self.current_causes.clear();
            self.current_culprits.clear();
            self.current_cause_first_touch.clear();
            self.current_cause_real_text.clear();
            self.session_confirmed_ms = 0;

            self.need_process_snapshot = false;
            self.current_peaks = EventPeaks::default();
            None
        } else {
            None
        }
    }


    fn reset_after_gap(&mut self) {
        self.stutter_start = None;
        self.current_causes.clear();
        self.current_culprits.clear();
        self.current_cause_first_touch.clear();
        self.current_cause_real_text.clear();
        self.need_process_snapshot = false;
        self.cpu_active = false;
        self.cpu_spike_active = false;
        self.net_spike_active = false;
        self.mem_spike_active = false;
        self.disk_busy_active = false;
        self.dpc_active = false;
        self.interrupt_active = false;
        self.ctx_switch_active = false;
        self.thermal_active = false;
        self.ui_freeze_active = false;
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
        self.session_confirmed_ms = 0;
        self.current_peaks = EventPeaks::default();
        self.history.clear();
    }

    fn check_hard_thresholds(&mut self, sample: &Sample) -> Vec<String> {
        let mut causes = Vec::new();


        if sample.cpu_usage_percent > self.config.cpu_threshold {
            self.cpu_active = true;
        } else if sample.cpu_usage_percent <= self.config.cpu_threshold - self.config.cpu_hysteresis {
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


        let usage_over_entry = sample.mem_usage_percent > self.config.mem_threshold_percent;
        let avail_under_entry =
            (sample.mem_available_mb as f32) < self.config.mem_threshold_mb as f32;
        let any_entry = usage_over_entry || avail_under_entry;


        let all_exit = sample.mem_usage_percent
            <= self.config.mem_threshold_percent - self.config.mem_hysteresis_percent
            && (sample.mem_available_mb as f32)
                >= self.config.mem_threshold_mb as f32 * self.config.mem_available_exit_ratio;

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
                .map_or(false, |d| {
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
            } else if (sample.mem_available_mb as f32) < avail_exit_line {

                causes.push(format!(
                    "Available memory {}MB（滞回保持，退出线 {}MB）",
                    sample.mem_available_mb, avail_exit_line as u64
                ));
            }


            let usage_exit_line =
                self.config.mem_threshold_percent - self.config.mem_hysteresis_percent;
            if usage_over_entry {
                causes.push(format!(
                    "Memory usage {:.1}% > {}%",
                    sample.mem_usage_percent, self.config.mem_threshold_percent
                ));
            } else if sample.mem_usage_percent > usage_exit_line {
                causes.push(format!(
                    "Memory usage {:.1}%（滞回保持，阈值 {}%）",
                    sample.mem_usage_percent, self.config.mem_threshold_percent
                ));
            }
        }


        let paging_has_pressure_evidence = self.config.paging_has_pressure_evidence(sample);


        if sample.page_reads_per_sec > self.config.page_reads_threshold
            && paging_has_pressure_evidence
            && !self.mem_level_suppressed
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
                    sample.disk_busy_percent, sample.disk_avg_io_ms,
                    self.config.disk_busy_threshold_percent, self.config.disk_io_threshold_ms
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
        let ctx_confirmed =
            self.ctx_over_recent.iter().filter(|&&b| b).count() >= CTX_CONFIRM_MIN;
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
                .map_or(false, |peak| peak > 0.0 && f < peak * self.config.thermal_freq_drop_ratio);


            self.thermal_active = hot && dropped && load;
        }
        if self.thermal_active && sample.cpu_temp_celsius.is_some() {
            let t = sample.cpu_temp_celsius.unwrap();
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


    fn maybe_probe_ui_freeze(&mut self) {
        let now = Instant::now();
        if let Some(last) = self.last_ui_probe {
            if now.duration_since(last) < Duration::from_secs(2) {
                return;
            }
        }
        let frozen = (self.ui_probe)(self.config.ui_freeze_timeout_ms);
        self.last_ui_probe = Some(now);
        self.ui_freeze_active = frozen;
    }

    fn check_spike(&mut self) -> Vec<String> {
        let mut causes = Vec::new();
        let len = self.history.len();
        if len < 70 {
            return causes;
        }

        let recent = &self.history[len - 10..];
        let baseline = &self.history[len - 70..len - 10];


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
        if b_avg > 1.0 {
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
        }

        causes
    }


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
            .filter(|&&v| v >= min_abs && b_avg > 1.0 && v > b_avg && (v - b_avg) / b_avg > threshold)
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


    fn determine_severity(causes: &[String], confirmed_ms: u64) -> Severity {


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
        if count >= 3 || confirmed_ms > 30_000 {
            Severity::Critical
        } else if count >= 2 || confirmed_ms > 10_000 {
            Severity::Major
        } else {
            Severity::Minor
        }
    }


    fn extract_culprits(&mut self) -> Vec<ProcessBrief> {
        let all: Vec<ProcessBrief> = self.current_culprits.values().cloned().collect();
        self.current_culprits.clear();
        ProcessBrief::merge_top(all, 3, 3, 6)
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
        let mut config = DetectionConfig::default();
        config.sustained_seconds = 0;
        config.event_cooldown_secs = 0;
        let mut detector = Detector::new(&config);


        let first = Sample {
            cpu_usage_percent: 96.0,
            mem_usage_percent: 91.0,
            mem_available_mb: 700,
            page_reads_per_sec: 120.0,
            ..Default::default()
        };
        assert!(detector.analyze(&first).is_none());


        let hotter = Sample {
            cpu_usage_percent: 84.0,
            mem_usage_percent: 92.0,
            mem_available_mb: 400,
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
            mem_available_mb: 8_000,
            ..Default::default()
        };
        let event = detector.analyze(&recovered).expect("卡顿结束时必须生成事件");

        let peaks = event.peaks.expect("事件必须带窗口峰值");
        assert_eq!(peaks.sample_count, 2);
        assert_eq!(peaks.max_cpu_percent, 96.0);
        assert_eq!(peaks.max_mem_percent, 92.0);
        assert_eq!(peaks.min_mem_available_mb, 400);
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
        let mut config = DetectionConfig::default();
        config.sustained_seconds = 0;
        config.event_cooldown_secs = 90;
        let mut detector = Detector::new(&config);

        let hot = Sample {
            cpu_usage_percent: 96.0,
            ..Default::default()
        };
        let calm = Sample {
            cpu_usage_percent: 5.0,
            mem_usage_percent: 40.0,
            mem_available_mb: 8_000,
            ..Default::default()
        };

        assert!(detector.analyze(&hot).is_none());
        let first = detector.analyze(&calm).expect("第一轮必须生成事件");
        assert_eq!(first.peaks.unwrap().max_cpu_percent, 96.0);


        assert!(detector.analyze(&hot).is_none());
        assert!(detector.analyze(&calm).is_none(), "同一首要原因的冷却期内应丢弃事件");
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
}
