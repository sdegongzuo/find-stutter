use serde::Serialize;

/// C2: 趋势诊断看的是一段已经采到的曲线，不把没采到的点补成 0。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrendMetric {
    Cpu,
    Commit,
    Ws,
    PrivateWs,
    Handles,
    Threads,
}

impl TrendMetric {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cpu" | "cpu_percent" => Some(Self::Cpu),
            "commit" | "commit_bytes" => Some(Self::Commit),
            "ws" | "working_set" | "working_set_bytes" => Some(Self::Ws),
            "private" | "private_ws" | "private_working_set" | "private_working_set_bytes" => Some(Self::PrivateWs),
            "handles" | "handle" => Some(Self::Handles),
            "threads" | "thread" => Some(Self::Threads),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Commit => "commit",
            Self::Ws => "ws",
            Self::PrivateWs => "private_ws",
            Self::Handles => "handles",
            Self::Threads => "threads",
        }
    }
}

#[derive(Clone, Debug)]
pub struct TrendPoint {
    pub ts_ms: i64,
    pub value: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrendReport {
    pub metric: String,
    pub pattern: String,
    pub evidence_level: String,
    pub precision: String,
    pub sample_count: usize,
    pub duration_ms: i64,
    pub start: f64,
    pub peak: f64,
    pub peak_ts_ms: i64,
    pub end: f64,
    pub peak_growth: f64,
    pub net_growth: f64,
    pub reclaim_ratio: f64,
    pub gc_cycles: u32,
    pub growth_rate_per_min: f64,
    pub valley_slope_per_min: f64,
    pub high_duration_ms: i64,
    pub summary: String,
}

pub fn diagnose_trend(
    metric: TrendMetric,
    points: &[TrendPoint],
    exited: bool,
    born_in_window: bool,
    precision: &str,
) -> TrendReport {
    let mut rows: Vec<TrendPoint> = points
        .iter()
        .filter(|p| p.value.is_finite())
        .cloned()
        .collect();
    rows.sort_by_key(|p| p.ts_ms);
    rows.dedup_by_key(|p| p.ts_ms);
    if rows.is_empty() {
        return blank(metric, precision, "这段没有可用采样，看不出涨落。");
    }
    let start = rows[0].value;
    let end = rows.last().unwrap().value;
    let duration_ms = rows.last().unwrap().ts_ms - rows[0].ts_ms;
    let sample_count = rows.len();
    let (peak_idx, peak) = rows.iter().enumerate().fold((0usize, f64::NEG_INFINITY), |(bi, bv), (i, p)| {
        if p.value > bv { (i, p.value) } else { (bi, bv) }
    });
    let peak_ts_ms = rows[peak_idx].ts_ms;
    let pre_min = rows[..=peak_idx].iter().map(|p| p.value).fold(f64::INFINITY, f64::min);
    let peak_growth = (peak - pre_min).max(0.0);
    let net_growth = end - start;
    let max_reclaim = rows[peak_idx + 1..]
        .iter()
        .map(|p| peak - p.value)
        .fold(0.0_f64, f64::max)
        .max(0.0);
    let reclaim_ratio = if peak_growth > f64::EPSILON {
        (max_reclaim / peak_growth).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let values: Vec<f64> = rows.iter().map(|p| p.value).collect();
    let mid = median(&values);
    let noise = noise_floor(metric, mid);
    let span = values.iter().copied().fold(f64::NEG_INFINITY, f64::max)
        - values.iter().copied().fold(f64::INFINITY, f64::min);
    let gc_threshold = noise.max(0.25 * peak_growth);
    let gc_cycles = count_gc_cycles(&values, gc_threshold);
    let valleys = valley_line(&rows, precision, duration_ms);
    let valley_slope_per_min = slope_per_min(&valleys);
    let growth_rate_per_min = slope_per_min(&rows);
    let high_duration_ms = high_duration(&rows, 30.0);
    let mut report = TrendReport {
        metric: metric.as_str().to_string(),
        pattern: String::new(),
        evidence_level: "observed".into(),
        precision: precision.to_string(),
        sample_count,
        duration_ms,
        start,
        peak,
        peak_ts_ms,
        end,
        peak_growth,
        net_growth,
        reclaim_ratio,
        gc_cycles,
        growth_rate_per_min,
        valley_slope_per_min,
        high_duration_ms,
        summary: String::new(),
    };
    if too_short(precision, sample_count, duration_ms) {
        report.pattern = "insufficient".into();
        report.evidence_level = "insufficient_evidence".into();
        report.summary = format!(
            "只有 {sample_count} 个点、跨度 {} 秒，不够区分尖峰、回收和持续上涨。",
            duration_ms / 1000
        );
        return report;
    }
    let minutes = (duration_ms as f64 / 60_000.0).max(1.0 / 60.0);
    let tail_span = tail_span(&values);
    let valley_vals: Vec<f64> = valleys.iter().map(|p| p.value).collect();
    let valley_rise = match (valley_vals.first(), valley_vals.last()) {
        (Some(a), Some(b)) => b - a,
        _ => 0.0,
    };
    let valley_gate = noise.max(peak_growth * 0.08).max(1.0);
    let rising_steps = valley_vals.windows(2).filter(|w| w[1] > w[0] + noise * 0.25).count();
    let step_n = valley_vals.len().saturating_sub(1).max(1);
    let rising_fraction = rising_steps as f64 / step_n as f64;
    let valleys_keep_rising = valley_slope_per_min > 0.0 && valley_rise > valley_gate && rising_fraction >= 0.6;
    let retained = if peak_growth > f64::EPSILON {
        ((end - pre_min).max(0.0) / peak_growth).clamp(0.0, 2.0)
    } else {
        0.0
    };
    let prominence = peak - mid;

    if metric == TrendMetric::Cpu && high_duration_ms >= 180_000 && high_duration_ms * 2 >= duration_ms {
        report.pattern = "sustained_high_cpu".into();
        report.summary = format!(
            "CPU 有 {} 秒不低于 30%，达到这段时长的一半以上，属于持续高占用。",
            high_duration_ms / 1000
        );
        return report;
    }
    if span <= noise {
        report.pattern = "normal".into();
        report.summary = format!("整段起伏只有 {span:.0}，低于这项指标的噪声门限，属于正常波动。");
        return report;
    }
    if exited && peak_growth > noise && (reclaim_ratio >= 0.45 || end + noise < peak) {
        report.pattern = "exited_release".into();
        report.summary = format!(
            "进程已经退出。退出前峰值 {peak:.0}，结束时落到 {end:.0}，占用随进程退出释放。"
        );
        return report;
    }
    if born_in_window && startup_ramp(&values, noise) {
        report.pattern = "startup_ramp".into();
        report.summary = format!(
            "进程在这段时间里才出现，前段从 {start:.0} 爬到高位后尾部走平，像冷启动，不是持续泄漏。"
        );
        return report;
    }
    if gc_cycles >= 2 && valleys_keep_rising {
        report.pattern = "gc_rising_baseline_suspected_leak".into();
        report.evidence_level = "suspected_anomaly".into();
        report.summary = format!(
            "数到 {gc_cycles} 次明显回落，但谷底从 {:.0} 抬到 {:.0}，大约每分钟上涨 {valley_slope_per_min:.1}，疑似回收后基线仍在涨。",
            valley_vals.first().copied().unwrap_or(start),
            valley_vals.last().copied().unwrap_or(end)
        );
        return report;
    }
    if gc_cycles >= 2 {
        report.pattern = "periodic_gc_stable".into();
        report.summary = format!("数到 {gc_cycles} 次明显回落，谷底线基本停住，像稳定的周期回收。");
        return report;
    }
    if reclaim_ratio >= 0.70 && retained <= 0.30 && prominence >= noise * 4.0 && peak_idx + 1 < values.len() {
        report.pattern = "transient_spike_recovered".into();
        report.summary = format!(
            "峰值 {peak:.0} 之后回收了 {:.0}%，净增 {net_growth:.0}，是一次尖峰回落，不是持续上涨。",
            reclaim_ratio * 100.0
        );
        return report;
    }
    let tail_flat = tail_span <= noise.max(peak_growth * 0.12) * 1.5 + noise;
    let slope_flat = valley_slope_per_min.abs() * minutes <= valley_gate;
    if tail_flat && slope_flat {
        report.pattern = "steady_plateau".into();
        report.summary = "尾部已经走平，谷底线几乎不涨不跌，停在稳定平台。".into();
        return report;
    }
    let half = valley_vals.len() / 2;
    let late_higher = if half > 0 && half < valley_vals.len() {
        let early = valley_vals[..half].iter().sum::<f64>() / half as f64;
        let late = valley_vals[half..].iter().sum::<f64>() / (valley_vals.len() - half) as f64;
        late > early + noise.max(peak_growth * 0.15)
    } else {
        false
    };
    if peak_growth > noise * 4.0 && net_growth > peak_growth * 0.55 && valley_slope_per_min > 0.0 && late_higher {
        report.pattern = "sustained_growth".into();
        report.summary = format!(
            "谷底持续抬高，净增 {net_growth:.0} 约占峰值涨幅的 {:.0}%，属于持续增长。",
            (net_growth / peak_growth.max(1.0)) * 100.0
        );
        return report;
    }
    if tail_flat {
        report.pattern = "steady_plateau".into();
        report.summary = "尾部已经走平，谷底线几乎不涨不跌，停在稳定平台。".into();
    } else if net_growth > noise * 4.0 {
        report.pattern = "sustained_growth".into();
        report.summary = format!("这段净增 {net_growth:.0}，谷底还在抬，属于持续增长。");
    } else {
        report.pattern = "normal".into();
        report.summary = "没有看出超过噪声的持续上涨或尖峰。".into();
    }
    report
}

fn blank(metric: TrendMetric, precision: &str, summary: &str) -> TrendReport {
    TrendReport {
        metric: metric.as_str().to_string(),
        pattern: "insufficient".into(),
        evidence_level: "insufficient_evidence".into(),
        precision: precision.to_string(),
        sample_count: 0,
        duration_ms: 0,
        start: 0.0,
        peak: 0.0,
        peak_ts_ms: 0,
        end: 0.0,
        peak_growth: 0.0,
        net_growth: 0.0,
        reclaim_ratio: 0.0,
        gc_cycles: 0,
        growth_rate_per_min: 0.0,
        valley_slope_per_min: 0.0,
        high_duration_ms: 0,
        summary: summary.to_string(),
    }
}

fn too_short(precision: &str, n: usize, duration_ms: i64) -> bool {
    if precision == "minute" {
        n < 4 || duration_ms < 180_000
    } else {
        n < 8 || duration_ms < 15_000
    }
}

fn noise_floor(metric: TrendMetric, median_value: f64) -> f64 {
    let absolute: f64 = match metric {
        TrendMetric::Cpu => 3.0,
        TrendMetric::Threads => 2.0,
        TrendMetric::Handles => 24.0,
        TrendMetric::Commit | TrendMetric::Ws | TrendMetric::PrivateWs => 4.0 * 1024.0 * 1024.0,
    };
    absolute.max(median_value.abs() * 0.005)
}

fn count_gc_cycles(values: &[f64], threshold: f64) -> u32 {
    if values.len() < 4 || threshold <= 0.0 {
        return 0;
    }
    let mut cycles = 0u32;
    let mut high = values[0];
    let mut low = values[0];
    let mut waiting_rise = false;
    for &value in &values[1..] {
        if !waiting_rise {
            if value >= high {
                high = value;
            } else if high - value >= threshold {
                cycles = cycles.saturating_add(1);
                low = value;
                waiting_rise = true;
            }
        } else if value <= low {
            low = value;
        } else if value - low >= threshold {
            high = value;
            waiting_rise = false;
        }
    }
    cycles
}

fn valley_line(points: &[TrendPoint], precision: &str, duration_ms: i64) -> Vec<TrendPoint> {
    let n = points.len();
    let count = segment_count(n, precision, duration_ms);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let a = i * n / count;
        let b = ((i + 1) * n / count).max(a + 1).min(n);
        if a >= b {
            continue;
        }
        let min_pt = points[a..b].iter().min_by(|l, r| {
            l.value.partial_cmp(&r.value).unwrap_or(std::cmp::Ordering::Equal).then(l.ts_ms.cmp(&r.ts_ms))
        });
        if let Some(pt) = min_pt {
            out.push(pt.clone());
        }
    }
    out
}

fn segment_count(n: usize, precision: &str, duration_ms: i64) -> usize {
    if n <= 1 {
        return n.max(1);
    }
    if precision == "minute" {
        (n / 2).clamp(4, 12).min(n)
    } else {
        let by_time = (duration_ms / 60_000).clamp(1, 12) as usize;
        if n >= 6 { by_time.max(6).min(12).min(n) } else { n }
    }
}

fn slope_per_min(points: &[TrendPoint]) -> f64 {
    if points.len() < 2 {
        return 0.0;
    }
    let origin = points[0].ts_ms;
    let step = (points.len() / 80).max(1);
    let mut xs = Vec::new();
    let mut ys = Vec::new();
    for (i, point) in points.iter().enumerate() {
        if i % step == 0 || i + 1 == points.len() {
            xs.push((point.ts_ms - origin) as f64 / 60_000.0);
            ys.push(point.value);
        }
    }
    theil_sen(&xs, &ys)
}

fn theil_sen(xs: &[f64], ys: &[f64]) -> f64 {
    let mut slopes = Vec::new();
    for i in 0..xs.len() {
        for j in i + 1..xs.len() {
            let dx = xs[j] - xs[i];
            if dx.abs() < 1e-9 {
                continue;
            }
            slopes.push((ys[j] - ys[i]) / dx);
        }
    }
    if slopes.is_empty() {
        return 0.0;
    }
    slopes.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = slopes.len() / 2;
    if slopes.len() % 2 == 0 {
        (slopes[mid - 1] + slopes[mid]) / 2.0
    } else {
        slopes[mid]
    }
}

fn high_duration(points: &[TrendPoint], threshold: f64) -> i64 {
    if points.len() < 2 {
        return 0;
    }
    let mut total = 0i64;
    for pair in points.windows(2) {
        let dt = (pair[1].ts_ms - pair[0].ts_ms).max(0);
        if pair[0].value >= threshold {
            total += dt;
        }
    }
    total
}

fn tail_span(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let start = values.len() * 7 / 10;
    let tail = &values[start..];
    let min = tail.iter().copied().fold(f64::INFINITY, f64::min);
    let max = tail.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (max - min).max(0.0)
}

fn startup_ramp(values: &[f64], noise: f64) -> bool {
    let n = values.len();
    if n < 8 {
        return false;
    }
    let mid = n * 2 / 5;
    let early_gain = values[mid] - values[0];
    if early_gain <= noise * 4.0 {
        return false;
    }
    let tail = &values[n * 7 / 10..];
    let tmin = tail.iter().copied().fold(f64::INFINITY, f64::min);
    let tmax = tail.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let span = tmax - tmin;
    let holds = tmin + noise * 2.0 >= values[mid] * 0.8;
    span <= early_gain * 0.2 + noise && holds
}

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut copy = values.to_vec();
    copy.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = copy.len();
    if n % 2 == 1 {
        copy[n / 2]
    } else {
        (copy[n / 2 - 1] + copy[n / 2]) / 2.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(sec: i64, value: f64) -> TrendPoint {
        TrendPoint { ts_ms: sec * 1000, value }
    }

    fn gaussian() -> Vec<TrendPoint> {
        (0..180)
            .map(|i| {
                let x = i as f64;
                let bump = 4000.0 * (-((x - 70.0).powi(2)) / (2.0 * 8.0 * 8.0)).exp();
                at(i, 1000.0 + bump)
            })
            .collect()
    }

    fn sawtooth(rising: bool) -> Vec<TrendPoint> {
        let mut pts = Vec::new();
        for cycle in 0..10 {
            let base = 2000.0 + if rising { cycle as f64 * 250.0 } else { 0.0 };
            for s in 0..60 {
                let value = if s < 45 {
                    base + s as f64 * (1200.0 / 45.0)
                } else {
                    base + 1200.0 - (s - 44) as f64 * (1200.0 / 15.0)
                };
                pts.push(at(cycle * 60 + s, value));
            }
        }
        pts.push(at(600, if rising { 2000.0 + 9.0 * 250.0 } else { 2000.0 }));
        pts
    }

    fn linear() -> Vec<TrendPoint> {
        (0..=600).map(|i| at(i, 100.0 + i as f64 * 3.0)).collect()
    }

    fn plateau() -> Vec<TrendPoint> {
        (0..480)
            .map(|i| at(i, if i < 30 { 5000.0 + i as f64 * 2.0 } else { 5060.0 }))
            .collect()
    }

    fn startup() -> Vec<TrendPoint> {
        (0..480)
            .map(|i| {
                let value = if i < 160 {
                    100.0 + i as f64 * (1900.0 / 160.0)
                } else {
                    2000.0 + ((i % 5) as f64 - 2.0)
                };
                at(i, value)
            })
            .collect()
    }

    fn released() -> Vec<TrendPoint> {
        (0..180)
            .map(|i| {
                let value = if i < 60 {
                    200.0 + i as f64 * 30.0
                } else if i < 90 {
                    2000.0 - (i - 60) as f64 * 60.0
                } else {
                    80.0
                };
                at(i, value)
            })
            .collect()
    }

    fn normal() -> Vec<TrendPoint> {
        (0..300).map(|i| at(i, 2000.0 + (i as f64 * 0.35).sin() * 6.0)).collect()
    }

    fn high_cpu() -> Vec<TrendPoint> {
        (0..=360).map(|i| at(i, 48.0 + (i as f64 * 0.2).sin() * 4.0)).collect()
    }

    fn expect(metric: TrendMetric, points: &[TrendPoint], exited: bool, born: bool, precision: &str, pattern: &str) {
        let report = diagnose_trend(metric, points, exited, born, precision);
        assert_eq!(report.pattern, pattern, "{report:?}");
    }

    // C2: 九种合成波形必须各自落到对应结论，平滑单峰不能被数成多次回收。
    #[test]
    fn c2_nine_waveforms_classify_exactly() {
        let spike = diagnose_trend(TrendMetric::Handles, &gaussian(), false, false, "second");
        assert_eq!(spike.pattern, "transient_spike_recovered", "{spike:?}");
        assert!(spike.gc_cycles < 2, "smooth peak counted as {} gc cycles: {spike:?}", spike.gc_cycles);
        assert!(spike.reclaim_ratio >= 0.70, "{spike:?}");
        expect(TrendMetric::Handles, &sawtooth(false), false, false, "second", "periodic_gc_stable");
        let leak = diagnose_trend(TrendMetric::Handles, &sawtooth(true), false, false, "second");
        assert_eq!(leak.pattern, "gc_rising_baseline_suspected_leak", "{leak:?}");
        assert_eq!(leak.evidence_level, "suspected_anomaly");
        assert!(leak.gc_cycles >= 2, "{leak:?}");
        expect(TrendMetric::Handles, &linear(), false, false, "second", "sustained_growth");
        expect(TrendMetric::Handles, &plateau(), false, false, "second", "steady_plateau");
        expect(TrendMetric::Handles, &startup(), false, true, "second", "startup_ramp");
        expect(TrendMetric::Handles, &released(), true, false, "second", "exited_release");
        expect(TrendMetric::Handles, &normal(), false, false, "second", "normal");
        let cpu = diagnose_trend(TrendMetric::Cpu, &high_cpu(), false, false, "second");
        assert_eq!(cpu.pattern, "sustained_high_cpu", "{cpu:?}");
        assert!(cpu.high_duration_ms >= 180_000, "{cpu:?}");
    }

    // C2: 点太少时必须说明证据不足，不能凭起止差值判泄漏。
    #[test]
    fn c2_short_series_is_insufficient() {
        let points = vec![at(0, 10.0), at(2, 80.0), at(4, 12.0)];
        let report = diagnose_trend(TrendMetric::Handles, &points, false, false, "second");
        assert_eq!(report.pattern, "insufficient");
        assert_eq!(report.evidence_level, "insufficient_evidence");
    }
}
