use std::collections::HashMap;
use std::path::Path;

use chrono::{DateTime, Duration as ChronoDuration, Local, NaiveDate, NaiveDateTime, Utc};
use crate::{
    CauseKind, DetectionConfig, ProcessBrief, ProcessModule, RootCauseReport, Sample, Severity,
    StackSample, StutterEvent, WindowsEventRecord, BUILD_INDUCED_CAUSE_PREFIX,
};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeRange {
    Today,
    Last7,
    Last30,
    Custom(String, String),
}

// C2, C30: 自定义时段支持 RFC3339 与本地时间（YYYY-MM-DD[ HH:MM[:SS]]），与界面输入框占位提示一致
pub fn parse_custom_time_bound(raw: &str, is_end: bool) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return dt
            .with_timezone(&Utc)
            .checked_add_signed(ChronoDuration::nanoseconds(i64::from(is_end)));
    }
    let normalized = s.replace('T', " ");
    let (local, step) = if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        (d.and_hms_opt(0, 0, 0)?, ChronoDuration::days(1))
    } else if let Ok(d) = NaiveDateTime::parse_from_str(&normalized, "%Y-%m-%d %H:%M") {
        (d, ChronoDuration::minutes(1))
    } else {
        (
            NaiveDateTime::parse_from_str(&normalized, "%Y-%m-%d %H:%M:%S").ok()?,
            ChronoDuration::seconds(1),
        )
    };
    local_to_utc(if is_end {
        local.checked_add_signed(step)?
    } else {
        local
    })
}

pub(crate) fn local_to_utc(mut local: NaiveDateTime) -> Option<DateTime<Utc>> {
    use chrono::Timelike;
    for _ in 0..=1440 {
        if let Some(dt) = local.and_local_timezone(Local).earliest() {
            return Some(dt.with_timezone(&Utc));
        }
        local = local
            .with_second(0)?
            .checked_add_signed(ChronoDuration::minutes(1))?;
    }
    None
}

pub fn parse_time_bound_exclusive(input: &str, is_end: bool) -> anyhow::Result<DateTime<Utc>> {
    parse_custom_time_bound(input, is_end).ok_or_else(|| anyhow::anyhow!("无法解析时间 {input}"))
}

pub fn resolve_time_bounds(
    from: Option<&str>,
    to: Option<&str>,
) -> anyhow::Result<(String, String)> {
    let (today, now) = crate::logger::local_today_bounds_utc();
    let start = from
        .map(|s| parse_time_bound_exclusive(s, false))
        .transpose()?
        .unwrap_or(today);
    let end = to
        .map(|s| parse_time_bound_exclusive(s, true))
        .transpose()?
        .unwrap_or(now);
    anyhow::ensure!(start < end, "开始时间必须早于结束边界");
    Ok((start.to_rfc3339(), end.to_rfc3339()))
}

impl TimeRange {
    pub fn bounds_checked(&self) -> anyhow::Result<(String, String)> {
        let now = Utc::now();
        let start = match self {
            Self::Today => return resolve_time_bounds(None, None),
            Self::Last7 => now - ChronoDuration::days(7),
            Self::Last30 => now - ChronoDuration::days(30),
            Self::Custom(a, b) => {
                return resolve_time_bounds(
                    (!a.trim().is_empty()).then_some(a),
                    (!b.trim().is_empty()).then_some(b),
                );
            }
        };
        Ok((start.to_rfc3339(), now.to_rfc3339()))
    }
    pub fn bounds(&self) -> (String, String) {
        self.bounds_checked().expect("invalid time range")
    }

    pub fn from_index(idx: i32) -> Self {
        match idx {
            1 => TimeRange::Last7,
            2 => TimeRange::Last30,
            3 => TimeRange::Custom(String::new(), String::new()),
            _ => TimeRange::Today,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            TimeRange::Today => "今日",
            TimeRange::Last7 => "近7天",
            TimeRange::Last30 => "近30天",
            TimeRange::Custom(..) => "所选时段",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrendPoint {
    pub bucket: String,
    pub count: u32,
    pub total_duration_ms: u64,
    pub critical_count: u32,
    pub major_count: u32,
    pub minor_count: u32,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KpiSummary {
    pub event_count: u32,
    pub worst_duration_ms: u64,
    pub peak_period: String,
    pub top_culprit: String,
}


pub fn open_readonly(db_path: &Path) -> anyhow::Result<Connection> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let _ = conn.busy_timeout(std::time::Duration::from_millis(800));
    crate::logger::tune_sqlite_memory(&conn);
    Ok(conn)
}


pub const ANALYSIS_ALGO_VERSION: &str = "rc5-rc14.v1";


pub fn open_report_writer(db_path: &Path) -> anyhow::Result<Connection> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    crate::logger::tune_sqlite_memory(&conn);
    let _ = conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");
    Ok(conn)
}


pub fn ensure_report_table(conn: &Connection) -> anyhow::Result<()> {
    crate::logger::ensure_root_cause_report_table(conn)
}


pub fn save_root_cause_report(conn: &Connection, report: &RootCauseReport) -> anyhow::Result<()> {
    crate::logger::upsert_root_cause_report(conn, report)
}


#[derive(Debug, Clone, Default)]
pub struct SoftwareRootCauseData {

    pub report: Option<RootCauseReport>,

    pub modules: Vec<ProcessModule>,

    pub win_events: Vec<WindowsEventRecord>,

    pub stack_samples: Vec<StackSample>,
}


pub fn load_software_root_cause(
    conn: &Connection,
    event_id: i64,
) -> anyhow::Result<SoftwareRootCauseData> {
    let mut out = SoftwareRootCauseData::default();
    let report_sql = "SELECT event_id, algorithm_version, primary_cause, confidence, cause_chain, software_root_cause, baseline_delta, computed_at FROM root_cause_reports WHERE event_id = ?1";
    if let Ok(mut stmt) = conn.prepare_cached(report_sql) {
        let mut rows = stmt.query(params![event_id])?;
        if let Some(row) = rows.next()? {
            out.report = Some(RootCauseReport {
                event_id: row.get(0)?,
                algorithm_version: row.get(1)?,
                primary_cause: row.get(2)?,
                confidence: row.get::<_, f64>(3)? as f32,
                cause_chain: serde_json::from_str(&row.get::<_, String>(4)?).unwrap_or_default(),
                software_root_cause: serde_json::from_str(&row.get::<_, String>(5)?).unwrap_or(serde_json::Value::Null),
                baseline_delta: serde_json::from_str(&row.get::<_, String>(6)?).unwrap_or(serde_json::Value::Null),
                computed_at: row.get(7)?,
            });
        }
    }
    let modules_sql = "SELECT pid, process_name, module_path, module_size FROM process_modules WHERE event_id = ?1 ORDER BY module_size DESC";
    if let Ok(mut stmt) = conn.prepare_cached(modules_sql) {
        let mut rows = stmt.query(params![event_id])?;
        while let Some(row) = rows.next()? {
            out.modules.push(ProcessModule {
                pid: row.get(0)?,
                process_name: row.get(1)?,
                module_path: row.get(2)?,
                module_size: row.get::<_, i64>(3)? as u64,
            });
        }
    }
    let win_sql = "SELECT channel, provider, win_event_id, level, message, ts FROM windows_events WHERE event_id = ?1 ORDER BY ts DESC";
    if let Ok(mut stmt) = conn.prepare_cached(win_sql) {
        let mut rows = stmt.query(params![event_id])?;
        while let Some(row) = rows.next()? {
            out.win_events.push(WindowsEventRecord {
                channel: row.get(0)?,
                provider: row.get(1)?,
                win_event_id: row.get(2)?,
                level: row.get(3)?,
                message: row.get(4)?,
                ts: row.get(5)?,
            });
        }
    }
    let stack_sql = "SELECT pid, process_name, module, rva, sample_count FROM stack_samples WHERE event_id = ?1 ORDER BY sample_count DESC";
    if let Ok(mut stmt) = conn.prepare_cached(stack_sql) {
        let mut rows = stmt.query(params![event_id])?;
        while let Some(row) = rows.next()? {
            out.stack_samples.push(StackSample {
                pid: row.get(0)?,
                process_name: row.get(1)?,
                module: row.get(2)?,
                rva: row.get::<_, i64>(3)? as u64,
                sample_count: row.get::<_, i64>(4)? as u64,
            });
        }
    }
    Ok(out)
}


pub fn ensure_indexes(conn: &Connection) -> anyhow::Result<()> {
    match conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(timestamp); \
         CREATE INDEX IF NOT EXISTS idx_events_ts ON stutter_events(timestamp);",
    ) {
        Ok(()) => Ok(()),
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::ReadOnly) => {

            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrendBucket {

    Hour,

    QuarterHour,

    Day,
}

impl From<&str> for TrendBucket {

    fn from(s: &str) -> Self {
        match s {
            "15 分钟" => TrendBucket::QuarterHour,
            "天" => TrendBucket::Day,
            _ => TrendBucket::Hour,
        }
    }
}


pub fn load_trend(
    conn: &Connection,
    range: &TimeRange,
    bucket: TrendBucket,
) -> anyhow::Result<Vec<TrendPoint>> {
    Ok(trend(
        &load_filtered_event_rows(conn, range, EventScope::RealOnly)?,
        bucket,
    ))
}

pub fn trend(events: &[StutterEvent], bucket: TrendBucket) -> Vec<TrendPoint> {
    use chrono::Timelike;
    let mut points = std::collections::BTreeMap::new();
    for e in events {
        let local = e.timestamp.with_timezone(&Local);
        let key = match bucket {
            TrendBucket::Hour => local.format("%Y-%m-%d %H:00").to_string(),
            TrendBucket::Day => local.format("%Y-%m-%d").to_string(),
            TrendBucket::QuarterHour => format!(
                "{}:{:02}",
                local.format("%Y-%m-%d %H"),
                local.minute() / 15 * 15
            ),
        };
        let p = points.entry(key.clone()).or_insert_with(|| TrendPoint {
            bucket: key,
            count: 0,
            total_duration_ms: 0,
            critical_count: 0,
            major_count: 0,
            minor_count: 0,
        });
        p.count += 1;
        p.total_duration_ms = p.total_duration_ms.saturating_add(e.duration_ms);
        match e.severity {
            Severity::Critical => p.critical_count += 1,
            Severity::Major => p.major_count += 1,
            Severity::Minor => p.minor_count += 1,
        }
    }
    points.into_values().collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct CulpritSummary {
    pub name: String,
    pub count: u32,
    pub total_duration_ms: u64,
    pub max_cpu_percent: f32,
    pub max_mem_mb: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CauseTypeCount {
    pub cause_type: String,
    pub count: u32,
    pub percent: f32,
}

pub fn load_culprits(
    conn: &Connection,
    range: &TimeRange,
    limit: usize,
) -> anyhow::Result<Vec<CulpritSummary>> {
    Ok(culprits(
        &load_filtered_event_rows(conn, range, EventScope::RealOnly)?,
        limit,
    ))
}
pub fn culprits(events: &[StutterEvent], limit: usize) -> Vec<CulpritSummary> {
    let mut agg: HashMap<String, CulpritSummary> = HashMap::new();
    for event in events {
        for c in &event.culprits {
            let entry = agg.entry(c.name.clone()).or_insert_with(|| CulpritSummary {
                name: c.name.clone(),
                count: 0,
                total_duration_ms: 0,
                max_cpu_percent: 0.0,
                max_mem_mb: 0,
            });
            entry.count += 1;
            entry.total_duration_ms = entry.total_duration_ms.saturating_add(event.duration_ms);
            entry.max_cpu_percent = entry.max_cpu_percent.max(c.cpu_usage_percent);
            entry.max_mem_mb = entry.max_mem_mb.max(c.mem_used_mb);
        }
    }

    let mut out: Vec<CulpritSummary> = agg.into_values().collect();

    out.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then(b.total_duration_ms.cmp(&a.total_duration_ms))
            // C2: count 与 duration 都相同时按名称升序，KPI 榜首不随 HashMap 遍历顺序漂移
            .then_with(|| a.name.cmp(&b.name))
    });
    out.truncate(limit);
    out
}

pub fn classify_cause(cause: &str) -> &'static str {
    if cause.starts_with(BUILD_INDUCED_CAUSE_PREFIX) {
        "构建自伤"
    } else if let Some(kind) = CauseKind::from_cause(cause) {
        cause_kind_label(kind)
    } else {
        "其他"
    }
}

pub fn load_cause_types(
    conn: &Connection,
    range: &TimeRange,
) -> anyhow::Result<Vec<CauseTypeCount>> {
    Ok(cause_types(&load_filtered_event_rows(
        conn,
        range,
        EventScope::RealOnly,
    )?))
}

pub fn cause_types(events: &[StutterEvent]) -> Vec<CauseTypeCount> {
    let mut tally: HashMap<&'static str, u32> = HashMap::new();
    let mut events_with_causes: u32 = 0;
    for e in events {
        let causes = &e.causes;
        if causes.is_empty() {
            continue;
        }
        events_with_causes += 1;
        let mut seen: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
        for c in causes {
            let cause_type = classify_cause(c);
            if seen.insert(cause_type) {
                *tally.entry(cause_type).or_insert(0) += 1;
            }
        }
    }

    let total: u32 = events_with_causes;
    let mut out: Vec<CauseTypeCount> = if total == 0 {
        Vec::new()
    } else {
        tally
            .into_iter()
            .map(|(cause_type, count)| CauseTypeCount {
                cause_type: cause_type.to_string(),
                count,
                percent: count as f32 / total as f32 * 100.0,
            })
            .collect()
    };

    out.sort_by_key(|a| std::cmp::Reverse(a.count));
    out
}

pub fn load_kpi(conn: &Connection, range: &TimeRange) -> anyhow::Result<KpiSummary> {
    Ok(kpi(&load_filtered_event_rows(
        conn,
        range,
        EventScope::RealOnly,
    )?))
}
pub fn kpi(events: &[StutterEvent]) -> KpiSummary {
    let event_count = events.len() as u32;
    let worst_duration_ms = events
        .iter()
        .map(|e| e.duration_ms)
        .max()
        .unwrap_or_default();
    let peak_period = {
        let trend = trend(events, TrendBucket::Hour);
        trend
            .iter()
            .max_by_key(|p| p.count)
            .and_then(|p| p.bucket.split(' ').nth(1).map(|h| h.to_string()))
            .unwrap_or_else(|| "—".to_string())
    };

    let top_culprit = culprits(events, 1)
        .pop()
        .map(|c| c.name)
        .unwrap_or_else(|| "—".to_string());

    KpiSummary {
        event_count,
        worst_duration_ms,
        peak_period,
        top_culprit,
    }
}

pub fn load_kpi_today(conn: &Connection) -> anyhow::Result<KpiSummary> {
    load_kpi(conn, &TimeRange::Today)
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct SampleRow {

    pub timestamp: String,
    pub cpu_usage: Option<f64>,
    pub cpu_freq_mhz: Option<f64>,
    pub mem_usage_percent: Option<f64>,
    pub mem_used_mb: Option<i64>,
    pub mem_total_mb: Option<i64>,
    pub mem_available_mb: Option<i64>,
    pub swap_usage_percent: Option<f64>,
    pub disk_read_bps: Option<i64>,
    pub disk_write_bps: Option<i64>,
    pub disk_busy_percent: Option<f64>,
    pub disk_avg_io_ms: Option<f64>,
    pub net_sent_bps: Option<i64>,
    pub net_recv_bps: Option<i64>,
    pub net_sent_total: Option<i64>,
    pub net_recv_total: Option<i64>,
    pub gpu_usage: Option<f64>,
    pub cpu_temp: Option<f64>,
    pub gpu_temp: Option<f64>,
    pub process_count: Option<i64>,
    pub thread_count: Option<i64>,
    pub commit_bytes: Option<i64>,
    pub commit_limit: Option<i64>,
    pub page_reads_per_sec: Option<f64>,
    pub dpc_percent: Option<f64>,
    pub interrupt_percent: Option<f64>,
    pub context_switches_per_sec: Option<i64>,
    // C2: 当时的内核池与全机句柄，Agent 据此回看卡顿时刻的系统资源
    pub kernel_paged_bytes: Option<i64>,
    pub kernel_nonpaged_bytes: Option<i64>,
    pub handle_count: Option<i64>,
}


pub fn load_samples_range(
    conn: &Connection,
    start: &str,
    end: &str,
    limit: usize,
) -> anyhow::Result<Vec<SampleRow>> {
    let mut stmt = conn.prepare(
        "SELECT timestamp, cpu_usage, cpu_freq_mhz, mem_usage_percent, mem_used_mb,
                mem_total_mb, mem_available_mb, swap_usage_percent,
                disk_read_bps, disk_write_bps, disk_busy_percent, disk_avg_io_ms,
                net_sent_bps, net_recv_bps, net_sent_total, net_recv_total,
                gpu_usage, cpu_temp, gpu_temp, process_count, thread_count,
                commit_bytes, commit_limit, page_reads_per_sec,
                dpc_percent, interrupt_percent, context_switches_per_sec,
                kernel_paged_bytes, kernel_nonpaged_bytes, handle_count
         FROM samples
         WHERE timestamp >= ?1 AND timestamp < ?2
         ORDER BY timestamp DESC
         LIMIT ?3",
    )?;
    let rows = stmt.query_map(params![start, end, limit as i64], |row| {
        Ok(SampleRow {
            timestamp: row.get(0)?,
            cpu_usage: row.get(1)?,
            cpu_freq_mhz: row.get(2)?,
            mem_usage_percent: row.get(3)?,
            mem_used_mb: row.get(4)?,
            mem_total_mb: row.get(5)?,
            mem_available_mb: row.get(6)?,
            swap_usage_percent: row.get(7)?,
            disk_read_bps: row.get(8)?,
            disk_write_bps: row.get(9)?,
            disk_busy_percent: row.get(10)?,
            disk_avg_io_ms: row.get(11)?,
            net_sent_bps: row.get(12)?,
            net_recv_bps: row.get(13)?,
            net_sent_total: row.get(14)?,
            net_recv_total: row.get(15)?,
            gpu_usage: row.get(16)?,
            cpu_temp: row.get(17)?,
            gpu_temp: row.get(18)?,
            process_count: row.get(19)?,
            thread_count: row.get(20)?,
            commit_bytes: row.get(21)?,
            commit_limit: row.get(22)?,
            page_reads_per_sec: row.get(23)?,
            dpc_percent: row.get(24)?,
            interrupt_percent: row.get(25)?,
            context_switches_per_sec: row.get(26)?,
            kernel_paged_bytes: row.get(27)?,
            kernel_nonpaged_bytes: row.get(28)?,
            handle_count: row.get(29)?,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }

    out.reverse();
    Ok(out)
}


pub fn format_duration(ms: u64) -> String {
    if ms == 0 {
        return "—".to_string();
    }
    let secs = ms as f64 / 1000.0;
    if secs < 60.0 {
        format!("{:.1}s", secs)
    } else {
        format!("{:.1}min", secs / 60.0)
    }
}


#[derive(Debug, Clone, PartialEq)]
pub struct ResourcePoint {
    pub bucket_index: i64,
    pub bucket_unix_secs: i64,
    pub cpu_avg_pct: f32,
    pub cpu_min_pct: f32,
    pub cpu_max_pct: f32,
    pub mem_avg_pct: f32,
    pub mem_min_pct: f32,
    pub mem_max_pct: f32,
    pub disk_read_avg_bps: f64,
    pub disk_read_min_bps: f64,
    pub disk_read_max_bps: f64,
    pub disk_write_avg_bps: f64,
    pub disk_write_min_bps: f64,
    pub disk_write_max_bps: f64,
    pub gpu_avg_pct: Option<f32>,
}


#[derive(Debug, Clone)]
pub struct ResourceData {
    pub points: Vec<ResourcePoint>,
    pub event_bucket_indices: Vec<i64>,
    pub start_unix_secs: i64,
    pub bucket_secs: i64,
    pub span_secs: i64,
}

impl ResourceData {

    pub fn max_disk(&self) -> f64 {
        self.points
            .iter()
            .map(|p| p.disk_read_avg_bps.max(p.disk_write_avg_bps))
            .fold(0.0f64, f64::max)
            .max(1.0)
    }

    pub fn x_label(&self, bucket_index: i64) -> String {
        use chrono::TimeZone;
        let secs = self.start_unix_secs + bucket_index * self.bucket_secs;
        let dt = Utc.timestamp_opt(secs, 0).single().unwrap_or_else(Utc::now);
        let local = dt.with_timezone(&Local);
        if self.span_secs <= 2 * 86400 {
            local.format("%H:%M").to_string()
        } else {
            local.format("%m-%d %H:%M").to_string()
        }
    }
}


#[derive(Debug, Clone, PartialEq)]
pub struct EventSnapshot {
    pub cpu_usage_percent: f32,
    pub mem_usage_percent: f32,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub gpu_usage_percent: Option<f32>,
}


const SNAPSHOT_SQL: &str =
    "SELECT cpu_usage,mem_usage_percent,disk_read_bps,disk_write_bps,gpu_usage
 FROM samples WHERE timestamp>=?1 AND timestamp<?2
 ORDER BY ABS((julianday(timestamp)-2440587.5)*86400-?3),timestamp LIMIT 1";

pub fn load_event_snapshot(conn: &Connection, ts_secs: i64) -> Option<EventSnapshot> {
    let lo = DateTime::from_timestamp(ts_secs.checked_sub(3)?, 0)?.to_rfc3339();
    let hi = DateTime::from_timestamp(ts_secs.checked_add(4)?, 0)?.to_rfc3339();
    let nearest = conn
        .query_row(SNAPSHOT_SQL, params![lo, hi, ts_secs], |row| {
            Ok((
                row.get::<_, f64>(0)?,
                row.get::<_, f64>(1)?,
                row.get::<_, f64>(2)?,
                row.get::<_, f64>(3)?,
                row.get::<_, Option<f64>>(4)?,
            ))
        })
        .ok();
    nearest.map(|(c, m, dr, dw, gpu)| EventSnapshot {
        cpu_usage_percent: c as f32,
        mem_usage_percent: m as f32,
        disk_read_bps: dr,
        disk_write_bps: dw,
        gpu_usage_percent: gpu.map(|v| v as f32),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceView {
    pub cpu: bool,
    pub mem: bool,
    pub disk_read: bool,
    pub disk_write: bool,
    pub gpu: bool,

    pub log_disk: bool,
}

impl Default for ResourceView {

    fn default() -> Self {
        ResourceView {
            cpu: true,
            mem: true,
            disk_read: true,
            disk_write: true,
            gpu: true,
            log_disk: false,
        }
    }
}


fn downsample_samples(
    conn: &Connection,
    start: &str,
    end: &str,
    width_px: u32,
    cache: Option<(&mut ResourceSampleCache, bool)>,
) -> anyhow::Result<ResourceData> {
    let base_dt = DateTime::parse_from_rfc3339(start)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let end_dt = DateTime::parse_from_rfc3339(end)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let start_secs = base_dt.timestamp();
    let requested_span = (end_dt.timestamp() - start_secs).max(1);
    let num_buckets = (width_px as i64).clamp(200, 2000);
    let bucket_secs = ((requested_span + num_buckets - 1) / num_buckets).max(1);
    let rolling = cache.as_ref().is_some_and(|(_, rolling)| *rolling);
    let base_secs = if rolling {
        start_secs - start_secs.rem_euclid(bucket_secs)
    } else {
        start_secs
    };
    let span_secs = (end_dt.timestamp() - base_secs).max(1);
    let n = ((span_secs + bucket_secs - 1) / bucket_secs) + 1;
    let load_all_points = || {
        if span_secs >= ChronoDuration::days(7).num_seconds() {
            load_wide_sample_points(conn, start, end, base_secs, bucket_secs, 0..n)
        } else {
            load_sample_points(conn, start, end, base_secs, bucket_secs, n, None)
        }
    };

    let points = match cache {
        Some((cache, _)) if span_secs >= 600 => {
            // C2: Re-read the partial first bucket as the requested start moves across the UTC grid.
            let first_complete_bucket = i64::from(rolling);
            let history_start = if rolling {
                format_resource_boundary(base_secs + bucket_secs - 1)?
            } else {
                start.to_owned()
            };
            let tail_bucket = span_secs / bucket_secs - 2;
            if let Some(prefix) = cache.prefix.as_mut().filter(|prefix| {
                prefix.start == history_start
                    && prefix.bucket_secs == bucket_secs
                    && prefix.first_complete_bucket == first_complete_bucket
                    && (prefix.tail_bucket..prefix.tail_bucket + 16).contains(&tail_bucket)
            }) && prefix.is_current(conn)?
            {
                let mut points = if rolling {
                    load_wide_sample_points(conn, start, end, base_secs, bucket_secs, 0..1)?
                } else {
                    Vec::new()
                };
                points.extend(prefix.points.iter().cloned());
                points.extend(load_sample_points(
                    conn,
                    &prefix.tail_start,
                    end,
                    base_secs,
                    bucket_secs,
                    n,
                    Some(prefix.tail_bucket),
                )?);
                points
            } else {
                let points = load_all_points()?;
                cache.prefix = Some(ResourceSamplePrefix::new(
                    conn,
                    history_start,
                    base_secs,
                    bucket_secs,
                    first_complete_bucket,
                    tail_bucket,
                    &points,
                )?);
                points
            }
        }
        _ => load_all_points()?,
    };

    let mut ev_stmt = conn.prepare(
        "SELECT CAST(strftime('%s', timestamp) AS INTEGER) AS t
         FROM stutter_events WHERE timestamp >= ?1 AND timestamp < ?2",
    )?;
    let ev_rows = ev_stmt.query_map(params![start, end], |row| row.get::<_, i64>(0))?;
    let mut event_bucket_indices: Vec<i64> = Vec::new();
    for r in ev_rows {
        let t = r?;
        let bx = ((t - base_secs) / bucket_secs).clamp(0, n - 1);
        event_bucket_indices.push(bx);
    }

    Ok(ResourceData {
        points,
        event_bucket_indices,
        start_unix_secs: base_secs,
        bucket_secs,
        span_secs,
    })
}

#[derive(Default)]
pub struct ResourceSampleCache {
    prefix: Option<ResourceSamplePrefix>,
}

impl ResourceSampleCache {
    pub fn load(
        &mut self,
        read: &rusqlite::Transaction<'_>,
        range: &TimeRange,
        width_px: u32,
        rolling: bool,
    ) -> anyhow::Result<ResourceData> {
        let (start, end) = range.bounds_checked()?;
        downsample_samples(read, &start, &end, width_px, Some((self, rolling)))
    }
}

struct ResourceSamplePrefix {
    start: String,
    tail_start: String,
    prefix_end: String,
    first_complete_bucket: i64,
    tail_bucket: i64,
    bucket_secs: i64,
    revision: ResourceSampleRevision,
    points: Vec<ResourcePoint>,
}

enum ResourceSampleRevision {
    Tracked { version: (i64, i64), newest_id: i64 },
    Legacy { count: i64, newest_id: Option<i64> },
}

fn sample_history_version(conn: &Connection) -> rusqlite::Result<Option<(i64, i64)>> {
    let installed: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'sample_history_revision')",
        [],
        |row| row.get(0),
    )?;
    if !installed {
        return Ok(None);
    }
    conn.query_row(
        "SELECT database_id, revision FROM sample_history_revision WHERE id = 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()
}

fn newest_sample_id(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT COALESCE(MAX(id), 0) FROM samples", [], |row| row.get(0))
}

fn legacy_sample_signature(conn: &Connection, start: &str, end: &str) -> rusqlite::Result<(i64, Option<i64>)> {
    conn.query_row(
        "SELECT COUNT(*), MAX(id) FROM samples WHERE timestamp >= ?1 AND timestamp < ?2",
        params![start, end],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
}

impl ResourceSamplePrefix {
    fn new(
        conn: &Connection,
        start: String,
        base_secs: i64,
        bucket_secs: i64,
        first_complete_bucket: i64,
        tail_bucket: i64,
        points: &[ResourcePoint],
    ) -> anyhow::Result<Self> {
        let cutoff = base_secs + tail_bucket * bucket_secs;
        let prefix_end = format_resource_boundary(cutoff)?;
        let revision = if let Some(version) = sample_history_version(conn)? {
            ResourceSampleRevision::Tracked { version, newest_id: newest_sample_id(conn)? }
        } else {
            let (count, newest_id) = legacy_sample_signature(conn, &start, &prefix_end)?;
            ResourceSampleRevision::Legacy { count, newest_id }
        };
        Ok(Self {
            start,
            // C2: SQLite's epoch conversion can round fractional seconds into the next bucket.
            tail_start: format_resource_boundary(cutoff - 1)?,
            prefix_end,
            first_complete_bucket,
            tail_bucket,
            bucket_secs,
            revision,
            points: points
                .iter()
                .skip_while(|point| point.bucket_index < first_complete_bucket)
                .take_while(|point| point.bucket_index < tail_bucket)
                .cloned()
                .collect(),
        })
    }

    fn is_current(&mut self, conn: &Connection) -> rusqlite::Result<bool> {
        let current_version = sample_history_version(conn)?;
        match (&mut self.revision, current_version) {
            (ResourceSampleRevision::Tracked { version, newest_id }, Some(current)) if *version == current => {
                let max_id = newest_sample_id(conn)?;
                if max_id < *newest_id {
                    return Ok(false);
                }
                // C2: Use the rowid range to check only appended samples, including backdated ones.
                let appended_to_prefix: bool = max_id > *newest_id && conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM samples NOT INDEXED
                     WHERE id > ?1 AND timestamp >= ?2 AND timestamp < ?3)",
                    params![*newest_id, self.start, self.prefix_end],
                    |row| row.get(0),
                )?;
                if appended_to_prefix {
                    return Ok(false);
                }
                *newest_id = max_id;
                Ok(true)
            }
            (ResourceSampleRevision::Legacy { count, newest_id }, None) => {
                Ok(legacy_sample_signature(conn, &self.start, &self.prefix_end)? == (*count, *newest_id))
            }
            _ => Ok(false),
        }
    }
}

fn format_resource_boundary(secs: i64) -> anyhow::Result<String> {
    DateTime::from_timestamp(secs, 0)
        .map(|time| time.format("%Y-%m-%dT%H:%M:%S").to_string())
        .ok_or_else(|| anyhow::anyhow!("invalid resource sample boundary"))
}

const SAMPLE_STATISTICS: &str = "AVG(cpu_usage), MIN(cpu_usage), MAX(cpu_usage),
    AVG(mem_usage_percent), MIN(mem_usage_percent), MAX(mem_usage_percent),
    AVG(disk_read_bps), MIN(disk_read_bps), MAX(disk_read_bps),
    AVG(disk_write_bps), MIN(disk_write_bps), MAX(disk_write_bps), AVG(gpu_usage)";

fn load_sample_points(
    conn: &Connection,
    start: &str,
    end: &str,
    base_secs: i64,
    bucket_secs: i64,
    n: i64,
    first_bucket: Option<i64>,
) -> anyhow::Result<Vec<ResourcePoint>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT ((CAST(strftime('%s', timestamp) AS INTEGER) - ?3) / ?4) AS bucket, {SAMPLE_STATISTICS}
         FROM samples
         WHERE timestamp >= ?1 AND timestamp < ?2
         GROUP BY bucket HAVING ?5 IS NULL OR bucket >= ?5 ORDER BY bucket",
    ))?;
    let rows = stmt.query_map(
        params![start, end, base_secs, bucket_secs, first_bucket],
        |row| {
            let bucket = row.get::<_, i64>(0)?.clamp(0, n - 1);
            sample_point(row, bucket, base_secs, bucket_secs)
        },
    )?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn load_wide_sample_points(
    conn: &Connection,
    start: &str,
    end: &str,
    base_secs: i64,
    bucket_secs: i64,
    buckets: std::ops::Range<i64>,
) -> anyhow::Result<Vec<ResourcePoint>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT ?6, {SAMPLE_STATISTICS}, COUNT(*) FROM samples
         WHERE timestamp >= ?1 AND timestamp < ?2 AND timestamp < ?3
         AND ((timestamp >= ?7 AND timestamp < ?8)
              OR ((CAST(strftime('%s', timestamp) AS INTEGER) - ?4) / ?5) = ?6)",
    ))?;
    let mut points = Vec::new();
    for index in buckets {
        let lower = base_secs + index * bucket_secs;
        let upper = lower + bucket_secs;
        // C2: Existing UTC rows use either whole seconds or RFC3339 subsecond timestamps.
        // Include adjacent seconds in the index scan so SQLite still assigns rounded timestamps.
        let scan_start = format_resource_boundary(lower - 1)?;
        let scan_end = format_resource_boundary(upper)?;
        let certain_start = format_resource_boundary(lower)?;
        let certain_end = format_resource_boundary(upper - 1)?;
        let point = stmt.query_row(
            params![
                scan_start.as_str().max(start),
                scan_end,
                end,
                base_secs,
                bucket_secs,
                index,
                certain_start,
                certain_end,
            ],
            |row| {
                if row.get::<_, i64>(14)? == 0 {
                    return Ok(None);
                }
                sample_point(row, index, base_secs, bucket_secs).map(Some)
            },
        )?;
        points.extend(point);
    }
    Ok(points)
}

fn sample_point(
    row: &rusqlite::Row<'_>,
    bucket_index: i64,
    base_secs: i64,
    bucket_secs: i64,
) -> rusqlite::Result<ResourcePoint> {
    let value = |index| Ok::<_, rusqlite::Error>(row.get::<_, Option<f64>>(index)?.unwrap_or(0.0));
    Ok(ResourcePoint {
        bucket_index,
        bucket_unix_secs: base_secs + bucket_index * bucket_secs,
        cpu_avg_pct: value(1)? as f32,
        cpu_min_pct: value(2)? as f32,
        cpu_max_pct: value(3)? as f32,
        mem_avg_pct: value(4)? as f32,
        mem_min_pct: value(5)? as f32,
        mem_max_pct: value(6)? as f32,
        disk_read_avg_bps: value(7)?,
        disk_read_min_bps: value(8)?,
        disk_read_max_bps: value(9)?,
        disk_write_avg_bps: value(10)?,
        disk_write_min_bps: value(11)?,
        disk_write_max_bps: value(12)?,
        gpu_avg_pct: row.get::<_, Option<f64>>(13)?.map(|value| value as f32),
    })
}

pub fn load_resource_samples(
    conn: &Connection,
    range: &TimeRange,
    width_px: u32,
) -> anyhow::Result<ResourceData> {
    let (start, end) = range.bounds_checked()?;
    downsample_samples(conn, &start, &end, width_px, None)
}


pub fn load_resource_samples_window(
    conn: &Connection,
    center_ts_secs: i64,
    half_secs: i64,
    width_px: u32,
) -> anyhow::Result<ResourceData> {
    use chrono::TimeZone;
    let start = Utc
        .timestamp_opt(center_ts_secs.saturating_sub(half_secs), 0)
        .single()
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
    let end = Utc
        .timestamp_opt(center_ts_secs.saturating_add(half_secs), 0)
        .single()
        .map(|d| d.to_rfc3339())
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string());
    downsample_samples(conn, &start, &end, width_px, None)
}

#[cfg(test)]
mod resource_sample_cache_tests {
    use super::*;

    fn sample_history() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
                cpu_usage REAL, mem_usage_percent REAL, disk_read_bps REAL,
                disk_write_bps REAL, gpu_usage REAL
             );
             CREATE INDEX idx_samples_ts ON samples(timestamp);
             CREATE TABLE stutter_events (timestamp TEXT NOT NULL);",
        ).unwrap();
        conn
    }

    #[test]
    fn c2_indexed_resource_buckets_match_grouped_utc_history() {
        let conn = sample_history();
        conn.execute_batch(
            "INSERT INTO samples VALUES
                (1, '2026-11-29T00:00:00.100000+00:00', 99, 1, 2, 3, 4),
                (2, '2026-11-29T00:00:00.250+00:00', 11, 2, 3, 4, NULL),
                (3, '2026-11-29T00:11:43.999999+00:00', 22, 3, 4, 5, 6),
                (4, '2026-11-29T00:11:44', 33, 4, 5, 6, 7),
                (5, '2026-11-29T00:11:44.500000+00:00', 44, 5, 6, 7, NULL),
                (6, '2026-12-06T00:00:00.250+00:00', 55, 6, 7, 8, 9),
                (7, '2026-12-06T00:00:00.900000+00:00', 99, 7, 8, 9, 10);
             INSERT INTO stutter_events VALUES ('2026-11-29T00:11:44+00:00');",
        ).unwrap();
        let range = TimeRange::Custom(
            "2026-11-29T00:00:00.250000+00:00".into(),
            "2026-12-06T00:00:00.250000+00:00".into(),
        );
        let data = load_resource_samples(&conn, &range, 860).unwrap();
        let (start, end) = range.bounds();
        let n = (data.span_secs + data.bucket_secs - 1) / data.bucket_secs + 1;
        let full = load_sample_points(&conn, &start, &end, data.start_unix_secs, data.bucket_secs, n, None).unwrap();
        assert_eq!(data.points, full);
        assert_eq!(data.event_bucket_indices, vec![1]);
        assert_eq!(data.points.iter().map(|point| point.cpu_max_pct).fold(0.0, f32::max), 55.0);
    }

    #[test]
    fn c2_cached_resource_buckets_match_full_reads_after_new_samples_and_maintenance() {
        let mut conn = sample_history();
        conn.execute_batch(
            "INSERT INTO samples (timestamp, cpu_usage) VALUES
                ('2026-12-06T00:01:02+00:00', 11),
                ('2026-12-06T00:02:03+00:00', 22),
                ('2026-12-06T00:59:49.999999+00:00', 33),
                ('2026-12-06T00:59:50+00:00', 44),
                ('2026-12-06T00:59:51', 55);",
        ).unwrap();
        let range_to = |end: &str| TimeRange::Custom("2026-12-06T00:00:00+00:00".into(), end.into());
        let mut cache = ResourceSampleCache::default();
        let first = range_to("2026-12-06T01:00:00+00:00");
        let second = range_to("2026-12-06T01:00:06+00:00");
        let compare = |conn: &mut Connection, cache: &mut ResourceSampleCache, range: &TimeRange| {
            let tx = conn.transaction().unwrap();
            let cached = cache.load(&tx, range, 860, false).unwrap();
            let full = load_resource_samples(&tx, range, 860).unwrap();
            assert_eq!(cached.points, full.points);
            assert_eq!(cached.event_bucket_indices, full.event_bucket_indices);
            assert_eq!(cached.bucket_secs, full.bucket_secs);
            assert_eq!(cached.span_secs, full.span_secs);
        };
        compare(&mut conn, &mut cache, &first);
        let initial_cutoff = cache.prefix.as_ref().unwrap().tail_bucket;

        conn.execute_batch(
            "INSERT INTO samples (timestamp, cpu_usage) VALUES ('2026-12-06T01:00:04+00:00', 66);
             INSERT INTO stutter_events VALUES ('2026-12-06T01:00:04+00:00');",
        ).unwrap();
        compare(&mut conn, &mut cache, &second);
        assert_eq!(cache.prefix.as_ref().unwrap().tail_bucket, initial_cutoff);

        conn.execute_batch(
            "DELETE FROM samples WHERE id = 1;
             INSERT INTO samples (timestamp, cpu_usage) VALUES ('2026-12-06T00:01:00', 77);",
        ).unwrap();
        compare(&mut conn, &mut cache, &second);
        assert_ne!(cache.prefix.as_ref().unwrap().tail_bucket, initial_cutoff);

        conn.execute_batch("DELETE FROM samples WHERE id = 2;").unwrap();
        compare(&mut conn, &mut cache, &second);
    }

    #[test]
    fn c2_rolling_resource_cache_reloads_the_moving_edges() {
        let mut conn = sample_history();
        conn.execute_batch(
            "INSERT INTO samples (timestamp, cpu_usage) VALUES
                ('2026-12-06T00:00:01+00:00', 99),
                ('2026-12-06T00:00:03+00:00', 13),
                ('2026-12-06T00:00:07+00:00', 22),
                ('2026-12-06T00:01:02+00:00', 33),
                ('2026-12-06T00:59:49.999999+00:00', 44),
                ('2026-12-06T00:59:51', 55),
                ('2026-12-06T01:00:01+00:00', 66);",
        ).unwrap();
        let mut cache = ResourceSampleCache::default();
        let mut read = |second: &str| {
            let range = TimeRange::Custom(
                format!("2026-12-06T00:00:{second}+00:00"),
                format!("2026-12-06T01:00:{second}+00:00"),
            );
            let tx = conn.transaction().unwrap();
            let cached = cache.load(&tx, &range, 860, true).unwrap();
            let (start, end) = range.bounds();
            let n = (cached.span_secs + cached.bucket_secs - 1) / cached.bucket_secs + 1;
            let full = load_sample_points(
                &tx, &start, &end, cached.start_unix_secs, cached.bucket_secs, n, None,
            ).unwrap();
            assert_eq!(cached.points, full);
            cached
        };
        let first = read("00");
        assert_eq!(first.points[0].cpu_max_pct, 99.0);
        let second = read("02");
        assert_eq!(first.start_unix_secs, second.start_unix_secs);
        assert_eq!(second.points[0].cpu_max_pct, 13.0);
        assert_eq!(second.points.last().unwrap().cpu_max_pct, 66.0);
        assert!(read("08").start_unix_secs > second.start_unix_secs);
    }

    #[test]
    fn c2_sample_history_revision_handles_edits_deletes_and_backdated_inserts() {
        let mut conn = sample_history();
        conn.execute_batch(
            "INSERT INTO samples (timestamp, cpu_usage) VALUES
                ('2026-12-06T00:01:00+00:00', 10),
                ('2026-12-06T00:59:59+00:00', 20);",
        ).unwrap();
        let mut cache = ResourceSampleCache::default();
        let range = TimeRange::Custom(
            "2026-12-06T00:00:00+00:00".into(),
            "2026-12-06T01:00:00+00:00".into(),
        );
        let compare = |conn: &mut Connection, cache: &mut ResourceSampleCache| {
            let tx = conn.transaction().unwrap();
            let data = cache.load(&tx, &range, 860, false).unwrap();
            assert_eq!(data.points, load_resource_samples(&tx, &range, 860).unwrap().points);
        };
        compare(&mut conn, &mut cache);
        assert!(matches!(cache.prefix.as_ref().unwrap().revision, ResourceSampleRevision::Legacy { .. }));
        crate::logger::ensure_sample_history_revision(&conn).unwrap();
        compare(&mut conn, &mut cache);
        assert!(matches!(cache.prefix.as_ref().unwrap().revision, ResourceSampleRevision::Tracked { newest_id: 2, .. }));
        let initial = sample_history_version(&conn).unwrap();

        conn.execute_batch("INSERT INTO samples (timestamp, cpu_usage) VALUES ('2026-12-06T01:00:00+00:00', 30);").unwrap();
        compare(&mut conn, &mut cache);
        assert_eq!(sample_history_version(&conn).unwrap(), initial);
        assert!(matches!(cache.prefix.as_ref().unwrap().revision, ResourceSampleRevision::Tracked { newest_id: 3, .. }));

        conn.execute_batch("INSERT INTO samples (timestamp, cpu_usage) VALUES ('2026-12-06T00:01:01+00:00', 40);").unwrap();
        compare(&mut conn, &mut cache);
        assert_eq!(sample_history_version(&conn).unwrap(), initial);

        conn.execute_batch("UPDATE samples SET cpu_usage = 50 WHERE id = 1;").unwrap();
        compare(&mut conn, &mut cache);
        assert_ne!(sample_history_version(&conn).unwrap(), initial);
        let before_rolled_back_delete = sample_history_version(&conn).unwrap();
        {
            let tx = conn.transaction().unwrap();
            tx.execute("DELETE FROM samples WHERE id = ?1", [1]).unwrap();
            assert_ne!(sample_history_version(&tx).unwrap(), before_rolled_back_delete);
        }
        assert_eq!(sample_history_version(&conn).unwrap(), before_rolled_back_delete);
        conn.execute_batch("DELETE FROM samples WHERE id = 1;").unwrap();
        compare(&mut conn, &mut cache);
    }
}


const WHATIF_THERMAL_LOAD_MIN_USAGE: f32 = 50.0;


const LEADING_GAP_MS: i64 = 1000;
const LEADING_RATIO: f64 = 1.5;

const MIN_BASELINE_APPEARANCES: u32 = 3;

const DEVIATION_FACTOR: f32 = 1.5;


#[derive(Debug, Clone, PartialEq)]
pub struct WeightedCulprit {

    pub name: String,

    pub weight: f64,

    pub count: u32,

    pub total_duration_ms: u64,
}


fn cause_strength(event: &StutterEvent, kind: CauseKind) -> f64 {
    let s = &event.snapshot;
    // C2: 有窗口峰值时用峰值衡量原因强度，快照是卡顿结束时的恢复态会低估主因
    let p = event.peaks.as_ref();
    match kind {
        CauseKind::CpuHigh | CauseKind::CpuSpike => p
            .map(|p| p.max_cpu_percent as f64 / 100.0)
            .unwrap_or((s.cpu_usage_percent / 100.0) as f64),
        CauseKind::MemLow => p
            .map(|p| p.max_mem_percent as f64 / 100.0)
            .unwrap_or((s.mem_usage_percent / 100.0) as f64),
        CauseKind::DiskBusy => p
            .map(|p| p.max_disk_busy_percent as f64 / 100.0)
            .unwrap_or((s.disk_busy_percent / 100.0) as f64),
        CauseKind::DpcInterrupt | CauseKind::InterruptStorm => {
            p.map(|p| p.max_dpc_percent.max(p.max_interrupt_percent) as f64 / 100.0)
                .unwrap_or((s.dpc_percent.max(s.interrupt_percent) / 100.0) as f64)
        }
        CauseKind::UiFrozen | CauseKind::SystemFreeze | CauseKind::DriverTimeout => 1.0,
        CauseKind::ThermalThrottle => s.cpu_temp_celsius.map_or(0.5, |t| (t / 100.0) as f64),

        _ => 0.5,
    }
}


fn primary_strength(event: &StutterEvent) -> f64 {
    match event.primary_cause {
        Some(k) => cause_strength(event, k),
        None => 0.5,
    }
}


pub fn weighted_culprits(events: &[StutterEvent], limit: usize) -> Vec<WeightedCulprit> {
    if events.is_empty() {
        return Vec::new();
    }
    let set_max_duration = events
        .iter()
        .map(|e| e.duration_ms)
        .max()
        .unwrap_or(0)
        .max(1);
    let mut agg: HashMap<String, WeightedCulprit> = HashMap::new();
    for e in events {
        let duration_norm = e.duration_ms as f64 / set_max_duration as f64;
        let w = duration_norm * primary_strength(e);
        for c in &e.culprits {
            let entry = agg.entry(c.name.clone()).or_insert_with(|| WeightedCulprit {
                name: c.name.clone(),
                weight: 0.0,
                count: 0,
                total_duration_ms: 0,
            });
            entry.weight += w;
            entry.count += 1;
            entry.total_duration_ms = entry.total_duration_ms.saturating_add(e.duration_ms);
        }
    }
    let mut out: Vec<WeightedCulprit> = agg.into_values().collect();

    out.sort_by(|a, b| {
        b.weight
            .partial_cmp(&a.weight)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out.truncate(limit);
    out
}


fn sorted_causes_by_first_touch(event: &StutterEvent) -> Vec<(CauseKind, i64)> {
    let mut kinds: Vec<(CauseKind, i64)> = event
        .cause_kinds
        .iter()
        .map(|k| (*k, event.cause_first_touch.get(k).copied().unwrap_or(i64::MAX)))
        .collect();
    kinds.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| format!("{:?}", a.0).cmp(&format!("{:?}", b.0)))
    });
    kinds
}


pub fn causal_direction(event: &StutterEvent) -> (Option<CauseKind>, Vec<CauseKind>) {
    let offsets = sorted_causes_by_first_touch(event);
    let trigger = offsets.first().map(|(k, _)| *k);
    let amplifiers: Vec<CauseKind> = offsets.iter().skip(1).map(|(k, _)| *k).collect();
    (trigger, amplifiers)
}


#[derive(Debug, Clone, PartialEq)]
pub struct ProcessBaseline {
    pub name: String,
    pub typical_cpu_percent: f32,
    pub typical_mem_mb: f64,
    pub appearances: u32,
}


pub fn process_baseline(events: &[StutterEvent]) -> HashMap<String, ProcessBaseline> {

    let mut agg: HashMap<String, (f32, f64, u32)> = HashMap::new();
    for e in events {
        for c in &e.culprits {
            let entry = agg.entry(c.name.clone()).or_insert((0.0, 0.0, 0));
            entry.0 += c.cpu_usage_percent;
            entry.1 += c.mem_used_mb as f64;
            entry.2 += 1;
        }
    }
    agg.into_iter()
        .map(|(name, (sum_cpu, sum_mem, count))| {
            (
                name.clone(),
                ProcessBaseline {
                    name,
                    typical_cpu_percent: if count > 0 { sum_cpu / count as f32 } else { 0.0 },
                    typical_mem_mb: if count > 0 { sum_mem / count as f64 } else { 0.0 },
                    appearances: count,
                },
            )
        })
        .collect()
}


pub fn deviation_flags(
    event: &StutterEvent,
    baseline: &HashMap<String, ProcessBaseline>,
) -> Vec<(String, f32, bool)> {
    let mut out = Vec::new();
    for c in &event.culprits {
        let (multiple, significant) = match baseline.get(&c.name) {
            Some(b) => {
                let multiple = if b.typical_cpu_percent > 0.0 {
                    c.cpu_usage_percent / b.typical_cpu_percent
                } else {
                    c.cpu_usage_percent
                };

                let significant = b.appearances >= MIN_BASELINE_APPEARANCES && multiple > DEVIATION_FACTOR;
                (multiple, significant)
            }

            None => (0.0, false),
        };
        out.push((c.name.clone(), multiple, significant));
    }
    out
}


#[derive(Debug, Clone, PartialEq)]
pub struct CoOccurrence {

    pub pair: (String, String),

    pub count: u32,
}


pub fn cooccurrence_pairs(events: &[StutterEvent]) -> Vec<CoOccurrence> {
    let mut tally: HashMap<(String, String), u32> = HashMap::new();
    for e in events {

        let mut names: Vec<String> = e.culprits.iter().map(|c| c.name.clone()).collect();
        names.sort();
        names.dedup();
        for i in 0..names.len() {
            for j in (i + 1)..names.len() {
                let (a, b) = (names[i].clone(), names[j].clone());
                let pair = if a <= b { (a, b) } else { (b, a) };
                *tally.entry(pair).or_insert(0) += 1;
            }
        }
    }
    let mut out: Vec<CoOccurrence> = tally
        .into_iter()
        .map(|(pair, count)| CoOccurrence { pair, count })
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.count));
    out
}


pub fn cause_chain(event: &StutterEvent) -> Vec<CauseKind> {
    sorted_causes_by_first_touch(event)
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}


pub fn root_cause_confidence(event: &StutterEvent) -> (f32, &'static str) {
    if event.cause_kinds.len() <= 1 {
        return (0.9, "高");
    }

    let sorted = sorted_causes_by_first_touch(event);
    let primary = event.primary_cause.unwrap_or(sorted.first().map(|(k, _)| *k).unwrap_or(CauseKind::UiFrozen));
    let primary_touch = event
        .cause_first_touch
        .get(&primary)
        .copied()
        .or_else(|| sorted.first().map(|(_, t)| *t))
        .unwrap_or(0);

    let second_touch = sorted.iter().find(|(k, _)| *k != primary).map(|(_, t)| *t);

    let dt = match second_touch {
        Some(t) if t != i64::MAX => t - primary_touch,
        _ => 0,
    };

    let ps = primary_strength(event);
    let ss = sorted
        .iter()
        .find(|(k, _)| *k != primary)
        .map(|(k, _)| cause_strength(event, *k))
        .unwrap_or(ps);
    let ratio = if ss > 0.0 { ps / ss } else { ps };

    if dt >= LEADING_GAP_MS || ratio >= LEADING_RATIO {
        (0.7, "较高")
    } else {
        (0.35, "主因不显著，疑多因并发")
    }
}


pub fn detect_core(sample: &Sample, cfg: &DetectionConfig) -> Vec<String> {
    let mut causes = Vec::new();


    if sample.cpu_usage_percent > cfg.cpu_threshold {
        causes.push(format!(
            "CPU usage {:.1}% > {}%",
            sample.cpu_usage_percent, cfg.cpu_threshold
        ));
    }

    if sample.mem_available_mb < cfg.mem_threshold_mb {
        causes.push(format!(
            "Available memory {}MB < {}MB",
            sample.mem_available_mb, cfg.mem_threshold_mb
        ));
    }

    if sample.mem_usage_percent > cfg.mem_threshold_percent {
        causes.push(format!(
            "Memory usage {:.1}% > {}%",
            sample.mem_usage_percent, cfg.mem_threshold_percent
        ));
    }


    if sample.page_reads_per_sec > cfg.page_reads_threshold
        && cfg.paging_has_pressure_evidence(sample)
    {
        causes.push(format!(
            "Memory paging {:.1}/s > {}/s",
            sample.page_reads_per_sec, cfg.page_reads_threshold
        ));
    }


    if cfg.disk_busy_saturated(sample) {
        causes.push(format!(
            "Disk busy {:.1}% (IO {:.1}ms)",
            sample.disk_busy_percent, sample.disk_avg_io_ms
        ));
    }

    if sample.dpc_percent > cfg.dpc_threshold_percent {
        causes.push(format!(
            "DPC time {:.1}% > {}%",
            sample.dpc_percent, cfg.dpc_threshold_percent
        ));
    }

    if sample.interrupt_percent > cfg.interrupt_threshold_percent {
        causes.push(format!(
            "Interrupt time {:.1}% > {}%",
            sample.interrupt_percent, cfg.interrupt_threshold_percent
        ));
    }


    let ctx_cores = crate::types::logical_core_count(sample) as f32;
    let ctx_per_core = sample.context_switches_per_sec / ctx_cores;
    if ctx_per_core > cfg.context_switch_threshold_per_core
        && cfg.ctx_switch_has_pressure_evidence(sample)
    {
        causes.push(format!(
            "Context switches {:.0}/s = {:.0}/core > {:.0}/core",
            sample.context_switches_per_sec,
            ctx_per_core,
            cfg.context_switch_threshold_per_core
        ));
    }

    if let Some(t) = sample.cpu_temp_celsius
        && t > cfg.thermal_threshold_celsius
            && sample.cpu_freq_mhz.is_some()
            && sample.cpu_usage_percent > WHATIF_THERMAL_LOAD_MIN_USAGE
        {
            causes.push(format!(
                "Thermal throttle: CPU {:.0}°C, freq {:.0}MHz",
                t,
                sample.cpu_freq_mhz.unwrap_or(0.0)
            ));
        }
    causes
}


#[derive(Debug, Clone, PartialEq)]
pub struct EventProfile {

    pub signature: String,

    pub count: u32,

    pub avg_duration_ms: f64,
}


fn signature_of(e: &StutterEvent) -> String {
    let mut kinds: Vec<String> = e.cause_kinds.iter().map(|k| format!("{:?}", k)).collect();
    kinds.sort();
    let mut culprits: Vec<String> = e.culprits.iter().map(|c| c.name.clone()).collect();
    culprits.sort();
    let bucket = if e.duration_ms < 1000 {
        "短"
    } else if e.duration_ms <= 5000 {
        "中"
    } else {
        "长"
    };
    format!("{}|{}|{}", kinds.join("|"), culprits.join("|"), bucket)
}


pub fn cluster_profiles(events: &[StutterEvent]) -> Vec<EventProfile> {
    let mut tally: HashMap<String, (u32, u64)> = HashMap::new();
    for e in events {
        let sig = signature_of(e);
        let entry = tally.entry(sig).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.saturating_add(e.duration_ms);
    }
    let mut out: Vec<EventProfile> = tally
        .into_iter()
        .map(|(signature, (count, total))| EventProfile {
            signature,
            count,
            avg_duration_ms: if count > 0 {
                total as f64 / count as f64
            } else {
                0.0
            },
        })
        .collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.count));
    out
}


pub fn match_profile(event: &StutterEvent, profiles: &[EventProfile]) -> Option<String> {
    let sig = signature_of(event);
    let known = profiles.iter().find(|p| p.count >= 2 && p.signature == sig)?;
    let avg_s = known.avg_duration_ms / 1000.0;
    let proc_names: Vec<String> = {
        let mut v: Vec<String> = event.culprits.iter().map(|c| c.name.clone()).collect();
        v.sort();
        v.dedup();
        v
    };
    let proc = if proc_names.is_empty() {
        "未知进程".to_string()
    } else {
        proc_names.join("、")
    };
    Some(format!(
        "匹配已知画像：进程{}典型卡顿（{} 次，平均 {:.1}s）",
        proc, known.count, avg_s
    ))
}


#[derive(Debug, Clone, PartialEq)]
pub struct EventRow {

    pub id: i64,

    pub time_local: String,


    pub ts_secs: i64,

    pub duration_ms: u64,

    pub severity_cn: String,

    pub causes_text: String,

    pub culprits_text: String,

    pub culprit_names: Vec<String>,

    // C2: 事件距开机秒数，界面详情据此判断并显示启动风暴期
    pub since_boot_secs: Option<u64>,

    // C29: 标识改版前仅因纯高负载/CPU 突增产生的旧版误报记录
    pub is_legacy_noise: bool,

    // C29, C30: 标识直接反映操作受阻的冻结/驱动超时/磁盘错误事件
    pub is_direct_freeze: bool,

    // C29: 标识由本地编译/链接触发的构建自伤事件，真实卡顿视图将其排除
    pub build_induced: bool,

    // C29, C30: 真实卡顿主因分类与中文标签，驱动列表筛选与徽章样式
    pub primary_kind: Option<CauseKind>,
    pub primary_label: String,
    pub category: u8,
    pub summary_text: String,
}

impl EventRow {
    // C29: 仅保留非构建自伤且命中真实冻结/阻塞信号（非空原因且非旧版纯负载波动）的卡顿记录
    pub fn is_real_stutter(&self) -> bool {
        !self.build_induced && self.primary_kind.is_some_and(CauseKind::is_pressure)
    }
}

// C29, C30: 真实卡顿统一过滤口径——供卡顿分析列表与悬浮窗今日计数共用，剔除构建自伤、空原因及旧版纯 CPU 波动
pub fn is_real_stutter_event(
    build_induced: bool,
    causes: &[String],
    primary: Option<CauseKind>,
) -> bool {
    if build_induced || causes.iter().any(|c| c.starts_with(BUILD_INDUCED_CAUSE_PREFIX)) {
        return false;
    }
    resolve_primary_cause(primary, causes).is_some_and(CauseKind::is_pressure)
}

// C29, C30: 优先取直接冻结信号，其次取有效阻塞/压力主因，避免旧版附带的 CPU spike 抢占主因展示
pub fn resolve_primary_cause(primary: Option<CauseKind>, causes: &[String]) -> Option<CauseKind> {
    if let Some(pk) = primary.filter(|k| k.is_direct_freeze()) {
        return Some(pk);
    }
    if let Some(direct) = causes
        .iter()
        .filter_map(|c| CauseKind::from_cause(c))
        .find(|k| k.is_direct_freeze())
    {
        return Some(direct);
    }
    if let Some(pk) = primary.filter(|k| k.is_pressure()) {
        return Some(pk);
    }
    if let Some(pressure) = causes
        .iter()
        .filter_map(|c| CauseKind::from_cause(c))
        .find(|k| k.is_pressure())
    {
        return Some(pressure);
    }
    primary.or_else(|| causes.iter().find_map(|c| CauseKind::from_cause(c)))
}

// C29, C30: 真实卡顿分类编号：1=界面冻结，2=系统冻结，3=驱动与磁盘，4=内存与内核，0=其他
pub fn stutter_category(kind: Option<CauseKind>) -> u8 {
    match kind {
        Some(CauseKind::UiFrozen) => 1,
        Some(CauseKind::SystemFreeze) => 2,
        Some(
            CauseKind::DriverTimeout
                | CauseKind::DiskIoError
                | CauseKind::DiskBusy
                | CauseKind::HardwareError,
        ) => 3,
        Some(
            CauseKind::MemLow
                | CauseKind::DpcInterrupt
                | CauseKind::InterruptStorm
                | CauseKind::ProcessHandleLeak
                | CauseKind::GdiObjectLeak
                | CauseKind::ServiceCrash,
        ) => 4,
        _ => 0,
    }
}

// C29, C30: 将检测器原始英文原因转为界面易扫读的中文短句，保留关键数值与进程信息
pub fn format_cause_item_cn(cause: &str) -> String {
    let trimmed = cause.trim();
    if let Some(rest) = trimmed.strip_prefix("UI frozen:") {
        let r = rest.trim();
        return if r.is_empty() { "前台窗口无响应".into() } else { r.to_string() };
    }
    if let Some(rest) = trimmed.strip_prefix("UI frozen") {
        let r = rest.trim().trim_start_matches('(').trim_end_matches(')').trim();
        return if r.is_empty() { "前台窗口无响应".into() } else { r.to_string() };
    }
    if let Some(rest) = trimmed.strip_prefix("System freeze:") {
        let r = rest.trim();
        return if r.is_empty() { "桌面或系统调度冻结".into() } else { r.to_string() };
    }
    if let Some(rest) = trimmed.strip_prefix("System freeze") {
        let r = rest.trim().trim_start_matches('(').trim_end_matches(')').trim();
        return if r.is_empty() { "桌面或系统调度冻结".into() } else { r.to_string() };
    }
    if let Some(rest) = trimmed.strip_prefix("Disk busy") {
        let r = rest.trim().replace(" (IO ", "（IO ").replace(')', "）");
        return format!("磁盘队列繁忙 {r}");
    }
    if let Some(rest) = trimmed.strip_prefix("Memory paging") {
        return format!("严重磁盘换页 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("Available memory") {
        return format!("可用内存不足 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("Memory available") {
        return format!("可用内存不足 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("Memory usage") {
        return format!("内存占用过高 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("Commit charge") {
        return format!("系统提交内存饱和 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("DPC time") {
        return format!("驱动 DPC 耗时过高 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("Interrupt time") {
        return format!("硬件中断耗时过高 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("CPU spike:") {
        return format!("伴随 CPU 突增 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("CPU spike") {
        return format!("伴随 CPU 突增 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("CPU usage") {
        return format!("伴随 CPU 占用 {}", rest.trim());
    }
    if let Some(rest) = trimmed.strip_prefix("Context switches") {
        return format!("伴随上下文切换 {}", rest.trim());
    }
    trimmed.to_string()
}

// C29, C30: 为列表行生成单行中文摘要，优先突出直接冻结或主阻塞原因，不再堆砌旧版 CPU 噪声
pub fn format_cause_summary(causes: &[String], primary: Option<CauseKind>) -> String {
    let prioritized = causes
        .iter()
        .find(|c| CauseKind::from_cause(c).is_some_and(|k| Some(k) == primary))
        .or_else(|| {
            causes
                .iter()
                .find(|c| CauseKind::from_cause(c).is_some_and(CauseKind::is_direct_freeze))
        })
        .or_else(|| {
            causes
                .iter()
                .find(|c| CauseKind::from_cause(c).is_some_and(CauseKind::is_pressure))
        })
        .or_else(|| causes.first());

    match prioritized {
        Some(c) => format_cause_item_cn(c),
        None => primary
            .map(|k| cause_kind_label(k).to_string())
            .unwrap_or_else(|| "未记录具体原因".to_string()),
    }
}

// C29: 仅命中非压力类原因（如旧版 CPU spike）且无任何真实阻塞/冻结信号时，视为旧版误报记录
pub fn is_legacy_load_noise(causes: &[String]) -> bool {
    let mut saw_known = false;
    for cause in causes {
        if cause.starts_with(BUILD_INDUCED_CAUSE_PREFIX) {
            continue;
        }
        if let Some(kind) = CauseKind::from_cause(cause) {
            saw_known = true;
            if kind.is_pressure() {
                return false;
            }
        }
    }
    saw_known
}

// C29, C30: 判断触发原因中是否包含直接表示操作受阻的冻结/超时/I/O 错误
pub fn has_direct_freeze(causes: &[String]) -> bool {
    causes
        .iter()
        .filter_map(|c| CauseKind::from_cause(c))
        .any(CauseKind::is_direct_freeze)
}

// C29, C30: 按真实卡顿主因给出简洁可落地的排查建议，与列表主因徽章共用 resolve_primary_cause 避免前后矛盾
pub fn cause_troubleshooting_advice(event: &StutterEvent) -> String {
    let primary = resolve_primary_cause(event.primary_cause, &event.causes)
        .or_else(|| event.cause_kinds.first().copied());
    let top_app = event.culprits.first().map(|c| c.name.as_str());
    match primary {
        Some(CauseKind::UiFrozen) => match top_app {
            Some(app) => format!(
                "前台应用 {app} 的界面消息循环无响应（点击/操作受阻）。建议先重启该软件或禁用近期新增插件/硬件加速；若频繁复现，可查看下方第三方模块与调用栈热点。"
            ),
            None => "前台软件界面消息循环无响应（点击/操作受阻）。建议检查对应应用的插件、硬件加速或将其更新/重启。".to_string(),
        },
        Some(CauseKind::SystemFreeze) => "Windows 桌面消息泵或内核调度出现整机停顿（鼠标/输入受阻）。建议排查下方系统事件日志与 ±60 秒资源曲线，重点留意显卡/网卡驱动 DPC、磁盘阻塞或安全软件实时扫描。".to_string(),
        Some(CauseKind::DriverTimeout) => "显卡驱动响应超时并触发 TDR 重置（Display 4101），期间画面与输入会短暂冻结。建议更新或回退显卡驱动，必要时关闭浏览器/常用软件的 GPU 硬件加速。".to_string(),
        Some(CauseKind::DiskIoError) => "磁盘控制器报告 I/O 错误或超时（disk 7/51/153），等待读写的程序会随之假死。建议检查 SSD 健康度（S.M.A.R.T.）、NVMe 驱动/固件及电源管理设置。".to_string(),
        Some(CauseKind::HardwareError) => "系统记录到硬件级异常（WHEA），可能引发整机冻结或重启。建议检查内存稳定性、降压/超频设置与主板 BIOS/芯片组驱动。".to_string(),
        Some(CauseKind::DiskBusy) => "磁盘队列持续饱和且 I/O 延迟飙高，导致依赖文件读写的软件卡顿。建议查看上方高磁盘 I/O 进程，避开大文件复制、索引或杀毒全盘扫描。".to_string(),
        Some(CauseKind::MemLow) => "可用内存不足并伴随大量磁盘换页，切窗口或操作时会明显卡顿。建议关闭占用内存过高的后台程序或清理长期未重启的浏览器标签页。".to_string(),
        Some(CauseKind::DpcInterrupt | CauseKind::InterruptStorm) => "内核驱动 DPC/中断占用过高抢占了 CPU 调度时间。建议更新网卡、声卡、显卡或外设驱动，并在高发时排查外接 USB/扩展坞设备。".to_string(),
        Some(CauseKind::ProcessHandleLeak | CauseKind::GdiObjectLeak) => match top_app {
            Some(app) => format!(
                "{app} 存在句柄或 GDI 对象持续泄漏风险，长期运行会拖慢整个桌面。建议先重启该软件并留意是否持续上涨。"
            ),
            None => "存在进程句柄或 GDI 对象异常堆积，长期运行会拖慢系统响应。建议重启相关进程或软件。".to_string(),
        },
        Some(CauseKind::ServiceCrash) => "关键系统或软件服务发生崩溃重启。建议查看下方 Windows 事件日志确认故障模块并更新对应软件。".to_string(),
        Some(CauseKind::CpuSpike | CauseKind::CpuHigh) => {
            "该记录由旧版 CPU 负载波动规则触发，未直接证实操作受阻；当前版本已改按真实界面/系统冻结判定，仅作历史性能参考。".to_string()
        }
        _ => "建议结合下方 ±60 秒资源变化曲线、系统事件日志与关联进程进一步定位根因。".to_string(),
    }
}


fn severity_cn(sev: &str) -> String {
    let s = match sev {
        "critical" => "危急",
        "major" => "严重",
        "minor" => "轻微",
        _ => sev,
    };
    s.to_string()
}


fn parse_culprits(json: &str) -> (Vec<String>, String) {
    let culprits: Vec<ProcessBrief> = serde_json::from_str(json).unwrap_or_default();
    let names: Vec<String> = culprits.iter().map(|c| c.name.clone()).collect();
    let text = names.join(",");
    (names, text)
}


pub fn load_events(conn: &Connection, range: &TimeRange) -> anyhow::Result<Vec<EventRow>> {
    load_events_sorted(conn, range, &EventSort::default())
}


pub fn event_columns(conn: &Connection) -> std::collections::HashSet<String> {
    conn.prepare("PRAGMA table_info(stutter_events)")
        .and_then(|mut stmt| stmt.query_map([], |r| r.get(1))?.collect())
        .unwrap_or_default()
}

pub fn load_latest_event(
    conn: &Connection,
    columns: &std::collections::HashSet<String>,
) -> rusqlite::Result<Option<StutterEvent>> {
    let cols = stutter_event_select_columns(columns);
    conn.query_row(
        &format!("SELECT {cols} FROM stutter_events ORDER BY id DESC LIMIT 1"),
        [],
        decode_stutter_event_row,
    )
    .optional()
}

fn stutter_event_select_columns(columns: &std::collections::HashSet<String>) -> String {
    let has_causes = columns.contains("causes");
    let has_culprits = columns.contains("culprits");
    let has_kinds = columns.contains("cause_kinds");
    let has_primary = columns.contains("primary_cause");
    let has_touch = columns.contains("cause_first_touch");
    let has_snapshot = columns.contains("snapshot");
    let has_onset = columns.contains("onset_ts");
    let has_build = columns.contains("build_induced");
    // C2: 旧库没有 peaks / since_boot_secs 列时按 None 读取，不因缺列报错
    let has_peaks = columns.contains("peaks");
    let has_since_boot = columns.contains("since_boot_secs");

    let causes_sql = if has_causes {
        "COALESCE(causes, '[]')"
    } else {
        "'[]'"
    };
    let culprits_sql = if has_culprits {
        "COALESCE(culprits, '[]')"
    } else {
        "'[]'"
    };
    let kinds_sql = if has_kinds {
        "COALESCE(cause_kinds, '[]')"
    } else {
        "'[]'"
    };
    let primary_sql = if has_primary { "primary_cause" } else { "NULL" };
    let touch_sql = if has_touch {
        "COALESCE(cause_first_touch, '{}')"
    } else {
        "'{}'"
    };
    let snapshot_sql = if has_snapshot {
        "COALESCE(snapshot, '{}')"
    } else {
        "'{}'"
    };
    let onset_sql = if has_onset {
        "COALESCE(onset_ts,0)"
    } else {
        "0"
    };
    let build_sql = if has_build {
        "COALESCE(build_induced,0)"
    } else {
        "0"
    };
    let peaks_sql = if has_peaks { "peaks" } else { "NULL" };
    let since_boot_sql = if has_since_boot {
        "since_boot_secs"
    } else {
        "NULL"
    };

    format!(
        "id, timestamp, duration_ms, severity, {causes_sql}, {culprits_sql}, \
         {kinds_sql}, {primary_sql}, {touch_sql}, {snapshot_sql}, {onset_sql}, {build_sql}, {peaks_sql}, {since_boot_sql}"
    )
}

fn decode_stutter_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StutterEvent> {
    let id: i64 = row.get(0)?;
    let ts: String = row.get(1)?;
    let dur: u64 = u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0);
    let sev: String = row.get(3)?;
    let causes_json: String = row.get(4)?;
    let culprits_json: String = row.get(5)?;
    let kinds_json: String = row.get(6)?;
    let primary_json: Option<String> = row.get(7)?;
    let touch_json: String = row.get(8)?;
    let snapshot_json: String = row.get(9)?;
    let onset: i64 = row.get(10)?;
    let build_induced: i64 = row.get(11)?;
    let peaks_json: Option<String> = row.get(12)?;
    let since_boot_raw: Option<i64> = row.get(13)?;

    let timestamp = DateTime::parse_from_rfc3339(&ts)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let causes: Vec<String> = serde_json::from_str(&causes_json).unwrap_or_default();
    let cause_kinds: Vec<CauseKind> = serde_json::from_str(&kinds_json).unwrap_or_default();
    let primary_cause: Option<CauseKind> = match primary_json {
        Some(s) if s != "null" => serde_json::from_str(&s).unwrap_or(None),
        _ => None,
    };
    let cause_first_touch: HashMap<CauseKind, i64> =
        serde_json::from_str(&touch_json).unwrap_or_default();
    let snapshot: Sample = serde_json::from_str(&snapshot_json).unwrap_or_default();
    let culprits: Vec<ProcessBrief> = serde_json::from_str(&culprits_json).unwrap_or_default();
    // C2: 峰值列存的是 EventPeaks JSON；NULL、空串或坏 JSON 都按无峰值处理，保留旧事件可读
    let peaks: Option<crate::EventPeaks> = match peaks_json {
        Some(s) if !s.trim().is_empty() && s != "null" => serde_json::from_str(&s).unwrap_or(None),
        _ => None,
    };
    // C2: 事件距开机秒数；NULL 或负值（旧库脏数据）按未记录 None 处理
    let since_boot_secs: Option<u64> = since_boot_raw.and_then(|v| u64::try_from(v).ok());

    Ok(StutterEvent {
        id,
        timestamp,
        duration_ms: dur,
        severity: parse_severity(&sev),
        causes,
        cause_kinds,
        primary_cause,
        cause_first_touch,
        onset_ts: if onset <= 0 { None } else { Some(onset) },
        snapshot,
        culprits,
        build_induced: build_induced != 0,
        peaks,
        since_boot_secs,
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EventScope {
    #[default]
    RealOnly,
    All,
}

pub fn load_filtered_event_rows(
    conn: &Connection,
    range: &TimeRange,
    scope: EventScope,
) -> anyhow::Result<Vec<StutterEvent>> {
    let (start, end) = range.bounds_checked()?;
    load_event_interval(conn, &start, &end, scope)
}
pub fn load_event_interval(
    conn: &Connection,
    start: &str,
    end: &str,
    scope: EventScope,
) -> anyhow::Result<Vec<StutterEvent>> {
    let mut rows = read_interval(conn, start, end, scope)?;
    if scope == EventScope::RealOnly {
        rows.retain(|e| is_real_stutter_event(e.build_induced, &e.causes, e.primary_cause));
    }
    Ok(rows)
}

pub fn load_full_events(conn: &Connection, range: &TimeRange) -> anyhow::Result<Vec<StutterEvent>> {
    load_filtered_event_rows(conn, range, EventScope::All)
}

fn read_interval(
    conn: &Connection,
    start: &str,
    end: &str,
    scope: EventScope,
) -> anyhow::Result<Vec<StutterEvent>> {
    let columns = event_columns(conn);
    let cols = stutter_event_select_columns(&columns);
    let filter = if scope == EventScope::RealOnly && columns.contains("build_induced") {
        "AND COALESCE(build_induced,0)=0"
    } else {
        ""
    };
    let sql = format!(
        "SELECT {cols} FROM stutter_events WHERE timestamp >= ?1 AND timestamp < ?2 {filter} ORDER BY timestamp"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![start, end], decode_stutter_event_row)?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn parse_severity(s: &str) -> Severity {
    match s {
        "critical" => Severity::Critical,
        "major" => Severity::Major,
        _ => Severity::Minor,
    }
}


pub fn cause_kind_label(kind: CauseKind) -> &'static str {
    match kind {
        CauseKind::CpuHigh => "CPU 占用高",
        CauseKind::CpuSpike => "CPU 突增",
        CauseKind::MemLow => "内存不足",
        CauseKind::DiskBusy => "磁盘繁忙",
        CauseKind::DiskSpike => "磁盘突增",
        CauseKind::GpuHigh => "GPU 占用高",
        CauseKind::ThermalThrottle => "温度降频",
        CauseKind::DpcInterrupt => "DPC 风暴",
        CauseKind::InterruptStorm => "中断风暴",
        CauseKind::ContextSwitchStorm => "上下文切换风暴",
        CauseKind::NetSpike => "网络突增",
        CauseKind::UiFrozen => "界面冻结",
        CauseKind::SystemFreeze => "系统冻结",
        CauseKind::ProcessHandleLeak => "句柄泄漏",
        CauseKind::HandleHigh => "句柄数偏高",
        CauseKind::GdiObjectLeak => "GDI 对象泄漏",
        CauseKind::DriverTimeout => "驱动超时",
        CauseKind::ServiceCrash => "服务崩溃",
        CauseKind::DiskIoError => "磁盘 I/O 错误",
        CauseKind::HardwareError => "硬件错误",
    }
}


pub fn cause_kind_from_key(key: &str) -> Option<CauseKind> {
    match key {
        "CpuHigh" => Some(CauseKind::CpuHigh),
        "CpuSpike" => Some(CauseKind::CpuSpike),
        "MemLow" => Some(CauseKind::MemLow),
        "DiskBusy" => Some(CauseKind::DiskBusy),
        "DiskSpike" => Some(CauseKind::DiskSpike),
        "GpuHigh" => Some(CauseKind::GpuHigh),
        "ThermalThrottle" => Some(CauseKind::ThermalThrottle),
        "DpcInterrupt" => Some(CauseKind::DpcInterrupt),
        "InterruptStorm" => Some(CauseKind::InterruptStorm),
        "ContextSwitchStorm" => Some(CauseKind::ContextSwitchStorm),
        "NetSpike" => Some(CauseKind::NetSpike),
        "UiFrozen" => Some(CauseKind::UiFrozen),
        "SystemFreeze" => Some(CauseKind::SystemFreeze),
        "ProcessHandleLeak" => Some(CauseKind::ProcessHandleLeak),
        "HandleHigh" => Some(CauseKind::HandleHigh),
        "GdiObjectLeak" => Some(CauseKind::GdiObjectLeak),
        "DriverTimeout" => Some(CauseKind::DriverTimeout),
        "ServiceCrash" => Some(CauseKind::ServiceCrash),
        "DiskIoError" => Some(CauseKind::DiskIoError),
        "HardwareError" => Some(CauseKind::HardwareError),
        _ => None,
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventSortColumn {
    Time,
    Duration,
    Severity,
    Causes,
    Culprits,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSort {
    pub column: EventSortColumn,

    pub asc: bool,
}

impl Default for EventSort {

    fn default() -> Self {
        EventSort {
            column: EventSortColumn::Time,
            asc: true,
        }
    }
}


pub fn parse_event_sort_column(name: &str) -> EventSortColumn {
    match name {
        "duration" => EventSortColumn::Duration,
        "severity" => EventSortColumn::Severity,
        "causes" => EventSortColumn::Causes,
        "culprits" => EventSortColumn::Culprits,
        _ => EventSortColumn::Time,
    }
}


pub fn load_events_sorted(
    conn: &Connection,
    range: &TimeRange,
    sort: &EventSort,
) -> anyhow::Result<Vec<EventRow>> {
    let (start, end) = range.bounds_checked()?;
    let columns=event_columns(conn);
    let has_causes = columns.contains("causes");
    let has_culprits = columns.contains("culprits");
    // C2: 旧库无 since_boot_secs / build_induced / primary_cause 列时按默认值读取
    let has_since_boot = columns.contains("since_boot_secs");
    let has_build = columns.contains("build_induced");
    let has_primary = columns.contains("primary_cause");

    let causes_sql = if has_causes {
        "COALESCE(causes, '[]')"
    } else {
        "'[]'"
    };
    let culprits_sql = if has_culprits {
        "COALESCE(culprits, '[]')"
    } else {
        "'[]'"
    };
    let since_boot_sql = if has_since_boot { "since_boot_secs" } else { "NULL" };
    let build_sql = if has_build { "COALESCE(build_induced, 0)" } else { "0" };
    let primary_sql = if has_primary { "primary_cause" } else { "NULL" };
    let sql = format!(
        "SELECT id, timestamp, duration_ms, severity, {causes_sql}, {culprits_sql}, {since_boot_sql}, {build_sql}, {primary_sql} \
         FROM stutter_events WHERE timestamp >= ?1 AND timestamp < ?2 ORDER BY timestamp"
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![start, end], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            u64::try_from(row.get::<_, i64>(2)?).unwrap_or(0),
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, Option<i64>>(6)?,
            row.get::<_, i64>(7)?,
            row.get::<_, Option<String>>(8)?,
        ))
    })?;

    let mut out = Vec::new();
    for r in rows {
        let (id, ts, dur, sev, causes_json, culprits_json, since_boot_raw, build_raw, primary_json) = r?;

        let time_local = DateTime::parse_from_rfc3339(&ts)
            .map(|d| d.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|_| ts.clone());

        let ts_secs = DateTime::parse_from_rfc3339(&ts)
            .map(|d| d.timestamp())
            .unwrap_or(0);
        let causes: Vec<String> = serde_json::from_str(&causes_json).unwrap_or_default();
        let causes_text = causes
            .iter()
            .map(|c| c.trim())
            .filter(|c| !c.is_empty())
            .collect::<Vec<_>>()
            .join("；");
        let build_induced =
            build_raw != 0 || causes.iter().any(|c| c.starts_with(BUILD_INDUCED_CAUSE_PREFIX));
        let is_legacy_noise = is_legacy_load_noise(&causes);
        let is_direct_freeze = has_direct_freeze(&causes);
        let stored_primary: Option<CauseKind> = match primary_json {
            Some(s) if s != "null" => serde_json::from_str(&s).unwrap_or(None),
            _ => None,
        };
        let primary_kind = resolve_primary_cause(stored_primary, &causes);
        let primary_label = primary_kind
            .map(cause_kind_label)
            .unwrap_or("系统卡顿")
            .to_string();
        let category = stutter_category(primary_kind);
        let summary_text = format_cause_summary(&causes, primary_kind);
        let (culprit_names, culprits_text) = parse_culprits(&culprits_json);
        out.push(EventRow {
            id,
            time_local,
            ts_secs,
            duration_ms: dur,
            severity_cn: severity_cn(&sev),
            causes_text,
            culprits_text,
            culprit_names,
            since_boot_secs: since_boot_raw.and_then(|v| u64::try_from(v).ok()),
            is_legacy_noise,
            is_direct_freeze,
            build_induced,
            primary_kind,
            primary_label,
            category,
            summary_text,
        });
    }


    let sev_rank = |e: &EventRow| -> u8 {
        match e.severity_cn.as_str() {
            "危急" => 3,
            "严重" => 2,
            "轻微" => 1,
            _ => 0,
        }
    };
    out.sort_by(|a, b| {
        let ord = match sort.column {
            EventSortColumn::Time => a.time_local.cmp(&b.time_local),
            EventSortColumn::Duration => a.duration_ms.cmp(&b.duration_ms),
            EventSortColumn::Severity => sev_rank(a).cmp(&sev_rank(b)),
            EventSortColumn::Causes => a.causes_text.cmp(&b.causes_text),
            EventSortColumn::Culprits => a.culprits_text.cmp(&b.culprits_text),
        };
        if sort.asc {
            ord
        } else {
            ord.reverse()
        }
    });
    Ok(out)
}

// C29, C30: 卡顿分析界面专用查询——按时间倒序返回区间内真实卡顿（剔除构建自伤与旧版纯 CPU 波动）
pub fn load_real_stutter_events(
    conn: &Connection,
    range: &TimeRange,
) -> anyhow::Result<Vec<EventRow>> {
    let mut rows = load_events_sorted(
        conn,
        range,
        &EventSort {
            column: EventSortColumn::Time,
            asc: false,
        },
    )?;
    rows.retain(EventRow::is_real_stutter);
    Ok(rows)
}

// C2, C29: 按主键精准读取单条完整卡顿事件，避免点选列表时整段重扫 stutter_events
pub fn load_event_by_id(conn: &Connection, event_id: i64) -> anyhow::Result<Option<StutterEvent>> {
    let cols = stutter_event_select_columns(&event_columns(conn));
    let sql = format!("SELECT {cols} FROM stutter_events WHERE id = ?1");
    let mut stmt = conn.prepare(&sql)?;
    Ok(stmt.query_row(params![event_id], decode_stutter_event_row).optional()?)
}

// C29, C30: 导出区间内真实卡顿事件 CSV（与新界面统计口径完全一致）
pub fn export_real_events_csv(
    conn: &Connection,
    range: &TimeRange,
    path: &Path,
) -> anyhow::Result<usize> {
    export_real_events_csv_with_redaction(conn, range, path, false)
}

/// 导出脱敏：打码文本中的 Windows 路径与「无响应 …（窗口标题）」里的窗口标题
pub fn redact_export_text(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        // 「无响应」后的括号内是窗口标题，保留原因只打码标题
        if chars[i] == '无' && i + 2 < chars.len() && chars[i + 1] == '响' && chars[i + 2] == '应' {
            out.push('无');
            out.push('响');
            out.push('应');
            i += 3;
            while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t' || chars[i].is_ascii_digit() || chars[i] == '.' || chars[i] == 's') {
                out.push(chars[i]);
                i += 1;
            }
            if i < chars.len() && (chars[i] == '（' || chars[i] == '(') {
                let close = if chars[i] == '（' { '）' } else { ')' };
                out.push(chars[i]);
                out.push_str("窗口标题已脱敏");
                out.push(close);
                i += 1;
                while i < chars.len() && chars[i] != close {
                    i += 1;
                }
                if i < chars.len() {
                    i += 1;
                }
            }
            continue;
        }
        // Windows 盘符路径或 UNC 路径整体打码
        let is_drive = i + 2 < chars.len()
            && chars[i].is_ascii_alphabetic()
            && chars[i + 1] == ':'
            && (chars[i + 2] == '\\' || chars[i + 2] == '/');
        let is_unc = chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1] == '\\';
        if is_drive || is_unc {
            out.push_str("[路径已脱敏]");
            i += if is_drive { 3 } else { 2 };
            while i < chars.len() {
                let c = chars[i];
                if matches!(c, ',' | ';' | '，' | '；' | '、' | '"' | '\n' | '\r' | '\t' | '）' | ')' | '（' | '(') {
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

pub fn export_real_events_csv_with_redaction(
    conn: &Connection,
    range: &TimeRange,
    path: &Path,
    redact: bool,
) -> anyhow::Result<usize> {
    let rows = load_real_stutter_events(conn, range)?;
    let mut wtr = csv::Writer::from_path(path)?;
    wtr.write_record([
        "时间",
        "持续毫秒",
        "严重程度",
        "卡顿类型",
        "简要说明",
        "触发信号",
        "关联进程",
    ])?;
    let clean = |s: &str| -> String {
        if redact { redact_export_text(s) } else { s.to_string() }
    };
    for r in &rows {
        wtr.write_record([
            clean(&r.time_local),
            r.duration_ms.to_string(),
            clean(&r.severity_cn),
            clean(&r.primary_label),
            clean(&r.summary_text),
            clean(&r.causes_text),
            clean(&r.culprits_text),
        ])?;
    }
    wtr.flush()?;
    Ok(rows.len())
}


#[cfg(test)]
mod cause_classification_tests {
    use super::*;
    use crate::{Sample, Severity, StutterEvent};
    use chrono::TimeZone;

    // C2: 直接用内存库建与落库同结构的 stutter_events 表，统计口径测试不依赖真实数据库文件
    fn in_memory_conn() -> Connection {
        Connection::open_in_memory().unwrap()
    }

    fn event_at(sec: u32, causes: &[&str]) -> StutterEvent {
        StutterEvent {
            timestamp: Utc.with_ymd_and_hms(2026, 12, 14, 4, 0, sec).unwrap(),
            duration_ms: 1500,
            severity: Severity::Major,
            causes: causes.iter().map(|c| c.to_string()).collect(),
            snapshot: Sample::default(),
            ..Default::default()
        }
    }

    fn insert_event(conn: &Connection, event: &StutterEvent) {
        conn.execute(
            "INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                event.timestamp.to_rfc3339(),
                event.duration_ms as i64,
                event.severity.to_string(),
                serde_json::to_string(&event.causes).unwrap(),
                serde_json::to_string(&event.snapshot).unwrap(),
            ],
        )
        .unwrap();
    }

    // C2: 检测器产出的原因文案需归到已有 CauseKind 标签，Agent 读到原因分类不再大多是「其他」
    #[test]
    fn c2_classify_cause_maps_detector_causes_to_cause_kind_labels() {
        assert_eq!(classify_cause("Disk busy 100.0% (IO 32.0ms)"), "磁盘繁忙");
        assert_eq!(classify_cause("DPC time 12.5% > 5%"), "DPC 风暴");
        assert_eq!(classify_cause("CPU spike 55.0% > 30%"), "CPU 突增");
        assert_eq!(classify_cause(&format!("{BUILD_INDUCED_CAUSE_PREFIX}：编译进程")), "构建自伤");
        assert_eq!(classify_cause("完全未知的触发原因"), "其他");
        assert_eq!(classify_cause("Disk write 10MB/s > 5MB/s"), "磁盘突增");
        assert_eq!(classify_cause("Interrupt time 9.0% > 3%"), "中断风暴");
        assert_eq!(classify_cause("Context switches 50000/s > 30000/s"), "上下文切换风暴");
        assert_eq!(classify_cause("Thermal throttle: CPU 96°C"), "温度降频");
        assert_eq!(classify_cause("UI frozen (前台窗口无响应 2000ms)"), "界面冻结");
        assert_eq!(classify_cause("CPU usage 95.0% > 85%"), "CPU 占用高");
    }

    // C2: 原因分类按事件去重计数，percent 的分母是区间内 causes 非空的事件数，count/percent 与事件数口径一致
    #[test]
    fn c2_load_cause_types_dedups_per_event_and_uses_events_with_causes_as_denominator() {
        let conn = in_memory_conn();
        conn.execute_batch(
            "CREATE TABLE stutter_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                severity TEXT NOT NULL,
                causes TEXT NOT NULL,
                snapshot TEXT NOT NULL
             );",
        )
        .unwrap();
        // C2: 事件1 两条原因同归「磁盘繁忙」只计一次
        insert_event(&conn, &event_at(0, &["Disk busy 100.0% (IO 32.0ms)", "Disk busy 97.0% (IO 20.0ms)"]));
        // C2: 事件2 磁盘繁忙 + CPU 突增
        insert_event(&conn, &event_at(1, &["Disk busy 96.0% (IO 18.0ms)", "CPU spike 55.0% > 30%"]));
        // C2: 事件3 构建自伤 + 未识别原因
        insert_event(&conn, &event_at(2, &[&format!("{BUILD_INDUCED_CAUSE_PREFIX}：rustc"), "奇怪的新原因"]));
        // C2: 事件4 causes 为空，不计入分母
        insert_event(&conn, &event_at(3, &[]));
        // C2: 区间外事件不参与统计
        let mut outside = event_at(0, &[]);
        outside.causes = vec!["DPC time 20.0% > 5%".to_string()];
        outside.timestamp = Utc.with_ymd_and_hms(2026, 12, 15, 4, 0, 0).unwrap();
        insert_event(&conn, &outside);

        let range = TimeRange::Custom(
            "2026-12-14T00:00:00+00:00".into(),
            "2026-12-14T23:59:59+00:00".into(),
        );
        let types = load_cause_types(&conn, &range).unwrap();
        let get = |name: &str| types.iter().find(|t| t.cause_type == name).cloned();

        // C2: 磁盘繁忙在事件1、2 各计一次，构建自伤不进入分母
        let disk = get("磁盘繁忙").expect("应归为磁盘繁忙");
        assert_eq!(disk.count, 2);
        assert!((disk.percent - 100.0).abs() < 0.01, "percent={}", disk.percent);

        let spike = get("CPU 突增").unwrap();
        assert_eq!(spike.count, 1);
        assert!((spike.percent - 50.0).abs() < 0.01, "percent={}", spike.percent);
        assert!(get("构建自伤").is_none() && get("其他").is_none());
        assert!(get("DPC 风暴").is_none(), "区间外事件不应计入");

        // C2: count 降序排序
        assert_eq!(types[0].cause_type, "磁盘繁忙");
        assert!(types.windows(2).all(|w| w[0].count >= w[1].count));
        // C2: 事件2 的两条原因归两类各计一次，事件1 去重后只计一次，类别 count 之和 = 2 + 1
        assert_eq!(types.iter().map(|t| t.count).sum::<u32>(), 3);

        // C2: 只有空 causes 的区间返回空列表，不做除零
        let empty_range = TimeRange::Custom(
            "2026-12-14T04:00:03+00:00".into(),
            "2026-12-14T04:00:03+00:00".into(),
        );
        assert!(load_cause_types(&conn, &empty_range).unwrap().is_empty());
    }

    #[test]
    fn redact_export_text_masks_titles_and_paths() {
        let raw = "UI frozen: chrome.exe 无响应 2.1s（登录银行 - 个人隐私）";
        let masked = redact_export_text(raw);
        assert!(masked.contains("chrome.exe 无响应 2.1s"));
        assert!(masked.contains("窗口标题已脱敏"));
        assert!(!masked.contains("银行"));
        let with_path = "进程 C:\\Users\\alice\\Desktop\\secret.docx；来源 \\\\server\\share\\a.txt";
        let masked_path = redact_export_text(with_path);
        assert!(!masked_path.contains("alice") && !masked_path.contains("secret.docx"));
        assert_eq!(masked_path.matches("[路径已脱敏]").count(), 2);
    }
}


#[cfg(test)]
mod event_peaks_reader_tests {
    use super::*;
    use crate::EventPeaks;

    // C2: 事件表按落库结构带 peaks 列（与 logger.rs 迁移后的正式结构一致）
    fn create_event_table(conn: &Connection, with_peaks: bool) {
        let peaks_col = if with_peaks { ", peaks TEXT" } else { "" };
        conn.execute_batch(&format!(
            "CREATE TABLE stutter_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                severity TEXT NOT NULL,
                causes TEXT NOT NULL,
                snapshot TEXT NOT NULL,
                culprits TEXT,
                cause_kinds TEXT,
                primary_cause TEXT,
                cause_first_touch TEXT,
                onset_ts INTEGER NOT NULL DEFAULT 0,
                build_induced INTEGER NOT NULL DEFAULT 0{peaks_col}
             );"
        ))
        .unwrap();
    }

    fn insert(conn: &Connection, id: i64, ts: &str, peaks: Option<&str>) {
        let sql = if peaks.is_some() {
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot, peaks) VALUES (?1, ?2, 1200, 'major', '[\"Disk busy 100.0%\"]', '{}', ?3)"
        } else {
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot) VALUES (?1, ?2, 1200, 'major', '[\"Disk busy 100.0%\"]', '{}')"
        };
        match peaks {
            Some(p) => conn.execute(sql, params![id, ts, p]).unwrap(),
            None => conn.execute(sql, params![id, ts]).unwrap(),
        };
    }

    fn range() -> TimeRange {
        TimeRange::Custom(
            "2026-12-14T00:00:00+00:00".into(),
            "2026-12-14T23:59:59+00:00".into(),
        )
    }

    // C2: Agent 通过 load_full_events 读取事件时必须拿到窗口内峰值，而不是把 peaks 丢成 None
    #[test]
    fn c2_load_full_events_reads_peaks_json() {
        let conn = Connection::open_in_memory().unwrap();
        create_event_table(&conn, true);
        let peaks = EventPeaks {
            max_cpu_percent: 88.5,
            min_mem_available_mb: 1024,
            max_dpc_percent: 21.0,
            max_gpu_usage_percent: Some(7.0),
            sample_count: 9,
            ..Default::default()
        };
        let json = serde_json::to_string(&peaks).unwrap();
        insert(&conn, 1, "2026-12-14T05:00:00+00:00", Some(&json));
        // C2: 空字符串或坏 JSON 的峰值列按无峰值处理，不丢事件
        insert(&conn, 2, "2026-12-14T06:00:00+00:00", Some(""));
        insert(&conn, 3, "2026-12-14T07:00:00+00:00", Some("not-json"));

        let events = load_full_events(&conn, &range()).unwrap();
        assert_eq!(events.len(), 3);
        let got = events[0].peaks.as_ref().expect("事件1应有峰值");
        assert_eq!(got.max_cpu_percent, 88.5);
        assert_eq!(got.min_mem_available_mb, 1024);
        assert_eq!(got.max_dpc_percent, 21.0);
        assert_eq!(got.max_gpu_usage_percent, Some(7.0));
        assert_eq!(got.sample_count, 9);
        assert!(events[1].peaks.is_none());
        assert!(events[2].peaks.is_none());
    }

    // C2: 旧库 stutter_events 没有 peaks 列时读取不能报错，事件照常返回且 peaks 为 None
    #[test]
    fn c2_load_full_events_without_peaks_column_stays_readable() {
        let conn = Connection::open_in_memory().unwrap();
        create_event_table(&conn, false);
        insert(&conn, 1, "2026-12-14T05:00:00+00:00", None);
        // C2: 旧库 peaks 为 SQL NULL 的行同样按无峰值
        let events = load_full_events(&conn, &range()).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, 1);
        assert!(events[0].peaks.is_none());
        assert_eq!(events[0].causes, vec!["Disk busy 100.0%".to_string()]);
    }
}


#[cfg(test)]
mod since_boot_reader_tests {
    use super::*;
    use crate::ProcessBrief;

    // C2: 事件表按落库结构带 since_boot_secs 列，可选带 peaks 列以覆盖列索引
    fn open_db(with_peaks: bool, with_since_boot: bool) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        let peaks_col = if with_peaks { ", peaks TEXT" } else { "" };
        let boot_col = if with_since_boot { ", since_boot_secs INTEGER" } else { "" };
        conn.execute_batch(&format!(
            "CREATE TABLE stutter_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                severity TEXT NOT NULL,
                causes TEXT NOT NULL,
                snapshot TEXT NOT NULL,
                culprits TEXT,
                cause_kinds TEXT,
                primary_cause TEXT,
                cause_first_touch TEXT,
                onset_ts INTEGER NOT NULL DEFAULT 0,
                build_induced INTEGER NOT NULL DEFAULT 0{peaks_col}{boot_col}
             );"
        ))
        .unwrap();
        conn
    }

    fn range() -> TimeRange {
        TimeRange::Custom(
            "2026-12-14T00:00:00+00:00".into(),
            "2026-12-14T23:59:59+00:00".into(),
        )
    }

    // C2: Agent 通过 load_full_events 读到事件距开机秒数；NULL 视为未记录 None，peaks 不被列顺序破坏
    #[test]
    fn c2_load_full_events_reads_since_boot_secs_and_keeps_peaks() {
        let conn = open_db(true, true);
        let peaks = serde_json::to_string(&serde_json::json!({"max_cpu_percent": 84.0, "sample_count": 3})).unwrap();
        conn.execute(
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot, peaks, since_boot_secs)
             VALUES (1, '2026-12-14T03:10:00+00:00', 1500, 'major', '[\"CPU spike 60%\"]', '{}', ?1, 87)",
            params![peaks],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot, peaks, since_boot_secs)
             VALUES (2, '2026-12-14T04:10:00+00:00', 1500, 'major', '[]', '{}', NULL, NULL)",
            [],
        )
        .unwrap();

        let events = load_full_events(&conn, &range()).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].since_boot_secs, Some(87));
        assert!(events[0].in_boot_storm());
        assert_eq!(events[0].peaks.as_ref().map(|p| p.max_cpu_percent), Some(84.0));
        assert_eq!(events[0].peaks.as_ref().map(|p| p.sample_count), Some(3));
        assert_eq!(events[1].since_boot_secs, None);
        assert!(!events[1].in_boot_storm());
        assert!(events[1].peaks.is_none());

        let rows = load_events_sorted(&conn, &range(), &EventSort::default()).unwrap();
        assert_eq!(rows[0].since_boot_secs, Some(87));
        assert_eq!(rows[1].since_boot_secs, None);
    }

    // C2: 旧库没有 since_boot_secs 列（也未迁移 peaks）时读取不报错，事件照常返回且字段为 None
    #[test]
    fn c2_load_full_events_without_since_boot_column_stays_readable() {
        let conn = open_db(false, false);
        conn.execute(
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot)
             VALUES (1, '2026-12-14T03:10:00+00:00', 1500, 'major', '[\"CPU spike 60%\"]', '{}')",
            [],
        )
        .unwrap();
        let events = load_full_events(&conn, &range()).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, 1);
        assert_eq!(events[0].since_boot_secs, None);
        assert!(!events[0].in_boot_storm());
        assert!(events[0].peaks.is_none());
        let rows = load_events_sorted(&conn, &range(), &EventSort::default()).unwrap();
        assert_eq!(rows[0].since_boot_secs, None);
    }

    // C2: 旧库有 since_boot_secs 列但值为 NULL，与新列 NULL 同按未记录处理
    #[test]
    fn c2_load_full_events_null_since_boot_is_none() {
        let conn = open_db(true, true);
        conn.execute(
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot, since_boot_secs)
             VALUES (1, '2026-12-14T03:10:00+00:00', 1500, 'major', '[]', '{}', NULL)",
            [],
        )
        .unwrap();
        let events = load_full_events(&conn, &range()).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].since_boot_secs, None);
        assert!(!events[0].in_boot_storm());
    }

    // C2: 元凶排名 count 与总时长都相同时按名称升序，KPI 榜首不随 HashMap 遍历顺序变化
    #[test]
    fn c2_load_culprits_ties_break_by_name_ascending() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE stutter_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                severity TEXT NOT NULL,
                causes TEXT NOT NULL,
                snapshot TEXT NOT NULL,
                culprits TEXT
             );",
        )
        .unwrap();
        let brief = |name: &str| ProcessBrief { name: name.to_string(), ..Default::default() };
        for (i, ends) in [("ChatGPT", "Memory Compression"), ("Memory Compression", "ChatGPT")].iter().enumerate() {
            let culprits = serde_json::to_string(&vec![brief(ends.0), brief(ends.1)]).unwrap();
            conn.execute(
                "INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot, culprits) VALUES (?1, 1400, 'major', '[\"UI frozen: app\"]', '{}', ?2)",
                params![format!("2026-12-14T0{}:00:00+00:00", i + 5), culprits],
            )
            .unwrap();
        }
        let rows = load_culprits(&conn, &range(), 10).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.count == 2 && r.total_duration_ms == 2800));
        assert_eq!(rows[0].name, "ChatGPT");
        assert_eq!(rows[1].name, "Memory Compression");

        // C2: 时长不等时仍先比总时长，count/duration 相同才按名称
        conn.execute(
            "INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot, culprits) VALUES ('2026-12-14T09:00:00+00:00', 1400, 'major', '[\"UI frozen: app\"]', '{}', ?1)",
            params![serde_json::to_string(&vec![brief("Zeta")]).unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot, culprits) VALUES ('2026-12-14T10:00:00+00:00', 1400, 'major', '[\"UI frozen: app\"]', '{}', ?1)",
            params![serde_json::to_string(&vec![brief("Alpha")]).unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot, culprits) VALUES ('2026-12-14T11:00:00+00:00', 9000, 'major', '[\"UI frozen: app\"]', '{}', ?1)",
            params![serde_json::to_string(&vec![brief("Zeta")]).unwrap()],
        )
        .unwrap();
        let rows = load_culprits(&conn, &range(), 10).unwrap();
        // C2: Zeta 与 ChatGPT/Memory Compression 均 count=2，但 Zeta 总时长 10400ms 更大排前；同为 2800ms 的仍按名称升序
        assert_eq!(rows[0].name, "Zeta");
        assert_eq!(rows[0].total_duration_ms, 10400);
        assert_eq!(rows[1].name, "ChatGPT");
        assert_eq!(rows[2].name, "Memory Compression");
        assert_eq!(rows[3].name, "Alpha");
    }

    // C29, C30: 区分旧版纯 CPU 波动误报与真实冻结事件，并为各类真实卡顿生成定向排查建议
    #[test]
    fn c29_c30_legacy_noise_detection_and_real_freeze_advice() {
        assert!(is_legacy_load_noise(&["CPU spike: 17.5% → 46.8%".into()]));
        assert!(is_legacy_load_noise(&[
            "CPU spike: 22.0% → 58.0%".into(),
            format!("{BUILD_INDUCED_CAUSE_PREFIX}：编译/链接进程 rustc.exe"),
        ]));
        assert!(!is_legacy_load_noise(&[
            "CPU spike: 23.9% → 60.1%".into(),
            "Disk busy 100.0% (IO 42.9ms)".into(),
        ]));
        assert!(!is_legacy_load_noise(&["UI frozen: chrome.exe 无响应 2100ms".into()]));
        assert!(!is_legacy_load_noise(&["System freeze: 桌面冻结 1800ms".into()]));

        assert!(has_direct_freeze(&["UI frozen: chrome.exe 无响应 2100ms".into()]));
        assert!(has_direct_freeze(&["System freeze: 桌面冻结 1800ms".into()]));
        assert!(has_direct_freeze(&["显卡驱动 TDR 超时 (Display 4101)".into()]));
        assert!(!has_direct_freeze(&["CPU spike: 17.5% → 46.8%".into()]));

        let ui_ev = StutterEvent {
            primary_cause: Some(CauseKind::UiFrozen),
            culprits: vec![ProcessBrief { name: "Code.exe".into(), ..Default::default() }],
            ..Default::default()
        };
        let ui_advice = cause_troubleshooting_advice(&ui_ev);
        assert!(ui_advice.contains("Code.exe") && ui_advice.contains("消息循环无响应"));

        let sys_ev = StutterEvent {
            primary_cause: Some(CauseKind::SystemFreeze),
            ..Default::default()
        };
        assert!(cause_troubleshooting_advice(&sys_ev).contains("桌面消息泵"));

        let tdr_ev = StutterEvent {
            primary_cause: Some(CauseKind::DriverTimeout),
            ..Default::default()
        };
        assert!(cause_troubleshooting_advice(&tdr_ev).contains("TDR"));

        let legacy_ev = StutterEvent {
            primary_cause: Some(CauseKind::CpuSpike),
            ..Default::default()
        };
        assert!(cause_troubleshooting_advice(&legacy_ev).contains("旧版"));
    }

    // C2, C29, C30: 真实卡顿查询统一剔除旧版 CPU 波动与构建自伤，按时间倒序返回，并正确生成主因分类与中文摘要
    #[test]
    fn c29_c30_load_real_stutter_events_filters_noise_and_builds_summary() {
        let conn = open_db(true, true);
        conn.execute(
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot, primary_cause, build_induced)
             VALUES (1, '2026-12-14T03:00:00+00:00', 1200, 'minor', '[\"CPU spike: 18.0% → 52.0%\"]', '{}', '\"CpuSpike\"', 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot, primary_cause, build_induced)
             VALUES (2, '2026-12-14T03:05:00+00:00', 2200, 'major', '[\"Disk busy 100.0% (IO 30.0ms)\"]', '{}', '\"DiskBusy\"', 1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot, primary_cause, build_induced)
             VALUES (3, '2026-12-14T03:10:00+00:00', 3100, 'major', '[\"CPU spike: 20% → 60%\", \"Disk busy 100.0% (IO 42.9ms)\"]', '{}', '\"CpuSpike\"', 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot, primary_cause, build_induced)
             VALUES (4, '2026-12-14T03:20:00+00:00', 2400, 'critical', '[\"UI frozen: Code.exe 无响应 2400ms\"]', '{}', '\"UiFrozen\"', 0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stutter_events (id, timestamp, duration_ms, severity, causes, snapshot, primary_cause, build_induced)
             VALUES (5, '2026-12-14T03:25:00+00:00', 1100, 'minor', '[]', '{}', NULL, 0)",
            [],
        )
        .unwrap();

        let kpi=load_kpi(&conn,&range()).unwrap();
        assert_eq!((kpi.event_count,kpi.worst_duration_ms),(2,3100));
        assert_eq!(load_trend(&conn,&range(),TrendBucket::Hour).unwrap().iter().map(|p|p.count).sum::<u32>(),2);
        let rows = load_real_stutter_events(&conn, &range()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].id, 4);
        assert_eq!(rows[0].primary_kind, Some(CauseKind::UiFrozen));
        assert_eq!(rows[0].primary_label, "界面冻结");
        assert_eq!(rows[0].category, 1);
        assert_eq!(rows[0].summary_text, "Code.exe 无响应 2400ms");

        assert_eq!(rows[1].id, 3);
        assert_eq!(rows[1].primary_kind, Some(CauseKind::DiskBusy));
        assert_eq!(rows[1].primary_label, "磁盘繁忙");
        assert_eq!(rows[1].category, 3);
        assert_eq!(rows[1].summary_text, "磁盘队列繁忙 100.0%（IO 42.9ms）");

        assert!(!is_real_stutter_event(false, &[], None));
        assert!(!is_real_stutter_event(false, &["CPU spike: 20% → 60%".into()], Some(CauseKind::CpuSpike)));
        assert!(is_real_stutter_event(
            false,
            &["CPU spike: 20% → 60%".into(), "Disk busy 100.0% (IO 42.9ms)".into()],
            Some(CauseKind::CpuSpike),
        ));

        // C29, C30: 混合事件（旧版 primary_cause=CpuSpike + 真实磁盘阻塞）的排查建议必须与显示主因一致
        let mixed = load_event_by_id(&conn, 3).unwrap().expect("应读到 id=3");
        assert!(cause_troubleshooting_advice(&mixed).contains("磁盘队列"));

        // C2: 按主键精准读取单条完整事件
        let single = load_event_by_id(&conn, 4).unwrap().expect("应读到 id=4");
        assert_eq!(single.id, 4);
        assert_eq!(single.primary_cause, Some(CauseKind::UiFrozen));
        assert!(load_event_by_id(&conn, 999).unwrap().is_none());

        // C2, C30: 自定义时间范围同时支持本地时间字符串与 RFC3339
        let local_start = parse_custom_time_bound("2026-12-14 08:00:00", false).unwrap();
        let expected_start = chrono::NaiveDate::from_ymd_opt(2026, 12, 14)
            .unwrap()
            .and_hms_opt(8, 0, 0)
            .unwrap()
            .and_local_timezone(Local)
            .earliest()
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(local_start, expected_start);
        assert!(parse_custom_time_bound("2026-12-14", true).is_some());
        assert!(parse_custom_time_bound("not-a-date", false).is_none());
    }
}

#[test]
fn c2_c29_ranges_and_snapshot_index() {
    let (lo, hi) = resolve_time_bounds(Some("2026-12-14"), Some("2026-12-14")).unwrap();
    assert_eq!(
        hi,
        parse_time_bound_exclusive("2026-12-15", false)
            .unwrap()
            .to_rfc3339()
    );
    assert_eq!(
        hi,
        parse_time_bound_exclusive("2026-12-14 23:59", true)
            .unwrap()
            .to_rfc3339()
    );
    assert_eq!(
        hi,
        parse_time_bound_exclusive("2026-12-14 23:59:59", true)
            .unwrap()
            .to_rfc3339()
    );
    assert!(
        TimeRange::Custom("bad".into(), hi.clone())
            .bounds_checked()
            .is_err()
    );
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE samples(timestamp TEXT,cpu_usage REAL,mem_usage_percent REAL,disk_read_bps REAL,disk_write_bps REAL,gpu_usage REAL);
        CREATE INDEX idx_samples_ts ON samples(timestamp);
        CREATE TABLE stutter_events(id INTEGER PRIMARY KEY,timestamp TEXT,duration_ms INTEGER,severity TEXT,causes TEXT,build_induced INTEGER);").unwrap();
    let plan: String = conn
        .query_row(
            &format!("EXPLAIN QUERY PLAN {SNAPSHOT_SQL}"),
            params![lo, hi, 0],
            |r| r.get(3),
        )
        .unwrap();
    assert!(
        plan.contains("SEARCH samples USING INDEX idx_samples_ts"),
        "{plan}"
    );
    let last = DateTime::parse_from_rfc3339(&hi).unwrap() - ChronoDuration::nanoseconds(1);
    for ts in [lo, last.to_rfc3339(), hi] {
        conn.execute("INSERT INTO stutter_events(timestamp,duration_ms,severity,causes) VALUES(?1,-5,'major','[\"UI frozen: app\"]')",[ts]).unwrap();
    }
    let range = TimeRange::Custom("2026-12-14".into(), "2026-12-14".into());
    let kpi = load_kpi(&conn, &range).unwrap();
    assert_eq!((kpi.event_count, kpi.worst_duration_ms), (2, 0));
    assert_eq!(load_real_stutter_events(&conn, &range).unwrap().len(), 2);
}

// C2: 资源曲线宽区间分支同样遵守半开区间，恰好落在结束边界上的采样不得计入
#[test]
fn c2_load_wide_sample_points_excludes_exclusive_end() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE samples(timestamp TEXT, cpu_usage REAL, mem_usage_percent REAL,
            disk_read_bps REAL, disk_write_bps REAL, gpu_usage REAL);",
    )
    .unwrap();
    conn.execute(
        "INSERT INTO samples VALUES('1970-01-01T00:00:09', 50.0, 1.0, 0.0, 0.0, NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO samples VALUES('1970-01-01T00:00:10', 99.0, 1.0, 0.0, 0.0, NULL)",
        [],
    )
    .unwrap();
    let points = load_wide_sample_points(
        &conn,
        "1970-01-01T00:00:00",
        "1970-01-01T00:00:10",
        0,
        100_000,
        0..1,
    )
    .unwrap();
    assert_eq!(points.len(), 1);
    assert!(
        (points[0].cpu_avg_pct - 50.0).abs() < 0.01,
        "{:?}",
        points[0]
    );
}
