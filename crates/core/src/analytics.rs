use std::collections::HashMap;
use std::path::Path;

use chrono::{DateTime, Duration as ChronoDuration, Local, Utc};
use crate::{
    CauseKind, DetectionConfig, ProcessBrief, ProcessModule, RootCauseReport, Sample, Severity,
    StackSample, StutterEvent, WindowsEventRecord, BUILD_INDUCED_CAUSE_PREFIX,
};
use rusqlite::{params, Connection, OpenFlags};


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeRange {
    Today,
    Last7,
    Last30,
    Custom(String, String),
}

impl TimeRange {


    pub fn bounds(&self) -> (String, String) {
        let now = Utc::now();
        let start = match self {
            TimeRange::Today => {


                crate::logger::local_today_bounds_utc().0
            }
            TimeRange::Last7 => now - ChronoDuration::days(7),
            TimeRange::Last30 => now - ChronoDuration::days(30),
            TimeRange::Custom(from, _) => {

                DateTime::parse_from_rfc3339(from)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| now.date_naive().and_hms_opt(0, 0, 0).unwrap().and_utc())
            }
        };
        let end = match self {
            TimeRange::Custom(_, to) => DateTime::parse_from_rfc3339(to)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or(now),
            _ => now,
        };
        (start.to_rfc3339(), end.to_rfc3339())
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
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    let _ = conn.execute_batch("PRAGMA journal_mode=WAL;");
    Ok(conn)
}


pub const ANALYSIS_ALGO_VERSION: &str = "rc5-rc14.v1";


pub fn open_report_writer(db_path: &Path) -> anyhow::Result<Connection> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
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
    let (start, end) = range.bounds();

    let bucket_expr = match bucket {
        TrendBucket::Hour => "strftime('%Y-%m-%d %H:00', datetime(timestamp, 'localtime'))",
        TrendBucket::QuarterHour => "strftime('%Y-%m-%d %H:', datetime(timestamp, 'localtime')) \
            || printf('%02d', (CAST(strftime('%M', datetime(timestamp, 'localtime')) AS INTEGER) / 15) * 15)",
        TrendBucket::Day => "strftime('%Y-%m-%d', datetime(timestamp, 'localtime'))",
    };
    let sql = format!(
        "SELECT {bucket_expr} AS bucket,
                COUNT(*)                                            AS cnt,
                COALESCE(SUM(duration_ms), 0)                       AS total_ms,
                SUM(CASE severity WHEN 'critical' THEN 1 ELSE 0 END) AS c_crit,
                SUM(CASE severity WHEN 'major'    THEN 1 ELSE 0 END) AS c_major,
                SUM(CASE severity WHEN 'minor'    THEN 1 ELSE 0 END) AS c_minor
         FROM stutter_events
         WHERE timestamp BETWEEN ?1 AND ?2
         GROUP BY bucket ORDER BY bucket"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![start, end], |row| {
        Ok(TrendPoint {
            bucket: row.get(0)?,
            count: row.get::<_, i64>(1)? as u32,
            total_duration_ms: row.get::<_, i64>(2)? as u64,
            critical_count: row.get::<_, i64>(3)? as u32,
            major_count: row.get::<_, i64>(4)? as u32,
            minor_count: row.get::<_, i64>(5)? as u32,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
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


fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
    conn.prepare(&format!("PRAGMA table_info({})", table))
        .and_then(|mut stmt| {
            let names: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(names.iter().any(|n| n == column))
        })
        .unwrap_or(false)
}


pub fn load_culprits(
    conn: &Connection,
    range: &TimeRange,
    limit: usize,
) -> anyhow::Result<Vec<CulpritSummary>> {
    if !has_column(conn, "stutter_events", "culprits") {
        return Ok(Vec::new());
    }
    let (start, end) = range.bounds();
    let mut stmt = conn.prepare(
        "SELECT culprits, duration_ms FROM stutter_events \
         WHERE timestamp BETWEEN ?1 AND ?2 AND culprits IS NOT NULL",
    )?;
    let rows = stmt.query_map(params![start, end], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
    })?;

    use std::collections::HashMap;

    let mut agg: HashMap<String, CulpritSummary> = HashMap::new();
    for r in rows {
        let (json, dur) = r?;
        let culprits: Vec<ProcessBrief> = serde_json::from_str(&json).unwrap_or_default();
        for c in culprits {
            let entry = agg.entry(c.name.clone()).or_insert_with(|| CulpritSummary {
                name: c.name.clone(),
                count: 0,
                total_duration_ms: 0,
                max_cpu_percent: 0.0,
                max_mem_mb: 0,
            });
            entry.count += 1;
            entry.total_duration_ms += dur;
            entry.max_cpu_percent = entry.max_cpu_percent.max(c.cpu_usage_percent);
            entry.max_mem_mb = entry.max_mem_mb.max(c.mem_used_mb);
        }
    }

    let mut out: Vec<CulpritSummary> = agg.into_values().collect();

    out.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then(b.total_duration_ms.cmp(&a.total_duration_ms))
    });
    out.truncate(limit);
    Ok(out)
}


pub fn classify_cause(cause: &str) -> &'static str {
    if cause.starts_with("CPU usage") {
        "CPU 过高"
    } else if cause.starts_with("CPU spike") {
        "CPU 突增"
    } else if cause.starts_with("Disk write") {
        "磁盘突增"
    } else if cause.starts_with("Network") {
        "网络突增"
    } else if cause.starts_with("Memory available") {
        "内存骤降"
    } else if cause.starts_with("Memory usage") {
        "内存过高"
    } else if cause.starts_with("Available memory") {
        "内存不足"
    } else if cause.starts_with("Commit charge") {
        "提交电荷"
    } else if cause.starts_with("Memory paging") {
        "内存分页"
    } else if cause.starts_with(BUILD_INDUCED_CAUSE_PREFIX) {

        "构建自伤"
    } else {
        "其他"
    }
}


pub fn load_cause_types(
    conn: &Connection,
    range: &TimeRange,
) -> anyhow::Result<Vec<CauseTypeCount>> {
    if !has_column(conn, "stutter_events", "causes") {
        return Ok(Vec::new());
    }
    let (start, end) = range.bounds();
    let mut stmt = conn.prepare(
        "SELECT causes FROM stutter_events \
         WHERE timestamp BETWEEN ?1 AND ?2 AND causes IS NOT NULL",
    )?;
    let rows = stmt.query_map(params![start, end], |row| row.get::<_, String>(0))?;

    use std::collections::HashMap;
    let mut tally: HashMap<&'static str, u32> = HashMap::new();
    for r in rows {
        let json = r?;
        let causes: Vec<String> = serde_json::from_str(&json).unwrap_or_default();
        for c in causes {
            *tally.entry(classify_cause(&c)).or_insert(0) += 1;
        }
    }

    let total: u32 = tally.values().sum();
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

    out.sort_by(|a, b| b.count.cmp(&a.count));
    Ok(out)
}


pub fn load_kpi(conn: &Connection, range: &TimeRange) -> anyhow::Result<KpiSummary> {
    let (start, end) = range.bounds();


    let not_build = if has_column(conn, "stutter_events", "build_induced") {
        " AND build_induced = 0"
    } else {
        ""
    };


    let event_count: u32 = conn
        .query_row(
            &format!(
                "SELECT COUNT(*) FROM stutter_events WHERE timestamp BETWEEN ?1 AND ?2{not_build}"
            ),
            params![start, end],
            |row| row.get::<_, i64>(0).map(|n| n as u32),
        )
        .unwrap_or(0);


    let worst_duration_ms: u64 = conn
        .query_row(
            &format!(
                "SELECT COALESCE(MAX(duration_ms), 0) FROM stutter_events \
                 WHERE timestamp BETWEEN ?1 AND ?2{not_build}"
            ),
            params![start, end],
            |row| row.get::<_, i64>(0).map(|n| n as u64),
        )
        .unwrap_or(0);


    let peak_period = {
        let trend = load_trend(conn, range, TrendBucket::Hour).unwrap_or_default();
        trend
            .iter()
            .max_by_key(|p| p.count)
            .and_then(|p| {

                p.bucket.split(' ').nth(1).map(|h| h.to_string())
            })
            .unwrap_or_else(|| "—".to_string())
    };


    let top_culprit = load_culprits(conn, range, 1)
        .ok()
        .and_then(|mut v| v.pop())
        .map(|c| c.name)
        .unwrap_or_else(|| "—".to_string());

    Ok(KpiSummary {
        event_count,
        worst_duration_ms,
        peak_period,
        top_culprit,
    })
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
                dpc_percent, interrupt_percent, context_switches_per_sec
         FROM samples
         WHERE timestamp BETWEEN ?1 AND ?2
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


pub fn load_event_snapshot(conn: &Connection, ts_secs: i64) -> Option<EventSnapshot> {
    let lo = ts_secs - 3;
    let hi = ts_secs + 3;

    let avg = conn
        .query_row(
            "SELECT AVG(cpu_usage), AVG(mem_usage_percent), AVG(disk_read_bps),
                    AVG(disk_write_bps), AVG(gpu_usage)
             FROM samples
             WHERE CAST(strftime('%s', timestamp) AS INTEGER) BETWEEN ?1 AND ?2",
            params![lo, hi],
            |row| {
                Ok((
                    row.get::<_, Option<f64>>(0)?,
                    row.get::<_, Option<f64>>(1)?,
                    row.get::<_, Option<f64>>(2)?,
                    row.get::<_, Option<f64>>(3)?,
                    row.get::<_, Option<f64>>(4)?,
                ))
            },
        )
        .ok();
    if let Some((Some(c), Some(m), Some(dr), Some(dw), gpu)) = avg {
        return Some(EventSnapshot {
            cpu_usage_percent: c as f32,
            mem_usage_percent: m as f32,
            disk_read_bps: dr,
            disk_write_bps: dw,
            gpu_usage_percent: gpu.map(|v| v as f32),
        });
    }

    let nearest = conn
        .query_row(
            "SELECT cpu_usage, mem_usage_percent, disk_read_bps, disk_write_bps, gpu_usage
             FROM samples
             ORDER BY ABS(CAST(strftime('%s', timestamp) AS INTEGER) - ?1) ASC
             LIMIT 1",
            params![ts_secs],
            |row| {
                Ok((
                    row.get::<_, f64>(0)?,
                    row.get::<_, f64>(1)?,
                    row.get::<_, f64>(2)?,
                    row.get::<_, f64>(3)?,
                    row.get::<_, Option<f64>>(4)?,
                ))
            },
        )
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
) -> anyhow::Result<ResourceData> {
    let base_dt = DateTime::parse_from_rfc3339(start)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let end_dt = DateTime::parse_from_rfc3339(end)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    let base_secs = base_dt.timestamp();
    let span_secs = (end_dt.timestamp() - base_secs).max(1);

    let num_buckets = (width_px as i64).clamp(200, 2000);
    let bucket_secs = ((span_secs + num_buckets - 1) / num_buckets).max(1);
    let n = ((span_secs + bucket_secs - 1) / bucket_secs) + 1;


    let mut stmt = conn.prepare(
        "SELECT ((CAST(strftime('%s', timestamp) AS INTEGER) - ?3) / ?4) AS bucket,
                AVG(cpu_usage)         AS cpu_avg,
                MIN(cpu_usage)         AS cpu_min,
                MAX(cpu_usage)         AS cpu_max,
                AVG(mem_usage_percent) AS mem_avg,
                MIN(mem_usage_percent) AS mem_min,
                MAX(mem_usage_percent) AS mem_max,
                AVG(disk_read_bps)     AS dr_avg,
                MIN(disk_read_bps)     AS dr_min,
                MAX(disk_read_bps)     AS dr_max,
                AVG(disk_write_bps)    AS dw_avg,
                MIN(disk_write_bps)    AS dw_min,
                MAX(disk_write_bps)    AS dw_max,
                AVG(gpu_usage)         AS gpu_avg
         FROM samples
         WHERE timestamp BETWEEN ?1 AND ?2
         GROUP BY bucket ORDER BY bucket",
    )?;
    let rows = stmt.query_map(params![start, end, base_secs, bucket_secs], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Option<f64>>(1)?,
            row.get::<_, Option<f64>>(2)?,
            row.get::<_, Option<f64>>(3)?,
            row.get::<_, Option<f64>>(4)?,
            row.get::<_, Option<f64>>(5)?,
            row.get::<_, Option<f64>>(6)?,
            row.get::<_, Option<f64>>(7)?,
            row.get::<_, Option<f64>>(8)?,
            row.get::<_, Option<f64>>(9)?,
            row.get::<_, Option<f64>>(10)?,
            row.get::<_, Option<f64>>(11)?,
            row.get::<_, Option<f64>>(12)?,
            row.get::<_, Option<f64>>(13)?,
        ))
    })?;
    let mut points: Vec<ResourcePoint> = Vec::new();
    for r in rows {
        let (b, ca, cmi, cma, ma, mmi, mma, dr, dr_min, dr_max, dw, dw_min, dw_max, ga) = r?;
        let bucket_index = b.clamp(0, n - 1);
        points.push(ResourcePoint {
            bucket_index,
            bucket_unix_secs: base_secs + bucket_index * bucket_secs,
            cpu_avg_pct: ca.unwrap_or(0.0) as f32,
            cpu_min_pct: cmi.unwrap_or(0.0) as f32,
            cpu_max_pct: cma.unwrap_or(0.0) as f32,
            mem_avg_pct: ma.unwrap_or(0.0) as f32,
            mem_min_pct: mmi.unwrap_or(0.0) as f32,
            mem_max_pct: mma.unwrap_or(0.0) as f32,
            disk_read_avg_bps: dr.unwrap_or(0.0),
            disk_read_min_bps: dr_min.unwrap_or(0.0),
            disk_read_max_bps: dr_max.unwrap_or(0.0),
            disk_write_avg_bps: dw.unwrap_or(0.0),
            disk_write_min_bps: dw_min.unwrap_or(0.0),
            disk_write_max_bps: dw_max.unwrap_or(0.0),
            gpu_avg_pct: ga.map(|v| v as f32),
        });
    }


    let mut ev_stmt = conn.prepare(
        "SELECT CAST(strftime('%s', timestamp) AS INTEGER) AS t
         FROM stutter_events WHERE timestamp BETWEEN ?1 AND ?2",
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

pub fn load_resource_samples(
    conn: &Connection,
    range: &TimeRange,
    width_px: u32,
) -> anyhow::Result<ResourceData> {
    let (start, end) = range.bounds();
    downsample_samples(conn, &start, &end, width_px)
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
    downsample_samples(conn, &start, &end, width_px)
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
    match kind {
        CauseKind::CpuHigh | CauseKind::CpuSpike => (s.cpu_usage_percent / 100.0) as f64,
        CauseKind::MemLow => (s.mem_usage_percent / 100.0) as f64,
        CauseKind::DiskBusy => (s.disk_busy_percent / 100.0) as f64,
        CauseKind::DpcInterrupt | CauseKind::InterruptStorm => {
            (s.dpc_percent.max(s.interrupt_percent) / 100.0) as f64
        }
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
            entry.total_duration_ms += e.duration_ms;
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
    out.sort_by(|a, b| b.count.cmp(&a.count));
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

    if let Some(t) = sample.cpu_temp_celsius {
        if t > cfg.thermal_threshold_celsius
            && sample.cpu_freq_mhz.is_some()
            && sample.cpu_usage_percent > WHATIF_THERMAL_LOAD_MIN_USAGE
        {
            causes.push(format!(
                "Thermal throttle: CPU {:.0}°C, freq {:.0}MHz",
                t,
                sample.cpu_freq_mhz.unwrap_or(0.0)
            ));
        }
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
        entry.1 += e.duration_ms;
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
    out.sort_by(|a, b| b.count.cmp(&a.count));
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


fn join_causes(json: &str) -> String {
    let causes: Vec<String> = serde_json::from_str(json).unwrap_or_default();
    causes
        .iter()
        .map(|c| c.trim())
        .filter(|c| !c.is_empty())
        .collect::<Vec<_>>()
        .join("；")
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


pub fn load_full_events(
    conn: &Connection,
    range: &TimeRange,
) -> anyhow::Result<Vec<StutterEvent>> {
    let (start, end) = range.bounds();
    let has_causes = has_column(conn, "stutter_events", "causes");
    let has_culprits = has_column(conn, "stutter_events", "culprits");
    let has_kinds = has_column(conn, "stutter_events", "cause_kinds");
    let has_primary = has_column(conn, "stutter_events", "primary_cause");
    let has_touch = has_column(conn, "stutter_events", "cause_first_touch");
    let has_snapshot = has_column(conn, "stutter_events", "snapshot");
    let has_onset = has_column(conn, "stutter_events", "onset_ts");
    let has_build = has_column(conn, "stutter_events", "build_induced");

    let causes_sql = if has_causes { "COALESCE(causes, '[]')" } else { "'[]'" };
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
    let onset_sql = if has_onset { "onset_ts" } else { "0" };
    let build_sql = if has_build { "build_induced" } else { "0" };

    let sql = format!(
        "SELECT id, timestamp, duration_ms, severity, {causes_sql}, {culprits_sql}, \
         {kinds_sql}, {primary_sql}, {touch_sql}, {snapshot_sql}, {onset_sql}, {build_sql} \
         FROM stutter_events WHERE timestamp BETWEEN ?1 AND ?2 ORDER BY timestamp"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![start, end], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)? as u64,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
            row.get::<_, String>(6)?,
            row.get::<_, Option<String>>(7)?,
            row.get::<_, String>(8)?,
            row.get::<_, String>(9)?,
            row.get::<_, i64>(10)?,
            row.get::<_, i64>(11)?,
        ))
    })?;
    let mut out = Vec::new();
    for r in rows {
        let (
            id,
            ts,
            dur,
            sev,
            causes_json,
            culprits_json,
            kinds_json,
            primary_json,
            touch_json,
            snapshot_json,
            onset,
            build_induced,
        ) = r?;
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
        out.push(StutterEvent {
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
        });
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
    let (start, end) = range.bounds();
    let has_causes = has_column(conn, "stutter_events", "causes");
    let has_culprits = has_column(conn, "stutter_events", "culprits");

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
    let sql = format!(
        "SELECT id, timestamp, duration_ms, severity, {causes_sql}, {culprits_sql} \
         FROM stutter_events WHERE timestamp BETWEEN ?1 AND ?2 ORDER BY timestamp"
    );

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![start, end], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)? as u64,
            row.get::<_, String>(3)?,
            row.get::<_, String>(4)?,
            row.get::<_, String>(5)?,
        ))
    })?;

    let mut out = Vec::new();
    for r in rows {
        let (id, ts, dur, sev, causes_json, culprits_json) = r?;

        let time_local = DateTime::parse_from_rfc3339(&ts)
            .map(|d| d.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_else(|_| ts.clone());

        let ts_secs = DateTime::parse_from_rfc3339(&ts)
            .map(|d| d.timestamp())
            .unwrap_or(0);
        let causes_text = join_causes(&causes_json);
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


pub fn export_events_csv(
    conn: &Connection,
    range: &TimeRange,
    path: &Path,
) -> anyhow::Result<()> {
    let rows = load_events(conn, range)?;
    let mut wtr = csv::Writer::from_path(path)?;
    wtr.write_record([
        "时间",
        "持续毫秒",
        "严重程度",
        "触发原因",
        "元凶进程",
    ])?;
    for r in &rows {
        wtr.write_record([
            &r.time_local,
            &r.duration_ms.to_string(),
            &r.severity_cn,
            &r.causes_text,
            &r.culprits_text,
        ])?;
    }
    wtr.flush()?;
    Ok(())
}
