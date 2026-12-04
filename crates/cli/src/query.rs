use std::path::Path;

use chrono::Utc;
use find_stutter_core::analytics::{
    self, TimeRange, TrendBucket,
};
use find_stutter_core::{Config, StutterEvent};
use rusqlite::Connection;
use serde_json::{json, Map, Value};

use crate::timeparse::parse_time_arg;


pub fn resolve_range(from: Option<&str>, to: Option<&str>) -> anyhow::Result<(String, String)> {
    let start = match from {
        Some(s) => parse_time_arg(s)
            .ok_or_else(|| anyhow::anyhow!("无法解析 --from \"{}\"（支持 RFC3339、YYYY-MM-DD HH:MM:SS、YYYY-MM-DD）", s))?
            .to_rfc3339(),
        None => analytics::TimeRange::Today.bounds().0,
    };
    let end = match to {
        Some(s) => parse_time_arg(s)
            .ok_or_else(|| anyhow::anyhow!("无法解析 --to \"{}\"（支持 RFC3339、YYYY-MM-DD HH:MM:SS、YYYY-MM-DD）", s))?
            .to_rfc3339(),
        None => Utc::now().to_rfc3339(),
    };
    Ok((start, end))
}


pub fn open_db(db_path: &Path) -> anyhow::Result<Connection> {
    analytics::open_readonly(db_path)
}


pub fn db_path_from_config() -> String {
    match Config::load("config.toml") {
        Ok(c) => c.storage.db_path,
        Err(_) => Config::default().storage.db_path,
    }
}


pub fn sql_json(conn: &Connection, sql: &str) -> anyhow::Result<Value> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| anyhow::anyhow!("SQL 解析失败: {}", e))?;
    if !stmt.readonly() {
        anyhow::bail!("只允许只读语句（SELECT / WITH / PRAGMA），写操作被拒绝");
    }
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let mut rows = stmt.query([])?;
    let mut arr = Vec::new();
    while let Some(row) = rows.next()? {
        let mut m = Map::new();
        for (i, name) in names.iter().enumerate() {
            let v = match row.get_ref(i)? {
                rusqlite::types::ValueRef::Null => Value::Null,
                rusqlite::types::ValueRef::Integer(n) => json!(n),
                rusqlite::types::ValueRef::Real(f) => json!(f),
                rusqlite::types::ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                rusqlite::types::ValueRef::Blob(b) => json!(
                    b.iter().map(|x| format!("{:02x}", x)).collect::<String>()
                ),
            };
            m.insert(name.clone(), v);
        }
        arr.push(Value::Object(m));
    }
    Ok(Value::Array(arr))
}


pub fn events_json(
    conn: &Connection,
    from: Option<&str>,
    to: Option<&str>,
    limit: usize,
) -> anyhow::Result<Value> {
    let (start, end) = resolve_range(from, to)?;
    let range = TimeRange::Custom(start.clone(), end.clone());
    let mut events = analytics::load_full_events(conn, &range)?;

    if events.len() > limit {
        let split = events.len() - limit;
        events.drain(..split);
    }
    let arr: Vec<Value> = events.iter().map(event_to_json).collect();
    Ok(Value::Array(arr))
}


pub fn event_to_json(e: &StutterEvent) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), json!(e.id));
    m.insert("timestamp".into(), json!(e.timestamp.to_rfc3339()));


    m.insert(
        "onset_ts".into(),
        match e.onset_ts.and_then(chrono::DateTime::from_timestamp_millis) {
            Some(dt) => json!(dt.to_rfc3339()),
            None => Value::Null,
        },
    );
    m.insert("duration_ms".into(), json!(e.duration_ms));

    m.insert("severity".into(), json!(e.severity.to_string()));
    m.insert(
        "primary_cause".into(),
        match e.primary_cause {
            Some(k) => json!(format!("{:?}", k)),
            None => Value::Null,
        },
    );
    m.insert(
        "cause_kinds".into(),
        json!(e
            .cause_kinds
            .iter()
            .map(|k| format!("{:?}", k))
            .collect::<Vec<_>>()),
    );
    m.insert("causes".into(), json!(e.causes));

    m.insert("build_induced".into(), json!(e.build_induced));
    m.insert("culprits".into(), culprits_json(&e.culprits));


    m.insert(
        "cause_first_touch_offset_ms".into(),
        json!(e
            .cause_first_touch
            .iter()
            .map(|(k, v)| (format!("{:?}", k), *v))
            .collect::<std::collections::BTreeMap<String, i64>>()),
    );
    Value::Object(m)
}


fn culprits_json(culprits: &[find_stutter_core::ProcessBrief]) -> Value {
    Value::Array(
        culprits
            .iter()
            .map(|c| {
                json!({
                    "pid": c.pid,
                    "name": c.name,
                    "cpu_usage": c.cpu_usage_percent,
                    "mem_used_mb": c.mem_used_mb,
                })
            })
            .collect(),
    )
}


pub fn samples_json(
    conn: &Connection,
    from: Option<&str>,
    to: Option<&str>,
    limit: usize,
) -> anyhow::Result<Value> {
    let (start, end) = resolve_range(from, to)?;


    let rows = analytics::load_samples_range(conn, &start, &end, limit)?;
    let out: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "timestamp": r.timestamp,
                "cpu_usage": opt_f32(r.cpu_usage),
                "cpu_freq_mhz": opt_f32(r.cpu_freq_mhz),
                "mem_usage_percent": opt_f32(r.mem_usage_percent),
                "mem_used_mb": r.mem_used_mb.unwrap_or(0),
                "mem_total_mb": r.mem_total_mb.unwrap_or(0),
                "mem_available_mb": r.mem_available_mb.unwrap_or(0),
                "swap_usage_percent": opt_f32(r.swap_usage_percent),
                "disk_read_bps": r.disk_read_bps.unwrap_or(0),
                "disk_write_bps": r.disk_write_bps.unwrap_or(0),
                "disk_busy_percent": opt_f32(r.disk_busy_percent),
                "disk_avg_io_ms": opt_f32(r.disk_avg_io_ms),
                "net_sent_bps": r.net_sent_bps.unwrap_or(0),
                "net_recv_bps": r.net_recv_bps.unwrap_or(0),
                "net_sent_total": r.net_sent_total.unwrap_or(0),
                "net_recv_total": r.net_recv_total.unwrap_or(0),
                "gpu_usage": opt_f32(r.gpu_usage),
                "cpu_temp": opt_f32(r.cpu_temp),
                "gpu_temp": opt_f32(r.gpu_temp),
                "process_count": r.process_count.unwrap_or(0),
                "thread_count": r.thread_count.unwrap_or(0),
                "commit_bytes": r.commit_bytes.unwrap_or(0),
                "commit_limit": r.commit_limit.unwrap_or(0),
                "page_reads_per_sec": opt_f32(r.page_reads_per_sec),
                "dpc_percent": opt_f32(r.dpc_percent),
                "interrupt_percent": opt_f32(r.interrupt_percent),
                "context_switches_per_sec": r.context_switches_per_sec.unwrap_or(0),
            })
        })
        .collect();
    Ok(Value::Array(out))
}


fn opt_f32(v: Option<f64>) -> Option<f32> {
    v.map(|x| x as f32)
}


pub fn analysis_json(
    conn: &Connection,
    from: Option<&str>,
    to: Option<&str>,
) -> anyhow::Result<Value> {
    let (start, end) = resolve_range(from, to)?;
    let range = TimeRange::Custom(start.clone(), end.clone());


    let kpi = {
        let k = analytics::load_kpi(conn, &range)?;
        json!({
            "count": k.event_count,
            "worst_duration_ms": k.worst_duration_ms,
            "peak_hour": k.peak_period,
            "top_culprit": k.top_culprit,
        })
    };


    let trend = analytics::load_trend(conn, &range, TrendBucket::Hour)?;
    let trend_json: Vec<Value> = trend
        .iter()
        .map(|p| {
            json!({
                "bucket": p.bucket,
                "count": p.count,
                "total_ms": p.total_duration_ms,
                "critical": p.critical_count,
                "major": p.major_count,
                "minor": p.minor_count,
            })
        })
        .collect();


    let culprits = analytics::load_culprits(conn, &range, 10)?;
    let culprits_json: Vec<Value> = culprits
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "count": c.count,
                "total_duration_ms": c.total_duration_ms,
                "max_cpu": c.max_cpu_percent,
                "max_mem_mb": c.max_mem_mb,
            })
        })
        .collect();


    let cause_types = analytics::load_cause_types(conn, &range)?;
    let cause_types_json: Vec<Value> = cause_types
        .iter()
        .map(|c| json!({ "cause_type": c.cause_type, "count": c.count, "percent": c.percent }))
        .collect();


    let root_cause = latest_root_cause(conn, &range)?;

    Ok(json!({
        "range": { "from": start, "to": end },
        "kpi": kpi,
        "trend": trend_json,
        "culprits": culprits_json,
        "cause_types": cause_types_json,
        "root_cause": root_cause,
    }))
}


fn latest_root_cause(conn: &Connection, range: &TimeRange) -> anyhow::Result<Value> {
    let events = analytics::load_full_events(conn, range)?;
    let Some(last) = events.last() else {
        return Ok(json!({
            "event_id": null,
            "confidence": null,
            "confidence_label": null,
            "primary_cause": null,
            "trigger": null,
            "amplifiers": [],
            "cause_chain": [],
            "profile_match": null,
        }));
    };
    let (trigger, amplifiers) = analytics::causal_direction(last);
    let (conf, label) = analytics::root_cause_confidence(last);
    let chain: Vec<String> = analytics::cause_chain(last)
        .into_iter()
        .map(|k| format!("{:?}", k))
        .collect();
    let profiles = analytics::cluster_profiles(&events);
    let profile_match = analytics::match_profile(last, &profiles);
    Ok(json!({
        "event_id": last.id,
        "confidence": conf,
        "confidence_label": label,
        "primary_cause": last.primary_cause.map(|k| format!("{:?}", k)),
        "trigger": trigger.map(|k| format!("{:?}", k)),
        "amplifiers": amplifiers.iter().map(|k| format!("{:?}", k)).collect::<Vec<_>>(),
        "cause_chain": chain,
        "profile_match": profile_match,
    }))
}


pub fn config_json() -> Value {
    let loaded = Config::load("config.toml");
    let (source, cfg, db_path) = match &loaded {
        Ok(c) => ("config.toml", c.clone(), c.storage.db_path.clone()),

        Err(_) => ("default", Config::default(), Config::default().storage.db_path),
    };
    json!({
        "source": source,
        "db_path": db_path,
        "config": serde_json::to_value(&cfg).unwrap_or(Value::Null),
    })
}
