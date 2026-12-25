use std::path::Path;

use find_stutter_core::analytics::{self, TrendBucket};
use find_stutter_core::{Config, StutterEvent};
use rusqlite::Connection;
use serde_json::{Map, Value, json};

pub use analytics::resolve_time_bounds as resolve_range;

pub fn open_db(db_path: &Path) -> anyhow::Result<Connection> {
    analytics::open_readonly(db_path)
}

pub fn db_path_from_config() -> String {
    Config::load_or_default("config.toml").storage.db_path
}

pub fn sql_json(conn: &Connection, sql: &str) -> anyhow::Result<Value> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| anyhow::anyhow!("SQL 解析失败: {}", e))?;
    if !stmt.readonly() {
        anyhow::bail!("只允许只读语句（SELECT / WITH / PRAGMA），写操作被拒绝");
    }
    let names: Vec<String> = stmt.column_names().map(|s| s.to_string()).collect();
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
                rusqlite::types::ValueRef::Blob(b) => {
                    json!(b.iter().map(|x| format!("{:02x}", x)).collect::<String>())
                }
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
    let mut events =
        analytics::load_event_interval(conn, &start, &end, analytics::EventScope::RealOnly)?;

    if events.len() > limit {
        let split = events.len() - limit;
        events.drain(..split);
    }
    let arr: Vec<Value> = events.iter().map(event_to_json).collect();
    Ok(Value::Array(arr))
}

pub fn event_to_json(e: &StutterEvent) -> Value {
    let mut m = Map::new();
    m.insert(
        "is_real_stutter".into(),
        json!(analytics::is_real_stutter_event(
            e.build_induced,
            &e.causes,
            e.primary_cause
        )),
    );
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
        json!(
            e.cause_kinds
                .iter()
                .map(|k| format!("{:?}", k))
                .collect::<Vec<_>>()
        ),
    );
    m.insert("causes".into(), json!(e.causes));

    m.insert("build_induced".into(), json!(e.build_induced));
    m.insert("culprits".into(), culprits_json(&e.culprits));
    // C2: 事件距开机秒数与是否处于启动风暴期直接输出给 Agent；旧事件为 null / false
    m.insert("since_boot_secs".into(), json!(e.since_boot_secs));
    m.insert("in_boot_storm".into(), json!(e.in_boot_storm()));
    // C2: 事件窗口内峰值直接输出给 Agent；旧事件无峰值为 null，不伪造 0
    m.insert(
        "peaks".into(),
        e.peaks
            .as_ref()
            .and_then(|p| serde_json::to_value(p).ok())
            .unwrap_or(Value::Null),
    );

    m.insert(
        "cause_first_touch_offset_ms".into(),
        json!(
            e.cause_first_touch
                .iter()
                .map(|(k, v)| (format!("{:?}", k), *v))
                .collect::<std::collections::BTreeMap<String, i64>>()
        ),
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
                    // C2: stutter_events.culprits 里已有的指纹原样读出，缺的值是 null。
                    "exe_path": c.exe_path,
                    "handle_count": c.handle_count,
                    "gdi_objects": c.gdi_objects,
                    "user_objects": c.user_objects,
                    "io_read_bps": c.io_read_bps,
                    "io_write_bps": c.io_write_bps,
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
                "kernel_paged_bytes": r.kernel_paged_bytes,
                "kernel_nonpaged_bytes": r.kernel_nonpaged_bytes,
                "handle_count": r.handle_count,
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
    let events =
        analytics::load_event_interval(conn, &start, &end, analytics::EventScope::RealOnly)?;

    let kpi = {
        let k = analytics::kpi(&events);
        json!({
            "count": k.event_count,
            "worst_duration_ms": k.worst_duration_ms,
            "peak_hour": k.peak_period,
            "top_culprit": k.top_culprit,
        })
    };

    let trend = analytics::trend(&events, TrendBucket::Hour);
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

    let culprits = analytics::culprits(&events, 10);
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

    let cause_types = analytics::cause_types(&events);
    let cause_types_json: Vec<Value> = cause_types
        .iter()
        .map(|c| json!({ "cause_type": c.cause_type, "count": c.count, "percent": c.percent }))
        .collect();

    let root_cause = latest_root_cause(&events)?;

    Ok(json!({
        "range": { "from": start, "to": end },
        "kpi": kpi,
        "trend": trend_json,
        "culprits": culprits_json,
        "cause_types": cause_types_json,
        "root_cause": root_cause,
    }))
}

fn latest_root_cause(events: &[StutterEvent]) -> anyhow::Result<Value> {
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
    let profiles = analytics::cluster_profiles(events);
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
    let (source, cfg) = match loaded {
        Ok(c) => ("config.toml", c),
        Err(_) => ("default", Config::default_for_current_exe()),
    };
    let db_path = cfg.storage.db_path.clone();
    json!({
        "source": source,
        "db_path": db_path,
        "config": serde_json::to_value(&cfg).unwrap_or(Value::Null),
    })
}

#[cfg(test)]
mod event_json_tests {
    use super::*;
    use find_stutter_core::EventPeaks;

    // C2: Agent 通过 CLI 读事件时 peaks 以字段原样输出；旧事件无峰值为 null 而非伪造 0
    #[test]
    fn c2_event_to_json_exposes_peaks_or_null() {
        let mut event = StutterEvent::default();
        assert!(
            event_to_json(&event)
                .get("peaks")
                .is_some_and(Value::is_null)
        );

        event.peaks = Some(EventPeaks {
            max_cpu_percent: 84.0,
            min_mem_available_mb: 900,
            max_dpc_percent: 21.0,
            max_gpu_usage_percent: Some(4.0),
            sample_count: 12,
            ..Default::default()
        });
        let v = event_to_json(&event);
        let peaks = v.get("peaks").expect("应有 peaks 字段");
        assert_eq!(peaks["max_cpu_percent"], json!(84.0));
        assert_eq!(peaks["min_mem_available_mb"], json!(900));
        assert_eq!(peaks["max_dpc_percent"], json!(21.0));
        assert_eq!(peaks["max_gpu_usage_percent"], json!(4.0));
        assert_eq!(peaks["sample_count"], json!(12));
    }

    // C2: Agent 通过 CLI 读事件时 since_boot_secs 原样输出、in_boot_storm 按 120 秒阈值判定；旧事件为 null / false
    #[test]
    fn c2_event_to_json_exposes_since_boot_secs_and_boot_storm_flag() {
        let mut event = StutterEvent::default();
        let v = event_to_json(&event);
        assert!(v.get("since_boot_secs").is_some_and(Value::is_null));
        assert_eq!(v["in_boot_storm"], json!(false));

        for (secs, storm) in [
            (0u64, true),
            (58, true),
            (87, true),
            (120, true),
            (121, false),
            (3600, false),
        ] {
            event.since_boot_secs = Some(secs);
            let v = event_to_json(&event);
            assert_eq!(v["since_boot_secs"], json!(secs), "secs={secs}");
            assert_eq!(v["in_boot_storm"], json!(storm), "secs={secs}");
        }
    }
}

#[test]
fn c2_c29_cli_and_ui_share_the_last_second() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE stutter_events(id INTEGER PRIMARY KEY, timestamp TEXT, duration_ms INTEGER,severity TEXT,causes TEXT,build_induced INTEGER);").unwrap();
    let day = "2026-12-14";
    let last = analytics::parse_time_bound_exclusive(day, true).unwrap()
        - chrono::Duration::nanoseconds(1);
    for (cause, build) in [
        ("CPU spike: 10% → 80%", Some(0)),
        ("UI frozen: test", Some(1)),
        ("UI frozen: test", None),
    ] {
        conn.execute("INSERT INTO stutter_events(timestamp,duration_ms,severity,causes,build_induced) VALUES(?1,-1,'major',?2,?3)",rusqlite::params![last.to_rfc3339(),json!([cause]).to_string(),build]).unwrap();
    }
    let ui = analytics::load_real_stutter_events(
        &conn,
        &analytics::TimeRange::Custom(day.into(), day.into()),
    )
    .unwrap();
    assert_eq!(ui.len(), 1);
    let analysis = analysis_json(&conn, Some(day), Some(day)).unwrap();
    assert_eq!(analysis["kpi"]["count"], ui.len());
    let events = events_json(&conn, Some(day), Some(day), 10).unwrap();
    assert_eq!(events.as_array().unwrap().len(), 1);
    assert_eq!(events[0]["is_real_stutter"], true);
}
