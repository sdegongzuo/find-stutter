use chrono::{Duration, Utc};
use find_stutter_core::resource_store::{self, EventFilter};
use rusqlite::Connection;

use crate::query;
use crate::timeparse::parse_time_arg;

pub struct EventsArgs<'a> {
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub name: Option<&'a str>,
    pub kind: Option<&'a str>,
    pub limit: usize,
    pub db: Option<&'a str>,
}

pub fn events(args: EventsArgs<'_>) -> anyhow::Result<serde_json::Value> {
    let (from_ms, to_ms) = range_ms(args.from, args.to)?;
    let conn = open(args.db)?;
    resource_store::events_json(
        &conn,
        &EventFilter {
            from_ms,
            to_ms,
            name: args.name.map(|s| s.to_string()),
            kind: args.kind.map(|s| s.to_string()),
            limit: args.limit.max(1),
        },
    )
}

pub fn event(id: i64, db: Option<&str>) -> anyhow::Result<serde_json::Value> {
    let conn = open(db)?;
    resource_store::event_detail_json(&conn, id)
}

pub fn rank(id: i64, metric: &str, db: Option<&str>) -> anyhow::Result<serde_json::Value> {
    let conn = open(db)?;
    resource_store::rank_json(&conn, id, metric)
}

pub fn tree(id: i64, db: Option<&str>) -> anyhow::Result<serde_json::Value> {
    let conn = open(db)?;
    resource_store::tree_json(&conn, id)
}

pub fn series(
    id: i64,
    instance: Option<i64>,
    pid: Option<u32>,
    created: Option<u64>,
    db: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    let conn = open(db)?;
    resource_store::series_json(&conn, id, instance, pid, created.map(|v| v as i64))
}

pub fn recovery(id: i64, db: Option<&str>) -> anyhow::Result<serde_json::Value> {
    let conn = open(db)?;
    resource_store::recovery_json(&conn, id)
}

pub struct HistoryRangeArgs<'a> {
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub metric: &'a str,
    pub name: Option<&'a str>,
    pub limit: usize,
    pub db: Option<&'a str>,
}

pub fn history_coverage(db: Option<&str>) -> anyhow::Result<serde_json::Value> {
    let conn = open(db)?;
    resource_store::history_coverage_json(&conn)
}

pub fn history_rank(args: HistoryRangeArgs<'_>) -> anyhow::Result<serde_json::Value> {
    let (from_ms, to_ms) = range_ms(args.from, args.to)?;
    let conn = open(args.db)?;
    resource_store::history_rank_json(&conn, from_ms, to_ms, args.metric, args.name, args.limit)
}

pub fn history_at(
    at: &str,
    limit: usize,
    sort: &str,
    name: Option<&str>,
    db: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    let ts = parse_time_arg(at).ok_or_else(|| anyhow::anyhow!("无法解析 --at \"{at}\""))?;
    let conn = open(db)?;
    resource_store::history_at_json(&conn, ts.timestamp_millis(), limit, sort, name)
}

pub fn history_series(
    pid: u32,
    created: i64,
    generation: u32,
    from: Option<&str>,
    to: Option<&str>,
    metric: &str,
    db: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    let (from_ms, to_ms) = range_ms(from, to)?;
    let conn = open(db)?;
    resource_store::history_series_json(&conn, pid, created, generation, from_ms, to_ms, metric)
}

pub fn history_compare(a: &str, b: &str, metric: &str, db: Option<&str>) -> anyhow::Result<serde_json::Value> {
    let a_ts = parse_time_arg(a).ok_or_else(|| anyhow::anyhow!("无法解析 --a \"{a}\""))?;
    let b_ts = parse_time_arg(b).ok_or_else(|| anyhow::anyhow!("无法解析 --b \"{b}\""))?;
    let conn = open(db)?;
    resource_store::history_compare_json(&conn, a_ts.timestamp_millis(), b_ts.timestamp_millis(), metric)
}

fn open(db: Option<&str>) -> anyhow::Result<Connection> {
    let path = db
        .map(|s| s.to_string())
        .unwrap_or_else(query::db_path_from_config);
    query::open_db(std::path::Path::new(&path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use find_stutter_core::resource_store::apply_snapshot;
    use find_stutter_core::resource_track::{IngestInput, ResourceTracker};
    use find_stutter_core::types::ResourceTrackConfig;
    use find_stutter_core::win32::TableProcess;
    use std::collections::{HashMap, HashSet};

    #[test]
    // C2: 命令行查询必须和库里的记录一致，没有这张表时也要明确说查不到。
    fn commands_match_the_database_and_report_a_missing_schema() {
        let dir = std::path::PathBuf::from(r"D:\Temp\find-stutter-resource-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join(format!("cli-empty-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&empty);
        rusqlite::Connection::open(&empty).unwrap();
        let missing = events(EventsArgs {
            from: Some("2026-12-15 00:00"),
            to: Some("2026-12-15 23:59"),
            name: None,
            kind: None,
            limit: 5,
            db: Some(empty.to_str().unwrap()),
        })
        .unwrap();
        assert_eq!(missing["ok"], false);
        assert_eq!(missing["error"], "resource tables are not initialized");

        let path = dir.join(format!("cli-match-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut cfg = ResourceTrackConfig::default();
        cfg.process_handle_growth = 30;
        cfg.system_handle_growth = 100_000;
        cfg.system_handle_drop = 100_000;
        cfg.app_handle_growth = 100_000;
        cfg.process_handle_high = 1_000_000;
        cfg.process_commit_growth_bytes = u64::MAX / 4;
        cfg.system_avail_drop_bytes = u64::MAX / 4;
        cfg.process_thread_growth = 100_000;
        cfg.flush_interval_ms = 0;
        cfg.post_secs = 2;
        let mut tracker = ResourceTracker::new(cfg);
        let t0 = chrono::Utc::now().timestamp_millis() - 20_000;
        let cpu = HashMap::new();
        let known = HashSet::new();
        for (i, handles) in [10u32, 10, 10, 80, 12].into_iter().enumerate() {
            let rows = vec![TableProcess {
                pid: 9,
                parent_pid: 0,
                name: "cli-target.exe".into(),
                created_at: 42,
                cpu_time_100ns: 0,
                working_set: 1024,
                commit_bytes: 2048,
                private_working_set: 1024,
                handle_count: handles,
                thread_count: 1,
                read_bytes: 0,
                write_bytes: 0,
            }];
            tracker.ingest(IngestInput {
                ts_ms: t0 + i as i64 * 1000,
                processes_ok: true,
                rows: &rows,
                cpu: &cpu,
                cpu_known: &known,
                sys_handles: Some(1000),
                sys_avail_bytes: Some(1000),
                sys_commit_bytes: None,
                process_count: 40,
            });
        }
        tracker.shutdown(t0 + 6_000);
        let conn = rusqlite::Connection::open(&path).unwrap();
        let mut id = 0i64;
        for snap in tracker.take_snapshots() {
            id = apply_snapshot(&conn, &snap).unwrap();
        }
        let growth: i64 = conn
            .query_row(
                "SELECT a.handles_growth FROM resource_anomaly_actors a
                 JOIN process_instances i ON i.id = a.instance_id
                 WHERE i.name = 'cli-target.exe'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        drop(conn);
        let db = path.to_str().unwrap();
        let detail = event(id, Some(db)).unwrap();
        assert_eq!(detail["ok"], true);
        assert_eq!(detail["actors"][0]["handles"]["growth"], growth);
        assert_eq!(detail["actors"][0]["identity"]["pid"], 9);
        let listed = events(EventsArgs {
            from: None,
            to: None,
            name: Some("cli-target"),
            kind: None,
            limit: 10,
            db: Some(db),
        })
        .unwrap();
        assert_eq!(listed["ok"], true);
        assert_eq!(listed["units"]["handles"], "count");
        assert!(listed["events"].as_array().unwrap().iter().any(|row| row["id"] == id));
        let _ = std::fs::remove_file(&empty);
        let _ = std::fs::remove_file(&path);
    }
}

fn range_ms(from: Option<&str>, to: Option<&str>) -> anyhow::Result<(i64, i64)> {
    let to_dt = match to {
        Some(raw) => parse_time_arg(raw).ok_or_else(|| anyhow::anyhow!("无法解析 --to \"{raw}\""))?,
        None => Utc::now(),
    };
    let from_dt = match from {
        Some(raw) => parse_time_arg(raw).ok_or_else(|| anyhow::anyhow!("无法解析 --from \"{raw}\""))?,
        None => to_dt - Duration::hours(24),
    };
    Ok((from_dt.timestamp_millis(), to_dt.timestamp_millis()))
}
