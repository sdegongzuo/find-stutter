use chrono::{Duration, Utc};
use find_stutter_core::resource_store::{self, EventFilter, TrendRequest};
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
    chain: bool,
    db: Option<&str>,
) -> anyhow::Result<serde_json::Value> {
    let conn = open(db)?;
    resource_store::series_json_inner(&conn, id, instance, pid, created.map(|v| v as i64), chain)
}

pub fn chain(id: i64, db: Option<&str>) -> anyhow::Result<serde_json::Value> {
    let conn = open(db)?;
    resource_store::event_chain_json(&conn, id)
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

pub struct TrendArgs<'a> {
    pub event: Option<i64>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub name: Option<&'a str>,
    pub pid: Option<u32>,
    pub instance: Option<i64>,
    pub metric: &'a str,
    pub db: Option<&'a str>,
}

pub fn trend(args: TrendArgs<'_>) -> anyhow::Result<serde_json::Value> {
    let (from_ms, to_ms) = match (args.from, args.to) {
        (None, None) => (None, None),
        (Some(from), Some(to)) => {
            let from_dt = parse_time_arg(from).ok_or_else(|| anyhow::anyhow!("无法解析 --from \"{from}\""))?;
            let to_dt = find_stutter_core::analytics::parse_time_bound_exclusive(to, true)?;
            let from_ms = from_dt.timestamp_millis();
            let to_ms = end_ms_exclusive(to_dt);
            anyhow::ensure!(from_ms < to_ms, "开始时间必须早于结束时间");
            (Some(from_ms), Some(to_ms))
        }
        _ => anyhow::bail!("需要同时给出 --from 和 --to"),
    };
    let conn = open(args.db)?;
    resource_store::resource_trend_json(
        &conn,
        &TrendRequest {
            event_id: args.event,
            from_ms,
            to_ms,
            name: args.name,
            pid: args.pid,
            instance_id: args.instance,
            metric: args.metric,
        },
    )
}

pub fn inspect(pid: u32, handles: bool, save: bool, db: Option<&str>) -> anyhow::Result<serde_json::Value> {
    let snap = find_stutter_core::win32::collect_deep_snapshot(pid, handles);
    let ts_ms = Utc::now().timestamp_millis();
    let mut snapshot_id = None;
    if save {
        let db_path = db.map(str::to_owned).unwrap_or_else(|| {
            find_stutter_core::security::default_db_path().to_string_lossy().into_owned()
        });
        // 受保护数据库只能由后台服务写入；先走服务数据管道，只有未被保护的本地开发库才允许直接写入
        let via_service = find_stutter_core::service_data::send_data_request_detail(
            std::path::Path::new(&db_path),
            &find_stutter_core::service_data::DataRequest::InspectManual { pid, handles },
            1000,
        );
        match via_service {
            Ok(resp) if resp.ok => snapshot_id = resp.snapshot_id,
            Ok(resp) => anyhow::bail!("{}", resp.message),
            Err(pipe_err) => {
                if db.is_none() || protected_target(std::path::Path::new(&db_path))? {
                    anyhow::bail!("服务数据管道不可用（{pipe_err}），受保护固定库禁止本地直接写入");
                }
                let conn = open_writable(db).map_err(|err| {
                    anyhow::anyhow!("无法通过后台服务保存（{pipe_err}），且没有数据库直接写权限：{err}")
                })?;
                let row = find_stutter_core::resource_store::DeepSnapshotWrite {
                    track_key: None,
                    event_id: None,
                    instance_id: None,
                    pid,
                    created_at: None,
                    generation: None,
                    ts_ms,
                    phase: "manual".into(),
                    mem_breakdown_json: snap.memory.to_json_string(),
                    handle_types_json: snap.handles.as_ref().map(|row| row.to_json_string()),
                    gui_objects_json: snap.gui.to_json_string(),
                    hot_threads_json: find_stutter_core::win32::hot_threads_json_string(&snap.hot_threads),
                };
                match resource_store::apply_deep_snapshot(&conn, &row)
                    .map_err(|e| anyhow::anyhow!("服务管道失败（{pipe_err}），本地写库失败：{e}"))?
                {
                    resource_store::DeepApply::Stored(id) => snapshot_id = Some(id),
                    resource_store::DeepApply::WaitingForEvent => {
                        anyhow::bail!("manual snapshot was not stored");
                    }
                }
            }
        }
    }
    Ok(serde_json::json!({
        "ok": true,
        "pid": pid,
        "phase": "manual",
        "saved": save,
        "snapshot_id": snapshot_id,
        "identity": {
            "exe_path": snap.identity.exe_path,
            "file_version": snap.identity.file_version,
            "role": snap.identity.role,
            "framework": snap.identity.framework,
        },
        "memory": snap.memory.to_json(),
        "gui": snap.gui.to_json(),
        "handles": snap.handles.as_ref().map(|row| row.to_json()),
        "hot_threads": find_stutter_core::win32::hot_threads_json(&snap.hot_threads),
    }))
}

pub struct InvestigateArgs<'a> {
    pub name: Option<&'a str>,
    pub pid: Option<u32>,
    pub instance: Option<i64>,
    pub event: Option<i64>,
    pub from: Option<&'a str>,
    pub to: Option<&'a str>,
    pub metric: &'a str,
    pub db: Option<&'a str>,
}

pub fn investigate(args: InvestigateArgs<'_>) -> anyhow::Result<serde_json::Value> {
    let conn = open(args.db)?;
    let from_ms = match args.from {
        Some(raw) => Some(
            parse_time_arg(raw)
                .ok_or_else(|| anyhow::anyhow!("invalid --from timestamp: {raw}"))?
                .timestamp_millis(),
        ),
        None => None,
    };
    let to_ms = args.to
        .map(|raw| find_stutter_core::analytics::parse_time_bound_exclusive(raw, true))
        .transpose()?
        .map(end_ms_exclusive);
    if let (Some(from_ms), Some(to_ms)) = (from_ms, to_ms) {
        anyhow::ensure!(from_ms < to_ms, "开始时间必须早于结束时间");
    }
    let q = find_stutter_core::investigate::InvestigateQuery {
        name: args.name.map(str::to_string),
        pid: args.pid,
        instance_id: args.instance,
        event_id: args.event,
        from_ms,
        to_ms,
        metric: args.metric.to_string(),
    };
    find_stutter_core::investigate::investigate_json(&conn, &q)
}

// C1 C28: 解析已有父目录，覆盖大小写、短路径及目录联接。
fn protected_target(path: &std::path::Path) -> anyhow::Result<bool> {
    let root = find_stutter_core::security::program_data_dir();
    let absolute = std::path::absolute(path)?;
    let parent = absolute.parent().ok_or_else(|| anyhow::anyhow!("无效数据库路径"))?;
    let resolved = parent.canonicalize()?;
    let canonical_root = root.canonicalize().unwrap_or(root);
    Ok(resolved.ancestors().chain(parent.ancestors()).any(|dir| {
        find_stutter_core::security::paths_eq_ci(dir, &canonical_root)
    }))
}

fn open_writable(db: Option<&str>) -> anyhow::Result<Connection> {
    let path = db
        .map(|s| s.to_string())
        .unwrap_or_else(query::db_path_from_config);
    let conn = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
            | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;")?;
    Ok(conn)
}

fn open(db: Option<&str>) -> anyhow::Result<Connection> {
    let path = db
        .map(|s| s.to_string())
        .unwrap_or_else(query::db_path_from_config);
    query::open_db(std::path::Path::new(&path))
}

fn range_ms(from: Option<&str>, to: Option<&str>) -> anyhow::Result<(i64, i64)> {
    let to_dt = match to {
        Some(raw) => find_stutter_core::analytics::parse_time_bound_exclusive(raw, true)?,
        None => Utc::now(),
    };
    let from_dt = match from {
        Some(raw) => parse_time_arg(raw).ok_or_else(|| anyhow::anyhow!("无法解析 --from \"{raw}\""))?,
        None => to_dt - Duration::hours(24),
    };
    let from_ms = from_dt.timestamp_millis();
    let to_ms = end_ms_exclusive(to_dt);
    anyhow::ensure!(from_ms < to_ms, "开始时间必须早于结束时间");
    Ok((from_ms, to_ms))
}

fn end_ms_exclusive(dt: chrono::DateTime<Utc>) -> i64 {
    let ms = dt.timestamp_millis();
    if !dt.timestamp_subsec_nanos().is_multiple_of(1_000_000) {
        ms + 1
    } else {
        ms
    }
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
        let cfg = ResourceTrackConfig {
            process_handle_growth: 30,
            system_handle_growth: 100_000,
            system_handle_drop: 100_000,
            app_handle_growth: 100_000,
            process_handle_high: 1_000_000,
            process_commit_growth_bytes: u64::MAX / 4,
            system_avail_drop_bytes: u64::MAX / 4,
            process_thread_growth: 100_000,
            flush_interval_ms: 0,
            post_secs: 2,
            ..Default::default()
        };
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

    fn sample(commit: u64, role: &str) -> find_stutter_core::resource_history::ProcSample {
        find_stutter_core::resource_history::ProcSample {
            key: find_stutter_core::resource_history::InstKey { pid: 41, created_at: 4100, generation: 0 },
            name: "grow.exe".into(),
            parent_pid: None,
            parent_created_at: None,
            parent_known: false,
            cpu_x100: Some(100),
            handles: Some(20),
            threads: Some(2),
            commit: Some(commit),
            working_set: Some(commit / 2),
            private_ws: Some(commit / 2),
            read_delta: Some(0),
            write_delta: Some(0),
            exe_path: Some(r"C:\App\chrome.exe".into()),
            file_version: Some("9.8.7.6".into()),
            role: role.into(),
            framework: Some("chromium".into()),
        }
    }

    fn push_commit(
        hist: &mut find_stutter_core::resource_history::MinuteHistory,
        ts: i64,
        commit: u64,
        role: &str,
    ) -> Option<find_stutter_core::resource_history::ClosedMinute> {
        hist.push(&find_stutter_core::resource_history::HistoryTick {
            ts_ms: ts,
            gap: false,
            procs: vec![sample(commit, role)],
            sys_handles: Some(100),
            sys_avail: None,
            sys_commit: None,
        })
    }

    // C2: resource-trend 既能顺着一次异常的秒级曲线判断，也能直接看一段没有告警的分钟历史。
    #[test]
    fn c2_resource_trend_event_and_range_modes() {
        let dir = std::path::PathBuf::from(r"D:\Temp\find-stutter-resource-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("cli-trend-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let conn = rusqlite::Connection::open(&path).unwrap();

        let origin = 1_700_000_040_000i64;
        let mut hist = find_stutter_core::resource_history::MinuteHistory::new(1000, 5000);
        push_commit(&mut hist, origin + 1_000, 200_000_000, "renderer");
        let mut minutes = Vec::new();
        for m in 1..=12 {
            let ts = origin + m * 60_000 + 1_000;
            let commit = 200_000_000 + (m as u64) * 30_000_000;
            if let Some(closed) = push_commit(&mut hist, ts, commit, "unknown") {
                minutes.push(closed);
            }
        }
        if let Some(open) = hist.preview() {
            minutes.push(open);
        }
        for minute in &minutes {
            find_stutter_core::resource_store::write_minute(&conn, minute).unwrap();
        }

        let cfg = ResourceTrackConfig {
            process_handle_growth: 30,
            system_handle_growth: 100_000,
            system_handle_drop: 100_000,
            app_handle_growth: 100_000,
            process_handle_high: 1_000_000,
            process_commit_growth_bytes: u64::MAX / 4,
            system_avail_drop_bytes: u64::MAX / 4,
            process_thread_growth: 100_000,
            flush_interval_ms: 0,
            post_secs: 4,
            retain_secs: 180,
            max_event_secs: 600,
            ..Default::default()
        };
        let mut tracker = ResourceTracker::new(cfg);
        tracker.inject_identity(find_stutter_core::win32::ProcessIdentity {
            exe_path: Some(r"C:\App\chrome.exe".into()),
            file_version: Some("120.0.0.1".into()),
            role: "renderer".into(),
            framework: Some("chromium".into()),
        });
        let t0 = 1_760_000_000_000i64;
        let cpu = HashMap::new();
        let known = HashSet::new();
        for i in 0..40 {
            let x = i as f64;
            let bump = 400.0 * (-((x - 18.0).powi(2)) / 32.0).exp();
            let handles = (40.0 + bump).round() as u32;
            let rows = vec![TableProcess {
                pid: 9,
                parent_pid: 0,
                name: "spike.exe".into(),
                created_at: 90,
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
                ts_ms: t0 + i * 1000,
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
        tracker.shutdown(t0 + 41_000);
        let mut latest: Vec<find_stutter_core::resource_track::PersistSnapshot> = Vec::new();
        for snap in tracker.take_snapshots() {
            if !snap.actors.iter().any(|actor| actor.name == "spike.exe") {
                continue;
            }
            if let Some(pos) = latest.iter().position(|item| item.track_key == snap.track_key) {
                latest[pos] = snap;
            } else {
                latest.push(snap);
            }
        }
        assert!(!latest.is_empty(), "spike event was not stored");
        let mut event_id = 0i64;
        for snap in &latest {
            event_id = apply_snapshot(&conn, snap).unwrap();
        }
        drop(conn);
        let db = path.to_str().unwrap();

        let event = trend(TrendArgs {
            event: Some(event_id),
            from: None,
            to: None,
            name: Some("spike"),
            pid: None,
            instance: None,
            metric: "handles",
            db: Some(db),
        })
        .unwrap();
        assert_eq!(event["ok"], true, "{event}");
        assert_eq!(event["mode"], "event");
        assert_eq!(event["precision"], "second");
        assert_eq!(event["pattern"], "transient_spike_recovered", "{event}");
        assert!(event["sample_count"].as_u64().unwrap_or(0) >= 8, "{event}");
        assert_eq!(event["identity"]["role"], "renderer");
        assert_eq!(event["identity"]["exe_path"], r"C:\App\chrome.exe");
        assert_eq!(event["identity"]["framework"], "chromium");
        assert_eq!(event["identity"]["file_version"], "120.0.0.1");

        let from = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(origin + 60_000).unwrap().to_rfc3339();
        let to = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(origin + 13 * 60_000).unwrap().to_rfc3339();
        let range = trend(TrendArgs {
            event: None,
            from: Some(&from),
            to: Some(&to),
            name: Some("grow"),
            pid: Some(41),
            instance: None,
            metric: "commit",
            db: Some(db),
        })
        .unwrap();
        assert_eq!(range["ok"], true, "{range}");
        assert_eq!(range["mode"], "range");
        assert_eq!(range["precision"], "minute");
        assert_eq!(range["pattern"], "sustained_growth", "{range}");
        assert_eq!(range["born_in_window"], false);
        assert_eq!(range["identity"]["role"], "renderer");
        assert_eq!(range["identity"]["file_version"], "9.8.7.6");
        assert!(range["coverage_note"].as_str().unwrap_or("").contains("分钟"));

        let empty = trend(TrendArgs {
            event: None,
            from: Some("2020-01-01T00:00:00Z"),
            to: Some("2020-01-01T01:00:00Z"),
            name: None,
            pid: None,
            instance: None,
            metric: "commit",
            db: Some(db),
        })
        .unwrap();
        assert_eq!(empty["pattern"], "insufficient", "{empty}");
        assert_eq!(empty["evidence_level"], "insufficient_evidence");
        assert_eq!(empty["precision"], "minute");
        let note = empty["summary"].as_str().unwrap_or("");
        assert!(note.contains("没有") || note.contains("不够"), "{empty}");

        let bare = dir.join(format!("cli-trend-empty-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&bare);
        rusqlite::Connection::open(&bare).unwrap();
        let missing = trend(TrendArgs {
            event: None,
            from: Some("2026-12-15T00:00:00Z"),
            to: Some("2026-12-15T01:00:00Z"),
            name: None,
            pid: None,
            instance: None,
            metric: "commit",
            db: Some(bare.to_str().unwrap()),
        })
        .unwrap();
        assert_eq!(missing["pattern"], "insufficient", "{missing}");
        assert_eq!(missing["precision"], "minute");
        assert!(missing["summary"].as_str().unwrap_or("").contains("还没有分钟记录"), "{missing}");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&bare);
    }

    #[test]
    // C2: 手动抓取要落成 phase=manual，并带上当前进程的内存分解。
    fn resource_inspect_saves_manual_snapshot() {
        let dir = std::path::PathBuf::from(r"D:\Temp\find-stutter-resource-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("inspect-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let v = inspect(std::process::id(), false, true, Some(path.to_str().unwrap())).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["phase"], "manual");
        assert_eq!(v["saved"], true);
        assert!(v["memory"]["error"].is_null(), "{v}");
        assert!(v["memory"]["region_count"].as_u64().unwrap_or(0) > 0, "{v}");
        assert!(v["handles"].is_null());
        assert_eq!(v["identity"]["role"], "main");
        let conn = rusqlite::Connection::open(&path).unwrap();
        let phase: String = conn
            .query_row("SELECT phase FROM resource_deep_snapshots", [], |r| r.get(0))
            .unwrap();
        assert_eq!(phase, "manual");
        let _ = std::fs::remove_file(&path);
    }

    // C2: 结束边界为毫秒半开区间，亚毫秒余数必须向上取整，非法范围返回明确错误
    #[test]
    fn c2_exclusive_end_rounds_up_and_range_is_validated() {
        let with_nanos = chrono::DateTime::parse_from_rfc3339("2026-12-15T10:00:00.123456789Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(end_ms_exclusive(with_nanos), with_nanos.timestamp_millis() + 1);
        let whole = chrono::DateTime::parse_from_rfc3339("2026-12-15T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(end_ms_exclusive(whole), whole.timestamp_millis());
        let removed = whole + Duration::nanoseconds(1);
        assert_eq!(end_ms_exclusive(removed), whole.timestamp_millis() + 1);
        let err = range_ms(
            Some("2026-12-15T10:00:01Z"),
            Some("2026-12-15T10:00:00Z"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("开始时间必须早于结束时间"));
    }
}
