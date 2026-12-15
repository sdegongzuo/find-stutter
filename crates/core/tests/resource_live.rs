//! Real Windows process acceptance for resource anomaly tracking.
//! Uses a separate database under D:\Temp and lowered thresholds.

use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use find_stutter_core::collector::Collector;
use find_stutter_core::resource_store::{self, EventFilter};
use find_stutter_core::resource_track::{IngestInput, ResourceTracker};
use find_stutter_core::types::ResourceTrackConfig;
use rusqlite::Connection;
use serde_json::Value;

static LOCK: Mutex<()> = Mutex::new(());

fn lock() -> std::sync::MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn cfg() -> ResourceTrackConfig {
    ResourceTrackConfig {
        post_secs: 2,
        retain_secs: 30,
        process_handle_growth: 80,
        process_handle_window_ms: 4_000,
        system_handle_growth: 1_000_000,
        system_handle_drop: 1_000_000,
        app_handle_growth: 100,
        process_handle_high: 1_000_000,
        process_commit_growth_bytes: 8 * 1024 * 1024,
        process_commit_window_ms: 4_000,
        system_avail_drop_bytes: u64::MAX / 4,
        process_thread_growth: 10_000,
        sustained_windows: 3,
        sustained_window_ms: 700,
        flush_interval_ms: 0,
        max_sample_gap_ms: 8_000,
        merge_gap_ms: 4_000,
        ..ResourceTrackConfig::default()
    }
}

fn db_path(name: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(r"D:\Temp\find-stutter-resource-tests");
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(format!("{name}-{}.db", std::process::id()))
}

struct Session {
    tracker: ResourceTracker,
    collector: Collector,
    sample_us: Vec<u128>,
}

impl Session {
    fn new() -> Self {
        Self {
            tracker: ResourceTracker::new(cfg()),
            collector: Collector::new(),
            sample_us: Vec::new(),
        }
    }

    fn pump(&mut self, secs: f64) {
        let start = Instant::now();
        while start.elapsed().as_secs_f64() < secs {
            let began = Instant::now();
            let sample = self.collector.collect_tracking(false, false);
            self.tracker.ingest(IngestInput {
                ts_ms: sample.timestamp.timestamp_millis(),
                processes_ok: self.collector.processes_ok(),
                rows: self.collector.process_rows(),
                cpu: self.collector.process_cpu(),
                cpu_known: self.collector.process_cpu_known(),
                sys_handles: self.collector.sys_handles(),
                sys_avail_bytes: self.collector.sys_avail_bytes(),
                sys_commit_bytes: self.collector.sys_commit_bytes(),
                process_count: self.collector.sampled_process_count(),
            });
            self.sample_us.push(began.elapsed().as_micros());
            thread::sleep(Duration::from_millis(200));
        }
    }

    fn save(mut self, path: &std::path::Path) -> (Connection, Vec<u128>) {
        self.tracker.shutdown(chrono::Utc::now().timestamp_millis());
        let conn = Connection::open(path).unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        for snap in self.tracker.take_snapshots() {
            resource_store::apply_snapshot(&conn, &snap).unwrap();
        }
        (conn, self.sample_us)
    }
}

fn fixture() -> Command {
    let exe = env!("CARGO_BIN_EXE_resource_fixture");
    let mut cmd = Command::new(exe);
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    cmd
}

fn actor_by_pid(conn: &Connection, pid: u32) -> Value {
    let listed = resource_store::events_json(
        conn,
        &EventFilter {
            from_ms: 0,
            to_ms: i64::MAX,
            name: Some("resource_fixture".into()),
            kind: None,
            limit: 20,
        },
    )
    .unwrap();
    let events = listed["events"].as_array().cloned().unwrap_or_default();
    assert!(!events.is_empty(), "no resource event for resource-fixture: {listed}");
    for event in events {
        let id = event["id"].as_i64().unwrap();
        let detail = resource_store::event_detail_json(conn, id).unwrap();
        if let Some(actor) = detail["actors"].as_array().and_then(|rows| {
            rows.iter().find(|row| row["identity"]["pid"].as_i64() == Some(pid as i64)).cloned()
        }) {
            let mut out = actor;
            out["event_id"] = event["id"].clone();
            out["event_status"] = event["status"].clone();
            return out;
        }
    }
    panic!("pid {pid} was not in a resource-fixture event: {listed}");
}

fn growth_of(actor: &Value, metric: &str) -> i64 {
    actor[metric]["growth"].as_i64().unwrap_or(0)
}

#[test]
// C2: 低资源进程退出后仍能按句柄暴涨找回，并保留释放与恢复记录。
fn exited_low_resource_process_is_found_after_it_quits() {
    let _guard = lock();
    let path = db_path("handles");
    let _ = std::fs::remove_file(&path);
    let mut session = Session::new();
    session.pump(1.2);
    let mut child = fixture()
        .args(["handles", "--count", "400", "--hold-ms", "1600", "--release", "--after-ms", "500"])
        .spawn()
        .unwrap();
    let pid = child.id();
    session.pump(2.2);
    let status = child.wait().unwrap();
    assert!(status.success());
    session.pump(2.6);
    let (conn, samples) = session.save(&path);
    let actor = actor_by_pid(&conn, pid);
    assert_eq!(actor["identity"]["name"].as_str().unwrap().to_ascii_lowercase(), "resource_fixture.exe");
    assert_eq!(actor["exited"], true);
    assert!(actor["born_in_window"] == true || growth_of(&actor, "handles") >= 300, "{actor}");
    assert!(growth_of(&actor, "handles") >= 300, "handle growth too small: {actor}");
    assert!(actor["handles"]["peak"].as_i64().unwrap() >= actor["handles"]["start"].as_i64().unwrap_or(0));
    let released = actor["handles"]["released"].as_i64().unwrap_or(0)
        + actor["handles"]["released_on_exit"].as_i64().unwrap_or(0);
    assert!(released >= 300, "release not visible: {actor}");
    assert_eq!(actor["parent"]["pid"].as_i64(), Some(std::process::id() as i64));
    assert_eq!(actor["parent"]["link"], "observed");
    let id = actor["event_id"].as_i64().unwrap();
    let created = actor["identity"]["created_at_100ns"].as_i64().unwrap() as u64;
    let series = resource_store::series_json(&conn, id, None, Some(pid), Some(created as i64)).unwrap();
    assert_eq!(series["found"], true);
    assert!(series["points"].as_array().unwrap().len() >= 3, "{series}");
    let recovery = resource_store::recovery_json(&conn, id).unwrap();
    assert_eq!(recovery["exited"], true);
    let (sql_growth, sql_peak): (i64, i64) = conn
        .query_row(
            "SELECT handles_growth, handles_peak FROM resource_anomaly_actors a
             JOIN process_instances i ON i.id = a.instance_id
             WHERE a.event_id=?1 AND i.pid=?2",
            rusqlite::params![id, pid],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(growth_of(&actor, "handles"), sql_growth);
    assert_eq!(actor["handles"]["peak"].as_i64().unwrap(), sql_peak);
    let mut sorted = samples.clone();
    sorted.sort_unstable();
    let p95 = sorted[(sorted.len() as f64 * 0.95) as usize];
    eprintln!(
        "handle-scenario samples={} avg_us={} p95_us={} max_us={}",
        samples.len(),
        samples.iter().sum::<u128>() / samples.len().max(1) as u128,
        p95,
        sorted.last().copied().unwrap_or(0)
    );
}

#[test]
// C2: 分阶段增长、内存、子进程和同名进程都要能分别归因。
fn staged_growth_memory_children_and_same_name() {
    let _guard = lock();
    let path = db_path("more");
    let _ = std::fs::remove_file(&path);
    let mut session = Session::new();
    session.pump(1.0);

    let mut staged = fixture()
        .args(["staged", "--step", "100", "--steps", "3", "--interval-ms", "700", "--release"])
        .spawn()
        .unwrap();
    let staged_pid = staged.id();
    session.pump(3.2);
    let _ = staged.wait();

    let mut mem = fixture()
        .args(["memory", "--mb", "48", "--hold-ms", "1200", "--release"])
        .spawn()
        .unwrap();
    let mem_pid = mem.id();
    session.pump(2.4);
    let _ = mem.wait();

    let mut kids = fixture()
        .args(["children", "--count", "3", "--handles", "70", "--hold-ms", "1200"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    session.pump(1.5);
    let _ = kids.wait();
    session.pump(2.2);

    let mut twins = fixture()
        .args(["same-name", "--count", "180", "--hold-ms", "1200"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let twins_out = twins.stdout.take();
    session.pump(2.0);
    let _ = twins.wait();
    session.pump(2.4);

    let (conn, _) = session.save(&path);
    let staged_actor = actor_by_pid(&conn, staged_pid);
    assert!(growth_of(&staged_actor, "handles") >= 200, "{staged_actor}");
    assert_eq!(staged_actor["exited"], true);

    let mem_actor = actor_by_pid(&conn, mem_pid);
    assert!(growth_of(&mem_actor, "commit_bytes") >= 32 * 1024 * 1024, "{mem_actor}");
    assert_eq!(mem_actor["exited"], true);

    let listed = resource_store::events_json(
        &conn,
        &EventFilter {
            from_ms: 0,
            to_ms: i64::MAX,
            name: Some("resource_fixture".into()),
            kind: None,
            limit: 20,
        },
    )
    .unwrap();
    let mut fixture_pids = Vec::new();
    for event in listed["events"].as_array().unwrap() {
        let detail = resource_store::event_detail_json(&conn, event["id"].as_i64().unwrap()).unwrap();
        for actor in detail["actors"].as_array().unwrap() {
            if actor["identity"]["name"].as_str().unwrap_or("").eq_ignore_ascii_case("resource_fixture.exe") {
                fixture_pids.push(actor["identity"]["pid"].as_i64().unwrap());
            }
        }
    }
    assert!(fixture_pids.len() >= 4, "expected parent, children and twins, got {fixture_pids:?}");
    let unique: std::collections::BTreeSet<_> = fixture_pids.iter().copied().collect();
    assert!(unique.len() >= 4, "same-name instances collapsed: {fixture_pids:?}");
    let _ = twins_out;
}

#[test]
// C2: 父进程退出后子进程仍可归因到正确的父进程。
fn parent_exit_leaves_the_child_attributable() {
    let _guard = lock();
    let path = db_path("parent-exit");
    let _ = std::fs::remove_file(&path);
    let mut session = Session::new();
    session.pump(1.0);
    let mut parent = fixture()
        .args(["children", "--count", "1", "--handles", "220", "--hold-ms", "4500", "--parent-exit-first"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let parent_pid = parent.id();
    let mut stdout = parent.stdout.take().unwrap();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(6) {
        session.pump(0.4);
    }
    let _ = parent.wait();
    let mut text = String::new();
    use std::io::Read;
    stdout.read_to_string(&mut text).unwrap();
    let child_pid: u32 = text
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("parent=")?;
            let (_, ids) = rest.split_once(" children=")?;
            ids.split(',').next()?.trim().parse().ok()
        })
        .unwrap_or_else(|| panic!("child pid line missing: {text}"));
    session.pump(3.0);
    let (conn, _) = session.save(&path);
    let child = actor_by_pid(&conn, child_pid);
    assert!(growth_of(&child, "handles") >= 150, "{child}");
    assert_eq!(child["parent"]["pid"].as_i64(), Some(parent_pid as i64));
}

// C2: 拥有大量同级进程的应用短暂资源暴涨后退出，仍能准确找回该应用进程。
#[test]
fn crowded_app_spike_is_found_after_it_exits() {
    let _guard = lock();
    let path = db_path("crowded");
    let _ = std::fs::remove_file(&path);
    let mut session = Session::new();
    session.pump(1.0);
    let mut app = fixture()
        .args([
            "siblings",
            "--count",
            "110",
            "--handles",
            "500",
            "--spike-ms",
            "900",
            "--hold-ms",
            "2600",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = app.id();
    let deadline = Instant::now() + Duration::from_secs(15);
    while app.try_wait().unwrap().is_none() && Instant::now() < deadline {
        session.pump(0.2);
    }
    let status = app.wait().unwrap();
    assert!(status.success());
    session.pump(2.8);
    let (conn, _) = session.save(&path);
    let actor = actor_by_pid(&conn, pid);
    assert_eq!(actor["exited"], true);
    assert!(growth_of(&actor, "handles") >= 400, "crowded app lost its spike: {actor}");
    let released = actor["handles"]["released_on_exit"].as_i64().unwrap_or(0);
    assert!(released >= 400, "exit release not visible: {actor}");
    let id = actor["event_id"].as_i64().unwrap();
    let detail = resource_store::event_detail_json(&conn, id).unwrap();
    assert_eq!(detail["event"]["trigger"]["missing_subjects"], 0, "{detail}");
}
