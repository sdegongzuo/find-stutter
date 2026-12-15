use crate::resource_history::{
    decode_minute, encode_minute, ClosedMinute, DecodedMinute, DecodedProc, Level,
};
use crate::resource_track::{
    decode_process_series, decode_system_series, PersistActor, PersistSnapshot,
};
use crate::types::ResourceTrackConfig;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

// C2: 写库持续失败时最多留这么多待写事件重试，避免内存无限增长。
const MAX_PENDING_WRITES: usize = 128;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS process_instances (
    id INTEGER PRIMARY KEY,
    pid INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    generation INTEGER NOT NULL,
    creation_known INTEGER NOT NULL,
    name TEXT NOT NULL,
    parent_pid INTEGER,
    parent_created_at INTEGER,
    parent_known INTEGER NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pi_key ON process_instances(pid, created_at, generation);
CREATE INDEX IF NOT EXISTS idx_pi_name ON process_instances(name);
CREATE INDEX IF NOT EXISTS idx_pi_pid ON process_instances(pid);
CREATE TABLE IF NOT EXISTS resource_anomaly_events (
    id INTEGER PRIMARY KEY,
    track_key TEXT NOT NULL UNIQUE,
    prev_track_key TEXT,
    started_ms INTEGER NOT NULL,
    triggered_ms INTEGER NOT NULL,
    last_triggered_ms INTEGER,
    peak_ms INTEGER,
    peak_metric TEXT,
    ended_ms INTEGER,
    recovered_ms INTEGER,
    coverage_start_ms INTEGER,
    coverage_end_ms INTEGER,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    patterns TEXT NOT NULL,
    metrics TEXT NOT NULL,
    trigger_json TEXT NOT NULL,
    complete INTEGER NOT NULL,
    truncated INTEGER NOT NULL,
    segment_index INTEGER NOT NULL,
    sys_handles_start INTEGER,
    sys_handles_peak INTEGER,
    sys_handles_end INTEGER,
    sys_avail_start INTEGER,
    sys_avail_low INTEGER,
    sys_avail_end INTEGER,
    sys_commit_start INTEGER,
    sys_commit_peak INTEGER,
    sys_commit_end INTEGER,
    unattributed_handles INTEGER,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rae_triggered ON resource_anomaly_events(triggered_ms);
CREATE INDEX IF NOT EXISTS idx_rae_kind ON resource_anomaly_events(kind);
CREATE TABLE IF NOT EXISTS resource_anomaly_actors (
    event_id INTEGER NOT NULL REFERENCES resource_anomaly_events(id) ON DELETE CASCADE,
    instance_id INTEGER NOT NULL,
    role TEXT NOT NULL,
    parent_instance_id INTEGER,
    parent_link TEXT NOT NULL,
    exited INTEGER NOT NULL,
    recovered INTEGER NOT NULL,
    born_in_window INTEGER NOT NULL,
    data_complete INTEGER NOT NULL,
    attribution TEXT NOT NULL,
    handles_start INTEGER,
    handles_peak INTEGER,
    handles_end INTEGER,
    handles_peak_ms INTEGER,
    handles_growth INTEGER,
    handles_released INTEGER,
    handles_released_on_exit INTEGER,
    commit_start INTEGER,
    commit_peak INTEGER,
    commit_end INTEGER,
    commit_peak_ms INTEGER,
    commit_growth INTEGER,
    commit_released INTEGER,
    commit_released_on_exit INTEGER,
    threads_start INTEGER,
    threads_peak INTEGER,
    threads_end INTEGER,
    threads_peak_ms INTEGER,
    threads_growth INTEGER,
    threads_released INTEGER,
    ws_start INTEGER,
    ws_peak INTEGER,
    ws_end INTEGER,
    private_ws_start INTEGER,
    private_ws_peak INTEGER,
    private_ws_end INTEGER,
    cpu_peak_x100 INTEGER,
    tree_handles_peak INTEGER,
    tree_handles_peak_ms INTEGER,
    tree_handles_growth INTEGER,
    tree_commit_peak INTEGER,
    tree_commit_peak_ms INTEGER,
    tree_commit_growth INTEGER,
    rank_handles INTEGER,
    PRIMARY KEY (event_id, instance_id)
);
CREATE INDEX IF NOT EXISTS idx_raa_instance ON resource_anomaly_actors(instance_id);
CREATE TABLE IF NOT EXISTS resource_anomaly_series (
    event_id INTEGER NOT NULL REFERENCES resource_anomaly_events(id) ON DELETE CASCADE,
    instance_id INTEGER NOT NULL,
    codec INTEGER NOT NULL,
    blob BLOB NOT NULL,
    PRIMARY KEY (event_id, instance_id)
);
CREATE TABLE IF NOT EXISTS resource_minute_blocks (
    minute_ms INTEGER PRIMARY KEY,
    flags INTEGER NOT NULL,
    ticks INTEGER NOT NULL,
    codec INTEGER NOT NULL,
    process_count INTEGER NOT NULL,
    blob BLOB NOT NULL
);
";

pub fn ensure_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(SCHEMA)?;
    // C2: 旧库升级时补上新语义列，历史事件保留为空而不是丢库。
    ensure_column(conn, "last_triggered_ms", "INTEGER")?;
    ensure_column(conn, "peak_metric", "TEXT")?;
    ensure_column(conn, "recovered_ms", "INTEGER")?;
    ensure_column(conn, "coverage_start_ms", "INTEGER")?;
    ensure_column(conn, "coverage_end_ms", "INTEGER")?;
    Ok(())
}

fn ensure_column(conn: &Connection, column: &str, decl: &str) -> anyhow::Result<()> {
    if conn.prepare(&format!("SELECT {column} FROM resource_anomaly_events LIMIT 1")).is_ok() {
        return Ok(());
    }
    conn.execute_batch(&format!("ALTER TABLE resource_anomaly_events ADD COLUMN {column} {decl}"))?;
    Ok(())
}

pub fn tables_ready(conn: &Connection) -> bool {
    conn.prepare("SELECT 1 FROM resource_anomaly_events LIMIT 1").is_ok()
}

pub fn finalize_interrupted(conn: &Connection) -> anyhow::Result<usize> {
    ensure_schema(conn)?;
    let now = Utc::now().timestamp_millis();
    let n = conn.execute(
        "UPDATE resource_anomaly_events
         SET status = 'interrupted', complete = 0,
             ended_ms = COALESCE(ended_ms, updated_ms), updated_ms = ?1
         WHERE ended_ms IS NULL AND status = 'ongoing'",
        [now],
    )?;
    Ok(n)
}

pub fn apply_snapshot(conn: &Connection, snap: &PersistSnapshot) -> anyhow::Result<i64> {
    ensure_schema(conn)?;
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO resource_anomaly_events (
            track_key, prev_track_key, started_ms, triggered_ms, last_triggered_ms,
            peak_ms, peak_metric, ended_ms, recovered_ms, coverage_start_ms, coverage_end_ms,
            kind, status, patterns, metrics, trigger_json, complete, truncated, segment_index,
            sys_handles_start, sys_handles_peak, sys_handles_end,
            sys_avail_start, sys_avail_low, sys_avail_end,
            sys_commit_start, sys_commit_peak, sys_commit_end,
            unattributed_handles, updated_ms
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30)
        ON CONFLICT(track_key) DO UPDATE SET
            prev_track_key=excluded.prev_track_key,
            started_ms=excluded.started_ms,
            triggered_ms=excluded.triggered_ms,
            last_triggered_ms=excluded.last_triggered_ms,
            peak_ms=excluded.peak_ms,
            peak_metric=excluded.peak_metric,
            ended_ms=excluded.ended_ms,
            recovered_ms=excluded.recovered_ms,
            coverage_start_ms=excluded.coverage_start_ms,
            coverage_end_ms=excluded.coverage_end_ms,
            kind=excluded.kind,
            status=excluded.status,
            patterns=excluded.patterns,
            metrics=excluded.metrics,
            trigger_json=excluded.trigger_json,
            complete=excluded.complete,
            truncated=excluded.truncated,
            segment_index=excluded.segment_index,
            sys_handles_start=excluded.sys_handles_start,
            sys_handles_peak=excluded.sys_handles_peak,
            sys_handles_end=excluded.sys_handles_end,
            sys_avail_start=excluded.sys_avail_start,
            sys_avail_low=excluded.sys_avail_low,
            sys_avail_end=excluded.sys_avail_end,
            sys_commit_start=excluded.sys_commit_start,
            sys_commit_peak=excluded.sys_commit_peak,
            sys_commit_end=excluded.sys_commit_end,
            unattributed_handles=excluded.unattributed_handles,
            updated_ms=excluded.updated_ms",
        params![
            snap.track_key,
            snap.prev_track_key,
            snap.started_ms,
            snap.triggered_ms,
            snap.last_triggered_ms,
            snap.peak_ms,
            snap.peak_metric,
            snap.ended_ms,
            snap.recovered_ms,
            snap.coverage_start_ms,
            snap.coverage_end_ms,
            snap.kind,
            snap.status,
            snap.patterns_json,
            snap.metrics_json,
            snap.trigger_json,
            snap.complete as i64,
            snap.truncated as i64,
            snap.segment_index,
            snap.sys_handles_start,
            snap.sys_handles_peak,
            snap.sys_handles_end,
            snap.sys_avail_start,
            snap.sys_avail_low,
            snap.sys_avail_end,
            snap.sys_commit_start,
            snap.sys_commit_peak,
            snap.sys_commit_end,
            snap.unattributed_handles,
            snap.updated_ms,
        ],
    )?;
    let event_id: i64 = tx.query_row(
        "SELECT id FROM resource_anomaly_events WHERE track_key = ?1",
        [&snap.track_key],
        |r| r.get(0),
    )?;
    let mut ids: Vec<(u32, u64, u32, i64)> = Vec::new();
    for actor in &snap.actors {
        let id = upsert_instance(&tx, actor)?;
        ids.push((actor.pid, actor.created_at, actor.generation, id));
    }
    tx.execute("DELETE FROM resource_anomaly_actors WHERE event_id = ?1", [event_id])?;
    tx.execute("DELETE FROM resource_anomaly_series WHERE event_id = ?1", [event_id])?;
    for actor in &snap.actors {
        let instance_id = ids
            .iter()
            .find(|row| row.0 == actor.pid && row.1 == actor.created_at && row.2 == actor.generation)
            .map(|row| row.3)
            .ok_or_else(|| anyhow::anyhow!("实例未写入"))?;
        let parent_instance_id = parent_instance_id(&tx, actor, &ids)?;
        tx.execute(
            "INSERT INTO resource_anomaly_actors (
                event_id, instance_id, role, parent_instance_id, parent_link,
                exited, recovered, born_in_window, data_complete, attribution,
                handles_start, handles_peak, handles_end, handles_peak_ms, handles_growth, handles_released, handles_released_on_exit,
                commit_start, commit_peak, commit_end, commit_peak_ms, commit_growth, commit_released, commit_released_on_exit,
                threads_start, threads_peak, threads_end, threads_peak_ms, threads_growth, threads_released,
                ws_start, ws_peak, ws_end, private_ws_start, private_ws_peak, private_ws_end,
                cpu_peak_x100, tree_handles_peak, tree_handles_peak_ms, tree_handles_growth,
                tree_commit_peak, tree_commit_peak_ms, tree_commit_growth, rank_handles
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                event_id,
                instance_id,
                actor.role,
                parent_instance_id,
                actor.parent_link,
                actor.exited as i64,
                actor.recovered as i64,
                actor.born_in_window as i64,
                actor.data_complete as i64,
                actor.attribution,
                actor.handles_start,
                actor.handles_peak,
                actor.handles_end,
                actor.handles_peak_ms,
                actor.handles_growth,
                actor.handles_released,
                actor.handles_released_on_exit,
                actor.commit_start,
                actor.commit_peak,
                actor.commit_end,
                actor.commit_peak_ms,
                actor.commit_growth,
                actor.commit_released,
                actor.commit_released_on_exit,
                actor.threads_start,
                actor.threads_peak,
                actor.threads_end,
                actor.threads_peak_ms,
                actor.threads_growth,
                actor.threads_released,
                actor.ws_start,
                actor.ws_peak,
                actor.ws_end,
                actor.private_ws_start,
                actor.private_ws_peak,
                actor.private_ws_end,
                actor.cpu_peak_x100,
                actor.tree_handles_peak,
                actor.tree_handles_peak_ms,
                actor.tree_handles_growth,
                actor.tree_commit_peak,
                actor.tree_commit_peak_ms,
                actor.tree_commit_growth,
                actor.rank_handles,
            ],
        )?;
    }
    for series in &snap.series {
        if let Some(instance_id) = ids.iter().find(|row| row.0 == series.pid && row.1 == series.created_at && row.2 == series.generation).map(|row| row.3) {
            tx.execute(
                "INSERT INTO resource_anomaly_series (event_id, instance_id, codec, blob) VALUES (?1,?2,1,?3)",
                params![event_id, instance_id, series.blob],
            )?;
        }
    }
    if !snap.system_series.is_empty() {
        tx.execute(
            "INSERT INTO resource_anomaly_series (event_id, instance_id, codec, blob) VALUES (?1,0,2,?2)",
            params![event_id, snap.system_series],
        )?;
    }
    tx.commit()?;
    Ok(event_id)
}

fn upsert_instance(conn: &Connection, actor: &PersistActor) -> anyhow::Result<i64> {
    conn.execute(
        "INSERT INTO process_instances (
            pid, created_at, generation, creation_known, name, parent_pid, parent_created_at, parent_known, first_seen_ms, last_seen_ms
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
        ON CONFLICT(pid, created_at, generation) DO UPDATE SET
            name=excluded.name,
            parent_pid=COALESCE(process_instances.parent_pid, excluded.parent_pid),
            parent_created_at=COALESCE(process_instances.parent_created_at, excluded.parent_created_at),
            parent_known=MAX(process_instances.parent_known, excluded.parent_known),
            first_seen_ms=MIN(process_instances.first_seen_ms, excluded.first_seen_ms),
            last_seen_ms=MAX(process_instances.last_seen_ms, excluded.last_seen_ms)",
        params![
            actor.pid,
            actor.created_at as i64,
            actor.generation,
            actor.creation_known as i64,
            actor.name,
            actor.parent_pid,
            actor.parent_created_at.map(|v| v as i64),
            actor.parent_known as i64,
            actor.first_seen_ms,
            actor.last_seen_ms,
        ],
    )?;
    let id = conn.query_row(
        "SELECT id FROM process_instances WHERE pid=?1 AND created_at=?2 AND generation=?3",
        params![actor.pid, actor.created_at as i64, actor.generation],
        |r| r.get(0),
    )?;
    Ok(id)
}

fn parent_instance_id(conn: &Connection, actor: &PersistActor, ids: &[(u32, u64, u32, i64)]) -> anyhow::Result<Option<i64>> {
    if !actor.parent_known {
        return Ok(None);
    }
    let (Some(pid), Some(created)) = (actor.parent_pid, actor.parent_created_at) else {
        return Ok(None);
    };
    if let Some(id) = ids.iter().find(|row| row.0 == pid && row.1 == created && row.2 == 0).map(|row| row.3) {
        return Ok(Some(id));
    }
    let id = conn
        .query_row(
            "SELECT id FROM process_instances WHERE pid=?1 AND created_at=?2 AND generation=0",
            params![pid, created as i64],
            |r| r.get(0),
        )
        .optional()?;
    Ok(id)
}

pub enum ResourceMsg {
    Anomaly(PersistSnapshot),
    Minute(ClosedMinute),
}

pub fn run_resource_writer(
    db: String,
    rx: std::sync::mpsc::Receiver<ResourceMsg>,
    ack: Option<std::sync::mpsc::Sender<Vec<String>>>,
) {
    let Ok(conn) = Connection::open(&db) else {
        log::warn!("resource writer could not open {db}");
        return;
    };
    let _ = conn.busy_timeout(std::time::Duration::from_secs(3));
    let _ = conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;",
    );
    if let Err(err) = ensure_schema(&conn) {
        log::warn!("resource schema init failed: {err}");
        return;
    }
    let mut pending: Vec<PersistSnapshot> = Vec::new();
    let mut reported = false;
    loop {
        let first = if pending.is_empty() {
            match rx.recv() {
                Ok(msg) => msg,
                Err(_) => break,
            }
        } else {
            // C2: 写库失败的事件留在内存里重试，恢复后仍能查到；不能只打一条 warn 就丢掉。
            match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(msg) => msg,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    write_pending(&conn, &mut pending, &ack, &mut reported);
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    write_pending(&conn, &mut pending, &ack, &mut reported);
                    break;
                }
            }
        };
        let mut batch = vec![first];
        while let Ok(more) = rx.try_recv() {
            batch.push(more);
        }
        let mut snaps = Vec::new();
        for msg in batch {
            match msg {
                ResourceMsg::Anomaly(snap) => snaps.push(snap),
                ResourceMsg::Minute(minute) => {
                    if let Err(err) = write_minute(&conn, &minute) {
                        log::warn!("minute history write failed: {err}");
                    }
                }
            }
        }
        let mut order = Vec::new();
        let mut map = std::collections::HashMap::new();
        for snap in snaps {
            if !map.contains_key(&snap.track_key) {
                order.push(snap.track_key.clone());
            }
            map.insert(snap.track_key.clone(), snap);
        }
        for key in order {
            if let Some(snap) = map.remove(&key) {
                pending.push(snap);
            }
        }
        write_pending(&conn, &mut pending, &ack, &mut reported);
    }
}

fn write_pending(
    conn: &Connection,
    pending: &mut Vec<PersistSnapshot>,
    ack: &Option<std::sync::mpsc::Sender<Vec<String>>>,
    reported: &mut bool,
) {
    if pending.is_empty() {
        return;
    }
    let mut failed = Vec::new();
    let mut written = Vec::new();
    for snap in std::mem::take(pending) {
        match apply_snapshot(conn, &snap) {
            Ok(_) => written.push(snap.track_key),
            Err(err) => {
                if !*reported {
                    log::warn!("resource snapshot write failed, will retry: {err}");
                    *reported = true;
                } else {
                    log::debug!("resource snapshot write retry failed: {err}");
                }
                failed.push(snap);
            }
        }
    }
    if failed.is_empty() {
        *reported = false;
    }
    let before = failed.len();
    failed = keep_failed_snapshots(failed);
    if failed.len() < before {
        log::warn!(
            "resource writer backlog over {MAX_PENDING_WRITES}, dropped {} in-progress snapshots",
            before - failed.len()
        );
    }
    *pending = failed;
    if !written.is_empty() {
        if let Some(tx) = ack {
            let _ = tx.send(written);
        }
    }
}

fn keep_failed_snapshots(failed: Vec<PersistSnapshot>) -> Vec<PersistSnapshot> {
    // C2: 同一事件只留最新一份。还在进行中的中间快照可以丢掉，已经结束的异常不能丢。
    let mut newest = std::collections::HashMap::new();
    for (i, snap) in failed.iter().enumerate() {
        newest.insert(snap.track_key.clone(), i);
    }
    let mut kept = Vec::new();
    for (i, snap) in failed.into_iter().enumerate() {
        if newest.get(&snap.track_key) == Some(&i) {
            kept.push(snap);
        }
    }
    while kept.len() > MAX_PENDING_WRITES {
        if let Some(pos) = kept.iter().position(|snap| snap.ended_ms.is_none()) {
            kept.remove(pos);
        } else {
            break;
        }
    }
    kept
}

pub fn cleanup(conn: &Connection, cfg: &ResourceTrackConfig) -> anyhow::Result<()> {
    if !tables_ready(conn) {
        return Ok(());
    }
    let now = Utc::now().timestamp_millis();
    let detail = now - cfg.detail_retention_days as i64 * 86_400_000;
    let summary = now - cfg.summary_retention_days as i64 * 86_400_000;
    conn.execute(
        "DELETE FROM resource_anomaly_series WHERE event_id IN (
            SELECT id FROM resource_anomaly_events WHERE triggered_ms < ?1
        )",
        [detail],
    )?;
    conn.execute(
        "DELETE FROM resource_anomaly_events WHERE triggered_ms < ?1",
        [summary],
    )?;
    conn.execute(
        "DELETE FROM process_instances WHERE last_seen_ms < ?1 AND id NOT IN (
            SELECT instance_id FROM resource_anomaly_actors
        )",
        [summary],
    )?;
    for _ in 0..1000 {
        let bytes: i64 = conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(blob)), 0) FROM resource_anomaly_series",
            [],
            |r| r.get(0),
        )?;
        if bytes <= cfg.max_series_bytes as i64 {
            break;
        }
        let old: Option<i64> = conn
            .query_row(
                "SELECT s.event_id FROM resource_anomaly_series s
                 JOIN resource_anomaly_events e ON e.id = s.event_id
                 ORDER BY e.triggered_ms ASC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(event_id) = old else { break };
        conn.execute(
            "DELETE FROM resource_anomaly_series WHERE event_id = ?1",
            [event_id],
        )?;
    }
    // C2: 分钟历史是体积大头。先按保留时间分批删，容量仍超限时从最旧的分钟继续删，不动异常摘要。
    let minute_cut = now - cfg.minute_retention_hours as i64 * 3_600_000;
    for _ in 0..8 {
        let n = conn.execute(
            "DELETE FROM resource_minute_blocks WHERE minute_ms IN (
                SELECT minute_ms FROM resource_minute_blocks WHERE minute_ms < ?1 ORDER BY minute_ms LIMIT 60
            )",
            [minute_cut],
        )?;
        if n == 0 {
            break;
        }
    }
    for _ in 0..40 {
        let bytes: i64 = conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(blob)), 0) FROM resource_minute_blocks",
            [],
            |r| r.get(0),
        )?;
        if bytes <= cfg.max_minute_bytes as i64 {
            break;
        }
        let n = conn.execute(
            "DELETE FROM resource_minute_blocks WHERE minute_ms IN (
                SELECT minute_ms FROM resource_minute_blocks ORDER BY minute_ms LIMIT 30
            )",
            [],
        )?;
        if n == 0 {
            break;
        }
    }
    Ok(())
}

pub fn write_minute(conn: &Connection, minute: &ClosedMinute) -> anyhow::Result<()> {
    ensure_schema(conn)?;
    let tx = conn.unchecked_transaction()?;
    let mut ids = std::collections::HashMap::new();
    for proc in &minute.procs {
        let id = upsert_proc(&tx, proc, minute.start_ms)?;
        if id > u32::MAX as i64 {
            anyhow::bail!("process instance id does not fit");
        }
        ids.insert(proc.key, id as u32);
    }
    let blob = encode_minute(minute, &ids);
    let flags = i64::from(minute.complete) | (i64::from(minute.gap) << 1);
    tx.execute(
        "INSERT INTO resource_minute_blocks (minute_ms, flags, ticks, codec, process_count, blob)
         VALUES (?1,?2,?3,1,?4,?5)
         ON CONFLICT(minute_ms) DO UPDATE SET
            flags=excluded.flags,
            ticks=excluded.ticks,
            process_count=excluded.process_count,
            blob=excluded.blob",
        params![minute.start_ms, flags, i64::from(minute.ticks), minute.procs.len() as i64, blob],
    )?;
    tx.commit()?;
    Ok(())
}

fn upsert_proc(conn: &Connection, proc: &crate::resource_history::ProcMinute, seen_ms: i64) -> anyhow::Result<i64> {
    let known = proc.key.created_at != 0;
    conn.execute(
        "INSERT INTO process_instances (
            pid, created_at, generation, creation_known, name,
            parent_pid, parent_created_at, parent_known, first_seen_ms, last_seen_ms
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
        ON CONFLICT(pid, created_at, generation) DO UPDATE SET
            name=excluded.name,
            parent_pid=COALESCE(process_instances.parent_pid, excluded.parent_pid),
            parent_created_at=COALESCE(process_instances.parent_created_at, excluded.parent_created_at),
            parent_known=MAX(process_instances.parent_known, excluded.parent_known),
            first_seen_ms=MIN(process_instances.first_seen_ms, excluded.first_seen_ms),
            last_seen_ms=MAX(process_instances.last_seen_ms, excluded.last_seen_ms)",
        params![
            proc.key.pid,
            proc.key.created_at as i64,
            proc.key.generation,
            i64::from(known),
            proc.name,
            proc.parent_pid,
            proc.parent_created_at.map(|v| v as i64),
            i64::from(proc.parent_known),
            seen_ms,
            seen_ms,
        ],
    )?;
    Ok(conn.query_row(
        "SELECT id FROM process_instances WHERE pid=?1 AND created_at=?2 AND generation=?3",
        params![proc.key.pid, proc.key.created_at as i64, proc.key.generation],
        |r| r.get(0),
    )?)
}

fn load_minutes(conn: &Connection, from_ms: i64, to_ms: i64) -> anyhow::Result<Vec<DecodedMinute>> {
    let mut stmt = conn.prepare(
        "SELECT blob FROM resource_minute_blocks WHERE minute_ms >= ?1 AND minute_ms < ?2 ORDER BY minute_ms",
    )?;
    let rows = stmt.query_map(params![from_ms, to_ms], |r| r.get::<_, Vec<u8>>(0))?;
    let mut out = Vec::new();
    for blob in rows {
        if let Some(minute) = decode_minute(&blob?) {
            out.push(minute);
        }
    }
    Ok(out)
}

fn instance_meta(conn: &Connection) -> anyhow::Result<std::collections::HashMap<i64, (String, u32, i64, u32)>> {
    let mut stmt = conn.prepare("SELECT id, name, pid, created_at, generation FROM process_instances")?;
    let rows = stmt.query_map([], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)? as u32, r.get::<_, i64>(3)?, r.get::<_, i64>(4)? as u32))
    })?;
    let mut map = std::collections::HashMap::new();
    for row in rows {
        let (id, name, pid, created, generation) = row?;
        map.insert(id, (name, pid, created, generation));
    }
    Ok(map)
}

fn metric_level<'a>(proc: &'a DecodedProc, metric: &str) -> &'a Level {
    match metric {
        "cpu" => &proc.cpu,
        "threads" => &proc.threads,
        "commit" => &proc.commit,
        "working_set" | "ws" => &proc.working_set,
        "private_ws" | "private" => &proc.private_ws,
        _ => &proc.handles,
    }
}

fn level_json(level: &Level) -> Value {
    json!({
        "first": level.first,
        "last": level.last,
        "min": level.min,
        "max": level.max,
        "peak_ms": level.peak_ms,
        "mean": level.mean(),
        "weight_ms": level.weight_ms,
        "samples": level.samples,
        "max_growth": if level.samples == 0 { Value::Null } else { json!(level.max_growth) },
        "max_drop": if level.samples == 0 { Value::Null } else { json!(level.max_drop) },
    })
}

fn minutes_ready(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resource_minute_blocks'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn no_minutes(query: &str) -> Value {
    json!({
        "precision": "minute",
        "source": "resource_minute_blocks",
        "query": query,
        "available": false,
        "minutes": 0,
        "rows": [],
        "points": [],
        "note": "还没有分钟记录。没有采到的时间不会被补成 0。",
    })
}

pub fn history_coverage_json(conn: &Connection) -> anyhow::Result<Value> {
    if !minutes_ready(conn) {
        return Ok(no_minutes("history_coverage"));
    }
    let (oldest, newest, count, bytes): (Option<i64>, Option<i64>, i64, i64) = conn.query_row(
        "SELECT MIN(minute_ms), MAX(minute_ms), COUNT(*), COALESCE(SUM(LENGTH(blob)), 0) FROM resource_minute_blocks",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    Ok(json!({
        "precision": "minute",
        "source": "resource_minute_blocks",
        "oldest_ms": oldest,
        "newest_ms": newest,
        "minutes": count,
        "blob_bytes": bytes,
        "includes_open_minute": false,
        "note": "当前这一分钟要等采样窗口结束，或服务每几秒覆盖写入的未完成块。缺失的分钟不会被补成 0。",
    }))
}

pub fn history_rank_json(
    conn: &Connection,
    from_ms: i64,
    to_ms: i64,
    metric: &str,
    name: Option<&str>,
    limit: usize,
) -> anyhow::Result<Value> {
    if !minutes_ready(conn) {
        return Ok(no_minutes("history_rank"));
    }
    let minutes = load_minutes(conn, from_ms, to_ms)?;
    let meta = instance_meta(conn)?;
    let mut merged: std::collections::HashMap<u32, (Level, u32, bool)> = std::collections::HashMap::new();
    for minute in &minutes {
        for proc in &minute.procs {
            let level = metric_level(proc, metric).clone();
            let entry = merged.entry(proc.instance_id).or_insert_with(|| (Level::absent(), 0, false));
            let combined = crate::resource_history::merge_levels(&[entry.0.clone(), level]);
            entry.0 = combined;
            entry.1 += proc.samples;
            entry.2 |= proc.exited;
        }
    }
    let mut rows: Vec<Value> = Vec::new();
    for (id, (level, samples, exited)) in &merged {
        let Some((name_s, pid, created, generation)) = meta.get(&(*id as i64)) else { continue };
        if let Some(filter) = name {
            if !name_s.to_ascii_lowercase().contains(&filter.to_ascii_lowercase()) && pid.to_string() != filter {
                continue;
            }
        }
        if level.samples == 0 {
            continue;
        }
        rows.push(json!({
            "instance_id": id,
            "pid": pid,
            "created_at": created,
            "generation": generation,
            "name": name_s,
            "samples": samples,
            "exited": exited,
            "metric": level_json(level),
        }));
    }
    rows.sort_by(|a, b| {
        let ga = a["metric"]["max_growth"].as_i64().unwrap_or(i64::MIN);
        let gb = b["metric"]["max_growth"].as_i64().unwrap_or(i64::MIN);
        gb.cmp(&ga)
    });
    rows.truncate(limit.max(1));
    Ok(json!({
        "precision": "minute",
        "from_ms": from_ms,
        "to_ms": to_ms,
        "metric": metric,
        "unit": metric_unit(metric),
        "aggregation": "weight_ms",
        "sort": "max_growth",
        "includes_exited": true,
        "minutes": minutes.len(),
        "rows": rows,
    }))
}

fn metric_unit(metric: &str) -> &'static str {
    match metric {
        "cpu" => "percent_x100",
        "commit" | "working_set" | "ws" | "private_ws" | "private" => "bytes",
        _ => "count",
    }
}

pub fn history_at_json(conn: &Connection, ts_ms: i64, limit: usize) -> anyhow::Result<Value> {
    if !minutes_ready(conn) {
        return Ok(no_minutes("history_at"));
    }
    let minute_ms = ts_ms.div_euclid(60_000) * 60_000;
    let blob: Option<Vec<u8>> = conn
        .query_row(
            "SELECT blob FROM resource_minute_blocks WHERE minute_ms = ?1",
            [minute_ms],
            |r| r.get(0),
        )
        .optional()?;
    let Some(blob) = blob else {
        return Ok(json!({
            "precision": "minute",
            "minute_ms": minute_ms,
            "available": false,
            "rows": [],
        }));
    };
    let Some(minute) = decode_minute(&blob) else {
        anyhow::bail!("minute blob cannot be read");
    };
    let meta = instance_meta(conn)?;
    let mut rows = Vec::new();
    for proc in &minute.procs {
        let Some((name, pid, created, generation)) = meta.get(&(proc.instance_id as i64)) else { continue };
        rows.push(json!({
            "instance_id": proc.instance_id,
            "pid": pid,
            "created_at": created,
            "generation": generation,
            "name": name,
            "samples": proc.samples,
            "exited": proc.exited,
            "gap": proc.gap,
            "handles": level_json(&proc.handles),
            "cpu": level_json(&proc.cpu),
            "threads": level_json(&proc.threads),
            "commit": level_json(&proc.commit),
            "working_set": level_json(&proc.working_set),
            "private_ws": level_json(&proc.private_ws),
            "read_bytes": if proc.io_reset && proc.read_bytes == 0 { Value::Null } else { json!(proc.read_bytes) },
            "write_bytes": if proc.io_reset && proc.write_bytes == 0 { Value::Null } else { json!(proc.write_bytes) },
        }));
    }
    rows.truncate(limit.max(1));
    Ok(json!({
        "precision": "minute",
        "minute_ms": minute.start_ms,
        "complete": minute.complete,
        "gap": minute.gap,
        "available": true,
        "note": "这是这一分钟的统计，不是某一秒的进程快照。",
        "rows": rows,
    }))
}

pub fn history_series_json(
    conn: &Connection,
    pid: u32,
    created_at: i64,
    generation: u32,
    from_ms: i64,
    to_ms: i64,
    metric: &str,
) -> anyhow::Result<Value> {
    if !minutes_ready(conn) {
        return Ok(no_minutes("history_series"));
    }
    let instance_id: Option<i64> = conn
        .query_row(
            "SELECT id FROM process_instances WHERE pid=?1 AND created_at=?2 AND generation=?3",
            params![pid, created_at, generation],
            |r| r.get(0),
        )
        .optional()?;
    let Some(instance_id) = instance_id else {
        return Ok(json!({
            "precision": "minute",
            "available": false,
            "points": [],
        }));
    };
    let minutes = load_minutes(conn, from_ms, to_ms)?;
    let mut points = Vec::new();
    for minute in &minutes {
        if let Some(proc) = minute.procs.iter().find(|p| p.instance_id == instance_id as u32) {
            let level = metric_level(proc, metric);
            points.push(json!({
                "minute_ms": minute.start_ms,
                "complete": minute.complete,
                "gap": proc.gap || minute.gap,
                "exited": proc.exited,
                "metric": level_json(level),
            }));
        }
    }
    Ok(json!({
        "precision": "minute",
        "pid": pid,
        "created_at": created_at,
        "generation": generation,
        "instance_id": instance_id,
        "metric": metric,
        "unit": metric_unit(metric),
        "from_ms": from_ms,
        "to_ms": to_ms,
        "points": points,
    }))
}

pub fn history_compare_json(
    conn: &Connection,
    a_ms: i64,
    b_ms: i64,
    metric: &str,
) -> anyhow::Result<Value> {
    if !minutes_ready(conn) {
        return Ok(no_minutes("history_compare"));
    }
    let a_minute = a_ms.div_euclid(60_000) * 60_000;
    let b_minute = b_ms.div_euclid(60_000) * 60_000;
    let load = |ms: i64| -> anyhow::Result<Option<DecodedMinute>> {
        let blob: Option<Vec<u8>> = conn
            .query_row("SELECT blob FROM resource_minute_blocks WHERE minute_ms=?1", [ms], |r| r.get(0))
            .optional()?;
        Ok(blob.as_deref().and_then(decode_minute))
    };
    let a = load(a_minute)?;
    let b = load(b_minute)?;
    let meta = instance_meta(conn)?;
    let mut ids = std::collections::BTreeSet::new();
    if let Some(m) = &a {
        ids.extend(m.procs.iter().map(|p| p.instance_id));
    }
    if let Some(m) = &b {
        ids.extend(m.procs.iter().map(|p| p.instance_id));
    }
    let mut rows = Vec::new();
    for id in ids {
        let left = a.as_ref().and_then(|minute| minute.procs.iter().find(|p| p.instance_id == id));
        let right = b.as_ref().and_then(|minute| minute.procs.iter().find(|p| p.instance_id == id));
        let Some((name, pid, created, generation)) = meta.get(&(id as i64)) else { continue };
        let status = match (left, right) {
            (Some(p), None) if p.exited => "exited",
            (Some(_), None) => "missing",
            (None, Some(_)) => "new",
            (Some(_), Some(_)) => "continued",
            (None, None) => continue,
        };
        let left_last = left.and_then(|p| metric_level(p, metric).last);
        let right_last = right.and_then(|p| metric_level(p, metric).last);
        let delta = match (left_last, right_last) {
            (Some(x), Some(y)) => Some(y - x),
            _ => None,
        };
        rows.push(json!({
            "instance_id": id,
            "pid": pid,
            "created_at": created,
            "generation": generation,
            "name": name,
            "status": status,
            "a_last": left_last,
            "b_last": right_last,
            "delta": delta,
            "a_exited": left.map(|p| p.exited).unwrap_or(false),
            "b_exited": right.map(|p| p.exited).unwrap_or(false),
        }));
    }
    rows.sort_by(|x, y| {
        let dx = x["delta"].as_i64().unwrap_or(i64::MIN);
        let dy = y["delta"].as_i64().unwrap_or(i64::MIN);
        dy.cmp(&dx)
    });
    Ok(json!({
        "precision": "minute",
        "metric": metric,
        "unit": metric_unit(metric),
        "a_minute_ms": a_minute,
        "b_minute_ms": b_minute,
        "a_available": a.is_some(),
        "b_available": b.is_some(),
        "note": "没有采样的一侧是 null，不会当成 0。exited 是这一分钟里已经退出；missing 是后一分钟没有这条记录，不能据此判断它降到了 0。",
        "rows": rows,
    }))
}

pub struct EventFilter {
    pub from_ms: i64,
    pub to_ms: i64,
    pub name: Option<String>,
    pub kind: Option<String>,
    pub limit: usize,
}

fn units() -> Value {
    json!({
        "handles": "count",
        "threads": "count",
        "memory": "bytes",
        "cpu": "percent",
        "cpu_x100": "percent_times_100",
        "disk_delta": "bytes",
        "time": "unix_ms"
    })
}

fn ms_text(ms: Option<i64>) -> Value {
    match ms.and_then(|ms| DateTime::<Utc>::from_timestamp_millis(ms)) {
        Some(dt) => json!(dt.to_rfc3339()),
        None => Value::Null,
    }
}

fn filetime_text(created_at: i64, known: bool) -> Value {
    if !known || created_at <= 0 {
        return Value::Null;
    }
    let unix = (created_at as u64 / 10_000_000).checked_sub(11_644_473_600);
    match unix.and_then(|s| DateTime::<Utc>::from_timestamp(s as i64, 0)) {
        Some(dt) => json!(dt.to_rfc3339()),
        None => Value::Null,
    }
}

pub fn events_json(conn: &Connection, filter: &EventFilter) -> anyhow::Result<Value> {
    if !tables_ready(conn) {
        return Ok(missing("resource_events"));
    }
    let name = filter.name.as_deref().map(escape_like);
    let kind = filter.kind.clone();
    let mut stmt = conn.prepare(
        "SELECT DISTINCT e.id, e.started_ms, e.triggered_ms, e.peak_ms, e.ended_ms, e.kind, e.status,
                e.patterns, e.metrics, e.complete, e.truncated, e.segment_index, e.prev_track_key,
                e.sys_handles_start, e.sys_handles_peak, e.sys_handles_end, e.unattributed_handles,
                e.last_triggered_ms, e.recovered_ms, e.coverage_start_ms, e.coverage_end_ms, e.peak_metric
         FROM resource_anomaly_events e
         LEFT JOIN resource_anomaly_actors a ON a.event_id = e.id
         LEFT JOIN process_instances i ON i.id = a.instance_id
         WHERE e.triggered_ms >= ?1 AND e.triggered_ms <= ?2
           AND (?3 IS NULL OR i.name LIKE ?3 ESCAPE '\\' COLLATE NOCASE)
           AND (?4 IS NULL OR e.kind = ?4 OR e.patterns LIKE '%' || ?4 || '%')
         ORDER BY e.triggered_ms DESC
         LIMIT ?5",
    )?;
    let rows = stmt.query_map(
        params![
            filter.from_ms,
            filter.to_ms,
            name,
            kind,
            filter.limit as i64,
        ],
        |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "started_ms": r.get::<_, i64>(1)?,
                "started_at": ms_text(Some(r.get(1)?)),
                "triggered_ms": r.get::<_, i64>(2)?,
                "triggered_at": ms_text(Some(r.get(2)?)),
                "peak_ms": r.get::<_, Option<i64>>(3)?,
                "peak_at": ms_text(r.get(3)?),
                "ended_ms": r.get::<_, Option<i64>>(4)?,
                "ended_at": ms_text(r.get(4)?),
                "kind": r.get::<_, String>(5)?,
                "status": r.get::<_, String>(6)?,
                "patterns": parse_json_text(&r.get::<_, String>(7)?),
                "metrics": parse_json_text(&r.get::<_, String>(8)?),
                "complete": r.get::<_, i64>(9)? != 0,
                "truncated": r.get::<_, i64>(10)? != 0,
                "segment_index": r.get::<_, i64>(11)?,
                "prev_track_key": r.get::<_, Option<String>>(12)?,
                "system_handles": {
                    "start": r.get::<_, Option<i64>>(13)?,
                    "peak": r.get::<_, Option<i64>>(14)?,
                    "end": r.get::<_, Option<i64>>(15)?,
                },
                "unattributed_handles": r.get::<_, Option<i64>>(16)?,
                "last_triggered_ms": r.get::<_, Option<i64>>(17)?,
                "recovered_ms": r.get::<_, Option<i64>>(18)?,
                "coverage": {
                    "start_ms": r.get::<_, Option<i64>>(19)?,
                    "end_ms": r.get::<_, Option<i64>>(20)?,
                },
                "peak_metric": r.get::<_, Option<String>>(21)?,
            }))
        },
    )?;
    let mut events = Vec::new();
    for row in rows {
        events.push(row?);
    }
    for event in &mut events {
        let id = event.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
        let subject: Option<String> = conn
            .query_row(
                "SELECT i.name FROM resource_anomaly_actors a
                 JOIN process_instances i ON i.id = a.instance_id
                 WHERE a.event_id=?1
                 ORDER BY CASE a.role WHEN 'subject' THEN 0 ELSE 1 END, a.instance_id
                 LIMIT 1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(obj) = event.as_object_mut() {
            obj.insert("subject".into(), json!(subject));
        }
    }
    Ok(json!({
        "ok": true,
        "query": "resource_events",
        "range": {"from_ms": filter.from_ms, "to_ms": filter.to_ms, "from": ms_text(Some(filter.from_ms)), "to": ms_text(Some(filter.to_ms))},
        "units": units(),
        "complete": true,
        "events": events,
    }))
}

pub fn event_detail_json(conn: &Connection, id: i64) -> anyhow::Result<Value> {
    if !tables_ready(conn) {
        return Ok(missing("resource_event"));
    }
    let Some(event) = load_event(conn, id)? else {
        return Ok(json!({"ok": true, "query": "resource_event", "found": false, "id": id, "units": units(), "complete": true}));
    };
    let actors = load_actors(conn, id)?;
    Ok(json!({
        "ok": true,
        "query": "resource_event",
        "found": true,
        "units": units(),
        "complete": event["complete"].clone(),
        "event": event,
        "actors": actors,
    }))
}

pub fn rank_json(conn: &Connection, id: i64, metric: &str) -> anyhow::Result<Value> {
    if !tables_ready(conn) {
        return Ok(missing("resource_rank"));
    }
    let actors = load_actors(conn, id)?;
    if actors.is_empty() && !event_exists(conn, id)? {
        return Ok(json!({"ok": true, "query": "resource_rank", "found": false, "id": id, "units": units()}));
    }
    let key = match metric {
        "commit" | "commit_bytes" => "commit_growth",
        "threads" => "threads_growth",
        "private_working_set" | "private_ws" => "private_ws_peak",
        _ => "handles_growth",
    };
    let mut ranked = actors;
    ranked.sort_by(|a, b| {
        let av = a.get(key).and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
        let bv = b.get(key).and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
        bv.cmp(&av)
    });
    Ok(json!({
        "ok": true,
        "query": "resource_rank",
        "found": true,
        "id": id,
        "metric": if key == "handles_growth" { "handles" } else { metric },
        "units": units(),
        "complete": ranked.iter().all(|a| a.get("data_complete").and_then(|v| v.as_bool()).unwrap_or(false)),
        "ranking_basis": "growth_over_the_event_not_sum_of_unaligned_peaks",
        "actors": ranked,
    }))
}

pub fn tree_json(conn: &Connection, id: i64) -> anyhow::Result<Value> {
    if !tables_ready(conn) {
        return Ok(missing("resource_tree"));
    }
    let Some(event) = load_event(conn, id)? else {
        return Ok(json!({"ok": true, "query": "resource_tree", "found": false, "id": id, "units": units()}));
    };
    let actors = load_actors(conn, id)?;
    let trees = build_forest(&actors);
    Ok(json!({
        "ok": true,
        "query": "resource_tree",
        "found": true,
        "id": id,
        "units": units(),
        "complete": event["complete"].clone(),
        "tree_basis": "aligned_sum_at_the_same_sample",
        "unattributed_handles": event["unattributed_handles"].clone(),
        "trees": trees,
    }))
}

pub fn series_json(conn: &Connection, id: i64, instance: Option<i64>, pid: Option<u32>, created_at: Option<i64>) -> anyhow::Result<Value> {
    if !tables_ready(conn) {
        return Ok(missing("resource_series"));
    }
    if !event_exists(conn, id)? {
        return Ok(json!({"ok": true, "query": "resource_series", "found": false, "id": id, "units": units()}));
    }
    let mut matches: Vec<(i64, String, i64, i64, i64)> = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT i.id, i.name, i.pid, i.created_at, i.generation, i.creation_known
         FROM resource_anomaly_actors a
         JOIN process_instances i ON i.id = a.instance_id
         WHERE a.event_id = ?1",
    )?;
    let rows = stmt.query_map([id], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
        ))
    })?;
    for row in rows {
        let (iid, name, ipid, created, generation, known) = row?;
        let hit = instance.is_some_and(|v| v == iid)
            || (instance.is_none() && pid.is_some_and(|p| p as i64 == ipid) && created_at.map(|c| c == created).unwrap_or(true));
        if hit {
            matches.push((iid, name.clone(), ipid, created, generation));
            let _ = known;
        }
    }
    if pid.is_some() && created_at.is_none() && matches.len() > 1 {
        return Ok(json!({
            "ok": true,
            "query": "resource_series",
            "found": true,
            "ambiguous": true,
            "id": id,
            "units": units(),
            "candidates": matches.iter().map(|(iid, name, ipid, created, generation)| json!({
                "instance_id": iid,
                "name": name,
                "pid": ipid,
                "created_at_100ns": created,
                "generation": generation,
            })).collect::<Vec<_>>(),
        }));
    }
    let Some((iid, name, ipid, created, generation)) = matches.first() else {
        return Ok(json!({"ok": true, "query": "resource_series", "found": false, "id": id, "units": units(), "complete": true}));
    };
    let blob: Option<Vec<u8>> = conn
        .query_row(
            "SELECT blob FROM resource_anomaly_series WHERE event_id=?1 AND instance_id=?2",
            params![id, iid],
            |r| r.get(0),
        )
        .optional()?;
    let points = blob.as_deref().and_then(decode_process_series).unwrap_or_default();
    let sys_blob: Option<Vec<u8>> = conn
        .query_row(
            "SELECT blob FROM resource_anomaly_series WHERE event_id=?1 AND instance_id=0",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    let system = sys_blob.as_deref().and_then(decode_system_series);
    Ok(json!({
        "ok": true,
        "query": "resource_series",
        "found": true,
        "ambiguous": false,
        "id": id,
        "units": units(),
        "complete": points.iter().all(|p| !p.gap_before),
        "identity": {
            "instance_id": iid,
            "name": name,
            "pid": ipid,
            "created_at_100ns": created,
            "created_at": filetime_text(*created, *created > 0),
            "generation": generation,
        },
        "points": points.iter().map(series_point_json).collect::<Vec<_>>(),
        "system_points": system.map(|rows| rows.iter().map(sys_point_json).collect::<Vec<_>>()),
    }))
}

pub fn recovery_json(conn: &Connection, id: i64) -> anyhow::Result<Value> {
    if !tables_ready(conn) {
        return Ok(missing("resource_recovery"));
    }
    let Some(event) = load_event(conn, id)? else {
        return Ok(json!({"ok": true, "query": "resource_recovery", "found": false, "id": id, "units": units()}));
    };
    let actors = load_actors(conn, id)?;
    let status = event.get("status").and_then(|v| v.as_str()).unwrap_or("");
    Ok(json!({
        "ok": true,
        "query": "resource_recovery",
        "found": true,
        "id": id,
        "units": units(),
        "complete": event["complete"].clone(),
        "status": status,
        "recording": event["ended_ms"].is_null(),
        "recovered": status == "recovered" || actors.iter().any(|a| a.get("recovered").and_then(|v| v.as_bool()).unwrap_or(false)),
        "exited": actors.iter().any(|a| a.get("exited").and_then(|v| v.as_bool()).unwrap_or(false)),
        "suspected_leak": event.get("kind").and_then(|v| v.as_str()) == Some("suspected_leak")
            || event.get("patterns").and_then(|v| v.as_array()).is_some_and(|arr| arr.iter().any(|p| p.as_str() == Some("suspected_leak"))),
        "insufficient": status == "insufficient" || status == "interrupted",
        "system_handles": event.get("system_handles").cloned().unwrap_or(Value::Null),
        "unattributed_handles": event.get("unattributed_handles").cloned().unwrap_or(Value::Null),
        "actors": actors.iter().map(|a| json!({
            "identity": a.get("identity"),
            "exited": a.get("exited"),
            "recovered": a.get("recovered"),
            "handles": a.get("handles"),
            "commit_bytes": a.get("commit_bytes"),
            "threads": a.get("threads"),
            "attribution": a.get("attribution"),
            "parent_link": a.get("parent_link"),
        })).collect::<Vec<_>>(),
    }))
}

fn missing(query: &str) -> Value {
    json!({
        "ok": false,
        "query": query,
        "complete": false,
        "error": "resource tables are not initialized",
    })
}

fn escape_like(raw: &str) -> String {
    let mut out = String::from('%');
    for ch in raw.chars() {
        if ch == '\\' || ch == '%' || ch == '_' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('%');
    out
}

fn parse_json_text(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or(Value::Null)
}

fn event_exists(conn: &Connection, id: i64) -> anyhow::Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM resource_anomaly_events WHERE id=?1",
        [id],
        |r| r.get(0),
    )?;
    Ok(n > 0)
}

fn load_event(conn: &Connection, id: i64) -> anyhow::Result<Option<Value>> {
    let row = conn.query_row(
        "SELECT id, track_key, prev_track_key, started_ms, triggered_ms, peak_ms, ended_ms, kind, status,
                patterns, metrics, trigger_json, complete, truncated, segment_index,
                sys_handles_start, sys_handles_peak, sys_handles_end,
                sys_avail_start, sys_avail_low, sys_avail_end,
                sys_commit_start, sys_commit_peak, sys_commit_end, unattributed_handles,
                last_triggered_ms, recovered_ms, coverage_start_ms, coverage_end_ms, peak_metric
         FROM resource_anomaly_events WHERE id=?1",
        [id],
        |r| {
            let started = r.get::<_, i64>(3)?;
            let triggered = r.get::<_, i64>(4)?;
            let peak = r.get::<_, Option<i64>>(5)?;
            let ended = r.get::<_, Option<i64>>(6)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "track_key": r.get::<_, String>(1)?,
                "prev_track_key": r.get::<_, Option<String>>(2)?,
                "started_ms": started,
                "started_at": ms_text(Some(started)),
                "triggered_ms": triggered,
                "triggered_at": ms_text(Some(triggered)),
                "peak_ms": peak,
                "peak_at": ms_text(peak),
                "ended_ms": ended,
                "ended_at": ms_text(ended),
                "kind": r.get::<_, String>(7)?,
                "status": r.get::<_, String>(8)?,
                "patterns": parse_json_text(&r.get::<_, String>(9)?),
                "metrics": parse_json_text(&r.get::<_, String>(10)?),
                "trigger": parse_json_text(&r.get::<_, String>(11)?),
                "complete": r.get::<_, i64>(12)? != 0,
                "truncated": r.get::<_, i64>(13)? != 0,
                "segment_index": r.get::<_, i64>(14)?,
                "system_handles": metric_triplet(r.get(15)?, r.get(16)?, r.get(17)?),
                "system_available_bytes": {
                    "start": r.get::<_, Option<i64>>(18)?,
                    "low": r.get::<_, Option<i64>>(19)?,
                    "end": r.get::<_, Option<i64>>(20)?,
                },
                "system_commit_bytes": metric_triplet(r.get(21)?, r.get(22)?, r.get(23)?),
                "unattributed_handles": r.get::<_, Option<i64>>(24)?,
                "last_triggered_ms": r.get::<_, Option<i64>>(25)?,
                "recovered_ms": r.get::<_, Option<i64>>(26)?,
                "coverage": {
                    "start_ms": r.get::<_, Option<i64>>(27)?,
                    "end_ms": r.get::<_, Option<i64>>(28)?,
                },
                "peak_metric": r.get::<_, Option<String>>(29)?,
            }))
        },
    ).optional()?;
    Ok(row)
}

fn metric_triplet(start: Option<i64>, peak: Option<i64>, end: Option<i64>) -> Value {
    let growth = start.zip(peak).map(|(s, p)| p - s);
    let released = peak.zip(end).map(|(p, e)| (p - e).max(0));
    json!({
        "start": start,
        "peak": peak,
        "end": end,
        "growth": growth,
        "released": released,
    })
}

fn load_actors(conn: &Connection, event_id: i64) -> anyhow::Result<Vec<Value>> {
    let mut stmt = conn.prepare(
        "SELECT i.id, i.pid, i.created_at, i.generation, i.creation_known, i.name,
                i.parent_pid, i.parent_created_at, i.parent_known, i.first_seen_ms, i.last_seen_ms,
                a.role, a.parent_instance_id, a.parent_link, a.exited, a.recovered, a.born_in_window,
                a.data_complete, a.attribution,
                a.handles_start, a.handles_peak, a.handles_end, a.handles_peak_ms, a.handles_growth, a.handles_released, a.handles_released_on_exit,
                a.commit_start, a.commit_peak, a.commit_end, a.commit_peak_ms, a.commit_growth, a.commit_released, a.commit_released_on_exit,
                a.threads_start, a.threads_peak, a.threads_end, a.threads_peak_ms, a.threads_growth, a.threads_released,
                a.ws_start, a.ws_peak, a.ws_end, a.private_ws_start, a.private_ws_peak, a.private_ws_end,
                a.cpu_peak_x100, a.tree_handles_peak, a.tree_handles_peak_ms, a.tree_handles_growth,
                a.tree_commit_peak, a.tree_commit_peak_ms, a.tree_commit_growth, a.rank_handles
         FROM resource_anomaly_actors a
         JOIN process_instances i ON i.id = a.instance_id
         WHERE a.event_id = ?1
         ORDER BY COALESCE(a.rank_handles, 100000), i.pid",
    )?;
    let rows = stmt.query_map([event_id], |r| {
        let created = r.get::<_, i64>(2)?;
        let known = r.get::<_, i64>(4)? != 0;
        let parent_created = r.get::<_, Option<i64>>(7)?;
        let parent_known = r.get::<_, i64>(8)? != 0;
        Ok(json!({
            "identity": {
                "instance_id": r.get::<_, i64>(0)?,
                "pid": r.get::<_, i64>(1)?,
                "created_at_100ns": created,
                "created_at": filetime_text(created, known),
                "creation_known": known,
                "generation": r.get::<_, i64>(3)?,
                "name": r.get::<_, String>(5)?,
            },
            "parent": {
                "pid": r.get::<_, Option<i64>>(6)?,
                "created_at_100ns": parent_created,
                "created_at": parent_created.map(|v| filetime_text(v, parent_known)).unwrap_or(Value::Null),
                "known": parent_known,
                "instance_id": r.get::<_, Option<i64>>(12)?,
                "link": r.get::<_, String>(13)?,
            },
            "role": r.get::<_, String>(11)?,
            "parent_link": r.get::<_, String>(13)?,
            "exited": r.get::<_, i64>(14)? != 0,
            "recovered": r.get::<_, i64>(15)? != 0,
            "born_in_window": r.get::<_, i64>(16)? != 0,
            "data_complete": r.get::<_, i64>(17)? != 0,
            "attribution": r.get::<_, String>(18)?,
            "first_seen_ms": r.get::<_, i64>(9)?,
            "last_seen_ms": r.get::<_, i64>(10)?,
            "handles": metric_full(r.get(19)?, r.get(20)?, r.get(21)?, r.get(22)?, r.get(23)?, r.get(24)?, r.get(25)?),
            "commit_bytes": metric_full(r.get(26)?, r.get(27)?, r.get(28)?, r.get(29)?, r.get(30)?, r.get(31)?, r.get(32)?),
            "threads": {
                "start": r.get::<_, Option<i64>>(33)?,
                "peak": r.get::<_, Option<i64>>(34)?,
                "end": r.get::<_, Option<i64>>(35)?,
                "peak_ms": r.get::<_, Option<i64>>(36)?,
                "growth": r.get::<_, Option<i64>>(37)?,
                "released": r.get::<_, Option<i64>>(38)?,
            },
            "working_set_bytes": {
                "start": r.get::<_, Option<i64>>(39)?,
                "peak": r.get::<_, Option<i64>>(40)?,
                "end": r.get::<_, Option<i64>>(41)?,
            },
            "private_working_set_bytes": {
                "start": r.get::<_, Option<i64>>(42)?,
                "peak": r.get::<_, Option<i64>>(43)?,
                "end": r.get::<_, Option<i64>>(44)?,
            },
            "cpu_peak_x100": r.get::<_, Option<i64>>(45)?,
            "tree_handles": {
                "peak": r.get::<_, Option<i64>>(46)?,
                "peak_ms": r.get::<_, Option<i64>>(47)?,
                "peak_at": ms_text(r.get(47)?),
                "growth": r.get::<_, Option<i64>>(48)?,
                "basis": if r.get::<_, Option<i64>>(46)?.is_some() { Value::String("aligned_sum".into()) } else { Value::Null },
            },
            "tree_commit_bytes": {
                "peak": r.get::<_, Option<i64>>(49)?,
                "peak_ms": r.get::<_, Option<i64>>(50)?,
                "growth": r.get::<_, Option<i64>>(51)?,
                "basis": if r.get::<_, Option<i64>>(49)?.is_some() { Value::String("aligned_sum".into()) } else { Value::Null },
            },
            "rank_at_peak": r.get::<_, Option<i64>>(52)?,
        }))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn metric_full(
    start: Option<i64>,
    peak: Option<i64>,
    end: Option<i64>,
    peak_ms: Option<i64>,
    growth: Option<i64>,
    released: Option<i64>,
    released_on_exit: Option<i64>,
) -> Value {
    json!({
        "start": start,
        "peak": peak,
        "end": end,
        "peak_ms": peak_ms,
        "peak_at": ms_text(peak_ms),
        "growth": growth,
        "released": released,
        "released_on_exit": released_on_exit,
    })
}

fn build_forest(actors: &[Value]) -> Vec<Value> {
    let mut child_ids: Vec<Vec<usize>> = vec![Vec::new(); actors.len()];
    let mut roots = Vec::new();
    for (i, actor) in actors.iter().enumerate() {
        let parent_id = actor.pointer("/parent/instance_id").and_then(|v| v.as_i64());
        let self_id = actor.pointer("/identity/instance_id").and_then(|v| v.as_i64());
        if let Some(pid) = parent_id {
            if let Some(pidx) = actors.iter().position(|a| a.pointer("/identity/instance_id").and_then(|v| v.as_i64()) == Some(pid)) {
                if pidx != i && self_id != Some(pid) {
                    child_ids[pidx].push(i);
                    continue;
                }
            }
        }
        roots.push(i);
    }
    roots.into_iter().map(|i| node_json(actors, &child_ids, i)).collect()
}

fn node_json(actors: &[Value], children: &[Vec<usize>], idx: usize) -> Value {
    let actor = &actors[idx];
    json!({
        "identity": actor.get("identity"),
        "role": actor.get("role"),
        "parent_link": actor.get("parent_link"),
        "attribution": actor.get("attribution"),
        "exited": actor.get("exited"),
        "recovered": actor.get("recovered"),
        "data_complete": actor.get("data_complete"),
        "own_handles": actor.get("handles"),
        "tree_handles": actor.get("tree_handles"),
        "own_commit_bytes": actor.get("commit_bytes"),
        "tree_commit_bytes": actor.get("tree_commit_bytes"),
        "threads": actor.get("threads"),
        "children": children.get(idx).map(|ids| ids.iter().map(|c| node_json(actors, children, *c)).collect::<Vec<_>>()).unwrap_or_default(),
    })
}

fn series_point_json(p: &crate::resource_track::SeriesPoint) -> Value {
    json!({
        "ts_ms": p.ts_ms,
        "at": ms_text(Some(p.ts_ms)),
        "cpu_percent": p.cpu_x100.map(|v| v as f64 / 100.0),
        "handles": p.handles,
        "threads": p.threads,
        "commit_bytes": p.commit,
        "working_set_bytes": p.working_set,
        "private_working_set_bytes": p.private_working_set,
        "read_delta_bytes": p.read_delta,
        "write_delta_bytes": p.write_delta,
        "gap_before": p.gap_before,
    })
}

fn sys_point_json(p: &crate::resource_track::SysSeriesPoint) -> Value {
    json!({
        "ts_ms": p.ts_ms,
        "at": ms_text(Some(p.ts_ms)),
        "handles": p.handles,
        "available_bytes": p.avail_bytes,
        "commit_bytes": p.commit_bytes,
        "gap_before": p.gap_before,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource_track::{IngestInput, ResourceTracker};
    use crate::types::{ResourceTrackConfig, StorageConfig};
    use crate::win32::TableProcess;
    use crate::Logger;
    use std::collections::{HashMap, HashSet};

    fn cfg() -> ResourceTrackConfig {
        ResourceTrackConfig {
            post_secs: 2,
            retain_secs: 30,
            process_handle_growth: 30,
            system_handle_growth: 100_000,
            system_handle_drop: 100_000,
            app_handle_growth: 100_000,
            process_handle_high: 1_000_000,
            process_commit_growth_bytes: u64::MAX / 4,
            system_avail_drop_bytes: u64::MAX / 4,
            process_thread_growth: 100_000,
            sustained_windows: 100,
            flush_interval_ms: 0,
            ..ResourceTrackConfig::default()
        }
    }

    fn row(pid: u32, created: u64, name: &str, handles: u32) -> TableProcess {
        TableProcess {
            pid,
            parent_pid: 0,
            name: name.into(),
            created_at: created,
            cpu_time_100ns: 0,
            working_set: 1024 * 1024,
            commit_bytes: 4096,
            private_working_set: 2048,
            handle_count: handles,
            thread_count: 2,
            read_bytes: 0,
            write_bytes: 0,
        }
    }

    fn feed(tr: &mut ResourceTracker, ts: i64, rows: &[TableProcess]) {
        let cpu = HashMap::new();
        let known = HashSet::new();
        tr.ingest(IngestInput {
            ts_ms: ts,
            processes_ok: true,
            rows,
            cpu: &cpu,
            cpu_known: &known,
            sys_handles: Some(1000),
            sys_avail_bytes: Some(8000),
            sys_commit_bytes: None,
            process_count: 40,
        });
    }

    fn closed_snapshot() -> PersistSnapshot {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = Utc::now().timestamp_millis() - 20_000;
        for i in 0..3 {
            feed(&mut tr, t0 + i * 1000, &[row(50, 100, "quiet.exe", 10)]);
        }
        feed(&mut tr, t0 + 3000, &[row(50, 100, "quiet.exe", 80)]);
        feed(&mut tr, t0 + 4000, &[row(50, 100, "quiet.exe", 12)]);
        feed(&mut tr, t0 + 5000, &[]);
        feed(&mut tr, t0 + 6000, &[]);
        tr.take_snapshots().into_iter().last().expect("closed snapshot")
    }

    fn ongoing_snapshot() -> PersistSnapshot {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = Utc::now().timestamp_millis() - 5_000;
        for i in 0..3 {
            feed(&mut tr, t0 + i * 1000, &[row(51, 101, "open.exe", 10)]);
        }
        feed(&mut tr, t0 + 3000, &[row(51, 101, "open.exe", 90)]);
        tr.take_snapshots().into_iter().last().expect("ongoing snapshot")
    }

    fn mem_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        conn
    }

    #[test]
    // C2: 旧库升级必须保留历史，重开也不能把仍在进行的事件误判为中断。
    fn old_database_keeps_history_and_later_open_does_not_interrupt() {
        let dir = std::path::PathBuf::from(r"D:\Temp\find-stutter-resource-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("migrate-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE samples (id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, cpu_usage REAL);
                 CREATE TABLE stutter_events (
                    id INTEGER PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    causes TEXT NOT NULL,
                    snapshot TEXT NOT NULL
                 );
                 INSERT INTO samples (timestamp, cpu_usage) VALUES ('2026-12-14T15:14:58Z', 3.5);
                 INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot)
                 VALUES ('2026-12-14T15:14:58Z', 120, 'low', '[]', '{}');",
            )
            .unwrap();
        }
        let mut storage = StorageConfig::default();
        storage.db_path = path.display().to_string();
        let logger = Logger::new(&storage).unwrap();
        let conn = Connection::open(&path).unwrap();
        let samples: i64 = conn.query_row("SELECT COUNT(*) FROM samples", [], |r| r.get(0)).unwrap();
        let cpu: f64 = conn.query_row("SELECT cpu_usage FROM samples", [], |r| r.get(0)).unwrap();
        let events: i64 = conn.query_row("SELECT COUNT(*) FROM stutter_events", [], |r| r.get(0)).unwrap();
        assert_eq!(samples, 1);
        assert_eq!(cpu, 3.5);
        assert_eq!(events, 1);
        assert!(tables_ready(&conn));
        let snap = ongoing_snapshot();
        assert!(snap.ended_ms.is_none(), "precondition: event still open");
        let id = apply_snapshot(&conn, &snap).unwrap();
        let status: String = conn
            .query_row("SELECT status FROM resource_anomaly_events WHERE id=?1", [id], |r| r.get(0))
            .unwrap();
        assert_eq!(status, "ongoing");
        drop(Logger::new(&storage).unwrap());
        let status: String = conn
            .query_row("SELECT status FROM resource_anomaly_events WHERE id=?1", [id], |r| r.get(0))
            .unwrap();
        assert_eq!(status, "ongoing");
        let n = logger.prepare_resource_track().unwrap();
        assert!(n >= 1);
        let status: String = conn
            .query_row("SELECT status FROM resource_anomaly_events WHERE id=?1", [id], |r| r.get(0))
            .unwrap();
        assert_eq!(status, "interrupted");
        let actors: i64 = conn
            .query_row("SELECT COUNT(*) FROM resource_anomaly_actors WHERE event_id=?1", [id], |r| r.get(0))
            .unwrap();
        assert!(actors >= 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    // C2: 保留策略先删明细曲线再删汇总事件，并限制曲线总字节。
    fn retention_drops_series_before_summaries_and_caps_bytes() {
        let conn = mem_conn();
        let snap = closed_snapshot();
        let id = apply_snapshot(&conn, &snap).unwrap();
        let now = Utc::now().timestamp_millis();
        conn.execute("UPDATE resource_anomaly_events SET triggered_ms=?1 WHERE id=?2", params![now - 10 * 86_400_000, id]).unwrap();
        let mut cfg = cfg();
        cfg.detail_retention_days = 7;
        cfg.summary_retention_days = 30;
        cfg.max_series_bytes = u64::MAX;
        cleanup(&conn, &cfg).unwrap();
        let series: i64 = conn.query_row("SELECT COUNT(*) FROM resource_anomaly_series WHERE event_id=?1", [id], |r| r.get(0)).unwrap();
        let events: i64 = conn.query_row("SELECT COUNT(*) FROM resource_anomaly_events WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert_eq!(series, 0);
        assert_eq!(events, 1);
        conn.execute("UPDATE resource_anomaly_events SET triggered_ms=?1 WHERE id=?2", params![now - 40 * 86_400_000, id]).unwrap();
        cleanup(&conn, &cfg).unwrap();
        let events: i64 = conn.query_row("SELECT COUNT(*) FROM resource_anomaly_events WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert_eq!(events, 0);

        let fresh = closed_snapshot();
        let id = apply_snapshot(&conn, &fresh).unwrap();
        cfg.max_series_bytes = 1;
        cfg.detail_retention_days = 7;
        cleanup(&conn, &cfg).unwrap();
        let series: i64 = conn.query_row("SELECT COUNT(*) FROM resource_anomaly_series WHERE event_id=?1", [id], |r| r.get(0)).unwrap();
        let events: i64 = conn.query_row("SELECT COUNT(*) FROM resource_anomaly_events WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert_eq!(series, 0);
        assert_eq!(events, 1);
    }

    #[test]
    // C2: CLI 查询 JSON 必须与库里的行一致，Agent 才能直接分析。
    fn query_json_matches_the_stored_row() {
        let conn = mem_conn();
        let snap = closed_snapshot();
        let id = apply_snapshot(&conn, &snap).unwrap();
        let (growth, peak, end, name): (i64, i64, i64, String) = conn
            .query_row(
                "SELECT a.handles_growth, a.handles_peak, a.handles_end, i.name
                 FROM resource_anomaly_actors a
                 JOIN process_instances i ON i.id = a.instance_id
                 WHERE a.event_id=?1 AND i.name='quiet.exe'",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        let detail = event_detail_json(&conn, id).unwrap();
        assert_eq!(detail["ok"], true);
        assert_eq!(detail["units"]["handles"], "count");
        assert_eq!(detail["units"]["memory"], "bytes");
        assert_eq!(detail["event"]["peak_metric"], "handles");
        assert!(detail["event"]["last_triggered_ms"].as_i64().is_some());
        assert!(detail["event"]["coverage"]["start_ms"].as_i64().is_some());
        let actor = detail["actors"].as_array().unwrap().iter().find(|a| a["identity"]["name"] == "quiet.exe").unwrap();
        assert_eq!(actor["handles"]["growth"], growth);
        assert_eq!(actor["handles"]["peak"], peak);
        assert_eq!(actor["handles"]["end"], end);
        assert_eq!(actor["identity"]["name"], name);
        assert_eq!(actor["exited"], true);
        let listed = events_json(
            &conn,
            &EventFilter {
                from_ms: 0,
                to_ms: i64::MAX,
                name: Some("quiet.exe".into()),
                kind: None,
                limit: 10,
            },
        )
        .unwrap();
        assert_eq!(listed["events"][0]["id"], id);
        let rank = rank_json(&conn, id, "handles").unwrap();
        assert_eq!(rank["actors"][0]["handles"]["growth"], growth);
        let tree = tree_json(&conn, id).unwrap();
        assert_eq!(tree["tree_basis"], "aligned_sum_at_the_same_sample");
        let series = series_json(&conn, id, None, Some(50), Some(100)).unwrap();
        assert_eq!(series["found"], true);
        assert!(series["points"].as_array().unwrap().len() >= 3);
        let recovery = recovery_json(&conn, id).unwrap();
        assert_eq!(recovery["exited"], true);
        let empty = Connection::open_in_memory().unwrap();
        let missing = events_json(&empty, &EventFilter { from_ms: 0, to_ms: 1, name: None, kind: None, limit: 1 }).unwrap();
        assert_eq!(missing["ok"], false);
        assert_eq!(missing["error"], "resource tables are not initialized");
    }

    // C2: 写库线程必须在事件真正落库后才回报已写，队列里的快照不能先被当成写成功。
    #[test]
    fn writer_acknowledges_only_after_the_event_is_stored() {
        let dir = std::path::PathBuf::from(r"D:\Temp\find-stutter-resource-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("writer-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (tx, rx) = std::sync::mpsc::channel();
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        let db = path.display().to_string();
        let handle = std::thread::spawn(move || run_resource_writer(db, rx, Some(ack_tx)));
        let snap = closed_snapshot();
        let key = snap.track_key.clone();
        tx.send(ResourceMsg::Anomaly(snap)).unwrap();
        let acked = ack_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("writer ack");
        assert!(acked.contains(&key));
        drop(tx);
        handle.join().unwrap();
        let conn = Connection::open(&path).unwrap();
        let stored: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM resource_anomaly_events WHERE track_key=?1",
                [&key],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored, 1);
        drop(conn);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    // C2: 分钟记录要能按同一进程对上增长，退出和没采到都不能写成 0。
    fn minute_rows_keep_growth_and_leave_missing_empty() {
        let dir = std::path::PathBuf::from(r"D:\Temp\find-stutter-resource-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("minute-roundtrip-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let conn = Connection::open(&path).unwrap();
        let mut hist = crate::resource_history::MinuteHistory::new(1000, 5000);
        let mut stayed = crate::resource_history::ProcSample {
            key: crate::resource_history::InstKey { pid: 4, created_at: 40, generation: 0 },
            name: "stay.exe".into(),
            parent_pid: None,
            parent_created_at: None,
            parent_known: false,
            cpu_x100: Some(100),
            handles: Some(10),
            threads: Some(2),
            commit: Some(1000),
            working_set: Some(800),
            private_ws: Some(700),
            read_delta: Some(0),
            write_delta: Some(0),
        };
        let mut gone = stayed.clone();
        gone.key.pid = 9;
        gone.key.created_at = 90;
        gone.name = "gone.exe".into();
        gone.handles = Some(30);
        hist.push(&crate::resource_history::HistoryTick {
            ts_ms: 1_000,
            gap: false,
            procs: vec![stayed.clone(), gone.clone()],
            sys_handles: Some(100),
            sys_avail: None,
            sys_commit: None,
        });
        stayed.handles = Some(40);
        hist.push(&crate::resource_history::HistoryTick {
            ts_ms: 2_000,
            gap: false,
            procs: vec![stayed.clone(), gone.clone()],
            sys_handles: Some(110),
            sys_avail: None,
            sys_commit: None,
        });
        hist.mark_exited(gone.key);
        stayed.handles = Some(100);
        let closed = hist
            .push(&crate::resource_history::HistoryTick {
                ts_ms: 61_000,
                gap: false,
                procs: vec![stayed.clone()],
                sys_handles: Some(120),
                sys_avail: None,
                sys_commit: None,
            })
            .unwrap();
        write_minute(&conn, &closed).unwrap();
        let open = hist.preview().unwrap();
        write_minute(&conn, &open).unwrap();
        let rank = history_rank_json(&conn, 0, 120_000, "handles", None, 10).unwrap();
        let stay = rank["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == "stay.exe")
            .unwrap();
        assert_eq!(stay["metric"]["max_growth"], 90);
        let cmp = history_compare_json(&conn, 1_000, 61_000, "handles").unwrap();
        let rows = cmp["rows"].as_array().unwrap();
        let stay_cmp = rows.iter().find(|row| row["name"] == "stay.exe").unwrap();
        assert_eq!(stay_cmp["status"], "continued");
        assert_eq!(stay_cmp["delta"], 60);
        let gone_cmp = rows.iter().find(|row| row["name"] == "gone.exe").unwrap();
        assert_eq!(gone_cmp["status"], "exited");
        assert!(gone_cmp["b_last"].is_null());
        let series = history_series_json(&conn, 4, 40, 0, 0, 120_000, "handles").unwrap();
        assert_eq!(series["points"].as_array().unwrap().len(), 2);
        let missing = history_series_json(&conn, 4, 41, 0, 0, 120_000, "handles").unwrap();
        assert_eq!(missing["available"], false);
        assert!(missing["points"].as_array().unwrap().is_empty());
        drop(conn);
        let _ = std::fs::remove_file(&path);
    }
}
