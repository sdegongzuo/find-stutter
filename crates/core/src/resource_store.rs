use crate::resource_history::{
    decode_minute, encode_minute, zlib_compress_lv3, zlib_decompress, zstd_compress_lv6,
    zstd_decompress, ClosedMinute, DecodedMinute, DecodedProc, InstKey, Level,
};
use crate::resource_trend::{diagnose_trend, TrendMetric, TrendPoint};
use crate::resource_track::{
    decode_process_series, decode_system_series, encode_process_series, encode_system_series,
    PersistActor, PersistSnapshot,
};
use crate::types::ResourceTrackConfig;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashMap;

// C2: 写库持续失败时最多留这么多待写事件重试，避免内存无限增长。
const MAX_PENDING_WRITES: usize = 128;
// C2: 同一个进程实例一小时内不重复写 process_instances，退出、首次见到或关闭收尾时仍要写。
const INSTANCE_FLUSH_GAP_MS: i64 = 3_600_000;
// C2: 进行中的异常只追加新点，攒到这么多点才固化成一块，避免每次 flush 重写整段曲线。
const SERIES_TAIL_POINTS: usize = 180;
const SERIES_TABLES: [&str; 4] = [
    "resource_anomaly_series",
    "resource_anomaly_series_chunk",
    "resource_anomaly_series_tail",
    "resource_anomaly_series_meta",
];
const CODEC_ZLIB_P1: i64 = 11;
const CODEC_ZLIB_S1: i64 = 12;
const CODEC_ZLIB_H1: i64 = 11;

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
    subject INTEGER NOT NULL DEFAULT 0,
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
-- C2: 进行中的异常每 5 秒重发一次快照。曲线按增量追加，只把新点写进小表，
-- 避免每次都把整段几十 KB 的曲线重新压一遍写一遍。
CREATE TABLE IF NOT EXISTS resource_anomaly_series_chunk (
    event_id INTEGER NOT NULL REFERENCES resource_anomaly_events(id) ON DELETE CASCADE,
    instance_id INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    codec INTEGER NOT NULL,
    blob BLOB NOT NULL,
    PRIMARY KEY (event_id, instance_id, seq)
);
CREATE TABLE IF NOT EXISTS resource_anomaly_series_tail (
    event_id INTEGER NOT NULL REFERENCES resource_anomaly_events(id) ON DELETE CASCADE,
    instance_id INTEGER NOT NULL,
    codec INTEGER NOT NULL,
    blob BLOB NOT NULL,
    PRIMARY KEY (event_id, instance_id)
);
CREATE TABLE IF NOT EXISTS resource_anomaly_series_meta (
    event_id INTEGER NOT NULL REFERENCES resource_anomaly_events(id) ON DELETE CASCADE,
    instance_id INTEGER NOT NULL,
    first_ts INTEGER NOT NULL,
    last_ts INTEGER NOT NULL,
    points INTEGER NOT NULL,
    seq INTEGER NOT NULL,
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
CREATE TABLE IF NOT EXISTS resource_hour_blocks (
    hour_ms INTEGER PRIMARY KEY,
    oldest_minute_ms INTEGER NOT NULL,
    newest_minute_ms INTEGER NOT NULL,
    minute_count INTEGER NOT NULL,
    codec INTEGER NOT NULL,
    blob BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_context_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms INTEGER NOT NULL,
    fg_pid INTEGER,
    fg_exe TEXT,
    fg_title TEXT,
    fg_minimized INTEGER NOT NULL DEFAULT 0,
    user_idle_ms INTEGER NOT NULL DEFAULT 0,
    interaction_state TEXT NOT NULL,
    visible_pids_json TEXT NOT NULL DEFAULT '[]',
    closed_pids_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_uce_ts ON usage_context_events(ts_ms);
CREATE TABLE IF NOT EXISTS usage_context_batch_dedup (
    batch_id TEXT PRIMARY KEY,
    created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ucbd_created ON usage_context_batch_dedup(created_ms);
CREATE TABLE IF NOT EXISTS resource_deep_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER REFERENCES resource_anomaly_events(id) ON DELETE CASCADE,
    instance_id INTEGER,
    pid INTEGER NOT NULL,
    ts_ms INTEGER NOT NULL,
    phase TEXT NOT NULL,
    mem_breakdown_json TEXT,
    handle_types_json TEXT,
    gui_objects_json TEXT,
    hot_threads_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_rds_event ON resource_deep_snapshots(event_id);
CREATE INDEX IF NOT EXISTS idx_rds_pid_ts ON resource_deep_snapshots(pid, ts_ms);
";

pub fn ensure_schema(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch(SCHEMA)?;
    // C1: 隐私策略与 epoch 和 usage_context_events 存在同一 SQLite，便于同事务原子提交。
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS service_privacy_policy (\
            id INTEGER PRIMARY KEY CHECK(id = 1),\
            policy_json TEXT NOT NULL,\
            epoch INTEGER NOT NULL,\
            initialized INTEGER NOT NULL DEFAULT 0\
        );",
    )?;
    // C2: 旧库升级时补上新语义列，历史事件保留为空而不是丢库。
    ensure_column(conn, "resource_anomaly_events", "last_triggered_ms", "INTEGER")?;
    ensure_column(conn, "resource_anomaly_events", "peak_metric", "TEXT")?;
    ensure_column(conn, "resource_anomaly_events", "recovered_ms", "INTEGER")?;
    ensure_column(conn, "resource_anomaly_events", "coverage_start_ms", "INTEGER")?;
    ensure_column(conn, "resource_anomaly_events", "coverage_end_ms", "INTEGER")?;
    ensure_column(conn, "resource_anomaly_actors", "subject", "INTEGER NOT NULL DEFAULT 0")?;
    // C2: 旧库补上进程路径、版本和结构化角色。缺的列保持空，不重写已有行。
    ensure_column(conn, "process_instances", "exe_path", "TEXT")?;
    ensure_column(conn, "process_instances", "file_version", "TEXT")?;
    ensure_column(conn, "process_instances", "role", "TEXT")?;
    ensure_column(conn, "process_instances", "framework", "TEXT")?;
    Ok(())
}

fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
    let Ok(mut stmt) = conn.prepare(&format!("PRAGMA table_info({table})")) else {
        return false;
    };
    let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(1)) else {
        return false;
    };
    rows.flatten().any(|name| name == column)
}

fn ensure_column(conn: &Connection, table: &str, column: &str, decl: &str) -> anyhow::Result<()> {
    if has_column(conn, table, column) {
        return Ok(());
    }
    conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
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
    let mut cache = InstanceWriteCache::default();
    apply_snapshot_cached(conn, snap, &mut cache)
}

pub fn apply_snapshot_cached(
    conn: &Connection,
    snap: &PersistSnapshot,
    cache: &mut InstanceWriteCache,
) -> anyhow::Result<i64> {
    ensure_schema(conn)?;
    let tx = conn.unchecked_transaction()?;
    let (event_id, touches) = apply_snapshot_in_tx(&tx, snap, cache)?;
    tx.commit()?;
    cache.accept(&touches);
    Ok(event_id)
}

fn apply_snapshot_in_tx(
    tx: &Connection,
    snap: &PersistSnapshot,
    cache: &InstanceWriteCache,
) -> anyhow::Result<(i64, Vec<InstanceTouch>)> {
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
    let mut touches: Vec<InstanceTouch> = Vec::new();
    for actor in &snap.actors {
        let touch = resolve_actor(tx, cache, actor)?;
        ids.push((actor.pid, actor.created_at, actor.generation, touch.id));
        touches.push(touch);
    }
    // C2: 保留已有参与者行并就地更新，只在参与者被移出事件时删除，避免每次 flush 重建全部索引页。
    let mut old_actor_ids: Vec<i64> = Vec::new();
    {
        let mut stmt = tx.prepare_cached("SELECT instance_id FROM resource_anomaly_actors WHERE event_id = ?1")?;
        let rows = stmt.query_map([event_id], |r| r.get::<_, i64>(0))?;
        for row in rows {
            old_actor_ids.push(row?);
        }
    }
    for old_id in old_actor_ids {
        if !ids.iter().any(|row| row.3 == old_id) {
            tx.execute(
                "DELETE FROM resource_anomaly_actors WHERE event_id = ?1 AND instance_id = ?2",
                params![event_id, old_id],
            )?;
            for table in SERIES_TABLES {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE event_id = ?1 AND instance_id = ?2"),
                    params![event_id, old_id],
                )?;
            }
        }
    }
    let mut upsert_actor = tx.prepare_cached(
        "INSERT INTO resource_anomaly_actors (
            event_id, instance_id, role, subject, parent_instance_id, parent_link,
            exited, recovered, born_in_window, data_complete, attribution,
            handles_start, handles_peak, handles_end, handles_peak_ms, handles_growth, handles_released, handles_released_on_exit,
            commit_start, commit_peak, commit_end, commit_peak_ms, commit_growth, commit_released, commit_released_on_exit,
            threads_start, threads_peak, threads_end, threads_peak_ms, threads_growth, threads_released,
            ws_start, ws_peak, ws_end, private_ws_start, private_ws_peak, private_ws_end,
            cpu_peak_x100, tree_handles_peak, tree_handles_peak_ms, tree_handles_growth,
            tree_commit_peak, tree_commit_peak_ms, tree_commit_growth, rank_handles
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(event_id, instance_id) DO UPDATE SET
            role=excluded.role,
            subject=excluded.subject,
            parent_instance_id=excluded.parent_instance_id,
            parent_link=excluded.parent_link,
            exited=excluded.exited,
            recovered=excluded.recovered,
            born_in_window=excluded.born_in_window,
            data_complete=excluded.data_complete,
            attribution=excluded.attribution,
            handles_start=excluded.handles_start,
            handles_peak=excluded.handles_peak,
            handles_end=excluded.handles_end,
            handles_peak_ms=excluded.handles_peak_ms,
            handles_growth=excluded.handles_growth,
            handles_released=excluded.handles_released,
            handles_released_on_exit=excluded.handles_released_on_exit,
            commit_start=excluded.commit_start,
            commit_peak=excluded.commit_peak,
            commit_end=excluded.commit_end,
            commit_peak_ms=excluded.commit_peak_ms,
            commit_growth=excluded.commit_growth,
            commit_released=excluded.commit_released,
            commit_released_on_exit=excluded.commit_released_on_exit,
            threads_start=excluded.threads_start,
            threads_peak=excluded.threads_peak,
            threads_end=excluded.threads_end,
            threads_peak_ms=excluded.threads_peak_ms,
            threads_growth=excluded.threads_growth,
            threads_released=excluded.threads_released,
            ws_start=excluded.ws_start,
            ws_peak=excluded.ws_peak,
            ws_end=excluded.ws_end,
            private_ws_start=excluded.private_ws_start,
            private_ws_peak=excluded.private_ws_peak,
            private_ws_end=excluded.private_ws_end,
            cpu_peak_x100=excluded.cpu_peak_x100,
            tree_handles_peak=excluded.tree_handles_peak,
            tree_handles_peak_ms=excluded.tree_handles_peak_ms,
            tree_handles_growth=excluded.tree_handles_growth,
            tree_commit_peak=excluded.tree_commit_peak,
            tree_commit_peak_ms=excluded.tree_commit_peak_ms,
            tree_commit_growth=excluded.tree_commit_growth,
            rank_handles=excluded.rank_handles
        WHERE role IS NOT excluded.role
           OR subject IS NOT excluded.subject
           OR parent_instance_id IS NOT excluded.parent_instance_id
           OR parent_link IS NOT excluded.parent_link
           OR exited IS NOT excluded.exited
           OR recovered IS NOT excluded.recovered
           OR born_in_window IS NOT excluded.born_in_window
           OR data_complete IS NOT excluded.data_complete
           OR attribution IS NOT excluded.attribution
           OR handles_start IS NOT excluded.handles_start
           OR handles_peak IS NOT excluded.handles_peak
           OR handles_end IS NOT excluded.handles_end
           OR handles_peak_ms IS NOT excluded.handles_peak_ms
           OR handles_growth IS NOT excluded.handles_growth
           OR handles_released IS NOT excluded.handles_released
           OR handles_released_on_exit IS NOT excluded.handles_released_on_exit
           OR commit_start IS NOT excluded.commit_start
           OR commit_peak IS NOT excluded.commit_peak
           OR commit_end IS NOT excluded.commit_end
           OR commit_peak_ms IS NOT excluded.commit_peak_ms
           OR commit_growth IS NOT excluded.commit_growth
           OR commit_released IS NOT excluded.commit_released
           OR commit_released_on_exit IS NOT excluded.commit_released_on_exit
           OR threads_start IS NOT excluded.threads_start
           OR threads_peak IS NOT excluded.threads_peak
           OR threads_end IS NOT excluded.threads_end
           OR threads_peak_ms IS NOT excluded.threads_peak_ms
           OR threads_growth IS NOT excluded.threads_growth
           OR threads_released IS NOT excluded.threads_released
           OR ws_start IS NOT excluded.ws_start
           OR ws_peak IS NOT excluded.ws_peak
           OR ws_end IS NOT excluded.ws_end
           OR private_ws_start IS NOT excluded.private_ws_start
           OR private_ws_peak IS NOT excluded.private_ws_peak
           OR private_ws_end IS NOT excluded.private_ws_end
           OR cpu_peak_x100 IS NOT excluded.cpu_peak_x100
           OR tree_handles_peak IS NOT excluded.tree_handles_peak
           OR tree_handles_peak_ms IS NOT excluded.tree_handles_peak_ms
           OR tree_handles_growth IS NOT excluded.tree_handles_growth
           OR tree_commit_peak IS NOT excluded.tree_commit_peak
           OR tree_commit_peak_ms IS NOT excluded.tree_commit_peak_ms
           OR tree_commit_growth IS NOT excluded.tree_commit_growth
           OR rank_handles IS NOT excluded.rank_handles",
    )?;
    for actor in &snap.actors {
        let instance_id = ids
            .iter()
            .find(|row| row.0 == actor.pid && row.1 == actor.created_at && row.2 == actor.generation)
            .map(|row| row.3)
            .ok_or_else(|| anyhow::anyhow!("实例未写入"))?;
        let parent_instance_id = parent_instance_id(tx, actor, &ids)?;
        upsert_actor.execute(params![
                event_id,
                instance_id,
                actor.role,
                i64::from(actor.subject),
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
    drop(upsert_actor);
    for series in &snap.series {
        if let Some(instance_id) = ids.iter().find(|row| row.0 == series.pid && row.1 == series.created_at && row.2 == series.generation).map(|row| row.3) {
            let points = decode_process_series(&series.blob).unwrap_or_default();
            write_series_points(
                tx,
                event_id,
                instance_id,
                CODEC_ZLIB_P1,
                &points,
                |p| p.ts_ms,
                encode_process_series,
            )?;
        }
    }
    if !snap.system_series.is_empty() {
        let points = decode_system_series(&snap.system_series).unwrap_or_default();
        write_series_points(
            tx,
            event_id,
            0,
            CODEC_ZLIB_S1,
            &points,
            |p| p.ts_ms,
            encode_system_series,
        )?;
    }
    Ok((event_id, touches))
}

#[derive(Clone, Copy)]
struct SeriesState {
    first_ts: i64,
    last_ts: i64,
    points: i64,
    seq: i64,
}

fn read_series_state(conn: &Connection, event_id: i64, instance_id: i64) -> anyhow::Result<Option<SeriesState>> {
    Ok(conn
        .query_row(
            "SELECT first_ts, last_ts, points, seq FROM resource_anomaly_series_meta WHERE event_id=?1 AND instance_id=?2",
            params![event_id, instance_id],
            |r| Ok(SeriesState {
                first_ts: r.get(0)?,
                last_ts: r.get(1)?,
                points: r.get(2)?,
                seq: r.get(3)?,
            }),
        )
        .optional()?)
}

/// C2: 曲线按增量落库。首写或结构变化（补到更早的点、丢掉更早的点）时整段重写主行；
/// 之后每次 flush 只把新点写进 tail，攒够一批再固化成不会改写的块。
/// 最后一个点永远留在 tail 里，这样同一时刻的点被就地更新时还能写下去。
fn write_series_points<P>(
    conn: &Connection,
    event_id: i64,
    instance_id: i64,
    codec: i64,
    points: &[P],
    ts_of: impl Fn(&P) -> i64,
    encode: impl Fn(&[P]) -> Vec<u8>,
) -> anyhow::Result<()> {
    let first_ts = points.first().map(&ts_of).unwrap_or(0);
    let last_ts = points.last().map(&ts_of).unwrap_or(0);
    let state = read_series_state(conn, event_id, instance_id)?;
    let prefix = state
        .as_ref()
        .map(|state| points.iter().take_while(|p| ts_of(p) <= state.last_ts).count())
        .unwrap_or(0);
    let full = state
        .as_ref()
        .is_none_or(|state| prefix != state.points as usize || state.first_ts != first_ts);
    if full {
        let blob = zlib_compress_lv3(&encode(points))?;
        conn.execute(
            "INSERT INTO resource_anomaly_series (event_id, instance_id, codec, blob) VALUES (?1,?2,?3,?4)
             ON CONFLICT(event_id, instance_id) DO UPDATE SET codec=excluded.codec, blob=excluded.blob",
            params![event_id, instance_id, codec, blob],
        )?;
        conn.execute(
            "DELETE FROM resource_anomaly_series_chunk WHERE event_id=?1 AND instance_id=?2",
            params![event_id, instance_id],
        )?;
        conn.execute(
            "DELETE FROM resource_anomaly_series_tail WHERE event_id=?1 AND instance_id=?2",
            params![event_id, instance_id],
        )?;
        conn.execute(
            "INSERT INTO resource_anomaly_series_meta (event_id, instance_id, first_ts, last_ts, points, seq)
             VALUES (?1,?2,?3,?4,?5,0)
             ON CONFLICT(event_id, instance_id) DO UPDATE SET
                first_ts=excluded.first_ts, last_ts=excluded.last_ts, points=excluded.points, seq=0",
            params![event_id, instance_id, first_ts, last_ts, points.len() as i64],
        )?;
        return Ok(());
    }
    let Some(state) = state else { return Ok(()) };
    let fresh = &points[prefix..];
    if fresh.is_empty() {
        return Ok(());
    }
    let mut tail_from = prefix;
    if fresh.len() > SERIES_TAIL_POINTS {
        let commit = &fresh[..fresh.len() - 1];
        let blob = zlib_compress_lv3(&encode(commit))?;
        conn.execute(
            "INSERT INTO resource_anomaly_series_chunk (event_id, instance_id, seq, codec, blob) VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(event_id, instance_id, seq) DO UPDATE SET codec=excluded.codec, blob=excluded.blob",
            params![event_id, instance_id, state.seq, codec, blob],
        )?;
        conn.execute(
            "UPDATE resource_anomaly_series_meta SET last_ts=?1, points=points+?2, seq=seq+1
             WHERE event_id=?3 AND instance_id=?4",
            params![ts_of(commit.last().expect("commit")), commit.len() as i64, event_id, instance_id],
        )?;
        tail_from = prefix + commit.len();
    }
    let blob = zlib_compress_lv3(&encode(&points[tail_from..]))?;
    conn.execute(
        "INSERT INTO resource_anomaly_series_tail (event_id, instance_id, codec, blob) VALUES (?1,?2,?3,?4)
         ON CONFLICT(event_id, instance_id) DO UPDATE SET codec=excluded.codec, blob=excluded.blob",
        params![event_id, instance_id, codec, blob],
    )?;
    Ok(())
}

#[derive(Clone, Copy)]
struct InstanceTouch {
    key: InstKey,
    id: i64,
    last_seen_ms: i64,
    wrote: bool,
    meta_present: bool,
}

#[derive(Clone, Copy)]
struct CachedInstance {
    id: i64,
    last_seen_ms: i64,
    meta_written: bool,
}

/// C2: 缓存实例号和上次刷进 process_instances 的时刻。身份写过一次后不再每分钟重写。
#[derive(Default)]
pub struct InstanceWriteCache {
    known: std::collections::HashMap<InstKey, CachedInstance>,
    dirty: std::collections::HashMap<InstKey, i64>,
}

const INSTANCE_CACHE_TTL_MS: i64 = 15 * 60 * 1000;
const INSTANCE_CACHE_PRUNE_THRESHOLD: usize = 2048;

impl InstanceWriteCache {
    fn accept(&mut self, touches: &[InstanceTouch]) {
        for touch in touches {
            if touch.wrote {
                let prev = self.known.get(&touch.key).is_some_and(|row| row.meta_written);
                self.known.insert(touch.key, CachedInstance {
                    id: touch.id,
                    last_seen_ms: touch.last_seen_ms,
                    meta_written: prev || touch.meta_present,
                });
                self.dirty.remove(&touch.key);
            } else if touch.last_seen_ms > self.known.get(&touch.key).map(|row| row.last_seen_ms).unwrap_or(0) {
                self.dirty.insert(touch.key, touch.last_seen_ms);
            }
        }
    }

    pub fn flush_dirty(&mut self, conn: &Connection) -> anyhow::Result<()> {
        if self.dirty.is_empty() {
            return Ok(());
        }
        let tx = conn.unchecked_transaction()?;
        let pending: Vec<(InstKey, i64)> = self.dirty.iter().map(|(key, seen)| (*key, *seen)).collect();
        let mut applied = Vec::new();
        for (key, last_seen) in pending {
            let Some(cached) = self.known.get(&key).copied() else { continue };
            if last_seen <= cached.last_seen_ms {
                continue;
            }
            tx.execute(
                "UPDATE process_instances SET last_seen_ms = MAX(last_seen_ms, ?1) WHERE id = ?2",
                params![last_seen, cached.id],
            )?;
            applied.push((key, last_seen));
        }
        tx.commit()?;
        for (key, last_seen) in applied {
            if let Some(row) = self.known.get_mut(&key)
                && last_seen > row.last_seen_ms {
                    row.last_seen_ms = last_seen;
                }
            if self.dirty.get(&key).is_some_and(|seen| *seen <= last_seen) {
                self.dirty.remove(&key);
            }
        }
        self.dirty.retain(|key, seen| self.known.get(key).is_some_and(|row| *seen > row.last_seen_ms));
        Ok(())
    }

    pub fn prune(&mut self, conn: &Connection, now_ms: i64) {
        let _ = self.flush_dirty(conn);
        let cutoff = now_ms.saturating_sub(INSTANCE_CACHE_TTL_MS);
        self.known.retain(|key, row| row.last_seen_ms >= cutoff || self.dirty.contains_key(key));
        if self.known.capacity() > INSTANCE_CACHE_PRUNE_THRESHOLD * 2 {
            self.known.shrink_to(self.known.len().max(512));
        }
        if self.dirty.capacity() > 512 {
            self.dirty.shrink_to(self.dirty.len().max(128));
        }
    }
}

fn actor_key(actor: &PersistActor) -> InstKey {
    InstKey { pid: actor.pid, created_at: actor.created_at, generation: actor.generation }
}

fn resolve_actor(conn: &Connection, cache: &InstanceWriteCache, actor: &PersistActor) -> anyhow::Result<InstanceTouch> {
    let key = actor_key(actor);
    let meta_present = actor_meta_present(actor);
    if let Some(cached) = cache.known.get(&key).copied() {
        let due = actor.exited || actor.last_seen_ms.saturating_sub(cached.last_seen_ms) >= INSTANCE_FLUSH_GAP_MS;
        let need_meta = !cached.meta_written && meta_present;
        if !due && !need_meta {
            return Ok(InstanceTouch { key, id: cached.id, last_seen_ms: actor.last_seen_ms, wrote: false, meta_present });
        }
    }
    let id = upsert_instance(conn, actor)?;
    Ok(InstanceTouch { key, id, last_seen_ms: actor.last_seen_ms, wrote: true, meta_present })
}

fn resolve_proc(
    conn: &Connection,
    cache: &InstanceWriteCache,
    proc: &crate::resource_history::ProcMinute,
) -> anyhow::Result<InstanceTouch> {
    let key = proc.key;
    let meta_present = proc_meta_present(proc);
    if let Some(cached) = cache.known.get(&key).copied() {
        let due = proc.exited || proc.last_seen_ms.saturating_sub(cached.last_seen_ms) >= INSTANCE_FLUSH_GAP_MS;
        let need_meta = !cached.meta_written && meta_present;
        if !due && !need_meta {
            return Ok(InstanceTouch { key, id: cached.id, last_seen_ms: proc.last_seen_ms, wrote: false, meta_present });
        }
    }
    let id = upsert_proc(conn, proc, proc.first_seen_ms, proc.last_seen_ms)?;
    Ok(InstanceTouch { key, id, last_seen_ms: proc.last_seen_ms, wrote: true, meta_present })
}

fn nonempty(value: &Option<String>) -> bool {
    value.as_ref().is_some_and(|text| !text.trim().is_empty())
}

fn actor_meta_present(actor: &PersistActor) -> bool {
    nonempty(&actor.exe_path) || nonempty(&actor.file_version) || !actor.process_role.trim().is_empty() || nonempty(&actor.framework)
}

fn proc_meta_present(proc: &crate::resource_history::ProcMinute) -> bool {
    nonempty(&proc.exe_path) || nonempty(&proc.file_version) || !proc.role.trim().is_empty() || nonempty(&proc.framework)
}

fn clean_meta(value: &Option<String>) -> Option<String> {
    value.as_ref().map(|text| text.trim().to_string()).filter(|text| !text.is_empty())
}

fn clean_role(role: &str) -> Option<String> {
    let text = role.trim();
    if text.is_empty() { None } else { Some(text.to_string()) }
}

const META_KEEP: &str = "
            exe_path=CASE WHEN process_instances.exe_path IS NOT NULL AND process_instances.exe_path <> '' THEN process_instances.exe_path ELSE COALESCE(NULLIF(excluded.exe_path, ''), process_instances.exe_path) END,
            file_version=CASE WHEN process_instances.file_version IS NOT NULL AND process_instances.file_version <> '' THEN process_instances.file_version ELSE COALESCE(NULLIF(excluded.file_version, ''), process_instances.file_version) END,
            role=CASE WHEN process_instances.role IS NOT NULL AND process_instances.role <> '' THEN process_instances.role ELSE COALESCE(NULLIF(excluded.role, ''), process_instances.role) END,
            framework=CASE WHEN process_instances.framework IS NOT NULL AND process_instances.framework <> '' THEN process_instances.framework ELSE COALESCE(NULLIF(excluded.framework, ''), process_instances.framework) END";

fn upsert_instance(conn: &Connection, actor: &PersistActor) -> anyhow::Result<i64> {
    let sql = format!(
        "INSERT INTO process_instances (
            pid, created_at, generation, creation_known, name, parent_pid, parent_created_at, parent_known, first_seen_ms, last_seen_ms,
            exe_path, file_version, role, framework
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
        ON CONFLICT(pid, created_at, generation) DO UPDATE SET
            name=excluded.name,
            parent_pid=COALESCE(process_instances.parent_pid, excluded.parent_pid),
            parent_created_at=COALESCE(process_instances.parent_created_at, excluded.parent_created_at),
            parent_known=MAX(process_instances.parent_known, excluded.parent_known),
            first_seen_ms=MIN(process_instances.first_seen_ms, excluded.first_seen_ms),
            last_seen_ms=MAX(process_instances.last_seen_ms, excluded.last_seen_ms),
            {META_KEEP}"
    );
    conn.execute(
        &sql,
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
            clean_meta(&actor.exe_path),
            clean_meta(&actor.file_version),
            clean_role(&actor.process_role),
            clean_meta(&actor.framework),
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
    DeepSnapshot(DeepSnapshotWrite),
    Cleanup(ResourceTrackConfig),
}

fn configure_writer(conn: &Connection) -> anyhow::Result<()> {
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    crate::logger::tune_sqlite_memory(conn);
    // C2: 资源写连接同样拉大检查点间隔，避免分钟块把 WAL 每几页就刷一遍。
    conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; \
         PRAGMA wal_autocheckpoint=4000; PRAGMA journal_size_limit=524288;",
    )?;
    Ok(())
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
    if let Err(err) = configure_writer(&conn) {
        log::warn!("resource writer pragma failed: {err}");
        return;
    }
    if let Err(err) = ensure_schema(&conn) {
        log::warn!("resource schema init failed: {err}");
        return;
    }
    let mut pending: Vec<PersistSnapshot> = Vec::new();
    let mut pending_deep: Vec<DeepSnapshotWrite> = Vec::new();
    let mut reported = false;
    let mut cache = InstanceWriteCache::default();
    loop {
        let first = if pending.is_empty() && pending_deep.is_empty() {
            match rx.recv() {
                Ok(msg) => msg,
                Err(_) => break,
            }
        } else {
            // C2: 写库失败的事件留在内存里重试，恢复后仍能查到；不能只打一条 warn 就丢掉。
            match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(msg) => msg,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    write_pending(&conn, &mut pending, &ack, &mut reported, &mut cache);
                    write_pending_deep(&conn, &mut pending_deep);
                    continue;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    write_pending(&conn, &mut pending, &ack, &mut reported, &mut cache);
                    write_pending_deep(&conn, &mut pending_deep);
                    break;
                }
            }
        };
        let mut batch = vec![first];
        while let Ok(more) = rx.try_recv() {
            batch.push(more);
        }
        let mut snaps = Vec::new();
        let mut deeps = Vec::new();
        let mut cleanup_cfg: Option<ResourceTrackConfig> = None;
        for msg in batch {
            match msg {
                ResourceMsg::Anomaly(snap) => snaps.push(snap),
                ResourceMsg::Minute(minute) => {
                    if let Err(err) = write_minute_inner(&conn, &minute, &mut cache, false) {
                        log::warn!("minute history write failed: {err}");
                    }
                    if cache.known.len() > INSTANCE_CACHE_PRUNE_THRESHOLD {
                        cache.prune(&conn, minute.start_ms + 60_000);
                    }
                }
                ResourceMsg::DeepSnapshot(row) => deeps.push(row),
                ResourceMsg::Cleanup(cfg) => cleanup_cfg = Some(cfg),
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
        write_pending(&conn, &mut pending, &ack, &mut reported, &mut cache);
        pending_deep.extend(deeps);
        write_pending_deep(&conn, &mut pending_deep);
        if let Some(cfg) = cleanup_cfg {
            if let Err(err) = cleanup(&conn, &cfg) {
                log::warn!("resource cleanup failed: {err}");
            }
            cache.prune(&conn, chrono::Utc::now().timestamp_millis());
        }
        crate::logger::shrink_sqlite_memory(&conn);
    }
    write_pending_deep(&conn, &mut pending_deep);
    if let Err(err) = cache.flush_dirty(&conn) {
        log::warn!("resource instance flush failed: {err}");
    }
}

pub fn write_minute_with_cache(
    conn: &Connection,
    minute: &ClosedMinute,
    cache: &mut InstanceWriteCache,
) -> anyhow::Result<()> {
    let res = write_minute_inner(conn, minute, cache, false);
    if cache.known.len() > INSTANCE_CACHE_PRUNE_THRESHOLD {
        cache.prune(conn, minute.start_ms + 60_000);
    }
    crate::logger::shrink_sqlite_memory(conn);
    res
}

pub fn write_snapshots_with_cache(
    conn: &Connection,
    pending: &mut Vec<PersistSnapshot>,
    reported: &mut bool,
    cache: &mut InstanceWriteCache,
) -> Vec<String> {
    if pending.is_empty() {
        return Vec::new();
    }
    let mut order = Vec::new();
    let mut map = std::collections::HashMap::new();
    for snap in std::mem::take(pending) {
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
    let (tx, rx) = std::sync::mpsc::channel();
    write_pending(conn, pending, &Some(tx), reported, cache);
    crate::logger::shrink_sqlite_memory(conn);
    rx.try_iter().flatten().collect()
}

pub fn write_deep_batch(conn: &Connection, pending: &mut Vec<DeepSnapshotWrite>) {
    if pending.is_empty() {
        return;
    }
    write_pending_deep(conn, pending);
    crate::logger::shrink_sqlite_memory(conn);
}

pub fn cleanup_db_file(db: &str, cfg: &ResourceTrackConfig) -> anyhow::Result<()> {
    let conn = Connection::open(db)?;
    configure_writer(&conn)?;
    cleanup(&conn, cfg)?;
    crate::logger::shrink_sqlite_memory(&conn);
    Ok(())
}

fn write_pending(
    conn: &Connection,
    pending: &mut Vec<PersistSnapshot>,
    ack: &Option<std::sync::mpsc::Sender<Vec<String>>>,
    reported: &mut bool,
    cache: &mut InstanceWriteCache,
) {
    if pending.is_empty() {
        return;
    }
    let batch = std::mem::take(pending);
    let mut failed = Vec::new();
    let mut written = Vec::new();
    // C2: 同批次多条异常快照合并进单个事务，避免每条异常单独刷 WAL。
    let batch_ok = (|| -> anyhow::Result<(Vec<String>, Vec<InstanceTouch>)> {
        let tx = conn.unchecked_transaction()?;
        let mut keys = Vec::with_capacity(batch.len());
        let mut all_touches = Vec::new();
        for snap in &batch {
            let (_, touches) = apply_snapshot_in_tx(&tx, snap, cache)?;
            keys.push(snap.track_key.clone());
            all_touches.extend(touches);
        }
        tx.commit()?;
        Ok((keys, all_touches))
    })();
    match batch_ok {
        Ok((keys, touches)) => {
            cache.accept(&touches);
            written = keys;
        }
        Err(_) => {
            for snap in batch {
                let single = (|| -> anyhow::Result<Vec<InstanceTouch>> {
                    let tx = conn.unchecked_transaction()?;
                    let (_, touches) = apply_snapshot_in_tx(&tx, &snap, cache)?;
                    tx.commit()?;
                    Ok(touches)
                })();
                match single {
                    Ok(touches) => {
                        cache.accept(&touches);
                        written.push(snap.track_key);
                    }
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
    if !written.is_empty()
        && let Some(tx) = ack {
            let _ = tx.send(written);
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

fn write_pending_deep(conn: &Connection, pending: &mut Vec<DeepSnapshotWrite>) {
    if pending.is_empty() {
        return;
    }
    let mut waiting = Vec::new();
    for row in std::mem::take(pending) {
        match apply_deep_snapshot(conn, &row) {
            Ok(DeepApply::Stored(_)) => {}
            Ok(DeepApply::WaitingForEvent) => waiting.push(row),
            Err(err) => log::warn!("deep snapshot write failed: {err}"),
        }
    }
    // C2: 异常行还没落库时先留着，但不能让深层快照在内存里无限堆积。
    if waiting.len() > 32 {
        let drop_n = waiting.len() - 32;
        waiting.drain(0..drop_n);
        log::warn!("deep snapshot backlog over 32, dropped {drop_n}");
    }
    *pending = waiting;
}

pub fn cleanup(conn: &Connection, cfg: &ResourceTrackConfig) -> anyhow::Result<()> {
    if !tables_ready(conn) {
        return Ok(());
    }
    let now = Utc::now().timestamp_millis();
    let detail = now - cfg.detail_retention_days as i64 * 86_400_000;
    let summary = now - cfg.summary_retention_days as i64 * 86_400_000;
    for table in SERIES_TABLES {
        conn.execute(
            &format!("DELETE FROM {table} WHERE event_id IN (
                SELECT id FROM resource_anomaly_events WHERE triggered_ms < ?1)",
            ),
            [detail],
        )?;
    }
    conn.execute(
        "DELETE FROM resource_deep_snapshots WHERE ts_ms < ?1 OR event_id IN (
            SELECT id FROM resource_anomaly_events WHERE triggered_ms < ?1
        )",
        [detail],
    )?;
    conn.execute(
        "DELETE FROM resource_anomaly_events WHERE triggered_ms < ?1",
        [summary],
    )?;
    // C2: 使用场景只留摘要那么久，过期后不再拿旧前台窗口去解释更早的资源曲线。
    conn.execute("DELETE FROM usage_context_events WHERE ts_ms < ?1", [summary])?;
    // C2: 清理早于分钟历史窗口且未被异常/深层快照引用的孤立短命进程（如 git.exe / conhost.exe）。
    let minute_cut = now - cfg.minute_retention_hours as i64 * 3_600_000;
    let instance_cut = minute_cut.min(summary);
    conn.execute(
        "DELETE FROM process_instances WHERE last_seen_ms < ?1
         AND id NOT IN (SELECT instance_id FROM resource_anomaly_actors)
         AND id NOT IN (SELECT instance_id FROM resource_deep_snapshots WHERE instance_id IS NOT NULL)",
        [instance_cut],
    )?;
    // C2: 单次扫描汇总每个事件的曲线字节数并按最旧优先分批淘汰，避免每删一条就重扫全表阻塞服务。
    let series_by_event: Vec<(i64, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT e.id, SUM(u.b) AS bytes
             FROM (
                 SELECT event_id, LENGTH(blob) AS b FROM resource_anomaly_series
                 UNION ALL
                 SELECT event_id, LENGTH(blob) AS b FROM resource_anomaly_series_chunk
                 UNION ALL
                 SELECT event_id, LENGTH(blob) AS b FROM resource_anomaly_series_tail
             ) u
             JOIN resource_anomaly_events e ON e.id = u.event_id
             GROUP BY e.id
             ORDER BY e.triggered_ms ASC, e.id ASC",
        )?;
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut series_bytes: i64 = series_by_event.iter().map(|(_, b)| *b).sum();
    let max_series = i64::try_from(cfg.max_series_bytes).unwrap_or(i64::MAX);
    if series_bytes > max_series {
        let mut evict_ids = Vec::new();
        for (event_id, bytes) in series_by_event {
            if series_bytes <= max_series {
                break;
            }
            evict_ids.push(event_id);
            series_bytes -= bytes;
        }
        for chunk in evict_ids.chunks(200) {
            let tx = conn.unchecked_transaction()?;
            for table in SERIES_TABLES {
                let mut del = tx.prepare_cached(&format!("DELETE FROM {table} WHERE event_id = ?1"))?;
                for &event_id in chunk {
                    del.execute([event_id])?;
                }
            }
            tx.commit()?;
        }
    }
    // C2: 冷热分层——超过 24 小时的整点分钟块按小时无损合包强压缩进 resource_hour_blocks，保留完整 1 分钟精度。
    let _ = compact_cold_minutes(conn, now, 24);
    // C2: 分钟历史是体积大头。先按保留时间分批删，容量仍超限时从最旧的小时/分钟继续删，不动异常摘要。
    if hour_blocks_ready(conn) {
        conn.execute(
            "DELETE FROM resource_hour_blocks WHERE newest_minute_ms < ?1",
            [minute_cut],
        )?;
    }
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
    let mut entries: Vec<(bool, i64, i64)> = Vec::new();
    if hour_blocks_ready(conn) {
        let mut stmt = conn.prepare(
            "SELECT hour_ms, LENGTH(blob) FROM resource_hour_blocks ORDER BY hour_ms ASC",
        )?;
        for r in stmt.query_map([], |r| Ok((true, r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            entries.push(r?);
        }
    }
    {
        let mut stmt = conn.prepare(
            "SELECT minute_ms, LENGTH(blob) FROM resource_minute_blocks ORDER BY minute_ms ASC",
        )?;
        for r in stmt.query_map([], |r| Ok((false, r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))? {
            entries.push(r?);
        }
    }
    entries.sort_by_key(|&(_, key, _)| key);
    let mut total_bytes: i64 = entries.iter().map(|(_, _, b)| *b).sum();
    let max_minute = i64::try_from(cfg.max_minute_bytes).unwrap_or(i64::MAX);
    if total_bytes > max_minute {
        let mut evict_hours = Vec::new();
        let mut evict_minutes = Vec::new();
        for (is_hour, key_ms, bytes) in entries {
            if total_bytes <= max_minute {
                break;
            }
            if is_hour {
                evict_hours.push(key_ms);
            } else {
                evict_minutes.push(key_ms);
            }
            total_bytes -= bytes;
        }
        if !evict_hours.is_empty() {
            let tx = conn.unchecked_transaction()?;
            {
                let mut del = tx.prepare_cached("DELETE FROM resource_hour_blocks WHERE hour_ms = ?1")?;
                for &h in &evict_hours {
                    del.execute([h])?;
                }
            }
            tx.commit()?;
        }
        for chunk in evict_minutes.chunks(200) {
            let tx = conn.unchecked_transaction()?;
            {
                let mut del =
                    tx.prepare_cached("DELETE FROM resource_minute_blocks WHERE minute_ms = ?1")?;
                for &minute_ms in chunk {
                    del.execute([minute_ms])?;
                }
            }
            tx.commit()?;
        }
    }
    let _ = conn.execute_batch("PRAGMA incremental_vacuum(512);");
    Ok(())
}

const HOUR_MS: i64 = 3_600_000;
const HOT_MINUTE_MS: i64 = 24 * HOUR_MS;
const CODEC_ZLIB_HB1: i64 = 3;
const CODEC_ZSTD_HB1: i64 = 4;

struct HourBundleEntry {
    minute_ms: i64,
    flags: u8,
    process_count: u32,
    raw_h1: Vec<u8>,
}

fn hour_blocks_ready(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resource_hour_blocks'",
        [],
        |r| r.get::<_, i64>(0),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
}

fn encode_hour_bundle(entries: &[HourBundleEntry]) -> anyhow::Result<Vec<u8>> {
    let raw_cap: usize = 5 + entries.iter().map(|e| 17 + e.raw_h1.len()).sum::<usize>();
    let mut raw = Vec::with_capacity(raw_cap);
    raw.extend_from_slice(b"HB1");
    raw.extend_from_slice(&(entries.len().min(u16::MAX as usize) as u16).to_le_bytes());
    for e in entries.iter().take(u16::MAX as usize) {
        raw.extend_from_slice(&e.minute_ms.to_le_bytes());
        raw.push(e.flags);
        raw.extend_from_slice(&e.process_count.to_le_bytes());
        raw.extend_from_slice(&(e.raw_h1.len() as u32).to_le_bytes());
        raw.extend_from_slice(&e.raw_h1);
    }
    Ok(zstd_compress_lv6(&raw)?)
}

fn decode_hour_bundle(codec: i64, blob: &[u8]) -> Option<Vec<HourBundleEntry>> {
    let raw = match codec {
        CODEC_ZLIB_HB1 => zlib_decompress(blob)?,
        CODEC_ZSTD_HB1 => zstd_decompress(blob)?,
        _ => return None,
    };
    if raw.len() < 5 || &raw[0..3] != b"HB1" {
        return None;
    }
    let count = u16::from_le_bytes([raw[3], raw[4]]) as usize;
    let mut out = Vec::with_capacity(count);
    let mut pos = 5usize;
    for _ in 0..count {
        if pos + 17 > raw.len() {
            return None;
        }
        let minute_ms = i64::from_le_bytes(raw[pos..pos + 8].try_into().ok()?);
        let flags = raw[pos + 8];
        let process_count = u32::from_le_bytes(raw[pos + 9..pos + 13].try_into().ok()?);
        let len = u32::from_le_bytes(raw[pos + 13..pos + 17].try_into().ok()?) as usize;
        pos += 17;
        if pos + len > raw.len() {
            return None;
        }
        out.push(HourBundleEntry {
            minute_ms,
            flags,
            process_count,
            raw_h1: raw[pos..pos + len].to_vec(),
        });
        pos += len;
    }
    Some(out)
}

/// C2: 把超过 24 小时的整点分钟块按小时无损合包强压缩到 resource_hour_blocks，保留 1 分钟精度。
pub fn compact_cold_minutes(conn: &Connection, now_ms: i64, max_hours: usize) -> anyhow::Result<usize> {
    if !minutes_ready(conn) {
        return Ok(0);
    }
    if !hour_blocks_ready(conn) {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS resource_hour_blocks (
                hour_ms INTEGER PRIMARY KEY,
                oldest_minute_ms INTEGER NOT NULL,
                newest_minute_ms INTEGER NOT NULL,
                minute_count INTEGER NOT NULL,
                codec INTEGER NOT NULL,
                blob BLOB NOT NULL
            );",
        )?;
    }
    let cold_cutoff = (now_ms - HOT_MINUTE_MS).div_euclid(HOUR_MS) * HOUR_MS;
    let hours: Vec<i64> = {
        let mut stmt = conn.prepare(
            "SELECT h FROM (
                SELECT DISTINCT (minute_ms / 3600000) * 3600000 AS h
                FROM resource_minute_blocks
                WHERE minute_ms < ?1
                UNION
                SELECT hour_ms AS h
                FROM resource_hour_blocks
                WHERE codec != ?2
            ) ORDER BY h ASC
             LIMIT ?3",
        )?;
        stmt.query_map(params![cold_cutoff, CODEC_ZSTD_HB1, max_hours as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut compacted = 0usize;
    for hour_ms in hours {
        let end_ms = hour_ms + HOUR_MS;
        let mut by_minute: std::collections::BTreeMap<i64, HourBundleEntry> =
            std::collections::BTreeMap::new();
        if let Some((codec, blob)) = conn
            .query_row(
                "SELECT codec, blob FROM resource_hour_blocks WHERE hour_ms = ?1",
                [hour_ms],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
            && let Some(existing) = decode_hour_bundle(codec, &blob) {
                for e in existing {
                    by_minute.insert(e.minute_ms, e);
                }
            }
        {
            let mut stmt = conn.prepare(
                "SELECT minute_ms, flags, process_count, codec, blob
                 FROM resource_minute_blocks
                 WHERE minute_ms >= ?1 AND minute_ms < ?2
                 ORDER BY minute_ms ASC",
            )?;
            let rows = stmt.query_map(params![hour_ms, end_ms], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                ))
            })?;
            for row in rows {
                let (minute_ms, flags, proc_cnt, codec, blob) = row?;
                let Some(raw_h1) = inflate_codec(codec, &blob) else { continue };
                by_minute.insert(
                    minute_ms,
                    HourBundleEntry {
                        minute_ms,
                        flags: flags.clamp(0, 255) as u8,
                        process_count: proc_cnt.max(0) as u32,
                        raw_h1,
                    },
                );
            }
        }
        if by_minute.is_empty() {
            continue;
        }
        let entries: Vec<HourBundleEntry> = by_minute.into_values().collect();
        let oldest = entries.first().map(|e| e.minute_ms).unwrap_or(hour_ms);
        let newest = entries.last().map(|e| e.minute_ms).unwrap_or(hour_ms);
        let blob = encode_hour_bundle(&entries)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO resource_hour_blocks (hour_ms, oldest_minute_ms, newest_minute_ms, minute_count, codec, blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(hour_ms) DO UPDATE SET
                oldest_minute_ms = excluded.oldest_minute_ms,
                newest_minute_ms = excluded.newest_minute_ms,
                minute_count = excluded.minute_count,
                codec = excluded.codec,
                blob = excluded.blob",
            params![hour_ms, oldest, newest, entries.len() as i64, CODEC_ZSTD_HB1, blob],
        )?;
        tx.execute(
            "DELETE FROM resource_minute_blocks WHERE minute_ms >= ?1 AND minute_ms < ?2",
            params![hour_ms, end_ms],
        )?;
        tx.commit()?;
        compacted += 1;
    }
    Ok(compacted)
}

pub fn load_minute(conn: &Connection, minute_ms: i64) -> anyhow::Result<Option<DecodedMinute>> {
    if minutes_ready(conn)
        && let Some((codec, blob)) = conn
            .query_row(
                "SELECT codec, blob FROM resource_minute_blocks WHERE minute_ms = ?1",
                [minute_ms],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
        {
            return Ok(decode_stored_minute(codec, &blob));
        }
    if hour_blocks_ready(conn) {
        let hour_ms = minute_ms.div_euclid(HOUR_MS) * HOUR_MS;
        if let Some((codec, blob)) = conn
            .query_row(
                "SELECT codec, blob FROM resource_hour_blocks WHERE hour_ms = ?1",
                [hour_ms],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
            && let Some(entries) = decode_hour_bundle(codec, &blob)
                && let Some(found) = entries.into_iter().find(|e| e.minute_ms == minute_ms) {
                    return Ok(decode_minute(&found.raw_h1));
                }
    }
    Ok(None)
}

pub fn list_minute_summaries(conn: &Connection, from_ms: i64, to_ms: i64) -> anyhow::Result<Vec<(i64, i64, i64)>> {
    let (low, high) = minute_query_bounds(from_ms, to_ms);
    let mut by_minute: std::collections::BTreeMap<i64, (i64, i64)> = std::collections::BTreeMap::new();
    if hour_blocks_ready(conn) {
        let h_low = low.div_euclid(HOUR_MS) * HOUR_MS;
        let mut stmt = conn.prepare(
            "SELECT codec, blob FROM resource_hour_blocks WHERE hour_ms >= ?1 AND hour_ms < ?2 ORDER BY hour_ms ASC",
        )?;
        let rows = stmt.query_map(params![h_low, high], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        for row in rows {
            let (codec, blob) = row?;
            if let Some(entries) = decode_hour_bundle(codec, &blob) {
                for e in entries {
                    if e.minute_ms > low && e.minute_ms < high {
                        by_minute.insert(e.minute_ms, (i64::from(e.process_count), i64::from(e.flags)));
                    }
                }
            }
        }
    }
    if minutes_ready(conn) {
        let mut stmt = conn.prepare(
            "SELECT minute_ms, process_count, flags FROM resource_minute_blocks WHERE minute_ms > ?1 AND minute_ms < ?2",
        )?;
        let rows = stmt.query_map(params![low, high], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
        })?;
        for row in rows {
            let (m, cnt, flags) = row?;
            by_minute.insert(m, (cnt, flags));
        }
    }
    Ok(by_minute.into_iter().rev().map(|(m, (c, f))| (m, c, f)).collect())
}

pub fn for_each_minute(
    conn: &Connection,
    from_ms: i64,
    to_ms: i64,
    visit: impl FnMut(DecodedMinute),
) -> anyhow::Result<usize> {
    each_minute(conn, from_ms, to_ms, visit)
}

pub fn write_minute(conn: &Connection, minute: &ClosedMinute) -> anyhow::Result<()> {
    let mut cache = InstanceWriteCache::default();
    write_minute_cached(conn, minute, &mut cache)
}

fn write_minute_cached(
    conn: &Connection,
    minute: &ClosedMinute,
    cache: &mut InstanceWriteCache,
) -> anyhow::Result<()> {
    write_minute_inner(conn, minute, cache, true)
}

fn write_minute_inner(
    conn: &Connection,
    minute: &ClosedMinute,
    cache: &mut InstanceWriteCache,
    ensure: bool,
) -> anyhow::Result<()> {
    if ensure {
        ensure_schema(conn)?;
    }
    let tx = conn.unchecked_transaction()?;
    let mut ids = std::collections::HashMap::new();
    let mut touches = Vec::new();
    for proc in &minute.procs {
        // C2: 身份上的首次、末次必须是这一分钟里真正采到的时刻，不能写成整分钟起点。
        let touch = resolve_proc(&tx, cache, proc)?;
        if touch.id > u32::MAX as i64 {
            anyhow::bail!("process instance id does not fit");
        }
        ids.insert(proc.key, touch.id as u32);
        touches.push(touch);
    }
    let raw = encode_minute(minute, &ids);
    let blob = zlib_compress_lv3(&raw)?;
    let flags = i64::from(minute.complete) | (i64::from(minute.gap) << 1);
    tx.execute(
        "INSERT INTO resource_minute_blocks (minute_ms, flags, ticks, codec, process_count, blob)
         VALUES (?1,?2,?3,?4,?5,?6)
         ON CONFLICT(minute_ms) DO UPDATE SET
            flags=excluded.flags,
            ticks=excluded.ticks,
            codec=excluded.codec,
            process_count=excluded.process_count,
            blob=excluded.blob",
        params![
            minute.start_ms,
            flags,
            i64::from(minute.ticks),
            CODEC_ZLIB_H1,
            minute.procs.len() as i64,
            blob
        ],
    )?;
    tx.commit()?;
    cache.accept(&touches);
    Ok(())
}

fn upsert_proc(
    conn: &Connection,
    proc: &crate::resource_history::ProcMinute,
    first_seen_ms: i64,
    last_seen_ms: i64,
) -> anyhow::Result<i64> {
    let known = proc.key.created_at != 0;
    let sql = format!(
        "INSERT INTO process_instances (
            pid, created_at, generation, creation_known, name,
            parent_pid, parent_created_at, parent_known, first_seen_ms, last_seen_ms,
            exe_path, file_version, role, framework
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
        ON CONFLICT(pid, created_at, generation) DO UPDATE SET
            name=excluded.name,
            parent_pid=COALESCE(process_instances.parent_pid, excluded.parent_pid),
            parent_created_at=COALESCE(process_instances.parent_created_at, excluded.parent_created_at),
            parent_known=MAX(process_instances.parent_known, excluded.parent_known),
            first_seen_ms=MIN(process_instances.first_seen_ms, excluded.first_seen_ms),
            last_seen_ms=MAX(process_instances.last_seen_ms, excluded.last_seen_ms),
            {META_KEEP}"
    );
    conn.execute(
        &sql,
        params![
            proc.key.pid,
            proc.key.created_at as i64,
            proc.key.generation,
            i64::from(known),
            proc.name,
            proc.parent_pid,
            proc.parent_created_at.map(|v| v as i64),
            i64::from(proc.parent_known),
            first_seen_ms,
            last_seen_ms,
            clean_meta(&proc.exe_path),
            clean_meta(&proc.file_version),
            clean_role(&proc.role),
            clean_meta(&proc.framework),
        ],
    )?;
    Ok(conn.query_row(
        "SELECT id FROM process_instances WHERE pid=?1 AND created_at=?2 AND generation=?3",
        params![proc.key.pid, proc.key.created_at as i64, proc.key.generation],
        |r| r.get(0),
    )?)
}

/// C2: 查询 `14:44:01`–`14:44:59` 时，这一分钟的块记在 `14:44:00`，起点早于查询起点也不能整分钟丢掉。
/// 起点不足一分钟时不能钳成 0，否则第 0 分钟会被比较条件整段丢掉。
pub fn minute_query_bounds(from_ms: i64, to_ms: i64) -> (i64, i64) {
    (from_ms.saturating_sub(60_000), to_ms)
}

fn minute_overlaps(start_ms: i64, from_ms: i64, to_ms: i64) -> bool {
    start_ms < to_ms && start_ms.saturating_add(60_000) > from_ms
}

fn each_minute(conn: &Connection, from_ms: i64, to_ms: i64, mut visit: impl FnMut(DecodedMinute)) -> anyhow::Result<usize> {
    let (low, high) = minute_query_bounds(from_ms, to_ms);
    let mut hot_minutes = std::collections::HashSet::new();
    let mut hot_rows = Vec::new();
    if minutes_ready(conn) {
        let mut stmt = conn.prepare(
            "SELECT minute_ms, codec, blob FROM resource_minute_blocks WHERE minute_ms > ?1 AND minute_ms < ?2 ORDER BY minute_ms",
        )?;
        let rows = stmt.query_map(params![low, high], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?))
        })?;
        for row in rows {
            let (m, codec, blob) = row?;
            hot_minutes.insert(m);
            hot_rows.push((m, codec, blob));
        }
    }
    let mut n = 0usize;
    let mut hot_idx = 0usize;
    if hour_blocks_ready(conn) {
        let h_low = low.div_euclid(HOUR_MS) * HOUR_MS;
        let mut stmt = conn.prepare(
            "SELECT codec, blob FROM resource_hour_blocks WHERE hour_ms >= ?1 AND hour_ms < ?2 ORDER BY hour_ms ASC",
        )?;
        let rows = stmt.query_map(params![h_low, high], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        for row in rows {
            let (codec, blob) = row?;
            let Some(entries) = decode_hour_bundle(codec, &blob) else { continue };
            for e in entries {
                if e.minute_ms <= low || e.minute_ms >= high || hot_minutes.contains(&e.minute_ms) {
                    continue;
                }
                while hot_idx < hot_rows.len() && hot_rows[hot_idx].0 < e.minute_ms {
                    let (_, hc, ref hb) = hot_rows[hot_idx];
                    hot_idx += 1;
                    if let Some(minute) = decode_stored_minute(hc, hb)
                        && minute_overlaps(minute.start_ms, from_ms, to_ms) {
                            n += 1;
                            visit(minute);
                        }
                }
                if let Some(minute) = decode_minute(&e.raw_h1)
                    && minute_overlaps(minute.start_ms, from_ms, to_ms) {
                        n += 1;
                        visit(minute);
                    }
            }
        }
    }
    while hot_idx < hot_rows.len() {
        let (_, hc, ref hb) = hot_rows[hot_idx];
        hot_idx += 1;
        if let Some(minute) = decode_stored_minute(hc, hb)
            && minute_overlaps(minute.start_ms, from_ms, to_ms) {
                n += 1;
                visit(minute);
            }
    }
    Ok(n)
}

#[derive(Clone)]
struct InstanceMeta {
    name: String,
    pid: u32,
    created: i64,
    generation: u32,
    parent_pid: Option<i64>,
    parent_created: Option<i64>,
    parent_known: bool,
    exe_path: Option<String>,
    file_version: Option<String>,
    role: Option<String>,
    framework: Option<String>,
    first_seen_ms: i64,
}

fn meta_select(conn: &Connection, qualifier: &str) -> String {
    if has_column(conn, "process_instances", "exe_path") {
        let cols = ["exe_path", "file_version", "role", "framework"];
        if qualifier.is_empty() {
            cols.join(", ")
        } else {
            cols.iter().map(|col| format!("{qualifier}.{col}")).collect::<Vec<_>>().join(", ")
        }
    } else {
        "NULL, NULL, NULL, NULL".to_string()
    }
}

fn text_val(value: Option<String>) -> Value {
    match value {
        Some(text) if !text.is_empty() => Value::String(text),
        _ => Value::Null,
    }
}

fn insert_meta(obj: &mut serde_json::Map<String, Value>, exe: Option<String>, version: Option<String>, role: Option<String>, framework: Option<String>) {
    obj.insert("exe_path".into(), text_val(exe));
    obj.insert("file_version".into(), text_val(version));
    obj.insert("role".into(), text_val(role));
    obj.insert("framework".into(), text_val(framework));
}

fn instance_meta(conn: &Connection) -> anyhow::Result<std::collections::HashMap<i64, InstanceMeta>> {
    let sql = format!(
        "SELECT id, name, pid, created_at, generation, parent_pid, parent_created_at, parent_known, first_seen_ms, {} FROM process_instances",
        meta_select(conn, "")
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            InstanceMeta {
                name: r.get(1)?,
                pid: r.get::<_, i64>(2)? as u32,
                created: r.get(3)?,
                generation: r.get::<_, i64>(4)? as u32,
                parent_pid: r.get(5)?,
                parent_created: r.get(6)?,
                parent_known: r.get::<_, i64>(7)? != 0,
                first_seen_ms: r.get(8)?,
                exe_path: r.get(9)?,
                file_version: r.get(10)?,
                role: r.get(11)?,
                framework: r.get(12)?,
            },
        ))
    })?;
    let mut map = std::collections::HashMap::new();
    for row in rows {
        let (id, meta) = row?;
        map.insert(id, meta);
    }
    Ok(map)
}

fn parent_json(meta: &InstanceMeta) -> Value {
    json!({
        "pid": meta.parent_pid,
        "created_at": meta.parent_created,
        "known": meta.parent_known,
    })
}

fn tree_metric_json(peak: Option<i64>, peak_ms: Option<i64>, skipped: u32) -> Value {
    match peak {
        Some(peak) => json!({
            "peak": peak,
            "peak_ms": peak_ms,
            "skipped": skipped,
            "basis": "aligned_sum",
        }),
        None => Value::Null,
    }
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
    let (mut oldest, mut newest, mut count, mut bytes): (Option<i64>, Option<i64>, i64, i64) = conn.query_row(
        "SELECT MIN(minute_ms), MAX(minute_ms), COUNT(*), COALESCE(SUM(LENGTH(blob)), 0) FROM resource_minute_blocks",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let hot_newest = newest;
    if hour_blocks_ready(conn) {
        let (h_old, h_new, h_cnt, h_bytes): (Option<i64>, Option<i64>, i64, i64) = conn.query_row(
            "SELECT MIN(oldest_minute_ms), MAX(newest_minute_ms), COALESCE(SUM(minute_count), 0), COALESCE(SUM(LENGTH(blob)), 0) FROM resource_hour_blocks",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        oldest = match (oldest, h_old) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        newest = match (newest, h_new) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        count += h_cnt;
        bytes += h_bytes;
    }
    // C2: 最新一块若还没标完成，查询已经能读到当前这一分钟，不能再报告未包含。
    let includes_open_minute = match hot_newest {
        Some(ms) if Some(ms) == newest => {
            let flags: i64 = conn.query_row(
                "SELECT flags FROM resource_minute_blocks WHERE minute_ms=?1",
                [ms],
                |r| r.get(0),
            )?;
            flags & 1 == 0
        }
        _ => false,
    };
    Ok(json!({
        "precision": "minute",
        "source": "resource_minute_blocks",
        "oldest_ms": oldest,
        "newest_ms": newest,
        "minutes": count,
        "blob_bytes": bytes,
        "includes_open_minute": includes_open_minute,
        "note": "includes_open_minute 为 true 时，最新一块是尚未结束的当前分钟，服务会继续覆盖写入。缺失的分钟不会被补成 0。",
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
    let meta = instance_meta(conn)?;
    struct RankAcc {
        level: Level,
        samples: u32,
        exited: bool,
        tree_handles: Option<i64>,
        tree_handles_ms: Option<i64>,
        tree_commit: Option<i64>,
        tree_commit_ms: Option<i64>,
        tree_skipped: u32,
    }
    let mut merged: std::collections::HashMap<u32, RankAcc> = std::collections::HashMap::new();
    // C2: 逐分钟解码后立刻并进累计值再丢掉，避免把一整天所有进程同时展开在内存里。
    let minutes = each_minute(conn, from_ms, to_ms, |minute| {
        for proc in &minute.procs {
            let level = metric_level(proc, metric).clone();
            let entry = merged.entry(proc.instance_id).or_insert_with(|| RankAcc {
                level: Level::absent(),
                samples: 0,
                exited: false,
                tree_handles: None,
                tree_handles_ms: None,
                tree_commit: None,
                tree_commit_ms: None,
                tree_skipped: 0,
            });
            entry.level = crate::resource_history::merge_levels(&[entry.level.clone(), level]);
            entry.samples += proc.samples;
            entry.exited |= proc.exited;
        }
        for tree in &minute.trees {
            let Some(entry) = merged.get_mut(&tree.root_instance) else { continue };
            if let Some(peak) = tree.handles
                && entry.tree_handles.is_none_or(|v| peak >= v) {
                    entry.tree_handles = Some(peak);
                    entry.tree_handles_ms = tree.handles_ms;
                }
            if let Some(peak) = tree.commit
                && entry.tree_commit.is_none_or(|v| peak >= v) {
                    entry.tree_commit = Some(peak);
                    entry.tree_commit_ms = tree.commit_ms;
                }
            entry.tree_skipped = entry.tree_skipped.saturating_add(tree.skipped);
        }
    })?;
    let mut rows: Vec<Value> = Vec::new();
    for (id, acc) in &merged {
        let Some(info) = meta.get(&(*id as i64)) else { continue };
        if let Some(filter) = name
            && !info.name.to_ascii_lowercase().contains(&filter.to_ascii_lowercase()) && info.pid.to_string() != filter {
                continue;
            }
        if acc.level.samples == 0 {
            continue;
        }
        let row = json!({
            "instance_id": id,
            "pid": info.pid,
            "created_at": info.created,
            "generation": info.generation,
            "name": info.name,
            "parent": parent_json(info),
            "exe_path": text_val(info.exe_path.clone()),
            "file_version": text_val(info.file_version.clone()),
            "role": text_val(info.role.clone()),
            "framework": text_val(info.framework.clone()),
            "samples": acc.samples,
            "exited": acc.exited,
            "metric": level_json(&acc.level),
            "tree_handles": tree_metric_json(acc.tree_handles, acc.tree_handles_ms, acc.tree_skipped),
            "tree_commit": tree_metric_json(acc.tree_commit, acc.tree_commit_ms, acc.tree_skipped),
        });
        rows.push(row);
    }
    rows.sort_by(|a, b| {
        let ga = a["metric"]["max_growth"].as_i64().unwrap_or(i64::MIN);
        let gb = b["metric"]["max_growth"].as_i64().unwrap_or(i64::MIN);
        gb.cmp(&ga).then_with(|| a["pid"].as_i64().unwrap_or(0).cmp(&b["pid"].as_i64().unwrap_or(0)))
    });
    if limit > 0 {
        rows.truncate(limit);
    }
    Ok(json!({
        "precision": "minute",
        "from_ms": from_ms,
        "to_ms": to_ms,
        "metric": metric,
        "unit": metric_unit(metric),
        "aggregation": "weight_ms",
        "sort": "max_growth",
        "includes_exited": true,
        "minutes": minutes,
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

pub fn history_at_json(
    conn: &Connection,
    ts_ms: i64,
    limit: usize,
    sort: &str,
    name: Option<&str>,
) -> anyhow::Result<Value> {
    if !minutes_ready(conn) {
        return Ok(no_minutes("history_at"));
    }
    let minute_ms = ts_ms.div_euclid(60_000) * 60_000;
    let Some(minute) = load_minute(conn, minute_ms)? else {
        return Ok(json!({
            "precision": "minute",
            "minute_ms": minute_ms,
            "available": false,
            "rows": [],
            "process_count": 0,
        }));
    };
    let meta = instance_meta(conn)?;
    let mut children: std::collections::HashMap<(u32, i64), u32> = std::collections::HashMap::new();
    for proc in &minute.procs {
        let Some(info) = meta.get(&(proc.instance_id as i64)) else { continue };
        if info.parent_known
            && let (Some(pid), Some(created)) = (info.parent_pid, info.parent_created) {
                *children.entry((pid as u32, created)).or_default() += 1;
            }
    }
    let mut rows = Vec::new();
    for proc in &minute.procs {
        let Some(info) = meta.get(&(proc.instance_id as i64)) else { continue };
        let tree = minute.trees.iter().find(|t| t.root_instance == proc.instance_id);
        rows.push(json!({
            "instance_id": proc.instance_id,
            "pid": info.pid,
            "created_at": info.created,
            "generation": info.generation,
            "name": info.name,
            "exe_path": text_val(info.exe_path.clone()),
            "file_version": text_val(info.file_version.clone()),
            "role": text_val(info.role.clone()),
            "framework": text_val(info.framework.clone()),
            "parent": parent_json(info),
            "children_in_minute": children.get(&(info.pid, info.created)).copied().unwrap_or(0),
            "samples": proc.samples,
            "exited": proc.exited,
            "gap": proc.gap,
            "handles": level_json(&proc.handles),
            "cpu": level_json(&proc.cpu),
            "threads": level_json(&proc.threads),
            "commit": level_json(&proc.commit),
            "working_set": level_json(&proc.working_set),
            "private_ws": level_json(&proc.private_ws),
            "tree_handles": tree.map(|t| tree_metric_json(t.handles, t.handles_ms, t.skipped)).unwrap_or(Value::Null),
            "tree_commit": tree.map(|t| tree_metric_json(t.commit, t.commit_ms, t.skipped)).unwrap_or(Value::Null),
            "read_bytes": if proc.io_reset && proc.read_bytes == 0 { Value::Null } else { json!(proc.read_bytes) },
            "write_bytes": if proc.io_reset && proc.write_bytes == 0 { Value::Null } else { json!(proc.write_bytes) },
        }));
    }
    let process_count = rows.len();
    if let Some(filter) = name.map(str::trim).filter(|s| !s.is_empty()) {
        let needle = filter.to_ascii_lowercase();
        rows.retain(|row| {
            let proc_name = row["name"].as_str().unwrap_or("").to_ascii_lowercase();
            proc_name.contains(&needle) || row["pid"].as_i64().unwrap_or(0).to_string() == needle
        });
    }
    sort_minute_rows(&mut rows, sort);
    let matched = rows.len();
    if limit > 0 {
        rows.truncate(limit);
    }
    Ok(json!({
        "precision": "minute",
        "minute_ms": minute.start_ms,
        "complete": minute.complete,
        "gap": minute.gap,
        "available": true,
        "sort": sort,
        "process_count": process_count,
        "matched": matched,
        "truncated": limit > 0 && rows.len() < matched,
        "note": "这是这一分钟的统计，不是某一秒的进程快照。树峰值是这一分钟里以该进程为根、同一采样时刻相加的峰值；没有子进程或没有单独记下时为 null。",
        "rows": rows,
    }))
}

fn sort_minute_rows(rows: &mut [Value], sort: &str) {
    match sort {
        "name" => rows.sort_by(|a, b| {
            let na = a["name"].as_str().unwrap_or("").to_ascii_lowercase();
            let nb = b["name"].as_str().unwrap_or("").to_ascii_lowercase();
            na.cmp(&nb).then(a["pid"].as_i64().unwrap_or(0).cmp(&b["pid"].as_i64().unwrap_or(0)))
        }),
        "pid" => rows.sort_by_key(|row| row["pid"].as_i64().unwrap_or(0)),
        "growth" => rows.sort_by(|a, b| {
            let ga = a.pointer("/handles/max_growth").and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
            let gb = b.pointer("/handles/max_growth").and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
            gb.cmp(&ga).then(a["pid"].as_i64().unwrap_or(0).cmp(&b["pid"].as_i64().unwrap_or(0)))
        }),
        "memory" | "private" | "private_ws" => rows.sort_by(|a, b| {
            let ga = a.pointer("/private_ws/last").and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
            let gb = b.pointer("/private_ws/last").and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
            gb.cmp(&ga).then(a["pid"].as_i64().unwrap_or(0).cmp(&b["pid"].as_i64().unwrap_or(0)))
        }),
        _ => rows.sort_by(|a, b| {
            let ga = a.pointer("/handles/last").and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
            let gb = b.pointer("/handles/last").and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
            gb.cmp(&ga).then(a["pid"].as_i64().unwrap_or(0).cmp(&b["pid"].as_i64().unwrap_or(0)))
        }),
    }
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
    let mut points = Vec::new();
    let _minutes = each_minute(conn, from_ms, to_ms, |minute| {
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
    })?;
    let meta = instance_meta(conn)?;
    let info = meta.get(&instance_id);
    Ok(json!({
        "precision": "minute",
        "pid": pid,
        "created_at": created_at,
        "generation": generation,
        "instance_id": instance_id,
        "exe_path": text_val(info.and_then(|m| m.exe_path.clone())),
        "file_version": text_val(info.and_then(|m| m.file_version.clone())),
        "role": text_val(info.and_then(|m| m.role.clone())),
        "framework": text_val(info.and_then(|m| m.framework.clone())),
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
    let a = load_minute(conn, a_minute)?;
    let b = load_minute(conn, b_minute)?;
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
        let Some(info) = meta.get(&(id as i64)) else { continue };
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
            "pid": info.pid,
            "created_at": info.created,
            "generation": info.generation,
            "name": info.name,
            "parent": parent_json(info),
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
    match ms.and_then(DateTime::<Utc>::from_timestamp_millis) {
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
    let subject_known = has_column(conn, "resource_anomaly_actors", "subject");
    for event in &mut events {
        let id = event.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
        // C2: 列表上的名字必须是触发主体。没有记下主体时留空，不能改用实例号最小或句柄最高的进程。
        #[expect(clippy::type_complexity)]
        let subject: Option<(String, i64, Option<String>, Option<String>, Option<String>, Option<String>)> = if subject_known {
            let sql = format!(
                "SELECT i.name, i.pid, {} FROM resource_anomaly_actors a
                 JOIN process_instances i ON i.id = a.instance_id
                 WHERE a.event_id=?1 AND a.subject=1
                 ORDER BY a.instance_id
                 LIMIT 1",
                meta_select(conn, "i")
            );
            conn.query_row(&sql, [id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
            })
            .optional()?
        } else {
            None
        };
        if let Some(obj) = event.as_object_mut() {
            obj.insert("subject".into(), json!(subject.as_ref().map(|(name, _, _, _, _, _)| name.clone())));
            obj.insert("subject_pid".into(), json!(subject.as_ref().map(|(_, pid, _, _, _, _)| *pid)));
            let (exe, version, role, framework) = subject
                .as_ref()
                .map(|(_, _, exe, version, role, framework)| (exe.clone(), version.clone(), role.clone(), framework.clone()))
                .unwrap_or((None, None, None, None));
            insert_meta(obj, exe, version, role, framework);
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
    let pointer = match metric {
        "commit" | "commit_bytes" => "/commit_bytes/growth",
        "threads" => "/threads/growth",
        "private_working_set" | "private_ws" => "/private_working_set_bytes/peak",
        _ => "/handles/growth",
    };
    let mut ranked = actors;
    // C2: 增长写在 handles.growth 里。按不存在的顶层字段排会保持句柄名次，把没增长的进程排到主体前面。
    ranked.sort_by(|a, b| {
        let av = a.pointer(pointer).and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
        let bv = b.pointer(pointer).and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
        bv.cmp(&av).then_with(|| {
            a.pointer("/identity/pid").and_then(|v| v.as_i64()).unwrap_or(0)
                .cmp(&b.pointer("/identity/pid").and_then(|v| v.as_i64()).unwrap_or(0))
        })
    });
    Ok(json!({
        "ok": true,
        "query": "resource_rank",
        "found": true,
        "id": id,
        "metric": if pointer == "/handles/growth" { "handles" } else { metric },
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
    series_json_inner(conn, id, instance, pid, created_at, false)
}

pub fn series_json_inner(
    conn: &Connection,
    id: i64,
    instance: Option<i64>,
    pid: Option<u32>,
    created_at: Option<i64>,
    chain: bool,
) -> anyhow::Result<Value> {
    if !tables_ready(conn) {
        return Ok(missing("resource_series"));
    }
    if !event_exists(conn, id)? {
        return Ok(json!({"ok": true, "query": "resource_series", "found": false, "id": id, "units": units()}));
    }
    let explicit = instance.is_some() || pid.is_some();
    let subject_expr = if has_column(conn, "resource_anomaly_actors", "subject") {
        "a.subject"
    } else {
        "0"
    };
    let mut matches: Vec<(i64, String, i64, i64, i64)> = Vec::new();
    let mut stmt = conn.prepare(&format!(
        "SELECT i.id, i.name, i.pid, i.created_at, i.generation, {subject_expr}
         FROM resource_anomaly_actors a
         JOIN process_instances i ON i.id = a.instance_id
         WHERE a.event_id = ?1",
    ))?;
    let rows = stmt.query_map([id], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)? != 0,
        ))
    })?;
    for row in rows {
        let (iid, name, ipid, created, generation, subject) = row?;
        // C2: 不指定进程时只返回触发主体。句柄更高的其他进程不能顶上。
        let hit = if let Some(v) = instance {
            v == iid
        } else if let Some(p) = pid {
            p as i64 == ipid && created_at.map(|c| c == created).unwrap_or(true)
        } else {
            subject
        };
        if hit {
            matches.push((iid, name, ipid, created, generation));
        }
    }
    if !explicit && matches.is_empty() {
        return Ok(json!({
            "ok": true,
            "query": "resource_series",
            "found": false,
            "reason": "no_subject",
            "id": id,
            "units": units(),
            "complete": true,
            "note": "这次异常没有记下主体进程。",
        }));
    }
    if matches.len() > 1 && ((pid.is_some() && created_at.is_none()) || !explicit) {
        return Ok(json!({
            "ok": true,
            "query": "resource_series",
            "found": true,
            "ambiguous": true,
            "reason": if explicit { "pid" } else { "subject" },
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
    let segments = if chain { chain_segment_ids(conn, id)? } else { vec![id] };
    let mut proc_parts = Vec::new();
    let mut sys_parts = Vec::new();
    for (ord, seg) in segments.iter().copied().enumerate() {
        if let Some(points) = read_process_points(conn, seg, *iid)? {
            proc_parts.push((ord as u32, points));
        }
        if let Some(points) = read_system_points(conn, seg)? {
            sys_parts.push((ord as u32, points));
        }
    }
    let points = dedup_series(proc_parts);
    let system = dedup_sys(sys_parts);
    let meta = instance_meta(conn)?.get(iid).cloned();
    let mut body = json!({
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
            "exe_path": text_val(meta.as_ref().and_then(|m| m.exe_path.clone())),
            "file_version": text_val(meta.as_ref().and_then(|m| m.file_version.clone())),
            "role": text_val(meta.as_ref().and_then(|m| m.role.clone())),
            "framework": text_val(meta.as_ref().and_then(|m| m.framework.clone())),
        },
        "points": points.iter().map(series_point_json).collect::<Vec<_>>(),
        "system_points": system.as_ref().map(|rows| rows.iter().map(sys_point_json).collect::<Vec<_>>()),
    });
    if chain
        && let Some(obj) = body.as_object_mut() {
            obj.insert("chain".into(), json!(true));
            obj.insert("chain_root_id".into(), json!(segments.first().copied().unwrap_or(id)));
            obj.insert("segment_ids".into(), json!(segments));
            obj.insert("segment_count".into(), json!(segments.len()));
        }
    Ok(body)
}

pub fn event_id_for_instance(
    conn: &Connection,
    from_ms: i64,
    to_ms: i64,
    pid: u32,
    created_at: i64,
) -> anyhow::Result<Option<i64>> {
    if !tables_ready(conn) {
        return Ok(None);
    }
    let order = if has_column(conn, "resource_anomaly_actors", "subject") {
        "a.subject DESC, e.triggered_ms DESC"
    } else {
        "e.triggered_ms DESC"
    };
    let sql = format!(
        "SELECT e.id FROM resource_anomaly_events e
         JOIN resource_anomaly_actors a ON a.event_id = e.id
         JOIN process_instances i ON i.id = a.instance_id
         WHERE i.pid=?1 AND i.created_at=?2
           AND e.triggered_ms>=?3 AND e.triggered_ms<=?4
         ORDER BY {order}
         LIMIT 1"
    );
    Ok(conn
        .query_row(&sql, params![pid, created_at, from_ms, to_ms], |r| r.get(0))
        .optional()?)
}

pub fn instance_identity(conn: &Connection, instance_id: i64) -> anyhow::Result<Option<Value>> {
    if !minutes_ready(conn) && !tables_ready(conn) {
        return Ok(None);
    }
    let sql = format!(
        "SELECT name, pid, created_at, generation, {} FROM process_instances WHERE id=?1",
        meta_select(conn, "")
    );
    let row = conn
        .query_row(&sql, [instance_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
            ))
        })
        .optional()?;
    Ok(row.map(|(name, pid, created, generation, exe, version, role, framework)| {
        json!({
            "instance_id": instance_id,
            "name": name,
            "pid": pid,
            "created_at": created,
            "generation": generation,
            "exe_path": text_val(exe),
            "file_version": text_val(version),
            "role": text_val(role),
            "framework": text_val(framework),
        })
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

fn inflate_codec(codec: i64, blob: &[u8]) -> Option<Vec<u8>> {
    match codec {
        CODEC_ZLIB_P1 | CODEC_ZLIB_S1 => zlib_decompress(blob),
        _ => Some(blob.to_vec()),
    }
}

fn decode_stored_minute(codec: i64, blob: &[u8]) -> Option<DecodedMinute> {
    let raw = inflate_codec(codec, blob)?;
    decode_minute(&raw)
}

/// C2: 曲线分成主行 + 不可变增量块 + 待定 tail 三段存放，读的时候按顺序拼回去。
fn load_series_blobs(conn: &Connection, event_id: i64, instance_id: i64) -> anyhow::Result<Vec<(i64, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut push = |sql: &str, sql_params: &[&dyn rusqlite::ToSql], optional_table: bool| -> anyhow::Result<()> {
        let mut stmt = match conn.prepare(sql) {
            Ok(stmt) => stmt,
            Err(err) if optional_table && err.to_string().contains("no such table") => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let rows = stmt.query_map(sql_params, |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        for row in rows {
            out.push(row?);
        }
        Ok(())
    };
    push(
        "SELECT codec, blob FROM resource_anomaly_series WHERE event_id=?1 AND instance_id=?2",
        &[&event_id, &instance_id],
        false,
    )?;
    push(
        "SELECT codec, blob FROM resource_anomaly_series_chunk WHERE event_id=?1 AND instance_id=?2 ORDER BY seq",
        &[&event_id, &instance_id],
        true,
    )?;
    push(
        "SELECT codec, blob FROM resource_anomaly_series_tail WHERE event_id=?1 AND instance_id=?2",
        &[&event_id, &instance_id],
        true,
    )?;
    Ok(out)
}

fn read_process_points(conn: &Connection, event_id: i64, instance_id: i64) -> anyhow::Result<Option<Vec<crate::resource_track::SeriesPoint>>> {
    let blobs = load_series_blobs(conn, event_id, instance_id)?;
    if blobs.is_empty() {
        return Ok(None);
    }
    let mut out: Vec<crate::resource_track::SeriesPoint> = Vec::new();
    for (codec, blob) in blobs {
        let Some(points) = inflate_codec(codec, &blob).and_then(|raw| decode_process_series(&raw)) else {
            continue;
        };
        for point in points {
            if out.last().is_none_or(|last| last.ts_ms < point.ts_ms) {
                out.push(point);
            }
        }
    }
    Ok(Some(out))
}

fn read_system_points(conn: &Connection, event_id: i64) -> anyhow::Result<Option<Vec<crate::resource_track::SysSeriesPoint>>> {
    let blobs = load_series_blobs(conn, event_id, 0)?;
    if blobs.is_empty() {
        return Ok(None);
    }
    let mut out: Vec<crate::resource_track::SysSeriesPoint> = Vec::new();
    for (codec, blob) in blobs {
        let Some(points) = inflate_codec(codec, &blob).and_then(|raw| decode_system_series(&raw)) else {
            continue;
        };
        for point in points {
            if out.last().is_none_or(|last| last.ts_ms < point.ts_ms) {
                out.push(point);
            }
        }
    }
    Ok(Some(out))
}

fn dedup_series(parts: Vec<(u32, Vec<crate::resource_track::SeriesPoint>)>) -> Vec<crate::resource_track::SeriesPoint> {
    let mut map = std::collections::BTreeMap::new();
    for (ord, points) in parts {
        for point in points {
            match map.get(&point.ts_ms) {
                Some((prev, _)) if *prev > ord => {}
                _ => {
                    map.insert(point.ts_ms, (ord, point));
                }
            }
        }
    }
    map.into_values().map(|(_, point)| point).collect()
}

fn dedup_sys(parts: Vec<(u32, Vec<crate::resource_track::SysSeriesPoint>)>) -> Option<Vec<crate::resource_track::SysSeriesPoint>> {
    if parts.is_empty() {
        return None;
    }
    let mut map = std::collections::BTreeMap::new();
    for (ord, points) in parts {
        for point in points {
            match map.get(&point.ts_ms) {
                Some((prev, _)) if *prev > ord => {}
                _ => {
                    map.insert(point.ts_ms, (ord, point));
                }
            }
        }
    }
    Some(map.into_values().map(|(_, point)| point).collect())
}

struct ChainSeg {
    id: i64,
    track_key: String,
    prev: Option<String>,
    segment_index: i64,
    started_ms: i64,
}

fn load_chain_node(conn: &Connection, id: i64) -> anyhow::Result<Option<ChainSeg>> {
    conn.query_row(
        "SELECT id, track_key, prev_track_key, segment_index, started_ms FROM resource_anomaly_events WHERE id=?1",
        [id],
        |r| {
            Ok(ChainSeg {
                id: r.get(0)?,
                track_key: r.get(1)?,
                prev: r.get(2)?,
                segment_index: r.get(3)?,
                started_ms: r.get(4)?,
            })
        },
    )
    .optional()
    .map_err(Into::into)
}

fn chain_nodes(conn: &Connection, start_id: i64) -> anyhow::Result<Vec<ChainSeg>> {
    let Some(start) = load_chain_node(conn, start_id)? else {
        return Ok(Vec::new());
    };
    let mut nodes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut cursor = Some(start);
    while let Some(node) = cursor {
        if !seen.insert(node.id) {
            break;
        }
        let prev = node.prev.clone();
        nodes.push(node);
        cursor = match prev {
            Some(key) => conn
                .query_row(
                    "SELECT id FROM resource_anomaly_events WHERE track_key=?1",
                    [key],
                    |r| r.get::<_, i64>(0),
                )
                .optional()?
                .map(|id| load_chain_node(conn, id))
                .transpose()?
                .flatten(),
            None => None,
        };
    }
    let mut index = 0;
    while index < nodes.len() {
        let key = nodes[index].track_key.clone();
        let mut stmt = conn.prepare(
            "SELECT id FROM resource_anomaly_events WHERE prev_track_key=?1 ORDER BY segment_index, id",
        )?;
        let children: Vec<i64> = stmt.query_map([key], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for child in children {
            if seen.insert(child)
                && let Some(node) = load_chain_node(conn, child)? {
                    nodes.push(node);
                }
        }
        index += 1;
    }
    nodes.sort_by(|a, b| {
        a.segment_index
            .cmp(&b.segment_index)
            .then(a.started_ms.cmp(&b.started_ms))
            .then(a.id.cmp(&b.id))
    });
    Ok(nodes)
}

fn chain_segment_ids(conn: &Connection, id: i64) -> anyhow::Result<Vec<i64>> {
    Ok(chain_nodes(conn, id)?.into_iter().map(|node| node.id).collect())
}

fn json_i64(value: &Value, path: &str) -> Option<i64> {
    value.pointer(path).and_then(|item| item.as_i64())
}

fn merge_metric(rows: &[(i64, Value)], prefix: &str, with_exit: bool) -> Value {
    let start = rows.iter().find_map(|(_, actor)| json_i64(actor, &format!("{prefix}/start")));
    let end = rows.iter().rev().find_map(|(_, actor)| json_i64(actor, &format!("{prefix}/end")));
    let mut peak = None;
    let mut peak_ms = None;
    for (_, actor) in rows {
        if let Some(value) = json_i64(actor, &format!("{prefix}/peak"))
            && peak.is_none_or(|current| value > current) {
                peak = Some(value);
                peak_ms = json_i64(actor, &format!("{prefix}/peak_ms"));
            }
    }
    let stored_growth = rows.iter().filter_map(|(_, actor)| json_i64(actor, &format!("{prefix}/growth"))).max();
    let growth = stored_growth.or(start.zip(peak).map(|(from, top)| top - from));
    let released = peak.zip(end).map(|(top, last)| (top - last).max(0));
    let released_on_exit = if with_exit {
        rows.iter().rev().find_map(|(_, actor)| json_i64(actor, &format!("{prefix}/released_on_exit")))
    } else {
        None
    };
    if with_exit {
        metric_full(start, peak, end, peak_ms, growth, released, released_on_exit)
    } else {
        json!({
            "start": start,
            "peak": peak,
            "end": end,
            "peak_ms": peak_ms,
            "peak_at": ms_text(peak_ms),
            "growth": growth,
            "released": released,
        })
    }
}

fn merge_tree(rows: &[(i64, Value)], path: &str) -> Value {
    let mut peak = None;
    let mut peak_ms = None;
    let mut growth = None;
    for (_, actor) in rows {
        if let Some(value) = json_i64(actor, &format!("{path}/peak"))
            && peak.is_none_or(|current| value > current) {
                peak = Some(value);
                peak_ms = json_i64(actor, &format!("{path}/peak_ms"));
                growth = json_i64(actor, &format!("{path}/growth"));
            }
    }
    json!({
        "peak": peak,
        "peak_ms": peak_ms,
        "peak_at": ms_text(peak_ms),
        "growth": growth,
        "basis": if peak.is_some() { Value::String("aligned_sum".into()) } else { Value::Null },
    })
}

fn merge_one_actor(rows: &[(i64, Value)]) -> Value {
    let Some((_, latest)) = rows.last() else {
        return Value::Null;
    };
    let mut actor = latest.clone();
    let subject = rows.iter().any(|(_, item)| item.get("subject").and_then(|v| v.as_bool()).unwrap_or(false));
    let born = rows.iter().any(|(_, item)| item.get("born_in_window").and_then(|v| v.as_bool()).unwrap_or(false));
    let complete = rows.iter().all(|(_, item)| item.get("data_complete").and_then(|v| v.as_bool()).unwrap_or(false));
    let role = if rows.iter().any(|(_, item)| item.get("role").and_then(|v| v.as_str()) == Some("root")) {
        "root"
    } else {
        latest.get("role").and_then(|v| v.as_str()).unwrap_or("child")
    };
    if let Some(obj) = actor.as_object_mut() {
        obj.insert("handles".into(), merge_metric(rows, "/handles", true));
        obj.insert("commit_bytes".into(), merge_metric(rows, "/commit_bytes", true));
        obj.insert("threads".into(), merge_metric(rows, "/threads", false));
        obj.insert("subject".into(), json!(subject));
        obj.insert("born_in_window".into(), json!(born));
        obj.insert("data_complete".into(), json!(complete));
        obj.insert("role".into(), json!(role));
        if born {
            obj.insert("attribution".into(), json!("born_in_window"));
        }
        obj.insert("tree_handles".into(), merge_tree(rows, "/tree_handles"));
        obj.insert("tree_commit_bytes".into(), merge_tree(rows, "/tree_commit_bytes"));
    }
    actor
}

fn merge_chain_actors(groups: &[(i64, Vec<Value>)]) -> Vec<Value> {
    let mut order = Vec::new();
    let mut bucket: std::collections::HashMap<i64, Vec<(i64, Value)>> = std::collections::HashMap::new();
    for (started, actors) in groups {
        for actor in actors {
            let Some(id) = actor.pointer("/identity/instance_id").and_then(|v| v.as_i64()) else { continue };
            if !bucket.contains_key(&id) {
                order.push(id);
            }
            bucket.entry(id).or_default().push((*started, actor.clone()));
        }
    }
    order
        .into_iter()
        .map(|id| merge_one_actor(&bucket.remove(&id).unwrap_or_default()))
        .collect()
}

fn chain_peak_ms(actors: &[Value], segments: &[Value]) -> Option<i64> {
    for path in ["/handles", "/commit_bytes", "/threads"] {
        let mut best: Option<(i64, i64)> = None;
        for actor in actors {
            let Some(peak) = json_i64(actor, &format!("{path}/peak")) else { continue };
            let Some(ts) = json_i64(actor, &format!("{path}/peak_ms")) else { continue };
            if best.is_none_or(|(current, _)| peak > current) {
                best = Some((peak, ts));
            }
        }
        if let Some((_, ts)) = best {
            return Some(ts);
        }
    }
    segments.iter().filter_map(|seg| seg.get("peak_ms").and_then(|v| v.as_i64())).max()
}

/// C2: 沿 prev_track_key 把一次异常被切开的各段拼成一条，重叠的时间点只留一份。
pub fn event_chain_json(conn: &Connection, event_id: i64) -> anyhow::Result<Value> {
    if !tables_ready(conn) {
        return Ok(missing("resource_chain"));
    }
    let nodes = chain_nodes(conn, event_id)?;
    if nodes.is_empty() {
        return Ok(json!({
            "ok": true,
            "query": "resource_chain",
            "found": false,
            "id": event_id,
            "units": units(),
        }));
    }
    let mut segments = Vec::new();
    let mut actor_groups = Vec::new();
    for node in &nodes {
        if let Some(event) = load_event(conn, node.id)? {
            segments.push(event);
        }
        actor_groups.push((node.started_ms, load_actors(conn, node.id)?));
    }
    let actors = merge_chain_actors(&actor_groups);
    let started = nodes.iter().map(|node| node.started_ms).min().unwrap_or(0);
    let ended = segments.last().and_then(|seg| seg.get("ended_ms")).and_then(|v| v.as_i64());
    let final_status = segments
        .last()
        .and_then(|seg| seg.get("status"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let peak_ms = chain_peak_ms(&actors, &segments);
    let duration_ms = match ended {
        Some(end) if end >= started => json!(end - started),
        Some(_) => json!(0),
        None => Value::Null,
    };
    Ok(json!({
        "ok": true,
        "query": "resource_chain",
        "found": true,
        "units": units(),
        "id": event_id,
        "chain_root_id": nodes[0].id,
        "segment_ids": nodes.iter().map(|node| node.id).collect::<Vec<_>>(),
        "segment_count": nodes.len(),
        "started_ms": started,
        "started_at": ms_text(Some(started)),
        "peak_ms": peak_ms,
        "peak_at": ms_text(peak_ms),
        "ended_ms": ended,
        "ended_at": ms_text(ended),
        "duration_ms": duration_ms,
        "final_status": final_status,
        "actors": actors,
        "segments": segments,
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
    let subject_expr = if has_column(conn, "resource_anomaly_actors", "subject") {
        "a.subject"
    } else {
        "0"
    };
    let meta_expr = meta_select(conn, "i");
    let sql = format!(
        "SELECT i.id, i.pid, i.created_at, i.generation, i.creation_known, i.name, \
                i.parent_pid, i.parent_created_at, i.parent_known, i.first_seen_ms, i.last_seen_ms, \
                a.role, a.parent_instance_id, a.parent_link, a.exited, a.recovered, a.born_in_window, \
                a.data_complete, a.attribution, \
                a.handles_start, a.handles_peak, a.handles_end, a.handles_peak_ms, a.handles_growth, a.handles_released, a.handles_released_on_exit, \
                a.commit_start, a.commit_peak, a.commit_end, a.commit_peak_ms, a.commit_growth, a.commit_released, a.commit_released_on_exit, \
                a.threads_start, a.threads_peak, a.threads_end, a.threads_peak_ms, a.threads_growth, a.threads_released, \
                a.ws_start, a.ws_peak, a.ws_end, a.private_ws_start, a.private_ws_peak, a.private_ws_end, \
                a.cpu_peak_x100, a.tree_handles_peak, a.tree_handles_peak_ms, a.tree_handles_growth, \
                a.tree_commit_peak, a.tree_commit_peak_ms, a.tree_commit_growth, a.rank_handles, \
                {subject_expr}, {meta_expr} \
         FROM resource_anomaly_actors a \
         JOIN process_instances i ON i.id = a.instance_id \
         WHERE a.event_id = ?1 \
         ORDER BY COALESCE(a.rank_handles, 100000), i.pid"
    );
    let mut stmt = conn.prepare(&sql)?;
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
                "exe_path": text_val(r.get(54)?),
                "file_version": text_val(r.get(55)?),
                "role": text_val(r.get(56)?),
                "framework": text_val(r.get(57)?),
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
            "subject": r.get::<_, i64>(53)? != 0,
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
        if let Some(pid) = parent_id
            && let Some(pidx) = actors.iter().position(|a| a.pointer("/identity/instance_id").and_then(|v| v.as_i64()) == Some(pid))
                && pidx != i && self_id != Some(pid) {
                    child_ids[pidx].push(i);
                    continue;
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

pub struct TrendRequest<'a> {
    pub event_id: Option<i64>,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub name: Option<&'a str>,
    pub pid: Option<u32>,
    pub instance_id: Option<i64>,
    pub metric: &'a str,
}

pub fn resource_trend_json(conn: &Connection, req: &TrendRequest<'_>) -> anyhow::Result<Value> {
    let Some(metric) = TrendMetric::parse(req.metric) else {
        return Ok(json!({
            "ok": false,
            "query": "resource_trend",
            "error": format!("不认识的指标 {}", req.metric),
        }));
    };
    if let Some(event_id) = req.event_id {
        return trend_for_event(conn, event_id, req, metric);
    }
    if let (Some(from_ms), Some(to_ms)) = (req.from_ms, req.to_ms) {
        return trend_for_range(conn, from_ms, to_ms, req, metric);
    }
    Ok(json!({
        "ok": false,
        "query": "resource_trend",
        "error": "需要 --event，或同时给出 --from 和 --to",
    }))
}

fn series_metric(point: &crate::resource_track::SeriesPoint, metric: TrendMetric) -> Option<f64> {
    match metric {
        TrendMetric::Cpu => point.cpu_x100.map(|v| v as f64 / 100.0),
        TrendMetric::Commit => point.commit.map(|v| v as f64),
        TrendMetric::Ws => point.working_set.map(|v| v as f64),
        TrendMetric::PrivateWs => point.private_working_set.map(|v| v as f64),
        TrendMetric::Handles => point.handles.map(|v| v as f64),
        TrendMetric::Threads => point.threads.map(|v| v as f64),
    }
}

fn minute_metric(level: &Level, metric: TrendMetric) -> Option<f64> {
    let raw = level.last? as f64;
    if metric == TrendMetric::Cpu { Some(raw / 100.0) } else { Some(raw) }
}

fn actor_growth(actor: &Value, metric: TrendMetric) -> i64 {
    let path = match metric {
        TrendMetric::Commit => "/commit_bytes/growth",
        TrendMetric::Threads => "/threads/growth",
        TrendMetric::Ws => "/working_set_bytes/peak",
        TrendMetric::PrivateWs => "/private_working_set_bytes/peak",
        TrendMetric::Cpu => "/cpu_peak_x100",
        TrendMetric::Handles => "/handles/growth",
    };
    actor.pointer(path).and_then(|v| v.as_i64()).unwrap_or(i64::MIN / 4)
}

fn name_hit(name: &str, pid: i64, filter: &str) -> bool {
    let needle = filter.to_ascii_lowercase();
    name.to_ascii_lowercase().contains(&needle) || pid.to_string() == needle
}

#[expect(clippy::too_many_arguments)]
fn trend_json(
    mode: &str,
    metric: TrendMetric,
    precision: &str,
    report: crate::resource_trend::TrendReport,
    identity: Value,
    exited: bool,
    born_in_window: bool,
    found: bool,
    coverage_note: &str,
) -> Value {
    let mut body = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
    if let Some(obj) = body.as_object_mut() {
        obj.insert("ok".into(), json!(true));
        obj.insert("query".into(), json!("resource_trend"));
        obj.insert("mode".into(), json!(mode));
        obj.insert("found".into(), json!(found));
        obj.insert("metric".into(), json!(metric.as_str()));
        obj.insert("precision".into(), json!(precision));
        obj.insert("unit".into(), json!(match metric {
            TrendMetric::Cpu => "percent",
            TrendMetric::Commit | TrendMetric::Ws | TrendMetric::PrivateWs => "bytes",
            TrendMetric::Handles | TrendMetric::Threads => "count",
        }));
        obj.insert("exited".into(), json!(exited));
        obj.insert("born_in_window".into(), json!(born_in_window));
        obj.insert("identity".into(), identity);
        obj.insert("coverage_note".into(), json!(coverage_note));
    }
    body
}

fn trend_for_event(conn: &Connection, event_id: i64, req: &TrendRequest<'_>, metric: TrendMetric) -> anyhow::Result<Value> {
    if !tables_ready(conn) {
        return Ok(missing("resource_trend"));
    }
    let nodes = chain_nodes(conn, event_id)?;
    if nodes.is_empty() {
        return Ok(json!({
            "ok": true,
            "query": "resource_trend",
            "mode": "event",
            "found": false,
            "id": event_id,
            "precision": "second",
            "pattern": "insufficient",
            "evidence_level": "insufficient_evidence",
            "summary": "没有这次异常的记录。",
        }));
    }
    let mut groups = Vec::new();
    for node in &nodes {
        groups.push((node.started_ms, load_actors(conn, node.id)?));
    }
    let actors = merge_chain_actors(&groups);
    let explicit = req.instance_id.is_some() || req.pid.is_some() || req.name.filter(|s| !s.is_empty()).is_some();
    let mut hits: Vec<&Value> = actors.iter().filter(|actor| {
        let id = actor.pointer("/identity/instance_id").and_then(|v| v.as_i64());
        let pid = actor.pointer("/identity/pid").and_then(|v| v.as_i64()).unwrap_or(-1);
        let name = actor.pointer("/identity/name").and_then(|v| v.as_str()).unwrap_or("");
        if let Some(want) = req.instance_id {
            return id == Some(want);
        }
        if let Some(want) = req.pid
            && pid != want as i64 {
                return false;
            }
        if let Some(filter) = req.name.filter(|s| !s.is_empty())
            && !name_hit(name, pid, filter) {
                return false;
            }
        true
    }).collect();
    if !explicit {
        if let Some(subject) = actors.iter().find(|actor| actor.get("subject").and_then(|v| v.as_bool()) == Some(true)) {
            hits = vec![subject];
        } else {
            hits.sort_by_key(|a| std::cmp::Reverse(actor_growth(a, metric)));
            hits.truncate(1);
        }
    }
    if hits.len() > 1 {
        return Ok(json!({
            "ok": true,
            "query": "resource_trend",
            "mode": "event",
            "found": true,
            "ambiguous": true,
            "id": event_id,
            "precision": "second",
            "candidates": hits.iter().map(|actor| actor.get("identity").cloned().unwrap_or(Value::Null)).collect::<Vec<_>>(),
            "summary": "有多个进程对得上，请用 --instance 指定一个。",
        }));
    }
    let Some(actor) = hits.first().copied() else {
        return Ok(json!({
            "ok": true,
            "query": "resource_trend",
            "mode": "event",
            "found": false,
            "id": event_id,
            "precision": "second",
            "pattern": "insufficient",
            "evidence_level": "insufficient_evidence",
            "summary": "这次异常里没有对得上的进程。",
        }));
    };
    let Some(instance_id) = actor.pointer("/identity/instance_id").and_then(|v| v.as_i64()) else {
        return Ok(json!({
            "ok": true,
            "query": "resource_trend",
            "found": false,
            "pattern": "insufficient",
            "evidence_level": "insufficient_evidence",
            "summary": "这个进程没有实例号。",
        }));
    };
    let mut parts = Vec::new();
    let mut gaps = 0i64;
    for (ord, node) in nodes.iter().enumerate() {
        if let Some(points) = read_process_points(conn, node.id, instance_id)? {
            gaps += points.iter().filter(|p| p.gap_before).count() as i64;
            parts.push((ord as u32, points));
        }
    }
    let series = dedup_series(parts);
    let trend_points: Vec<TrendPoint> = series.iter().filter_map(|p| {
        series_metric(p, metric).map(|value| TrendPoint { ts_ms: p.ts_ms, value })
    }).collect();
    let exited = actor.get("exited").and_then(|v| v.as_bool()).unwrap_or(false);
    let born = actor.get("born_in_window").and_then(|v| v.as_bool()).unwrap_or(false);
    let report = diagnose_trend(metric, &trend_points, exited, born, "second");
    let note = if trend_points.is_empty() {
        "分段链上没有这个进程的秒级采样。".to_string()
    } else {
        format!(
            "秒级曲线来自 {} 段拼接，共 {} 个点，其中 {} 个点标记了采样间隔。",
            nodes.len(),
            trend_points.len(),
            gaps
        )
    };
    let mut body = trend_json("event", metric, "second", report, actor.get("identity").cloned().unwrap_or(Value::Null), exited, born, true, &note);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("id".into(), json!(event_id));
        obj.insert("segment_ids".into(), json!(nodes.iter().map(|n| n.id).collect::<Vec<_>>()));
        obj.insert("segment_count".into(), json!(nodes.len()));
    }
    Ok(body)
}

fn trend_for_range(conn: &Connection, from_ms: i64, to_ms: i64, req: &TrendRequest<'_>, metric: TrendMetric) -> anyhow::Result<Value> {
    if !minutes_ready(conn) {
        let report = diagnose_trend(metric, &[], false, false, "minute");
        let note = "还没有分钟记录。没有采到的时间不会被补成 0。";
        let mut body = trend_json("range", metric, "minute", report, Value::Null, false, false, false, note);
        if let Some(obj) = body.as_object_mut() {
            obj.insert("summary".into(), json!(note));
        }
        return Ok(body);
    }
    let meta = instance_meta(conn)?;
    struct Acc {
        points: Vec<TrendPoint>,
        exited: bool,
    }
    let mut acc: std::collections::HashMap<i64, Acc> = std::collections::HashMap::new();
    let blocks = each_minute(conn, from_ms, to_ms, |minute| {
        for proc in &minute.procs {
            let id = proc.instance_id as i64;
            let entry = acc.entry(id).or_insert_with(|| Acc { points: Vec::new(), exited: false });
            if proc.exited {
                entry.exited = true;
            }
            if let Some(value) = minute_metric(metric_level(proc, metric.as_str()), metric) {
                entry.points.push(TrendPoint { ts_ms: minute.start_ms, value });
            }
        }
    })?;
    let explicit = req.instance_id.is_some() || req.pid.is_some() || req.name.filter(|s| !s.is_empty()).is_some();
    let mut hits: Vec<i64> = acc.keys().copied().filter(|id| {
        let Some(info) = meta.get(id) else { return false };
        if let Some(want) = req.instance_id {
            return *id == want;
        }
        if let Some(want) = req.pid
            && info.pid != want {
                return false;
            }
        if let Some(filter) = req.name.filter(|s| !s.is_empty())
            && !name_hit(&info.name, info.pid as i64, filter) {
                return false;
            }
        true
    }).collect();
    if !explicit {
        hits.sort_by(|a, b| {
            let ga = acc.get(a).map(|row| row.points.last().map(|p| p.value).unwrap_or(0.0) - row.points.first().map(|p| p.value).unwrap_or(0.0)).unwrap_or(f64::MIN);
            let gb = acc.get(b).map(|row| row.points.last().map(|p| p.value).unwrap_or(0.0) - row.points.first().map(|p| p.value).unwrap_or(0.0)).unwrap_or(f64::MIN);
            gb.partial_cmp(&ga).unwrap_or(std::cmp::Ordering::Equal).then(a.cmp(b))
        });
        hits.truncate(1);
    }
    if hits.len() > 1 {
        return Ok(json!({
            "ok": true,
            "query": "resource_trend",
            "mode": "range",
            "found": true,
            "ambiguous": true,
            "precision": "minute",
            "candidates": hits.iter().filter_map(|id| meta.get(id).map(|info| json!({
                "instance_id": id,
                "name": info.name,
                "pid": info.pid,
                "created_at": info.created,
                "generation": info.generation,
                "exe_path": text_val(info.exe_path.clone()),
                "file_version": text_val(info.file_version.clone()),
                "role": text_val(info.role.clone()),
                "framework": text_val(info.framework.clone()),
            }))).collect::<Vec<_>>(),
            "summary": "这段时间有多个进程对得上，请用 --instance 指定一个。",
        }));
    }
    let note_empty = if blocks == 0 {
        "这个时间段没有分钟采样，看不出涨落。"
    } else {
        "这段分钟记录里没有对得上的进程。"
    };
    let Some(id) = hits.first().copied() else {
        let report = diagnose_trend(metric, &[], false, false, "minute");
        let mut body = trend_json("range", metric, "minute", report, Value::Null, false, false, false, note_empty);
        if let Some(obj) = body.as_object_mut() {
            obj.insert("summary".into(), json!(note_empty));
            obj.insert("from_ms".into(), json!(from_ms));
            obj.insert("to_ms".into(), json!(to_ms));
            obj.insert("minutes".into(), json!(blocks));
        }
        return Ok(body);
    };
    let row = acc.remove(&id).unwrap_or(Acc { points: Vec::new(), exited: false });
    let info = meta.get(&id);
    let born = info.is_some_and(|m| m.first_seen_ms >= from_ms && m.first_seen_ms < to_ms);
    let report = diagnose_trend(metric, &row.points, row.exited, born, "minute");
    let note = if row.points.is_empty() {
        format!("区间内有 {blocks} 个分钟块，但这个进程没有可读的 {metric_name} 采样。", metric_name = metric.as_str())
    } else if blocks > row.points.len() {
        format!("这个进程出现在 {} 个分钟里，区间内共有 {blocks} 个分钟块。缺的分钟没有补成 0。", row.points.len())
    } else {
        format!("分钟采样覆盖了区间内 {} 个分钟块。", row.points.len())
    };
    let identity = info.map(|m| json!({
        "instance_id": id,
        "name": m.name,
        "pid": m.pid,
        "created_at": m.created,
        "generation": m.generation,
        "exe_path": text_val(m.exe_path.clone()),
        "file_version": text_val(m.file_version.clone()),
        "role": text_val(m.role.clone()),
        "framework": text_val(m.framework.clone()),
    })).unwrap_or(Value::Null);
    let mut body = trend_json("range", metric, "minute", report, identity, row.exited, born, true, &note);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("from_ms".into(), json!(from_ms));
        obj.insert("to_ms".into(), json!(to_ms));
        obj.insert("minutes".into(), json!(blocks));
    }
    Ok(body)
}

const DEEP_SNAPSHOT_GAP_MS: i64 = 60_000;

#[derive(Clone, Debug)]
pub struct DeepSnapshotTarget {
    pub pid: u32,
    pub created_at: u64,
    pub generation: u32,
}

#[derive(Clone, Debug)]
pub struct DeepSnapshotRequest {
    pub track_key: String,
    pub phase: &'static str,
    pub include_handles: bool,
    pub targets: Vec<DeepSnapshotTarget>,
}

#[derive(Clone, Debug)]
pub struct DeepSnapshotWrite {
    pub track_key: Option<String>,
    pub event_id: Option<i64>,
    pub instance_id: Option<i64>,
    pub pid: u32,
    pub created_at: Option<u64>,
    pub generation: Option<u32>,
    pub ts_ms: i64,
    pub phase: String,
    pub mem_breakdown_json: String,
    pub handle_types_json: Option<String>,
    pub gui_objects_json: String,
    pub hot_threads_json: String,
}

pub enum DeepApply {
    Stored(i64),
    WaitingForEvent,
}

#[derive(Default)]
pub struct DeepSnapshotGate {
    rows: HashMap<String, DeepGateRow>,
}

struct DeepGateRow {
    captured: bool,
    last_deep_ms: i64,
    last_peak_ms: Option<i64>,
    last_triggered_ms: i64,
}

impl DeepSnapshotGate {
    // C2: 只在新触发或新峰值、且距上次同事件深层快照超过 60 秒时才采，平时不扫。
    pub fn decide(&self, snap: &PersistSnapshot, now_ms: i64) -> Option<DeepSnapshotRequest> {
        let targets = deep_targets(snap);
        if targets.is_empty() {
            return None;
        }
        let phase = match self.rows.get(&snap.track_key) {
            Some(row) if row.captured => {
                let retrigger = snap.last_triggered_ms != row.last_triggered_ms;
                let new_peak = snap.peak_ms != row.last_peak_ms;
                if !(retrigger || new_peak) || now_ms.saturating_sub(row.last_deep_ms) < DEEP_SNAPSHOT_GAP_MS {
                    return None;
                }
                if retrigger { "trigger" } else { "peak" }
            }
            _ => "trigger",
        };
        Some(DeepSnapshotRequest {
            track_key: snap.track_key.clone(),
            phase,
            include_handles: snapshot_wants_handles(snap),
            targets,
        })
    }

    pub fn mark(&mut self, snap: &PersistSnapshot, now_ms: i64) {
        if self.rows.len() > 256 {
            let cutoff = now_ms.saturating_sub(30 * 60 * 1000);
            self.rows.retain(|_, row| row.last_deep_ms >= cutoff);
            if self.rows.capacity() > 512 {
                self.rows.shrink_to(self.rows.len().max(64));
            }
        }
        self.rows.insert(
            snap.track_key.clone(),
            DeepGateRow {
                captured: true,
                last_deep_ms: now_ms,
                last_peak_ms: snap.peak_ms,
                last_triggered_ms: snap.last_triggered_ms,
            },
        );
    }
}

fn deep_targets(snap: &PersistSnapshot) -> Vec<DeepSnapshotTarget> {
    let mut out = Vec::new();
    for actor in &snap.actors {
        if !actor.subject || actor.exited {
            continue;
        }
        out.push(DeepSnapshotTarget {
            pid: actor.pid,
            created_at: actor.created_at,
            generation: actor.generation,
        });
        if out.len() == 2 {
            break;
        }
    }
    out
}

fn snapshot_wants_handles(snap: &PersistSnapshot) -> bool {
    snap.peak_metric == "handles" || snap.metrics_json.contains("handle")
}

pub fn deep_write_from_collect(
    track_key: &str,
    target: &DeepSnapshotTarget,
    phase: &str,
    ts_ms: i64,
    snap: &crate::win32::DeepSnapshot,
) -> DeepSnapshotWrite {
    DeepSnapshotWrite {
        track_key: Some(track_key.to_string()),
        event_id: None,
        instance_id: None,
        pid: target.pid,
        created_at: Some(target.created_at),
        generation: Some(target.generation),
        ts_ms,
        phase: phase.to_string(),
        mem_breakdown_json: snap.memory.to_json_string(),
        handle_types_json: snap.handles.as_ref().map(|row| row.to_json_string()),
        gui_objects_json: snap.gui.to_json_string(),
        hot_threads_json: crate::win32::hot_threads_json_string(&snap.hot_threads),
    }
}

pub fn apply_deep_snapshot(conn: &Connection, row: &DeepSnapshotWrite) -> anyhow::Result<DeepApply> {
    ensure_schema(conn)?;
    let event_id = if row.event_id.is_some() {
        row.event_id
    } else if let Some(key) = row.track_key.as_deref() {
        match conn
            .query_row(
                "SELECT id FROM resource_anomaly_events WHERE track_key=?1",
                [key],
                |r| r.get(0),
            )
            .optional()?
        {
            Some(id) => Some(id),
            None => return Ok(DeepApply::WaitingForEvent),
        }
    } else {
        None
    };
    let instance_id = row.instance_id.or_else(|| {
        let (created, generation) = (row.created_at?, row.generation?);
        conn.query_row(
            "SELECT id FROM process_instances WHERE pid=?1 AND created_at=?2 AND generation=?3",
            params![row.pid, created as i64, generation],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten()
    });
    conn.execute(
        "INSERT INTO resource_deep_snapshots (
            event_id, instance_id, pid, ts_ms, phase,
            mem_breakdown_json, handle_types_json, gui_objects_json, hot_threads_json
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            event_id,
            instance_id,
            row.pid,
            row.ts_ms,
            row.phase,
            row.mem_breakdown_json,
            row.handle_types_json,
            row.gui_objects_json,
            row.hot_threads_json,
        ],
    )?;
    Ok(DeepApply::Stored(conn.last_insert_rowid()))
}

pub fn deep_snapshots_json(conn: &Connection, event_id: Option<i64>, pid: Option<u32>) -> anyhow::Result<Value> {
    if !table_exists(conn, "resource_deep_snapshots") {
        return Ok(json!({
            "ok": false,
            "error": "resource tables are not initialized",
            "snapshots": [],
        }));
    }
    let mut stmt = conn.prepare(
        "SELECT id, event_id, instance_id, pid, ts_ms, phase,
                mem_breakdown_json, handle_types_json, gui_objects_json, hot_threads_json
         FROM resource_deep_snapshots
         WHERE (?1 IS NULL OR event_id = ?1) AND (?2 IS NULL OR pid = ?2)
         ORDER BY ts_ms ASC, id ASC",
    )?;
    let rows = stmt.query_map(params![event_id, pid.map(|v| v as i64)], |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "event_id": r.get::<_, Option<i64>>(1)?,
            "instance_id": r.get::<_, Option<i64>>(2)?,
            "pid": r.get::<_, i64>(3)?,
            "ts_ms": r.get::<_, i64>(4)?,
            "phase": r.get::<_, String>(5)?,
            "memory": parse_stored_json(r.get::<_, Option<String>>(6)?),
            "handles": parse_stored_json(r.get::<_, Option<String>>(7)?),
            "gui": parse_stored_json(r.get::<_, Option<String>>(8)?),
            "hot_threads": parse_stored_json(r.get::<_, Option<String>>(9)?),
        }))
    })?;
    let mut snapshots = Vec::new();
    for row in rows {
        snapshots.push(row?);
    }
    Ok(json!({ "ok": true, "snapshots": snapshots }))
}

pub fn insert_usage_context(conn: &Connection, snap: &crate::win32::UsageContextSnapshot) -> anyhow::Result<i64> {
    ensure_schema(conn)?;
    let visible = serde_json::to_string(
        &snap
            .visible
            .iter()
            .map(|row| json!({ "pid": row.pid, "minimized": row.minimized, "title": row.title }))
            .collect::<Vec<_>>(),
    )
    .unwrap_or_else(|_| "[]".into());
    let closed = serde_json::to_string(&snap.closed_pids).unwrap_or_else(|_| "[]".into());
    conn.execute(
        "INSERT INTO usage_context_events (
            ts_ms, fg_pid, fg_exe, fg_title, fg_minimized, user_idle_ms,
            interaction_state, visible_pids_json, closed_pids_json
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
        params![
            snap.ts_ms,
            snap.fg_pid.map(|pid| pid as i64),
            snap.fg_exe,
            snap.fg_title,
            i64::from(snap.fg_minimized),
            snap.user_idle_ms as i64,
            snap.interaction_state,
            visible,
            closed,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

// C1: 批次去重与批量写入必须在调用方提供的同一事务里执行，防止响应丢失重试造成重复记录。
// 返回 true 表示本批为首次写入；false 表示 batch_id 已存在，本次未重复插入。
pub fn insert_usage_context_batch_dedup(
    tx: &rusqlite::Transaction<'_>,
    events: &[crate::win32::UsageContextSnapshot],
    batch_id: &str,
) -> anyhow::Result<bool> {
    anyhow::ensure!(!batch_id.trim().is_empty(), "batch_id 不能为空");
    let now = now_unix_ms();
    let cutoff = now - 7 * 86_400_000;
    tx.execute("DELETE FROM usage_context_batch_dedup WHERE created_ms < ?1", params![cutoff])?;
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO usage_context_batch_dedup (batch_id, created_ms) VALUES (?1, ?2)",
        params![batch_id, now],
    )?;
    if inserted == 0 {
        return Ok(false);
    }
    for item in events {
        insert_usage_context(tx, item)?;
    }
    Ok(true)
}

fn now_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn usage_context_at(conn: &Connection, ts_ms: i64, target_pid: u32, root_pid: u32) -> anyhow::Result<Value> {
    if !table_exists(conn, "usage_context_events") {
        return Ok(no_ui_context(target_pid, root_pid));
    }
    let row = conn
        .query_row(
            "SELECT ts_ms, fg_pid, fg_exe, fg_title, fg_minimized, user_idle_ms,
                    interaction_state, visible_pids_json, closed_pids_json
             FROM usage_context_events
             WHERE ts_ms <= ?1
             ORDER BY ts_ms DESC, id DESC
             LIMIT 1",
            [ts_ms],
            read_usage_row,
        )
        .optional()?;
    Ok(match row {
        Some(row) => usage_view(&row, target_pid, root_pid, true),
        None => no_ui_context(target_pid, root_pid),
    })
}

pub fn usage_context_summary_for_range(
    conn: &Connection,
    start_ms: i64,
    end_ms: i64,
    target_pid: u32,
    root_pid: u32,
) -> anyhow::Result<Value> {
    if !table_exists(conn, "usage_context_events") {
        return Ok(no_ui_context(target_pid, root_pid));
    }
    let mut stmt = conn.prepare(
        "SELECT ts_ms, fg_pid, fg_exe, fg_title, fg_minimized, user_idle_ms,
                interaction_state, visible_pids_json, closed_pids_json
         FROM usage_context_events
         WHERE ts_ms >= ?1 AND ts_ms <= ?2
         ORDER BY ts_ms ASC, id ASC",
    )?;
    let rows = stmt.query_map(params![start_ms, end_ms], read_usage_row)?;
    let mut samples = Vec::new();
    for row in rows {
        samples.push(row?);
    }
    if samples.is_empty() {
        return Ok(no_ui_context(target_pid, root_pid));
    }
    let mut counts = HashMap::from([
        ("foreground", 0i64),
        ("background", 0),
        ("idle_short", 0),
        ("idle_away", 0),
    ]);
    for row in &samples {
        let presence = app_presence(&row.interaction_state, row.fg_pid, target_pid, root_pid);
        *counts.entry(presence).or_insert(0) += 1;
    }
    let latest = samples.last().expect("samples is not empty");
    let mut view = usage_view(latest, target_pid, root_pid, true);
    if let Some(obj) = view.as_object_mut() {
        obj.insert("start_ms".into(), json!(start_ms));
        obj.insert("end_ms".into(), json!(end_ms));
        obj.insert("samples".into(), json!(samples.len()));
        obj.insert(
            "counts".into(),
            json!({
                "foreground": counts["foreground"],
                "background": counts["background"],
                "idle_short": counts["idle_short"],
                "idle_away": counts["idle_away"],
            }),
        );
    }
    Ok(view)
}

struct UsageStored {
    ts_ms: i64,
    fg_pid: Option<u32>,
    fg_exe: Option<String>,
    fg_title: Option<String>,
    fg_minimized: bool,
    user_idle_ms: i64,
    interaction_state: String,
    visible_json: String,
    closed_json: String,
}

fn read_usage_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<UsageStored> {
    let fg_pid: Option<i64> = row.get(1)?;
    let minimized: i64 = row.get(4)?;
    Ok(UsageStored {
        ts_ms: row.get(0)?,
        fg_pid: fg_pid.map(|pid| pid as u32),
        fg_exe: row.get(2)?,
        fg_title: row.get(3)?,
        fg_minimized: minimized != 0,
        user_idle_ms: row.get(5)?,
        interaction_state: row.get(6)?,
        visible_json: row.get(7)?,
        closed_json: row.get(8)?,
    })
}

fn usage_view(row: &UsageStored, target_pid: u32, root_pid: u32, available: bool) -> Value {
    let visible = parse_visible(&row.visible_json);
    let closed = parse_closed(&row.closed_json);
    let presence = app_presence(&row.interaction_state, row.fg_pid, target_pid, root_pid);
    let window_state = window_state_of(root_pid, row.fg_pid, row.fg_minimized, &visible, &closed);
    json!({
        "available": available,
        "reason": null,
        "ts_ms": row.ts_ms,
        "target_pid": target_pid,
        "root_pid": root_pid,
        "app_presence": presence,
        "interaction_state": row.interaction_state,
        "user_idle_ms": row.user_idle_ms,
        "window_state": window_state,
        "page_association": if target_pid == root_pid { Value::Null } else { json!("unknown") },
        "fg_pid": row.fg_pid,
        "fg_exe": row.fg_exe,
        "fg_title": row.fg_title,
        "fg_minimized": row.fg_minimized,
    })
}

fn no_ui_context(target_pid: u32, root_pid: u32) -> Value {
    json!({
        "available": false,
        "reason": "no_ui_context_recorded",
        "target_pid": target_pid,
        "root_pid": root_pid,
        "app_presence": null,
        "interaction_state": null,
        "window_state": null,
        "page_association": null,
    })
}

fn app_presence(interaction: &str, fg_pid: Option<u32>, target_pid: u32, root_pid: u32) -> &'static str {
    match interaction {
        "idle_short" => "idle_short",
        "idle_away" => "idle_away",
        _ => {
            if fg_pid == Some(target_pid) || fg_pid == Some(root_pid) {
                "foreground"
            } else {
                "background"
            }
        }
    }
}

fn window_state_of(
    root_pid: u32,
    fg_pid: Option<u32>,
    fg_minimized: bool,
    visible: &[crate::win32::VisiblePid],
    closed: &[u32],
) -> &'static str {
    if closed.contains(&root_pid) {
        return "window_just_closed";
    }
    if fg_pid == Some(root_pid) {
        return if fg_minimized { "minimized" } else { "foreground" };
    }
    let rows: Vec<_> = visible.iter().filter(|row| row.pid == root_pid).collect();
    if rows.is_empty() {
        "no_visible_window"
    } else if rows.iter().all(|row| row.minimized) {
        "minimized"
    } else {
        "visible_background"
    }
}

fn parse_visible(text: &str) -> Vec<crate::win32::VisiblePid> {
    let Ok(rows) = serde_json::from_str::<Vec<Value>>(text) else {
        return Vec::new();
    };
    rows.into_iter()
        .filter_map(|row| {
            Some(crate::win32::VisiblePid {
                pid: row.get("pid")?.as_u64()? as u32,
                minimized: row.get("minimized").and_then(|v| v.as_bool()).unwrap_or(false),
                title: row.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            })
        })
        .collect()
}

fn parse_closed(text: &str) -> Vec<u32> {
    serde_json::from_str::<Vec<u32>>(text).unwrap_or_default()
}

fn parse_stored_json(text: Option<String>) -> Value {
    match text {
        None => Value::Null,
        Some(raw) => serde_json::from_str(&raw).unwrap_or(Value::String(raw)),
    }
}

fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
        [name],
        |_| Ok(1i64),
    )
    .optional()
    .ok()
    .flatten()
    .is_some()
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
        let storage = StorageConfig {
            db_path: path.display().to_string(),
            ..Default::default()
        };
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
    // C2: 曲线超限时按最旧事件顺序单次批量淘汰，仅含 tail/chunk 的事件也会被正确淘汰且保留较新事件。
    fn retention_evicts_oldest_series_including_tail_and_preserves_newest() {
        let conn = mem_conn();
        let now = Utc::now().timestamp_millis();
        let mut ids = Vec::new();
        for idx in 0..3_i64 {
            let mut snap = closed_snapshot();
            snap.track_key = format!("evict-{idx}");
            snap.triggered_ms = now - (3 - idx) * 60_000;
            let id = apply_snapshot(&conn, &snap).unwrap();
            ids.push(id);
        }
        // 模拟最旧事件只有 tail 数据（无 legacy series 行）
        conn.execute("DELETE FROM resource_anomaly_series WHERE event_id=?1", [ids[0]]).unwrap();
        conn.execute(
            "INSERT INTO resource_anomaly_series_tail (event_id, instance_id, codec, blob) VALUES (?1, 0, 11, zeroblob(4096))",
            [ids[0]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resource_anomaly_series_tail (event_id, instance_id, codec, blob) VALUES (?1, 0, 11, zeroblob(4096))",
            [ids[1]],
        )
        .unwrap();
        let newest_bytes: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(LENGTH(blob)), 0) FROM resource_anomaly_series WHERE event_id=?1",
                [ids[2]],
                |r| r.get(0),
            )
            .unwrap();
        let mut cfg = cfg();
        cfg.detail_retention_days = 7;
        cfg.summary_retention_days = 30;
        cfg.max_series_bytes = (newest_bytes + 100) as u64;
        cleanup(&conn, &cfg).unwrap();

        let tail0: i64 = conn
            .query_row("SELECT COUNT(*) FROM resource_anomaly_series_tail WHERE event_id=?1", [ids[0]], |r| r.get(0))
            .unwrap();
        let tail1: i64 = conn
            .query_row("SELECT COUNT(*) FROM resource_anomaly_series_tail WHERE event_id=?1", [ids[1]], |r| r.get(0))
            .unwrap();
        let series2: i64 = conn
            .query_row("SELECT COUNT(*) FROM resource_anomaly_series WHERE event_id=?1", [ids[2]], |r| r.get(0))
            .unwrap();
        assert_eq!(tail0, 0);
        assert_eq!(tail1, 0);
        assert!(series2 > 0);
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
        assert_eq!(actor["subject"], true);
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
        assert_eq!(listed["events"][0]["subject"], "quiet.exe");
        let bare = series_json(&conn, id, None, None, None).unwrap();
        assert_eq!(bare["identity"]["name"], "quiet.exe");
        assert!(bare["points"].as_array().unwrap().len() >= 3);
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
            exe_path: None,
            file_version: None,
            role: String::new(),
            framework: None,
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
        let inside = history_rank_json(&conn, 1_000, 59_000, "handles", None, 10).unwrap();
        assert_eq!(inside["minutes"], 1, "a range that starts after the minute boundary still includes that minute");
        drop(conn);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    // C2: 进程首次、末次采样时间必须是真正采到的时刻，不能被整分钟起点提前。
    fn process_seen_times_follow_samples_not_the_minute_boundary() {
        let conn = mem_conn();
        let mut hist = crate::resource_history::MinuteHistory::new(1000, 5000);
        let proc = crate::resource_history::ProcSample {
            key: crate::resource_history::InstKey { pid: 4, created_at: 40, generation: 0 },
            name: "late.exe".into(),
            parent_pid: None,
            parent_created_at: None,
            parent_known: false,
            cpu_x100: Some(1),
            handles: Some(10),
            threads: Some(1),
            commit: Some(100),
            working_set: Some(80),
            private_ws: Some(70),
            read_delta: Some(0),
            write_delta: Some(0),
            exe_path: None,
            file_version: None,
            role: String::new(),
            framework: None,
        };
        let push = |hist: &mut crate::resource_history::MinuteHistory, ts: i64, handles: u32| {
            let mut proc = proc.clone();
            proc.handles = Some(handles);
            hist.push(&crate::resource_history::HistoryTick {
                ts_ms: ts,
                gap: false,
                procs: vec![proc],
                sys_handles: Some(100),
                sys_avail: None,
                sys_commit: None,
            })
        };
        push(&mut hist, 58_283, 10);
        push(&mut hist, 59_100, 12);
        let closed = push(&mut hist, 61_500, 14).unwrap();
        write_minute(&conn, &closed).unwrap();
        let open = hist.preview().unwrap();
        let (first, last): (i64, i64) = conn
            .query_row(
                "SELECT first_seen_ms, last_seen_ms FROM process_instances WHERE pid=4",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(first, 58_283, "first sample was replaced by the minute boundary");
        assert_eq!(last, 59_100, "last sample of the closed minute stayed at the minute boundary");
        let coverage = history_coverage_json(&conn).unwrap();
        assert_eq!(coverage["includes_open_minute"], false);
        assert_eq!(coverage["newest_ms"], 0);
        assert!(!open.complete);
        write_minute(&conn, &open).unwrap();
        let (first, last): (i64, i64) = conn
            .query_row(
                "SELECT first_seen_ms, last_seen_ms FROM process_instances WHERE pid=4",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(first, 58_283, "a later minute pulled the first sample back to its own boundary");
        assert_eq!(last, 61_500, "the open minute did not advance the last sample");
        let coverage = history_coverage_json(&conn).unwrap();
        assert_eq!(coverage["includes_open_minute"], true);
        assert_eq!(coverage["newest_ms"], 60_000);
    }

    #[test]
    // C2: 秒级曲线不带身份时只能是触发主体；同名的另一个实例不能被句柄排行顶替。
    fn series_without_identity_is_the_subject_not_the_highest_handle() {
        let conn = mem_conn();
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 1_700_000_000_000i64;
        let host = |handles: u32| TableProcess {
            pid: 7,
            parent_pid: 0,
            name: "host.exe".into(),
            created_at: 70,
            cpu_time_100ns: 0,
            working_set: 1024,
            commit_bytes: 2048,
            private_working_set: 1024,
            handle_count: handles,
            thread_count: 4,
            read_bytes: 0,
            write_bytes: 0,
        };
        let child = |handles: u32| TableProcess {
            pid: 8,
            parent_pid: 7,
            name: "twin.exe".into(),
            created_at: 80,
            cpu_time_100ns: 0,
            working_set: 1024,
            commit_bytes: 2048,
            private_working_set: 1024,
            handle_count: handles,
            thread_count: 2,
            read_bytes: 0,
            write_bytes: 0,
        };
        let other = TableProcess {
            pid: 9,
            parent_pid: 0,
            name: "twin.exe".into(),
            created_at: 90,
            cpu_time_100ns: 0,
            working_set: 1024,
            commit_bytes: 2048,
            private_working_set: 1024,
            handle_count: 9_000,
            thread_count: 2,
            read_bytes: 0,
            write_bytes: 0,
        };
        for (i, handles) in [10u32, 10, 10, 80].into_iter().enumerate() {
            feed(&mut tr, t0 + i as i64 * 1000, &[host(2_000), child(handles), other.clone()]);
        }
        let snap = tr.take_snapshots().into_iter().last().expect("subject event");
        let subject = snap.actors.iter().find(|a| a.subject).expect("subject flag");
        assert_eq!(subject.name, "twin.exe");
        assert_eq!(subject.pid, 8);
        let id = apply_snapshot(&conn, &snap).unwrap();
        let bare = series_json(&conn, id, None, None, None).unwrap();
        assert_eq!(bare["found"], true);
        assert_eq!(bare["ambiguous"], false);
        assert_eq!(bare["identity"]["pid"], 8);
        assert_eq!(bare["identity"]["name"], "twin.exe");
        assert!(bare["points"].as_array().unwrap().len() >= 3);
        let listed = events_json(
            &conn,
            &EventFilter { from_ms: 0, to_ms: i64::MAX, name: None, kind: None, limit: 10 },
        )
        .unwrap();
        let event = listed["events"].as_array().unwrap().iter().find(|e| e["id"] == id).unwrap();
        assert_eq!(event["subject"], "twin.exe");
        assert_eq!(event["subject_pid"], 8);
        let matched = event_id_for_instance(&conn, 0, i64::MAX, 8, 80).unwrap();
        assert_eq!(matched, Some(id));
        let other_id = event_id_for_instance(&conn, 0, i64::MAX, 9, 90).unwrap();
        assert_eq!(other_id, None);
        let rank = rank_json(&conn, id, "handles").unwrap();
        assert_eq!(rank["actors"][0]["identity"]["pid"], 8);
        assert!(rank["actors"][0]["handles"]["growth"].as_i64().unwrap_or(0) > 0);
    }

    #[test]
    // C2: 以父进程为根的树峰值要能从分钟查询里读到，即使它上面还有祖先进程。
    fn history_keeps_parent_link_and_parent_rooted_tree_peak() {
        let conn = mem_conn();
        let mut hist = crate::resource_history::MinuteHistory::new(1000, 5000);
        let grand = crate::resource_history::ProcSample {
            key: crate::resource_history::InstKey { pid: 1, created_at: 10, generation: 0 },
            name: "grand.exe".into(),
            parent_pid: None,
            parent_created_at: None,
            parent_known: false,
            cpu_x100: Some(1),
            handles: Some(10),
            threads: Some(1),
            commit: Some(100),
            working_set: Some(80),
            private_ws: Some(70),
            read_delta: Some(0),
            write_delta: Some(0),
            exe_path: None,
            file_version: None,
            role: String::new(),
            framework: None,
        };
        let mut parent = grand.clone();
        parent.key.pid = 2;
        parent.key.created_at = 20;
        parent.name = "parent.exe".into();
        parent.parent_pid = Some(1);
        parent.parent_created_at = Some(10);
        parent.parent_known = true;
        let mut child = grand.clone();
        child.key.pid = 3;
        child.key.created_at = 30;
        child.name = "child.exe".into();
        child.parent_pid = Some(2);
        child.parent_created_at = Some(20);
        child.parent_known = true;
        let push = |hist: &mut crate::resource_history::MinuteHistory, ts: i64, g: u32, p: u32, c: u32| {
            let mut grand = grand.clone();
            let mut parent = parent.clone();
            let mut child = child.clone();
            grand.handles = Some(g);
            parent.handles = Some(p);
            child.handles = Some(c);
            hist.push(&crate::resource_history::HistoryTick {
                ts_ms: ts,
                gap: false,
                procs: vec![grand, parent, child],
                sys_handles: Some(100),
                sys_avail: None,
                sys_commit: None,
            });
        };
        push(&mut hist, 1_000, 10, 10, 1);
        push(&mut hist, 2_000, 10, 10, 100);
        push(&mut hist, 3_000, 10, 80, 10);
        let minute = hist.preview().unwrap();
        write_minute(&conn, &minute).unwrap();
        let at = history_at_json(&conn, 2_500, 0, "handles", None).unwrap();
        assert_eq!(at["process_count"], 3);
        assert_eq!(at["rows"].as_array().unwrap().len(), 3);
        let parent_row = at["rows"].as_array().unwrap().iter().find(|row| row["name"] == "parent.exe").unwrap();
        assert_eq!(parent_row["parent"]["pid"], 1);
        assert_eq!(parent_row["parent"]["known"], true);
        assert_eq!(parent_row["children_in_minute"], 1);
        assert_eq!(parent_row["tree_handles"]["peak"], 110);
        assert_eq!(parent_row["tree_handles"]["basis"], "aligned_sum");
        let grand_row = at["rows"].as_array().unwrap().iter().find(|row| row["name"] == "grand.exe").unwrap();
        assert_eq!(grand_row["tree_handles"]["peak"], 120);
        assert_ne!(parent_row["tree_handles"]["peak"], grand_row["tree_handles"]["peak"]);
        let top = history_at_json(&conn, 2_500, 1, "pid", None).unwrap();
        assert_eq!(top["rows"].as_array().unwrap().len(), 1);
        assert_eq!(top["truncated"], true);
        assert_eq!(top["rows"][0]["pid"], 1);
    }

    fn one_proc(pid: u32, created: u64, name: &str, handles: u32) -> crate::resource_history::ProcSample {
        crate::resource_history::ProcSample {
            key: crate::resource_history::InstKey { pid, created_at: created, generation: 0 },
            name: name.into(),
            parent_pid: None,
            parent_created_at: None,
            parent_known: false,
            cpu_x100: Some(1),
            handles: Some(handles),
            threads: Some(1),
            commit: Some(100),
            working_set: Some(80),
            private_ws: Some(70),
            read_delta: Some(0),
            write_delta: Some(0),
            exe_path: None,
            file_version: None,
            role: String::new(),
            framework: None,
        }
    }

    fn push_proc(
        hist: &mut crate::resource_history::MinuteHistory,
        ts: i64,
        proc: crate::resource_history::ProcSample,
    ) -> Option<crate::resource_history::ClosedMinute> {
        hist.push(&crate::resource_history::HistoryTick {
            ts_ms: ts,
            gap: false,
            procs: vec![proc],
            sys_handles: Some(100),
            sys_avail: None,
            sys_commit: None,
        })
    }

    #[test]
    // C2: 新分钟块用 zlib 写入，升级前的原始 H1 仍要能查到。
    fn minute_blocks_write_zlib_and_still_read_raw_h1() {
        let conn = mem_conn();
        let mut hist = crate::resource_history::MinuteHistory::new(1000, 5000);
        let proc = one_proc(4, 40, "zip.exe", 10);
        push_proc(&mut hist, 1_000, proc.clone());
        push_proc(&mut hist, 2_000, proc.clone());
        let closed = push_proc(&mut hist, 61_000, proc).unwrap();
        write_minute(&conn, &closed).unwrap();
        let (codec, blob): (i64, Vec<u8>) = conn
            .query_row("SELECT codec, blob FROM resource_minute_blocks WHERE minute_ms=?1", [closed.start_ms], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(codec, 11);
        assert_ne!(&blob[..2], b"H1");
        let raw = crate::resource_history::zlib_decompress(&blob).unwrap();
        assert_eq!(&raw[..2], b"H1");
        assert!(crate::resource_history::decode_minute(&blob).is_some());
        let at = history_at_json(&conn, 1_500, 10, "handles", None).unwrap();
        assert_eq!(at["rows"][0]["name"], "zip.exe");
        conn.execute(
            "UPDATE resource_minute_blocks SET codec=1, blob=?1 WHERE minute_ms=?2",
            params![raw, closed.start_ms],
        )
        .unwrap();
        let at = history_at_json(&conn, 1_500, 10, "handles", None).unwrap();
        assert_eq!(at["rows"][0]["name"], "zip.exe");
    }

    #[test]
    // C2: 新异常曲线用 zlib 写入，升级前的原始 P1 和 S1 仍要能读。
    fn series_writes_zlib_and_still_reads_raw_codecs() {
        let conn = mem_conn();
        let snap = closed_snapshot();
        let id = apply_snapshot(&conn, &snap).unwrap();
        let mut rows = conn
            .prepare("SELECT instance_id, codec, blob FROM resource_anomaly_series WHERE event_id=?1")
            .unwrap();
        let stored: Vec<(i64, i64, Vec<u8>)> = rows
            .query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        drop(rows);
        let process = stored.iter().find(|row| row.0 != 0).expect("process series");
        let system = stored.iter().find(|row| row.0 == 0).expect("system series");
        assert_eq!(process.1, 11);
        assert_eq!(system.1, 12);
        assert_ne!(&process.2[..2], b"P1");
        assert_ne!(&system.2[..2], b"S1");
        let raw_p1 = crate::resource_history::zlib_decompress(&process.2).unwrap();
        let raw_s1 = crate::resource_history::zlib_decompress(&system.2).unwrap();
        assert_eq!(&raw_p1[..2], b"P1");
        assert_eq!(&raw_s1[..2], b"S1");
        let live = series_json(&conn, id, None, None, None).unwrap();
        assert!(live["points"].as_array().unwrap().len() >= 3);
        assert!(!live["system_points"].as_array().unwrap().is_empty());
        conn.execute(
            "UPDATE resource_anomaly_series SET codec=1, blob=?1 WHERE event_id=?2 AND instance_id=?3",
            params![raw_p1, id, process.0],
        )
        .unwrap();
        conn.execute(
            "UPDATE resource_anomaly_series SET codec=2, blob=?1 WHERE event_id=?2 AND instance_id=0",
            params![raw_s1, id],
        )
        .unwrap();
        let old = series_json(&conn, id, None, None, None).unwrap();
        assert!(old["points"].as_array().unwrap().len() >= 3);
        assert!(!old["system_points"].as_array().unwrap().is_empty());
        assert!(old.get("chain").is_none());
    }

    #[test]
    // C2: 五分钟内的同一进程不重复写 process_instances，退出、隔够久、以及收尾刷盘仍要记下最后看到的时刻。
    fn instance_cache_skips_repeat_writes_until_flush_exit_or_five_minutes() {
        let conn = mem_conn();
        let mut cache = InstanceWriteCache::default();
        let mut hist = crate::resource_history::MinuteHistory::new(1000, 5000);
        let proc = one_proc(4, 40, "cache.exe", 10);
        push_proc(&mut hist, 1_000, proc.clone());
        push_proc(&mut hist, 2_000, proc.clone());
        let closed = push_proc(&mut hist, 61_000, proc.clone()).unwrap();
        let open = hist.preview().unwrap();
        super::write_minute_cached(&conn, &closed, &mut cache).unwrap();
        let (id, last): (i64, i64) = conn
            .query_row("SELECT id, last_seen_ms FROM process_instances WHERE pid=4", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(last, 2_000);
        super::write_minute_cached(&conn, &open, &mut cache).unwrap();
        let (id2, last2): (i64, i64) = conn
            .query_row("SELECT id, last_seen_ms FROM process_instances WHERE pid=4", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        assert_eq!(id2, id);
        assert_eq!(last2, 2_000, "a later minute inside five minutes rewrote process_instances");
        let rows: i64 = conn.query_row("SELECT COUNT(*) FROM process_instances", [], |r| r.get(0)).unwrap();
        assert_eq!(rows, 1);
        cache.flush_dirty(&conn).unwrap();
        let last3: i64 = conn.query_row("SELECT last_seen_ms FROM process_instances WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert_eq!(last3, open.procs[0].last_seen_ms);

        let mut far = crate::resource_history::MinuteHistory::new(1000, 5000);
        let later = open.procs[0].last_seen_ms + INSTANCE_FLUSH_GAP_MS;
        push_proc(&mut far, later, proc.clone());
        let far_minute = far.preview().unwrap();
        super::write_minute_cached(&conn, &far_minute, &mut cache).unwrap();
        let last4: i64 = conn.query_row("SELECT last_seen_ms FROM process_instances WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert_eq!(last4, later);

        let mut gone = crate::resource_history::MinuteHistory::new(1000, 5000);
        push_proc(&mut gone, later + 5_000, proc.clone());
        gone.mark_exited(proc.key);
        push_proc(&mut gone, later + 6_000, one_proc(99, 99, "other.exe", 1));
        let exited = gone.preview().unwrap();
        assert!(exited.procs.iter().any(|p| p.key.pid == 4 && p.exited));
        super::write_minute_cached(&conn, &exited, &mut cache).unwrap();
        let last5: i64 = conn.query_row("SELECT last_seen_ms FROM process_instances WHERE id=?1", [id], |r| r.get(0)).unwrap();
        assert_eq!(last5, later + 5_000);
    }

    #[test]
    // C2: 被时长切开的各段要能拼回一条，重叠的秒只留后一段。
    fn event_chain_merges_segments_and_dedups_series() {
        let conn = mem_conn();
        let mut cfg = cfg();
        cfg.max_event_secs = 5;
        let mut tr = ResourceTracker::new(cfg);
        let t0 = 1_760_000_000_000i64;
        let mut latest: Vec<PersistSnapshot> = Vec::new();
        for i in 0..14 {
            let handles = 10 + i * 100;
            feed(&mut tr, t0 + i as i64 * 1_000, &[row(21, 210, "chain.exe", handles)]);
            for snap in tr.take_snapshots() {
                if !snap.actors.iter().any(|a| a.name == "chain.exe") {
                    continue;
                }
                if let Some(pos) = latest.iter().position(|item| item.track_key == snap.track_key) {
                    latest[pos] = snap;
                } else {
                    latest.push(snap);
                }
            }
        }
        latest.sort_by_key(|snap| (snap.segment_index, snap.started_ms));
        assert!(latest.len() >= 2, "expected a split, got {}", latest.len());
        assert!(latest.iter().any(|snap| snap.segment_index >= 1 && snap.prev_track_key.is_some()));
        let mut ids = Vec::new();
        for snap in &latest {
            ids.push(apply_snapshot(&conn, snap).unwrap());
        }
        let head = event_chain_json(&conn, ids[0]).unwrap();
        let tail = event_chain_json(&conn, *ids.last().unwrap()).unwrap();
        assert_eq!(head["found"], true);
        assert_eq!(head["query"], "resource_chain");
        assert!(head["segment_count"].as_i64().unwrap() >= 2);
        assert_eq!(head["chain_root_id"], head["segment_ids"][0]);
        assert_eq!(head["segment_ids"], tail["segment_ids"]);
        assert_eq!(head["final_status"], latest.last().unwrap().status);
        if head["ended_ms"].is_null() {
            assert!(head["duration_ms"].is_null());
        } else {
            assert!(head["duration_ms"].as_i64().unwrap() >= 0);
        }
        assert!(head["actors"].as_array().unwrap().iter().any(|a| a["identity"]["name"] == "chain.exe"));
        let missing = event_chain_json(&conn, 99_999).unwrap();
        assert_eq!(missing["found"], false);
        assert_eq!(missing["query"], "resource_chain");

        let chained = series_json_inner(&conn, ids[0], None, None, None, true).unwrap();
        let points = chained["points"].as_array().unwrap();
        let mut stamps: Vec<i64> = points.iter().filter_map(|p| p["ts_ms"].as_i64()).collect();
        let len = stamps.len();
        stamps.sort_unstable();
        stamps.dedup();
        assert_eq!(stamps.len(), len, "overlapping chain points were not deduped");
        assert_eq!(chained["chain"], true);
        assert_eq!(chained["segment_count"].as_i64().unwrap(), head["segment_count"].as_i64().unwrap());
        let mut sum = 0usize;
        for id in ids {
            let one = series_json(&conn, id, None, None, None).unwrap();
            sum += one["points"].as_array().unwrap().len();
            assert!(one.get("chain").is_none());
        }
        assert!(len <= sum);
        assert!(len < sum, "segments overlap, the chain should drop duplicate timestamps");
    }

    #[test]
    // C2: 分钟历史默认留三天，容量上限跟着放到 192 MiB。
    fn minute_retention_defaults_to_three_days() {
        let cfg = ResourceTrackConfig::default();
        assert_eq!(cfg.minute_retention_hours, 72);
        assert_eq!(cfg.max_minute_bytes, 192 * 1024 * 1024);
    }

    #[test]
    // C2: 资源写连接的检查点间隔要放大，避免分钟块把同一页反复写进磁盘。
    fn writer_wal_autocheckpoint_is_four_thousand() {
        let dir = std::path::PathBuf::from(r"D:\Temp\find-stutter-resource-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("wal-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let conn = Connection::open(&path).unwrap();
        super::configure_writer(&conn).unwrap();
        let pages: i64 = conn.query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0)).unwrap();
        assert_eq!(pages, 4000);
        drop(conn);
        let _ = std::fs::remove_file(&path);
    }

    fn ident_proc(pid: u32, created: u64, name: &str, commit: u64, role: &str, exe: &str) -> crate::resource_history::ProcSample {
        let mut proc = one_proc(pid, created, name, 12);
        proc.commit = Some(commit);
        proc.exe_path = Some(exe.into());
        proc.file_version = Some("1.2.3.4".into());
        proc.role = role.into();
        proc.framework = Some("chromium".into());
        proc
    }

    // C2: 旧库补上身份列后，原有行还在；结构化角色写入后能从各查询读到，后写的空值或另一角色不能盖掉。
    #[test]
    fn c2_process_identity_migrates_and_stays_in_queries() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        conn.execute_batch(super::SCHEMA).unwrap();
        assert!(!super::has_column(&conn, "process_instances", "exe_path"));
        conn.execute(
            "INSERT INTO process_instances (pid, created_at, generation, creation_known, name, parent_known, first_seen_ms, last_seen_ms)
             VALUES (1, 2, 0, 1, 'old.exe', 0, 10, 20)",
            [],
        )
        .unwrap();
        ensure_schema(&conn).unwrap();
        ensure_schema(&conn).unwrap();
        for column in ["exe_path", "file_version", "role", "framework"] {
            assert!(super::has_column(&conn, "process_instances", column), "{column}");
        }
        let old_role: Option<String> = conn
            .query_row("SELECT role FROM process_instances WHERE name='old.exe'", [], |r| r.get(0))
            .unwrap();
        assert!(old_role.is_none());

        let origin = 1_700_000_040_000i64;
        let path = r"C:\App\chrome.exe";
        let mut cache = InstanceWriteCache::default();
        let mut hist = crate::resource_history::MinuteHistory::new(1000, 5000);
        let sample = ident_proc(51, 510, "meta.exe", 50_000_000, "renderer", path);
        push_proc(&mut hist, origin + 1_000, sample.clone());
        push_proc(&mut hist, origin + 2_000, sample.clone());
        let closed = push_proc(&mut hist, origin + 61_000, sample.clone()).unwrap();
        super::write_minute_cached(&conn, &closed, &mut cache).unwrap();

        let mut replaced = sample.clone();
        replaced.role = "unknown".into();
        replaced.exe_path = Some(r"D:\Users\secret\token.exe".into());
        replaced.framework = None;
        let mut soon = crate::resource_history::MinuteHistory::new(1000, 5000);
        push_proc(&mut soon, origin + 70_000, replaced);
        let soon_minute = soon.preview().unwrap();
        super::write_minute_cached(&conn, &soon_minute, &mut cache).unwrap();
        let (role, exe, last): (String, String, i64) = conn
            .query_row(
                "SELECT role, exe_path, last_seen_ms FROM process_instances WHERE name='meta.exe'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(role, "renderer");
        assert_eq!(exe, path);
        assert_eq!(last, 2_000 + origin);

        let mut far_hist = crate::resource_history::MinuteHistory::new(1000, 5000);
        let mut other = sample.clone();
        other.role = "gpu-process".into();
        other.exe_path = Some(r"C:\App\other.exe".into());
        other.file_version = Some("9.9.9.9".into());
        let far_ts = origin + 2_000 + INSTANCE_FLUSH_GAP_MS;
        push_proc(&mut far_hist, far_ts, other);
        let far = far_hist.preview().unwrap();
        super::write_minute_cached(&conn, &far, &mut cache).unwrap();
        let (role, exe, version, framework): (String, String, String, String) = conn
            .query_row(
                "SELECT role, exe_path, file_version, framework FROM process_instances WHERE name='meta.exe'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(role, "renderer");
        assert_eq!(exe, path);
        assert_eq!(version, "1.2.3.4");
        assert_eq!(framework, "chromium");

        let at = history_at_json(&conn, origin + 1_500, 10, "handles", Some("meta")).unwrap();
        let minute_row = &at["rows"][0];
        assert_eq!(minute_row["exe_path"], path);
        assert_eq!(minute_row["file_version"], "1.2.3.4");
        assert_eq!(minute_row["role"], "renderer");
        assert_eq!(minute_row["framework"], "chromium");
        let rank = history_rank_json(&conn, origin, origin + 120_000, "handles", Some("meta"), 10).unwrap();
        assert_eq!(rank["rows"][0]["role"], "renderer");
        assert_eq!(rank["rows"][0]["exe_path"], path);
        let series = history_series_json(&conn, 51, 510, 0, origin, origin + 120_000, "commit").unwrap();
        assert_eq!(series["role"], "renderer");
        assert_eq!(series["framework"], "chromium");
        assert_eq!(series["file_version"], "1.2.3.4");
        assert_eq!(series["exe_path"], path);

        let mut tracker = ResourceTracker::new(cfg());
        tracker.inject_identity(crate::win32::ProcessIdentity {
            exe_path: Some(path.into()),
            file_version: Some("120.0.0.1".into()),
            role: "renderer:extension".into(),
            framework: Some("chromium".into()),
        });
        let t0 = 1_760_000_000_000i64;
        for (i, handles) in [10u32, 10, 10, 80, 20].into_iter().enumerate() {
            feed(&mut tracker, t0 + i as i64 * 1000, &[row(8, 80, "id-target.exe", handles)]);
        }
        tracker.shutdown(t0 + 6_000);
        let mut id = 0i64;
        for snap in tracker.take_snapshots() {
            if snap.actors.iter().any(|actor| actor.name == "id-target.exe") {
                id = apply_snapshot(&conn, &snap).unwrap();
            }
        }
        assert!(id > 0, "identity event was not stored");
        let listed = events_json(
            &conn,
            &EventFilter { from_ms: 0, to_ms: i64::MAX / 4, name: Some("id-target".into()), kind: None, limit: 10 },
        )
        .unwrap();
        let event = listed["events"].as_array().unwrap().iter().find(|row| row["id"] == id).unwrap();
        assert_eq!(event["exe_path"], path);
        assert_eq!(event["file_version"], "120.0.0.1");
        assert_eq!(event["role"], "renderer:extension");
        assert_eq!(event["framework"], "chromium");
        let detail = event_detail_json(&conn, id).unwrap();
        let actor = &detail["actors"][0];
        assert_eq!(actor["identity"]["role"], "renderer:extension");
        assert_eq!(actor["identity"]["exe_path"], path);
        assert_ne!(actor["role"], "renderer:extension");
        let rank = rank_json(&conn, id, "handles").unwrap();
        assert_eq!(rank["actors"][0]["identity"]["framework"], "chromium");
        let tree = tree_json(&conn, id).unwrap();
        assert_eq!(tree["trees"][0]["identity"]["role"], "renderer:extension");
        assert_eq!(tree["trees"][0]["identity"]["file_version"], "120.0.0.1");
        let series = series_json(&conn, id, None, None, None).unwrap();
        assert_eq!(series["identity"]["role"], "renderer:extension");
        assert_eq!(series["identity"]["framework"], "chromium");
        let chain = event_chain_json(&conn, id).unwrap();
        assert_eq!(chain["actors"][0]["identity"]["exe_path"], path);
        assert_eq!(chain["actors"][0]["identity"]["role"], "renderer:extension");
        let dumped = serde_json::to_string(&detail).unwrap();
        assert!(!dumped.contains("super-secret-token"));
    }

    fn usage_row(
        ts: i64,
        fg: Option<u32>,
        idle_ms: u64,
        state: &str,
        minimized: bool,
        visible: Vec<(u32, bool, &str)>,
        closed: Vec<u32>,
    ) -> crate::win32::UsageContextSnapshot {
        crate::win32::UsageContextSnapshot {
            ts_ms: ts,
            fg_pid: fg,
            fg_exe: fg.map(|_| "app.exe".into()),
            fg_title: Some("Title".into()),
            fg_minimized: minimized,
            user_idle_ms: idle_ms,
            interaction_state: state.into(),
            visible: visible
                .into_iter()
                .map(|(pid, minimized, title)| crate::win32::VisiblePid {
                    pid,
                    minimized,
                    title: title.into(),
                })
                .collect(),
            closed_pids: closed,
        }
    }

    #[test]
    // C2: 使用场景表能从旧库补上，并分清前台、后台、系统空闲，以及根本没有界面记录。
    fn usage_context_distinguishes_foreground_background_idle_and_missing() {
        let dir = std::path::PathBuf::from(r"D:\Temp\find-stutter-resource-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("usage-migrate-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE samples (id INTEGER PRIMARY KEY, cpu_usage REAL);
                 INSERT INTO samples (cpu_usage) VALUES (1.25);",
            )
            .unwrap();
        }
        {
            let conn = Connection::open(&path).unwrap();
            ensure_schema(&conn).unwrap();
            let cpu: f64 = conn.query_row("SELECT cpu_usage FROM samples", [], |r| r.get(0)).unwrap();
            assert_eq!(cpu, 1.25);
            let cols: i64 = conn
                .query_row("SELECT COUNT(*) FROM pragma_table_info('usage_context_events')", [], |r| r.get(0))
                .unwrap();
            assert!(cols >= 9, "usage columns={cols}");
        }
        let _ = std::fs::remove_file(&path);

        let conn = mem_conn();
        let missing = usage_context_summary_for_range(&conn, 0, 10, 10, 10).unwrap();
        assert_eq!(missing["available"], false);
        assert_eq!(missing["reason"], "no_ui_context_recorded");
        assert!(missing["app_presence"].is_null());
        assert!(missing["page_association"].is_null());

        insert_usage_context(
            &conn,
            &usage_row(1_000, Some(10), 100, "active", false, vec![(10, false, "App")], vec![]),
        )
        .unwrap();
        let fg = usage_context_summary_for_range(&conn, 1_000, 1_000, 10, 10).unwrap();
        assert_eq!(fg["available"], true);
        assert_eq!(fg["app_presence"], "foreground");
        assert_eq!(fg["window_state"], "foreground");
        assert!(fg["page_association"].is_null());

        insert_usage_context(
            &conn,
            &usage_row(2_000, Some(99), 100, "active", false, vec![(10, false, "App")], vec![]),
        )
        .unwrap();
        let bg = usage_context_at(&conn, 2_000, 10, 10).unwrap();
        assert_eq!(bg["app_presence"], "background");
        assert_eq!(bg["window_state"], "visible_background");

        insert_usage_context(
            &conn,
            &usage_row(3_000, Some(10), 400_000, "idle_away", false, vec![(10, false, "App")], vec![]),
        )
        .unwrap();
        let idle = usage_context_summary_for_range(&conn, 3_000, 3_000, 10, 10).unwrap();
        assert_eq!(idle["available"], true);
        assert_eq!(idle["app_presence"], "idle_away");
        assert_eq!(idle["interaction_state"], "idle_away");

        let child = usage_context_at(&conn, 1_000, 20, 10).unwrap();
        assert_eq!(child["app_presence"], "foreground");
        assert_eq!(child["page_association"], "unknown");
        assert_eq!(child["window_state"], "foreground");

        insert_usage_context(
            &conn,
            &usage_row(4_000, Some(99), 100, "active", false, vec![], vec![10]),
        )
        .unwrap();
        let closed = usage_context_at(&conn, 4_000, 10, 10).unwrap();
        assert_eq!(closed["window_state"], "window_just_closed");
        assert_eq!(closed["app_presence"], "background");

        let gap = usage_context_summary_for_range(&conn, 10, 20, 10, 10).unwrap();
        assert_eq!(gap["available"], false);
        assert_eq!(gap["reason"], "no_ui_context_recorded");

        let now = Utc::now().timestamp_millis();
        insert_usage_context(
            &conn,
            &usage_row(now - 40 * 86_400_000, Some(10), 0, "active", false, vec![], vec![]),
        )
        .unwrap();
        insert_usage_context(
            &conn,
            &usage_row(now, Some(10), 0, "active", false, vec![(10, false, "Now")], vec![]),
        )
        .unwrap();
        cleanup(&conn, &cfg()).unwrap();
        let old: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM usage_context_events WHERE ts_ms < ?1",
                [now - 31 * 86_400_000],
                |r| r.get(0),
            )
            .unwrap();
        let kept: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM usage_context_events WHERE ts_ms = ?1",
                [now],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(old, 0);
        assert_eq!(kept, 1);
    }

    #[test]
    // C2: 深层快照要能挂到异常事件上查回，手动抓取没有事件号也能落盘。
    fn deep_snapshots_round_trip_and_manual_phase() {
        let conn = mem_conn();
        let snap = ongoing_snapshot();
        let key = snap.track_key.clone();
        let actor = snap.actors.iter().find(|actor| actor.subject).expect("subject");
        let event_id = apply_snapshot(&conn, &snap).unwrap();
        let stored = apply_deep_snapshot(
            &conn,
            &DeepSnapshotWrite {
                track_key: Some(key),
                event_id: None,
                instance_id: None,
                pid: actor.pid,
                created_at: Some(actor.created_at),
                generation: Some(actor.generation),
                ts_ms: 5_000,
                phase: "trigger".into(),
                mem_breakdown_json: r#"{"private_commit":10,"error":null}"#.into(),
                handle_types_json: Some(r#"{"types":[{"type_name":"Event","count":3}],"error":null}"#.into()),
                gui_objects_json: r#"{"gdi":1,"user":2,"error":null}"#.into(),
                hot_threads_json: r#"[{"tid":7,"cpu_ms":4}]"#.into(),
            },
        )
        .unwrap();
        let DeepApply::Stored(row_id) = stored else {
            panic!("event should already be stored");
        };
        assert!(row_id > 0);
        let queried = deep_snapshots_json(&conn, Some(event_id), None).unwrap();
        assert_eq!(queried["ok"], true);
        assert_eq!(queried["snapshots"][0]["phase"], "trigger");
        assert_eq!(queried["snapshots"][0]["event_id"], event_id);
        assert_eq!(queried["snapshots"][0]["memory"]["private_commit"], 10);
        assert_eq!(queried["snapshots"][0]["handles"]["types"][0]["type_name"], "Event");
        assert_eq!(queried["snapshots"][0]["gui"]["user"], 2);
        assert!(queried["snapshots"][0]["instance_id"].as_i64().is_some());

        let manual = apply_deep_snapshot(
            &conn,
            &DeepSnapshotWrite {
                track_key: None,
                event_id: None,
                instance_id: None,
                pid: actor.pid,
                created_at: None,
                generation: None,
                ts_ms: 6_000,
                phase: "manual".into(),
                mem_breakdown_json: r#"{"private_commit":11,"error":null}"#.into(),
                handle_types_json: None,
                gui_objects_json: r#"{"gdi":0,"user":0,"error":null}"#.into(),
                hot_threads_json: "[]".into(),
            },
        )
        .unwrap();
        assert!(matches!(manual, DeepApply::Stored(_)));
        let by_pid = deep_snapshots_json(&conn, None, Some(actor.pid)).unwrap();
        assert_eq!(by_pid["snapshots"].as_array().unwrap().len(), 2);
        assert!(by_pid["snapshots"].as_array().unwrap().iter().any(|row| row["phase"] == "manual"));
        assert!(by_pid["snapshots"].as_array().unwrap().iter().any(|row| row["handles"].is_null()));

        let waiting = apply_deep_snapshot(
            &conn,
            &DeepSnapshotWrite {
                track_key: Some("missing-event".into()),
                event_id: None,
                instance_id: None,
                pid: 1,
                created_at: None,
                generation: None,
                ts_ms: 7,
                phase: "trigger".into(),
                mem_breakdown_json: "{}".into(),
                handle_types_json: None,
                gui_objects_json: "{}".into(),
                hot_threads_json: "[]".into(),
            },
        )
        .unwrap();
        assert!(matches!(waiting, DeepApply::WaitingForEvent));
    }

    #[test]
    // C2: 同一异常的深层快照只在首次触发，以及 60 秒后的新峰值再采；内存异常不扫句柄。
    fn deep_snapshot_gate_waits_for_a_new_peak() {
        let snap = ongoing_snapshot();
        assert!(snap.actors.iter().any(|actor| actor.subject && !actor.exited));
        let mut gate = DeepSnapshotGate::default();
        let now = 1_000_000;
        let first = gate.decide(&snap, now).expect("first trigger");
        assert_eq!(first.phase, "trigger");
        assert!(first.include_handles);
        assert!(!first.targets.is_empty());
        assert!(first.targets.len() <= 2);
        gate.mark(&snap, now);
        assert!(gate.decide(&snap, now + 1_000).is_none());
        let mut peaked = snap.clone();
        peaked.peak_ms = Some(peaked.peak_ms.unwrap_or(0) + 5_000);
        assert!(gate.decide(&peaked, now + 30_000).is_none());
        let again = gate.decide(&peaked, now + 61_000).expect("new peak");
        assert_eq!(again.phase, "peak");

        let mut mem = snap.clone();
        mem.track_key = format!("{}-mem", snap.track_key);
        mem.peak_metric = "commit".into();
        mem.metrics_json = "[\"app_commit\"]".into();
        let req = gate.decide(&mem, now).expect("memory trigger");
        assert!(!req.include_handles);
        assert_eq!(req.phase, "trigger");
    }

    #[test]
    // C2: 进行中的异常多次增量刷盘后，主行、固化块和 tail 必须完整拼回全部采样点，不能丢失早期曲线。
    fn incremental_series_preserves_base_chunks_and_tail() {
        let conn = mem_conn();
        let mut cache = InstanceWriteCache::default();
        let mut snap = ongoing_snapshot();
        let first_points = decode_process_series(&snap.series[0].blob).unwrap();
        let first_len = first_points.len();
        let event_id = apply_snapshot_cached(&conn, &snap, &mut cache).unwrap();

        let mut all_points = first_points.clone();
        let mut ts = all_points.last().unwrap().ts_ms;
        for step in 1..=(SERIES_TAIL_POINTS + 15) {
            ts += 1_000;
            let mut next = all_points.last().unwrap().clone();
            next.ts_ms = ts;
            next.handles = next.handles.map(|v| v + step as u32);
            all_points.push(next);
        }
        snap.series[0].blob = encode_process_series(&all_points);
        snap.updated_ms = ts;
        apply_snapshot_cached(&conn, &snap, &mut cache).unwrap();

        let instance_id: i64 = conn
            .query_row(
                "SELECT instance_id FROM resource_anomaly_actors WHERE event_id=?1 LIMIT 1",
                [event_id],
                |r| r.get(0),
            )
            .unwrap();
        let base_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM resource_anomaly_series WHERE event_id=?1 AND instance_id=?2",
                params![event_id, instance_id],
                |r| r.get(0),
            )
            .unwrap();
        let chunk_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM resource_anomaly_series_chunk WHERE event_id=?1 AND instance_id=?2",
                params![event_id, instance_id],
                |r| r.get(0),
            )
            .unwrap();
        let tail_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM resource_anomaly_series_tail WHERE event_id=?1 AND instance_id=?2",
                params![event_id, instance_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(base_cnt, 1, "base series row must not be deleted on incremental flush");
        assert_eq!(chunk_cnt, 1, "points beyond SERIES_TAIL_POINTS must flush into an immutable chunk");
        assert_eq!(tail_cnt, 1, "latest point must remain in tail");

        let read_back = read_process_points(&conn, event_id, instance_id).unwrap().unwrap();
        assert_eq!(read_back.len(), all_points.len());
        assert_eq!(read_back[0].ts_ms, first_points[0].ts_ms);
        assert_eq!(read_back[first_len - 1].ts_ms, first_points[first_len - 1].ts_ms);
        assert_eq!(read_back.last().unwrap().ts_ms, ts);
    }

    #[test]
    // C2: 超过 24 小时的分钟块按小时无损合包后，单分钟查询、区间遍历、覆盖率与列表摘要全部保持 1 分钟精度。
    fn compact_cold_minutes_preserves_minute_queries() {
        let conn = Connection::open_in_memory().unwrap();
        ensure_schema(&conn).unwrap();
        let hour0 = 1_797_000_000_000i64.div_euclid(HOUR_MS) * HOUR_MS;
        let hot_hour = hour0 + 30 * HOUR_MS;
        let now_ms = hot_hour + 10 * 60_000;
        let mut hist = crate::resource_history::MinuteHistory::new(1000, 5000);
        let mk_tick = |ts_ms: i64, handles: u32| crate::resource_history::HistoryTick {
            ts_ms,
            gap: false,
            sys_handles: Some(u64::from(10_000 + handles)),
            sys_avail: Some(8_000_000),
            sys_commit: Some(4_000_000),
            procs: vec![crate::resource_history::ProcSample {
                key: InstKey { pid: 42, created_at: 100, generation: 0 },
                name: "app.exe".into(),
                parent_pid: None,
                parent_created_at: None,
                parent_known: false,
                cpu_x100: Some(100),
                handles: Some(handles),
                threads: Some(4),
                commit: Some(1024 * 1024),
                working_set: Some(1024 * 1024),
                private_ws: Some(512 * 1024),
                read_delta: None,
                write_delta: None,
                exe_path: None,
                file_version: None,
                role: "main".into(),
                framework: None,
            }],
        };
        for m in 0..3 {
            let base = hour0 + m * 60_000;
            hist.push(&mk_tick(base, 100 + m as u32));
            hist.push(&mk_tick(base + 30_000, 110 + m as u32));
            if let Some(closed) = hist.push(&mk_tick(base + 60_000, 120 + m as u32)) {
                write_minute(&conn, &closed).unwrap();
            }
        }
        // 写一个热区（24h 内）的分钟块
        let mut hot_hist = crate::resource_history::MinuteHistory::new(1000, 5000);
        hot_hist.push(&mk_tick(hot_hour, 500));
        if let Some(closed) = hot_hist.push(&mk_tick(hot_hour + 60_000, 510)) {
            write_minute(&conn, &closed).unwrap();
        }

        let compacted = compact_cold_minutes(&conn, now_ms, 24).unwrap();
        assert_eq!(compacted, 1, "expected 1 cold hour compacted");

        let hot_left: i64 = conn
            .query_row("SELECT COUNT(*) FROM resource_minute_blocks", [], |r| r.get(0))
            .unwrap();
        let cold_hours: i64 = conn
            .query_row("SELECT COUNT(*) FROM resource_hour_blocks", [], |r| r.get(0))
            .unwrap();
        assert_eq!(hot_left, 1, "only hot minute should remain in resource_minute_blocks");
        assert_eq!(cold_hours, 1, "cold hour should be stored in resource_hour_blocks");

        // 单分钟查询冷区
        let m1 = load_minute(&conn, hour0 + 60_000).unwrap().expect("cold minute missing");
        assert_eq!(m1.start_ms, hour0 + 60_000);
        assert_eq!(m1.procs.len(), 1);
        assert_eq!(m1.procs[0].handles.first, Some(120));

        // 跨冷热区间遍历
        let mut seen = Vec::new();
        for_each_minute(&conn, hour0, hot_hour + 60_000, |m| seen.push(m.start_ms)).unwrap();
        assert_eq!(seen, vec![hour0, hour0 + 60_000, hour0 + 120_000, hot_hour]);

        // 覆盖率合并统计
        let cov = history_coverage_json(&conn).unwrap();
        assert_eq!(cov["minutes"].as_i64(), Some(4));
        assert_eq!(cov["oldest_ms"].as_i64(), Some(hour0));
        assert_eq!(cov["newest_ms"].as_i64(), Some(hot_hour));

        // UI 列表摘要
        let summaries = list_minute_summaries(&conn, hour0, hot_hour + 60_000).unwrap();
        assert_eq!(summaries.len(), 4);
        assert_eq!(summaries[0].0, hot_hour);
        assert_eq!(summaries[3].0, hour0);
    }
}
