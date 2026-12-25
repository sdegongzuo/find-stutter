use std::path::PathBuf;
use std::time::Duration;

use find_stutter_core::logger::{LatestSampleSummary, read_latest_sample_summary};
use find_stutter_core::{CauseKind, Config, StutterEvent};
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceHealth {
    Running,

    Stale,

    Stopped,

    NoDatabase,
}

impl ServiceHealth {
    pub fn is_responsive(self) -> bool {
        matches!(self, ServiceHealth::Running)
    }
}

#[derive(Debug, Clone)]
pub struct PollResult {
    pub summary: Option<LatestSampleSummary>,
    pub event: Option<StutterEvent>,
    pub health: ServiceHealth,
    pub today_event_count: u32,

    pub last_heartbeat: Option<String>,

    pub today_net_bytes: (u64, u64),

    pub week_net_bytes: (u64, u64),
}

struct LiveConn {
    conn: Connection,
    events_build_induced: bool,
    events_causes: bool,
    events_primary_cause: bool,
    columns: std::collections::HashSet<String>,
    light_read: Option<(i64, LightRead)>,
}

#[derive(Clone)]
struct LightRead {
    today: chrono::NaiveDate,
    today_event_count: u32,
    summary: Option<LatestSampleSummary>,
    heartbeat: Option<String>,
    event_at: Option<chrono::DateTime<chrono::Utc>>,
    last_id: i64,
}

impl LiveConn {
    fn read_current(&mut self, want_event_detail: bool) -> LightRead {
        let today = chrono::Local::now().date_naive();
        let version = if want_event_detail {
            None
        } else {
            self.conn
                .pragma_query_value(None, "data_version", |row| row.get::<_, i64>(0))
                .ok()
        };
        if let Some((cached_version, cached)) = &self.light_read
            && cached.today == today
            && Some(*cached_version) == version
        {
            return cached.clone();
        }

        let summary = read_latest_sample_summary(&self.conn);
        let heartbeat = self
            .conn
            .query_row(
                "SELECT timestamp FROM service_heartbeat WHERE id = 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional();
        let mut last_id = 0;
        let event_at = if want_event_detail {
            Ok(None)
        } else {
            self.conn
                .query_row(
                    "SELECT timestamp,id FROM stutter_events ORDER BY id DESC LIMIT 1",
                    [],
                    |row| {
                        last_id = row.get(1)?;
                        let timestamp: String = row.get(0)?;
                        Ok(chrono::DateTime::parse_from_rfc3339(&timestamp)
                            .ok()
                            .map(|date| date.with_timezone(&chrono::Utc)))
                    },
                )
                .optional()
                .map(Option::flatten)
        };
        let cache_version =
            version.filter(|_| summary.is_ok() && heartbeat.is_ok() && event_at.is_ok());
        let conn = &self.conn;
        // C14, C29: 悬浮窗今日卡顿数字与「卡顿分析 → 今日」共用真实卡顿过滤口径，避免徽章显示 >0 而点开为空
        let today_event_count: u32 = if !want_event_detail
            && let Some((_, previous)) = &self.light_read
            && previous.today == today
            && previous.last_id == last_id
            && previous.event_at == event_at.as_ref().ok().copied().flatten()
        {
            previous.today_event_count
        } else {
            let (start, end) = find_stutter_core::logger::local_today_bounds();
            let causes_sql = if self.events_causes {
                "COALESCE(causes, '[]')"
            } else {
                "'[]'"
            };
            let primary_sql = if self.events_primary_cause {
                "primary_cause"
            } else {
                "NULL"
            };
            let build_filter = if self.events_build_induced {
                " AND COALESCE(build_induced,0) = 0"
            } else {
                ""
            };
            let sql = format!(
                "SELECT {causes_sql}, {primary_sql} FROM stutter_events \
                 WHERE timestamp >= ?1 AND timestamp < ?2{build_filter}"
            );
            conn.prepare(&sql)
                .and_then(|mut stmt| {
                    let rows = stmt.query_map(rusqlite::params![start, end], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
                    })?;
                    let mut count = 0u32;
                    for r in rows {
                        let (causes_json, primary_json) = r?;
                        let causes: Vec<String> =
                            serde_json::from_str(&causes_json).unwrap_or_default();
                        let primary: Option<CauseKind> = match primary_json {
                            Some(s) if s != "null" => serde_json::from_str(&s).unwrap_or(None),
                            _ => None,
                        };
                        if find_stutter_core::analytics::is_real_stutter_event(
                            false, &causes, primary,
                        ) {
                            count += 1;
                        }
                    }
                    Ok(count)
                })
                .unwrap_or(0)
        };

        let read = LightRead {
            today,
            today_event_count,
            summary: summary.ok().flatten(),
            heartbeat: heartbeat.ok().flatten(),
            event_at: event_at.ok().flatten(),
            last_id,
        };
        if !want_event_detail {
            self.light_read = cache_version.map(|version| (version, read.clone()));
        }
        read
    }
}

struct TrafficCursor {
    week_start: chrono::DateTime<chrono::Utc>,
    today_start: chrono::DateTime<chrono::Utc>,

    last_id: i64,

    before_sent: i64,
    before_recv: i64,
    before_estimated: bool,

    today_sent: i64,
    today_recv: i64,
    today_estimated: bool,
    last_full: std::time::Instant,
}

impl TrafficCursor {
    fn published(&self) -> ((u64, u64), (u64, u64)) {
        let today = (clamp_bytes(self.today_sent), clamp_bytes(self.today_recv));
        let week = (
            clamp_bytes(self.before_sent.saturating_add(self.today_sent)),
            clamp_bytes(self.before_recv.saturating_add(self.today_recv)),
        );
        (today, week)
    }
}

fn clamp_bytes(v: i64) -> u64 {
    v.max(0) as u64
}

pub struct DbReader {
    db_path: PathBuf,
    conn: Mutex<Option<LiveConn>>,

    shm: Mutex<Option<find_stutter_core::live_shm::LiveShmReader>>,

    last_traffic_version: Mutex<Option<i64>>,

    pub stale_threshold: Duration,

    traffic_refresh_every: u32,

    traffic_tick: std::sync::atomic::AtomicU32,

    traffic: Mutex<Option<TrafficCursor>>,

    traffic_reconcile_every: Duration,

    today_estimated: std::sync::atomic::AtomicBool,

    week_estimated: std::sync::atomic::AtomicBool,
}

const TRAFFIC_REFRESH_EVERY: u32 = 10;

const TRAFFIC_RECONCILE_EVERY: Duration = Duration::from_secs(30 * 60);

impl DbReader {
    pub fn from_config() -> Self {
        let config = Config::load_or_default("config.toml");
        Self::new(config.storage.db_path)
    }

    pub fn new<P: Into<PathBuf>>(db_path: P) -> Self {
        Self {
            db_path: db_path.into(),
            conn: Mutex::new(None),
            shm: Mutex::new(None),
            last_traffic_version: Mutex::new(None),
            stale_threshold: Duration::from_secs(10),
            traffic_refresh_every: TRAFFIC_REFRESH_EVERY,
            traffic_tick: std::sync::atomic::AtomicU32::new(0),
            traffic: Mutex::new(None),
            traffic_reconcile_every: TRAFFIC_RECONCILE_EVERY,
            today_estimated: std::sync::atomic::AtomicBool::new(false),
            week_estimated: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn today_traffic_estimated(&self) -> bool {
        self.today_estimated
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn week_traffic_estimated(&self) -> bool {
        self.week_estimated
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn cached_traffic(&self) -> ((u64, u64), (u64, u64)) {
        self.traffic
            .lock()
            .as_ref()
            .map(TrafficCursor::published)
            .unwrap_or(((0, 0), (0, 0)))
    }

    pub fn poll(&self) -> PollResult {
        self.poll_impl(true)
    }

    pub fn poll_light(&self) -> PollResult {
        self.poll_impl(false)
    }

    fn poll_impl(&self, want_event_detail: bool) -> PollResult {
        let cached = self.cached_traffic();

        let mut guard = self.conn.lock();
        if guard.is_none() {
            match Connection::open_with_flags(
                &self.db_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
                    | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                Ok(c) => {
                    let _ = c.execute_batch("PRAGMA journal_mode=WAL;");
                    find_stutter_core::logger::tune_sqlite_memory(&c);
                    let columns = find_stutter_core::analytics::event_columns(&c);
                    *guard = Some(LiveConn {
                        conn: c,
                        events_build_induced: columns.contains("build_induced"),
                        events_causes: columns.contains("causes"),
                        events_primary_cause: columns.contains("primary_cause"),
                        columns,
                        light_read: None,
                    });
                }
                Err(e) => {
                    log::warn!("DbReader: open {:?} failed: {}", self.db_path, e);
                    return PollResult {
                        summary: None,
                        event: None,
                        health: ServiceHealth::NoDatabase,
                        today_event_count: 0,
                        last_heartbeat: None,
                        today_net_bytes: cached.0,
                        week_net_bytes: cached.1,
                    };
                }
            }
        }
        let Some(live) = guard.as_mut() else {
            return PollResult {
                summary: None,
                event: None,
                health: ServiceHealth::NoDatabase,
                today_event_count: 0,
                last_heartbeat: None,
                today_net_bytes: cached.0,
                week_net_bytes: cached.1,
            };
        };

        let LightRead {
            mut summary,
            mut heartbeat,
            event_at,
            today_event_count,
            ..
        } = live.read_current(want_event_detail);
        let conn = &live.conn;

        let live_snap = {
            let mut shm_guard = self.shm.lock();
            if shm_guard.is_none() {
                *shm_guard = find_stutter_core::live_shm::LiveShmReader::open(&self.db_path);
            }
            shm_guard.as_ref().and_then(|r| r.read())
        };
        let live_fresh = live_snap.as_ref().and_then(|snap| {
            let hb = snap.heartbeat_utc()?;
            let age_ms = chrono::Utc::now()
                .signed_duration_since(hb)
                .num_milliseconds()
                .max(0) as u64;
            (Duration::from_millis(age_ms) < self.stale_threshold).then_some(snap)
        });
        if let Some(snap) = live_fresh {
            summary = Some(snap.summary.clone());
            heartbeat = snap.heartbeat_rfc3339();
        }

        let (today_net_bytes, week_net_bytes) = {
            let db_ver = conn
                .pragma_query_value(None, "data_version", |row| row.get::<_, i64>(0))
                .ok();
            let ver_changed = {
                let mut prev = self.last_traffic_version.lock();
                if *prev != db_ver {
                    *prev = db_ver;
                    true
                } else {
                    false
                }
            };
            let tick = self
                .traffic_tick
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if (ver_changed || tick.is_multiple_of(self.traffic_refresh_every))
                && let Err(e) = self.refresh_traffic(conn)
            {
                log::warn!("DbReader: 刷新累计流量失败，沿用上次缓存: {e}");
            }
            let (mut today, mut week) = self.cached_traffic();
            if let Some(snap) = live_fresh
                && snap.unflushed_today_ymd == find_stutter_core::live_shm::local_today_ymd()
            {
                today.0 = today.0.saturating_add(snap.unflushed_today_sent);
                today.1 = today.1.saturating_add(snap.unflushed_today_recv);
                week.0 = week.0.saturating_add(snap.unflushed_today_sent);
                week.1 = week.1.saturating_add(snap.unflushed_today_recv);
            }
            (today, week)
        };

        let event: Option<StutterEvent> = if want_event_detail {
            let mut current = find_stutter_core::analytics::load_latest_event(conn, &live.columns)
                .ok()
                .flatten();
            if let Some(event) = current.as_mut()
                && event.cause_kinds.is_empty()
            {
                event.cause_kinds = event
                    .causes
                    .iter()
                    .filter_map(|c| CauseKind::from_cause(c))
                    .collect();
            }
            current
        } else {
            event_at.map(|timestamp| StutterEvent {
                timestamp,
                ..Default::default()
            })
        };

        let health = if let Some(ts) = &heartbeat {
            match chrono::DateTime::parse_from_rfc3339(ts) {
                Ok(parsed) => {
                    let age = chrono::Utc::now()
                        .signed_duration_since(parsed.with_timezone(&chrono::Utc));
                    let age_dur = Duration::from_millis(age.num_milliseconds().max(0) as u64);
                    if age_dur < self.stale_threshold {
                        ServiceHealth::Running
                    } else {
                        ServiceHealth::Stale
                    }
                }
                Err(_) => ServiceHealth::Stale,
            }
        } else {
            ServiceHealth::Stopped
        };

        PollResult {
            summary,
            event,
            health,
            today_event_count,
            last_heartbeat: heartbeat,
            today_net_bytes,
            week_net_bytes,
        }
    }

    fn refresh_traffic(&self, conn: &Connection) -> anyhow::Result<()> {
        let (today_start, now) = find_stutter_core::logger::local_today_bounds_utc();
        let (week_start, _) = find_stutter_core::logger::local_this_week_bounds_utc();
        let mut cursor = self.traffic.lock();
        let need_full = match cursor.as_ref() {
            None => true,
            Some(c) => {
                c.week_start != week_start
                    || c.today_start != today_start
                    || c.last_full.elapsed() >= self.traffic_reconcile_every
            }
        };
        if need_full {
            let snap = find_stutter_core::logger::snapshot_week_and_today_traffic(
                conn,
                &week_start.to_rfc3339(),
                &today_start.to_rfc3339(),
                &now.to_rfc3339(),
            )?;
            let today_estimated = snap.today_estimated;
            let week_estimated = snap.week_before_today_estimated || snap.today_estimated;
            *cursor = Some(TrafficCursor {
                week_start,
                today_start,
                last_id: snap.max_sample_id,
                before_sent: snap.week_before_today_sent_bytes,
                before_recv: snap.week_before_today_recv_bytes,
                before_estimated: snap.week_before_today_estimated,
                today_sent: snap.today_sent_bytes,
                today_recv: snap.today_recv_bytes,
                today_estimated,
                last_full: std::time::Instant::now(),
            });
            drop(cursor);
            self.store_traffic_flags(today_estimated, week_estimated);
        } else {
            let c = cursor.as_mut().expect("增量路径下流量游标一定已经建立");
            let delta = find_stutter_core::logger::sum_network_traffic_after_id(
                conn,
                &today_start.to_rfc3339(),
                &now.to_rfc3339(),
                c.last_id,
            )?;
            c.today_sent = c.today_sent.saturating_add(delta.sent_bytes);
            c.today_recv = c.today_recv.saturating_add(delta.recv_bytes);
            c.today_estimated |= delta.estimated;
            c.last_id = delta.max_sample_id;
            let today_estimated = c.today_estimated;
            let week_estimated = c.before_estimated || c.today_estimated;
            drop(cursor);
            self.store_traffic_flags(today_estimated, week_estimated);
        }
        find_stutter_core::logger::shrink_sqlite_memory(conn);
        Ok(())
    }

    fn store_traffic_flags(&self, today_estimated: bool, week_estimated: bool) {
        self.today_estimated
            .store(today_estimated, std::sync::atomic::Ordering::Relaxed);
        self.week_estimated
            .store(week_estimated, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn close(&self) {
        *self.conn.lock() = None;
        *self.traffic.lock() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c14_light_poll_keeps_health_fresh_and_invalidates_on_a_commit() {
        let uri = "file:c14-overlay-poll?mode=memory&cache=shared";
        let writer = Connection::open(uri).unwrap();
        writer
            .execute_batch(
                "CREATE TABLE samples (
                id INTEGER PRIMARY KEY, timestamp TEXT, cpu_usage REAL, mem_usage_percent REAL,
                mem_available_mb INTEGER, net_sent_bps INTEGER, net_recv_bps INTEGER,
                disk_read_bps INTEGER, disk_write_bps INTEGER, gpu_usage REAL, cpu_temp REAL
             );
             CREATE TABLE service_heartbeat (id INTEGER PRIMARY KEY, timestamp TEXT);
             CREATE TABLE stutter_events (id INTEGER PRIMARY KEY, timestamp TEXT);",
            )
            .unwrap();
        let ts = chrono::Utc::now().to_rfc3339();
        writer
            .execute("INSERT INTO service_heartbeat VALUES (1, ?1)", [&ts])
            .unwrap();
        let mut reader = DbReader::new(uri);
        *reader.conn.lock() = Some(LiveConn {
            conn: Connection::open(uri).unwrap(),
            columns: find_stutter_core::analytics::event_columns(&Connection::open(uri).unwrap()),
            events_build_induced: false,
            events_causes: false,
            events_primary_cause: false,
            light_read: None,
        });

        assert_eq!(reader.poll_light().health, ServiceHealth::Running);
        assert!(reader.conn.lock().as_ref().unwrap().light_read.is_some());
        reader.stale_threshold = Duration::ZERO;
        assert_eq!(reader.poll_light().health, ServiceHealth::Stale);

        let tx = writer.unchecked_transaction().unwrap();
        tx.execute("INSERT INTO stutter_events VALUES (1, ?1)", [&ts])
            .unwrap();
        tx.execute(
            "INSERT INTO samples (timestamp, cpu_usage) VALUES (?1, 23.5)",
            [&ts],
        )
        .unwrap();
        tx.commit().unwrap();
        let poll = reader.poll_light();
        assert_eq!(poll.summary.unwrap().cpu_usage_percent, 23.5);
        assert_eq!(poll.event.unwrap().timestamp.to_rfc3339(), ts);
    }

    // C14, C29: 悬浮窗今日卡顿计数仅统计真实卡顿，不把旧版纯 CPU 波动或构建自伤算进徽章
    #[test]
    fn c14_c29_today_event_count_excludes_legacy_cpu_noise() {
        let uri = "file:c14-c29-today-count?mode=memory&cache=shared";
        let writer = Connection::open(uri).unwrap();
        writer
            .execute_batch(
                "CREATE TABLE samples (
                    id INTEGER PRIMARY KEY, timestamp TEXT, cpu_usage REAL, mem_usage_percent REAL,
                    mem_available_mb INTEGER, net_sent_bps INTEGER, net_recv_bps INTEGER,
                    disk_read_bps INTEGER, disk_write_bps INTEGER, gpu_usage REAL, cpu_temp REAL
                 );
                 CREATE TABLE service_heartbeat (id INTEGER PRIMARY KEY, timestamp TEXT);
                 CREATE TABLE stutter_events (
                    id INTEGER PRIMARY KEY, timestamp TEXT, causes TEXT, primary_cause TEXT, build_induced INTEGER
                 );",
            )
            .unwrap();
        let ts = chrono::Utc::now().to_rfc3339();
        writer
            .execute("INSERT INTO service_heartbeat VALUES (1, ?1)", [&ts])
            .unwrap();
        writer.execute(
            "INSERT INTO stutter_events VALUES (1, ?1, '[\"CPU spike: 20% → 60%\"]', '\"CpuSpike\"', 0)",
            [&ts],
        ).unwrap();
        writer.execute(
            "INSERT INTO stutter_events VALUES (2, ?1, '[\"UI frozen: Code.exe 无响应 2200ms\"]', '\"UiFrozen\"', 1)",
            [&ts],
        ).unwrap();
        writer.execute(
            "INSERT INTO stutter_events VALUES (3, ?1, '[\"UI frozen: Code.exe 无响应 2200ms\"]', '\"UiFrozen\"', 0)",
            [&ts],
        ).unwrap();
        writer
            .execute(
                "INSERT INTO stutter_events VALUES (4, ?1, '[]', NULL, 0)",
                [&ts],
            )
            .unwrap();

        let reader = DbReader::new(uri);
        *reader.conn.lock() = Some(LiveConn {
            conn: Connection::open(uri).unwrap(),
            columns: find_stutter_core::analytics::event_columns(&Connection::open(uri).unwrap()),
            events_build_induced: true,
            events_causes: true,
            events_primary_cause: true,
            light_read: None,
        });
        assert_eq!(reader.poll().today_event_count, 1);
    }
}
