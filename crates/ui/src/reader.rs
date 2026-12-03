//! SQLite 轮询 reader。
//!
//! 1Hz 读取 stutter.db（由 find-stutter-service 持续写入）：
//! - `latest_sample_summary`（CPU/内存/网络/磁盘/GPU/温度）
//! - `latest_heartbeat`（服务健康检测）
//! - `latest_event`（上次卡顿事件，用于「上次闪烁」提示）
//! - `event_count_today`（今日卡顿计数）
//! - 今日 / 本周累计网络流量（悬浮窗流量显示；每 10 次 poll 按 id 增量累加，
//!   全量校准见 `TRAFFIC_RECONCILE_EVERY`）
//!
//! 在 WAL 模式下，服务写库不阻塞 GUI 读；GUI 也不需要与 Collector 共享线程。
//!
//! 当 `stutter.db` 不存在 / 服务未启动时返回 `ServiceHealth::NoDatabase` / `Stopped`，
//! UI 显示「服务已停止」提示，不弹错。

use std::path::PathBuf;
use std::time::Duration;

use find_stutter_core::logger::{read_latest_sample_summary, LatestSampleSummary};
use find_stutter_core::{CauseKind, Config, ProcessBrief, StutterEvent};
use parking_lot::Mutex;
use rusqlite::Connection;

/// 探测 `stutter_events` 是否含某列（旧库兼容）。
///
/// 与 `logger::event_count_today` / `analytics::load_kpi` 同口径：`build_induced`
/// 为 2026-10-16 新增列，旧库缺失时计数查询退化为不排除（不报错）。
fn events_has_column(conn: &Connection, column: &str) -> bool {
    conn.prepare("PRAGMA table_info(stutter_events)")
        .and_then(|mut stmt| {
            let names: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(names.iter().any(|n| n == column))
        })
        .unwrap_or(false)
}

/// 服务健康状态
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceHealth {
    /// 心跳在阈值内新鲜
    Running,
    /// 心跳存在但超时（服务卡了？磁盘 IO 慢？）
    Stale,
    /// 心跳表为空（服务从未启动过）
    Stopped,
    /// stutter.db 不存在或无法打开
    NoDatabase,
}

impl ServiceHealth {
    pub fn is_responsive(self) -> bool {
        matches!(self, ServiceHealth::Running)
    }
}

/// 1Hz 轮询结果
#[derive(Debug, Clone)]
pub struct PollResult {
    pub summary: Option<LatestSampleSummary>,
    pub event: Option<StutterEvent>,
    pub health: ServiceHealth,
    pub today_event_count: u32,
    /// 最近一次心跳时间戳（RFC3339），None 表示从未启动
    pub last_heartbeat: Option<String>,
    /// 当日累计网络流量 `(发送字节, 接收字节)`。
    ///
    /// 口径见 `find_stutter_core::logger::sum_network_traffic_detail`：原始 1Hz 行取
    /// 字节总量，被降采样过的旧分钟行只能按「峰值 ×60」估算。**是否含估算值不在
    /// 本结构里**——用 [`DbReader::today_traffic_estimated`] 查询，避免给
    /// `PollResult` 加字段破坏既有的逐字段字面量构造。
    pub today_net_bytes: (u64, u64),
    /// 当周（本地周一零点起）累计网络流量 `(发送字节, 接收字节)`，
    /// 估算标记见 [`DbReader::week_traffic_estimated`]。
    pub week_net_bytes: (u64, u64),
}

/// 打开后的只读连接，以及打开时探测好的表结构。
///
/// `stutter_events.build_induced` 每秒的今日计数都要知道列在不在。
/// `PRAGMA table_info` 放到连接打开时做一次，而不是每次 poll 都做。
struct LiveConn {
    conn: Connection,
    events_build_induced: bool,
}

/// 今日 / 本周流量的增量游标。
///
/// 字节量保持未钳位的 `i64`，发布给界面时再 clamp。若中途把负值饱和成 0，
/// 后面的正增量会把合计抬起来，和「整段求和后再 clamp」对不上。
struct TrafficCursor {
    week_start: chrono::DateTime<chrono::Utc>,
    today_start: chrono::DateTime<chrono::Utc>,
    /// 已消费的最大 `samples.id`。之后只读比它大的行。
    last_id: i64,
    /// `[本周起点, 今日零点)` 的未钳位合计。周一当天为 0。
    before_sent: i64,
    before_recv: i64,
    before_estimated: bool,
    /// `[今日零点, 上次刷新上界]` 的未钳位合计。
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

/// SQLite reader + 服务健康检测器。
///
/// 启动时打开 stutter.db（失败时不退出，下次 tick 重试），
/// 每次 `poll()` 复用同一连接跑只读查询。
pub struct DbReader {
    db_path: PathBuf,
    conn: Mutex<Option<LiveConn>>,
    /// 心跳超过此间隔视为 Stale（默认 5s）
    pub stale_threshold: Duration,
    /// 累计流量刷新节流：每 N 次 poll 才真正查一次库。
    /// 常规路径只按 `samples.id` 累加新增行；全量重算见 `traffic_reconcile_every`。
    traffic_refresh_every: u32,
    /// 流量求和的节流计数器。
    ///
    /// 用 `AtomicU32` 而非 `Cell<u32>`：`DbReader` 要能被后台 poller 线程独占
    /// 调用（见 lib.rs 的 `db-poller`），而 `Cell` 不是 `Sync`，会让
    /// `Arc<DbReader>` 失去 `Send`，进而无法跨线程。原子写的成本在纳秒级，
    /// 相对一次 sqlite 查询完全可忽略。
    traffic_tick: std::sync::atomic::AtomicU32,
    /// 流量增量游标。`None` 表示还没建立水位，下次刷新做全量快照。
    /// db 打不开时也保留它，避免界面数字闪烁。
    traffic: Mutex<Option<TrafficCursor>>,
    /// 距上次全量校准超过此时长，下次刷新就重扫本周。
    traffic_reconcile_every: Duration,
    /// 今日累计流量是否含**估算值**（历史库被旧版本降采样过的分钟行只能按
    /// 峰值 ×60 反推，真实字节量已不可恢复）。
    ///
    /// 单独用原子量而不是塞进 `PollResult`：`PollResult` 有逐字段字面量构造点
    /// （见 overlay.rs 测试），加字段会破坏那些构造；这里只是可信度标记，
    /// 走独立访问器即可，不必扩大结构体。
    today_estimated: std::sync::atomic::AtomicBool,
    /// 本周累计流量是否含估算值（口径同 `today_estimated`）。
    week_estimated: std::sync::atomic::AtomicBool,
}

/// 累计流量查询节流周期（次）：每 N 次 poll 刷一次今日/本周流量。
const TRAFFIC_REFRESH_EVERY: u32 = 10;

/// 全量校准周期。冷区降采样会删掉旧原始行、插入新 id 的分钟行；增量水位会跳过
/// 这些回填行。新降采样保持字节总量不变，这个周期用来把估算标记、删行和
/// 时钟回拨拉回全表真值。
const TRAFFIC_RECONCILE_EVERY: Duration = Duration::from_secs(30 * 60);

impl DbReader {
    /// 用 config.toml 默认路径构造 reader（找不到 db 不会立即失败）
    pub fn from_config() -> Self {
        let config = Config::load("config.toml").unwrap_or_default();
        Self::new(config.storage.db_path)
    }

    /// 显式指定 db 路径
    pub fn new<P: Into<PathBuf>>(db_path: P) -> Self {
        Self {
            db_path: db_path.into(),
            conn: Mutex::new(None),
            stale_threshold: Duration::from_secs(5),
            traffic_refresh_every: TRAFFIC_REFRESH_EVERY,
            traffic_tick: std::sync::atomic::AtomicU32::new(0),
            traffic: Mutex::new(None),
            traffic_reconcile_every: TRAFFIC_RECONCILE_EVERY,
            today_estimated: std::sync::atomic::AtomicBool::new(false),
            week_estimated: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// 今日累计流量是否含估算值（真 = 数字不精确，界面应提示）。
    pub fn today_traffic_estimated(&self) -> bool {
        self.today_estimated.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 本周累计流量是否含估算值（口径同 [`Self::today_traffic_estimated`]）。
    pub fn week_traffic_estimated(&self) -> bool {
        self.week_estimated.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 读缓存的流量统计（db 打不开 / 未刷新时返回最近一次结果）。
    fn cached_traffic(&self) -> ((u64, u64), (u64, u64)) {
        self.traffic
            .lock()
            .as_ref()
            .map(TrafficCursor::published)
            .unwrap_or(((0, 0), (0, 0)))
    }

    /// 测试用：把全量校准间隔收短，验证原地改写最终会回到全表真值。
    #[cfg(test)]
    fn set_traffic_reconcile_every(&mut self, every: Duration) {
        self.traffic_reconcile_every = every;
    }

    /// 完整轮询（含事件 snapshot/culprits 反序列化）——供测试与需要事件详情的调用方使用。
    /// 1Hz tick：读最新 sample + 心跳 + 今日事件数，返回 `PollResult`。
    pub fn poll(&self) -> PollResult {
        self.poll_impl(true)
    }

    /// 轻量轮询：事件只读 timestamp（overlay「上次卡顿」提示用，省大 JSON 解析）
    pub fn poll_light(&self) -> PollResult {
        self.poll_impl(false)
    }

    /// 轮询实现。
    ///
    /// `want_event_detail == false` 时事件段只 SELECT timestamp 一列，
    /// 不反序列化 snapshot/culprits 两个大 JSON 字段（overlay 只显示「上次卡顿时间」）。
    fn poll_impl(&self, want_event_detail: bool) -> PollResult {
        // 流量统计缓存：db 打不开的早退分支也带上最近一次结果，避免悬浮窗闪 0
        let cached = self.cached_traffic();
        // 1) 拿到（或建立）连接
        let mut guard = self.conn.lock();
        if guard.is_none() {
            match Connection::open_with_flags(
                &self.db_path,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            ) {
                Ok(c) => {
                    // 强制 WAL 读视图（read-only 连接仍可读 WAL 内的未 checkpoint 数据）
                    let _ = c.execute_batch("PRAGMA journal_mode=WAL;");
                    let events_build_induced = events_has_column(&c, "build_induced");
                    *guard = Some(LiveConn {
                        conn: c,
                        events_build_induced,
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
        let Some(live) = guard.as_ref() else {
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
        // 后面的只读查询都走这条连接；列存在性用打开时的探测结果。
        let conn = &live.conn;

        // 2) 读取最新原始采样，同完整轮询共用查询。
        let summary = read_latest_sample_summary(conn).ok().flatten();

        // 3) 读心跳（service_heartbeat 单行）
        let heartbeat: Option<(String, i64)> = conn
            .query_row(
                "SELECT timestamp, pid FROM service_heartbeat WHERE id = 1",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
            )
            .ok();

        // 4) 读今日事件数（按用户本地时区「今日」：本地零点 → 现在，BETWEEN UTC 边界；
        //     与 logger.event_count_today 共用 local_today_bounds，保证悬浮窗与分析页一致）
        let today_event_count: u32 = {
            let (start, end) = find_stutter_core::logger::local_today_bounds();
            // 构建自伤事件不计入「今日卡顿 N 次」（2026-10-16 治理），与
            // logger.event_count_today / analytics.load_kpi 同口径。
            let sql = if live.events_build_induced {
                "SELECT COUNT(*) FROM stutter_events \
                 WHERE timestamp BETWEEN ?1 AND ?2 AND build_induced = 0"
            } else {
                "SELECT COUNT(*) FROM stutter_events WHERE timestamp BETWEEN ?1 AND ?2"
            };
            conn.query_row(sql, rusqlite::params![start, end], |row| {
                row.get::<_, i64>(0)
            })
            .map(|n| n as u32)
            .unwrap_or(0)
        };

        // 4b) 今日 / 本周累计网络流量（悬浮窗原「磁盘读写速率」位改显累计流量）。
        // 口径仍是 samples 逐行字节量求和（见 logger::sum_network_traffic_detail）：
        // 原始 1Hz 行取该秒差分，降采样分钟行取分钟 SUM，跨重启成立。
        // 每 traffic_refresh_every 次 poll 才查库；常规刷新只累加 id 大于水位的新行，
        // 不再把本周几十万行重扫一遍。查询失败时保留上一份缓存。
        let (today_net_bytes, week_net_bytes) = {
            let tick = self
                .traffic_tick
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if tick % self.traffic_refresh_every == 0 {
                if let Err(e) = self.refresh_traffic(conn) {
                    log::warn!("DbReader: 刷新累计流量失败，沿用上次缓存: {e}");
                }
            }
            self.cached_traffic()
        };

        // 5) 读最近一次事件（用于「上次闪烁」提示）。
        // 旧库（P5 之前）没有 culprits 列，先探测列是否存在，存在才在 SELECT 里带上；
        // 缺失时 culprits 回退为空列表，避免整条事件因缺列而读不出来（Spec 回归兜底）。
        //
        // overlay 只展示「上次卡顿时间」：轻量路径（want_event_detail == false）只取
        // timestamp 列，避免每 tick 反序列化 snapshot/culprits 两个大 JSON 字段。
        let event: Option<StutterEvent> = if want_event_detail {
            let columns: Vec<String> = conn
                .prepare("PRAGMA table_info(stutter_events)")
                .and_then(|mut stmt| {
                    let names: Vec<String> = stmt
                        .query_map([], |row| row.get::<_, String>(1))?
                        .collect::<Result<Vec<_>, _>>()?;
                    Ok(names)
                })
                .unwrap_or_default();
            let has_culprits = columns.iter().any(|n| n == "culprits");
            // F-RC1 新列：检测是否存在（与 culprits 同理）。四列随同一迁移批次写入，
            // 存在性以 lead 列 cause_kinds 代表即可，缺失则回退默认值。
            let has_cause_kinds = columns.iter().any(|n| n == "cause_kinds");
            // 2026-10-16 新增列：构建自伤标记。
            let has_build_induced = columns.iter().any(|n| n == "build_induced");

            let mut select =
                "id, timestamp, duration_ms, severity, causes, snapshot".to_string();
            if has_culprits {
                select.push_str(", culprits");
            }
            if has_cause_kinds {
                select.push_str(", cause_kinds, primary_cause, cause_first_touch, onset_ts");
            }
            if has_build_induced {
                select.push_str(", build_induced");
            }
            let event_sql = format!(
                "SELECT {} FROM stutter_events ORDER BY id DESC LIMIT 1",
                select
            );
            conn.query_row(&event_sql, [], |row| {
                let id: i64 = row.get(0)?;
                let ts_str: String = row.get(1)?;
                let duration_ms: i64 = row.get(2)?;
                let severity_str: String = row.get(3)?;
                let causes_str: String = row.get(4)?;
                let snapshot_str: String = row.get(5)?;
                let timestamp = chrono::DateTime::parse_from_rfc3339(&ts_str)
                    .map(|d| d.with_timezone(&chrono::Utc))
                    .unwrap_or_else(|_| chrono::Utc::now());
                let severity = match severity_str.as_str() {
                    "critical" => find_stutter_core::Severity::Critical,
                    "major" => find_stutter_core::Severity::Major,
                    _ => find_stutter_core::Severity::Minor,
                };
                let causes: Vec<String> =
                    serde_json::from_str(&causes_str).unwrap_or_default();
                let snapshot: find_stutter_core::Sample =
                    serde_json::from_str(&snapshot_str).unwrap_or_default();
                let mut idx = 6usize;
                let culprits: Vec<ProcessBrief> = if has_culprits {
                    let culprits_str: String = row.get(idx)?;
                    idx += 1;
                    serde_json::from_str(&culprits_str).unwrap_or_default()
                } else {
                    Vec::new()
                };
                let (cause_kinds, primary_cause, cause_first_touch, onset_ts) = if has_cause_kinds {
                    let cause_kinds_str: String = row.get(idx)?;
                    idx += 1;
                    let primary_cause_str: String = row.get(idx)?;
                    idx += 1;
                    let cause_first_touch_str: String = row.get(idx)?;
                    idx += 1;
                    let onset_ts: Option<i64> = row.get(idx)?;
                    (
                        serde_json::from_str(&cause_kinds_str).unwrap_or_default(),
                        serde_json::from_str(&primary_cause_str).unwrap_or_default(),
                        serde_json::from_str(&cause_first_touch_str).unwrap_or_default(),
                        onset_ts,
                    )
                } else {
                    (Vec::new(), None, std::collections::HashMap::new(), None)
                };
                let build_induced = if has_build_induced {
                    row.get::<_, i64>(idx)? != 0
                } else {
                    false
                };
                let mut event = StutterEvent {
                    id,
                    timestamp,
                    duration_ms: duration_ms as u64,
                    severity,
                    causes,
                    cause_kinds,
                    primary_cause,
                    cause_first_touch,
                    onset_ts,
                    snapshot,
                    culprits,
                    build_induced,
                };
                // 旧库 cause_kinds 为空时用 cause_key 可靠回填（精确映射，非脆弱关键词）：
                // 仅当结构化字段为空、但自由文本 causes 非空时触发（见 PRD §3.1）。
                if event.cause_kinds.is_empty() && !event.causes.is_empty() {
                    event.cause_kinds = event
                        .causes
                        .iter()
                        .filter_map(|c| CauseKind::from_cause(c))
                        .collect();
                }
                Ok(event)
            })
            .ok()
        } else {
            // overlay 只展示「上次卡顿时间」：轻量路径只取 timestamp，
            // 避免每 tick 反序列化 snapshot/culprits 两个大 JSON。
            conn.query_row(
                "SELECT timestamp FROM stutter_events ORDER BY id DESC LIMIT 1",
                [],
                |row| {
                    let ts_str: String = row.get(0)?;
                    let timestamp = chrono::DateTime::parse_from_rfc3339(&ts_str)
                        .map(|d| d.with_timezone(&chrono::Utc))
                        .unwrap_or_else(|_| chrono::Utc::now());
                    Ok(StutterEvent {
                        timestamp,
                        ..Default::default()
                    })
                },
            )
            .ok()
        };

        // 6) 推算 health
        let health = if let Some((ts, _)) = &heartbeat {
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
            last_heartbeat: heartbeat.map(|(ts, _)| ts),
            today_net_bytes,
            week_net_bytes,
        }
    }

    /// 刷新今日 / 本周累计流量。
    ///
    /// 启动、跨本地日、跨周一，或距上次全量超过 `traffic_reconcile_every` 时重做快照。
    /// 其余刷新只把 `samples.id` 大于水位的新行加进「今日」；本周 = 今日零点前的
    /// 基准 + 今日。失败时不改游标。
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
            let week_estimated = snap.before_estimated || snap.today_estimated;
            *cursor = Some(TrafficCursor {
                week_start,
                today_start,
                last_id: snap.max_id,
                before_sent: snap.before_sent,
                before_recv: snap.before_recv,
                before_estimated: snap.before_estimated,
                today_sent: snap.today_sent,
                today_recv: snap.today_recv,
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
            c.today_sent = c.today_sent.saturating_add(delta.sent);
            c.today_recv = c.today_recv.saturating_add(delta.recv);
            c.today_estimated |= delta.estimated;
            c.last_id = delta.max_id;
            let today_estimated = c.today_estimated;
            let week_estimated = c.before_estimated || c.today_estimated;
            drop(cursor);
            self.store_traffic_flags(today_estimated, week_estimated);
        }
        Ok(())
    }

    fn store_traffic_flags(&self, today_estimated: bool, week_estimated: bool) {
        self.today_estimated
            .store(today_estimated, std::sync::atomic::Ordering::Relaxed);
        self.week_estimated
            .store(week_estimated, std::sync::atomic::Ordering::Relaxed);
    }

    /// 关闭底层连接（UI 退出时调用）。
    ///
    /// 水位一并作废：库可能在关闭期间被换掉或降采样，下次打开重新做全量快照。
    pub fn close(&self) {
        *self.conn.lock() = None;
        *self.traffic.lock() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use find_stutter_core::{Logger, Sample, Severity, StorageConfig};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_db(name: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!("fs_reader_{}_{}.db", name, nanos))
            .to_str()
            .unwrap()
            .to_string()
    }

    /// 验证：心跳写后 5s 内 poll 返回 Running
    #[test]
    fn poll_running_when_heartbeat_fresh() {
        let db = unique_db("running");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let mut logger = Logger::new(&cfg).unwrap();
        logger.touch_heartbeat().unwrap();
        // 写入带 mem_usage_percent 的 sample，验证 GUI 读到的百分比正确
        let mut s = Sample::default();
        s.cpu_usage = 30.0;
        s.mem_usage_percent = 62.5;
        s.mem_available_mb = 4096;
        logger.write_sample(&s).unwrap();
        logger.flush().unwrap();

        let reader = DbReader::new(&db);
        let r = reader.poll();
        assert_eq!(r.health, ServiceHealth::Running);
        let summary = r.summary.expect("应有 summary");
        assert_eq!(summary.cpu_usage, 30.0);
        assert_eq!(summary.mem_usage_percent, 62.5);
        assert_eq!(summary.mem_available_mb, 4096);
        assert!(r.last_heartbeat.is_some());

        std::fs::remove_file(&db).ok();
    }

    #[test]
    fn live_poll_keeps_latest_raw_sample_after_downsampling() {
        let db = unique_db("downsample_latest");
        let mut logger = Logger::new(&StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30,
            hot_retention_days: 1,
        })
        .unwrap();
        let now = chrono::Utc::now();
        let latest = Sample {
            timestamp: now,
            cpu_usage: 91.0,
            mem_usage_percent: 88.0,
            ..Default::default()
        };
        logger
            .write_sample(&Sample {
                timestamp: now - chrono::Duration::days(3),
                cpu_usage: 13.0,
                mem_usage_percent: 42.0,
                ..Default::default()
            })
            .unwrap();
        logger.write_sample(&latest).unwrap();
        logger.flush().unwrap();

        let reader = DbReader::new(&db);
        let timestamp = reader.poll_light().summary.unwrap().timestamp;
        assert_eq!(timestamp, now.to_rfc3339());

        assert_eq!(logger.downsample_cold_samples_all(1).unwrap(), 1);
        let conn = Connection::open(&db).unwrap();
        let last_inserted: String = conn
            .query_row("SELECT timestamp FROM samples ORDER BY id DESC LIMIT 1", [], |row| row.get(0))
            .unwrap();
        assert_eq!(last_inserted.len(), 19, "最后写入的是历史聚合行");

        let summary = reader.poll_light().summary.unwrap();
        assert_eq!(summary.timestamp, timestamp);
        assert_eq!(summary.cpu_usage, 91.0);
        assert_eq!(summary.mem_usage_percent, 88.0);
        assert_eq!(reader.poll().summary.unwrap().timestamp, timestamp);
        assert_eq!(logger.latest_sample_timestamp().unwrap(), Some(timestamp));
    }

    /// 验证：心跳缺失时返回 Stopped
    #[test]
    fn poll_stopped_when_no_heartbeat() {
        let db = unique_db("stopped");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        // 只建表 + 写一条 sample，不写心跳
        let mut logger = Logger::new(&cfg).unwrap();
        logger.write_sample(&Sample::default()).unwrap();
        logger.flush().unwrap();

        let reader = DbReader::new(&db);
        let r = reader.poll();
        assert_eq!(r.health, ServiceHealth::Stopped);
        assert!(r.summary.is_some());
        assert!(r.last_heartbeat.is_none());

        std::fs::remove_file(&db).ok();
    }

    /// 验证：db 不存在时返回 NoDatabase
    #[test]
    fn poll_no_database_when_missing() {
        let reader = DbReader::new("C:/__definitely_not_exists__/nope.db");
        let r = reader.poll();
        assert_eq!(r.health, ServiceHealth::NoDatabase);
        assert!(r.summary.is_none());
        assert!(r.last_heartbeat.is_none());
    }

    /// 验证：自定义 stale_threshold 影响状态判定
    #[test]
    fn poll_uses_stale_threshold() {
        let db = unique_db("threshold");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let logger = Logger::new(&cfg).unwrap();
        // 写一个 2 小时前的心跳
        let two_hours_ago = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO service_heartbeat (id, timestamp, pid) VALUES (1, ?1, ?2)",
            rusqlite::params![two_hours_ago, 0i64],
        )
        .unwrap();
        drop(conn);
        drop(logger);

        let mut reader = DbReader::new(&db);
        // 1s 阈值 → 2h 前的心跳算 Stale
        reader.stale_threshold = Duration::from_secs(1);
        assert_eq!(reader.poll().health, ServiceHealth::Stale);
        // 3h 阈值 → 2h 前的心跳算 Running
        reader.stale_threshold = Duration::from_secs(3600 * 3);
        assert_eq!(reader.poll().health, ServiceHealth::Running);

        std::fs::remove_file(&db).ok();
    }

    /// 验证：今日事件数可读
    #[test]
    fn poll_today_event_count() {
        let db = unique_db("count");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let mut logger = Logger::new(&cfg).unwrap();
        logger.touch_heartbeat().unwrap();
        for i in 0..3 {
            let mut s = Sample::default();
            s.cpu_usage = 100.0; // 触发卡顿
            logger
                .write_event(&find_stutter_core::StutterEvent {
                    timestamp: chrono::Utc::now(),
                    duration_ms: 100 + i,
                    severity: Severity::Major,
                    causes: vec!["test".into()],
                    snapshot: s,
                    culprits: vec![],
                    ..Default::default()
                })
                .unwrap();
        }
        logger.flush().unwrap();

        let reader = DbReader::new(&db);
        let r = reader.poll();
        assert_eq!(r.today_event_count, 3);

        std::fs::remove_file(&db).ok();
    }

    /// 验证：今日 / 本周累计网络流量按「速率求和」口径统计，
    /// 且窗口外（10 天前，必在本 ISO 周之外）的样本不计入。
    #[test]
    fn poll_reads_network_traffic_windows() {
        let db = unique_db("net");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let logger = Logger::new(&cfg).unwrap();
        logger.touch_heartbeat().unwrap();
        // 直接插入带控制时间戳的样本：现在（必属今日 & 本周）与 10 天前
        // （ISO 周最多回溯到本周一即至多 6 天前，故必在今日/本周窗口之外）
        let conn = Connection::open(&db).unwrap();
        let now = chrono::Utc::now();
        let old = now - chrono::Duration::days(10);
        for (ts, sent, recv) in [
            (now.to_rfc3339(), 1000_i64, 2000_i64),
            (old.to_rfc3339(), 500_000_i64, 900_000_i64),
        ] {
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
                rusqlite::params![ts, sent, recv],
            )
            .unwrap();
        }
        drop(conn);

        let reader = DbReader::new(&db);
        let r = reader.poll();
        assert_eq!(r.today_net_bytes, (1000, 2000), "今日只应计入当前样本");
        assert_eq!(r.week_net_bytes, (1000, 2000), "10 天前样本不应计入本周");
        assert!(!reader.today_traffic_estimated(), "原始 1Hz 行无需估算");
        assert!(!reader.week_traffic_estimated(), "原始 1Hz 行无需估算");

        std::fs::remove_file(&db).ok();
    }

    /// detail 返回的估算标记必须随今日/本周缓存一起暴露给显示层。
    #[test]
    fn poll_exposes_estimated_traffic_from_legacy_minute_rows() {
        let db = unique_db("net_estimated");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30,
            hot_retention_days: 0,
        };
        let _logger = Logger::new(&cfg).unwrap();
        let conn = Connection::open(&db).unwrap();
        let minute = chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string();
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, 100, 200)",
            rusqlite::params![minute],
        )
        .unwrap();
        drop(conn);

        let reader = DbReader::new(&db);
        let r = reader.poll();
        assert_eq!(r.today_net_bytes, (6000, 12_000), "旧分钟行按峰值 ×60");
        assert_eq!(r.week_net_bytes, (6000, 12_000));
        assert!(reader.today_traffic_estimated(), "今日含旧分钟行估算");
        assert!(reader.week_traffic_estimated(), "本周含旧分钟行估算");

        std::fs::remove_file(&db).ok();
    }

    /// 验证 ServiceHealth::is_responsive
    #[test]
    fn service_health_is_responsive() {
        assert!(ServiceHealth::Running.is_responsive());
        assert!(!ServiceHealth::Stale.is_responsive());
        assert!(!ServiceHealth::Stopped.is_responsive());
        assert!(!ServiceHealth::NoDatabase.is_responsive());
    }

    /// 验证：reader 失败后 close 再 poll 能重新建连接（模拟服务挂掉后重启）
    #[test]
    fn poll_reconnects_after_close() {
        let db = unique_db("reconnect");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let mut logger = Logger::new(&cfg).unwrap();
        logger.touch_heartbeat().unwrap();
        logger.flush().unwrap();

        let reader = DbReader::new(&db);
        assert_eq!(reader.poll().health, ServiceHealth::Running);
        reader.close();
        // 关闭后心跳「过期」→ 模拟服务挂掉后无新数据
        let two_hours_ago = (chrono::Utc::now() - chrono::Duration::hours(2)).to_rfc3339();
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "UPDATE service_heartbeat SET timestamp = ?1 WHERE id = 1",
            rusqlite::params![two_hours_ago],
        )
        .unwrap();
        drop(conn);
        // 再次 poll：默认 5s 阈值，2h 前 → Stale
        let r = reader.poll();
        assert_eq!(r.health, ServiceHealth::Stale);

        std::fs::remove_file(&db).ok();
    }

    /// 验证：事件里的 culprits（卡顿元凶进程）能被 reader 正确读回
    #[test]
    fn poll_reads_culprits() {
        let db = unique_db("culprits");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let logger = Logger::new(&cfg).unwrap();
        logger.touch_heartbeat().unwrap();

        let mut s = Sample::default();
        s.cpu_usage = 100.0;
        let ev = find_stutter_core::StutterEvent {
            timestamp: chrono::Utc::now(),
            duration_ms: 5000,
            severity: Severity::Major,
            causes: vec!["CPU usage 95.0% > 90.0%".into()],
            snapshot: s,
            culprits: vec![find_stutter_core::ProcessBrief {
                pid: 777,
                name: "hog.exe".into(),
                cpu_usage: 90.0,
                mem_used_mb: 512,
                ..Default::default()
            }],
            ..Default::default()
        };
        logger.write_event(&ev).unwrap();

        let reader = DbReader::new(&db);
        let event = reader.poll().event.expect("应读到最近事件");
        assert_eq!(event.culprits.len(), 1);
        assert_eq!(event.culprits[0].pid, 777);
        assert_eq!(event.culprits[0].name, "hog.exe");

        std::fs::remove_file(&db).ok();
    }

    /// F-RC1：结构化根因字段（cause_kinds / primary_cause / onset_ts /
    /// cause_first_touch / id）应能随事件落库并回读。
    #[test]
    fn poll_reads_cause_kinds_and_primary_cause() {
        let db = unique_db("cause_kinds");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let logger = Logger::new(&cfg).unwrap();
        logger.touch_heartbeat().unwrap();

        let mut s = Sample::default();
        s.cpu_usage = 100.0;
        let ev = find_stutter_core::StutterEvent {
            timestamp: chrono::Utc::now(),
            duration_ms: 5000,
            severity: Severity::Major,
            causes: vec![
                "CPU usage 95.0% > 90.0%".into(),
                "Available memory 100MB < 500MB".into(),
            ],
            snapshot: s,
            cause_kinds: vec![CauseKind::CpuHigh, CauseKind::MemLow],
            primary_cause: Some(CauseKind::CpuHigh),
            onset_ts: Some(1_700_000_000_000),
            cause_first_touch: {
                let mut m = std::collections::HashMap::new();
                m.insert(CauseKind::CpuHigh, 0i64);
                m.insert(CauseKind::MemLow, 1200i64);
                m
            },
            ..Default::default()
        };
        logger.write_event(&ev).unwrap();

        let reader = DbReader::new(&db);
        let event = reader.poll().event.expect("应读到最近事件");
        assert_eq!(event.id, 1, "应读出事件主键 id");
        assert_eq!(
            event.cause_kinds,
            vec![CauseKind::CpuHigh, CauseKind::MemLow]
        );
        assert_eq!(event.primary_cause, Some(CauseKind::CpuHigh));
        assert_eq!(event.onset_ts, Some(1_700_000_000_000));
        assert_eq!(
            event.cause_first_touch.get(&CauseKind::MemLow).copied(),
            Some(1200)
        );

        std::fs::remove_file(&db).ok();
    }

    /// 回归：旧库（stutter_events 无 cause_kinds 列）事件，cause_kinds 为空时
    /// 用 `cause_key` 可靠回填（精确映射，非脆弱关键词），primary_cause 回退 None。
    #[test]
    fn poll_refills_cause_kinds_from_legacy_causes() {
        let db = unique_db("legacy_cause_kinds");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE stutter_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                severity TEXT NOT NULL,
                causes TEXT NOT NULL,
                snapshot TEXT NOT NULL
            );
            CREATE TABLE service_heartbeat (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                timestamp TEXT NOT NULL,
                pid INTEGER NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                chrono::Utc::now().to_rfc3339(),
                3000i64,
                "major",
                r#"["CPU usage 95.0% > 90.0%","Available memory 100MB < 500MB"]"#,
                r#"{"cpu_usage":95.0}"#,
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO service_heartbeat (id, timestamp, pid) VALUES (1, ?1, ?2)",
            rusqlite::params![chrono::Utc::now().to_rfc3339(), 0i64],
        )
        .unwrap();
        drop(conn);

        let reader = DbReader::new(&db);
        let event = reader.poll().event.expect("旧库事件应能读回");
        assert_eq!(event.duration_ms, 3000);
        // cause_kinds 无列 → 用 cause_key 可靠回填
        assert!(
            event.cause_kinds.contains(&CauseKind::CpuHigh),
            "应回填 CpuHigh: {:?}",
            event.cause_kinds
        );
        assert!(
            event.cause_kinds.contains(&CauseKind::MemLow),
            "应回填 MemLow: {:?}",
            event.cause_kinds
        );
        assert_eq!(
            event.primary_cause, None,
            "旧库无 primary_cause 列应回退 None"
        );

        std::fs::remove_file(&db).ok();
    }

    /// 回归：旧库（stutter_events 无 culprits 列）也能读回事件，culprits 为空列表
    #[test]
    fn poll_reads_event_from_legacy_schema_without_culprits() {
        let db = unique_db("legacy_events");
        // 手工构造旧版本库结构：stutter_events 不含 culprits 列，心跳表保留
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE stutter_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                severity TEXT NOT NULL,
                causes TEXT NOT NULL,
                snapshot TEXT NOT NULL
            );
            CREATE TABLE service_heartbeat (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                timestamp TEXT NOT NULL,
                pid INTEGER NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                chrono::Utc::now().to_rfc3339(),
                3000i64,
                "major",
                r#"["CPU usage 95.0% > 90.0%"]"#,
                r#"{"cpu_usage":95.0}"#,
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO service_heartbeat (id, timestamp, pid) VALUES (1, ?1, ?2)",
            rusqlite::params![chrono::Utc::now().to_rfc3339(), 0i64],
        )
        .unwrap();
        drop(conn);

        let reader = DbReader::new(&db);
        let event = reader.poll().event.expect("旧库事件应能读回");
        assert_eq!(event.duration_ms, 3000);
        assert!(event.culprits.is_empty(), "旧库无 culprits 列应回退为空列表");

        std::fs::remove_file(&db).ok();
    }

    /// 轻量轮询（overlay 用）：事件只读 timestamp 一列，
    /// duration_ms==0 / culprits 为空证明没有走全量反序列化路径。
    #[test]
    fn poll_light_returns_timestamp_only() {
        let db = unique_db("light");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let logger = Logger::new(&cfg).unwrap();
        logger.touch_heartbeat().unwrap();

        let timestamp = chrono::Utc::now();
        let ev = find_stutter_core::StutterEvent {
            timestamp,
            duration_ms: 5000,
            severity: Severity::Major,
            causes: vec!["CPU usage 95.0% > 90.0%".into()],
            snapshot: Sample::default(),
            culprits: vec![find_stutter_core::ProcessBrief {
                pid: 777,
                name: "hog.exe".into(),
                cpu_usage: 90.0,
                mem_used_mb: 512,
                ..Default::default()
            }],
            ..Default::default()
        };
        logger.write_event(&ev).unwrap();

        let reader = DbReader::new(&db);
        let event = reader
            .poll_light()
            .event
            .expect("轻量轮询应读到最近事件");
        assert_eq!(event.timestamp, timestamp, "timestamp 应正确读回");
        assert_eq!(event.duration_ms, 0, "轻量路径不读 duration_ms");
        assert!(event.causes.is_empty(), "轻量路径不读 causes");
        assert!(event.culprits.is_empty(), "轻量路径不读 culprits");

        std::fs::remove_file(&db).ok();
    }

    /// 连续 `TRAFFIC_REFRESH_EVERY` 次 poll 必含一次流量刷新，返回最后一次结果。
    fn poll_through_traffic_refresh(reader: &DbReader) -> PollResult {
        let mut last = reader.poll();
        for _ in 1..super::TRAFFIC_REFRESH_EVERY {
            last = reader.poll();
        }
        last
    }

    /// 水位建立后只累加新插入的行；未到刷新点时界面仍显示上一份缓存。
    #[test]
    fn poll_accumulates_only_new_traffic_rows() {
        let db = unique_db("net_incr");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30,
            hot_retention_days: 0,
        };
        let _logger = Logger::new(&cfg).unwrap();
        let conn = Connection::open(&db).unwrap();
        let now = chrono::Utc::now();
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
            rusqlite::params![now.to_rfc3339(), 1000_i64, 2000_i64],
        )
        .unwrap();

        let reader = DbReader::new(&db);
        let first = reader.poll();
        assert_eq!(first.today_net_bytes, (1000, 2000));
        assert_eq!(first.week_net_bytes, (1000, 2000));

        // 用插入当下的时间，而不是「第一行时间 + 1 秒」：测试跑得比 1 秒快时，
        // 后者会落在本次刷新上界之外，增量查询正确地先不计入。
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
            rusqlite::params![chrono::Utc::now().to_rfc3339(), 50_i64, 80_i64],
        )
        .unwrap();
        assert_eq!(
            reader.poll().today_net_bytes,
            (1000, 2000),
            "未到刷新点时应继续显示上一份缓存"
        );

        let got = poll_through_traffic_refresh(&reader);
        assert_eq!(got.today_net_bytes, (1050, 2080));
        assert_eq!(got.week_net_bytes, (1050, 2080));
        assert!(!reader.today_traffic_estimated());
        assert!(!reader.week_traffic_estimated());

        std::fs::remove_file(&db).ok();
    }

    /// 降采样把冷区原始行换成新 id 的分钟行。增量路径必须跳过这些回填，
    /// 今日和本周都只增加刷新窗口里真正的新样本。
    #[test]
    fn poll_incremental_traffic_ignores_downsampled_history_rewrite() {
        let db = unique_db("net_incr_ds");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30,
            hot_retention_days: 1,
        };
        let logger = Logger::new(&cfg).unwrap();
        let conn = Connection::open(&db).unwrap();
        let now = chrono::Utc::now();
        let old = now - chrono::Duration::days(2);
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
            rusqlite::params![old.to_rfc3339(), 400_i64, 10_i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
            rusqlite::params![now.to_rfc3339(), 5_i64, 6_i64],
        )
        .unwrap();

        let reader = DbReader::new(&db);
        let first = reader.poll();
        assert_eq!(
            logger.downsample_cold_samples_all(1).unwrap(),
            1,
            "两天前的原始行应聚成 1 个分钟行"
        );

        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
            rusqlite::params![chrono::Utc::now().to_rfc3339(), 7_i64, 8_i64],
        )
        .unwrap();
        let got = poll_through_traffic_refresh(&reader);
        assert_eq!(
            (
                got.today_net_bytes.0 - first.today_net_bytes.0,
                got.today_net_bytes.1 - first.today_net_bytes.1
            ),
            (7, 8)
        );
        assert_eq!(
            (
                got.week_net_bytes.0 - first.week_net_bytes.0,
                got.week_net_bytes.1 - first.week_net_bytes.1
            ),
            (7, 8),
            "降采样重写的历史行不能被增量再加一次"
        );

        let (t0, t1) = find_stutter_core::logger::local_today_bounds();
        let (w0, w1) = find_stutter_core::logger::local_this_week_bounds();
        let today = find_stutter_core::logger::sum_network_traffic_detail(&conn, &t0, &t1).unwrap();
        let week = find_stutter_core::logger::sum_network_traffic_detail(&conn, &w0, &w1).unwrap();
        assert_eq!(got.today_net_bytes, (today.sent, today.recv));
        assert_eq!(got.week_net_bytes, (week.sent, week.recv));
        assert_eq!(reader.today_traffic_estimated(), today.estimated);
        assert_eq!(reader.week_traffic_estimated(), week.estimated);

        std::fs::remove_file(&db).ok();
    }

    /// 没有新 id 时，增量路径看不到对旧行的原地修改。
    #[test]
    fn poll_incremental_ignores_in_place_edits_until_reconcile() {
        let db = unique_db("net_edit");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30,
            hot_retention_days: 0,
        };
        let _logger = Logger::new(&cfg).unwrap();
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
            rusqlite::params![chrono::Utc::now().to_rfc3339(), 1000_i64, 2000_i64],
        )
        .unwrap();

        let reader = DbReader::new(&db);
        assert_eq!(reader.poll().today_net_bytes, (1000, 2000));
        conn.execute("UPDATE samples SET net_sent_bps = 5000", [])
            .unwrap();
        let got = poll_through_traffic_refresh(&reader);
        assert_eq!(
            got.today_net_bytes.0, 1000,
            "没有新 id 时，原地修改要等全量校准"
        );

        std::fs::remove_file(&db).ok();
    }

    /// 全量校准会把水位重新对齐到当前表，原地修改因此能被看到。
    #[test]
    fn poll_reconcile_picks_up_in_place_sample_edits() {
        let db = unique_db("net_reconcile");
        let cfg = StorageConfig {
            db_path: db.clone(),
            retention_days: 30,
            event_retention_days: 30,
            hot_retention_days: 0,
        };
        let _logger = Logger::new(&cfg).unwrap();
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
            rusqlite::params![chrono::Utc::now().to_rfc3339(), 1000_i64, 2000_i64],
        )
        .unwrap();

        let mut reader = DbReader::new(&db);
        reader.set_traffic_reconcile_every(Duration::ZERO);
        assert_eq!(reader.poll().today_net_bytes.0, 1000);
        conn.execute("UPDATE samples SET net_sent_bps = 5000", [])
            .unwrap();
        let got = poll_through_traffic_refresh(&reader);
        assert_eq!(got.today_net_bytes.0, 5000, "校准后应看到原地修改");
        assert_eq!(got.today_net_bytes.1, 2000);

        std::fs::remove_file(&db).ok();
    }
}
