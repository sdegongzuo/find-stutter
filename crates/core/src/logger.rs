use crate::types::{
    ProcessModule, RootCauseReport, Sample, StackSample, StorageConfig, StutterEvent,
    WindowsEventRecord,
};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, Local, NaiveDate, TimeZone, Utc};
use log::warn;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};


pub struct Logger {
    conn: Connection,
    buffer: Vec<Sample>,
    config: StorageConfig,
    last_flush: Instant,


    last_heartbeat: Option<Instant>,
    heartbeat_instance_id: String,
    heartbeat_startup_seq: i64,

    net_buffer: Vec<(i64, ProcessNetRow)>,
    daily_process_net: HashMap<(NaiveDate, String), (u64, u64)>,
    daily_local_net: HashMap<NaiveDate, (u64, u64)>,
}


pub const PROCESS_NET_RETENTION_SECS: i64 = 180;

// 固定库 schema 版本上限（PRAGMA user_version）：1 表示含 instance_id/startup_seq 心跳列的结构。
// 纯增量的新表不提升该版本；更高 user_version 的库拒绝被本版本打开或升级覆盖。
pub const SCHEMA_VERSION: i64 = 1;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessNetRow {
    pub pid: u32,
    pub session_id: u64,
    pub process_start_100ns: u64,
    pub sent_bps: u64,
    pub recv_bps: u64,
    pub sent_session_total_bytes: u64,
    pub recv_session_total_bytes: u64,
}


#[derive(Debug, PartialEq, Eq)]
pub struct DailyProcessTraffic {
    pub name: String,
    pub sent_bytes: u64,
    pub recv_bytes: u64,
}


pub fn daily_local_traffic(conn: &Connection, day: NaiveDate) -> anyhow::Result<(u64, u64)> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'daily_local_net')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok((0, 0));
    }
    let total = conn
        .query_row(
            "SELECT sent, recv FROM daily_local_net WHERE day = ?1",
            [day.to_string()],
            |row| Ok((row.get::<_, i64>(0)?.max(0) as u64, row.get::<_, i64>(1)?.max(0) as u64)),
        )
        .optional()?;
    Ok(total.unwrap_or((0, 0)))
}


pub fn daily_process_traffic(
    conn: &Connection,
    day: NaiveDate,
) -> anyhow::Result<Vec<DailyProcessTraffic>> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'daily_process_net')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT process_name, sent, recv FROM daily_process_net WHERE day = ?1",
    )?;
    let rows = stmt.query_map([day.to_string()], |row| {
        Ok(DailyProcessTraffic {
            name: row.get(0)?,
            sent_bytes: row.get::<_, i64>(1)?.max(0) as u64,
            recv_bytes: row.get::<_, i64>(2)?.max(0) as u64,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}


const SAMPLE_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const HEARTBEAT_FALLBACK_INTERVAL: Duration = Duration::from_secs(60);


#[cfg(test)]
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


pub fn ensure_root_cause_report_table(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS root_cause_reports (event_id INTEGER PRIMARY KEY REFERENCES stutter_events(id) ON DELETE CASCADE, algorithm_version TEXT NOT NULL, primary_cause TEXT NOT NULL, confidence REAL NOT NULL, cause_chain TEXT NOT NULL, software_root_cause TEXT NOT NULL, baseline_delta TEXT NOT NULL, computed_at TEXT NOT NULL)")?;
    Ok(())
}

pub(crate) fn ensure_sample_history_revision(conn: &Connection) -> rusqlite::Result<()> {
    let tx = conn.unchecked_transaction()?;
    // C2: Changes to stored samples invalidate cached aggregates in the same transaction.
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS sample_history_revision (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            database_id INTEGER NOT NULL,
            revision INTEGER NOT NULL
         );
         INSERT OR IGNORE INTO sample_history_revision VALUES (1, random(), 0);
         CREATE TRIGGER IF NOT EXISTS sample_history_delete AFTER DELETE ON samples
         BEGIN
             UPDATE sample_history_revision SET revision = revision + 1 WHERE id = 1;
         END;
         CREATE TRIGGER IF NOT EXISTS sample_history_update AFTER UPDATE ON samples
         BEGIN
             UPDATE sample_history_revision SET revision = revision + 1 WHERE id = 1;
         END;",
    )?;
    tx.commit()
}


/// C2: 每日流量汇总及其维护触发器。读侧据此按本地日汇总，不再重复扫描当天全部原始样本。
const TRAFFIC_DAY_AGG_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS traffic_day_agg (
    day TEXT PRIMARY KEY,
    sent INTEGER NOT NULL,
    recv INTEGER NOT NULL,
    est_rows INTEGER NOT NULL,
    n INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS traffic_day_agg_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    complete INTEGER NOT NULL
);
CREATE TRIGGER IF NOT EXISTS traffic_day_agg_insert AFTER INSERT ON samples
BEGIN
    INSERT INTO traffic_day_agg(day, sent, recv, est_rows, n) VALUES (
        COALESCE(strftime('%Y-%m-%d', NEW.timestamp, 'localtime'), substr(NEW.timestamp, 1, 10)),
        CASE WHEN length(NEW.timestamp) > 19 THEN COALESCE(NEW.net_sent_bytes, NEW.net_sent_bps, 0)
             ELSE COALESCE(NEW.net_sent_bytes, COALESCE(NEW.net_sent_bps, 0) * 60) END,
        CASE WHEN length(NEW.timestamp) > 19 THEN COALESCE(NEW.net_recv_bytes, NEW.net_recv_bps, 0)
             ELSE COALESCE(NEW.net_recv_bytes, COALESCE(NEW.net_recv_bps, 0) * 60) END,
        CASE WHEN length(NEW.timestamp) <= 19 AND NEW.net_sent_bytes IS NULL THEN 1 ELSE 0 END,
        1
    )
    ON CONFLICT(day) DO UPDATE SET
        sent = sent + excluded.sent,
        recv = recv + excluded.recv,
        est_rows = est_rows + excluded.est_rows,
        n = n + excluded.n;
END;
CREATE TRIGGER IF NOT EXISTS traffic_day_agg_delete AFTER DELETE ON samples
BEGIN
    UPDATE traffic_day_agg SET
        sent = sent - (CASE WHEN length(OLD.timestamp) > 19 THEN COALESCE(OLD.net_sent_bytes, OLD.net_sent_bps, 0)
             ELSE COALESCE(OLD.net_sent_bytes, COALESCE(OLD.net_sent_bps, 0) * 60) END),
        recv = recv - (CASE WHEN length(OLD.timestamp) > 19 THEN COALESCE(OLD.net_recv_bytes, OLD.net_recv_bps, 0)
             ELSE COALESCE(OLD.net_recv_bytes, COALESCE(OLD.net_recv_bps, 0) * 60) END),
        est_rows = est_rows - (CASE WHEN length(OLD.timestamp) <= 19 AND OLD.net_sent_bytes IS NULL THEN 1 ELSE 0 END),
        n = n - 1
    WHERE day = COALESCE(strftime('%Y-%m-%d', OLD.timestamp, 'localtime'), substr(OLD.timestamp, 1, 10));
    DELETE FROM traffic_day_agg
    WHERE day = COALESCE(strftime('%Y-%m-%d', OLD.timestamp, 'localtime'), substr(OLD.timestamp, 1, 10))
      AND n <= 0;
END;
CREATE TRIGGER IF NOT EXISTS traffic_day_agg_update AFTER UPDATE OF timestamp, net_sent_bps, net_recv_bps, net_sent_bytes, net_recv_bytes ON samples
BEGIN
    UPDATE traffic_day_agg SET
        sent = sent - (CASE WHEN length(OLD.timestamp) > 19 THEN COALESCE(OLD.net_sent_bytes, OLD.net_sent_bps, 0)
             ELSE COALESCE(OLD.net_sent_bytes, COALESCE(OLD.net_sent_bps, 0) * 60) END),
        recv = recv - (CASE WHEN length(OLD.timestamp) > 19 THEN COALESCE(OLD.net_recv_bytes, OLD.net_recv_bps, 0)
             ELSE COALESCE(OLD.net_recv_bytes, COALESCE(OLD.net_recv_bps, 0) * 60) END),
        est_rows = est_rows - (CASE WHEN length(OLD.timestamp) <= 19 AND OLD.net_sent_bytes IS NULL THEN 1 ELSE 0 END),
        n = n - 1
    WHERE day = COALESCE(strftime('%Y-%m-%d', OLD.timestamp, 'localtime'), substr(OLD.timestamp, 1, 10));
    DELETE FROM traffic_day_agg
    WHERE day = COALESCE(strftime('%Y-%m-%d', OLD.timestamp, 'localtime'), substr(OLD.timestamp, 1, 10))
      AND n <= 0;
    INSERT INTO traffic_day_agg(day, sent, recv, est_rows, n) VALUES (
        COALESCE(strftime('%Y-%m-%d', NEW.timestamp, 'localtime'), substr(NEW.timestamp, 1, 10)),
        CASE WHEN length(NEW.timestamp) > 19 THEN COALESCE(NEW.net_sent_bytes, NEW.net_sent_bps, 0)
             ELSE COALESCE(NEW.net_sent_bytes, COALESCE(NEW.net_sent_bps, 0) * 60) END,
        CASE WHEN length(NEW.timestamp) > 19 THEN COALESCE(NEW.net_recv_bytes, NEW.net_recv_bps, 0)
             ELSE COALESCE(NEW.net_recv_bytes, COALESCE(NEW.net_recv_bps, 0) * 60) END,
        CASE WHEN length(NEW.timestamp) <= 19 AND NEW.net_sent_bytes IS NULL THEN 1 ELSE 0 END,
        1
    )
    ON CONFLICT(day) DO UPDATE SET
        sent = sent + excluded.sent,
        recv = recv + excluded.recv,
        est_rows = est_rows + excluded.est_rows,
        n = n + excluded.n;
END;
"#;

/// C2: 汇总表已完成全量回填后，读侧才能信任它；否则退回直接扫描原始样本。
pub fn traffic_day_agg_ready(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT complete FROM traffic_day_agg_state WHERE id = 1",
        [],
        |row| row.get::<_, i64>(0),
    )
    .ok()
    .is_some_and(|complete| complete == 1)
}

/// C2: 旧库首次升级时一次性回填每日汇总；之后由触发器随样本增删改增量维护。
pub fn ensure_traffic_day_agg(conn: &Connection) -> rusqlite::Result<()> {
    if traffic_day_agg_ready(conn) {
        return Ok(());
    }
    let _ = conn.busy_timeout(Duration::from_millis(3000));
    // C2: 触发器直接读取 NET 字节列；极老的库若缺列先补上，Agent 也才能读到按秒/按分钟的流量。
    if !samples_has_column(conn, "net_sent_bytes") {
        conn.execute_batch("ALTER TABLE samples ADD COLUMN net_sent_bytes INTEGER;")?;
    }
    if !samples_has_column(conn, "net_recv_bytes") {
        conn.execute_batch("ALTER TABLE samples ADD COLUMN net_recv_bytes INTEGER;")?;
    }
    conn.execute_batch(TRAFFIC_DAY_AGG_DDL)?;
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    if !traffic_day_agg_ready(&tx) {
        tx.execute("DELETE FROM traffic_day_agg", [])?;
        tx.execute_batch(
            "INSERT INTO traffic_day_agg(day, sent, recv, est_rows, n)
             SELECT COALESCE(strftime('%Y-%m-%d', timestamp, 'localtime'), substr(timestamp, 1, 10)),
                    COALESCE(SUM(CASE WHEN length(timestamp) > 19 THEN COALESCE(net_sent_bytes, net_sent_bps, 0)
                         ELSE COALESCE(net_sent_bytes, COALESCE(net_sent_bps, 0) * 60) END), 0),
                    COALESCE(SUM(CASE WHEN length(timestamp) > 19 THEN COALESCE(net_recv_bytes, net_recv_bps, 0)
                         ELSE COALESCE(net_recv_bytes, COALESCE(net_recv_bps, 0) * 60) END), 0),
                    COALESCE(SUM(CASE WHEN length(timestamp) <= 19 AND net_sent_bytes IS NULL THEN 1 ELSE 0 END), 0),
                    COUNT(*)
             FROM samples GROUP BY 1;
             INSERT INTO traffic_day_agg_state(id, complete) VALUES (1, 1)
             ON CONFLICT(id) DO UPDATE SET complete = excluded.complete;",
        )?;
    }
    tx.commit()
}


pub fn upsert_root_cause_report(conn: &Connection, report: &RootCauseReport) -> anyhow::Result<()> {
    conn.execute(
        "INSERT INTO root_cause_reports (event_id, algorithm_version, primary_cause, confidence, cause_chain, software_root_cause, baseline_delta, computed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8) ON CONFLICT(event_id) DO UPDATE SET algorithm_version = excluded.algorithm_version, primary_cause = excluded.primary_cause, confidence = excluded.confidence, cause_chain = excluded.cause_chain, software_root_cause = excluded.software_root_cause, baseline_delta = excluded.baseline_delta, computed_at = excluded.computed_at",
        params![
            report.event_id,
            report.algorithm_version,
            report.primary_cause,
            report.confidence as f64,
            serde_json::to_string(&report.cause_chain)?,
            serde_json::to_string(&report.software_root_cause)?,
            serde_json::to_string(&report.baseline_delta)?,
            report.computed_at,
        ],
    )?;
    Ok(())
}

pub fn tune_sqlite_memory(conn: &Connection) {
    unsafe {
        let _ = rusqlite::ffi::sqlite3_db_config(
            conn.handle(),
            1001,
            std::ptr::null_mut::<core::ffi::c_void>(),
            0i32,
            0i32,
        );
    }
    let _ = conn.execute_batch(
        "PRAGMA cache_size=-64; PRAGMA temp_store=FILE; PRAGMA mmap_size=0; PRAGMA shrink_memory;",
    );
}

pub fn shrink_sqlite_memory(conn: &Connection) {
    let _ = conn.execute_batch("PRAGMA shrink_memory;");
}

fn add_column_if_missing(
    conn: &Connection,
    table: &str,
    column: &str,
    decl: &str,
) -> anyhow::Result<()> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name.eq_ignore_ascii_case(column) {
            return Ok(());
        }
    }
    drop(rows);
    drop(stmt);
    conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
    Ok(())
}

impl Logger {
    pub fn new(config: &StorageConfig) -> anyhow::Result<Self> {
        // 受保护数据库统一使用回滚日志模式（DELETE），普通用户只读连接无需写 -shm 即可读取；
        // SQLITE_OPEN_NOFOLLOW 阻止打开时跟随符号链接/重解析点。
        let mut conn = Connection::open_with_flags(
            &config.db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
                | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        tune_sqlite_memory(&conn);

        // C2: 检查点太密会把同一页反复写进磁盘。放大自动检查点后，已提交的数据仍能被读到。
        let _ = conn.execute_batch(
            "PRAGMA auto_vacuum=INCREMENTAL; PRAGMA journal_mode=DELETE; PRAGMA synchronous=NORMAL; \
             PRAGMA foreign_keys=ON; PRAGMA journal_size_limit=524288;",
        );
        let current_user_version: i64 =
            conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        anyhow::ensure!(
            current_user_version <= SCHEMA_VERSION,
            "数据库 schema 版本 user_version={current_user_version} 高于本程序支持的 {SCHEMA_VERSION}，拒绝打开以避免不兼容写入"
        );
        // schema 建表/补列在同一事务内提交；不重置已有数据。
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                cpu_usage REAL,
                cpu_per_core TEXT,
                cpu_freq_mhz REAL,
                mem_usage_percent REAL,
                mem_used_mb INTEGER,
                mem_total_mb INTEGER,
                mem_available_mb INTEGER,
                swap_usage_percent REAL,
                disk_read_bps INTEGER,
                disk_write_bps INTEGER,
                net_sent_bps INTEGER,
                net_recv_bps INTEGER,
                net_sent_total INTEGER,
                net_recv_total INTEGER,
                -- 降采样分钟行的「该分钟字节总量」（SUM 口径）。原始 1Hz 行不写这两列：
                -- net_*_bps 本身就是该采样间隔内网卡计数的差分，即真实字节数。
                net_sent_bytes INTEGER,
                net_recv_bytes INTEGER,
                gpu_usage REAL,
                cpu_temp REAL,
                gpu_temp REAL,
                process_count INTEGER,
                thread_count INTEGER,
                commit_bytes INTEGER,
                commit_limit INTEGER,
                page_reads_per_sec REAL,
                disk_busy_percent REAL,
                disk_avg_io_ms REAL,
                dpc_percent REAL,
                interrupt_percent REAL,
                context_switches_per_sec INTEGER,
                kernel_paged_bytes INTEGER,
                kernel_nonpaged_bytes INTEGER,
                handle_count INTEGER
            );
            CREATE TABLE IF NOT EXISTS stutter_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                severity TEXT NOT NULL,
                causes TEXT NOT NULL,
                snapshot TEXT NOT NULL,
                since_boot_secs INTEGER
            );
            -- P3：服务心跳表。Service 每次 tick 更新 timestamp，
            -- GUI 用此探活：超过 N 秒未更新即视为服务停止。
            -- 单行表，PRIMARY KEY 固定为 1，UPSERT 语义。
            CREATE TABLE IF NOT EXISTS service_heartbeat (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                timestamp TEXT NOT NULL,
                pid INTEGER NOT NULL,
                instance_id TEXT NOT NULL DEFAULT '',
                startup_seq INTEGER NOT NULL DEFAULT 0
            );
            -- F-RC14-b：进程已加载模块快照（卡顿事件生成时 snap，随事件级联清理）。
            -- FK ON DELETE CASCADE：stutter_events 清理时子表自动删除，无孤儿行（PRD §3.4.6）。
            CREATE TABLE IF NOT EXISTS process_modules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL REFERENCES stutter_events(id) ON DELETE CASCADE,
                pid INTEGER NOT NULL,
                process_name TEXT NOT NULL,
                module_path TEXT NOT NULL,
                module_size INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_modules_event ON process_modules(event_id);
            -- F-RC14-c：Windows 事件日志回溯命中（白名单过滤后落库）。
            CREATE TABLE IF NOT EXISTS windows_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL REFERENCES stutter_events(id) ON DELETE CASCADE,
                channel TEXT NOT NULL,
                provider TEXT NOT NULL,
                win_event_id INTEGER NOT NULL,
                level TEXT NOT NULL,
                message TEXT NOT NULL,
                ts TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_winevents_event ON windows_events(event_id);
            -- F-RC14-d：ETW 调用栈采样聚合热点（模块 + RVA 级别）。
            CREATE TABLE IF NOT EXISTS stack_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL REFERENCES stutter_events(id) ON DELETE CASCADE,
                pid INTEGER NOT NULL,
                process_name TEXT NOT NULL,
                module TEXT NOT NULL,
                rva INTEGER NOT NULL,
                sample_count INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_stack_event ON stack_samples(event_id);
            -- F-RC15：分析结论表（GUI 窄写权；event_id UNIQUE，UPSERT 幂等）。
            -- algorithm_version 落库，读回比对可决定重算，新旧结论可对比（PRD §5.1/R12）。
            CREATE TABLE IF NOT EXISTS root_cause_reports (
                event_id INTEGER PRIMARY KEY REFERENCES stutter_events(id) ON DELETE CASCADE,
                algorithm_version TEXT NOT NULL,
                primary_cause TEXT NOT NULL,
                confidence REAL NOT NULL,
                cause_chain TEXT NOT NULL,
                software_root_cause TEXT NOT NULL,
                baseline_delta TEXT NOT NULL,
                computed_at TEXT NOT NULL
            );
            -- 进程级网络流量明细（ETW Microsoft-Windows-Kernel-Network 采集）。
            -- sent_bytes/recv_bytes 是「该秒内的增量」，UI 取最近 N 秒求平均得速率；
            -- sent_total/recv_total 是「自 ETW 会话开始的累计」，取该 pid 最新一行。
            -- 仅保留 PROCESS_NET_RETENTION_SECS 秒，规模 = 活跃进程数 × 180。
            CREATE TABLE IF NOT EXISTS process_net (
                ts INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                -- 实例标识（2026-12-02）：key 由 (ts, pid) 之外再带两列语义，
                -- 用于跨服务重启 / PID 复用识别换代。0 = 未知（旧库行，读取侧视为不可信）。
                session_id INTEGER NOT NULL DEFAULT 0,
                pid_start INTEGER NOT NULL DEFAULT 0,
                sent_bps INTEGER NOT NULL,
                recv_bps INTEGER NOT NULL,
                sent_total INTEGER NOT NULL,
                recv_total INTEGER NOT NULL,
                PRIMARY KEY (ts, pid)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS daily_process_net (
                day TEXT NOT NULL,
                process_name TEXT COLLATE NOCASE NOT NULL,
                sent INTEGER NOT NULL,
                recv INTEGER NOT NULL,
                PRIMARY KEY (day, process_name)
            ) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS daily_local_net (
                day TEXT NOT NULL,
                sent INTEGER NOT NULL,
                recv INTEGER NOT NULL,
                PRIMARY KEY (day)
            ) WITHOUT ROWID;
            -- 采集器状态（单行）：enabled=0 表示 ETW 不可用（无权限/被占用），
            -- UI 据此把网络列显示为「—」而不是 0——不能把「采不到」伪装成「没流量」。
            CREATE TABLE IF NOT EXISTS net_tracer_status (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                session_id INTEGER NOT NULL DEFAULT 0
            );",
        )?;


        let _ = tx.execute_batch(
            "ALTER TABLE net_tracer_status ADD COLUMN session_id INTEGER NOT NULL DEFAULT 0;",
        );


        let _ = tx.execute_batch(
            "ALTER TABLE stutter_events ADD COLUMN culprits TEXT NOT NULL DEFAULT '[]';",
        );


        let _ = tx.execute_batch(
            "ALTER TABLE stutter_events ADD COLUMN cause_kinds TEXT NOT NULL DEFAULT '[]';",
        );
        let _ = tx.execute_batch("ALTER TABLE stutter_events ADD COLUMN primary_cause TEXT;");
        let _ = tx
            .execute_batch("ALTER TABLE stutter_events ADD COLUMN cause_first_touch TEXT NOT NULL DEFAULT '{}';");
        let _ = tx.execute_batch("ALTER TABLE stutter_events ADD COLUMN onset_ts INTEGER;");

        let _ = tx.execute_batch(
            "ALTER TABLE stutter_events ADD COLUMN build_induced INTEGER NOT NULL DEFAULT 0;",
        );


        // C2: 卡顿事件窗口内峰值（EventPeaks JSON），旧库补列后 Agent 才能读「当时最坏」
        let _ = tx.execute_batch("ALTER TABLE stutter_events ADD COLUMN peaks TEXT;");
        // C2: 事件距开机秒数，旧库自动补列，Agent 才能区分启动风暴期与日常卡顿
        let _ = tx.execute_batch("ALTER TABLE stutter_events ADD COLUMN since_boot_secs INTEGER;");


        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN commit_bytes INTEGER;");
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN commit_limit INTEGER;");
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN page_reads_per_sec REAL;");


        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN disk_busy_percent REAL;");
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN disk_avg_io_ms REAL;");
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN dpc_percent REAL;");
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN interrupt_percent REAL;");
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN context_switches_per_sec INTEGER;");
        // C2: 旧库补上内核池与句柄列，Agent 才能按时间回看当时的系统资源
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN kernel_paged_bytes INTEGER;");
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN kernel_nonpaged_bytes INTEGER;");
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN handle_count INTEGER;");


        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN net_sent_bytes INTEGER;");
        let _ = tx.execute_batch("ALTER TABLE samples ADD COLUMN net_recv_bytes INTEGER;");


        let _ = tx.execute_batch(
            "ALTER TABLE process_net ADD COLUMN session_id INTEGER NOT NULL DEFAULT 0;",
        );
        let _ = tx.execute_batch(
            "ALTER TABLE process_net ADD COLUMN pid_start INTEGER NOT NULL DEFAULT 0;",
        );

        add_column_if_missing(
            &tx,
            "service_heartbeat",
            "instance_id",
            "TEXT NOT NULL DEFAULT ''",
        )?;
        add_column_if_missing(
            &tx,
            "service_heartbeat",
            "startup_seq",
            "INTEGER NOT NULL DEFAULT 0",
        )?;

        tx.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(timestamp); \
             CREATE INDEX IF NOT EXISTS idx_events_ts ON stutter_events(timestamp);",
        )?;
        if current_user_version < SCHEMA_VERSION {
            tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        tx.commit()?;

        ensure_sample_history_revision(&conn)?;
        // C2: 资源异常表与旧库并存，缺表时补上，不改 samples / stutter_events
        if let Err(err) = crate::resource_store::ensure_schema(&conn) {
            warn!("资源异常表初始化失败：{err}");
        }
        // C2: 每日流量汇总准备失败不阻断服务启动，历史查询会退回原始样本扫描。
        if let Err(err) = ensure_traffic_day_agg(&conn) {
            warn!("每日流量汇总初始化失败，将退回原始样本扫描：{err}");
        }
        let _ = conn.execute_batch("PRAGMA shrink_memory;");

        Ok(Self {
            conn,
            buffer: Vec::new(),
            config: config.clone(),
            last_flush: Instant::now(),
            last_heartbeat: None,
            heartbeat_instance_id: String::new(),
            heartbeat_startup_seq: 0,
            net_buffer: Vec::new(),
            daily_process_net: HashMap::new(),
            daily_local_net: HashMap::new(),
        })
    }

    pub fn write_sample(&mut self, mut sample: Sample) -> anyhow::Result<()> {
        sample.top_processes = Vec::new();
        self.buffer.push(sample);
        if self.buffer.len() >= 60 || self.last_flush.elapsed() >= SAMPLE_FLUSH_INTERVAL {
            self.flush()?;
        }
        Ok(())
    }

    /// 返回当前尚未刷入 SQLite 的本地当日累计网卡字节数 (ymd, sent, recv)，供共享内存实时叠加。
    pub fn unflushed_today_traffic(&self) -> (i32, u64, u64) {
        let today = Local::now().date_naive();
        let ymd = today.year() * 10_000 + (today.month() as i32) * 100 + (today.day() as i32);
        let mut sent = 0u64;
        let mut recv = 0u64;
        for s in &self.buffer {
            if s.timestamp.with_timezone(&Local).date_naive() == today {
                sent = sent.saturating_add(s.net_sent_delta_bytes);
                recv = recv.saturating_add(s.net_recv_delta_bytes);
            }
        }
        (ymd, sent, recv)
    }


    pub fn write_process_net(&mut self, ts: i64, rows: &[ProcessNetRow]) {
        for r in rows {
            self.net_buffer.push((ts, *r));
        }
    }


    pub fn record_daily_local_traffic(&mut self, day: NaiveDate, sent: u64, recv: u64) {
        if sent == 0 && recv == 0 {
            return;
        }
        let totals = self.daily_local_net.entry(day).or_default();
        totals.0 = totals.0.saturating_add(sent);
        totals.1 = totals.1.saturating_add(recv);
    }


    pub fn record_daily_process_traffic(&mut self, day: NaiveDate, name: &str, sent: u64, recv: u64) {
        if sent == 0 && recv == 0 {
            return;
        }
        let totals = self
            .daily_process_net
            .entry((day, name.to_owned()))
            .or_default();
        totals.0 = totals.0.saturating_add(sent);
        totals.1 = totals.1.saturating_add(recv);
    }


    pub fn write_net_tracer_status(&self, enabled: bool) -> anyhow::Result<()> {
        self.write_net_tracer_status_with_session(enabled, None)
    }


    pub fn write_net_tracer_status_with_session(
        &self,
        enabled: bool,
        session_id: Option<u64>,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT INTO net_tracer_status (id, enabled, updated_at, session_id) VALUES (1, ?1, ?2, COALESCE(?3, 0))
             ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at,
             session_id = COALESCE(?3, net_tracer_status.session_id)",
            params![enabled as i64, Utc::now().to_rfc3339(), session_id.map(|v| v as i64)],
        )?;
        Ok(())
    }


    pub fn next_net_session_id(&self) -> u64 {
        let previous: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(session_id), 0) FROM net_tracer_status", [], |r| r.get(0),
        ).unwrap_or(0);
        crate::net_tracer::NetSession::start_after(previous.max(0) as u64).id
    }

    pub fn flush(&mut self) -> anyhow::Result<()> {
        if self.buffer.is_empty()
            && self.net_buffer.is_empty()
            && self.daily_process_net.is_empty()
            && self.daily_local_net.is_empty()
        {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        if !self.buffer.is_empty() {
            let mut stmt = tx.prepare(
                "INSERT INTO samples (
                    timestamp, cpu_usage, cpu_per_core, cpu_freq_mhz,
                    mem_usage_percent, mem_used_mb, mem_total_mb, mem_available_mb,
                    swap_usage_percent, disk_read_bps, disk_write_bps,
                    net_sent_bps, net_recv_bps, net_sent_total, net_recv_total,
                    net_sent_bytes, net_recv_bytes,
                    gpu_usage, cpu_temp, gpu_temp, process_count, thread_count,
                    commit_bytes, commit_limit, page_reads_per_sec,
                    disk_busy_percent, disk_avg_io_ms, dpc_percent, interrupt_percent,
                    context_switches_per_sec,
                    kernel_paged_bytes, kernel_nonpaged_bytes, handle_count
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31,?32,?33)",
            )?;
            let mut core_str = String::new();
            for s in &self.buffer {
                core_str.clear();
                for (index, value) in s.cpu_per_core_percent.iter().enumerate() {
                    if index > 0 {
                        core_str.push(',');
                    }
                    write!(core_str, "{:.0}", value)?;
                }
                stmt.execute(params![
                    s.timestamp.to_rfc3339(),
                    s.cpu_usage_percent,
                    core_str,
                    s.cpu_freq_mhz,
                    s.mem_usage_percent,
                    s.mem_used_mb as i64,
                    s.mem_total_mb as i64,
                    s.mem_available_mb as i64,
                    s.swap_usage_percent,
                    s.disk_read_bps as i64,
                    s.disk_write_bps as i64,
                    s.net_sent_bps as i64,
                    s.net_recv_bps as i64,
                    s.net_sent_cumulative_bytes as i64,
                    s.net_recv_cumulative_bytes as i64,
                    s.net_sent_delta_bytes as i64,
                    s.net_recv_delta_bytes as i64,
                    s.gpu_usage_percent,
                    s.cpu_temp_celsius,
                    s.gpu_temp_celsius,
                    s.process_count as i64,
                    s.thread_count as i64,
                    s.commit_bytes as i64,
                    s.commit_limit_bytes as i64,
                    s.page_reads_per_sec,
                    s.disk_busy_percent,
                    s.disk_avg_io_ms,
                    s.dpc_percent,
                    s.interrupt_percent,
                    s.context_switches_per_sec as i64,
                    s.kernel_paged_bytes as i64,
                    s.kernel_nonpaged_bytes as i64,
                    s.handle_count as i64,
                ])?;
            }
        }
        if !self.net_buffer.is_empty() {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO process_net
                    (ts, pid, session_id, pid_start, sent_bps, recv_bps, sent_total, recv_total)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (ts, d) in &self.net_buffer {
                stmt.execute(params![
                    ts,
                    d.pid as i64,
                    d.session_id as i64,
                    d.process_start_100ns as i64,
                    d.sent_bps as i64,
                    d.recv_bps as i64,
                    d.sent_session_total_bytes as i64,
                    d.recv_session_total_bytes as i64,
                ])?;
            }
        }
        if !self.daily_process_net.is_empty() {
            let mut stmt = tx.prepare(
                "INSERT INTO daily_process_net (day, process_name, sent, recv) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(day, process_name) DO UPDATE SET
                     sent = sent + MIN(excluded.sent, 9223372036854775807 - sent),
                     recv = recv + MIN(excluded.recv, 9223372036854775807 - recv)",
            )?;
            for ((day, name), (sent, recv)) in &self.daily_process_net {
                stmt.execute(params![
                    day.to_string(),
                    name,
                    i64::try_from(*sent).unwrap_or(i64::MAX),
                    i64::try_from(*recv).unwrap_or(i64::MAX),
                ])?;
            }
        }
        if !self.daily_local_net.is_empty() {
            let mut stmt = tx.prepare(
                "INSERT INTO daily_local_net (day, sent, recv) VALUES (?1, ?2, ?3)
                 ON CONFLICT(day) DO UPDATE SET
                     sent = sent + MIN(excluded.sent, 9223372036854775807 - sent),
                     recv = recv + MIN(excluded.recv, 9223372036854775807 - recv)",
            )?;
            for (day, (sent, recv)) in &self.daily_local_net {
                stmt.execute(params![
                    day.to_string(),
                    i64::try_from(*sent).unwrap_or(i64::MAX),
                    i64::try_from(*recv).unwrap_or(i64::MAX),
                ])?;
            }
        }


        let cutoff = Utc::now().timestamp() - PROCESS_NET_RETENTION_SECS;
        tx.execute("DELETE FROM process_net WHERE ts < ?1", params![cutoff])?;
        Self::write_heartbeat(
            &tx,
            &self.heartbeat_instance_id,
            self.heartbeat_startup_seq,
        )?;
        tx.commit()?;
        shrink_sqlite_memory(&self.conn);
        self.buffer.clear();
        if self.buffer.capacity() > 32 {
            self.buffer.shrink_to(16);
        }
        self.net_buffer.clear();
        if self.net_buffer.capacity() > 128 {
            self.net_buffer.shrink_to(64);
        }
        self.daily_process_net.clear();
        self.daily_local_net.clear();
        let now = Instant::now();
        self.last_flush = now;
        self.last_heartbeat = Some(now);
        Ok(())
    }

    pub fn write_event(&self, event: &StutterEvent) -> anyhow::Result<i64> {
        let causes = serde_json::to_string(&event.causes)?;
        let snapshot = serde_json::to_string(&event.snapshot)?;
        let culprits = serde_json::to_string(&event.culprits)?;
        let cause_kinds = serde_json::to_string(&event.cause_kinds)?;
        let primary_cause = serde_json::to_string(&event.primary_cause)?;
        let cause_first_touch = serde_json::to_string(&event.cause_first_touch)?;
        let onset_ts = event.onset_ts.unwrap_or(0);
        // C2: 峰值随事件落库；没有峰值（旧路径构造的事件）写 NULL 而不是伪造 0
        let peaks = match &event.peaks {
            Some(p) => Some(serde_json::to_string(p)?),
            None => None,
        };
        // C2: 开机后秒数随事件落库；旧路径未提供时写 NULL 而不是伪造 0
        let since_boot_secs: Option<i64> = event.since_boot_secs.map(|s| s as i64);
        self.conn.execute(
            "INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot, culprits, cause_kinds, primary_cause, cause_first_touch, onset_ts, build_induced, peaks, since_boot_secs)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                event.timestamp.to_rfc3339(),
                event.duration_ms as i64,
                event.severity.to_string(),
                causes,
                snapshot,
                culprits,
                cause_kinds,
                primary_cause,
                cause_first_touch,
                onset_ts,
                event.build_induced as i64,
                peaks,
                since_boot_secs,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }


    pub fn write_software_root_cause_data(
        &self,
        event_id: i64,
        modules: &[ProcessModule],
        win_events: &[WindowsEventRecord],
        stack_samples: &[StackSample],
    ) -> anyhow::Result<()> {
        for m in modules {
            self.conn.execute(
                "INSERT INTO process_modules (event_id, pid, process_name, module_path, module_size) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    event_id,
                    m.pid as i64,
                    m.process_name,
                    m.module_path,
                    m.module_size as i64,
                ],
            )?;
        }
        for ev in win_events {
            self.conn.execute(
                "INSERT INTO windows_events (event_id, channel, provider, win_event_id, level, message, ts) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    event_id,
                    ev.channel,
                    ev.provider,
                    ev.win_event_id as i64,
                    ev.level,
                    ev.message,
                    ev.ts,
                ],
            )?;
        }
        for s in stack_samples {
            self.conn.execute(
                "INSERT INTO stack_samples (event_id, pid, process_name, module, rva, sample_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    event_id,
                    s.pid as i64,
                    s.process_name,
                    s.module,
                    s.rva as i64,
                    s.sample_count as i64,
                ],
            )?;
        }
        Ok(())
    }


    pub fn write_stack_samples(db_path: &str, event_id: i64, samples: &[StackSample]) -> anyhow::Result<()> {
        let conn = rusqlite::Connection::open(db_path)?;

        conn.busy_timeout(Duration::from_millis(3000))?;
        // C2: 这条连接也会写库，检查点间隔和主连接一致，避免另开一条密检查点把写放大带回来。
        conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA wal_autocheckpoint=4000;")?;
        {
            let mut stmt = conn.prepare("INSERT INTO stack_samples (event_id, pid, process_name, module, rva, sample_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")?;
            for s in samples {
                stmt.execute(params![event_id, s.pid as i64, s.process_name, s.module, s.rva as i64, s.sample_count as i64])?;
            }
        }
        Ok(())
    }


    pub fn write_root_cause_report(&self, report: &RootCauseReport) -> anyhow::Result<()> {
        upsert_root_cause_report(&self.conn, report)
    }
    pub fn export_csv(&self, from: &str, to: &str, output: &str) -> anyhow::Result<()> {
        let mut stmt = self.conn.prepare(
            "SELECT timestamp, cpu_usage, cpu_per_core, cpu_freq_mhz, mem_usage_percent,
                    mem_used_mb, mem_total_mb, mem_available_mb, swap_usage_percent,
                    disk_read_bps, disk_write_bps, net_sent_bps, net_recv_bps,
                    net_sent_total, net_recv_total, gpu_usage, cpu_temp, gpu_temp,
                    process_count, thread_count, commit_bytes, commit_limit, page_reads_per_sec
             FROM samples WHERE timestamp >= ?1 AND timestamp < ?2 ORDER BY timestamp",
        )?;

        let mut wtr = csv::Writer::from_path(output)?;
        wtr.write_record([
            "时间戳", "CPU 使用率(%)", "CPU 频率(MHz)", "内存使用率(%)",
            "内存已用(MB)", "内存总量(MB)", "内存可用(MB)", "交换分区使用率(%)",
            "磁盘读速率(B/s)", "磁盘写速率(B/s)", "网络发送速率(B/s)", "网络接收速率(B/s)",
            "网络累计发送(B)", "网络累计接收(B)", "GPU 使用率(%)", "CPU 温度(°C)", "GPU 温度(°C)",
            "进程数", "线程数", "提交电荷(MB)", "提交上限(MB)", "分页速率(/s)",
        ])?;

        let rows = stmt.query_map(params![from, to], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<f32>>(1)?,
                row.get::<_, Option<f32>>(3)?,
                row.get::<_, Option<f32>>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, Option<i64>>(7)?,
                row.get::<_, Option<f32>>(8)?,
                row.get::<_, Option<i64>>(9)?,
                row.get::<_, Option<i64>>(10)?,
                row.get::<_, Option<i64>>(11)?,
                row.get::<_, Option<i64>>(12)?,
                row.get::<_, Option<i64>>(13)?,
                row.get::<_, Option<i64>>(14)?,
                row.get::<_, Option<f32>>(15)?,
                row.get::<_, Option<f32>>(16)?,
                row.get::<_, Option<f32>>(17)?,
                row.get::<_, Option<i64>>(18)?,
                row.get::<_, Option<i64>>(19)?,
                row.get::<_, Option<i64>>(20)?,
                row.get::<_, Option<i64>>(21)?,
                row.get::<_, Option<f32>>(22)?,
            ))
        })?;

        for row in rows {
            let r = row?;
            wtr.write_record([
                r.0,
                format!("{:.1}", r.1.unwrap_or(0.0)),
                format!("{:.1}", r.2.unwrap_or(0.0)),
                format!("{:.1}", r.3.unwrap_or(0.0)),
                format!("{}", r.4.unwrap_or(0)),
                format!("{}", r.5.unwrap_or(0)),
                format!("{}", r.6.unwrap_or(0)),
                format!("{:.1}", r.7.unwrap_or(0.0)),
                format!("{}", r.8.unwrap_or(0)),
                format!("{}", r.9.unwrap_or(0)),
                format!("{}", r.10.unwrap_or(0)),
                format!("{}", r.11.unwrap_or(0)),
                format!("{}", r.12.unwrap_or(0)),
                format!("{}", r.13.unwrap_or(0)),
                format!("{:.1}", r.14.unwrap_or(0.0)),
                format!("{:.1}", r.15.unwrap_or(0.0)),
                format!("{:.1}", r.16.unwrap_or(0.0)),
                format!("{}", r.17.unwrap_or(0)),
                format!("{}", r.18.unwrap_or(0)),
                format!("{}", r.19.unwrap_or(0) / 1024 / 1024),
                format!("{}", r.20.unwrap_or(0) / 1024 / 1024),
                format!("{:.1}", r.21.unwrap_or(0.0)),
            ])?;
        }
        wtr.flush()?;
        Ok(())
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn prepare_resource_track(&self) -> anyhow::Result<usize> {
        crate::resource_store::ensure_schema(&self.conn)?;
        crate::resource_store::finalize_interrupted(&self.conn)
    }

    pub fn cleanup_resource(&self, cfg: &crate::types::ResourceTrackConfig) -> anyhow::Result<()> {
        crate::resource_store::cleanup(&self.conn, cfg)
    }

    pub fn cleanup(&self) -> anyhow::Result<()> {


        if self.config.hot_retention_days > 0
            && let Err(e) = self.downsample_cold_samples(self.config.hot_retention_days as i64) {
                warn!("冷数据降采样失败（本轮跳过，不影响过期清理）: {}", e);
            }
        let res = self.cleanup_inner(
            self.config.retention_days as i64,
            self.config.event_retention_days as i64,
        );
        let _ = self.conn.execute_batch("PRAGMA incremental_vacuum(512);");
        res
    }


    fn downsample_cold_samples(&self, hot_days: i64) -> anyhow::Result<usize> {
        let cutoff = (Utc::now() - ChronoDuration::days(hot_days)).to_rfc3339();


        let oldest: Option<String> = self.conn.query_row(
            "SELECT MIN(timestamp) FROM samples WHERE timestamp < ?1 AND length(timestamp) > 19",
            params![cutoff],
            |row| row.get(0),
        )?;
        let Some(oldest) = oldest else {
            return Ok(0);
        };

        let oldest_dt = DateTime::parse_from_rfc3339(&oldest)?.with_timezone(&Utc);
        let batch_end = (oldest_dt + ChronoDuration::seconds(6 * 3600))
            .min(Utc::now() - ChronoDuration::days(hot_days))
            .to_rfc3339();

        let tx = self.conn.unchecked_transaction()?;

        let inserted = tx.execute(
            "INSERT INTO samples (
                timestamp, cpu_usage, cpu_per_core, cpu_freq_mhz,
                mem_usage_percent, mem_used_mb, mem_total_mb, mem_available_mb,
                swap_usage_percent, disk_read_bps, disk_write_bps,
                net_sent_bps, net_recv_bps, net_sent_total, net_recv_total,
                net_sent_bytes, net_recv_bytes,
                gpu_usage, cpu_temp, gpu_temp, process_count, thread_count,
                commit_bytes, commit_limit, page_reads_per_sec,
                disk_busy_percent, disk_avg_io_ms, dpc_percent, interrupt_percent,
                context_switches_per_sec,
                kernel_paged_bytes, kernel_nonpaged_bytes, handle_count
            )
            SELECT substr(timestamp, 1, 16) || ':00',
                AVG(cpu_usage), NULL, AVG(cpu_freq_mhz),
                AVG(mem_usage_percent), CAST(AVG(mem_used_mb) AS INTEGER),
                CAST(AVG(mem_total_mb) AS INTEGER), CAST(AVG(mem_available_mb) AS INTEGER),
                AVG(swap_usage_percent), MAX(disk_read_bps), MAX(disk_write_bps),
                MAX(net_sent_bps), MAX(net_recv_bps), MAX(net_sent_total), MAX(net_recv_total),
                CAST(COALESCE(SUM(COALESCE(net_sent_bytes, net_sent_bps)), 0) AS INTEGER),
                CAST(COALESCE(SUM(COALESCE(net_recv_bytes, net_recv_bps)), 0) AS INTEGER),
                AVG(gpu_usage), AVG(cpu_temp), MAX(gpu_temp),
                CAST(AVG(process_count) AS INTEGER), 0,
                CAST(AVG(commit_bytes) AS INTEGER), CAST(MAX(commit_limit) AS INTEGER),
                MAX(page_reads_per_sec),
                MAX(disk_busy_percent), AVG(disk_avg_io_ms), MAX(dpc_percent),
                MAX(interrupt_percent), CAST(MAX(context_switches_per_sec) AS INTEGER),
                -- C2: 分钟行保留该分钟内内核池与句柄的峰值，便于回看高峰时刻
                MAX(kernel_paged_bytes), MAX(kernel_nonpaged_bytes), MAX(handle_count)
            FROM samples
            WHERE timestamp >= ?1 AND timestamp < ?2 AND length(timestamp) > 19
            GROUP BY substr(timestamp, 1, 16)",
            params![oldest, batch_end],
        )?;

        tx.execute(
            "DELETE FROM samples WHERE timestamp >= ?1 AND timestamp < ?2 AND length(timestamp) > 19",
            params![oldest, batch_end],
        )?;
        tx.commit()?;
        Ok(inserted)
    }


    pub fn downsample_cold_samples_all(&self, hot_days: i64) -> anyhow::Result<u64> {
        let mut total: u64 = 0;

        for _ in 0..50_000 {
            let n = self.downsample_cold_samples(hot_days)?;
            if n == 0 {
                break;
            }
            total += n as u64;
        }
        Ok(total)
    }


    pub fn vacuum(&self) -> anyhow::Result<()> {
        self.conn.execute_batch("VACUUM")?;
        Ok(())
    }


    pub fn cleanup_with_retention(&self, retention_days: i64) -> anyhow::Result<()> {
        self.cleanup_inner(retention_days, retention_days)
    }


    fn cleanup_inner(&self, sample_days: i64, event_days: i64) -> anyhow::Result<()> {
        let samples_cutoff = Utc::now() - ChronoDuration::days(sample_days);
        let events_cutoff = Utc::now() - ChronoDuration::days(event_days);

        self.conn.execute(
            "DELETE FROM daily_process_net WHERE day < ?1",
            [samples_cutoff.with_timezone(&Local).date_naive().to_string()],
        )?;
        self.conn.execute(
            "DELETE FROM daily_local_net WHERE day < ?1",
            [samples_cutoff.with_timezone(&Local).date_naive().to_string()],
        )?;
        self.conn.execute(
            "DELETE FROM samples WHERE timestamp < ?1",
            params![samples_cutoff.to_rfc3339()],
        )?;
        self.conn.execute(
            "DELETE FROM stutter_events WHERE timestamp < ?1",
            params![events_cutoff.to_rfc3339()],
        )?;
        Ok(())
    }


    pub fn event_count_today(&self) -> anyhow::Result<u32> {


        Ok(crate::analytics::load_real_stutter_events(&self.conn,&crate::analytics::TimeRange::Today)?.len() as u32)
    }

    pub fn touch_heartbeat(&mut self) -> anyhow::Result<()> {
        if self.last_heartbeat.is_none_or(|last| last.elapsed() >= HEARTBEAT_FALLBACK_INTERVAL) {
            Self::write_heartbeat(
                &self.conn,
                &self.heartbeat_instance_id,
                self.heartbeat_startup_seq,
            )?;
            self.last_heartbeat = Some(Instant::now());
        }
        Ok(())
    }

    // 立即写入属于指定服务实例的心跳并更新进程内实例上下文（启动 seq=1、首轮真实采集后 seq=2）。
    pub fn write_instance_heartbeat(
        &mut self,
        instance_id: &str,
        startup_seq: i64,
    ) -> anyhow::Result<()> {
        Self::write_heartbeat(&self.conn, instance_id, startup_seq)?;
        self.heartbeat_instance_id = instance_id.to_owned();
        self.heartbeat_startup_seq = startup_seq;
        self.last_heartbeat = Some(Instant::now());
        Ok(())
    }

    fn write_heartbeat(
        conn: &Connection,
        instance_id: &str,
        startup_seq: i64,
    ) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT INTO service_heartbeat (id, timestamp, pid, instance_id, startup_seq) \
             VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET timestamp = excluded.timestamp, \
             pid = excluded.pid, instance_id = excluded.instance_id, \
             startup_seq = excluded.startup_seq",
            params![
                Utc::now().to_rfc3339(),
                std::process::id() as i64,
                instance_id,
                startup_seq
            ],
        )?;
        Ok(())
    }


    pub fn latest_heartbeat(&self) -> anyhow::Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT timestamp, pid FROM service_heartbeat WHERE id = 1")?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }


    pub fn latest_sample_timestamp(&self) -> anyhow::Result<Option<String>> {
        Ok(self.conn.query_row(
            "SELECT timestamp FROM samples WHERE length(timestamp) > 19 \
             ORDER BY timestamp DESC, id DESC LIMIT 1",
            [],
            |row| row.get(0),
        ).optional()?)
    }


    pub fn latest_sample_summary(&self) -> anyhow::Result<Option<LatestSampleSummary>> {
        Ok(read_latest_sample_summary(&self.conn)?)
    }
}


pub fn read_latest_sample_summary(
    conn: &Connection,
) -> rusqlite::Result<Option<LatestSampleSummary>> {
    conn.query_row(
        "SELECT timestamp, cpu_usage, mem_usage_percent, mem_available_mb, \
                net_sent_bps, net_recv_bps, disk_read_bps, disk_write_bps, \
                gpu_usage, cpu_temp \
         FROM samples WHERE length(timestamp) > 19 ORDER BY timestamp DESC, id DESC LIMIT 1",
        [],
        |row| {
            Ok(LatestSampleSummary {
                timestamp: row.get(0)?,
                cpu_usage_percent: row.get::<_, Option<f32>>(1)?.unwrap_or(0.0),
                mem_usage_percent: row.get::<_, Option<f32>>(2)?.unwrap_or(0.0),
                mem_available_mb: row.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64,
                net_sent_bps: row.get::<_, Option<i64>>(4)?.unwrap_or(0) as u64,
                net_recv_bps: row.get::<_, Option<i64>>(5)?.unwrap_or(0) as u64,
                disk_read_bps: row.get::<_, Option<i64>>(6)?.unwrap_or(0) as u64,
                disk_write_bps: row.get::<_, Option<i64>>(7)?.unwrap_or(0) as u64,
                gpu_usage_percent: row.get::<_, Option<f32>>(8)?,
                cpu_temp_celsius: row.get::<_, Option<f32>>(9)?,
            })
        },
    )
    .optional()
}


#[derive(Debug, Clone)]
pub struct LatestSampleSummary {
    pub timestamp: String,
    pub cpu_usage_percent: f32,
    pub mem_usage_percent: f32,
    pub mem_available_mb: u64,
    pub net_sent_bps: u64,
    pub net_recv_bps: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub gpu_usage_percent: Option<f32>,
    pub cpu_temp_celsius: Option<f32>,
}


pub fn local_today_bounds_utc() -> (DateTime<Utc>, DateTime<Utc>) {
    let now_local = Local::now();
    let midnight_local = now_local.date_naive().and_hms_opt(0, 0, 0).unwrap();
    let tomorrow_local = (now_local.date_naive() + ChronoDuration::days(1))
        .and_hms_opt(0, 0, 0)
        .unwrap();
    let start=crate::analytics::local_to_utc(midnight_local).expect("local day");
    let end = crate::analytics::local_to_utc(tomorrow_local).expect("local next day");
    (start, end)
}


pub fn local_today_bounds() -> (String, String) {
    let (start, end) = local_today_bounds_utc();
    (start.to_rfc3339(), end.to_rfc3339())
}


pub fn local_this_week_bounds_utc() -> (DateTime<Utc>, DateTime<Utc>) {
    let now_local = Local::now();

    let monday = now_local.date_naive()
        - ChronoDuration::days(now_local.weekday().num_days_from_monday() as i64);
    let midnight_local = monday.and_hms_opt(0, 0, 0).unwrap();
    let start = Local
        .from_local_datetime(&midnight_local)
        .single()
        .unwrap_or(now_local)
        .with_timezone(&Utc);
    let end = Utc::now();
    (start, end)
}


pub fn local_this_week_bounds() -> (String, String) {
    let (start, end) = local_this_week_bounds_utc();
    (start.to_rfc3339(), end.to_rfc3339())
}


fn samples_has_column(conn: &Connection, column: &str) -> bool {
    conn.prepare("PRAGMA table_info(samples)")
        .and_then(|mut stmt| {
            let names: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(names.iter().any(|n| n == column))
        })
        .unwrap_or(false)
}


fn row_sent_bytes(has_bytes_col: bool) -> String {
    if has_bytes_col {


        "CASE WHEN length(timestamp) > 19 THEN COALESCE(net_sent_bytes, net_sent_bps, 0) ELSE COALESCE(net_sent_bytes, COALESCE(net_sent_bps, 0) * 60) END".to_string()
    } else {

        "CASE WHEN length(timestamp) > 19 THEN COALESCE(net_sent_bps, 0) ELSE COALESCE(net_sent_bps, 0) * 60 END".to_string()
    }
}


fn row_recv_bytes(has_bytes_col: bool) -> String {
    if has_bytes_col {
        "CASE WHEN length(timestamp) > 19 THEN COALESCE(net_recv_bytes, net_recv_bps, 0) ELSE COALESCE(net_recv_bytes, COALESCE(net_recv_bps, 0) * 60) END".to_string()
    } else {
        "CASE WHEN length(timestamp) > 19 THEN COALESCE(net_recv_bps, 0) ELSE COALESCE(net_recv_bps, 0) * 60 END".to_string()
    }
}


fn row_estimated(has_bytes_col: bool) -> String {
    if has_bytes_col {
        "CASE WHEN length(timestamp) <= 19 AND net_sent_bytes IS NULL THEN 1 ELSE 0 END".to_string()
    } else {
        "CASE WHEN length(timestamp) <= 19 THEN 1 ELSE 0 END".to_string()
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficEstimate {
    pub sent_bytes: u64,
    pub recv_bytes: u64,
    pub estimated: bool,
}


fn normalize_bound(ts: &str) -> String {
    match parse_sample_timestamp(ts) {
        Some(dt) => format_bound(dt),
        None => ts.to_string(),
    }
}


fn format_bound(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S").to_string()
}


fn bound_exclusive_end(ts: &str) -> String {
    match parse_sample_timestamp(ts) {
        Some(dt) => format_bound(dt + ChronoDuration::seconds(1)),
        None => ts.to_string(),
    }
}


fn parse_sample_timestamp(ts: &str) -> Option<DateTime<Utc>> {
    chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%S")
        .ok()
        .map(|n| Utc.from_utc_datetime(&n))
        .or_else(|| {
            DateTime::parse_from_rfc3339(ts)
                .map(|d| d.with_timezone(&Utc))
                .ok()
        })
}


pub fn sum_network_traffic(
    conn: &Connection,
    start: &str,
    end: &str,
) -> anyhow::Result<(u64, u64)> {
    let t = sum_network_traffic_detail(conn, start, end)?;
    Ok((t.sent_bytes, t.recv_bytes))
}


pub fn sum_network_traffic_detail(
    conn: &Connection,
    start: &str,
    end: &str,
) -> anyhow::Result<TrafficEstimate> {
    let has_bytes = samples_has_column(conn, "net_sent_bytes");
    let raw = sum_traffic_half_open(
        conn,
        &normalize_bound(start),
        &bound_exclusive_end(end),
        has_bytes,
    )?;
    Ok(publish_traffic(raw))
}


struct RawTraffic {
    sent_bytes: i64,
    recv_bytes: i64,
    estimated: bool,
}

fn sum_traffic_half_open(
    conn: &Connection,
    start_incl: &str,
    end_excl: &str,
    has_bytes: bool,
) -> anyhow::Result<RawTraffic> {
    let sql = format!(
        "SELECT COALESCE(SUM({}), 0), COALESCE(SUM({}), 0), COALESCE(SUM({}), 0) \
         FROM samples WHERE timestamp >= ?1 AND timestamp < ?2",
        row_sent_bytes(has_bytes),
        row_recv_bytes(has_bytes),
        row_estimated(has_bytes),
    );
    let (sent_bytes, recv_bytes, estimated): (i64, i64, i64) =
        conn.query_row(&sql, params![start_incl, end_excl], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    Ok(RawTraffic {
        sent_bytes,
        recv_bytes,
        estimated: estimated > 0,
    })
}

fn publish_traffic(raw: RawTraffic) -> TrafficEstimate {
    TrafficEstimate {
        sent_bytes: raw.sent_bytes.max(0) as u64,
        recv_bytes: raw.recv_bytes.max(0) as u64,
        estimated: raw.estimated,
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficDelta {
    pub sent_bytes: i64,
    pub recv_bytes: i64,
    pub estimated: bool,
    pub max_sample_id: i64,
}


pub fn sum_network_traffic_after_id(
    conn: &Connection,
    start: &str,
    end: &str,
    after_id: i64,
) -> anyhow::Result<TrafficDelta> {
    let start = normalize_bound(start);
    let end_excl = bound_exclusive_end(end);
    let has_bytes = samples_has_column(conn, "net_sent_bytes");
    let (sent_bytes, recv_bytes, estimated, max_sample_id): (i64, i64, i64, i64) = conn.query_row(
        &traffic_after_id_sql(has_bytes),
        params![start, end_excl, after_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    Ok(TrafficDelta {
        sent_bytes,
        recv_bytes,
        estimated: estimated > 0,
        max_sample_id,
    })
}


fn traffic_after_id_sql(has_bytes: bool) -> String {
    let sent = row_sent_bytes(has_bytes);
    let recv = row_recv_bytes(has_bytes);
    let est = row_estimated(has_bytes);
    format!(
        "SELECT \
            COALESCE(SUM(CASE WHEN timestamp >= ?1 AND timestamp < ?2 THEN ({sent}) ELSE 0 END), 0), \
            COALESCE(SUM(CASE WHEN timestamp >= ?1 AND timestamp < ?2 THEN ({recv}) ELSE 0 END), 0), \
            COALESCE(SUM(CASE WHEN timestamp >= ?1 AND timestamp < ?2 THEN ({est}) ELSE 0 END), 0), \
            COALESCE(MAX(CASE WHEN timestamp < ?2 THEN id END), ?3) \
         FROM samples WHERE id > ?3"
    )
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficWindowSnapshot {
    pub week_before_today_sent_bytes: i64,
    pub week_before_today_recv_bytes: i64,
    pub week_before_today_estimated: bool,
    pub today_sent_bytes: i64,
    pub today_recv_bytes: i64,
    pub today_estimated: bool,
    pub max_sample_id: i64,
}


pub fn snapshot_week_and_today_traffic(
    conn: &Connection,
    week_start: &str,
    today_start: &str,
    now: &str,
) -> anyhow::Result<TrafficWindowSnapshot> {
    let tx = conn.unchecked_transaction()?;
    let has_bytes = samples_has_column(&tx, "net_sent_bytes");
    let week_norm = normalize_bound(week_start);
    let today_norm = normalize_bound(today_start);
    let now_excl = bound_exclusive_end(now);
    let before = if week_norm < today_norm {
        sum_traffic_half_open(&tx, &week_norm, &today_norm, has_bytes)?
    } else {
        RawTraffic {
            sent_bytes: 0,
            recv_bytes: 0,
            estimated: false,
        }
    };
    let today = sum_traffic_half_open(&tx, &today_norm, &now_excl, has_bytes)?;
    let max_sample_id: i64 = tx.query_row("SELECT COALESCE(MAX(id), 0) FROM samples", [], |row| {
        row.get(0)
    })?;
    tx.commit()?;
    Ok(TrafficWindowSnapshot {
        week_before_today_sent_bytes: before.sent_bytes,
        week_before_today_recv_bytes: before.recv_bytes,
        week_before_today_estimated: before.estimated,
        today_sent_bytes: today.sent_bytes,
        today_recv_bytes: today.recv_bytes,
        today_estimated: today.estimated,
        max_sample_id,
    })
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyTraffic {
    pub date: NaiveDate,
    pub sent_bytes: u64,
    pub recv_bytes: u64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyTrafficDetail {

    pub traffic: DailyTraffic,


    pub estimated: bool,
}

pub struct DailyTrafficCache {
    rows: Vec<DailyTrafficDetail>,
    first_sample: Option<String>,
    last_id: i64,
    reconciled_at: Instant,
}

impl DailyTrafficCache {
    pub fn refresh(
        cache: &mut Option<Self>,
        conn: &Connection,
        since: &str,
    ) -> anyhow::Result<Vec<DailyTrafficDetail>> {
        let tx = conn.unchecked_transaction()?;
        let (first_sample, last_id): (Option<String>, i64) = tx.query_row(
            "SELECT (SELECT MIN(timestamp) FROM samples), +                    (SELECT COALESCE(MAX(id), 0) FROM samples)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        let since = normalize_bound(since);

        if let Some(previous) = cache.as_mut().filter(|previous| {
            previous
                .first_sample
                .as_ref()
                .is_some_and(|first| first >= &since)
                && previous.first_sample == first_sample
                && previous.last_id <= last_id
                && previous.reconciled_at.elapsed() < Duration::from_secs(30 * 60)
        }) {
            if previous.last_id == last_id {
                tx.commit()?;
                return Ok(previous.rows.clone());
            }
            if let Some(rows) = previous.append(&tx)? {
                tx.commit()?;
                previous.last_id = last_id;
                previous.rows = rows;
                return Ok(previous.rows.clone());
            }
        }

        let rows = daily_network_traffic_detail(&tx, &since)?;
        tx.commit()?;
        *cache = Some(Self {
            rows: rows.clone(),
            first_sample,
            last_id,
            reconciled_at: Instant::now(),
        });
        Ok(rows)
    }

    fn append(&self, conn: &Connection) -> rusqlite::Result<Option<Vec<DailyTrafficDetail>>> {
        let has_bytes = samples_has_column(conn, "net_sent_bytes");
        let mut stmt = conn.prepare(&format!(
            "SELECT timestamp, {}, {} FROM samples WHERE id > ?1",
            row_sent_bytes(has_bytes),
            row_recv_bytes(has_bytes),
        ))?;
        let mut rows = self.rows.clone();
        let mut fresh = stmt.query([self.last_id])?;
        while let Some(sample) = fresh.next()? {
            let timestamp: String = sample.get(0)?;
            let sent: i64 = sample.get(1)?;
            let recv: i64 = sample.get(2)?;
            if timestamp.len() <= 19 || sent < 0 || recv < 0 {
                return Ok(None);
            }
            let Some(timestamp) = parse_sample_timestamp(&timestamp) else {
                return Ok(None);
            };
            let date = timestamp.with_timezone(&Local).date_naive();
            match rows.binary_search_by_key(&date, |row| row.traffic.date) {
                Ok(pos) => {
                    let traffic = &mut rows[pos].traffic;
                    traffic.sent_bytes = traffic.sent_bytes.saturating_add(sent as u64);
                    traffic.recv_bytes = traffic.recv_bytes.saturating_add(recv as u64);
                }
                Err(pos) => rows.insert(
                    pos,
                    DailyTrafficDetail {
                        traffic: DailyTraffic {
                            date,
                            sent_bytes: sent as u64,
                            recv_bytes: recv as u64,
                        },
                        estimated: false,
                    },
                ),
            }
        }
        Ok(Some(rows))
    }
}

#[cfg(test)]
mod daily_traffic_cache_tests {
    use super::*;

    #[test]
    fn c2_cached_traffic_matches_history_after_inserts_downsampling_and_retention() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE samples (
                id INTEGER PRIMARY KEY, timestamp TEXT, net_sent_bps INTEGER, net_recv_bps INTEGER,
                net_sent_bytes INTEGER, net_recv_bytes INTEGER
             );
             CREATE INDEX idx_samples_ts ON samples(timestamp);
             INSERT INTO samples VALUES (1, '2026-12-04T12:10:00+00:00', 0, 0, 10, 20),
                                        (2, '2026-12-05T12:10:00+00:00', 0, 0, 30, 40);",
        ).unwrap();
        let since = "2026-12-01T00:00:00";
        let mut cache = None;
        let assert_history = |cache: &mut Option<DailyTrafficCache>| {
            assert_eq!(
                DailyTrafficCache::refresh(cache, &conn, since).unwrap(),
                daily_network_traffic_detail(&conn, since).unwrap()
            );
        };
        assert_history(&mut cache);
        conn.execute_batch(
            "INSERT INTO samples VALUES (3, '2026-12-05T12:10:01+00:00', 0, 0, 50, 60);",
        ).unwrap();
        assert_history(&mut cache);
        conn.execute_batch(
            "DELETE FROM samples WHERE id IN (2, 3);
             INSERT INTO samples VALUES (4, '2026-12-05T12:10:00', 0, 0, 80, 100);",
        ).unwrap();
        assert_history(&mut cache);
        conn.execute_batch("DELETE FROM samples WHERE id = 1;").unwrap();
        assert_history(&mut cache);
    }
}

#[cfg(test)]
mod daily_traffic_aggregate_tests {
    use super::*;

    fn temp_db(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join("find-stutter-traffic-agg-tests");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{tag}-{}-{}.db", std::process::id(), Instant::now().elapsed().as_nanos()));
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        path
    }

    fn memory_logger() -> Logger {
        let config = StorageConfig {
            db_path: ":memory:".to_string(),
            ..Default::default()
        };
        Logger::new(&config).unwrap()
    }

    /// Both paths must agree for every since value, including ones landing inside a local day.
    fn assert_same_as_scan(logger: &Logger) {
        let since_values = [
            "2026-12-01T00:00:00",
            "2026-12-04T00:00:00",
            "2026-12-04T12:00:00",
            "2026-12-04T20:00:00+00:00",
            "2026-12-05T06:30:00",
            "2026-12-05T23:59:59",
            "2026-12-06T00:00:00",
            "2026-12-07T00:00:00",
            "2027-01-01T00:00:00",
        ];
        for since in since_values {
            let scan = daily_network_traffic_detail_scan(&logger.conn, since).unwrap();
            let agg = daily_network_traffic_detail_aggregated(&logger.conn, since)
                .unwrap()
                .unwrap_or_else(|| panic!("汇总未就绪: since={since}"));
            assert_eq!(agg, scan, "汇总与原始扫描不一致: since={since}");
            assert_eq!(daily_network_traffic_detail(&logger.conn, since).unwrap(), scan);
        }
    }

    fn assert_agg_matches_raw(logger: &Logger) {
        let (sent, recv, est, n): (i64, i64, i64, i64) = logger
            .conn
            .query_row(
                "SELECT COALESCE(SUM(sent),0), COALESCE(SUM(recv),0), COALESCE(SUM(est_rows),0), COALESCE(SUM(n),0) FROM traffic_day_agg",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        let has_bytes = samples_has_column(&logger.conn, "net_sent_bytes");
        let raw_sql = format!(
            "SELECT COALESCE(SUM({}),0), COALESCE(SUM({}),0), COALESCE(SUM({}),0), COUNT(*) FROM samples",
            row_sent_bytes(has_bytes),
            row_recv_bytes(has_bytes),
            row_estimated(has_bytes),
        );
        let raw: (i64, i64, i64, i64) = logger
            .conn
            .query_row(&raw_sql, [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)))
            .unwrap();
        assert_eq!((sent, recv, est, n), raw, "汇总总量必须与原始样本一致");
    }

    #[test]
    fn c2_daily_aggregate_matches_raw_scan_after_writes_and_mutations() {
        let mut logger = memory_logger();
        assert!(traffic_day_agg_ready(&logger.conn));
        // Empty database first.
        assert_same_as_scan(&logger);

        // Full-precision RFC3339 rows through the real flush path (35-char UTC timestamps).
        let sample = |ts: &str, sent: u64, recv: u64| Sample {
            timestamp: DateTime::parse_from_rfc3339(ts).unwrap().with_timezone(&Utc),
            net_sent_delta_bytes: sent,
            net_recv_delta_bytes: recv,
            ..Default::default()
        };
        logger.write_sample(sample("2026-12-04T12:10:00+00:00", 10, 20)).unwrap();
        logger.write_sample(sample("2026-12-04T20:00:00+00:00", 30, 40)).unwrap(); // local 12-05 04:00
        logger.flush().unwrap();
        // 19-char minute rows with no byte columns -> estimated, bps*60.
        logger.conn.execute_batch(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES ('2026-12-05T03:10:00', 5, 7),
                                                                               ('2026-12-05T03:11:00', 11, 13);",
        ).unwrap();
        // Minute rows that already carry recorded byte deltas; non-empty bytes with 19 chars are not estimated.
        logger.conn.execute_batch(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps, net_sent_bytes, net_recv_bytes)
             VALUES ('2026-12-06T01:00:00', 999, 999, 7, 8), ('2026-12-06T01:01:00', 999, 999, 0, 0);
             INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps, net_sent_bytes, net_recv_bytes)
             VALUES ('2026-12-06T02:00:00+00:00', 123, 456, 21, 22);",
        ).unwrap();
        assert_agg_matches_raw(&logger);
        assert_same_as_scan(&logger);

        // UPDATE moving a row to another local day and changing its bytes.
        logger.conn.execute_batch(
            "UPDATE samples SET timestamp = '2026-12-07T01:00:00+00:00', net_sent_bytes = 100, net_recv_bytes = 200
             WHERE timestamp = '2026-12-04T12:10:00+00:00';",
        ).unwrap();
        assert_agg_matches_raw(&logger);
        assert_same_as_scan(&logger);

        // UPDATE that only touches unrelated columns must keep totals intact.
        logger.conn.execute_batch("UPDATE samples SET cpu_usage = 42.5;").unwrap();
        assert_agg_matches_raw(&logger);
        assert_same_as_scan(&logger);

        // DELETE one whole day and a partial day.
        logger.conn.execute_batch("DELETE FROM samples WHERE timestamp LIKE '2026-12-06T01:%';").unwrap();
        assert_agg_matches_raw(&logger);
        assert_same_as_scan(&logger);
        logger.conn.execute_batch("DELETE FROM samples WHERE timestamp LIKE '2026-12-05T03:%';").unwrap();
        assert_agg_matches_raw(&logger);
        assert_same_as_scan(&logger);
        logger.conn.execute_batch("DELETE FROM samples;").unwrap();
        assert_agg_matches_raw(&logger);
        assert_same_as_scan(&logger);
        let agg_rows: i64 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM traffic_day_agg", [], |row| row.get(0))
            .unwrap();
        assert_eq!(agg_rows, 0, "删空的日汇总行应自动移除");
    }

    #[test]
    fn c2_daily_aggregate_downsamples_like_real_retention_flow() {
        let mut logger = memory_logger();
        // Two full-precision rows inside one minute become one minute row; totals must stay identical.
        for ts in ["2026-12-04T12:10:10+00:00", "2026-12-04T12:10:55+00:00"] {
            logger
                .write_sample(Sample {
                    timestamp: DateTime::parse_from_rfc3339(ts).unwrap().with_timezone(&Utc),
                    net_sent_delta_bytes: 111,
                    net_recv_delta_bytes: 222,
                    ..Default::default()
                })
                .unwrap();
        }
        logger.flush().unwrap();
        let before = daily_network_traffic_detail(&logger.conn, "2026-12-01T00:00:00").unwrap();
        let tx = logger.conn.unchecked_transaction().unwrap();
        tx.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps, net_sent_bytes, net_recv_bytes)
             SELECT substr(timestamp, 1, 16) || ':00', MAX(net_sent_bps), MAX(net_recv_bps),
                    CAST(SUM(net_sent_bytes) AS INTEGER), CAST(SUM(net_recv_bytes) AS INTEGER)
             FROM samples WHERE length(timestamp) > 19 GROUP BY substr(timestamp, 1, 16)",
            [],
        ).unwrap();
        tx.execute("DELETE FROM samples WHERE length(timestamp) > 19", []).unwrap();
        tx.commit().unwrap();
        assert_agg_matches_raw(&logger);
        assert_same_as_scan(&logger);
        let after = daily_network_traffic_detail(&logger.conn, "2026-12-01T00:00:00").unwrap();
        assert_eq!(after, before, "降采样前后历史流量口径不变");

        // Retention deletes old rows; aggregate rows left empty must disappear from results.
        logger.conn.execute("DELETE FROM samples WHERE timestamp < '2026-12-05T00:00:00'", []).unwrap();
        assert_agg_matches_raw(&logger);
        assert_same_as_scan(&logger);
    }

    #[test]
    fn c2_legacy_database_is_backfilled_once_and_then_maintained_by_triggers() {
        let path = temp_db("legacy");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE samples (id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, net_sent_bps INTEGER, net_recv_bps INTEGER);
                 INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES
                    ('2026-12-04T12:10:00+00:00', 100, 200),
                    ('2026-12-04T12:20:00', 5, 6),
                    ('2026-12-05T12:10:00', 300, 400);",
            ).unwrap();
        }
        let config = StorageConfig {
            db_path: path.to_string_lossy().to_string(),
            ..Default::default()
        };
        let logger = Logger::new(&config).unwrap();
        assert!(traffic_day_agg_ready(&logger.conn));
        assert_agg_matches_raw(&logger);
        assert_same_as_scan(&logger);
        let total: i64 = logger.conn.query_row("SELECT SUM(n) FROM traffic_day_agg", [], |row| row.get(0)).unwrap();
        assert_eq!(total, 3, "旧库历史行必须回填进汇总");
        // Triggers created on the legacy database keep maintaining it for any writer.
        logger
            .conn
            .execute("INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES ('2026-12-06T12:10:00+00:00', 1, 2)", [])
            .unwrap();
        assert_agg_matches_raw(&logger);
        drop(logger);

        // Reopening must not double count.
        let logger = Logger::new(&config).unwrap();
        assert_agg_matches_raw(&logger);
        drop(logger);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn c2_readonly_connection_without_aggregate_falls_back_to_scan() {
        let path = temp_db("readonly");
        let config = StorageConfig {
            db_path: path.to_string_lossy().to_string(),
            ..Default::default()
        };
        let logger = Logger::new(&config).unwrap();
        logger
            .conn
            .execute_batch(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES
                    ('2026-12-04T12:10:00+00:00', 100, 200), ('2026-12-05T12:10:00', 5, 6);",
            )
            .unwrap();
        drop(logger);
        let raw = Connection::open(&path).unwrap();
        raw.execute_batch("DROP TABLE traffic_day_agg; DROP TABLE traffic_day_agg_state;").unwrap();
        drop(raw);

        let readonly = crate::analytics::open_readonly(&path).unwrap();
        assert!(!traffic_day_agg_ready(&readonly));
        let since = "2026-12-01T00:00:00";
        let via_fast = daily_network_traffic_detail(&readonly, since).unwrap();
        let reference = {
            let rw = Connection::open(&path).unwrap();
            daily_network_traffic_detail_scan(&rw, since).unwrap()
        };
        assert_eq!(via_fast, reference, "汇总缺失时必须退回原始扫描且结果一致");
        assert_eq!(via_fast.len(), 2);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }
}

#[cfg(test)]
mod heartbeat_tests {
    use super::*;

    #[test]
    fn c2_sample_and_heartbeat_advance_in_the_same_flush() {
        let config = StorageConfig {
            db_path: ":memory:".to_string(),
            ..Default::default()
        };
        let mut logger = Logger::new(&config).unwrap();
        logger.touch_heartbeat().unwrap();
        let original = logger.latest_heartbeat().unwrap().unwrap();

        logger.write_sample(Sample::default()).unwrap();
        assert_eq!(logger.latest_heartbeat().unwrap().as_deref(), Some(original.as_str()));
        assert!(logger.latest_sample_summary().unwrap().is_none());

        logger.conn.execute_batch(
            "CREATE TEMP TRIGGER fail_heartbeat BEFORE INSERT ON service_heartbeat
             BEGIN SELECT RAISE(ABORT, 'failed heartbeat'); END;",
        ).unwrap();
        assert!(logger.flush().is_err());
        assert!(logger.latest_sample_summary().unwrap().is_none());
        logger.conn.execute_batch("DROP TRIGGER fail_heartbeat").unwrap();

        logger.flush().unwrap();
        assert_ne!(logger.latest_heartbeat().unwrap().as_deref(), Some(original.as_str()));
        assert!(logger.latest_sample_summary().unwrap().is_some());
    }

    #[test]
    fn c28_instance_heartbeat_records_seq_and_schema_version() {
        let config = StorageConfig {
            db_path: ":memory:".to_string(),
            ..Default::default()
        };
        let mut logger = Logger::new(&config).unwrap();
        let uv: i64 = logger
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(uv, SCHEMA_VERSION);

        logger.write_instance_heartbeat("inst-test-1", 1).unwrap();
        let (iid, seq): (String, i64) = logger
            .conn
            .query_row("SELECT instance_id, startup_seq FROM service_heartbeat WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((iid.as_str(), seq), ("inst-test-1", 1));

        logger.write_instance_heartbeat("inst-test-1", 2).unwrap();
        let seq: i64 = logger
            .conn
            .query_row("SELECT startup_seq FROM service_heartbeat WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seq, 2);
        // 常规 touch_heartbeat 不得把已推进的 startup_seq 回退。
        logger.last_heartbeat = None;
        logger.touch_heartbeat().unwrap();
        let seq: i64 = logger
            .conn
            .query_row("SELECT startup_seq FROM service_heartbeat WHERE id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seq, 2);
    }

    #[test]
    fn c28_existing_heartbeat_rows_keep_defaults_and_higher_version_rejected() {
        let dir = std::env::temp_dir().join(format!("fs_hb_mig_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("old.db");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE service_heartbeat (id INTEGER PRIMARY KEY CHECK (id = 1), timestamp TEXT NOT NULL, pid INTEGER NOT NULL);
                 INSERT INTO service_heartbeat VALUES (1, '2026-01-01T00:00:00+00:00', 123);",
            )
            .unwrap();
        }
        let config = StorageConfig {
            db_path: db.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let logger = Logger::new(&config).unwrap();
        let (iid, seq, pid): (String, i64, i64) = logger
            .conn
            .query_row("SELECT instance_id, startup_seq, pid FROM service_heartbeat WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((iid.as_str(), seq, pid), ("", 0, 123));
        drop(logger);

        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        }
        assert!(Logger::new(&config).is_err(), "更高 user_version 必须拒绝打开");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod kernel_pool_persistence_tests {
    use super::*;

    // C2: 内核池与全机句柄必须随采样落库并可回读，Agent 才能分析「当时」的系统资源
    #[test]
    fn c2_kernel_pool_and_handles_roundtrip_through_samples() {
        let config = StorageConfig {
            db_path: ":memory:".to_string(),
            ..Default::default()
        };
        let mut logger = Logger::new(&config).unwrap();

        let sample = Sample {
            kernel_paged_bytes: 1_900_000_000,
            kernel_nonpaged_bytes: 1_300_000_000,
            handle_count: 185_475,
            ..Default::default()
        };
        logger.write_sample(sample).unwrap();
        logger.flush().unwrap();

        let (paged, nonpaged, handles): (i64, i64, i64) = logger
            .conn
            .query_row(
                "SELECT kernel_paged_bytes, kernel_nonpaged_bytes, handle_count \
                 FROM samples ORDER BY id DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(paged, 1_900_000_000);
        assert_eq!(nonpaged, 1_300_000_000);
        assert_eq!(handles, 185_475);
    }
}


#[cfg(test)]
mod event_peaks_persistence_tests {
    use super::*;
    use crate::types::EventPeaks;

    fn peaks() -> EventPeaks {
        EventPeaks {
            max_cpu_percent: 84.0,
            max_mem_percent: 71.0,
            min_mem_available_mb: 900,
            max_commit_bytes: 12_000_000_000,
            max_disk_busy_percent: 96.0,
            max_disk_io_ms: 130.0,
            max_disk_read_bps: 20_000,
            max_disk_write_bps: 300,
            max_page_reads_per_sec: 15_769.0,
            max_dpc_percent: 21.0,
            max_interrupt_percent: 1.0,
            max_context_switches_per_sec: 90_000.0,
            max_net_sent_bps: 400,
            max_net_recv_bps: 60_000,
            max_gpu_usage_percent: Some(4.0),
            sample_count: 12,
        }
    }

    // C2: 卡顿事件窗口峰值必须随事件落库，Agent 直接查库就能拿到「当时最坏」
    #[test]
    fn c2_peaks_roundtrip_through_stutter_events() {
        let config = StorageConfig {
            db_path: ":memory:".to_string(),
            ..Default::default()
        };
        let logger = Logger::new(&config).unwrap();

        let event = StutterEvent {
            peaks: Some(peaks()),
            ..Default::default()
        };
        let id = logger.write_event(&event).unwrap();

        let stored: String = logger
            .conn
            .query_row(
                "SELECT peaks FROM stutter_events WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .unwrap();
        let stored: EventPeaks = serde_json::from_str(&stored).unwrap();
        assert_eq!(stored.max_cpu_percent, 84.0);
        assert_eq!(stored.min_mem_available_mb, 900);
        assert_eq!(stored.max_page_reads_per_sec, 15_769.0);
        assert_eq!(stored.max_commit_bytes, 12_000_000_000);
        assert_eq!(stored.max_gpu_usage_percent, Some(4.0));
        assert_eq!(stored.sample_count, 12);


        let no_peaks = StutterEvent::default();
        let id = logger.write_event(&no_peaks).unwrap();
        let stored: Option<String> = logger
            .conn
            .query_row(
                "SELECT peaks FROM stutter_events WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(stored.is_none());
    }

    // C2: 旧库没有 peaks 列时，Logger::new 必须自动补列，不能要求用户重建 stutter.db
    #[test]
    fn c2_legacy_event_table_gains_peaks_column() {
        let path = std::env::temp_dir().join(format!(
            "find-stutter-peaks-migration-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE stutter_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    causes TEXT NOT NULL,
                    snapshot TEXT NOT NULL
                 );",
            )
            .unwrap();
        }

        let config = StorageConfig {
            db_path: path.to_string_lossy().to_string(),
            ..Default::default()
        };
        let logger = Logger::new(&config).unwrap();
        assert!(events_has_column(&logger.conn, "peaks"));


        let event = StutterEvent {
            peaks: Some(peaks()),
            ..Default::default()
        };
        let id = logger.write_event(&event).unwrap();
        let stored: String = logger
            .conn
            .query_row(
                "SELECT peaks FROM stutter_events WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .unwrap();
        let stored: EventPeaks = serde_json::from_str(&stored).unwrap();
        assert_eq!(stored.max_cpu_percent, 84.0);
        drop(logger);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
}


pub fn daily_network_traffic(conn: &Connection, since: &str) -> anyhow::Result<Vec<DailyTraffic>> {
    Ok(daily_network_traffic_detail(conn, since)?
        .into_iter()
        .map(|d| d.traffic)
        .collect())
}


// C2: 历史流量的逐日汇总。汇总表已就绪时只扫描 since 当天，其余本地日直接读持久汇总；
// 未就绪（旧库还没回填、或连接只读无法建表）时退回逐日扫描原始样本，结果口径不变。
pub fn daily_network_traffic_detail(
    conn: &Connection,
    since: &str,
) -> anyhow::Result<Vec<DailyTrafficDetail>> {
    if traffic_day_agg_ready(conn) {
        match daily_network_traffic_detail_aggregated(conn, since) {
            Ok(Some(rows)) => return Ok(rows),
            Ok(None) => {}
            Err(err) => warn!("每日流量汇总读取失败，退回原始样本扫描：{err}"),
        }
    }
    daily_network_traffic_detail_scan(conn, since)
}

fn daily_network_traffic_detail_aggregated(
    conn: &Connection,
    since: &str,
) -> rusqlite::Result<Option<Vec<DailyTrafficDetail>>> {
    let since_utc = normalize_bound(since);
    let Some(since_day) = parse_sample_timestamp(&since_utc)
        .map(|dt| dt.with_timezone(&Local).date_naive())
    else {
        return Ok(None);
    };
    let has_bytes = samples_has_column(conn, "net_sent_bytes");
    let sent_expr = row_sent_bytes(has_bytes);
    let recv_expr = row_recv_bytes(has_bytes);
    let est_expr = row_estimated(has_bytes);

    let mut by_date: Vec<DailyTrafficDetail> = Vec::new();
    // since 当天从 since 时刻起算，仍按原口径直接扫描当天的原始样本。
    if let Some((day_start, day_end)) = local_day_bounds(since_day) {
        let start = day_start
            .format("%Y-%m-%dT%H:%M:%S")
            .to_string()
            .max(since_utc.clone());
        let end = day_end.format("%Y-%m-%dT%H:%M:%S").to_string();
        if start < end {
            let sql = format!(
                "SELECT COALESCE(SUM({sent}), 0), COALESCE(SUM({recv}), 0), \
                        COALESCE(SUM({est}), 0), COUNT(*) \
                 FROM samples WHERE timestamp >= ?1 AND timestamp < ?2",
                sent = sent_expr,
                recv = recv_expr,
                est = est_expr,
            );
            let (sent, recv, est, rows): (i64, i64, i64, i64) =
                conn.query_row(&sql, params![start, end], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?;
            if rows > 0 {
                by_date.push(DailyTrafficDetail {
                    traffic: DailyTraffic {
                        date: since_day,
                        sent_bytes: sent.max(0) as u64,
                        recv_bytes: recv.max(0) as u64,
                    },
                    estimated: est > 0,
                });
            }
        }
    }

    // 之后每个完整本地日直接读汇总；汇总随样本增删改同步维护，不保留额外内存缓存。
    let next_day = (since_day + ChronoDuration::days(1))
        .format("%Y-%m-%d")
        .to_string();
    let mut stmt = conn.prepare(
        "SELECT day, sent, recv, est_rows FROM traffic_day_agg \
         WHERE day >= ?1 AND n > 0 ORDER BY day",
    )?;
    let mut rows = stmt.query(params![next_day])?;
    while let Some(row) = rows.next()? {
        let day: String = row.get(0)?;
        let sent: i64 = row.get(1)?;
        let recv: i64 = row.get(2)?;
        let est_rows: i64 = row.get(3)?;
        let Ok(date) = NaiveDate::parse_from_str(&day, "%Y-%m-%d") else {
            warn!("每日流量汇总：忽略无法解析的日期 {day:?}");
            continue;
        };
        by_date.push(DailyTrafficDetail {
            traffic: DailyTraffic {
                date,
                sent_bytes: sent.max(0) as u64,
                recv_bytes: recv.max(0) as u64,
            },
            estimated: est_rows > 0,
        });
    }
    Ok(Some(by_date))
}

fn daily_network_traffic_detail_scan(
    conn: &Connection,
    since: &str,
) -> anyhow::Result<Vec<DailyTrafficDetail>> {
    let since_utc = normalize_bound(since);

    let has_bytes = samples_has_column(conn, "net_sent_bytes");
    let sent_expr = row_sent_bytes(has_bytes);
    let recv_expr = row_recv_bytes(has_bytes);
    let est_expr = row_estimated(has_bytes);


    let (lo, hi): (Option<String>, Option<String>) = conn.query_row(
        "SELECT (SELECT MIN(timestamp) FROM samples WHERE timestamp >= ?1), \
                (SELECT MAX(timestamp) FROM samples WHERE timestamp >= ?1)",
        params![since_utc],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let (Some(lo), Some(hi)) = (lo, hi) else {

        return Ok(Vec::new());
    };


    let (Some(from), Some(to)) = (
        parse_sample_timestamp(&lo).map(|dt| dt - ChronoDuration::seconds(1)),
        parse_sample_timestamp(&hi).map(|dt| dt + ChronoDuration::seconds(1)),
    ) else {

        warn!("每日流量聚合：无法解析样本时间范围 {lo:?} ~ {hi:?}，跳过");
        return Ok(Vec::new());
    };


    const MAX_DAYS: i64 = 3_700;
    let mut by_date: Vec<DailyTrafficDetail> = Vec::new();
    let mut day = from.with_timezone(&Local).date_naive();
    let last_day = to.with_timezone(&Local).date_naive();
    let mut guard: i64 = 0;
    while day <= last_day && guard < MAX_DAYS {
        guard += 1;
        let Some((day_start, day_end)) = local_day_bounds(day) else {
            warn!("每日流量聚合：本地日期 {day} 无法换算 UTC 区间，跳过");
            day += ChronoDuration::days(1);
            continue;
        };
        let start = day_start.format("%Y-%m-%dT%H:%M:%S").to_string();
        let end = day_end.format("%Y-%m-%dT%H:%M:%S").to_string();

        let start = start.max(since_utc.clone());
        if start < end {
            let sql = format!(
                "SELECT COALESCE(SUM({sent}), 0), COALESCE(SUM({recv}), 0), \
                        COALESCE(SUM({est}), 0), COUNT(*) \
                 FROM samples WHERE timestamp >= ?1 AND timestamp < ?2",
                sent = sent_expr,
                recv = recv_expr,
                est = est_expr,
            );
            let (sent, recv, est, rows): (i64, i64, i64, i64) =
                conn.query_row(&sql, params![start, end], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })?;


            if rows > 0 {
                by_date.push(DailyTrafficDetail {
                    traffic: DailyTraffic {
                        date: day,
                        sent_bytes: sent.max(0) as u64,
                        recv_bytes: recv.max(0) as u64,
                    },
                    estimated: est > 0,
                });
            }
        }
        day += ChronoDuration::days(1);
    }
    if day <= last_day {
        warn!(
            "每日流量聚合：样本跨度超过 {max} 天（{day} 仍早于 {last_day}），结果被截断",
            max = MAX_DAYS
        );
    }

    Ok(by_date)
}


fn local_day_start_utc(day: NaiveDate) -> Option<DateTime<Utc>> {
    let midnight = day.and_hms_opt(0, 0, 0)?;
    if let Some(dt) = Local.from_local_datetime(&midnight).earliest() {
        return Some(dt.with_timezone(&Utc));
    }
    let noon = day.and_hms_opt(12, 0, 0)?;
    let noon_utc = Local
        .from_local_datetime(&noon)
        .earliest()?
        .with_timezone(&Utc);
    Some(noon_utc - ChronoDuration::hours(12))
}


fn local_day_bounds(day: NaiveDate) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let start = local_day_start_utc(day)?;
    let mut end = local_day_start_utc(day + ChronoDuration::days(1))?;
    if end <= start {

        end = start + ChronoDuration::hours(1);
    }
    Some((start, end))
}


#[cfg(test)]
mod since_boot_persistence_tests {
    use super::*;

    // C2: 新库写入带开机后秒数的事件必须原样回读；未记录的写 NULL，不能伪造 0
    #[test]
    fn c2_since_boot_secs_roundtrip_and_null_when_absent() {
        let config = StorageConfig {
            db_path: ":memory:".to_string(),
            ..Default::default()
        };
        let logger = Logger::new(&config).unwrap();
        let with_boot = StutterEvent {
            since_boot_secs: Some(58),
            ..Default::default()
        };
        let id = logger.write_event(&with_boot).unwrap();
        let stored: Option<i64> = logger
            .conn
            .query_row(
                "SELECT since_boot_secs FROM stutter_events WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, Some(58));
        // 受保护数据库使用回滚日志模式（DELETE），普通用户只读连接无需写 -shm 即可读取。
        let mode: String = logger
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert!(matches!(mode.to_ascii_lowercase().as_str(), "delete" | "memory"));

        let no_boot = StutterEvent::default();
        let id = logger.write_event(&no_boot).unwrap();
        let stored: Option<i64> = logger
            .conn
            .query_row(
                "SELECT since_boot_secs FROM stutter_events WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, None);
    }

    // C2: 今日区间是 [本地 00:00, 本地次日 00:00)，必须包含当前时刻及恰好落在 now 的记录
    #[test]
    fn c2_local_today_bounds_include_now_and_end_at_next_midnight() {
        let now = Utc::now();
        let (start, end) = local_today_bounds_utc();
        assert!(start <= now && now < end);
        let end_local = end.with_timezone(&Local);
        assert_eq!(
            end_local.time(),
            chrono::NaiveTime::from_hms_opt(0, 0, 0).unwrap()
        );
        assert_eq!(
            end_local.date_naive(),
            Local::now().date_naive() + ChronoDuration::days(1)
        );
    }

    // C2: 旧库没有 since_boot_secs 列时 Logger::new 自动补列，旧事件为 NULL，新写入可回读
    #[test]
    fn c2_legacy_event_table_gains_since_boot_secs_column() {
        let path = std::env::temp_dir().join(format!(
            "find-stutter-since-boot-migration-{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE stutter_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    causes TEXT NOT NULL,
                    snapshot TEXT NOT NULL
                 );
                 INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot)
                 VALUES ('2026-12-14T02:00:00+00:00', 1200, 'major', '[]', '{}');",
            )
            .unwrap();
        }
        let config = StorageConfig {
            db_path: path.to_string_lossy().to_string(),
            ..Default::default()
        };
        let logger = Logger::new(&config).unwrap();
        assert!(events_has_column(&logger.conn, "since_boot_secs"));
        let legacy: Option<i64> = logger
            .conn
            .query_row("SELECT since_boot_secs FROM stutter_events WHERE id = 1", [], |row| row.get(0))
            .unwrap();
        assert_eq!(legacy, None);

        let event = StutterEvent {
            since_boot_secs: Some(87),
            ..Default::default()
        };
        let id = logger.write_event(&event).unwrap();
        let stored: Option<i64> = logger
            .conn
            .query_row(
                "SELECT since_boot_secs FROM stutter_events WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored, Some(87));
        drop(logger);
        let _ = std::fs::remove_file(&path);
    }
}
