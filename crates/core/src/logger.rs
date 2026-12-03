use crate::types::{
    ProcessModule, RootCauseReport, Sample, StackSample, StorageConfig, StutterEvent,
    WindowsEventRecord,
};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, Local, NaiveDate, TimeZone, Utc};
use log::warn;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};


pub struct Logger {
    conn: Connection,
    buffer: Vec<Sample>,
    config: StorageConfig,
    last_flush: Instant,
    /// 心跳节流锚点（SystemTime 毫秒）：调用方每 tick 调 touch_heartbeat，
    /// 实际落库节流到 MIN_HEARTBEAT_INTERVAL_MS，降低单行表 WAL 写放大；
    /// GUI Stale 阈值默认 5s，2s 节拍留有 2.5 倍裕度。
    heartbeat_last_ms: AtomicU64,
    /// 进程级网络流量缓冲：`(unix 秒, 速率与累计)`，随 flush 批量落库。
    net_buffer: Vec<(i64, ProcessNetRow)>,
    daily_process_net: HashMap<(NaiveDate, String), (u64, u64)>,
}

/// 进程网络明细保留时长（秒）：UI 只读最近几秒算速率、最近一分钟取累计，
/// 保留 180s 有充足裕度，同时把表规模压在「活跃进程数 × 180」以内。
pub const PROCESS_NET_RETENTION_SECS: i64 = 180;

/// 进程网络行（写库用）。速率已归一化为 B/s，与采样间隔/降频无关。
///
/// 字段顺序是跨任务契约的一部分，不得调换（见
/// `.workbuddy/parallel/SPEC-process-net-instance.md`）：
/// - `session_id`：ETW 会话代号，服务每次启动/会话重建递增，进程内单调；0 = 未知（旧库行）。
/// - `pid_start`：进程启动时间（Unix 秒），与 `pid` 共同标识进程实例；0 = 取不到。
///
/// 判定进程是否换代由**读取侧**比较这两个字段，本层只负责原样存储，不做任何筛选。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessNetRow {
    pub pid: u32,
    pub session_id: u64,
    pub pid_start: u64,
    pub sent_bps: u64,
    pub recv_bps: u64,
    pub sent_total: u64,
    pub recv_total: u64,
}

/// 一个本地日期内同名进程的网络字节总量。空名称表示无法确认进程名。
#[derive(Debug, PartialEq, Eq)]
pub struct DailyProcessTraffic {
    pub name: String,
    pub sent: u64,
    pub recv: u64,
}

/// 读取一个本地日期的进程流量。旧版数据库没有汇总表时返回空结果。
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
            sent: row.get::<_, i64>(1)?.max(0) as u64,
            recv: row.get::<_, i64>(2)?.max(0) as u64,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// 心跳最小落库间隔
const MIN_HEARTBEAT_INTERVAL_MS: u64 = 2000;

/// 探测 `stutter_events` 是否含某列（旧库兼容）。
///
/// `build_induced` 为 2026-10-16 新增列：旧库缺列时不能直接引用，否则 SQL 报错，
/// 故计数查询前先用本函数判断，缺失即退化为「不排除任何事件」。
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

/// F-RC15 共享落库：幂等确保 root_cause_reports 表存在（兼容旧库首次写结论）。
/// 由 logger（服务侧）与 analytics（GUI 侧窄写权连接）共同调用，避免 SQL 重复定义。
pub fn ensure_root_cause_report_table(conn: &Connection) -> anyhow::Result<()> {
    conn.execute_batch("CREATE TABLE IF NOT EXISTS root_cause_reports (event_id INTEGER PRIMARY KEY REFERENCES stutter_events(id) ON DELETE CASCADE, algorithm_version TEXT NOT NULL, primary_cause TEXT NOT NULL, confidence REAL NOT NULL, cause_chain TEXT NOT NULL, software_root_cause TEXT NOT NULL, baseline_delta TEXT NOT NULL, computed_at TEXT NOT NULL)")?;
    Ok(())
}

/// F-RC15 共享落库：UPSERT 一条分析结论。按 event_id 幂等（一事件一条），algorithm_version
/// 记录算法版本——重算后覆盖旧结论，读回可对比新旧（PRD §5.1/R12）。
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

impl Logger {
    pub fn new(config: &StorageConfig) -> anyhow::Result<Self> {
        let conn = Connection::open(&config.db_path)?;
        // 开启 WAL：采集线程每秒写入，GUI / 导出命令并发读取时互不阻塞
        // （P3 服务化采集 + GUI 只读模式的基础）
        let _ = conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;",
        );
        conn.execute_batch(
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
                context_switches_per_sec INTEGER
            );
            CREATE TABLE IF NOT EXISTS stutter_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                severity TEXT NOT NULL,
                causes TEXT NOT NULL,
                snapshot TEXT NOT NULL
            );
            -- P3：服务心跳表。Service 每次 tick 更新 timestamp，
            -- GUI 用此探活：超过 N 秒未更新即视为服务停止。
            -- 单行表，PRIMARY KEY 固定为 1，UPSERT 语义。
            CREATE TABLE IF NOT EXISTS service_heartbeat (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                timestamp TEXT NOT NULL,
                pid INTEGER NOT NULL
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
            -- 采集器状态（单行）：enabled=0 表示 ETW 不可用（无权限/被占用），
            -- UI 据此把网络列显示为「—」而不是 0——不能把「采不到」伪装成「没流量」。
            CREATE TABLE IF NOT EXISTS net_tracer_status (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                enabled INTEGER NOT NULL,
                updated_at TEXT NOT NULL,
                session_id INTEGER NOT NULL DEFAULT 0
            );",
        )?;

        // 进程内计数会在服务重启时归零，当前会话号必须落库。
        let _ = conn.execute_batch(
            "ALTER TABLE net_tracer_status ADD COLUMN session_id INTEGER NOT NULL DEFAULT 0;",
        );

        // 迁移：给历史库里的 stutter_events 补 culprits 列（旧库无此列）。
        // SQLite 不支持 `ADD COLUMN IF NOT EXISTS`，这里忽略「列已存在」错误。
        let _ = conn.execute_batch(
            "ALTER TABLE stutter_events ADD COLUMN culprits TEXT NOT NULL DEFAULT '[]';",
        );

        // 迁移（F-RC1）：结构化根因落库列。每条 ALTER 独立执行并忽略错误
        // （SQLite 不支持 `ADD COLUMN IF NOT EXISTS`，逐条吞错避免前一条报错
        // 中止后续迁移）。列存在性由 reader 在读取时探测，缺失即回退默认值。
        // - cause_kinds：结构化根因枚举数组（JSON）
        // - primary_cause：主因枚举（JSON，可空）
        // - cause_first_touch：各 cause 首触时刻偏移（JSON 对象，key 为枚举字符串）
        // - onset_ts：事件 onset 时刻（Unix 毫秒，可空）
        let _ = conn.execute_batch(
            "ALTER TABLE stutter_events ADD COLUMN cause_kinds TEXT NOT NULL DEFAULT '[]';",
        );
        let _ = conn.execute_batch("ALTER TABLE stutter_events ADD COLUMN primary_cause TEXT;");
        let _ = conn
            .execute_batch("ALTER TABLE stutter_events ADD COLUMN cause_first_touch TEXT NOT NULL DEFAULT '{}';");
        let _ = conn.execute_batch("ALTER TABLE stutter_events ADD COLUMN onset_ts INTEGER;");
        // 迁移（2026-10-16）：构建自伤标记列（0/1）。命中时该事件不计入 KPI。
        let _ = conn.execute_batch(
            "ALTER TABLE stutter_events ADD COLUMN build_induced INTEGER NOT NULL DEFAULT 0;",
        );

        // 迁移：给历史库里的 samples 补 commit_bytes / commit_limit / page_reads_per_sec 列（旧库无此列）。
        // 每条 ALTER 独立执行并忽略错误——SQLite 不支持 `ADD COLUMN IF NOT EXISTS`，
        // 若某列已存在则该条 ALTER 报错；若合并成一条 execute_batch，前一条报错会
        // 中止后续所有 ALTER，导致新列漏加。故逐条执行、各自吞错。
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN commit_bytes INTEGER;");
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN commit_limit INTEGER;");
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN page_reads_per_sec REAL;");

        // 迁移（F-RC2）：系统级信号落库列。逐条执行并忽略「列已存在」错误，
        // 与上方 samples 迁移、F-RC1 stutter_events 迁移同一套路。旧库缺这些列时
        // 补上，供 F-RC6 直接从 samples 表查询 disk_busy_percent / dpc_percent 等
        // （PRD §3.2：`ALTER TABLE samples ADD COLUMN ...`）。
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN disk_busy_percent REAL;");
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN disk_avg_io_ms REAL;");
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN dpc_percent REAL;");
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN interrupt_percent REAL;");
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN context_switches_per_sec INTEGER;");

        // 迁移（2026-12-02）：降采样分钟行的「该分钟字节总量」列。
        // 旧降采样行只有 MAX(net_*_bps) 峰值，没有字节总量，故这两列对旧行恒为
        // NULL——读取侧据此把该分钟标记为「估算值」，不静默当成精确值。
        // 旧库补列后读路径不受影响（缺失即 NULL），新库在建表语句里已含该列。
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN net_sent_bytes INTEGER;");
        let _ = conn.execute_batch("ALTER TABLE samples ADD COLUMN net_recv_bytes INTEGER;");

        // 迁移（2026-12-02）：process_net 补进程实例标识两列。
        // SQLite 不支持 `ADD COLUMN IF NOT EXISTS`，故逐条执行、各自吞错——
        // 合并成一条 execute_batch 会让「列已存在」的前一条错误中止后续 ALTER。
        // DEFAULT 0 让旧库既有行自动归入「会话 0 / 未知实例」，读取侧据此判为不可信
        // （不参与实时速率计算），而不是把旧数据误当本轮数据。
        let _ = conn.execute_batch(
            "ALTER TABLE process_net ADD COLUMN session_id INTEGER NOT NULL DEFAULT 0;",
        );
        let _ = conn.execute_batch(
            "ALTER TABLE process_net ADD COLUMN pid_start INTEGER NOT NULL DEFAULT 0;",
        );

        // M6：时间戳索引真正落地（PRD §3.3）。
        // 分析页严格只读 stutter.db，无法在只读连接上 CREATE INDEX，故索引必须在
        // service 端（本建表逻辑）创建——service 有写权限，重启/重装即生效。
        // 表必须已存在，索引用 IF NOT EXISTS 保证幂等（重复执行不报错）。
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(timestamp); \
             CREATE INDEX IF NOT EXISTS idx_events_ts ON stutter_events(timestamp);",
        )?;

        Ok(Self {
            conn,
            buffer: Vec::new(),
            config: config.clone(),
            last_flush: Instant::now(),
            heartbeat_last_ms: AtomicU64::new(0),
            net_buffer: Vec::new(),
            daily_process_net: HashMap::new(),
        })
    }

    pub fn write_sample(&mut self, sample: &Sample) -> anyhow::Result<()> {
        self.buffer.push(sample.clone());
        if self.buffer.len() >= 10 || self.last_flush.elapsed() >= Duration::from_secs(5) {
            self.flush()?;
        }
        Ok(())
    }

    /// 进程级网络流量写入（缓冲，随下一次 flush 批量落库）。
    ///
    /// `ts` 为 Unix 秒；`rows` 为本窗口速率（B/s）与累计值，调用方负责只传存活 pid。
    ///
    /// `session_id` / `pid_start` 由采集侧（服务）填好，本层**原样落库**：
    /// 是否属于当前进程实例、是否参与速率计算，全部由读取侧判定，logger 不做筛选。
    pub fn write_process_net(&mut self, ts: i64, rows: &[ProcessNetRow]) {
        for r in rows {
            self.net_buffer.push((ts, *r));
        }
    }

    /// 将采样窗口的原始增量加入本地日期汇总，随样本一起提交。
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

    /// 记录采集器可用状态（每次服务启动写一次，供 GUI 区分「没流量」与「采不到」）。
    pub fn write_net_tracer_status(&self, enabled: bool) -> anyhow::Result<()> {
        self.write_net_tracer_status_with_session(enabled, None)
    }

    /// 记录采集状态及当前会话号；`None` 时保留已有会话号，兼容状态翻转调用。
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

    /// 服务启动时分配会话号：必须大于状态表中的历史值，避免重启后重复使用 1。
    pub fn next_net_session_id(&self) -> u64 {
        let previous: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(session_id), 0) FROM net_tracer_status", [], |r| r.get(0),
        ).unwrap_or(0);
        crate::net_tracer::NetSession::start_after(previous.max(0) as u64).id
    }

    pub fn flush(&mut self) -> anyhow::Result<()> {
        if self.buffer.is_empty() && self.net_buffer.is_empty() && self.daily_process_net.is_empty() {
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
                    context_switches_per_sec
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30)",
            )?;
            for s in &self.buffer {
                let core_str: String = s
                    .cpu_per_core
                    .iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(",");
                stmt.execute(params![
                    s.timestamp.to_rfc3339(),
                    s.cpu_usage,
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
                    s.net_sent_total as i64,
                    s.net_recv_total as i64,
                    s.net_sent_bytes as i64,
                    s.net_recv_bytes as i64,
                    s.gpu_usage,
                    s.cpu_temp,
                    s.gpu_temp,
                    s.process_count as i64,
                    s.thread_count as i64,
                    s.commit_bytes as i64,
                    s.commit_limit as i64,
                    s.page_reads_per_sec,
                    s.disk_busy_percent,
                    s.disk_avg_io_ms,
                    s.dpc_percent,
                    s.interrupt_percent,
                    s.context_switches_per_sec as i64,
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
                    d.pid_start as i64,
                    d.sent_bps as i64,
                    d.recv_bps as i64,
                    d.sent_total as i64,
                    d.recv_total as i64,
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
        // 过期行**无条件**清：明细只服务最近几秒的速率计算与最近一分钟的累计读数。
        // 不能跟「本批有 net 行」绑在一起——采集关闭（ETW 不可用）后 net_buffer 恒空，
        // 旧行就会永远留在库里，GUI 读到的 max(ts) 也永远是那个过期时刻。
        let cutoff = Utc::now().timestamp() - PROCESS_NET_RETENTION_SECS;
        tx.execute("DELETE FROM process_net WHERE ts < ?1", params![cutoff])?;
        tx.commit()?;
        self.buffer.clear();
        self.net_buffer.clear();
        self.daily_process_net.clear();
        self.last_flush = Instant::now();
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
        self.conn.execute(
            "INSERT INTO stutter_events (timestamp, duration_ms, severity, causes, snapshot, culprits, cause_kinds, primary_cause, cause_first_touch, onset_ts, build_induced)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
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
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// F-RC14-b/c/d：一次性落库事件的软件根因数据（已加载模块 / 事件日志 / 调用栈热点）。
    /// 三张子表均有 FK ON DELETE CASCADE，随 stutter_events 清理级联删除，不会留孤儿行。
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

    /// F-RC14-d 后台线程专用：把 ETW 调用栈热点写入 stack_samples（独立开连接，
    /// 供服务端后台 ETW 采样线程在卡顿事件落库后异步补写，绝不阻塞采集热路径）。
    pub fn write_stack_samples(db_path: &str, event_id: i64, samples: &[StackSample]) -> anyhow::Result<()> {
        let conn = rusqlite::Connection::open(db_path)?;
        // 与主 logger 连接并发写时避免立刻 SQLITE_BUSY（后台线程补写）
        conn.busy_timeout(Duration::from_millis(3000))?;
        conn.execute_batch("PRAGMA foreign_keys=ON")?;
        {
            let mut stmt = conn.prepare("INSERT INTO stack_samples (event_id, pid, process_name, module, rva, sample_count) VALUES (?1, ?2, ?3, ?4, ?5, ?6)")?;
            for s in samples {
                stmt.execute(params![event_id, s.pid as i64, s.process_name, s.module, s.rva as i64, s.sample_count as i64])?;
            }
        }
        Ok(())
    }

    /// F-RC15：UPSERT 分析结论（GUI 侧窄写权连接调用；按 event_id 幂等，
    /// algorithm_version 变更后覆盖旧结论，供新旧对比 / 回溯审计）。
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
             FROM samples WHERE timestamp BETWEEN ?1 AND ?2 ORDER BY timestamp",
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

    pub fn cleanup(&self) -> anyhow::Result<()> {
        // 冷数据降采样先于过期删除：把 [hot, retention) 区间的原始 1Hz 行
        // 聚合成每分钟一行（分批限速），再删除超过 retention 的全部旧行。
        if self.config.hot_retention_days > 0 {
            if let Err(e) = self.downsample_cold_samples(self.config.hot_retention_days as i64) {
                warn!("冷数据降采样失败（本轮跳过，不影响过期清理）: {}", e);
            }
        } // 返回的本批插入数无需消费
        self.cleanup_inner(
            self.config.retention_days as i64,
            self.config.event_retention_days as i64,
        )
    }

    /// 冷数据降采样：把超过 hot_days 天的原始 1Hz 样本聚合为每分钟一行。
    ///
    /// 聚合口径：水位类列取 AVG；速率 / 风暴 / 尖峰类列取 MAX（保留卡顿证据）；
    /// cpu_per_core 置 NULL（当前无任何读取方消费该列）。整数列一律 CAST 回
    /// INTEGER，保持列亲和性（读取方按 Option<i64> 取值，混入 REAL 会解析失败）。
    ///
    /// 网络流量是**双口径**落库：`net_sent_bps` / `net_recv_bps` 取 MAX 保留
    /// 「该分钟内峰值那一秒」的证据（速率展示用），`net_sent_bytes` /
    /// `net_recv_bytes` 取 SUM 记录该分钟的**字节总量**（流量统计用）。
    /// 只留峰值会让累计流量无法还原（一分钟内两笔各 100 B 只剩 100 B），
    /// 靠峰值 ×60 反推又会把突发时段高估成「整分钟都跑峰值速率」。
    ///
    /// 幂等性：原始行的 timestamp 恒为 to_rfc3339()（带小数秒/时区后缀，长度 > 19），
    /// 降采样行是分钟对齐的 YYYY-MM-DDTHH:MM:SS（长度恰 19）；谓词
    /// length(timestamp) > 19 保证已聚合行不会被重复选中。
    ///
    /// 分批限速：单次最多聚合 6 小时的数据——首次部署时存量可达数百万行，
    /// 一次吃完会长时间阻塞采集线程（心跳停摆 → GUI 误报 Stale）；
    /// 分批后每小时清理任务各消化一批，几天内自然收敛到稳态。
    fn downsample_cold_samples(&self, hot_days: i64) -> anyhow::Result<usize> {
        let cutoff = (Utc::now() - ChronoDuration::days(hot_days)).to_rfc3339();

        // 本批起点 = 最老的原始冷行；无待处理行则直接返回
        let oldest: Option<String> = self.conn.query_row(
            "SELECT MIN(timestamp) FROM samples WHERE timestamp < ?1 AND length(timestamp) > 19",
            params![cutoff],
            |row| row.get(0),
        )?;
        let Some(oldest) = oldest else {
            return Ok(0);
        };
        // 批终点 = 起点 + 6h，但不越过热边界（新于 cutoff 的行不动）
        let oldest_dt = DateTime::parse_from_rfc3339(&oldest)?.with_timezone(&Utc);
        let batch_end = (oldest_dt + ChronoDuration::seconds(6 * 3600))
            .min(Utc::now() - ChronoDuration::days(hot_days))
            .to_rfc3339();

        let tx = self.conn.unchecked_transaction()?;
        // 聚合插入：每分钟一行（分钟键 = substr(timestamp,1,16)，RFC3339 前缀稳定对齐）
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
                context_switches_per_sec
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
                MAX(interrupt_percent), CAST(MAX(context_switches_per_sec) AS INTEGER)
            FROM samples
            WHERE timestamp >= ?1 AND timestamp < ?2 AND length(timestamp) > 19
            GROUP BY substr(timestamp, 1, 16)",
            params![oldest, batch_end],
        )?;
        // 删除本批已聚合的原始行（同一事务，原子切换）
        tx.execute(
            "DELETE FROM samples WHERE timestamp >= ?1 AND timestamp < ?2 AND length(timestamp) > 19",
            params![oldest, batch_end],
        )?;
        tx.commit()?;
        Ok(inserted)
    }

    /// 循环执行分批降采样直至无待处理冷行（maintenance 命令用），
    /// 返回累计聚合出的分钟行数。每批 6h、事务独立，可被服务并发写入打断后重试。
    pub fn downsample_cold_samples_all(&self, hot_days: i64) -> anyhow::Result<u64> {
        let mut total: u64 = 0;
        // 防御性上限：30 天存量 × 1440 分钟/天 ≈ 4.3 万分钟行，批数远小于此
        for _ in 0..50_000 {
            let n = self.downsample_cold_samples(hot_days)?;
            if n == 0 {
                break;
            }
            total += n as u64;
        }
        Ok(total)
    }

    /// 收缩数据库文件：重写整库回收空闲页（DELETE 不缩文件，见 downsample 注释）。
    /// WAL 模式下需要独占——服务并发写库时会报 busy，调用方应先停服或稍后重试。
    pub fn vacuum(&self) -> anyhow::Result<()> {
        self.conn.execute_batch("VACUUM")?;
        Ok(())
    }

    /// 按指定保留天数清理过期数据（测试/运维用：samples 与事件同一天数）。
    pub fn cleanup_with_retention(&self, retention_days: i64) -> anyhow::Result<()> {
        self.cleanup_inner(retention_days, retention_days)
    }

    /// PRD §3.4.6：samples 按 30 天、stutter_events 按 7 天（不同周期、同机制）清理。
    /// 删除 stutter_events 时，process_modules / windows_events / stack_samples /
    /// root_cause_reports 四张子表由 FK ON DELETE CASCADE 级联删除。
    fn cleanup_inner(&self, sample_days: i64, event_days: i64) -> anyhow::Result<()> {
        let samples_cutoff = Utc::now() - ChronoDuration::days(sample_days);
        let events_cutoff = Utc::now() - ChronoDuration::days(event_days);
        // 与整机流量使用同一保留期。汇总只能按整天过期，保留截止日的部分数据。
        self.conn.execute(
            "DELETE FROM daily_process_net WHERE day < ?1",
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
        // 按用户本地时区的「今日」[当地 00:00, 当前时刻] 统计：
        // 库里 timestamp 统一存 UTC（`+00:00`），故把本地零点换算成 UTC 后再用
        // BETWEEN 比较——不能用本地日期前缀去 LIKE（会与 UTC 串前缀对不上）。
        let (start, end) = local_today_bounds();
        // 构建自伤事件不计入「今日卡顿 N 次」（2026-10-16 治理）：仍落库可查，
        // 但不构成真实卡顿 KPI。旧库无该列时自动退化为不排除。
        let sql = if events_has_column(&self.conn, "build_induced") {
            "SELECT COUNT(*) FROM stutter_events \
             WHERE timestamp BETWEEN ?1 AND ?2 AND build_induced = 0"
        } else {
            "SELECT COUNT(*) FROM stutter_events WHERE timestamp BETWEEN ?1 AND ?2"
        };
        let count: u32 = self
            .conn
            .query_row(sql, params![start, end], |row| row.get(0))?;
        Ok(count)
    }

    // --- P3: 服务写心跳、GUI 读心跳 + 最近 sample ---

    /// 服务调用：每 tick 调一次心跳（UPSERT 到 id=1 的单行）。
    /// 实际落库节流到 [`MIN_HEARTBEAT_INTERVAL_MS`]（2s）：单行表高频 UPSERT 只产生
    /// WAL 写放大，不增加信息量；GUI Stale 阈值默认 5s，节拍留有 2.5 倍裕度。
    /// GUI 用 [`Self::latest_heartbeat`] 探活：返回 None 即数据库从未被服务写入过。
    pub fn touch_heartbeat(&self) -> anyhow::Result<()> {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let last = self.heartbeat_last_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) < MIN_HEARTBEAT_INTERVAL_MS {
            return Ok(()); // 节流窗口内跳过落库
        }
        // CAS 占位：并发调用时只放行一个写者（当前服务循环单线程，防御性保留）
        if self
            .heartbeat_last_ms
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return Ok(());
        }
        self.conn.execute(
            "INSERT INTO service_heartbeat (id, timestamp, pid) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET timestamp = excluded.timestamp, pid = excluded.pid",
            params![Utc::now().to_rfc3339(), std::process::id() as i64],
        )?;
        Ok(())
    }

    /// 读最新心跳时间戳（RFC3339）。从未被服务写入过返回 None。
    /// GUI 用此判断服务是否仍在运行。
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

    /// 读取最新原始采样的时间戳（RFC3339）。
    pub fn latest_sample_timestamp(&self) -> anyhow::Result<Option<String>> {
        Ok(self.conn.query_row(
            "SELECT timestamp FROM samples WHERE length(timestamp) > 19 \
             ORDER BY timestamp DESC, id DESC LIMIT 1",
            [],
            |row| row.get(0),
        ).optional()?)
    }

    /// 读取最新原始采样的实时指标。
    pub fn latest_sample_summary(&self) -> anyhow::Result<Option<LatestSampleSummary>> {
        Ok(read_latest_sample_summary(&self.conn)?)
    }
}

/// 按 UTC 采样时间读取最新原始帧。降采样分钟行会分配新 ID，且时间戳的长度为 19。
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
                cpu_usage: row.get::<_, Option<f32>>(1)?.unwrap_or(0.0),
                mem_usage_percent: row.get::<_, Option<f32>>(2)?.unwrap_or(0.0),
                mem_available_mb: row.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64,
                net_sent_bps: row.get::<_, Option<i64>>(4)?.unwrap_or(0) as u64,
                net_recv_bps: row.get::<_, Option<i64>>(5)?.unwrap_or(0) as u64,
                disk_read_bps: row.get::<_, Option<i64>>(6)?.unwrap_or(0) as u64,
                disk_write_bps: row.get::<_, Option<i64>>(7)?.unwrap_or(0) as u64,
                gpu_usage: row.get::<_, Option<f32>>(8)?,
                cpu_temp: row.get::<_, Option<f32>>(9)?,
            })
        },
    )
    .optional()
}


/// P3：GUI 只读模式读到的最新一条 sample 的精简视图。
/// 完整 `Sample` 含 `cpu_per_core` 数组（序列化到 TEXT）反序列化成本高，
/// GUI 只需显示几个关键指标，用专用结构体省一次 JSON roundtrip。
#[derive(Debug, Clone)]
pub struct LatestSampleSummary {
    pub timestamp: String, // RFC3339
    pub cpu_usage: f32,
    /// 内存使用率（0.0 ~ 100.0）
    pub mem_usage_percent: f32,
    pub mem_available_mb: u64,
    pub net_sent_bps: u64,
    pub net_recv_bps: u64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub gpu_usage: Option<f32>,
    pub cpu_temp: Option<f32>,
}

/// 本地时区「今日」的边界，返回 `(当地 00:00 对应的 UTC 时刻, 当前 UTC 时刻)`。
///
/// 这是「今日」口径的**单一来源**：悬浮窗 `event_count_today` 与分析页
/// `load_kpi_today` / `TimeRange::Today` 都应调用它，保证「今日卡顿 N 次」一致。
/// 库里 `timestamp` 统一存 UTC（`+00:00`），故这里把本地零点换算成 UTC 后返回
/// `DateTime<Utc>`，调用方按需格式化为 RFC3339 即可用 `BETWEEN` 比较，避免直接拿
/// 本地日期前缀去 `LIKE`（会与 `+00:00` 的 UTC 串前缀不匹配，导致跨时区错位）。
pub fn local_today_bounds_utc() -> (DateTime<Utc>, DateTime<Utc>) {
    let now_local = Local::now();
    let midnight_local = now_local.date_naive().and_hms_opt(0, 0, 0).unwrap();
    let start = Local
        .from_local_datetime(&midnight_local)
        .single()
        .unwrap_or(now_local)
        .with_timezone(&Utc);
    let end = Utc::now();
    (start, end)
}

/// 本地时区「今日」的 UTC RFC3339 边界：`(当地 00:00 对应的 UTC 时刻, 当前 UTC 时刻)`。
///
/// 供「今日卡顿次数」等按用户本地日统计使用。见 [`local_today_bounds_utc`]——
/// 本函数即其返回值格式化为 RFC3339 字符串的便捷包装。
pub fn local_today_bounds() -> (String, String) {
    let (start, end) = local_today_bounds_utc();
    (start.to_rfc3339(), end.to_rfc3339())
}

/// 本地时区「当周」（ISO 周：周一为一周起点）的边界，
/// 返回 `(当地周一 00:00 对应的 UTC 时刻, 当前 UTC 时刻)`。
///
/// 口径与 [`local_today_bounds_utc`] 一致：库里 `timestamp` 统一存 UTC
/// （`+00:00`），这里把本地周一零点换算成 UTC 后返回，调用方用 `BETWEEN`
/// 比较。悬浮窗「本周流量」tooltip 与后续按周统计都应以它为准。
pub fn local_this_week_bounds_utc() -> (DateTime<Utc>, DateTime<Utc>) {
    let now_local = Local::now();
    // weekday().num_days_from_monday()：周一=0 … 周日=6，回退相应天数即本周周一。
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

/// [`local_this_week_bounds_utc`] 的 RFC3339 便捷包装：
/// `(当地周一 00:00 对应的 UTC 时刻, 当前 UTC 时刻)`。
pub fn local_this_week_bounds() -> (String, String) {
    let (start, end) = local_this_week_bounds_utc();
    (start.to_rfc3339(), end.to_rfc3339())
}

/// 探测 `samples` 是否含某列（旧库兼容）。
///
/// `net_sent_bytes` / `net_recv_bytes` 是 2026-12-02 新增列：老库（或还没被新版
/// 服务迁移过的库）缺这两列时不能直接引用，否则 SQL 报「no such column」，
/// 整个流量统计会退化成空值。故查询前先探测，缺失即退化为旧口径。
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

/// samples 单行「网络字节总量」的 SQL 表达式——累计流量口径的**单一来源**。
///
/// 三种行形态各取所需，不能混用：
/// - 原始 1Hz 行（`length(timestamp) > 19`）：`net_*_bps` 本身就是该采样间隔内
///   网卡计数的差分，即真实字节数，直接取值；
/// - 新降采样分钟行（`length == 19` 且 `net_*_bytes` 非 NULL）：取降采样时算好的
///   分钟 SUM，是**精确值**；
/// - 旧降采样分钟行（`net_*_bytes` 为 NULL，只剩 `MAX(net_*_bps)`）：字节总量
///   已不可恢复，只能按「峰值 × 60」估算，并由 [`row_estimated`] 标记为估算值——
///   不能把估算值静默当成精确值。
///
/// 三个表达式供 [`sum_network_traffic_detail`] 与 [`daily_network_traffic_detail`]
/// 共用，保证「今日 / 本周」与「历史每日」的统计口径严格一致。
fn row_sent_bytes(has_bytes_col: bool) -> String {
    if has_bytes_col {
        // 原始行优先取 net_sent_bytes（本间隔字节增量，精确）；
        // 老版本写下的原始行没有该列值（NULL），退化为 net_sent_bps 兜底——
        // 那些行写库时采集端尚未归一化，net_sent_bps 恰为字节增量，兜底是正确的。
        "CASE WHEN length(timestamp) > 19 THEN COALESCE(net_sent_bytes, net_sent_bps, 0) ELSE COALESCE(net_sent_bytes, COALESCE(net_sent_bps, 0) * 60) END".to_string()
    } else {
        // 列不存在：库里只可能是旧降采样行，一律按旧口径（峰值 ×60）估算
        "CASE WHEN length(timestamp) > 19 THEN COALESCE(net_sent_bps, 0) ELSE COALESCE(net_sent_bps, 0) * 60 END".to_string()
    }
}

/// 接收方向的同款表达式，口径与 [`row_sent_bytes`] 完全对称。
fn row_recv_bytes(has_bytes_col: bool) -> String {
    if has_bytes_col {
        "CASE WHEN length(timestamp) > 19 THEN COALESCE(net_recv_bytes, net_recv_bps, 0) ELSE COALESCE(net_recv_bytes, COALESCE(net_recv_bps, 0) * 60) END".to_string()
    } else {
        "CASE WHEN length(timestamp) > 19 THEN COALESCE(net_recv_bps, 0) ELSE COALESCE(net_recv_bps, 0) * 60 END".to_string()
    }
}

/// 该行是否「只剩峰值、字节总量只能估算」。
///
/// 有字节总量列时：分钟行的 `net_sent_bytes` 为 NULL 即旧行；
/// 无该列时：分钟行**必然**都是旧行，全部标记为估算。
fn row_estimated(has_bytes_col: bool) -> String {
    if has_bytes_col {
        "CASE WHEN length(timestamp) <= 19 AND net_sent_bytes IS NULL THEN 1 ELSE 0 END".to_string()
    } else {
        "CASE WHEN length(timestamp) <= 19 THEN 1 ELSE 0 END".to_string()
    }
}

/// 累计流量与其精度标记。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficEstimate {
    /// 上传字节
    pub sent: u64,
    /// 下载字节
    pub recv: u64,
    /// 是否含估算部分：窗口内存在「只剩峰值」的旧降采样行（按 MAX×60 估算）
    pub estimated: bool,
}

/// 把时间戳边界归一成 `YYYY-MM-DDTHH:MM:SS`（UTC，秒精度）。
///
/// samples 里的 timestamp 有两族写法：原始行是带小数秒与时区后缀的 RFC3339
/// （`to_rfc3339()`，长度 > 19），降采样行是不带后缀的 19 字符分钟串。两族在
/// 字典序上的相对位置只在秒精度上稳定：19 字符串恒为带后缀串的前缀、字典序更小。
/// 故统一用 19 字符边界比较——本地日边界落在整分钟（如 UTC+5:30 的当地零点 =
/// 18:30:00 UTC）时，边界上那个降采样分钟行不会被漏掉。
///
/// 解析失败（脏数据）时原样返回，保持旧行为而不是拒绝查询。
fn normalize_bound(ts: &str) -> String {
    match parse_sample_timestamp(ts) {
        Some(dt) => format_bound(dt),
        None => ts.to_string(),
    }
}

/// `DateTime<Utc>` → 19 字符 `YYYY-MM-DDTHH:MM:SS`（秒精度）串。
fn format_bound(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S").to_string()
}

/// 闭区间上界 `end` 对应的**开区间**上界：`end` 所在整秒结束后那一刻。
///
/// 归一成秒精度会把上界截断，若仍用 `timestamp <= end` 比较，`end` 这一秒内带小数秒
/// 的原始行（`to_rfc3339()` 恒带小数秒）就会被漏掉——「今日流量」每次刷新少算最近
/// 一秒。改成 `< end+1s` 后，`end` 所在整秒被完整包含，且仍是索引友好的范围扫描。
fn bound_exclusive_end(ts: &str) -> String {
    match parse_sample_timestamp(ts) {
        Some(dt) => format_bound(dt + ChronoDuration::seconds(1)),
        None => ts.to_string(),
    }
}

/// samples 里的一条 timestamp 字符串 → `DateTime<Utc>`（两族写法都认）。
///
/// `DateTime::parse_from_rfc3339` 可以解析不带时区后缀的 19 字符串（按本地时区
/// 解释），故必须**先**按 19 字符分钟串（UTC）解析，再退到 RFC3339：降采样行
/// 的时间语义本来就是 UTC 整分钟，按本地时区解释会整体偏移。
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

/// 统计 `[start, end]` 时间窗内 samples 的累计网络流量 `(发送字节, 接收字节)`。
///
/// 口径见 [`TrafficEstimate`]：原始 1Hz 行取 `net_*_bps`（该采样间隔内网卡计数
/// 差分，即真实字节数），降采样分钟行取降采样时算好的分钟 SUM（`net_*_bytes`），
/// 因此**降采样前后窗口总量一致**。相比 `net_sent_total` / `net_recv_total`
/// （操作系统自开机累计、重启清零，跨天/跨周无法直接取差），逐行字节量求和跨重启
/// 依然成立，故以它作为「今日 / 本周累计流量」的统一口径。
///
/// 需要知道结果里是否混了估算值时用 [`sum_network_traffic_detail`]。
pub fn sum_network_traffic(
    conn: &Connection,
    start: &str,
    end: &str,
) -> anyhow::Result<(u64, u64)> {
    let t = sum_network_traffic_detail(conn, start, end)?;
    Ok((t.sent, t.recv))
}

/// 与 [`sum_network_traffic`] 同口径，额外返回「是否含估算值」。
///
/// 边界归一为秒精度 UTC 串后按左闭右开比较：上界用 [`bound_exclusive_end`] 扩到
/// `end` 所在整秒结束，避免带小数秒的原始行在边界上因字典序错位被漏掉。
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

/// 半开区间上的未钳位合计。发布给 UI 前才 clamp，增量累加必须保留负值。
struct RawTraffic {
    sent: i64,
    recv: i64,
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
    let (sent, recv, estimated): (i64, i64, i64) =
        conn.query_row(&sql, params![start_incl, end_excl], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    Ok(RawTraffic {
        sent,
        recv,
        estimated: estimated > 0,
    })
}

fn publish_traffic(raw: RawTraffic) -> TrafficEstimate {
    TrafficEstimate {
        // 负值（网卡计数回绕等异常）clamp 到 0，避免 u64 溢出
        sent: raw.sent.max(0) as u64,
        recv: raw.recv.max(0) as u64,
        estimated: raw.estimated,
    }
}

/// 自 `after_id` 之后追加扫描得到的流量增量。
///
/// 字节量是未钳位的合计，调用方自己累加后再 clamp。`max_id` 包含时间窗外的行
/// （降采样刚插入的历史分钟行：新 id、旧 timestamp），调用方应把它记成新水位，
/// 否则这些行每次刷新都会被重新读到。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficDelta {
    /// 窗口内新增的发送字节，可为负
    pub sent: i64,
    /// 窗口内新增的接收字节，可为负
    pub recv: i64,
    /// 窗口内新增行是否含估算值
    pub estimated: bool,
    /// 本批中 `timestamp < end` 的最大 id；没有这样的行时等于 `after_id`
    pub max_id: i64,
}

/// 只累加 `samples.id > after_id` 且落在 `[start, end]` 内的行。
///
/// `id` 是 `INTEGER PRIMARY KEY`，`WHERE id > ?` 从该行定位，只读水位之后的新行。
/// 时间条件放在 `CASE` 里而不是 `WHERE`：放进 `WHERE` 会改走 `idx_samples_ts`，
/// 把整段「今日」索引范围再扫一遍。窗口外的新行（冷区降采样插入的分钟行）
/// 不计入字节量，但会计入 `max_id`——那些字节在建立水位的全量快照里已经算过。
pub fn sum_network_traffic_after_id(
    conn: &Connection,
    start: &str,
    end: &str,
    after_id: i64,
) -> anyhow::Result<TrafficDelta> {
    let start = normalize_bound(start);
    let end_excl = bound_exclusive_end(end);
    let has_bytes = samples_has_column(conn, "net_sent_bytes");
    let (sent, recv, estimated, max_id): (i64, i64, i64, i64) = conn.query_row(
        &traffic_after_id_sql(has_bytes),
        params![start, end_excl, after_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    Ok(TrafficDelta {
        sent,
        recv,
        estimated: estimated > 0,
        max_id,
    })
}

/// 增量扫描的 SQL。测试用它核对查询计划确实走主键。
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

/// 本周「今日零点之前」与「今日」两段流量，外加同一读视图下的最大 `samples.id`。
///
/// 悬浮窗用它建立增量水位：之后只调用 [`sum_network_traffic_after_id`]。
/// 两段求和与 `MAX(id)` 包在同一个只读事务里，避免求和之后、取水位之前插入的行
/// 被水位跳过，从此少算。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficWindowSnapshot {
    /// `[本周起点, 今日零点)` 的未钳位发送字节。周一当天为 0。
    pub before_sent: i64,
    /// `[本周起点, 今日零点)` 的未钳位接收字节。
    pub before_recv: i64,
    /// 今日零点之前的本周行是否含估算值
    pub before_estimated: bool,
    /// `[今日零点, now]` 的未钳位发送字节
    pub today_sent: i64,
    /// `[今日零点, now]` 的未钳位接收字节
    pub today_recv: i64,
    /// 今日行是否含估算值
    pub today_estimated: bool,
    /// 本次快照可见的最大 `samples.id`
    pub max_id: i64,
}

/// 一次读视图里取出「本周今日之前」与「今日」两段流量，以及最大 id。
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
            sent: 0,
            recv: 0,
            estimated: false,
        }
    };
    let today = sum_traffic_half_open(&tx, &today_norm, &now_excl, has_bytes)?;
    let max_id: i64 = tx.query_row("SELECT COALESCE(MAX(id), 0) FROM samples", [], |row| {
        row.get(0)
    })?;
    tx.commit()?;
    Ok(TrafficWindowSnapshot {
        before_sent: before.sent,
        before_recv: before.recv,
        before_estimated: before.estimated,
        today_sent: today.sent,
        today_recv: today.recv,
        today_estimated: today.estimated,
        max_id,
    })
}

/// 某一天（本地时区）的累计网络流量。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyTraffic {
    /// 本地日期
    pub date: NaiveDate,
    /// 上传字节
    pub sent: u64,
    /// 下载字节
    pub recv: u64,
}

/// 与 [`DailyTraffic`] 同数据，额外带「该日是否含估算值」。
///
/// 单独成一个类型而不是给 [`DailyTraffic`] 加字段：后者是 UI / CLI 已在用的
/// 公开结构（`crates/ui/src/traffic.rs` 直接按字面量构造），加字段会波及本模块
/// 之外的代码。UI 需要「估算」标记时改用 [`daily_network_traffic_detail`] 即可。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DailyTrafficDetail {
    /// 本地日期与当日字节量
    pub traffic: DailyTraffic,
    /// 该日是否含估算值：包含「只剩峰值」的旧降采样行（详见 [`TrafficEstimate`]）。
    /// true 表示该日总量是估算值，不能当成精确值展示。
    pub estimated: bool,
}

/// 按**本地时区日期**聚合 `samples` 中 `timestamp >= since` 的累计网络流量，
/// 结果按日期升序。
///
/// 与 [`sum_network_traffic`] **同一口径**（共用 [`row_sent_bytes`] 等表达式），
/// 区别只在归本地日与回溯范围。因此「今日悬浮窗」的数字与「历史统计里今天那格」
/// 必然一致，且降采样前后总量一致。
///
/// ## 为什么按当地日边界切 UTC 区间
///
/// 库里 `timestamp` 一律是 UTC。此前的做法是 SQL 先按 `substr(timestamp,1,13)`
/// 聚成 UTC 小时桶、Rust 侧再把整点换算成本地日期——整点偏移时区（UTC+8、UTC-5）
/// 尚可，但**半小时时区**（UTC+5:30、UTC+5:45）的本地日边界落在某个小时桶中间，
/// 该桶被整体归到桶起点所属的本地日，于是两个相邻本地日的流量会并进一天。
///
/// 现在改为：先用一条 `MIN/MAX` 查出数据跨越的时间范围，Rust 侧据此按 `Local` 时区
/// 逐天算出「当地零点对应的 UTC 时刻」（见 [`local_day_bounds`]），再对每天发一条
/// 左闭右开的区间聚合 SQL。过滤全程留在 SQLite 内、命中 `timestamp` 索引，
/// **不把逐行数据拉回 Rust**，查询量级是 O(天数) 而非 O(行数)。
///
/// 与旧的「UTC 小时桶 + 整点归日」相比：半小时时区（UTC+5:30）的当地零点落在
/// `18:30 UTC`，旧实现会把 18:00~19:00 这个桶整块算给其中一天，导致相邻两天串账；
/// 按区间的实现在这里是精确的。
///
/// ## `length(timestamp) > 19` 的判别依据
///
/// 原始行 timestamp 为 `to_rfc3339()`，带小数秒与时区后缀，长度恒 > 19；
/// 降采样行是分钟对齐的 `YYYY-MM-DDTHH:MM:SS`，长度恰为 19。该谓词与
/// `downsample_cold_samples` 的幂等谓词完全一致，因此统计口径与清洗口径不会错位。
pub fn daily_network_traffic(conn: &Connection, since: &str) -> anyhow::Result<Vec<DailyTraffic>> {
    Ok(daily_network_traffic_detail(conn, since)?
        .into_iter()
        .map(|d| d.traffic)
        .collect())
}

/// 与 [`daily_network_traffic`] 同口径，额外返回每日的「是否含估算值」。
///
/// 逐日精度标记：某天只要混入一条「只剩峰值」的旧降采样行，该日 `estimated`
/// 即为 true——旧行按 `MAX(net_*_bps) × 60` 估算，是近似值而非真实字节量。
pub fn daily_network_traffic_detail(
    conn: &Connection,
    since: &str,
) -> anyhow::Result<Vec<DailyTrafficDetail>> {
    let since_utc = normalize_bound(since);
    // 旧库可能还没有字节总量列：缺失即退化为「峰值 ×60」的旧口径（全部标为估算）
    let has_bytes = samples_has_column(conn, "net_sent_bytes");
    let sent_expr = row_sent_bytes(has_bytes);
    let recv_expr = row_recv_bytes(has_bytes);
    let est_expr = row_estimated(has_bytes);

    // 第一段：确定要遍历的本地日期。MIN 和 MAX 各用一次索引定位，
    // 放在同一条语句中共享读视图；单个 SELECT 同时聚合两者会扫描整个时间范围。
    // 两族写法的字典序差异只体现在同一秒内的小数秒上（带小数秒的 RFC3339 串更大），
    // 取到的边界解析成 UTC 后最多差不到 1 秒，不影响「要遍历哪些本地日」。
    let (lo, hi): (Option<String>, Option<String>) = conn.query_row(
        "SELECT (SELECT MIN(timestamp) FROM samples WHERE timestamp >= ?1), \
                (SELECT MAX(timestamp) FROM samples WHERE timestamp >= ?1)",
        params![since_utc],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let (Some(lo), Some(hi)) = (lo, hi) else {
        // 空表：无任何数据，返回空（不报错）
        return Ok(Vec::new());
    };
    // 两端各放宽 1 秒：两族 timestamp 写法混存时，字典序与时间序在小数秒上有
    // 不到 1 秒的偏差（".05" 字典序大于 ".1" 却更早），索引 MIN/MAX 因此可能比
    // 真实极值内缩不到 1 秒。放宽后只会让区间多覆盖最多一天（该天无行即不出格子），
    // 不会漏掉边界那天。
    let (Some(from), Some(to)) = (
        parse_sample_timestamp(&lo).map(|dt| dt - ChronoDuration::seconds(1)),
        parse_sample_timestamp(&hi).map(|dt| dt + ChronoDuration::seconds(1)),
    ) else {
        // 脏数据（timestamp 无法解析）：宁可返回空也不 panic，交给上层提示
        warn!("每日流量聚合：无法解析样本时间范围 {lo:?} ~ {hi:?}，跳过");
        return Ok(Vec::new());
    };

    // 第二段：按本地日逐天累计。
    // 天数上限 10 年：正常数据受 retention（默认 30 天）约束，远达不到；上限只用于
    // 挡住「timestamp 被写成年份异常值」时的天文数字循环（每天一条 SQL）。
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
        // 与 since 取交集（左闭右开），避免把回溯窗口之外的数据算进来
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
            // 当天没有任何样本就不出这一格（等价于旧行为「只含有数据的日子」）；
            // 注意判据是「有无行」而非「字节量是否为 0」——全天零流量但确有采集的日子
            // 仍应出现在列表里。
            if rows > 0 {
                by_date.push(DailyTrafficDetail {
                    traffic: DailyTraffic {
                        date: day,
                        sent: sent.max(0) as u64,
                        recv: recv.max(0) as u64,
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

/// 本地日期 `day` 的起点（当地 00:00）对应的 UTC 时刻。
///
/// 用 `Local.from_local_datetime` 而不是「按 UTC 偏移手算」：夏令时会让偏移随日期变化。
/// 当地零点被夏令时跳过（不存在）时，取当地正午（几乎必然有效）反推 12 小时——
/// 这种情况下当天实际从 01:00 开始，用正午反推得到的时刻正是这个跳变点。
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

/// 本地日期 `day` 对应的 UTC 半开区间 `[当地 00:00, 次日当地 00:00)`。
///
/// 两端各自换算而不是「起点 + 24h」：夏令时切换日实际只有 23 或 25 小时，
/// 按天数加会把次日边界算错一小时，进而让相邻两天的流量互相串账。
fn local_day_bounds(day: NaiveDate) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let start = local_day_start_utc(day)?;
    let mut end = local_day_start_utc(day + ChronoDuration::days(1))?;
    if end <= start {
        // 脏时钟/异常时区的防御：保证区间非空，避免该日被整体跳过
        end = start + ChronoDuration::hours(1);
    }
    Some((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ProcessBrief, Severity};

    /// 心跳节流：同实例 2s 内重复调用不产生第二次落库（时间戳不变）。
    #[test]
    fn touch_heartbeat_throttles_rapid_calls() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = StorageConfig {
            db_path: dir.join("hb.db").to_string_lossy().into_owned(),
            retention_days: 30,
            event_retention_days: 0, hot_retention_days: 0,
        };
        let logger = Logger::new(&cfg).unwrap();
        logger.touch_heartbeat().unwrap();
        let ts1 = logger.latest_heartbeat().unwrap().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        logger.touch_heartbeat().unwrap(); // 节流窗口内：应跳过
        let ts2 = logger.latest_heartbeat().unwrap().unwrap();
        assert_eq!(ts1, ts2, "节流窗口内的第二次调用不应更新时间戳");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 进程网络：写入 → 回读一致（含实例标识两列），且过期行在 flush 时被裁掉。
    #[test]
    fn daily_process_traffic_adds_flushes_and_keeps_dates_separate() {
        let day = NaiveDate::from_ymd_opt(2026, 12, 2).unwrap();
        let previous = day.pred_opt().unwrap();
        let legacy = Connection::open_in_memory().unwrap();
        assert!(daily_process_traffic(&legacy, day).unwrap().is_empty());

        let mut logger = Logger::new(&StorageConfig {
            db_path: ":memory:".into(),
            ..StorageConfig::default()
        })
        .unwrap();
        logger.record_daily_process_traffic(previous, "browser.exe", 90, 5);
        logger.record_daily_process_traffic(day, "browser.exe", 10, 20);
        logger.record_daily_process_traffic(day, "idle.exe", 0, 0);
        logger.flush().unwrap();
        logger.record_daily_process_traffic(day, "Browser.EXE", 30, 15);
        logger.flush().unwrap();
        logger.flush().unwrap();

        let rows = daily_process_traffic(&logger.conn, day).unwrap();
        assert_eq!(
            rows,
            [DailyProcessTraffic { name: "browser.exe".into(), sent: 40, recv: 35 }]
        );
        assert_eq!(daily_process_traffic(&logger.conn, previous).unwrap()[0].sent, 90);
    }

    #[test]
    fn process_net_roundtrip_and_retention() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("net.db");
        let cfg = StorageConfig {
            db_path: db.to_string_lossy().into_owned(),
            retention_days: 30,
            event_retention_days: 7,
            hot_retention_days: 0,
        };
        let mut logger = Logger::new(&cfg).unwrap();
        let now = Utc::now().timestamp();
        let rows = vec![
            ProcessNetRow {
                pid: 42,
                session_id: 7,
                pid_start: 1_700_000_123,
                sent_bps: 1000,
                recv_bps: 2000,
                sent_total: 5000,
                recv_total: 9000,
            },
            ProcessNetRow {
                pid: 43,
                session_id: 7,
                pid_start: 0,
                sent_bps: 0,
                recv_bps: 0,
                sent_total: 0,
                recv_total: 0,
            },
        ];
        logger.write_process_net(now, &rows);
        logger.flush().unwrap();

        let conn = Connection::open(&db).unwrap();
        let (sb, rb, st, rt, sid, pstart): (i64, i64, i64, i64, i64, i64) = conn
            .query_row(
                "SELECT sent_bps, recv_bps, sent_total, recv_total, session_id, pid_start \
                 FROM process_net WHERE pid = 42 AND ts = ?1",
                params![now],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .unwrap();
        assert_eq!((sb, rb, st, rt), (1000, 2000, 5000, 9000));
        // 实例标识两列必须原样落库（读取侧靠它判换代，本层不做任何解释）
        assert_eq!(sid, 7, "session_id 应原样写回");
        assert_eq!(pstart, 1_700_000_123, "pid_start 应原样写回");
        // pid_start = 0 表示「取不到启动时间」，是合法值而非 NULL，同样要写回
        let pstart43: i64 = conn
            .query_row(
                "SELECT pid_start FROM process_net WHERE pid = 43 AND ts = ?1",
                params![now],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(pstart43, 0, "pid_start 取不到时写 0，不应被写成 NULL 或省略");
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM process_net", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2, "0 速率的静默行也要落库（保累计值不过期）");

        // 过期时间戳的行：flush 时随保留期清理一起删掉
        logger.write_process_net(now - PROCESS_NET_RETENTION_SECS - 30, &rows);
        logger.flush().unwrap();
        drop(conn);
        let conn = Connection::open(&db).unwrap();
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM process_net", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2, "超过保留期的行应被 flush 清掉，只留未过期的两条");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 旧库兼容：库里已存在**没有实例标识两列**的 process_net（旧版服务建的）。
    ///
    /// 覆盖三件事：
    /// 1. `Logger::new` 的幂等迁移不报错（两条 ALTER 各自吞错）；
    /// 2. 迁移后旧行原样保留，两列取 DEFAULT 0 —— 读取侧据此判为「未知实例」而
    ///    不参与实时速率计算，语义上必须是 0 而不是 NULL（NOT NULL 列）；
    /// 3. 迁移后新写入的行照常带上真实实例标识，与旧行共存，既有列不受影响。
    #[test]
    fn process_net_migrates_legacy_table_without_instance_columns() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("net_legacy.db");
        let now = Utc::now().timestamp();

        // 1) 手工造一个旧版 schema（无 session_id / pid_start），并塞入一条历史行
        {
            let old = Connection::open(&db).unwrap();
            old.execute_batch(
                "CREATE TABLE process_net (
                    ts INTEGER NOT NULL,
                    pid INTEGER NOT NULL,
                    sent_bps INTEGER NOT NULL,
                    recv_bps INTEGER NOT NULL,
                    sent_total INTEGER NOT NULL,
                    recv_total INTEGER NOT NULL,
                    PRIMARY KEY (ts, pid)
                ) WITHOUT ROWID;",
            )
            .unwrap();
            old.execute(
                "INSERT INTO process_net (ts, pid, sent_bps, recv_bps, sent_total, recv_total)
                 VALUES (?1, 7, 111, 222, 333, 444)",
                params![now],
            )
            .unwrap();
        } // 连接必须关闭，否则 WAL 下另一连接可能读到旧快照

        // 2) 用新版 Logger 打开旧库：迁移必须静默成功，既有数据不得丢
        let cfg = StorageConfig {
            db_path: db.to_string_lossy().into_owned(),
            retention_days: 30,
            event_retention_days: 7,
            hot_retention_days: 0,
        };
        let mut logger = Logger::new(&cfg).expect("旧库迁移不应报错");

        {
            let conn = Connection::open(&db).unwrap();
            let (sb, rb, st, rt, sid, pstart): (i64, i64, i64, i64, i64, i64) = conn
                .query_row(
                    "SELECT sent_bps, recv_bps, sent_total, recv_total, session_id, pid_start \
                     FROM process_net WHERE pid = 7 AND ts = ?1",
                    params![now],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                )
                .expect("迁移后旧行应仍可读，且新列存在");
            // 既有列行为不变
            assert_eq!((sb, rb, st, rt), (111, 222, 333, 444), "迁移不得改动既有列的值");
            // 新列对旧行取 DEFAULT 0 = 「会话 0 / 未知实例」
            assert_eq!(sid, 0, "旧行 session_id 应为 DEFAULT 0");
            assert_eq!(pstart, 0, "旧行 pid_start 应为 DEFAULT 0");
        }

        // 3) 迁移后再写入新行：两列按真实值落库，与旧行共存
        let rows = vec![ProcessNetRow {
            pid: 8,
            session_id: 3,
            pid_start: 1_700_000_456,
            sent_bps: 10,
            recv_bps: 20,
            sent_total: 30,
            recv_total: 40,
        }];
        logger.write_process_net(now + 1, &rows);
        logger.flush().unwrap();

        let conn = Connection::open(&db).unwrap();
        let (sid, pstart): (i64, i64) = conn
            .query_row(
                "SELECT session_id, pid_start FROM process_net WHERE pid = 8 AND ts = ?1",
                params![now + 1],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((sid, pstart), (3, 1_700_000_456), "迁移后的新行应写入真实实例标识");
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM process_net", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 2, "旧行与新行应共存（flush 只清超过保留期的行）");
        drop(conn);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 幂等：同一个库上用新版 Logger 反复打开，迁移必须每次都静默通过
    /// （第二次起 ALTER 必然报「列已存在」，不能中断初始化）。
    #[test]
    fn process_net_migration_is_idempotent() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = StorageConfig {
            db_path: dir.join("net_idem.db").to_string_lossy().into_owned(),
            retention_days: 30,
            event_retention_days: 7,
            hot_retention_days: 0,
        };
        let _first = Logger::new(&cfg).expect("首次建库");
        drop(_first);
        let _second = Logger::new(&cfg).expect("二次打开时重复 ALTER 应被吞错");
        drop(_second);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn net_tracer_status_upserts_single_row() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = StorageConfig {
            db_path: dir.join("netstatus.db").to_string_lossy().into_owned(),
            retention_days: 30,
            event_retention_days: 7,
            hot_retention_days: 0,
        };
        let logger = Logger::new(&cfg).unwrap();
        logger.write_net_tracer_status(false).unwrap();
        logger.write_net_tracer_status(true).unwrap();
        let (n, enabled): (i64, i64) = logger
            .conn
            .query_row("SELECT COUNT(*), MAX(enabled) FROM net_tracer_status", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!((n, enabled), (1, 1), "单行表，后写覆盖先写");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn next_net_session_id_exceeds_persisted_value() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = StorageConfig {
            db_path: dir.join("session-id.db").to_string_lossy().into_owned(),
            retention_days: 30, event_retention_days: 7, hot_retention_days: 0,
        };
        let logger = Logger::new(&cfg).unwrap();
        logger.write_net_tracer_status_with_session(true, Some(41)).unwrap();
        let first = logger.next_net_session_id();
        let second = logger.next_net_session_id();
        assert!(first > 41, "重启后的会话号必须大于状态表历史值");
        assert!(second > first, "连续分配会话号必须严格递增");
        logger.write_net_tracer_status_with_session(false, None).unwrap();
        let id: i64 = logger.conn.query_row("SELECT session_id FROM net_tracer_status WHERE id=1", [], |r| r.get(0)).unwrap();
        assert_eq!(id, 41, "状态翻转不能把当前会话号覆盖成 0");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 全量降采样：多小时的冷存量一次性收敛，且无残留原始冷行。
    #[test]
    fn downsample_all_converges_multi_hour_backlog() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("all.db");
        let cfg = StorageConfig {
            db_path: db.to_string_lossy().into_owned(),
            retention_days: 30,
            event_retention_days: 7,
            hot_retention_days: 1,
        };
        {
            let mut l = Logger::new(&cfg).unwrap();
            l.flush().unwrap();
        }
        let seed = Connection::open(&db).unwrap();
        let now = Utc::now();
        use chrono::Timelike as _;
        let base = (now - ChronoDuration::days(2)).with_minute(0).unwrap().with_second(0).unwrap();
        // 连续 3 小时、每分钟 1 行 → 应聚合出 180 个分钟行
        for m in 0..180 {
            seed.execute(
                "INSERT INTO samples (timestamp, cpu_usage) VALUES (?1, 1.0)",
                params![(base + ChronoDuration::minutes(m)).format("%Y-%m-%dT%H:%M:%S%.9f+00:00").to_string()],
            ).unwrap();
        }
        drop(seed);

        let logger = Logger::new(&cfg).unwrap();
        let total = logger.downsample_cold_samples_all(1).unwrap();
        assert_eq!(total, 180);
        // 幂等：再跑一遍应为 0
        assert_eq!(logger.downsample_cold_samples_all(1).unwrap(), 0);
        let c = Connection::open(&db).unwrap();
        let (raw_cold, minutes): (i64, i64) = c.query_row(
            "SELECT SUM(length(timestamp) > 19), SUM(length(timestamp) = 19) FROM samples",
            [], |r| Ok((r.get::<_, Option<i64>>(0)?.unwrap_or(0), r.get::<_, Option<i64>>(1)?.unwrap_or(0))),
        ).unwrap();
        assert_eq!(raw_cold, 0, "不应残留原始冷行");
        assert!(minutes >= 180, "至少包含本次 180 个分钟行");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 冷数据降采样：超过 hot_days 的原始行按分钟聚合（AVG/MAX 口径、
    /// cpu_per_core 置 NULL、整数列保持 INTEGER），原始行删除；
    /// 热区内的行与分钟对齐的聚合行不被二次选中（幂等谓词）。
    #[test]
    fn downsample_aggregates_cold_samples_per_minute() {
        use chrono::Timelike as _; // with_second
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("ds.db");
        let cfg = StorageConfig {
            db_path: db.to_string_lossy().into_owned(),
            retention_days: 30,
            event_retention_days: 7,
            hot_retention_days: 1,
        };
        {
            let mut logger = Logger::new(&cfg).unwrap();
            logger.flush().unwrap(); // 建表（空 buffer）
        }
        let seed = Connection::open(&db).unwrap();
        let now = Utc::now();
        // 冷区（2 天前）：同一分钟 2 行，值可区分 AVG 与 MAX；另一分钟 1 行
        for (i, (sec, cpu, bps)) in [(0i32, 10.0f32, 100i64), (30, 20.0, 300)].iter().enumerate() {
            seed.execute(
                "INSERT INTO samples (timestamp, cpu_usage, cpu_per_core, mem_used_mb, disk_read_bps) VALUES (?1,?2,?3,?4,?5)",
                params![
                    (now - ChronoDuration::days(2)).with_second(*sec as u32).unwrap().format("%Y-%m-%dT%H:%M:%S%.9f+00:00").to_string(),
                    cpu,
                    format!("{}", i),
                    1000_i64 + i as i64,
                    bps,
                ],
            ).unwrap();
        }
        seed.execute(
            "INSERT INTO samples (timestamp, cpu_usage) VALUES (?1, 5.0)",
            params![(now - ChronoDuration::days(2) - ChronoDuration::minutes(1)).format("%Y-%m-%dT%H:%M:%S%.9f+00:00").to_string()],
        ).unwrap();
        // 热区（现在）：不应被动
        seed.execute(
            "INSERT INTO samples (timestamp, cpu_usage, cpu_per_core) VALUES (?1, 99.0, '7')",
            params![now.format("%Y-%m-%dT%H:%M:%S%.9f+00:00").to_string()],
        ).unwrap();
        drop(seed);

        let logger = Logger::new(&cfg).unwrap();
        logger.downsample_cold_samples(1).unwrap();
        logger.downsample_cold_samples(1).unwrap(); // 重跑验证幂等

        let c = Connection::open(&db).unwrap();
        // 聚合出 2 个冷分钟行；热区 1 行保留
        let (n_total, n_cold): (i64, i64) = c.query_row(
            "SELECT COUNT(*), SUM(length(timestamp) = 19) FROM samples",
            [], |row| Ok((row.get(0)?, row.get::<_, Option<i64>>(1)?.unwrap_or(0))),
        ).unwrap();
        assert_eq!(n_total, 3, "2 分钟聚合行 + 1 热区行");
        assert_eq!(n_cold, 2);
        // 同一分钟两行：cpu=AVG(10,20)=15，disk_read_bps=MAX(100,300)=300，mem_used_mb=CAST(AVG)=INTEGER，cpu_per_core=NULL
        let (cpu, bps, mem, cpc): (f64, i64, i64, Option<String>) = c.query_row(
            "SELECT cpu_usage, disk_read_bps, mem_used_mb, cpu_per_core FROM samples WHERE length(timestamp)=19 AND timestamp < ?1 ORDER BY timestamp DESC LIMIT 1",
            params![(now - ChronoDuration::hours(36)).to_rfc3339()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        ).unwrap();
        assert!((cpu - 15.0).abs() < 1e-9);
        assert_eq!(bps, 300);
        assert_eq!(mem, 1000); // CAST(AVG(1000,1001)) 截断为 1000
        assert!(cpc.is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    fn temp_dir() -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "find_stutter_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    /// 「当周」边界：起点必须是本地周一 00:00，且 start <= end。
    #[test]
    fn local_this_week_bounds_starts_monday_midnight() {
        let (s, e) = local_this_week_bounds();
        let start = chrono::DateTime::parse_from_rfc3339(&s).unwrap();
        let start_local = start.with_timezone(&Local);
        assert_eq!(start_local.weekday(), chrono::Weekday::Mon, "本周应从周一起算");
        assert_eq!(
            start_local.time(),
            chrono::NaiveTime::from_hms_opt(0, 0, 0).unwrap(),
            "起点应是本地周一零点"
        );
        let end = chrono::DateTime::parse_from_rfc3339(&e).unwrap();
        assert!(start <= end, "周边界 start 应早于等于 end");
    }

    /// 流量求和口径：只累加时间窗内样本的 net_*_bps，窗口外/空窗返回 0。
    #[test]
    fn sum_network_traffic_only_counts_window() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("net_sum.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE samples (
                timestamp TEXT NOT NULL,
                net_sent_bps INTEGER,
                net_recv_bps INTEGER
            );",
        )
        .unwrap();
        // 统一 RFC3339（+00:00）格式，与落库 timestamp 字符串比较口径一致
        for (ts, sent, recv) in [
            ("2026-01-05T10:00:00+00:00", 100_i64, 200_i64),
            ("2026-01-05T11:00:00+00:00", 300, 400),
            ("2026-02-01T00:00:00+00:00", 999_999, 888_888), // 窗口外
        ] {
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
                params![ts, sent, recv],
            )
            .unwrap();
        }

        let (sent, recv) = sum_network_traffic(&conn, "2026-01-05T00:00:00+00:00", "2026-01-05T23:59:59+00:00").unwrap();
        assert_eq!((sent, recv), (400, 600), "只应累加窗口内两条样本");

        let (sent, recv) = sum_network_traffic(&conn, "2027-01-01T00:00:00+00:00", "2027-01-02T00:00:00+00:00").unwrap();
        assert_eq!((sent, recv), (0, 0), "空窗口应为 0");

        drop(conn);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 每日流量专用的裸库 + 最小 samples 表（含降采样字节总量列）。
    fn daily_traffic_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE samples (
                timestamp TEXT NOT NULL,
                net_sent_bps INTEGER,
                net_recv_bps INTEGER,
                net_sent_bytes INTEGER,
                net_recv_bytes INTEGER
            );",
        )
        .unwrap();
        conn
    }

    /// 旧库形态：`samples` 尚无 net_*_bytes 列（迁移前）。
    fn daily_traffic_conn_legacy() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE samples (
                timestamp TEXT NOT NULL,
                net_sent_bps INTEGER,
                net_recv_bps INTEGER
            );",
        )
        .unwrap();
        conn
    }

    /// 【口径变更 2026-12-02】分钟行改取「降采样时算好的字节总量」，不再 ×60。
    ///
    /// 旧断言（`24 * 100 * 60`）成立的前提是「分钟行的 net_*_bps 代表整分钟速率」，
    /// 但降采样存进去的是 `MAX(net_*_bps)`——该分钟内**峰值那一秒**的字节数。
    /// 拿它 ×60 等于假设整分钟都在跑峰值：平稳时段高估、突发时段低估，而且与
    /// 「今日」的原始行求和口径不是一回事（同一分钟两笔 100 B，原始总量 200 B，
    /// 旧口径给 6000 B）。现在降采样同时写入 SUM 字节总量，累计流量直接取该列，
    /// 与原始行求和严格一致，故断言改成「分钟数 × 每行字节总量」。
    #[test]
    fn daily_traffic_uses_minute_byte_totals() {
        let conn = daily_traffic_conn();
        for h in 0..24 {
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps, net_sent_bytes, net_recv_bytes) \
                 VALUES (?1, 100, 10, 6000, 600)",
                params![format!("2026-10-30T{h:02}:00:00")],
            )
            .unwrap();
        }

        let days = daily_network_traffic_detail(&conn, "2026-10-29T00:00:00").unwrap();
        let (sent, recv) = days
            .iter()
            .fold((0_u64, 0_u64), |acc, d| (acc.0 + d.traffic.sent, acc.1 + d.traffic.recv));
        // 24 分钟行 × 6000 B = 144000：直接取字节总量，不做 ×60
        assert_eq!(sent, 24 * 6000, "分钟行应直接取字节总量，不再 ×60");
        assert_eq!(recv, 24 * 600);
        // 字节总量是精确值，不应被标记为估算
        assert!(days.iter().all(|d| !d.estimated), "有字节总量的分钟行不应标为估算");
    }

    /// 【口径变更 2026-12-02】只剩峰值的旧降采样行：按峰值 ×60 估算，并标为估算值。
    ///
    /// 历史库在本次改动前已降采样过的行没有字节总量（列为 NULL），其真实字节量
    /// 已不可恢复。这里断言两件事：① 仍有兜底数值（不至于显示 0）；
    /// ② 明确标记为估算，不静默当成精确值。
    #[test]
    fn daily_traffic_marks_legacy_minute_rows_estimated() {
        let conn = daily_traffic_conn();
        for h in 0..24 {
            // 只写速率列（net_*_bytes 留 NULL）= 旧降采样行的形态
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, 100, 10)",
                params![format!("2026-10-30T{h:02}:00:00")],
            )
            .unwrap();
        }

        let days = daily_network_traffic_detail(&conn, "2026-10-29T00:00:00").unwrap();
        let (sent, recv, any_est) = days.iter().fold((0_u64, 0_u64, false), |acc, d| {
            (
                acc.0 + d.traffic.sent,
                acc.1 + d.traffic.recv,
                acc.2 || d.estimated,
            )
        });
        assert_eq!(sent, 24 * 100 * 60, "旧分钟行退回峰值 ×60 兜底");
        assert_eq!(recv, 24 * 10 * 60);
        assert!(any_est, "旧分钟行必须标记为估算值");
    }

    /// 旧库根本没有 net_*_bytes 列时，查询不能报错，且全部按估算处理。
    #[test]
    fn daily_traffic_tolerates_legacy_schema_without_bytes_columns() {
        let conn = daily_traffic_conn_legacy();
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, 100, 10)",
            params!["2026-10-30T03:10:00"],
        )
        .unwrap();

        let days = daily_network_traffic_detail(&conn, "2026-10-29T00:00:00").unwrap();
        assert_eq!(days.len(), 1);
        assert_eq!(days[0].traffic.sent, 6000);
        assert_eq!(days[0].traffic.recv, 600);
        assert!(days[0].estimated, "缺列时无法区分新旧行，一律标为估算");
    }

    /// 空表：返回空 Vec，不报错。
    #[test]
    fn daily_traffic_empty_returns_empty() {
        let conn = daily_traffic_conn();
        let days = daily_network_traffic(&conn, "2026-01-01T00:00:00").unwrap();
        assert!(days.is_empty());
    }

    /// 混合数据（原始行 + 带字节总量的分钟行 + NULL 列 + 负值）：各日 sent/recv
    /// 之和必须等于「逐行字节量之和」。与时区无关，用于防止分桶丢数据。
    ///
    /// 【口径变更 2026-12-02】分钟行不再 ×60：带 net_*_bytes 的取该列，
    /// 只有峰值（旧行）的才退回 ×60 兜底。
    #[test]
    fn daily_traffic_sums_conserved() {
        let conn = daily_traffic_conn();
        for (ts, sent, recv, sent_bytes, recv_bytes) in [
            // 分钟行（19 字符）带字节总量：直接取该列
            ("2026-10-28T03:10:00", Some(5_i64), Some(7_i64), Some(300_i64), Some(420_i64)),
            ("2026-10-28T03:11:00", Some(2), Some(4), Some(120), Some(240)),
            // 分钟行只剩峰值（旧行）：退回峰值 ×60
            ("2026-10-28T03:12:00", Some(-3), Some(4), None, None), // -180 / 240
            // 原始行（带小数秒与时区后缀）：原样
            ("2026-10-29T05:10:30.123456+00:00", Some(9), Some(11), None, None),
            ("2026-10-29T05:10:31.123456+00:00", None, Some(13), None, None),
            ("2026-10-30T05:10:30.123456+00:00", Some(20), Some(1), None, None),
            ("2026-10-30T05:10:31.123456+00:00", Some(-5), Some(2), None, None),
        ] {
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps, net_sent_bytes, net_recv_bytes) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![ts, sent, recv, sent_bytes, recv_bytes],
            )
            .unwrap();
        }

        let days = daily_network_traffic(&conn, "2026-10-27T00:00:00").unwrap();
        let (sent, recv) = days
            .iter()
            .fold((0_u64, 0_u64), |acc, d| (acc.0 + d.sent, acc.1 + d.recv));
        // 字节总量：300+120+(-180)=240，原始行 9+20-5=24 → 264
        assert_eq!(sent, 264, "分桶不得丢数据（含 NULL 记 0、负值抵消）");
        // 字节总量：420+240+240=900，原始行 11+13+1+2=27 → 927
        assert_eq!(recv, 927);
    }

    /// 降采样前后总量一致（本次验收的核心）：同一批原始 1Hz 行，直接求和与
    /// 「先降采样成分钟行、再求和」必须得到完全相同的字节总量与日分布。
    #[test]
    fn downsample_preserves_traffic_total() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("net_conserve.db");
        let cfg = StorageConfig {
            db_path: db.to_string_lossy().into_owned(),
            retention_days: 30,
            event_retention_days: 7,
            hot_retention_days: 1,
        };
        // 先建库：Logger::new 负责建表（原始行随后直连插入，模拟既有历史数据）
        let _ = Logger::new(&cfg).unwrap();

        // 冷区（2 天前）两分钟：每分钟 2 笔，值刻意不等，验证 SUM 而非 MAX
        // 第 1 分钟：100 + 300 = 400 B；第 2 分钟：7 + 900 = 907 B
        use chrono::Timelike as _;
        let base = (Utc::now() - ChronoDuration::days(2))
            .with_minute(0)
            .unwrap()
            .with_second(0)
            .unwrap();
        let seed_ts = |m: i64, s: u32| {
            (base + ChronoDuration::minutes(m))
                .with_second(s)
                .unwrap()
                .format("%Y-%m-%dT%H:%M:%S%.9f+00:00")
                .to_string()
        };
        let rows: Vec<(String, i64, i64)> = vec![
            (seed_ts(0, 0), 100, 10),
            (seed_ts(0, 30), 300, 20),
            (seed_ts(1, 0), 7, 1),
            (seed_ts(1, 30), 900, 2),
        ];
        let seed = Connection::open(&db).unwrap();
        for (ts, sent, recv) in &rows {
            seed.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
                params![ts, sent, recv],
            )
            .unwrap();
        }
        drop(seed);

        // 降采样前的总量（原始 1Hz 行求和）
        let before = {
            let conn = Connection::open(&db).unwrap();
            sum_network_traffic_detail(&conn, "1970-01-01T00:00:00", "2100-01-01T00:00:00").unwrap()
        };
        assert_eq!((before.sent, before.recv), (1307, 33), "原始行求和");
        assert!(!before.estimated, "原始行是精确值");

        // 降采样 → 分钟行
        let logger = Logger::new(&cfg).unwrap();
        assert_eq!(logger.downsample_cold_samples_all(1).unwrap(), 2, "应聚出 2 个分钟行");

        // 降采样后的总量：必须与降采样前一致（SUM 口径，不是 MAX）
        let after = {
            let conn = Connection::open(&db).unwrap();
            let (peak_max, _): (i64, i64) = conn
                .query_row(
                    "SELECT COALESCE(MAX(net_sent_bps), 0), COALESCE(MAX(net_recv_bps), 0) FROM samples",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(peak_max, 900, "峰值列仍保留 MAX 语义（速率展示用）");
            sum_network_traffic_detail(&conn, "1970-01-01T00:00:00", "2100-01-01T00:00:00").unwrap()
        };
        assert_eq!(
            (after.sent, after.recv),
            (before.sent, before.recv),
            "降采样前后字节总量必须一致"
        );
        assert!(!after.estimated, "新降采样行有字节总量，是精确值而非估算");

        // 历史每日口径也必须收敛到同一总量
        let conn = Connection::open(&db).unwrap();
        let days = daily_network_traffic(&conn, "1970-01-01T00:00:00").unwrap();
        let sent: u64 = days.iter().map(|d| d.sent).sum();
        let recv: u64 = days.iter().map(|d| d.recv).sum();
        assert_eq!((sent, recv), (1307, 33), "每日口径与窗口口径必须一致");
        drop(conn);
        drop(logger);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// 增量扫描只加窗口内的新行，并越过「新 id、旧时间」的历史回填。
    /// 查询计划必须走 INTEGER PRIMARY KEY，不能退回 timestamp 索引。
    #[test]
    fn sum_after_id_skips_rewritten_history_and_uses_primary_key() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("after_id.db");
        let _logger = Logger::new(&StorageConfig {
            db_path: db.to_string_lossy().into_owned(),
            retention_days: 30,
            event_retention_days: 7,
            hot_retention_days: 0,
        })
        .unwrap();
        let conn = Connection::open(&db).unwrap();
        for (ts, sent, recv) in [
            ("2026-12-01T00:00:01.000000+00:00", 999_i64, 1_i64),
            ("2026-12-03T00:00:01.000000+00:00", 10_i64, 20_i64),
        ] {
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
                params![ts, sent, recv],
            )
            .unwrap();
        }

        let start = "2026-12-03T00:00:00+00:00";
        let end = "2026-12-03T00:00:10+00:00";
        let first = sum_network_traffic_after_id(&conn, start, end, 0).unwrap();
        assert_eq!((first.sent, first.recv), (10, 20));
        assert!(!first.estimated);
        assert_eq!(first.max_id, 2, "水位要越过窗口外的历史行");

        // 模拟降采样：新 id、旧 timestamp，字节量不得再计入今日。
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps, net_sent_bytes, net_recv_bytes) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params!["2026-12-01T00:00:00", 999_i64, 1_i64, 999_i64, 1_i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, ?3)",
            params!["2026-12-03T00:00:02.000000+00:00", 7_i64, 8_i64],
        )
        .unwrap();
        let second = sum_network_traffic_after_id(&conn, start, end, first.max_id).unwrap();
        assert_eq!((second.sent, second.recv), (7, 8), "历史回填行不能加进今日");
        assert!(second.max_id > first.max_id);

        let plan = {
            let sql = format!("EXPLAIN QUERY PLAN {}", traffic_after_id_sql(true));
            let mut stmt = conn.prepare(&sql).unwrap();
            let detail_col = stmt.column_count() - 1;
            let mut rows = stmt.query([]).unwrap();
            let mut plan = String::new();
            while let Some(row) = rows.next().unwrap() {
                let detail: String = row.get(detail_col).unwrap();
                plan.push_str(&detail);
                plan.push('\n');
            }
            plan
        };
        assert!(
            plan.contains("PRIMARY KEY"),
            "增量扫描应走主键，实际计划:\n{plan}"
        );

        let snap = snapshot_week_and_today_traffic(
            &conn,
            "2026-12-01T00:00:00+00:00",
            "2026-12-03T00:00:00+00:00",
            end,
        )
        .unwrap();
        assert_eq!((snap.today_sent, snap.today_recv), (17, 28));
        assert_eq!(
            (snap.before_sent, snap.before_recv),
            (1998, 2),
            "今日零点前的原始行与分钟行都算进基准，且只算一次"
        );
        assert!(!snap.today_estimated);
        assert!(!snap.before_estimated);
        assert_eq!(snap.max_id, 4);
        let detail = sum_network_traffic_detail(&conn, start, end).unwrap();
        assert_eq!((detail.sent, detail.recv), (17, 28));

        drop(conn);
        drop(_logger);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// 跨本地日边界分桶：当地日边界两侧的行必须落进**不同**本地日。
    ///
    /// 本测试不写死时区——边界由 [`local_day_bounds`] 现算，因此 UTC+5:30 / UTC+5:45
    /// 这类半小时时区同样适用；旧的 `substr(timestamp,1,13)` UTC 小时桶在这一场景会把
    /// 相邻两个本地日的流量并成一天（本次要修的实测缺陷）。
    #[test]
    fn daily_traffic_splits_at_local_midnight() {
        let conn = daily_traffic_conn();
        let day = NaiveDate::from_ymd_opt(2026, 10, 30).unwrap();
        let (start, end) = local_day_bounds(day).unwrap();
        // 夏令时切换日可能是 23 或 25 小时，故只断言区间而非定值
        assert!(
            (23..=25).contains(&(end - start).num_hours()),
            "本地日区间应为 23~25 小时，实际 {} 小时",
            (end - start).num_hours()
        );

        // 边界前一秒 → 前一天；边界当秒 → 当天
        let prev = start - ChronoDuration::seconds(1);
        for (ts, sent) in [((prev).to_rfc3339(), 100_i64), (start.to_rfc3339(), 200)] {
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, 0)",
                params![ts, sent],
            )
            .unwrap();
        }

        let since = (prev - ChronoDuration::days(1)).to_rfc3339();
        let days = daily_network_traffic(&conn, &since).unwrap();
        assert_eq!(days.len(), 2, "边界两侧必须分进两个本地日，不能并成一天");
        let by_day: std::collections::HashMap<NaiveDate, u64> =
            days.iter().map(|d| (d.date, d.sent)).collect();
        assert_eq!(by_day.get(&day).copied(), Some(200), "边界当秒属于当天");
        assert_eq!(
            by_day.get(&(day - ChronoDuration::days(1))).copied(),
            Some(100),
            "边界前一秒属于前一天（按 UTC 小时桶会错归到当天）"
        );
    }

    /// 分桶等价性：逐行按本地时区映射出的日期分组，必须与 [`daily_network_traffic`]
    /// 的结果逐日逐字节一致。
    ///
    /// 用 15 分钟粒度铺满连续两天（跨 UTC 零点），在半小时时区里能覆盖到
    /// 「本地日边界落在 UTC 小时中间」的场景——旧小时桶实现在那里会偏高偏低。
    #[test]
    fn daily_traffic_matches_per_row_local_date() {
        let conn = daily_traffic_conn();
        let base = Utc.with_ymd_and_hms(2026, 10, 29, 0, 0, 0).unwrap();
        let mut expected: std::collections::HashMap<NaiveDate, u64> = std::collections::HashMap::new();
        for i in 0..192_i64 {
            let ts = base + ChronoDuration::minutes(15 * i);
            // 每行流量刻意各不相同，避免「总量碰巧相等」掩盖分桶错误
            let bytes = (i + 1) as i64;
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, ?2, 0)",
                params![ts.to_rfc3339(), bytes],
            )
            .unwrap();
            *expected
                .entry(ts.with_timezone(&Local).date_naive())
                .or_insert(0) += bytes as u64;
        }

        let days = daily_network_traffic(&conn, "2026-10-29T00:00:00").unwrap();
        let got: std::collections::HashMap<NaiveDate, u64> =
            days.iter().map(|d| (d.date, d.sent)).collect();
        assert_eq!(got, expected, "每日分桶必须与逐行本地日期映射完全一致");
        let total: u64 = days.iter().map(|d| d.sent).sum();
        assert_eq!(total, (1..=192u64).sum::<u64>(), "分桶不得丢数据");
    }

    /// 多天数据：返回按日期升序，且各日 bucket 唯一。
    #[test]
    fn daily_traffic_sorted_ascending() {
        let conn = daily_traffic_conn();
        // 逆序插入，避免依赖插入顺序
        for day in (1..=4).rev() {
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) VALUES (?1, 10, 20)",
                params![format!("2026-09-0{day}T12:00:30.000001+00:00")],
            )
            .unwrap();
        }

        let days = daily_network_traffic(&conn, "2026-09-01T00:00:00").unwrap();
        assert!(!days.is_empty());
        for w in days.windows(2) {
            assert!(w[0].date < w[1].date, "结果必须按本地日期升序");
        }
        let sent: u64 = days.iter().map(|d| d.sent).sum();
        assert_eq!(sent, 40, "4 天 × 10 字节");
    }

    fn make_sample() -> Sample {
        let mut s = Sample::default();
        s.cpu_usage = 45.5;
        s.cpu_per_core = vec![40.0, 50.0];
        s.mem_usage_percent = 60.0;
        s.mem_used_mb = 4096;
        s.mem_total_mb = 8192;
        s.mem_available_mb = 4096;
        s.swap_usage_percent = 10.0;
        s.disk_read_bps = 1024;
        s.disk_write_bps = 2048;
        s.net_sent_bps = 512;
        s.net_recv_bps = 1024;
        s.net_sent_total = 100000;
        s.net_recv_total = 200000;
        s.gpu_usage = Some(30.0);
        s.cpu_temp = Some(55.0);
        s.gpu_temp = Some(60.0);
        s.process_count = 150;
        s.thread_count = 1200;
        s
    }

    fn make_event() -> StutterEvent {
        StutterEvent {
            timestamp: Utc::now(),
            duration_ms: 5000,
            severity: Severity::Major,
            causes: vec!["CPU usage 95.0% > 90.0%".to_string()],
            snapshot: make_sample(),
            culprits: vec![],
            ..Default::default()
        }
    }

    /// F-RC2：系统级信号（disk_busy_percent / disk_avg_io_ms / dpc_percent /
    /// interrupt_percent / context_switches_per_sec）应随 sample 落库 `samples`
    /// 表并回读（PRD §3.2 要求 `ALTER TABLE samples ADD COLUMN ...`）。
    #[test]
    fn logger_persists_sys_signals() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir
            .join("test_sys_signals.db")
            .to_str()
            .unwrap()
            .to_string();
        let config = StorageConfig {
            db_path: db_path.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let mut logger = Logger::new(&config).unwrap();

        let mut s = Sample::default();
        s.disk_busy_percent = 98.0;
        s.disk_avg_io_ms = 12.5;
        s.dpc_percent = 15.0;
        s.interrupt_percent = 18.0;
        s.context_switches_per_sec = 80_000.0;
        logger.write_sample(&s).unwrap();
        logger.flush().unwrap();

        // 回读刚写入的最新 sample
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let row: (f64, f64, f64, f64, i64) = conn
            .query_row(
                "SELECT disk_busy_percent, disk_avg_io_ms, dpc_percent, \
                        interrupt_percent, context_switches_per_sec \
                 FROM samples ORDER BY id DESC LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, f64>(0)?,
                        r.get::<_, f64>(1)?,
                        r.get::<_, f64>(2)?,
                        r.get::<_, f64>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(row.0, 98.0);
        assert_eq!(row.1, 12.5);
        assert_eq!(row.2, 15.0);
        assert_eq!(row.3, 18.0);
        assert_eq!(row.4, 80_000);

        std::fs::remove_dir_all(&dir).ok();
    }

    // --- Logger::new ---

    #[test]
    fn logger_new_creates_database() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_new.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path: db_path.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let result = Logger::new(&config);
        assert!(result.is_ok());

        // Database file should exist
        assert!(std::path::Path::new(&db_path).exists());

        std::fs::remove_dir_all(&dir).ok();
    }

    // --- 时间戳索引（M6 / PRD §3.3）---

    #[test]
    fn logger_new_creates_timestamp_indexes() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir
            .join("test_indexes.db")
            .to_str()
            .unwrap()
            .to_string();
        let config = StorageConfig {
            db_path: db_path.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        // Logger::new 建表 + 迁移 + 建索引后，sqlite_master 里应存在两个时间戳索引
        let logger = Logger::new(&config).unwrap();

        let idx_samples: u32 = logger
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='idx_samples_ts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let idx_events: u32 = logger
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='idx_events_ts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(idx_samples, 1, "samples 时间戳索引应存在");
        assert_eq!(idx_events, 1, "stutter_events 时间戳索引应存在");

        // 幂等：再次打开同一库（已含索引）不应报错
        let logger2 = Logger::new(&config).unwrap();
        let idx_events2: u32 = logger2
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='idx_events_ts'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(idx_events2, 1, "重启后索引应存在且唯一");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_new_creates_tables() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_tables.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path: db_path.clone(),
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let logger = Logger::new(&config).unwrap();

        // Verify tables exist by querying them
        let sample_count: u32 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM samples", [], |row| row.get(0))
            .unwrap();
        let event_count: u32 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM stutter_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(sample_count, 0);
        assert_eq!(event_count, 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    // --- write_sample + flush ---

    #[test]
    fn logger_write_sample_and_flush() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_flush.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let mut logger = Logger::new(&config).unwrap();
        let sample = make_sample();

        logger.write_sample(&sample).unwrap();
        logger.flush().unwrap();

        // Verify data was written
        let count: u32 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM samples", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_write_multiple_samples() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_multi.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let mut logger = Logger::new(&config).unwrap();
        let sample = make_sample();

        for _ in 0..5 {
            logger.write_sample(&sample).unwrap();
        }
        logger.flush().unwrap();

        let count: u32 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM samples", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 5);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_flush_empty_buffer_is_noop() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_empty_flush.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let mut logger = Logger::new(&config).unwrap();
        // Flush with no samples — should succeed without error
        logger.flush().unwrap();

        let count: u32 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM samples", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_write_sample_data_integrity() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_integrity.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let mut logger = Logger::new(&config).unwrap();
        let sample = make_sample();
        logger.write_sample(&sample).unwrap();
        logger.flush().unwrap();

        // Read back and verify cpu_usage
        let cpu: f32 = logger
            .conn
            .query_row("SELECT cpu_usage FROM samples LIMIT 1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(cpu, 45.5);

        let mem_avail: i64 = logger
            .conn
            .query_row(
                "SELECT mem_available_mb FROM samples LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(mem_avail, 4096);

        std::fs::remove_dir_all(&dir).ok();
    }

    // --- write_event ---

    #[test]
    fn logger_write_event() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_event.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let logger = Logger::new(&config).unwrap();
        let event = make_event();
        logger.write_event(&event).unwrap();

        let count: u32 = logger
            .conn
            .query_row(
                "SELECT COUNT(*) FROM stutter_events",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_write_multiple_events() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_multi_event.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let logger = Logger::new(&config).unwrap();
        for _ in 0..3 {
            let event = make_event();
            logger.write_event(&event).unwrap();
        }

        let count: u32 = logger
            .conn
            .query_row(
                "SELECT COUNT(*) FROM stutter_events",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 3);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_write_event_stores_culprits() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir
            .join("test_culprits.db")
            .to_str()
            .unwrap()
            .to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };
        let logger = Logger::new(&config).unwrap();

        let mut ev = make_event();
        ev.culprits = vec![ProcessBrief {
            pid: 42,
            name: "x.exe".into(),
            cpu_usage: 50.0,
            mem_used_mb: 100,
            ..Default::default()
        }];
        logger.write_event(&ev).unwrap();

        let culprits_json: String = logger
            .conn
            .query_row(
                "SELECT culprits FROM stutter_events ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            culprits_json.contains("x.exe"),
            "culprits 应写入 culprits 列: {}",
            culprits_json
        );
        assert!(culprits_json.contains("42"));

        std::fs::remove_dir_all(&dir).ok();
    }

    // --- event_count_today ---

    #[test]
    fn logger_event_count_today_zero() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_count_zero.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let logger = Logger::new(&config).unwrap();
        let count = logger.event_count_today().unwrap();
        assert_eq!(count, 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_event_count_today_matches_written() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_count_match.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let logger = Logger::new(&config).unwrap();
        for _ in 0..3 {
            logger.write_event(&make_event()).unwrap();
        }

        let count = logger.event_count_today().unwrap();
        assert_eq!(count, 3);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// 构建自伤（2026-10-16 治理）：`build_induced` 随事件落库、可回读，
    /// 且**不计入**「今日卡顿次数」（仍落库可查）。
    #[test]
    fn logger_build_induced_persisted_but_excluded_from_count() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir
            .join("test_build_induced.db")
            .to_str()
            .unwrap()
            .to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30,
            hot_retention_days: 0,
        };

        let logger = Logger::new(&config).unwrap();
        // 1 条普通 + 2 条构建自伤
        logger.write_event(&make_event()).unwrap();
        for _ in 0..2 {
            let mut ev = make_event();
            ev.build_induced = true;
            logger.write_event(&ev).unwrap();
        }

        // 落库 3 条，但 KPI 只算 1 条
        let total: i64 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM stutter_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(total, 3, "build_induced 事件也应落库");
        assert_eq!(logger.event_count_today().unwrap(), 1, "构建自伤不计入 KPI");

        // 列可回读
        let flagged: i64 = logger
            .conn
            .query_row(
                "SELECT COUNT(*) FROM stutter_events WHERE build_induced = 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(flagged, 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    // --- export_csv ---

    #[test]
    fn logger_export_csv_success() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_export_fail.db").to_str().unwrap().to_string();
        let csv_path = dir.join("export.csv").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let mut logger = Logger::new(&config).unwrap();
        logger.write_sample(&make_sample()).unwrap();
        logger.flush().unwrap();

        let from = "2000-01-01T00:00:00+00:00";
        let to = "2100-01-01T00:00:00+00:00";
        let result = logger.export_csv(from, to, &csv_path);
        assert!(result.is_ok(), "CSV export should succeed now that Vec<f32> is handled");

        let content = std::fs::read_to_string(&csv_path).unwrap();
        assert!(content.contains("CPU 使用率")); // 表头已中文化（AGENTS.md：导出表头用中文）
        assert!(content.contains("45.5"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_export_csv_empty_range_no_data() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_export_empty.db").to_str().unwrap().to_string();
        let csv_path = dir.join("export_empty.csv").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30,
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let mut logger = Logger::new(&config).unwrap();
        logger.write_sample(&make_sample()).unwrap();
        logger.flush().unwrap();

        // Date range that excludes our sample — no rows returned,
        // so csv::serialize is never called, and the export should succeed
        let from = "2000-01-01T00:00:00+00:00";
        let to = "2000-01-02T00:00:00+00:00";
        let result = logger.export_csv(from, to, &csv_path);
        assert!(result.is_ok());

        // File may or may not exist when no rows match; either is acceptable
        if std::path::Path::new(&csv_path).exists() {
            let content = std::fs::read_to_string(&csv_path).unwrap();
            let lines: Vec<&str> = content.lines().collect();
            assert!(lines.len() <= 1);
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    // --- cleanup ---

    #[test]
    fn logger_cleanup_removes_old_data() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_cleanup.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 0, // 0 days = everything is old
            event_retention_days: 0, hot_retention_days: 0,
        };

        let mut logger = Logger::new(&config).unwrap();
        logger.write_sample(&make_sample()).unwrap();
        logger.flush().unwrap();

        // Verify data exists before cleanup
        let count_before: u32 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM samples", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count_before, 1);

        logger.cleanup().unwrap();

        let count_after: u32 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM samples", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count_after, 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_cleanup_keeps_recent_data() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("test_cleanup_recent.db").to_str().unwrap().to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 30, // 30 days = recent data stays
            event_retention_days: 30, hot_retention_days: 0, // 测试关闭降采样，保持既有行为口径
        };

        let mut logger = Logger::new(&config).unwrap();
        logger.write_sample(&make_sample()).unwrap();
        logger.flush().unwrap();

        logger.cleanup().unwrap();

        let count: u32 = logger
            .conn
            .query_row("SELECT COUNT(*) FROM samples", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn logger_cleanup_removes_old_events() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir
            .join("test_cleanup_events.db")
            .to_str()
            .unwrap()
            .to_string();
        let config = StorageConfig {
            db_path,
            retention_days: 0,
            event_retention_days: 0, hot_retention_days: 0,
        };

        let logger = Logger::new(&config).unwrap();
        logger.write_event(&make_event()).unwrap();

        let before: u32 = logger
            .conn
            .query_row(
                "SELECT COUNT(*) FROM stutter_events",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(before, 1);

        logger.cleanup().unwrap();

        let after: u32 = logger
            .conn
            .query_row(
                "SELECT COUNT(*) FROM stutter_events",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(after, 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// 【跨任务口径修复 2026-12-02】原始行必须按**字节增量**累加，不能按速率列求和。
    ///
    /// 采集端把 net_*_bps 归一化成了 B/s（增量 / dt），若统计仍对它求和，实际间隔
    /// 不等于 1 秒时会系统性低估真实字节量。这里用「间隔 2s、每次真实 2MB」的场景
    /// 锁定修复：速率列是 1MB/s，但字节增量列是 2MB，累计必须得 6MB 而非 3MB。
    #[test]
    fn raw_rows_sum_byte_delta_not_rate_when_interval_ne_1s() {
        let conn = daily_traffic_conn();
        // 每行：速率 1MB/s（已归一化），本间隔真实字节增量 2MB（间隔 2s）
        for i in 0..3 {
            conn.execute(
                "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps, net_sent_bytes, net_recv_bytes) \
                 VALUES (?1, 1000000, 0, 2000000, 0)",
                params![format!("2026-10-30T05:0{i}:00.500000+00:00")],
            )
            .unwrap();
        }
        let (sent, _recv) =
            sum_network_traffic(&conn, "2026-10-30T05:00:00", "2026-10-30T05:05:00").unwrap();
        assert_eq!(sent, 3 * 2_000_000, "必须按字节增量求和（6MB），不能按速率求和（3MB）");
    }

    /// 老版本写下的原始行没有 net_*_bytes（NULL）：退化为 net_*_bps 兜底。
    ///
    /// 这些行落库时采集端尚未归一化，net_*_bps 恰为字节增量，故兜底是正确的。
    #[test]
    fn legacy_raw_rows_fall_back_to_bps() {
        let conn = daily_traffic_conn();
        conn.execute(
            "INSERT INTO samples (timestamp, net_sent_bps, net_recv_bps) \
             VALUES ('2026-10-30T05:00:00.500000+00:00', 700, 300)",
            [],
        )
        .unwrap();
        let (sent, recv) =
            sum_network_traffic(&conn, "2026-10-30T05:00:00", "2026-10-30T05:05:00").unwrap();
        assert_eq!((sent, recv), (700, 300), "旧原始行应退化为 bps 兜底");
    }
}
