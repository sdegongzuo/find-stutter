pub mod compare;
pub mod diagnose;
pub mod resource_cmd;
pub mod elevate;
pub mod maintenance;
pub mod process_snapshot;
pub mod query;
pub mod service_status;
pub mod timeparse;
pub mod upgrade;

use clap::{Parser, Subcommand};


#[derive(Parser, Debug)]
#[command(
    name = "find-stutter",
    about = "系统卡顿监控：无参数启动 GUI 悬浮窗（自动确保后台服务在跑）；子命令面向 agent 的 JSON 查询 / CSV 导出 / 升级",
    version
)]
pub struct Cli {

    #[command(subcommand)]
    pub command: Option<Commands>,
}


#[derive(Subcommand, Debug)]
pub enum Commands {

    Run,


    Events {

        /// C2: 起始时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        from: Option<String>,


        /// C2: 结束时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        to: Option<String>,


        #[arg(short, long, default_value_t = 100)]
        limit: usize,
    },


    Samples {

        /// C2: 起始时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        from: Option<String>,


        /// C2: 结束时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        to: Option<String>,


        #[arg(short, long, default_value_t = 1000)]
        limit: usize,
    },


    Analysis {

        /// C2: 起始时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        from: Option<String>,


        /// C2: 结束时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        to: Option<String>,
    },


    Query {

        sql: String,


        #[arg(long)]
        db: Option<String>,
    },


    Config,


    Status,


    Process {

        #[arg(short, long, default_value_t = 10)]
        limit: usize,
    },


    /// 无头多组资源对比（支持 --a/--b 或 --group NAME=SPEC，或 --from-window 读取当前浮窗）
    Compare {
        /// A 组目标（可重复，支持应用名、进程名、pid:1234、app:chrome、proc:node.exe）
        #[arg(long = "a", action = clap::ArgAction::Append)]
        group_a: Vec<String>,

        /// B 组目标（可重复）
        #[arg(long = "b", action = clap::ArgAction::Append)]
        group_b: Vec<String>,

        /// 任意多组目标，格式 NAME=SPEC（可重复，例如 --group C=docker --group C=wsl）
        #[arg(short = 'g', long = "group", action = clap::ArgAction::Append)]
        groups: Vec<String>,

        /// 采样时长（如 3s、10s、500ms、1m）
        #[arg(short = 'd', long, default_value = "3s")]
        duration: String,

        /// 采样间隔（如 1s、500ms）
        #[arg(short = 'i', long, default_value = "1s")]
        interval: String,

        /// 输出视角（diff 或 total）
        #[arg(long, default_value = "diff")]
        mode: String,

        /// 在 JSON 中包含完整的时间对齐原始序列
        #[arg(long)]
        series: bool,

        /// 读取当前正在运行的对比浮窗快照，不启动新采样
        #[arg(long)]
        from_window: bool,
    },

    /// 无头系统资源诊断：读取当前内核池/System 句柄，给出归因与可执行处置建议（JSON）
    Diagnose,

    /// C2: 对一个正在运行的进程抓一次深层资源快照。--handles 才扫描全机句柄类型；--save 以 phase=manual 落盘
    ResourceInspect {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        handles: bool,
        #[arg(long)]
        save: bool,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 最近的资源异常。不带 --from/--to 时为最近 24 小时；不带时区按本机本地时间（Asia/Shanghai）解析
    ResourceEvents {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        kind: Option<String>,
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 一次资源异常的进程、父子关系和起止峰值
    ResourceEvent {
        id: i64,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 一次资源异常里各进程的增长排名
    ResourceRank {
        id: i64,
        #[arg(long, default_value = "handles")]
        metric: String,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 一次资源异常的进程树。子树峰值按同一采样时刻相加
    ResourceTree {
        id: i64,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 某个进程实例在异常期间的资源曲线
    ResourceSeries {
        id: i64,
        #[arg(long)]
        instance: Option<i64>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        created: Option<u64>,
        /// C2: 把同一次异常的各段按时间拼成一条去重后的秒级序列
        #[arg(long)]
        chain: bool,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 一次资源异常被切开的各段，沿前后段拼成一条
    ResourceChain {
        id: i64,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 异常结束后资源有没有恢复、进程是否已经退出
    ResourceRecovery {
        id: i64,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 分钟历史能查到的时间范围
    HistoryCoverage {
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 一段时间里谁的某项资源涨得最多。不带时区按本机本地时间解析
    HistoryRank {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value = "handles")]
        metric: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(short, long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 某一分钟里各进程的资源统计，不是那一秒的快照。--limit 0 返回这一分钟的全部进程
    HistoryAt {
        #[arg(long)]
        at: String,
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
        /// handles、memory、growth、name 或 pid。默认按句柄从高到低，避免只剩 PID 最小的一段
        #[arg(long, default_value = "handles")]
        sort: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 一个进程实例的分钟曲线。pid 要和创建时间一起用，避免进程号复用串历史
    HistorySeries {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        created: i64,
        #[arg(long, default_value_t = 0)]
        generation: u32,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value = "handles")]
        metric: String,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 两个分钟之间谁涨了、谁退出了、谁没有数据
    HistoryCompare {
        #[arg(long)]
        a: String,
        #[arg(long)]
        b: String,
        #[arg(long, default_value = "handles")]
        metric: String,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 判断一段已采样曲线是尖峰回落、周期回收、持续上涨还是疑似泄漏。--event 看秒级；--from 与 --to 看分钟，没有告警也能查
    ResourceTrend {
        #[arg(long)]
        event: Option<i64>,
        /// C2: 起始时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        from: Option<String>,
        /// C2: 结束时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        instance: Option<i64>,
        #[arg(long, default_value = "commit")]
        metric: String,
        #[arg(long)]
        db: Option<String>,
    },

    /// C2: 综合深度诊断入口：聚合进程身份、跨周期基线、完整异常生命周期、趋势、使用场景、系统影响/卡顿对齐与深层归因
    Investigate {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        pid: Option<u32>,
        #[arg(long)]
        instance: Option<i64>,
        #[arg(long)]
        event: Option<i64>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long, default_value = "commit")]
        metric: String,
        #[arg(long)]
        db: Option<String>,
    },


    Export {

        /// C2: 起始时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        from: String,


        /// C2: 结束时间；不带时区按本机本地时间（Asia/Shanghai）解析，如 "2026-12-14" 或 "2026-12-14 19:00"；带偏移的 RFC3339 按其自身偏移解析
        #[arg(long)]
        to: String,


        #[arg(short, long, default_value = "export.csv")]
        output: String,
    },


    Maintenance {

        #[arg(long)]
        skip_vacuum: bool,
    },


    Upgrade {

        #[arg(long)]
        no_build: bool,
    },
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispatchOutcome {

    LaunchGui,

    Done,
}


pub fn parse_args() -> Cli {
    Cli::parse()
}


pub fn try_parse_args_from<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    Cli::try_parse_from(args)
}


fn dispatch_db_query<F>(f: F) -> anyhow::Result<DispatchOutcome>
where
    F: FnOnce(&rusqlite::Connection) -> anyhow::Result<serde_json::Value>,
{
    let db_path = query::db_path_from_config();
    let conn = query::open_db(std::path::Path::new(&db_path))?;
    let v = f(&conn)?;
    println_json(&v);
    Ok(DispatchOutcome::Done)
}


pub fn dispatch(cli: &Cli) -> anyhow::Result<DispatchOutcome> {
    match &cli.command {
        None | Some(Commands::Run) => Ok(DispatchOutcome::LaunchGui),

        Some(Commands::Events { from, to, limit }) => dispatch_db_query(|conn| {
            query::events_json(conn, from.as_deref(), to.as_deref(), *limit)
        }),

        Some(Commands::Samples { from, to, limit }) => dispatch_db_query(|conn| {
            query::samples_json(conn, from.as_deref(), to.as_deref(), *limit)
        }),

        Some(Commands::Analysis { from, to }) => dispatch_db_query(|conn| {
            query::analysis_json(conn, from.as_deref(), to.as_deref())
        }),


        Some(Commands::Query { sql, db }) => {
            let db_path = db.clone().unwrap_or_else(query::db_path_from_config);
            let conn = query::open_db(std::path::Path::new(&db_path))?;
            let v = query::sql_json(&conn, sql)?;
            println_json(&v);
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::Config) => {
            println_json(&query::config_json());
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::Status) => {
            println_json(&service_status::status_json());
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::Process { limit }) => {
            let v = process_snapshot::snapshot_json(*limit)?;
            println_json(&v);
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::Compare {
            group_a,
            group_b,
            groups,
            duration,
            interval,
            mode,
            series,
            from_window,
        }) => {
            let opts = compare::CompareCliOptions {
                group_a: group_a.clone(),
                group_b: group_b.clone(),
                groups: groups.clone(),
                duration: duration.clone(),
                interval: interval.clone(),
                mode: mode.clone(),
                series: *series,
                from_window: *from_window,
                window_snapshot_path: None,
            };
            let (v, exit_code) = compare::run_compare(&opts)?;
            println_json(&v);
            if exit_code != compare::EXIT_OK {
                std::process::exit(exit_code);
            }
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::Diagnose) => {
            let (v, code) = diagnose::diagnose_json();
            println_json(&v);
            if code != 0 {
                std::process::exit(code);
            }
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::ResourceInspect { pid, handles, save, db }) => {
            println_json(&resource_cmd::inspect(*pid, *handles, *save, db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::ResourceEvents { from, to, name, kind, limit, db }) => {
            let v = resource_cmd::events(resource_cmd::EventsArgs {
                from: from.as_deref(),
                to: to.as_deref(),
                name: name.as_deref(),
                kind: kind.as_deref(),
                limit: *limit,
                db: db.as_deref(),
            })?;
            println_json(&v);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::ResourceEvent { id, db }) => {
            println_json(&resource_cmd::event(*id, db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::ResourceRank { id, metric, db }) => {
            println_json(&resource_cmd::rank(*id, metric, db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::ResourceTree { id, db }) => {
            println_json(&resource_cmd::tree(*id, db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::ResourceSeries { id, instance, pid, created, chain, db }) => {
            println_json(&resource_cmd::series(*id, *instance, *pid, *created, *chain, db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::ResourceChain { id, db }) => {
            println_json(&resource_cmd::chain(*id, db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::ResourceRecovery { id, db }) => {
            println_json(&resource_cmd::recovery(*id, db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::HistoryCoverage { db }) => {
            println_json(&resource_cmd::history_coverage(db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::HistoryRank { from, to, metric, name, limit, db }) => {
            println_json(&resource_cmd::history_rank(resource_cmd::HistoryRangeArgs {
                from: from.as_deref(),
                to: to.as_deref(),
                metric,
                name: name.as_deref(),
                limit: *limit,
                db: db.as_deref(),
            })?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::HistoryAt { at, limit, sort, name, db }) => {
            println_json(&resource_cmd::history_at(at, *limit, sort, name.as_deref(), db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::HistorySeries { pid, created, generation, from, to, metric, db }) => {
            println_json(&resource_cmd::history_series(
                *pid,
                *created,
                *generation,
                from.as_deref(),
                to.as_deref(),
                metric,
                db.as_deref(),
            )?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::HistoryCompare { a, b, metric, db }) => {
            println_json(&resource_cmd::history_compare(a, b, metric, db.as_deref())?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::ResourceTrend { event, from, to, name, pid, instance, metric, db }) => {
            println_json(&resource_cmd::trend(resource_cmd::TrendArgs {
                event: *event,
                from: from.as_deref(),
                to: to.as_deref(),
                name: name.as_deref(),
                pid: *pid,
                instance: *instance,
                metric,
                db: db.as_deref(),
            })?);
            Ok(DispatchOutcome::Done)
        }
        Some(Commands::Investigate { name, pid, instance, event, from, to, metric, db }) => {
            println_json(&resource_cmd::investigate(resource_cmd::InvestigateArgs {
                name: name.as_deref(),
                pid: *pid,
                instance: *instance,
                event: *event,
                from: from.as_deref(),
                to: to.as_deref(),
                metric,
                db: db.as_deref(),
            })?);
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::Export { from, to, output }) => {
            // C2: export_csv 按 UTC RFC3339 字符串比较时间，这里先把本地时间/RFC3339 统一换算成与落库一致的 UTC 串
            let parse_export_bound = |flag: &str, raw: &str| -> String {
                match timeparse::export_bound_utc_rfc3339(raw) {
                    Some(bound) => bound,
                    None => {
                        eprintln!("无法解析 {} \"{}\"（支持 YYYY-MM-DD、YYYY-MM-DD HH:MM[:SS] 按本机本地时间，或带偏移的 RFC3339）", flag, raw);
                        std::process::exit(1);
                    }
                }
            };
            let from_utc = parse_export_bound("--from", from);
            let to_utc = parse_export_bound("--to", to);

            let config = find_stutter_core::Config::load("config.toml").unwrap_or_default();
            match find_stutter_core::Logger::new(&config.storage) {
                Ok(logger) => {
                    if let Err(e) = logger.export_csv(&from_utc, &to_utc, output) {
                        eprintln!("导出失败: {}", e);
                        std::process::exit(1);
                    } else {
                        println!("已导出到 {}", output);
                    }
                }
                Err(e) => {
                    eprintln!("打开数据库失败: {}", e);
                    std::process::exit(1);
                }
            }
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::Maintenance { skip_vacuum }) => {
            maintenance::run(*skip_vacuum)?;
            Ok(DispatchOutcome::Done)
        }

        Some(Commands::Upgrade { no_build }) => {
            let plan = upgrade::plan_upgrade(*no_build, None, None, None)?;
            eprintln!(
                "[upgrade] service exe: {}",
                plan.service_exe.display()
            );
            eprintln!("[upgrade] rtk: {}", plan.rtk.display());
            eprintln!("[upgrade] 仓库根: {}", plan.repo_root.display());
            let ok = upgrade::run_upgrade(&plan)?;
            if ok {
                println!("升级完成：服务已用新构建运行");
            }
            Ok(DispatchOutcome::Done)
        }
    }
}


fn println_json(v: &serde_json::Value) {
    println!("{}", serde_json::to_string(v).unwrap_or_default());
}


#[cfg(test)]
mod cli_help_tests {
    use super::*;

    // C2: 带 --from/--to 的子命令帮助里必须展示时间按本机本地时间（Asia/Shanghai）解析及 RFC3339 自身偏移的说明，Agent 才能直接照用
    #[test]
    fn c2_time_args_doc_is_shown_in_help() {
        for sub in ["events", "samples", "analysis", "export", "resource-trend"] {
            let err = try_parse_args_from(["find-stutter", sub, "--help"])
                .expect_err("--help 应返回展示帮助的 clap 错误");
            let help = err.to_string();
            assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp, "{sub}: {help}");
            assert!(help.contains("--from"), "{sub} 缺少 --from: {help}");
            assert!(help.contains("--to"), "{sub} 缺少 --to: {help}");
            assert!(help.contains("Asia/Shanghai"), "{sub} 缺少本地时区说明: {help}");
            assert!(help.contains("RFC3339"), "{sub} 缺少 RFC3339 说明: {help}");
        }
    }

    #[test]
    // C2: 分段链和整段秒级曲线要能从命令行直接查。
    fn resource_chain_commands_parse() {
        let chain = Cli::try_parse_from(["find-stutter", "resource-chain", "3", "--db", "x.db"]).unwrap();
        match chain.command {
            Some(Commands::ResourceChain { id, db }) => {
                assert_eq!(id, 3);
                assert_eq!(db.as_deref(), Some("x.db"));
            }
            other => panic!("resource-chain parsed as {other:?}"),
        }
        let series = Cli::try_parse_from(["find-stutter", "resource-series", "3", "--chain"]).unwrap();
        match series.command {
            Some(Commands::ResourceSeries { id, chain, .. }) => {
                assert_eq!(id, 3);
                assert!(chain);
            }
            other => panic!("resource-series parsed as {other:?}"),
        }
        let trend = Cli::try_parse_from([
            "find-stutter",
            "resource-trend",
            "--event",
            "7",
            "--name",
            "chrome",
            "--pid",
            "9",
            "--instance",
            "4",
            "--metric",
            "handles",
            "--db",
            "x.db",
        ])
        .unwrap();
        match trend.command {
            Some(Commands::ResourceTrend { event, name, pid, instance, metric, db, from, to }) => {
                assert_eq!(event, Some(7));
                assert_eq!(name.as_deref(), Some("chrome"));
                assert_eq!(pid, Some(9));
                assert_eq!(instance, Some(4));
                assert_eq!(metric, "handles");
                assert_eq!(db.as_deref(), Some("x.db"));
                assert!(from.is_none() && to.is_none());
            }
            other => panic!("resource-trend parsed as {other:?}"),
        }
        // C2: 手动深层快照要从命令行按 PID 抓取，并可选择句柄类型和落盘。
        let inspect = Cli::try_parse_from([
            "find-stutter",
            "resource-inspect",
            "--pid",
            "4321",
            "--handles",
            "--save",
            "--db",
            "x.db",
        ])
        .unwrap();
        match inspect.command {
            Some(Commands::ResourceInspect { pid, handles, save, db }) => {
                assert_eq!(pid, 4321);
                assert!(handles && save);
                assert_eq!(db.as_deref(), Some("x.db"));
            }
            other => panic!("resource-inspect parsed as {other:?}"),
        }
        let range = Cli::try_parse_from([
            "find-stutter",
            "resource-trend",
            "--from",
            "2026-12-15 10:00",
            "--to",
            "2026-12-15 11:00",
        ])
        .unwrap();
        match range.command {
            Some(Commands::ResourceTrend { event, from, to, metric, .. }) => {
                assert!(event.is_none());
                assert_eq!(from.as_deref(), Some("2026-12-15 10:00"));
                assert_eq!(to.as_deref(), Some("2026-12-15 11:00"));
                assert_eq!(metric, "commit");
            }
            other => panic!("resource-trend range parsed as {other:?}"),
        }
    }
}
