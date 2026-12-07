pub mod compare;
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

        #[arg(long)]
        from: Option<String>,


        #[arg(long)]
        to: Option<String>,


        #[arg(short, long, default_value_t = 100)]
        limit: usize,
    },


    Samples {

        #[arg(long)]
        from: Option<String>,


        #[arg(long)]
        to: Option<String>,


        #[arg(short, long, default_value_t = 1000)]
        limit: usize,
    },


    Analysis {

        #[arg(long)]
        from: Option<String>,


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


    Export {

        #[arg(long)]
        from: String,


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

        Some(Commands::Export { from, to, output }) => {

            let config = find_stutter_core::Config::load("config.toml").unwrap_or_default();
            match find_stutter_core::Logger::new(&config.storage) {
                Ok(logger) => {
                    if let Err(e) = logger.export_csv(from, to, output) {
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
