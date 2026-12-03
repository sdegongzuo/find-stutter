use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "find-stutter-service",
    about = "find-stutter 后台采集服务（Windows service）",
    long_about = "在后台持续采集系统指标并写入 stutter.db。\n\
                  GUI（find-stutter-overlay）只读此数据库，不做采集。\n\
                  无子命令启动 = 作为 Windows 服务被 SCM 拉起\n\
                  （SCM 启动服务时不传任何参数）。"
)]
pub struct Cli {

    #[arg(long, global = true, default_value = "config.toml")]
    pub config: String,


    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {

    Run,


    Install,


    Uninstall,


    Start,


    Stop,


    Status,


    InstallStart,


    Restart,
}
