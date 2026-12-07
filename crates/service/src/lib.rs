pub mod cli;
pub mod install;
pub mod service;

pub use cli::{Cli, Commands};
pub use install::{ServiceStatusInfo, ScmError, ScmResult};
pub use service::{request_stop, run_foreground, run_scm, SERVICE_DISPLAY_NAME, SERVICE_NAME};


/// 单 exe 发行:服务副本固定安装目录(与 GUI exe 所在位置解耦,
/// 用户把主 exe 放哪、删哪都不影响已注册服务)
pub fn service_copy_dir() -> std::path::PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    base.join("FindStutter")
}

/// 服务副本路径:固定文件名 find-stutter-service.exe,
/// 保持 C8 进程分组边界(服务进程与 GUI 进程按名字区分)
pub fn service_copy_path() -> std::path::PathBuf {
    service_copy_dir().join("find-stutter-service.exe")
}

/// 把主 exe 自身复制为服务副本;版本不同(文件大小或修改时间)则覆盖
fn ensure_service_copy() -> anyhow::Result<std::path::PathBuf> {
    let me = std::env::current_exe()?;
    let dst = service_copy_path();
    let dir = service_copy_dir();

    let need_copy = match std::fs::metadata(&dst) {
        Ok(d) => match std::fs::metadata(&me) {
            Ok(m) => {
                // 大小或修改时间不同 → 新版本,覆盖
                d.len() != m.len()
                    || d.modified().ok().zip(m.modified().ok()).is_some_and(
                        |(a, b)| a != b,
                    )
            }
            Err(_) => false,
        },
        Err(_) => true,
    };

    if need_copy {
        std::fs::create_dir_all(&dir)?;
        // 先写临时文件再改名,服务正在运行旧副本时覆盖会失败
        let tmp = dir.join("find-stutter-service.new.exe");
        std::fs::copy(&me, &tmp)?;
        match std::fs::rename(&tmp, &dst) {
            Ok(()) => {}
            Err(_) => {
                // 旧服务进程还在占用 → 目标是服务运行中,install/start 流程稍后会重启它;
                // 这里直接覆盖失败则保留旧副本,由 install_with 的 change_config 升级流程处理
                let _ = std::fs::remove_file(&dst);
                std::fs::rename(&tmp, &dst).map_err(|e| {
                    anyhow::anyhow!("服务副本替换失败({}): {}", dst.display(), e)
                })?;
            }
        }
        log::info!("服务副本已更新: {}", dst.display());
    }
    Ok(dst)
}

/// SCM dispatcher:被 SCM 以无参数(或 --db <绝对路径>)拉起时进入
pub fn service_scm_dispatch(args: Vec<std::ffi::OsString>) -> anyhow::Result<()> {
    // args 里可能带 --db <path>(来自注册的 launch_arguments)
    service::run_scm_with_args(args)
}

/// 服务管理子命令分发(install/start/stop/status/...)
/// 全部使用服务副本 exe 提权执行,保证 SCM 注册路径与副本一致
pub fn service_cmd_dispatch(cmd: &str, rest: &[std::ffi::OsString]) -> anyhow::Result<()> {
    let sub = cmd.strip_prefix("service-").expect("service- prefix");
    let db_arg = parse_db_arg(rest);

    match sub {
        "install" | "install-start" => {
            // 预复制:服务锁着旧副本时失败不阻断,install_with 停服后经 refresh 回调强制替换
            let copy = match ensure_service_copy() {
                Ok(p) => p,
                Err(_) => {
                    let _ = std::fs::create_dir_all(service_copy_dir());
                    let p = service_copy_path();
                    if !p.exists() {
                        std::fs::copy(std::env::current_exe()?, &p)?;
                    }
                    p
                }
            };
            // SCM 拉起副本时第一个参数必须是 service-scm,否则副本会按无参数 GUI 启动
            let mut launch_args: Vec<String> = vec!["service-scm".to_string()];
            if let Some(db) = db_arg {
                launch_args.push("--db".to_string());
                launch_args.push(db);
            }
            let launch_refs: Vec<&str> = launch_args.iter().map(|s| s.as_str()).collect();
            if sub == "install" {
                install::install_with(&copy, &launch_refs, Some(&refresh_copy_fn)).map_err(anyhow::Error::from)?;
                println!("Service installed: {}", service::SERVICE_NAME);
            } else {
                install::install_with(&copy, &launch_refs, Some(&refresh_copy_fn)).map_err(anyhow::Error::from)?;
                println!("Service installed and started: {}", service::SERVICE_NAME);
            }
            Ok(())
        }
        "uninstall" => {
            install::uninstall().map_err(anyhow::Error::from)?;
            println!("Service uninstalled: {}", service::SERVICE_NAME);
            Ok(())
        }
        "start" => {
            install::start().map_err(anyhow::Error::from)?;
            println!("Service start requested");
            Ok(())
        }
        "stop" => {
            install::stop().map_err(anyhow::Error::from)?;
            println!("Service stop requested");
            Ok(())
        }
        "restart" => {
            install::restart().map_err(anyhow::Error::from)?;
            println!("Service restarted: {}", service::SERVICE_NAME);
            Ok(())
        }
        "status" => {
            let s = install::status().map_err(anyhow::Error::from)?;
            println!("{} ({})", install::status_to_string(&s), service::SERVICE_NAME);
            let code = match s {
                ServiceStatusInfo::Running => 0,
                ServiceStatusInfo::NotFound => 2,
                _ => 1,
            };
            std::process::exit(code);
        }
        _ => anyhow::bail!("未知服务子命令: {}", sub),
    }
}

fn parse_db_arg(rest: &[std::ffi::OsString]) -> Option<String> {
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let a = a.to_string_lossy();
        if a == "--db" {
            return it.next().map(|v| v.to_string_lossy().into_owned());
        }
        if let Some(v) = a.strip_prefix("--db=") {
            return Some(v.to_string());
        }
    }
    None
}

/// 服务停止后由 install_with 调用:此刻副本文件不再被服务进程锁定,强制刷新
fn refresh_copy_fn() -> anyhow::Result<()> {
    let me = std::env::current_exe()?;
    let dst = service_copy_path();
    let tmp = service_copy_dir().join("find-stutter-service.new.exe");
    std::fs::copy(&me, &tmp)?;
    let _ = std::fs::remove_file(&dst);
    std::fs::rename(&tmp, &dst)?;
    log::info!("服务副本已强制刷新: {}", dst.display());
    Ok(())
}
