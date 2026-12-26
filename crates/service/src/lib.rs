pub mod install;
pub mod service;

pub use install::{ScmError, ScmResult, ServiceStatusInfo};
pub use service::{SERVICE_DISPLAY_NAME, SERVICE_NAME, request_stop, run_foreground, run_scm};

pub use find_stutter_core::elevate::{refresh_service_copy, service_copy_dir, service_copy_path};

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
    let owner_sid = parse_owner_sid_arg(rest);

    match sub {
        "install" | "install-start" => {
            // C28: SCM 拉起副本时第一个参数必须是 service-scm，且 --db 始终解析为绝对路径，避免服务在 System32 下写偏数据库
            let exe = std::env::current_exe().ok();
            let cwd = std::env::current_dir().ok();
            let launch_args =
                build_scm_launch_args(db_arg.as_deref(), exe.as_deref(), cwd.as_deref());
            let launch_refs: Vec<&str> = launch_args.iter().map(|s| s.as_str()).collect();
            let previous = install::install_with(&launch_refs, owner_sid.as_deref())?;
            if let Some(old) = previous {
                find_stutter_core::elevate::cleanup_legacy_copy(&old);
            }
            println!("Service installed and started: {}", service::SERVICE_NAME);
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
            println!(
                "{} ({})",
                install::status_to_string(&s),
                service::SERVICE_NAME
            );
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

fn parse_owner_sid_arg(rest: &[std::ffi::OsString]) -> Option<String> {
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let a = a.to_string_lossy();
        if a == "--owner-sid" {
            return it.next().map(|v| v.to_string_lossy().into_owned());
        }
        if let Some(v) = a.strip_prefix("--owner-sid=") {
            return Some(v.to_string());
        }
    }
    None
}

// C28: 组装传递给 SCM 的启动参数，无论是否显式传 --db 或传入相对路径，都转成绝对路径
pub(crate) fn build_scm_launch_args(
    db_arg: Option<&str>,
    exe_path: Option<&std::path::Path>,
    cwd: Option<&std::path::Path>,
) -> Vec<String> {
    let resolved_db = match db_arg.filter(|s| !s.trim().is_empty()) {
        Some(raw) => find_stutter_core::Config::resolve_db_path_for_exe(
            std::path::Path::new(raw),
            exe_path,
            cwd,
        )
        .to_string_lossy()
        .into_owned(),
        None => {
            find_stutter_core::Config::load_or_default_with("config.toml", exe_path, cwd)
                .storage
                .db_path
        }
    };
    vec!["service-scm".to_string(), "--db".to_string(), resolved_db]
}

#[cfg(test)]
mod tests {
    use super::*;

    // 安全边界：service-install / service-install-start 绝不会把相对路径原样注册到 SCM，统一锚定到 ProgramData
    #[test]
    fn c28_build_scm_launch_args_never_passes_relative_db_path() {
        let exe_dir = std::env::temp_dir().join("find_stutter_svc_c28_portable");
        let other_cwd = std::env::temp_dir().join("find_stutter_svc_c28_other");
        let exe = exe_dir.join("find-stutter.exe");

        let with_rel = build_scm_launch_args(Some("stutter.db"), Some(&exe), Some(&other_cwd));
        assert_eq!(with_rel[0], "service-scm");
        assert_eq!(with_rel[1], "--db");
        assert!(std::path::Path::new(&with_rel[2]).is_absolute());
        assert_eq!(
            std::path::PathBuf::from(&with_rel[2]),
            find_stutter_core::security::default_db_path()
        );

        let without_arg = build_scm_launch_args(None, Some(&exe), Some(&other_cwd));
        assert_eq!(without_arg[0], "service-scm");
        assert_eq!(without_arg[1], "--db");
        assert!(std::path::Path::new(&without_arg[2]).is_absolute());
        assert_eq!(
            std::path::PathBuf::from(&without_arg[2]),
            find_stutter_core::security::default_db_path()
        );
    }
}
