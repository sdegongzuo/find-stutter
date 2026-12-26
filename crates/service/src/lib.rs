pub mod install;
pub mod service;

pub use install::{ScmError, ScmResult, ServiceStatusInfo};
pub use service::{SERVICE_DISPLAY_NAME, SERVICE_NAME, request_stop, run_foreground, run_scm};

pub use find_stutter_core::elevate::{refresh_service_copy, service_copy_dir, service_copy_path};

/// SCM dispatcher:被 SCM 以 service-scm 参数拉起时进入
pub fn service_scm_dispatch(args: Vec<std::ffi::OsString>) -> anyhow::Result<()> {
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
            // C28/C37: SCM 服务数据库固定为 default_db_path()，忽略外部 --db 覆盖并明确提示
            if let Some(custom_db) = db_arg.as_deref().filter(|s| !s.trim().is_empty()) {
                let fixed = find_stutter_core::security::default_db_path();
                if !find_stutter_core::security::paths_eq_ci(
                    std::path::Path::new(custom_db),
                    &fixed,
                ) {
                    println!(
                        "{}: 忽略自定义 --db {}，SCM 服务固定使用 {}",
                        service::SERVICE_NAME,
                        custom_db,
                        fixed.display()
                    );
                    log::warn!(
                        "service install: --db {} 被忽略，SCM 固定库为 {}",
                        custom_db,
                        fixed.display()
                    );
                }
            }
            let launch_args = build_scm_launch_args();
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

// C28: SCM 注册启动参数固定为 service-scm，不携带 --db，服务在 dispatcher 内强制使用固定库
pub(crate) fn build_scm_launch_args() -> Vec<String> {
    vec!["service-scm".to_string()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c28_scm_launch_args_are_clean_service_scm_only() {
        assert_eq!(build_scm_launch_args(), vec!["service-scm".to_string()]);
    }
}