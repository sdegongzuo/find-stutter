use crate::service::{SERVICE_DISPLAY_NAME, SERVICE_NAME};

#[derive(Debug, thiserror::Error)]
pub enum ScmError {
    #[error("SCM 操作失败: {0}")]
    Win(#[from] windows_service::Error),

    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),

    #[error("服务不存在")]
    NotFound,

    #[error("非 Windows 平台")]
    NotWindows,
}

pub type ScmResult<T> = Result<T, ScmError>;

#[cfg(windows)]
fn ensure_failure_recovery(service: &windows_service::service::Service) {
    use std::time::Duration;
    use windows_service::service::{
        ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod,
    };
    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
        ]),
    };
    match service.update_failure_actions(failure_actions) {
        Ok(()) => {
            log::info!("service 失败恢复策略已配置（崩溃后 5s/10s/30s 自动重启）");
        }
        Err(e) => {
            log::warn!("service 失败恢复策略配置失败（忽略，不影响安装）: {}", e);
        }
    }
}

pub(crate) fn install_with(launch_args: &[&str]) -> ScmResult<Option<std::path::PathBuf>> {
    let exe_path = &crate::service_copy_path();
    let refresh =
        || crate::refresh_service_copy().map_err(|e| ScmError::Io(std::io::Error::other(e)));
    #[cfg(windows)]
    {
        use std::time::Duration;
        use windows_service::service::{
            ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState,
        };
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CREATE_SERVICE | ServiceManagerAccess::CONNECT,
        )?;

        let info = ServiceInfo {
            name: SERVICE_NAME.into(),
            display_name: SERVICE_DISPLAY_NAME.into(),
            service_type: windows_service::service::ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe_path.to_path_buf(),
            launch_arguments: launch_args.iter().map(std::ffi::OsString::from).collect(),
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };

        let prepared = !exe_path.try_exists()?;
        if prepared {
            refresh()?;
        }
        match manager.create_service(&info, ServiceAccess::CHANGE_CONFIG) {
            Ok(service) => {
                if !prepared {
                    refresh()?;
                }
                log::info!(
                    "service 已首次注册: {} (path={})",
                    SERVICE_NAME,
                    exe_path.display()
                );

                ensure_failure_recovery(&service);

                let start_handle = manager.open_service(SERVICE_NAME, ServiceAccess::START)?;
                start_handle.start(&[] as &[&str])?;
                log::info!("service 已启动");
                Ok(None)
            }
            Err(e) => {
                if !is_service_exists_error(&e) {
                    return Err(ScmError::Io(std::io::Error::other(format!(
                        "create_service 失败(exe={}): {e}",
                        exe_path.display()
                    ))));
                }

                let existing = manager
                    .open_service(
                        SERVICE_NAME,
                        ServiceAccess::CHANGE_CONFIG
                            | ServiceAccess::QUERY_CONFIG
                            | ServiceAccess::QUERY_STATUS
                            | ServiceAccess::START
                            | ServiceAccess::STOP,
                    )
                    .map_err(|e| {
                        ScmError::Io(std::io::Error::other(format!("open_service 失败: {e}")))
                    })?;

                let current_cfg = existing.query_config()?;
                let current_path = current_cfg.executable_path.clone();
                // 总是 change_config(幂等):crate 的 query_config 不回传启动参数,
                // 只对比路径会漏掉参数变化(如首次加 service-scm 前缀)
                log::info!(
                    "service binary 需升级: {} → {}",
                    current_path.display(),
                    exe_path.display()
                );
                let mut state = existing.query_status()?.current_state;
                if matches!(state, ServiceState::StartPending) {
                    for _ in 0..40 {
                        std::thread::sleep(Duration::from_millis(250));
                        state = existing.query_status()?.current_state;
                        if matches!(state, ServiceState::Running | ServiceState::Stopped) {
                            break;
                        }
                    }
                }
                let was_active = matches!(
                    state,
                    ServiceState::Running
                        | ServiceState::Paused
                        | ServiceState::StopPending
                );
                if matches!(state, ServiceState::Running | ServiceState::Paused) {
                    log::info!("service 在跑或已暂停，先停再换 binary");
                    let _ = existing.stop();
                }
                if was_active {
                    for _ in 0..40 {
                        std::thread::sleep(Duration::from_millis(250));
                        let s = existing.query_status()?;
                        state = s.current_state;
                        if matches!(state, ServiceState::Stopped) {
                            break;
                        }
                    }
                }
                // 服务已停,副本文件此刻不被锁定,调用方传入的刷新回调可安全替换
                if existing.query_status()?.current_state != ServiceState::Stopped {
                    return Err(ScmError::Io(std::io::Error::other("服务未停止")));
                }
                if !prepared {
                    refresh()?;
                }
                existing.change_config(&info).map_err(|e| {
                    ScmError::Io(std::io::Error::other(format!(
                        "change_config 失败(旧={} 新={}): {e}",
                        current_path.display(),
                        exe_path.display()
                    )))
                })?;
                ensure_failure_recovery(&existing);

                existing.start(&[] as &[&str])?;
                Ok(Some(current_path))
            }
        }
    }
    #[cfg(not(windows))]
    {
        Err(ScmError::NotWindows)
    }
}

#[cfg(windows)]
fn is_service_exists_error(e: &windows_service::Error) -> bool {
    use windows_service::Error;
    if let Error::Winapi(io_err) = e {
        io_err.raw_os_error() == Some(1073)
    } else {
        false
    }
}

pub fn uninstall() -> ScmResult<()> {
    #[cfg(windows)]
    {
        use windows_service::service::ServiceAccess;
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = manager
            .open_service(SERVICE_NAME, ServiceAccess::DELETE)
            .map_err(|_| ScmError::NotFound)?;
        service.delete()?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(ScmError::NotWindows)
    }
}

pub fn start() -> ScmResult<()> {
    #[cfg(windows)]
    {
        use windows_service::service::ServiceAccess;
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = manager
            .open_service(SERVICE_NAME, ServiceAccess::START)
            .map_err(|_| ScmError::NotFound)?;
        service.start(&[] as &[&str])?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(ScmError::NotWindows)
    }
}

pub fn stop() -> ScmResult<()> {
    #[cfg(windows)]
    {
        use windows_service::service::ServiceAccess;
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = manager
            .open_service(SERVICE_NAME, ServiceAccess::STOP)
            .map_err(|_| ScmError::NotFound)?;
        service.stop()?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        Err(ScmError::NotWindows)
    }
}

pub fn restart() -> ScmResult<()> {
    const WAIT_STEP_MS: u64 = 100;
    const WAIT_MAX_STEPS: usize = 200;

    let state = status()?;
    if state == ServiceStatusInfo::NotFound {
        return Err(ScmError::NotFound);
    }
    if state == ServiceStatusInfo::Stopped {
        return start();
    }

    if state == ServiceStatusInfo::Running {
        stop()?;
    }

    let mut stopped = false;
    let mut asked_again = false;
    for _ in 0..WAIT_MAX_STEPS {
        let now = status()?;
        match now {
            ServiceStatusInfo::Stopped => {
                stopped = true;
                break;
            }
            ServiceStatusInfo::Running if !asked_again => {
                asked_again = true;
                let _ = stop();
            }
            _ => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(WAIT_STEP_MS));
    }
    if !stopped {
        return Err(ScmError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "服务 20s 内未停止（可能卡在 StopPending）",
        )));
    }
    start()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceStatusInfo {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
    NotFound,
}

pub fn status() -> ScmResult<ServiceStatusInfo> {
    #[cfg(windows)]
    {
        use windows_service::service::{ServiceAccess, ServiceState};
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            Ok(s) => s,
            Err(_) => return Ok(ServiceStatusInfo::NotFound),
        };
        let status = service.query_status()?;
        Ok(match status.current_state {
            ServiceState::Stopped => ServiceStatusInfo::Stopped,
            ServiceState::StartPending => ServiceStatusInfo::StartPending,
            ServiceState::StopPending => ServiceStatusInfo::StopPending,
            ServiceState::Running => ServiceStatusInfo::Running,
            ServiceState::ContinuePending => ServiceStatusInfo::ContinuePending,
            ServiceState::PausePending => ServiceStatusInfo::PausePending,
            ServiceState::Paused => ServiceStatusInfo::Paused,
        })
    }
    #[cfg(not(windows))]
    {
        Err(ScmError::NotWindows)
    }
}

pub fn status_to_string(s: &ServiceStatusInfo) -> String {
    match s {
        ServiceStatusInfo::Stopped => "Stopped (未运行)".to_string(),
        ServiceStatusInfo::StartPending => "Start Pending (正在启动)".to_string(),
        ServiceStatusInfo::StopPending => "Stop Pending (正在停止)".to_string(),
        ServiceStatusInfo::Running => "Running (运行中)".to_string(),
        ServiceStatusInfo::ContinuePending => "Continue Pending".to_string(),
        ServiceStatusInfo::PausePending => "Pause Pending".to_string(),
        ServiceStatusInfo::Paused => "Paused".to_string(),
        ServiceStatusInfo::NotFound => "Not Found (服务未注册)".to_string(),
    }
}
