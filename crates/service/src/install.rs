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

pub(crate) fn install_with(
    launch_args: &[&str],
    owner_sid: Option<&str>,
) -> anyhow::Result<Option<std::path::PathBuf>> {
    let exe_path = crate::service_copy_path();
    let refresh = || crate::refresh_service_copy();
    #[cfg(windows)]
    {
        use std::time::{Duration, Instant};
        use windows_service::service::{
            ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState,
        };
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        let target_db = launch_args
            .windows(2)
            .find_map(|w| (w[0] == "--db").then(|| std::path::PathBuf::from(w[1])))
            .ok_or_else(|| anyhow::anyhow!("服务启动参数缺少 --db"))?;
        find_stutter_core::security::validate_service_db_location(&target_db)?;

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CREATE_SERVICE | ServiceManagerAccess::CONNECT,
        )?;

        let existing = match manager.open_service(
            SERVICE_NAME,
            ServiceAccess::CHANGE_CONFIG
                | ServiceAccess::QUERY_CONFIG
                | ServiceAccess::QUERY_STATUS
                | ServiceAccess::START
                | ServiceAccess::STOP,
        ) {
            Ok(s) => Some(s),
            Err(e) if is_service_missing_error(&e) => None,
            Err(e) => return Err(e.into()),
        };
        let previous_path = existing
            .as_ref()
            .and_then(|s| s.query_config().ok().map(|c| c.executable_path));
        let old_line = find_stutter_core::service_check::query_service_binary_path(SERVICE_NAME)
            .ok()
            .flatten();

        let mut state = existing
            .as_ref()
            .map(|s| s.query_status().map(|v| v.current_state))
            .transpose()?;
        if matches!(state, Some(ServiceState::StartPending)) {
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(250));
                state = existing.as_ref().map(|s| s.query_status().map(|v| v.current_state)).transpose()?;
                if matches!(state, Some(ServiceState::Running | ServiceState::Stopped)) {
                    break;
                }
            }
        }
        let was_active = matches!(
            state,
            Some(ServiceState::Running | ServiceState::Paused | ServiceState::StopPending)
        );
        if let Some(svc) = existing.as_ref() {
            if matches!(state, Some(ServiceState::Running | ServiceState::Paused)) {
                log::info!("service 在跑或已暂停，先停再升级");
                let _ = svc.stop();
            }
            if was_active {
                for _ in 0..40 {
                    std::thread::sleep(Duration::from_millis(250));
                    let s = svc.query_status()?;
                    state = Some(s.current_state);
                    if matches!(state, Some(ServiceState::Stopped)) {
                        break;
                    }
                }
            }
            anyhow::ensure!(
                state == Some(ServiceState::Stopped),
                "旧服务未停止，无法安全升级数据库与副本"
            );
        }

        let backup_path = exe_path.with_file_name("find-stutter-service.exe.bak");
        if exe_path.exists() {
            let _ = std::fs::remove_file(&backup_path);
            std::fs::copy(&exe_path, &backup_path)?;
        }

        let mut prepared: Option<find_stutter_core::migration::PreparedMigration> = None;
        let outcome: anyhow::Result<Option<std::path::PathBuf>> = (|| {
            // 先验证并加固受保护目录；迁移前已停止旧服务，保证源数据库一致
            find_stutter_core::security::secure_service_db_path(&target_db)?;
            if let Some(sid) = owner_sid.filter(|s| !s.trim().is_empty()) {
                find_stutter_core::security::set_service_owner_sid(&target_db, sid)?;
            }
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
                .unwrap_or_default();
            if let Some(legacy) = find_stutter_core::migration::find_legacy_db(&exe_dir, &target_db) {
                prepared = find_stutter_core::migration::prepare_legacy_migration(&target_db, &legacy)?;
            }
            // 迁移产生的新文件重新校验身份并施加 ACL
            find_stutter_core::security::secure_service_db_path(&target_db)?;

            let info = ServiceInfo {
                name: SERVICE_NAME.into(),
                display_name: SERVICE_DISPLAY_NAME.into(),
                service_type: windows_service::service::ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: exe_path.clone(),
                launch_arguments: launch_args.iter().map(std::ffi::OsString::from).collect(),
                dependencies: vec![],
                account_name: None,
                account_password: None,
            };
            refresh()?;
            if let Some(svc) = existing.as_ref() {
                svc.change_config(&info).map_err(|e| {
                    anyhow::anyhow!("change_config 失败: {e}")
                })?;
                ensure_failure_recovery(svc);
                svc.start(&[] as &[&str])?;
            } else {
                let svc = match manager.create_service(
                    &info,
                    ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
                ) {
                    Ok(s) => s,
                    Err(e) if is_service_exists_error(&e) => {
                        let s = manager.open_service(
                            SERVICE_NAME,
                            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
                        )?;
                        s.change_config(&info)?;
                        s
                    }
                    Err(e) => return Err(e.into()),
                };
                ensure_failure_recovery(&svc);
                svc.start(&[] as &[&str])?;
            }
            // 启动后验证 SCM 注册路径、运行进程身份及目标数据库写入/历史记录
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut last_err: String;
            loop {
                let verify = find_stutter_core::service_check::verify_service_running(&exe_path, &target_db)
                    .and_then(|_| {
                        find_stutter_core::migration::verify_service_database(
                            &target_db,
                            prepared.as_ref().map(|p| p.expected_counts.as_slice()),
                        )
                    });
                match verify {
                    Ok(()) => break,
                    Err(e) => last_err = e.to_string(),
                }
                if Instant::now() >= deadline {
                    anyhow::bail!(
                        "服务启动后校验失败: {}",
                        last_err
                    );
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Ok(previous_path.clone())
        })();

        match outcome {
            Ok(prev) => {
                if let Some(m) = prepared.take() {
                    m.finalize();
                }
                let _ = std::fs::remove_file(&backup_path);
                Ok(prev)
            }
            Err(e) => {
                if let Err(re) = rollback_install(
                    &manager,
                    existing.as_ref(),
                    old_line.as_deref(),
                    was_active,
                    &backup_path,
                    &exe_path,
                    prepared.take(),
                ) {
                    log::error!("升级回滚失败: {re}");
                }
                Err(e)
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (launch_args, owner_sid, exe_path, refresh);
        anyhow::bail!("非 Windows 平台")
    }
}

#[cfg(windows)]
fn is_service_missing_error(e: &windows_service::Error) -> bool {
    if let windows_service::Error::Winapi(io_err) = e {
        matches!(io_err.raw_os_error(), Some(1060))
    } else {
        false
    }
}

#[cfg(windows)]
fn rollback_install(
    manager: &windows_service::service_manager::ServiceManager,
    existing: Option<&windows_service::service::Service>,
    old_line: Option<&str>,
    was_active: bool,
    backup_path: &std::path::Path,
    exe_path: &std::path::Path,
    migration: Option<find_stutter_core::migration::PreparedMigration>,
) -> anyhow::Result<()> {
    use std::time::{Duration, Instant};
    use windows_service::service::{
        ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState,
    };
    if let Ok(svc) = manager.open_service(
        SERVICE_NAME,
        ServiceAccess::STOP
            | ServiceAccess::QUERY_STATUS
            | ServiceAccess::CHANGE_CONFIG
            | ServiceAccess::START
            | ServiceAccess::DELETE,
    ) {
        if let Ok(st) = svc.query_status()
            && matches!(
                st.current_state,
                ServiceState::Running | ServiceState::Paused | ServiceState::StopPending | ServiceState::StartPending
            )
        {
            let _ = svc.stop();
            let deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < deadline {
                if svc.query_status().is_ok_and(|s| s.current_state == ServiceState::Stopped) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        if existing.is_some() {
            if let Some(line) = old_line {
                let args = find_stutter_core::service_check::parse_command_line(line);
                if let Some((old_exe, old_args)) = args.split_first() {
                    let info = ServiceInfo {
                        name: SERVICE_NAME.into(),
                        display_name: SERVICE_DISPLAY_NAME.into(),
                        service_type: windows_service::service::ServiceType::OWN_PROCESS,
                        start_type: ServiceStartType::AutoStart,
                        error_control: ServiceErrorControl::Normal,
                        executable_path: std::path::PathBuf::from(old_exe),
                        launch_arguments: old_args.iter().map(std::ffi::OsString::from).collect(),
                        dependencies: vec![],
                        account_name: None,
                        account_password: None,
                    };
                    if let Err(e) = svc.change_config(&info) {
                        log::warn!("回滚服务注册配置失败: {e}");
                    }
                    if was_active && old_line.is_some_and(|l| !l.is_empty()) {
                        let _ = svc.start(&[] as &[&str]);
                    }
                }
            }
        } else {
            let _ = svc.delete();
        }
    }
    if backup_path.exists() {
        let _ = std::fs::copy(backup_path, exe_path);
        let _ = std::fs::remove_file(backup_path);
    }
    if let Some(m) = migration {
        m.rollback();
    }
    Ok(())
}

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
