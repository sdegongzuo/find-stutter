use crate::service::{SERVICE_DISPLAY_NAME, SERVICE_NAME};
use std::path::{Path, PathBuf};

pub(crate) const INSTALL_MUTEX_NAME: &str = "Global\\FindStutterServiceInstallMutex";
pub(crate) const INSTALL_MUTEX_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
const INSTALL_MUTEX_TIMEOUT_MS: u32 = 60_000;
const PROTECTED_BACKUP_DIR_SDDL: &str = "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)";

pub(crate) const STAGE_BACKUP: &str = "backup";
pub(crate) const STAGE_REPLACE_EXE: &str = "replace_exe";
pub(crate) const STAGE_CONFIG: &str = "config";
pub(crate) const STAGE_START: &str = "start";
pub(crate) const STAGE_VERIFY: &str = "verify";
pub(crate) const INSTALL_STAGES: [&str; 5] = [
    STAGE_BACKUP,
    STAGE_REPLACE_EXE,
    STAGE_CONFIG,
    STAGE_START,
    STAGE_VERIFY,
];

pub(crate) fn stage_rank(stage: &str) -> Option<usize> {
    INSTALL_STAGES.iter().position(|s| *s == stage)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecoveryPlan {
    // 仅完成备份，未进入 replace_exe：服务 EXE 与 SCM 尚未改动，可直接丢弃残留备份。
    DiscardUnchanged,
    // 已有旧服务且替换阶段已开始：停服后恢复备份 EXE 与旧 SCM 配置。
    RestorePrevious,
    // 首次安装半途失败：删除本次创建的服务注册与复制的 EXE，保留固定库。
    RemoveFirstInstall,
    // 标记损坏或缺少备份 EXE，不能盲目覆盖，必须明确报错。
    ManualIntervention(String),
}

pub(crate) fn plan_leftover_recovery(
    had_existing_service: bool,
    stage: &str,
    backup_exe_exists: bool,
) -> RecoveryPlan {
    let Some(rank) = stage_rank(stage) else {
        return RecoveryPlan::ManualIntervention(format!(
            "未知的安装阶段标记 {stage:?}，无法确认 EXE/SCM 一致性"
        ));
    };
    if rank == 0 {
        return RecoveryPlan::DiscardUnchanged;
    }
    if !had_existing_service {
        return RecoveryPlan::RemoveFirstInstall;
    }
    if !backup_exe_exists {
        return RecoveryPlan::ManualIntervention(
            "阶段已超过 replace_exe，但备份中缺少旧服务 EXE，拒绝继续覆盖".to_string(),
        );
    }
    RecoveryPlan::RestorePrevious
}

// SDDL 权限位解析（纯字符串逻辑，便于无管理员环境单测）：非 SY/BA 的允许 ACE 不得含写权限。
pub(crate) fn sddl_grants_unprivileged_write(sddl: &str) -> bool {
    for part in sddl.split('(').skip(1) {
        let body = part.trim_end_matches(')');
        let fields: Vec<&str> = body.split(';').collect();
        if fields.len() < 6 || !fields[0].eq_ignore_ascii_case("A") {
            continue;
        }
        let rights = fields[2].trim().to_ascii_uppercase();
        let sid = fields[5].trim().to_ascii_uppercase();
        let privileged = matches!(
            sid.as_str(),
            "SY" | "S-1-5-18" | "BA" | "S-1-5-32-544" | "SYSTEM" | "ADMINISTRATORS"
        );
        if privileged {
            continue;
        }
        if let Some(hex_part) = rights.strip_prefix("0X") {
            if let Ok(mask) = u32::from_str_radix(hex_part, 16) {
                // GENERIC_ALL | GENERIC_WRITE | WRITE_DATA | APPEND_DATA | DELETE_CHILD | WRITE_ATTRIBUTES | DELETE | WRITE_DAC
                let write_bits = 0x1000_0000u32 | 0x4000_0000 | 0x2 | 0x4 | 0x40 | 0x100 | 0x1_0000;
                if mask & write_bits != 0 {
                    return true;
                }
            } else {
                return true;
            }
        } else if rights.contains("GA")
            || rights.contains("GW")
            || rights.contains("WD")
            || rights.contains("WO")
            || rights.contains("SD")
            || rights == "F"
            || rights == "M"
            || rights.contains('W')
        {
            return true;
        }
    }
    false
}

fn path_starts_with_ci(path: &Path, base: &Path) -> bool {
    let p: Vec<String> = path.components().map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase()).collect();
    let b: Vec<String> = base.components().map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase()).collect();
    b.len() <= p.len() && p[..b.len()] == b[..]
}

// 目标 EXE 目录链不得在 USERPROFILE / TEMP / AppData 下（纯路径判断）。
pub(crate) fn path_in_user_writable_location(
    path: &Path,
    userprofile: Option<&Path>,
    temp: Option<&Path>,
) -> bool {
    if userprofile.filter(|p| !p.as_os_str().is_empty()).is_some_and(|u| path_starts_with_ci(path, u)) {
        return true;
    }
    if temp.filter(|p| !p.as_os_str().is_empty()).is_some_and(|t| path_starts_with_ci(path, t)) {
        return true;
    }
    path.components().any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case("appdata"))
}

// 从旧 SCM 启动参数中提取 --db 目标（纯函数）。
pub(crate) fn extract_db_arg_from_args(args: &[String]) -> Option<String> {
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--db" {
            return it.next().cloned();
        }
        if let Some(v) = a.strip_prefix("--db=") {
            return Some(v.to_string());
        }
    }
    None
}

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
fn is_service_missing_error(e: &windows_service::Error) -> bool {
    if let windows_service::Error::Winapi(io_err) = e {
        matches!(io_err.raw_os_error(), Some(1060))
    } else {
        false
    }
}

fn is_service_exists_error(e: &windows_service::Error) -> bool {
    use windows_service::Error;
    if let Error::Winapi(io_err) = e {
        io_err.raw_os_error() == Some(1073)
    } else {
        false
    }
}

fn test_fail_hook(env_name: &str) -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var_os(env_name).is_some_and(|v| !v.is_empty() && v != "0")
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = env_name;
        false
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use serde::{Deserialize, Serialize};
    use std::ffi::OsString;
    use std::io::Write;
    use std::time::{Duration, Instant};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    use windows::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};
    use windows_service::service::{
        ServiceAccess, ServiceErrorControl, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
    };
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    const SCM_OPEN_ACCESS: ServiceAccess = ServiceAccess::CHANGE_CONFIG
        .union(ServiceAccess::QUERY_CONFIG)
        .union(ServiceAccess::QUERY_STATUS)
        .union(ServiceAccess::START)
        .union(ServiceAccess::STOP)
        .union(ServiceAccess::DELETE);

    pub struct InstallMutexGuard {
        handle: HANDLE,
    }

    unsafe impl Send for InstallMutexGuard {}

    impl Drop for InstallMutexGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = ReleaseMutex(self.handle);
                let _ = CloseHandle(self.handle);
            }
        }
    }

    pub fn acquire_install_mutex() -> anyhow::Result<InstallMutexGuard> {
        unsafe {
            let sddl = find_stutter_core::security::wide(INSTALL_MUTEX_SDDL);
            let mut sd = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                windows::core::PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?;
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };
            let name_w = find_stutter_core::security::wide(INSTALL_MUTEX_NAME);
            let created = CreateMutexW(
                Some(&sa as *const SECURITY_ATTRIBUTES),
                false,
                windows::core::PCWSTR(name_w.as_ptr()),
            );
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            let handle = created?;
            let wait = WaitForSingleObject(handle, INSTALL_MUTEX_TIMEOUT_MS);
            // WAIT_OBJECT_0=0x0, WAIT_ABANDONED_0=0x80（上次持有者崩溃，互斥已释放且由本守卫接管）
            if wait.0 == 0x0 || wait.0 == 0x80 {
                if wait.0 == 0x80 {
                    log::warn!("安装互斥体上次被异常退出持有者放弃，已接管并进入崩溃恢复流程");
                }
                Ok(InstallMutexGuard { handle })
            } else {
                let _ = CloseHandle(handle);
                anyhow::bail!(
                    "获取服务安装互斥锁超时（{}s，结果码 0x{:x}）：已有安装/升级/回滚/卸载正在进行",
                    INSTALL_MUTEX_TIMEOUT_MS / 1000,
                    wait.0
                );
            }
        }
    }

    fn unique_token() -> String {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        format!("{}-{nanos}-{}", std::process::id(), SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
    }

    fn hex_lower(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn sha256_hex_file(path: &Path) -> anyhow::Result<String> {
        Ok(hex_lower(&find_stutter_core::security::sha256_file(path)?))
    }

    pub fn install_backup_root() -> PathBuf {
        find_stutter_core::security::program_data_dir().join("install-backup")
    }

    fn atomic_write_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
        let parent = path.parent().ok_or_else(|| anyhow::anyhow!("路径缺少父目录: {}", path.display()))?;
        let tmp = parent.join(format!(".atomic-{}.tmp", unique_token()));
        let write_res = (|| -> anyhow::Result<()> {
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            unsafe {
                let wtmp = find_stutter_core::security::wide(&tmp.to_string_lossy());
                let wpath = find_stutter_core::security::wide(&path.to_string_lossy());
                MoveFileExW(
                    windows::core::PCWSTR(wtmp.as_ptr()),
                    windows::core::PCWSTR(wpath.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )?;
            }
            Ok(())
        })();
        if write_res.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        write_res
    }

    fn write_stage(backup_dir: &Path, stage: &str) -> anyhow::Result<()> {
        anyhow::ensure!(stage_rank(stage).is_some(), "非法阶段名: {stage}");
        atomic_write_file(&backup_dir.join("stage.txt"), format!("{stage}\n").as_bytes())
    }

    fn read_stage(backup_dir: &Path) -> anyhow::Result<String> {
        Ok(std::fs::read_to_string(backup_dir.join("stage.txt"))?.trim().to_string())
    }

    fn replace_exe_atomic(src: &Path, dst: &Path) -> anyhow::Result<()> {
        let parent = dst.parent().filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("目标 EXE 缺少目录: {}", dst.display()))?;
        std::fs::create_dir_all(parent)?;
        let tmp = parent.join(format!(".find-stutter-service-{}.tmp", unique_token()));
        let res = (|| -> anyhow::Result<()> {
            let mut input = std::fs::File::open(src)?;
            let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            std::io::copy(&mut input, &mut out)?;
            out.sync_all()?;
            drop(out);
            unsafe {
                let wtmp = find_stutter_core::security::wide(&tmp.to_string_lossy());
                let wdst = find_stutter_core::security::wide(&dst.to_string_lossy());
                MoveFileExW(
                    windows::core::PCWSTR(wtmp.as_ptr()),
                    windows::core::PCWSTR(wdst.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )?;
            }
            Ok(())
        })();
        if res.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return res;
        }
        let expected = sha256_hex_file(src)?;
        let actual = sha256_hex_file(dst)?;
        anyhow::ensure!(actual == expected, "替换后的 EXE 哈希与源不一致（{}）", dst.display());
        Ok(())
    }

    fn ensure_failure_recovery(service: &windows_service::service::Service) {
        use windows_service::service::{
            ServiceAction, ServiceActionType, ServiceFailureActions, ServiceFailureResetPeriod,
        };
        let failure_actions = ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) },
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(10) },
                ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(30) },
            ]),
        };
        if let Err(e) = service.update_failure_actions(failure_actions) {
            log::warn!("service 失败恢复策略配置失败（忽略）: {}", e);
        }
    }

    fn open_service_opt(manager: &ServiceManager) -> anyhow::Result<Option<windows_service::service::Service>> {
        match manager.open_service(SERVICE_NAME, SCM_OPEN_ACCESS) {
            Ok(s) => Ok(Some(s)),
            Err(e) if is_service_missing_error(&e) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn stop_service_and_wait(
        svc: &windows_service::service::Service,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let st = svc.query_status()?;
        if st.current_state == ServiceState::Stopped {
            return Ok(());
        }
        if st.current_state != ServiceState::StopPending {
            svc.stop()?;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let cur = svc.query_status()?;
            if cur.current_state == ServiceState::Stopped {
                return Ok(());
            }
            if Instant::now() >= deadline {
                anyhow::bail!("服务在 {}s 内未进入 SCM Stopped（当前状态 {:?}）", timeout.as_secs(), cur.current_state);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct BackupMeta {
        old_exe_sha256: String,
        old_scm_binary_path: String,
        executable_path: String,
        launch_arguments: Vec<String>,
        start_type_raw: u32,
        service_type_raw: u32,
        error_control_raw: u32,
        display_name: String,
        account_name: Option<String>,
        was_running: bool,
        had_existing_service: bool,
        target_exe: String,
    }

    fn backup_exe_path(backup_dir: &Path) -> PathBuf {
        backup_dir.join("find-stutter-service.exe")
    }

    fn build_restored_service_info(meta: &BackupMeta) -> anyhow::Result<ServiceInfo> {
        let tokens = find_stutter_core::service_check::parse_command_line(&meta.old_scm_binary_path);
        let (exe, launch_args) = if let Some((first, rest)) = tokens.split_first() {
            (PathBuf::from(first), rest.iter().map(OsString::from).collect())
        } else {
            (PathBuf::from(&meta.executable_path), meta.launch_arguments.iter().map(OsString::from).collect())
        };
        Ok(ServiceInfo {
            name: SERVICE_NAME.into(),
            display_name: OsString::from(&meta.display_name),
            service_type: if meta.service_type_raw != 0 {
                ServiceType::from_bits_truncate(meta.service_type_raw)
            } else {
                ServiceType::OWN_PROCESS
            },
            start_type: ServiceStartType::from_raw(meta.start_type_raw).unwrap_or(ServiceStartType::AutoStart),
            error_control: ServiceErrorControl::from_raw(meta.error_control_raw).unwrap_or(ServiceErrorControl::Normal),
            executable_path: exe,
            launch_arguments: launch_args,
            dependencies: vec![],
            account_name: meta.account_name.clone().map(OsString::from),
            account_password: None,
        })
    }

    fn old_exe_acl_trusted(old_exe: &Path) -> anyhow::Result<()> {
        let userprofile = std::env::var_os("USERPROFILE").map(PathBuf::from);
        let temp = std::env::var_os("TEMP").map(PathBuf::from);
        anyhow::ensure!(
            !path_in_user_writable_location(old_exe, userprofile.as_deref(), temp.as_deref()),
            "旧 EXE 位于用户可写目录（USERPROFILE/TEMP/AppData）: {}",
            old_exe.display()
        );
        anyhow::ensure!(old_exe.is_absolute(), "旧 EXE 路径不是绝对路径");
        let dir = old_exe.parent().ok_or_else(|| anyhow::anyhow!("旧 EXE 缺少父目录"))?;
        for p in dir.ancestors() {
            if p.as_os_str().is_empty() || p.parent().is_none() {
                continue;
            }
            let meta = std::fs::symlink_metadata(p)?;
            anyhow::ensure!(meta.is_dir(), "路径链含非目录项: {}", p.display());
            use std::os::windows::fs::MetadataExt;
            anyhow::ensure!(
                meta.file_attributes() & 0x400 == 0,
                "路径链含重解析目录: {}",
                p.display()
            );
            let owner = find_stutter_core::security::owner_sid_string(p)?;
            anyhow::ensure!(
                matches!(owner.as_str(), "S-1-5-18" | "S-1-5-32-544"),
                "目录所有者不是 SYSTEM/Administrators（{owner}: {}）",
                p.display()
            );
            let sddl = find_stutter_core::security::dacl_sddl_string(p)?;
            anyhow::ensure!(
                !sddl_grants_unprivileged_write(&sddl),
                "目录 DACL 允许普通用户写入（{}: {sddl}）",
                p.display()
            );
        }
        Ok(())
    }

    // 旧版本安全底线：EXE 目录受信且旧 SCM 数据库目标不会落到非受保护旧库。
    fn old_service_safe_to_restart(meta: &BackupMeta) -> anyhow::Result<PathBuf> {
        let fixed_db = find_stutter_core::security::default_db_path();
        let info = build_restored_service_info(meta)?;
        let old_exe = info.executable_path;
        old_exe_acl_trusted(&old_exe)?;
        let launch_strs: Vec<String> = info.launch_arguments.iter().map(|s| s.to_string_lossy().into_owned()).collect();
        if let Some(db_arg) = extract_db_arg_from_args(&launch_strs) {
            anyhow::ensure!(
                find_stutter_core::security::paths_eq_ci(Path::new(&db_arg), &fixed_db),
                "旧 SCM --db 指向非固定库 {}（固定库为 {}）",
                db_arg,
                fixed_db.display()
            );
        } else {
            // 无 --db 时必须是我们的 service-scm 入口（进入 dispatcher 强制固定库）
            anyhow::ensure!(
                launch_strs.iter().any(|a| a == "service-scm"),
                "旧 SCM 命令行既无固定库 --db 也非 service-scm 入口，无法保证只访问固定库"
            );
        }
        find_stutter_core::service_check::check_service_db_compatible(&fixed_db)?;
        Ok(old_exe)
    }

    fn verify_service_basic_running(expected_exe: &Path) -> anyhow::Result<u32> {
        let snap = find_stutter_core::service_check::query_service_status(SERVICE_NAME)?
            .ok_or_else(|| anyhow::anyhow!("服务未注册"))?;
        anyhow::ensure!(snap.running && snap.pid != 0, "SCM 未处于 Running");
        let actual = find_stutter_core::security::process_exe_path(snap.pid)
            .ok_or_else(|| anyhow::anyhow!("无法查询运行进程路径"))?;
        anyhow::ensure!(
            find_stutter_core::security::paths_eq_ci(&actual, expected_exe),
            "运行进程路径不符: {}", actual.display()
        );
        anyhow::ensure!(
            find_stutter_core::security::process_user_sid_string(snap.pid).as_deref() == Some("S-1-5-18"),
            "运行进程非 SYSTEM"
        );
        Ok(snap.pid)
    }

    fn cleanup_failed_first_install(
        manager: &ServiceManager,
        target_exe: &Path,
    ) -> anyhow::Result<()> {
        let mut errs: Vec<String> = Vec::new();
        {
            match manager.open_service(SERVICE_NAME, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE) {
                Ok(svc) => {
                    if let Err(e) = stop_service_and_wait(&svc, Duration::from_secs(15)) {
                        errs.push(format!("停止本次新建服务失败: {e:#}"));
                    }
                    if let Err(e) = svc.delete()
                        && !is_service_missing_error(&e)
                    {
                        errs.push(format!("DeleteService 失败: {e}"));
                    }
                    drop(svc);
                }
                Err(e) if is_service_missing_error(&e) => {}
                Err(e) => errs.push(format!("打开待清理服务失败: {e}")),
            }
        }
        // 句柄已释放后轮询确认 SCM 注册确实消失
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if matches!(find_stutter_core::service_check::query_service_status(SERVICE_NAME), Ok(None)) {
                break;
            }
            if Instant::now() >= deadline {
                errs.push("SCM 服务注册在 15s 后仍可见（未清理干净）".to_string());
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        if target_exe.exists()
            && let Err(e) = std::fs::remove_file(target_exe)
        {
            errs.push(format!("删除新服务 EXE 失败，残留路径 {}: {e}", target_exe.display()));
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(anyhow::anyhow!("{}", errs.join("；")))
        }
    }

    fn execute_rollback_locked(
        manager: &ServiceManager,
        backup_dir: &Path,
        target_db: &Path,
    ) -> anyhow::Result<()> {
        let meta: BackupMeta = serde_json::from_slice(
            &std::fs::read(backup_dir.join("meta.json"))?,
        )?;
        let backup_exe = backup_exe_path(backup_dir);
        let target_exe = PathBuf::from(&meta.target_exe);

        // a) 停止服务并确认 SCM Stopped（超时不继续覆盖文件，句柄确认状态后才释放）。
        let existing_svc = open_service_opt(manager)?;
        if let Some(svc) = &existing_svc {
            stop_service_and_wait(svc, Duration::from_secs(20))?;
        }

        if meta.had_existing_service {
            // b) 先验证备份哈希，复制到目标目录随机临时文件后 MoveFileExW 原子替换目标 EXE。
            anyhow::ensure!(backup_exe.exists(), "回滚备份 EXE 不存在: {}", backup_exe.display());
            let backup_hash = sha256_hex_file(&backup_exe)?;
            anyhow::ensure!(backup_hash == meta.old_exe_sha256, "备份 EXE 哈希与 meta 不符，拒绝覆盖目标 EXE");
            replace_exe_atomic(&backup_exe, &target_exe).map_err(|e| {
                anyhow::anyhow!("回滚步骤 b（恢复旧 EXE）失败：{e:#}；未替换成功或状态不确定，备份保留在 {}", backup_dir.display())
            })?;

            // c) 恢复旧 SCM 配置，失败立即 Err 且写清当前恢复进度与备份目录。
            let restored_info = build_restored_service_info(&meta)?;
            let Some(svc) = existing_svc.as_ref() else {
                anyhow::bail!("回滚步骤 c 失败：EXE 已恢复旧版到 {}，但服务注册不存在，无法恢复 SCM 配置；备份保留在 {}", target_exe.display(), backup_dir.display());
            };
            let change_res = (|| -> anyhow::Result<()> {
                if test_fail_hook("FIND_STUTTER_TEST_FAIL_ROLLBACK") {
                    anyhow::bail!("测试注入回滚 change_config 故障 (FIND_STUTTER_TEST_FAIL_ROLLBACK=1)");
                }
                svc.change_config(&restored_info)?;
                ensure_failure_recovery(svc);
                Ok(())
            })();
            if let Err(e) = change_res {
                anyhow::bail!(
                    "回滚步骤 c 失败：旧 EXE 已恢复到 {}，但旧 SCM 配置恢复失败（{e:#}）；备份保留在 {}，请手动 sc config 恢复或处理后备份再恢复",
                    target_exe.display(),
                    backup_dir.display()
                );
            }

            // d) 仅在旧版本满足安全底线时自动重新拉起并验证；否则保持停止并保留备份返回 Err。
            if meta.was_running {
                let old_exe = match old_service_safe_to_restart(&meta) {
                    Ok(p) => p,
                    Err(se) => {
                        anyhow::bail!(
                            "旧版本不满足当前安全底线（{se:#}），未自动重新运行；EXE 已恢复旧版且 SCM 配置已恢复，服务保持停止；备份保留在 {}",
                            backup_dir.display()
                        );
                    }
                };
                svc.start(&[] as &[&str]).map_err(|e| {
                    anyhow::anyhow!("回滚步骤 d 启动旧服务失败：{e}；备份保留在 {}", backup_dir.display())
                })?;
                let deadline = Instant::now() + Duration::from_secs(30);
                loop {
                    let v = find_stutter_core::service_check::verify_service_running(&old_exe, target_db)
                        .or_else(|e| {
                            // 极老版本可能没有 instance 心跳列：10s 后允许 SCM Running+路径+SYSTEM 基础校验兜底
                            if Instant::now() >= deadline - Duration::from_secs(20) {
                                verify_service_basic_running(&old_exe)
                            } else {
                                Err(e)
                            }
                        });
                    if let Err(e) = v {
                        if Instant::now() >= deadline {
                            anyhow::bail!("回滚后旧服务未通过运行验证（{e}）；备份保留在 {}", backup_dir.display());
                        }
                    } else {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
            drop(existing_svc);
            std::fs::remove_dir_all(backup_dir)?;
            Ok(())
        } else {
            drop(existing_svc);
            cleanup_failed_first_install(manager, &target_exe)?;
            let _ = std::fs::remove_dir_all(backup_dir);
            Ok(())
        }
    }

    pub fn recover_leftover_backups(manager: &ServiceManager) -> anyhow::Result<()> {
        let root = install_backup_root();
        if !root.exists() {
            return Ok(());
        }
        let mut dirs: Vec<PathBuf> = std::fs::read_dir(&root)?
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            let meta_path = dir.join("meta.json");
            let meta_res: anyhow::Result<BackupMeta> = (|| {
                Ok(serde_json::from_slice(&std::fs::read(&meta_path)?)?)
            })();
            let meta = match meta_res {
                Ok(m) => m,
                Err(e) => anyhow::bail!(
                    "发现无法读取元数据的遗留安装备份 {}（{e:#}）。为避免半替换状态覆盖，已中止本次安装。恢复步骤：先停止 FindStutter 服务（sc stop FindStutter / sc queryex FindStutter 确认 Stopped），核对 {} 内容一致后删除该备份目录再重试。",
                    dir.display(),
                    dir.join("find-stutter-service.exe").display()
                ),
            };
            let stage = read_stage(&dir).unwrap_or_default();
            let bexe = backup_exe_path(&dir);
            match plan_leftover_recovery(meta.had_existing_service, &stage, bexe.exists()) {
                RecoveryPlan::DiscardUnchanged => {
                    log::info!("清理尚未改动 EXE 的遗留备份 {}", dir.display());
                    std::fs::remove_dir_all(&dir)?;
                }
                RecoveryPlan::RestorePrevious => {
                    log::warn!("恢复中断的安装备份 {}（阶段 {stage}）", dir.display());
                    if let Some(svc) = open_service_opt(manager)? {
                        stop_service_and_wait(&svc, Duration::from_secs(20))?;
                        drop(svc);
                    }
                    execute_rollback_locked(manager, &dir, &find_stutter_core::security::default_db_path())
                        .map_err(|e| anyhow::anyhow!("遗留安装崩溃恢复失败（备份保留在 {}）：{e:#}", dir.display()))?;
                }
                RecoveryPlan::RemoveFirstInstall => {
                    log::warn!("清理首次安装中断残留 {}（阶段 {stage}）", dir.display());
                    execute_rollback_locked(manager, &dir, &find_stutter_core::security::default_db_path())
                        .map_err(|e| anyhow::anyhow!("首次安装残留恢复失败（备份保留在 {}）：{e:#}", dir.display()))?;
                }
                RecoveryPlan::ManualIntervention(reason) => {
                    anyhow::bail!(
                        "发现不能自动恢复的遗留安装备份 {}：{reason}。恢复步骤：手动停止 FindStutter 并确认 Stopped，将 {} 中的旧 EXE 与 SCM 配置恢复一致，或确认备份完整后重试；处理前已拒绝继续覆盖。",
                        dir.display(), dir.display()
                    );
                }
            }
        }
        Ok(())
    }

    fn prepare_owner_and_db_dir(target_db: &Path, owner_sid: Option<&str>) -> anyhow::Result<()> {
        let dir = target_db.parent().ok_or_else(|| anyhow::anyhow!("固定库缺少父目录"))?;
        std::fs::create_dir_all(dir)?;
        find_stutter_core::security::set_dacl_sddl(dir, "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)")?;
        let existing_owner = find_stutter_core::security::read_service_owner_sid(target_db)?;
        if existing_owner.is_none() {
            if let Some(sid) = owner_sid.filter(|s| !s.trim().is_empty()) {
                find_stutter_core::security::set_service_owner_sid(target_db, sid)?;
            }
        } else if let Some(requested) = owner_sid.filter(|s| !s.trim().is_empty())
            && let Some(existing) = &existing_owner
            && requested != existing
        {
            log::info!("固定库已有 owner {existing}，忽略本次不同的 --owner-sid {requested}（owner 不转移）");
        }
        find_stutter_core::security::secure_service_db_path(target_db)?;
        Ok(())
    }

    fn build_new_service_info(exe_path: &Path, launch_args: &[&str]) -> ServiceInfo {
        // C28: 服务注册命令行统一为 service-scm；若调用方传入 --db 一律不写入 SCM 注册
        let clean_args: Vec<OsString> = if launch_args.is_empty() {
            vec![OsString::from("service-scm")]
        } else if launch_args == ["service-scm"] {
            launch_args.iter().map(OsString::from).collect()
        } else {
            vec![OsString::from("service-scm")]
        };
        ServiceInfo {
            name: SERVICE_NAME.into(),
            display_name: SERVICE_DISPLAY_NAME.into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type: ServiceStartType::AutoStart,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe_path.to_path_buf(),
            launch_arguments: clean_args,
            dependencies: vec![],
            account_name: None,
            account_password: None,
        }
    }

    pub fn install_with_windows(
        launch_args: &[&str],
        owner_sid: Option<&str>,
    ) -> anyhow::Result<Option<PathBuf>> {
        let _mutex = acquire_install_mutex()?;
        let target_db = find_stutter_core::security::default_db_path();

        // C28：schema 兼容只读前置检查在任何 EXE/SCM 变更之前执行。
        find_stutter_core::service_check::check_service_db_compatible(&target_db)?;

        let manager = ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CREATE_SERVICE | ServiceManagerAccess::CONNECT,
        )?;

        // 崩溃恢复：先处理上次中断遗留的备份/阶段标记，再开始本次安装。
        recover_leftover_backups(&manager)?;

        let exe_path = crate::service_copy_path();
        let existing = open_service_opt(&manager)?;
        let had_existing_service = existing.is_some();
        let previous_path = existing
            .as_ref()
            .and_then(|s| s.query_config().ok().map(|c| c.executable_path));
        let old_line = find_stutter_core::service_check::query_service_binary_path(SERVICE_NAME)?
            .or_else(|| previous_path.as_ref().map(|p| p.to_string_lossy().into_owned()));

        let mut old_cfg_info: Option<windows_service::service::ServiceConfig> = None;
        if let Some(svc) = existing.as_ref() {
            old_cfg_info = Some(svc.query_config()?);
        }
        let mut state = existing
            .as_ref()
            .map(|s| s.query_status().map(|v| v.current_state))
            .transpose()?;
        if matches!(state, Some(ServiceState::StartPending)) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(250));
                state = existing.as_ref().map(|s| s.query_status().map(|v| v.current_state)).transpose()?;
                if matches!(state, Some(ServiceState::Running | ServiceState::Stopped)) {
                    break;
                }
            }
        }
        let was_running = matches!(state, Some(ServiceState::Running));

        // 停旧服务并确认 Stopped（未停成功不进入替换）。
        if let Some(svc) = existing.as_ref() {
            stop_service_and_wait(svc, Duration::from_secs(25)).map_err(|e| {
                anyhow::anyhow!("旧服务未停止，无法安全升级（未替换 EXE/SCM）: {e:#}")
            })?;
        }

        // 在受保护目录创建唯一子目录备份旧 EXE 与 meta。
        let root = install_backup_root();
        std::fs::create_dir_all(&root)?;
        find_stutter_core::security::set_dacl_sddl(&root, PROTECTED_BACKUP_DIR_SDDL)?;
        let backup_dir = root.join(format!("{}-{}", chrono::Utc::now().timestamp_millis(), unique_token()));
        std::fs::create_dir_all(&backup_dir)?;
        find_stutter_core::security::set_dacl_sddl(&backup_dir, PROTECTED_BACKUP_DIR_SDDL)?;

        let src_backup_candidate = old_line.as_deref().map(|l| {
            let toks = find_stutter_core::service_check::parse_command_line(l);
            toks.first().map(PathBuf::from).unwrap_or_else(|| exe_path.clone())
        }).unwrap_or_else(|| exe_path.clone());

        let backup_res: anyhow::Result<BackupMeta> = (|| {
            let mut old_sha = String::new();
            if had_existing_service {
                let copy_src = if src_backup_candidate.exists() { &src_backup_candidate } else { &exe_path };
                anyhow::ensure!(copy_src.exists(), "找不到旧服务 EXE 可用于备份: {}", copy_src.display());
                let be = backup_exe_path(&backup_dir);
                std::fs::copy(copy_src, &be)?;
                old_sha = sha256_hex_file(&be)?;
            }
            let cfg = old_cfg_info.as_ref();
            let meta = BackupMeta {
                old_exe_sha256: old_sha,
                old_scm_binary_path: old_line.clone().unwrap_or_default(),
                executable_path: cfg.map(|c| c.executable_path.to_string_lossy().into_owned()).unwrap_or_default(),
                launch_arguments: old_line.as_deref().map(|l| {
                    let t = find_stutter_core::service_check::parse_command_line(l);
                    t.into_iter().skip(1).collect()
                }).unwrap_or_default(),
                start_type_raw: cfg.map(|c| c.start_type.to_raw()).unwrap_or(ServiceStartType::AutoStart.to_raw()),
                service_type_raw: cfg.map(|c| c.service_type.bits()).unwrap_or(ServiceType::OWN_PROCESS.bits()),
                error_control_raw: cfg.map(|c| c.error_control.to_raw()).unwrap_or(ServiceErrorControl::Normal.to_raw()),
                display_name: cfg.map(|c| c.display_name.to_string_lossy().into_owned()).unwrap_or_else(|| SERVICE_DISPLAY_NAME.to_string()),
                account_name: cfg.and_then(|c| c.account_name.as_ref()).map(|s| s.to_string_lossy().into_owned()),
                was_running,
                had_existing_service,
                target_exe: exe_path.to_string_lossy().into_owned(),
            };
            let meta_bytes = serde_json::to_vec_pretty(&meta)?;
            atomic_write_file(&backup_dir.join("meta.json"), &meta_bytes)?;
            write_stage(&backup_dir, STAGE_BACKUP)?;
            Ok(meta)
        })();
        if let Err(e) = backup_res {
            let _ = std::fs::remove_dir_all(&backup_dir);
            return Err(anyhow::anyhow!("创建服务升级备份失败（未替换 EXE/SCM）: {e:#}"));
        }

        let info = build_new_service_info(&exe_path, launch_args);
        let outcome: anyhow::Result<Option<PathBuf>> = (|| {
            prepare_owner_and_db_dir(&target_db, owner_sid)?;

            write_stage(&backup_dir, STAGE_REPLACE_EXE)?;
            crate::refresh_service_copy()?;

            write_stage(&backup_dir, STAGE_CONFIG)?;
            let mut owned_svc: Option<windows_service::service::Service> = None;
            if let Some(svc) = existing.as_ref() {
                svc.change_config(&info).map_err(|e| anyhow::anyhow!("change_config 失败: {e}"))?;
                ensure_failure_recovery(svc);
            } else {
                let s = match manager.create_service(
                    &info,
                    ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
                ) {
                    Ok(s) => s,
                    Err(e) if is_service_exists_error(&e) => {
                        let opened = manager.open_service(SERVICE_NAME, SCM_OPEN_ACCESS)?;
                        opened.change_config(&info)?;
                        opened
                    }
                    Err(e) => return Err(e.into()),
                };
                ensure_failure_recovery(&s);
                owned_svc = Some(s);
            }
            let svc: &windows_service::service::Service = match existing.as_ref() {
                Some(s) => s,
                None => owned_svc.as_ref().expect("owned_svc populated"),
            };

            // debug 测试故障注入：replace/config 后故意触发可回滚失败（只影响 debug 构建）。
            if test_fail_hook("FIND_STUTTER_TEST_FAIL_AFTER_REPLACE") {
                anyhow::bail!("测试注入故障：replace/config 完成后故意失败 (FIND_STUTTER_TEST_FAIL_AFTER_REPLACE=1)");
            }

            write_stage(&backup_dir, STAGE_START)?;
            svc.start(&[] as &[&str])?;

            write_stage(&backup_dir, STAGE_VERIFY)?;
            let deadline = Instant::now() + Duration::from_secs(35);
            loop {
                let verify = find_stutter_core::service_check::verify_service_running(&exe_path, &target_db)
                    .and_then(|_| find_stutter_core::service_check::verify_service_database(&target_db));
                if let Err(e) = verify {
                    if Instant::now() >= deadline {
                        anyhow::bail!("服务启动后校验失败: {e}");
                    }
                } else {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            Ok(previous_path.clone())
        })();

        drop(existing);
        match outcome {
            Ok(prev) => {
                if let Err(e) = std::fs::remove_dir_all(&backup_dir) {
                    log::warn!("升级已验证成功，但清理本次安装备份目录 {} 失败: {e}", backup_dir.display());
                }
                Ok(prev)
            }
            Err(e) => {
                let rollback_res = execute_rollback_locked(&manager, &backup_dir, &target_db);
                match rollback_res {
                    Ok(()) => Err(anyhow::anyhow!("{e:#}；已自动回滚并恢复先前一致状态（固定库未回滚删除）")),
                    Err(re) => Err(anyhow::anyhow!("{e:#}；自动回滚未完成：{re:#}；相关备份目录：{}", backup_dir.display())),
                }
            }
        }
    }

    pub fn rollback_from_backup_windows(backup_dir: &Path) -> anyhow::Result<()> {
        let _mutex = acquire_install_mutex()?;
        let target_db = find_stutter_core::security::default_db_path();
        find_stutter_core::service_check::check_service_db_compatible(&target_db)?;
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        execute_rollback_locked(&manager, backup_dir, &target_db)
    }

    pub fn uninstall_windows() -> anyhow::Result<()> {
        let _mutex = acquire_install_mutex()?;
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = match manager.open_service(
            SERVICE_NAME,
            ServiceAccess::DELETE | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(s) => s,
            Err(e) if is_service_missing_error(&e) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        service.delete()?;
        Ok(())
    }

    pub fn restart_windows() -> ScmResult<()> {
        let _mutex = acquire_install_mutex().map_err(|e| {
            ScmError::Io(std::io::Error::other(format!("获取安装互斥锁失败: {e:#}")))
        })?;
        crate::install::restart_unlocked()
    }
}

#[cfg(windows)]
use win::{install_with_windows, restart_windows, uninstall_windows};

#[cfg(not(windows))]
fn install_with_windows(
    launch_args: &[&str],
    owner_sid: Option<&str>,
) -> anyhow::Result<Option<PathBuf>> {
    let _ = (launch_args, owner_sid);
    anyhow::bail!("非 Windows 平台")
}

pub(crate) fn install_with(
    launch_args: &[&str],
    owner_sid: Option<&str>,
) -> anyhow::Result<Option<PathBuf>> {
    if let Some(custom_db) =
        extract_db_arg_from_args(&launch_args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
        && !find_stutter_core::security::paths_eq_ci(
            Path::new(&custom_db),
            &find_stutter_core::security::default_db_path(),
        )
    {
        log::warn!("install_with 忽略非默认 --db {custom_db}，SCM 固定库为 default_db_path()");
    }
    install_with_windows(launch_args, owner_sid)
}

/// 手动按备份目录执行回滚（同样走全局安装互斥锁与严格回滚顺序）。
pub fn rollback_from_backup(backup_dir: &Path) -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        return win::rollback_from_backup_windows(backup_dir);
    }
    #[allow(unreachable_code)]
    {
        let _ = backup_dir;
        anyhow::bail!("非 Windows 平台")
    }
}

pub fn uninstall() -> ScmResult<()> {
    #[cfg(windows)]
    {
        return uninstall_windows().map_err(|e| {
            ScmError::Io(std::io::Error::other(format!("卸载服务失败: {e:#}")))
        });
    }
    #[allow(unreachable_code)]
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

pub(crate) fn restart_unlocked() -> ScmResult<()> {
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

pub fn restart() -> ScmResult<()> {
    #[cfg(windows)]
    {
        return restart_windows();
    }
    #[allow(unreachable_code)]
    {
        restart_unlocked()
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_stages_are_ordered_as_specified() {
        assert_eq!(INSTALL_STAGES, ["backup", "replace_exe", "config", "start", "verify"]);
        assert_eq!(stage_rank("backup"), Some(0));
        assert_eq!(stage_rank("verify"), Some(4));
        assert_eq!(stage_rank("unknown"), None);
    }

    #[test]
    fn crash_recovery_decision_matrix() {
        assert_eq!(plan_leftover_recovery(true, "backup", true), RecoveryPlan::DiscardUnchanged);
        assert_eq!(plan_leftover_recovery(true, "replace_exe", true), RecoveryPlan::RestorePrevious);
        assert_eq!(plan_leftover_recovery(true, "config", true), RecoveryPlan::RestorePrevious);
        assert_eq!(plan_leftover_recovery(true, "start", true), RecoveryPlan::RestorePrevious);
        assert_eq!(plan_leftover_recovery(true, "verify", true), RecoveryPlan::RestorePrevious);
        assert_eq!(plan_leftover_recovery(false, "start", true), RecoveryPlan::RemoveFirstInstall);
        assert_eq!(plan_leftover_recovery(false, "backup", true), RecoveryPlan::DiscardUnchanged);
        assert!(matches!(
            plan_leftover_recovery(true, "replace_exe", false),
            RecoveryPlan::ManualIntervention(_)
        ));
        assert!(matches!(
            plan_leftover_recovery(true, "garbage", true),
            RecoveryPlan::ManualIntervention(_)
        ));
    }

    #[test]
    fn sddl_write_check_distinguishes_read_only_and_write_aces() {
        assert!(!sddl_grants_unprivileged_write("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;AU)"));
        assert!(!sddl_grants_unprivileged_write("D:P(A;;GR;;;S-1-5-21-100)"));
        assert!(sddl_grants_unprivileged_write("D:P(A;;GRGW;;;S-1-5-21-100)"));
        assert!(sddl_grants_unprivileged_write("D:P(A;OICI;M;;;BU)"));
        assert!(sddl_grants_unprivileged_write("D:P(A;;0x0002;;;AU)"));
        // Deny ACE 不是允许写，不应误判
        assert!(!sddl_grants_unprivileged_write("D:P(D;;GA;;;BU)(A;;GR;;;AU)"));
    }

    #[test]
    fn user_writable_path_detection_blocks_profile_temp_appdata() {
        let up = Path::new(r"C:\Users\alice");
        let temp = Path::new(r"C:\Users\alice\AppData\Local\Temp");
        assert!(path_in_user_writable_location(Path::new(r"C:\Users\alice\Downloads\fs.exe"), Some(up), Some(temp)));
        assert!(path_in_user_writable_location(Path::new(r"C:\Users\bob\AppData\Roaming\x\fs.exe"), Some(up), Some(temp)));
        assert!(path_in_user_writable_location(&temp.join("fs.exe"), Some(up), Some(temp)));
        assert!(!path_in_user_writable_location(Path::new(r"C:\Program Files\FindStutter\bin\fs.exe"), Some(up), Some(temp)));
    }

    #[test]
    fn db_arg_extraction_handles_space_and_equals_forms() {
        let a = vec!["service-scm".to_string(), "--db".to_string(), r"D:\x\y.db".to_string()];
        assert_eq!(extract_db_arg_from_args(&a).as_deref(), Some(r"D:\x\y.db"));
        let b = vec!["service-scm".to_string(), "--db=D:\\y.db".to_string()];
        assert_eq!(extract_db_arg_from_args(&b).as_deref(), Some(r"D:\y.db"));
        assert_eq!(extract_db_arg_from_args(&["service-scm".to_string()]), None);
    }

    #[test]
    fn mutex_constants_use_machine_scope_and_sy_ba_dacl() {
        assert!(INSTALL_MUTEX_NAME.starts_with("Global\\"));
        assert_eq!(INSTALL_MUTEX_SDDL, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    }
}