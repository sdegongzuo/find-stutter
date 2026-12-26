use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::elevate::{self, ElevateOutcome};


pub mod status_code {

    pub const RUNNING: i32 = 0;

    pub const STOPPED: i32 = 1;

    pub const NOT_FOUND: i32 = 2;

    pub const ERROR: i32 = 3;
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoStartResult {

    AlreadyRunning,

    Started,

    InstalledAndStarted,

    NotRegistered,


    Skipped,

    ExeNotFound,

    StartFailed(String),
    Unconfirmed(String),
}

impl AutoStartResult {

    pub fn message(&self) -> String {
        match self {
            Self::AlreadyRunning => "服务已在运行".to_string(),
            Self::Started => "已自动启动后台服务".to_string(),
            Self::InstalledAndStarted => "已自动注册并启动后台服务".to_string(),
        Self::NotRegistered => {
                "服务未注册且 UAC 提权被拒绝（请手动以管理员身份运行 find-stutter service-install）"
                    .to_string()
            }
            Self::Skipped => "服务自动启动已关闭（跳过）".to_string(),
            Self::ExeNotFound => {
                "无法定位主程序自身（current_exe 失败）"
                    .to_string()
            }
            Self::Unconfirmed(r) => format!("无法确认启动进程已退出: {r}"),
            Self::StartFailed(r) => format!("自动启动服务失败: {}（请手动运行 find-stutter service-start）", r),
        }
    }


    pub fn is_ok(&self) -> bool {
        matches!(
            self,
            Self::AlreadyRunning | Self::Started | Self::InstalledAndStarted
        )
    }
}

const ELEVATE_TIMEOUT: Duration = Duration::from_secs(120);
const POST_START_VERIFY_TIMEOUT: Duration = Duration::from_secs(25);

pub fn auto_start_disabled() -> bool {
    std::env::var_os("FIND_STUTTER_SKIP_SERVICE").is_some()
}

pub fn ensure_service_running(db_path: &Path) -> AutoStartResult {
    if auto_start_disabled() {
        log::info!("服务自动启动已关闭（环境变量/配置），跳过");
        return AutoStartResult::Skipped;
    }
    let exe = std::env::current_exe().ok();
    ensure_service_running_with_exe(exe, db_path)
}

// C28：SCM 注册参数固定为 service-scm（不带 --db）；提权子命令也不再用自定义 --db 改变服务库。
fn elevated_service_args(sub: &str, owner_sid: Option<&str>) -> Vec<String> {
    let mut args = vec![sub.to_string()];
    if let Some(sid) = owner_sid.filter(|s| !s.trim().is_empty()) {
        args.push("--owner-sid".to_string());
        args.push(sid.to_string());
    }
    args
}

fn verify_service_real_state(db_path: &Path) -> Result<(), String> {
    let copy = find_stutter_core::elevate::service_copy_path();
    let res = if cfg!(windows)
        && find_stutter_core::security::process_is_elevated(std::process::id())
    {
        find_stutter_core::service_check::verify_service_running(&copy, db_path)
    } else {
        find_stutter_core::service_check::verify_service_running_unprivileged(&copy, db_path)
    };
    res.map(|_| ())
        .map_err(|e| format!("运行实例校验失败: {e}"))
}

pub fn ensure_service_running_with_exe(
    exe: Option<PathBuf>,
    _db_path: &Path,
) -> AutoStartResult {
    let Some(exe) = exe else {
        return AutoStartResult::ExeNotFound;
    };
    // C28：SCM 服务固定使用 default_db_path()，外部传入的自定义 db_path 不改变服务或验收目标。
    let db_path = find_stutter_core::security::default_db_path();

    let owner_sid = find_stutter_core::security::current_user_sid_string();
    let copy = find_stutter_core::elevate::service_copy_path();

    let initial_code = match run_service_cmd(&exe, &["service-status"]) {
        Ok(c) => c,
        Err(e) => return AutoStartResult::StartFailed(format!("status 调用失败: {}", e)),
    };

    match initial_code {
        status_code::RUNNING => {
            let copy_ok = find_stutter_core::elevate::service_copy_matches(&exe);
            // C28/C1: 提权下执行完整进程路径+创建时间+心跳校验；普通用户无法打开 LocalSystem 进程，走 SCM+受保护库心跳验收。
            if copy_ok && find_stutter_core::service_check::verify_service_config(&copy, &db_path).is_ok() {
                match verify_service_real_state(&db_path) {
                    Ok(()) => AutoStartResult::AlreadyRunning,
                    Err(_) => {
                        // C1/C31: 心跳可能暂时不可读或刚从待机恢复，不以此触发提权重装。
                        std::thread::sleep(Duration::from_secs(2));
                        match verify_service_real_state(&db_path) {
                            Ok(()) => AutoStartResult::AlreadyRunning,
                            Err(e) => AutoStartResult::StartFailed(format!("服务运行中，但无法确认本实例心跳: {e}")),
                        }
                    }
                }
            } else {
                install_and_start_via_elevation(&exe, &db_path, owner_sid.as_deref())
            }
        }
        status_code::NOT_FOUND => install_and_start_via_elevation(&exe, &db_path, owner_sid.as_deref()),
        status_code::STOPPED => {
            let config_ok = find_stutter_core::elevate::service_copy_matches(&exe)
                && find_stutter_core::service_check::verify_service_config(&copy, &db_path).is_ok();
            if config_ok {
                start_via_elevation(&exe, &db_path)
            } else {
                log::warn!("已注册服务路径/参数与当前版本不一致，触发 UAC 升级重装");
                install_and_start_via_elevation(&exe, &db_path, owner_sid.as_deref())
            }
        }
        _ => AutoStartResult::StartFailed(format!("service status 退出码 {} (非预期状态)", initial_code)),
    }
}

fn verify_after_elevation(_exe: &Path, db_path: &Path, success: AutoStartResult, label: &str) -> AutoStartResult {
    std::thread::sleep(Duration::from_millis(500));
    let deadline = std::time::Instant::now() + POST_START_VERIFY_TIMEOUT;
    loop {
        match verify_service_real_state(db_path) {
            Ok(()) => return success,
            Err(e) => {
                if std::time::Instant::now() >= deadline {
                    return AutoStartResult::StartFailed(format!("{label} 后运行实例未通过真实校验: {e}"));
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn elevation_failure(outcome: ElevateOutcome, denied: AutoStartResult, label: &str) -> AutoStartResult {
    match outcome {
        ElevateOutcome::Ok(code) => AutoStartResult::StartFailed(format!("{label} 退出码非 0: {code}")),
        ElevateOutcome::UacDenied => denied,
        ElevateOutcome::ShellFailed(c) => AutoStartResult::Unconfirmed(format!("提权 ShellExecuteExW 失败 (code={c})")),
        ElevateOutcome::Timeout => AutoStartResult::Unconfirmed(format!("{label} 超时未退出（SCM 或服务校验卡住）")),
        ElevateOutcome::Unsupported => AutoStartResult::StartFailed("当前 OS 不支持 UAC 提权".into()),
        ElevateOutcome::Os(e) => AutoStartResult::Unconfirmed(format!("提权 OS 错误: {e}")),
    }
}

// C33: 自动启动线程持有提权进程直到退出，彻底退出操作在自己的线程有界等待。
const WAIT_FOR_CHILD: Duration = Duration::from_millis(u32::MAX as u64);

fn install_and_start_via_elevation(exe: &Path, db_path: &Path, owner_sid: Option<&str>) -> AutoStartResult {
    log::info!("请求 UAC 提权执行 service-install-start（固定库安装与运行校验）");
    let args = elevated_service_args("service-install-start", owner_sid);
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let outcome = elevate::spawn_elevated_and_wait(exe, &refs, WAIT_FOR_CHILD);
    log::info!("install-start 提权结果: {}", outcome.message());
    if matches!(outcome, ElevateOutcome::Ok(0)) {
        return verify_after_elevation(exe, db_path, AutoStartResult::InstalledAndStarted, "install-start");
    }
    elevation_failure(outcome, AutoStartResult::NotRegistered, "install-start")
}

fn start_via_elevation(exe: &Path, db_path: &Path) -> AutoStartResult {
    log::info!("service 已注册但未运行，请求 UAC 提权以执行 start");
    let outcome = elevate::spawn_elevated_and_wait(exe, &["service-start"], WAIT_FOR_CHILD);
    log::info!("start 提权结果: {}", outcome.message());
    if matches!(outcome, ElevateOutcome::Ok(0)) {
        return verify_after_elevation(exe, db_path, AutoStartResult::Started, "start");
    }
    elevation_failure(
        outcome,
        AutoStartResult::StartFailed("UAC 提权被拒绝（服务已注册但未运行）".into()),
        "start",
    )
}

fn hidden_command(program: impl AsRef<std::ffi::OsStr>) -> std::process::Command {
    #[allow(unused_mut)]
    let mut cmd = std::process::Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

fn run_service_cmd(exe: &Path, args: &[&str]) -> std::io::Result<i32> {
    let output = hidden_command(exe)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()?;
    if !output.status.success() && !output.stdout.is_empty()
        && let Ok(s) = std::str::from_utf8(&output.stdout) {
            for line in s.lines() {
                log::info!("[service {}] {}", args.join(" "), line);
            }
        }
    Ok(output.status.code().unwrap_or(-1))
}

// C33: 直接查询 Windows SCM 真实状态（无需管理员权限），精确区分 Stopped / StopPending / StartPending / Running / NotFound
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScmLiveState {
    Stopped,
    Running,
    StartPending,
    StopPending,
    NotFound,
    Other,
}

fn query_scm_live_state() -> Result<ScmLiveState, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, GetLastError};
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
        SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING,
        SERVICE_STATUS, SERVICE_STOPPED, SERVICE_STOP_PENDING,
    };

    let svc_name: Vec<u16> = "FindStutter\0".encode_utf16().collect();
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| format!("无法连接 Windows 服务管理器：{e}"))?;
        let svc = match OpenServiceW(scm, PCWSTR(svc_name.as_ptr()), SERVICE_QUERY_STATUS) {
            Ok(h) => h,
            Err(e) => {
                let err = GetLastError();
                let _ = CloseServiceHandle(scm);
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    return Ok(ScmLiveState::NotFound);
                }
                return Err(format!("无法查询 FindStutter 服务状态：{e}"));
            }
        };
        let mut status = SERVICE_STATUS::default();
        let q = QueryServiceStatus(svc, &mut status);
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        q.map_err(|e| format!("读取 FindStutter 服务状态失败：{e}"))?;
        Ok(match status.dwCurrentState {
            SERVICE_STOPPED => ScmLiveState::Stopped,
            SERVICE_RUNNING => ScmLiveState::Running,
            SERVICE_START_PENDING => ScmLiveState::StartPending,
            SERVICE_STOP_PENDING => ScmLiveState::StopPending,
            _ => ScmLiveState::Other,
        })
    }
}

fn confirm_service_process_gone() -> Result<(), String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut buffer = Vec::new();
    loop {
        let list = find_stutter_core::win32::process_table_snapshot(&mut buffer);
        if !list.is_empty() && !list.iter().any(|p| p.name.eq_ignore_ascii_case("find-stutter-service.exe")) {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err("无法确认后台服务进程已退出，界面保持运行。".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub type StartupCompletion = std::sync::OnceLock<Result<(), String>>;

pub fn wait_for_startup(done: &StartupCompletion, timeout: Duration) -> Result<(), String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(result) = done.get() { return result.clone(); }
        if std::time::Instant::now() >= deadline {
            return Err("后台启动或安装尚未完成，未彻底退出，请稍后重试。".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_until_scm_stopped(max_wait: Duration) -> Result<(), String> {
    let deadline = std::time::Instant::now() + max_wait;
    loop {
        match query_scm_live_state()? {
            ScmLiveState::Stopped | ScmLiveState::NotFound => return Ok(()),
            ScmLiveState::StopPending | ScmLiveState::Running | ScmLiveState::StartPending | ScmLiveState::Other => {
                if std::time::Instant::now() >= deadline {
                    return Err("后台服务仍在停止中或未能退出，界面保持运行以避免误判。".into());
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

// C33: 考试彻底退出模式调用：检测 SCM 真实状态，若非 Stopped/NotFound 则经 UAC 提权停止并校验确实进入 Stopped
pub fn stop_service_via_elevation() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("无法定位主程序路径：{e}"))?;
    stop_service_via_elevation_with_exe(&exe)?;
    confirm_service_process_gone()
}

fn stop_service_via_elevation_with_exe(exe: &Path) -> Result<(), String> {
    match query_scm_live_state()? {
        ScmLiveState::Stopped | ScmLiveState::NotFound => {
            log::info!("彻底退出：后台服务未运行或未注册，无需停服");
            return Ok(());
        }
        ScmLiveState::StopPending => {
            log::info!("彻底退出：后台服务正在停止，等待其彻底退出");
            return wait_until_scm_stopped(Duration::from_secs(15));
        }
        ScmLiveState::Running | ScmLiveState::StartPending | ScmLiveState::Other => {}
    }

    log::info!("彻底退出：请求 UAC 提权以停止 FindStutter 后台服务");
    let outcome = elevate::spawn_elevated_and_wait(exe, &["service-stop"], ELEVATE_TIMEOUT);
    log::info!("service-stop 提权结果: {}", outcome.message());

    match outcome {
        ElevateOutcome::Ok(0) => wait_until_scm_stopped(Duration::from_secs(15)),
        ElevateOutcome::UacDenied => {
            Err("已取消管理员授权，后台服务仍在运行；未执行彻底退出。".into())
        }
        ElevateOutcome::Ok(code) => {
            Err(format!("停止后台服务失败（退出码 {code}），后台服务可能仍在运行。"))
        }
        ElevateOutcome::Timeout => {
            Err("停止后台服务超过 120 秒未完成，请稍后重试或手动停止服务。".into())
        }
        ElevateOutcome::ShellFailed(c) => {
            Err(format!("无法拉起管理员授权窗口（错误码 {c}），后台服务仍在运行。"))
        }
        ElevateOutcome::Unsupported => Err("当前系统不支持提权停服。".into()),
        ElevateOutcome::Os(e) => Err(format!("停止后台服务发生系统错误：{e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // C33: 未完成时不允许停服判断，超时后仍能等待同一次启动。
    #[test]
    fn c33_exit_requires_completed_startup() {
        let done = StartupCompletion::new();
        assert!(wait_for_startup(&done, Duration::ZERO).is_err());
        done.set(Ok(())).unwrap();
        assert!(wait_for_startup(&done, Duration::ZERO).is_ok());
        let unknown = StartupCompletion::from(Err("unknown".to_string()));
        assert!(wait_for_startup(&unknown, Duration::ZERO).is_err());
    }

    // C28：提权安装子命令不再携带自定义 --db 参数，owner SID 正常透传
    #[test]
    fn c28_elevated_install_args_do_not_override_service_db() {
        let args = elevated_service_args("service-install-start", Some("S-1-5-21-1-2-3-4"));
        assert_eq!(args, vec!["service-install-start", "--owner-sid", "S-1-5-21-1-2-3-4"]);
        assert!(!args.contains(&"--db".to_string()));
    }
}
