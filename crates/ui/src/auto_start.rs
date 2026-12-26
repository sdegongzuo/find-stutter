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
const POST_START_POLL: Duration = Duration::from_millis(1500);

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

// C28: 防御性兜底——传给提权子进程/SCM 的 --db 必须是绝对路径，避免服务进程在 System32 工作目录下写偏数据库
pub(crate) fn resolve_service_db_path(exe: &Path, db_path: &Path) -> PathBuf {
    let cwd = std::env::current_dir().ok();
    find_stutter_core::Config::resolve_db_path_for_exe(db_path, Some(exe), cwd.as_deref())
}

fn elevated_service_args(sub: &str, db_arg: &str, owner_sid: Option<&str>) -> Vec<String> {
    let mut args = vec![sub.to_string(), "--db".to_string(), db_arg.to_string()];
    if let Some(sid) = owner_sid.filter(|s| !s.trim().is_empty()) {
        args.push("--owner-sid".to_string());
        args.push(sid.to_string());
    }
    args
}

fn verify_service_real_state(db_path: &Path) -> Result<(), String> {
    let copy = find_stutter_core::elevate::service_copy_path();
    find_stutter_core::service_check::verify_service_running(&copy, db_path)
        .map_err(|e| format!("运行实例校验失败: {e}"))?;
    match read_heartbeat_status(db_path) {
        HeartbeatStatus::Present => Ok(()),
        _ => Err("数据库中缺少服务心跳".to_string()),
    }
}

pub fn ensure_service_running_with_exe(
    exe: Option<PathBuf>,
    db_path: &Path,
) -> AutoStartResult {
    let Some(exe) = exe else {
        return AutoStartResult::ExeNotFound;
    };
    let db_path = resolve_service_db_path(&exe, db_path);
    let owner_sid = find_stutter_core::security::current_user_sid_string();
    let copy = find_stutter_core::elevate::service_copy_path();

    let initial_code = match run_service_cmd(&exe, &["service-status"]) {
        Ok(c) => c,
        Err(e) => return AutoStartResult::StartFailed(format!("status 调用失败: {}", e)),
    };

    match initial_code {
        status_code::RUNNING => {
            let copy_ok = find_stutter_core::elevate::service_copy_matches(&exe);
            let run_ok = find_stutter_core::service_check::verify_service_running(&copy, &db_path).is_ok();
            if !copy_ok || !run_ok {
                log::warn!("SCM 标记 Running 但副本/注册路径/运行身份校验不一致，触发 UAC 升级重装");
                return install_and_start_via_elevation(&exe, &db_path, owner_sid.as_deref());
            }
            match read_heartbeat_status(&db_path) {
                HeartbeatStatus::Present => AutoStartResult::AlreadyRunning,
                HeartbeatStatus::Missing => {
                    log::warn!("SCM 标记 Running 但数据库缺少心跳，触发 UAC 升级迁移");
                    install_and_start_via_elevation(&exe, &db_path, owner_sid.as_deref())
                }
                HeartbeatStatus::NoDb | HeartbeatStatus::DbError => AutoStartResult::AlreadyRunning,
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

#[derive(Debug)]
enum HeartbeatStatus {
    Present,
    Missing,
    NoDb,
    DbError,
}

fn verify_after_elevation(exe: &Path, db_path: &Path, success: AutoStartResult, label: &str) -> AutoStartResult {
    std::thread::sleep(POST_START_POLL);
    match run_service_cmd(exe, &["service-status"]) {
        Ok(0) => match verify_service_real_state(db_path) {
            Ok(()) => success,
            Err(e) => AutoStartResult::StartFailed(format!("{label} 后{e}")),
        },
        Ok(c) => AutoStartResult::StartFailed(format!("{label} 后 status 仍非 0 (code={c})")),
        Err(e) => AutoStartResult::StartFailed(format!("{label} 后 status 失败: {e}")),
    }
}

fn elevation_failure(outcome: ElevateOutcome, denied: AutoStartResult, label: &str) -> AutoStartResult {
    match outcome {
        ElevateOutcome::Ok(code) => AutoStartResult::StartFailed(format!("{label} 退出码非 0: {code}")),
        ElevateOutcome::UacDenied => denied,
        ElevateOutcome::ShellFailed(c) => AutoStartResult::StartFailed(format!("提权 ShellExecuteExW 失败 (code={c})")),
        ElevateOutcome::Timeout => AutoStartResult::StartFailed(format!("{label} 超时未退出（SCM 或迁移卡住）")),
        ElevateOutcome::Unsupported => AutoStartResult::StartFailed("当前 OS 不支持 UAC 提权".into()),
        ElevateOutcome::Os(e) => AutoStartResult::StartFailed(format!("提权 OS 错误: {e}")),
    }
}

fn install_and_start_via_elevation(exe: &Path, db_path: &Path, owner_sid: Option<&str>) -> AutoStartResult {
    log::info!("请求 UAC 提权执行 service-install-start（含旧库迁移与运行校验）");
    let db_arg = resolve_service_db_path(exe, db_path).to_string_lossy().into_owned();
    let args = elevated_service_args("service-install-start", &db_arg, owner_sid);
    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let outcome = elevate::spawn_elevated_and_wait(exe, &refs, ELEVATE_TIMEOUT);
    log::info!("install-start 提权结果: {}", outcome.message());
    if matches!(outcome, ElevateOutcome::Ok(0)) {
        return verify_after_elevation(exe, db_path, AutoStartResult::InstalledAndStarted, "install-start");
    }
    elevation_failure(outcome, AutoStartResult::NotRegistered, "install-start")
}

fn read_heartbeat_status(db_path: &Path) -> HeartbeatStatus {
    use rusqlite::OpenFlags;
    if !db_path.exists() {
        return HeartbeatStatus::NoDb;
    }
    let conn = match rusqlite::Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    ) {
        Ok(c) => c,
        Err(_e) => return HeartbeatStatus::DbError,
    };
    let count: Result<i64, _> = conn.query_row(
        "SELECT COUNT(*) FROM service_heartbeat",
        [],
        |r| r.get(0),
    );
    match count {
        Ok(n) if n > 0 => HeartbeatStatus::Present,
        Ok(_) => HeartbeatStatus::Missing,
        Err(e) => {
            if e.to_string().contains("no such table") {
                HeartbeatStatus::Missing
            } else {
                HeartbeatStatus::DbError
            }
        }
    }
}

fn start_via_elevation(exe: &Path, db_path: &Path) -> AutoStartResult {
    log::info!("service 已注册但未运行，请求 UAC 提权以执行 start");
    let db_arg = resolve_service_db_path(exe, db_path).to_string_lossy().into_owned();
    let outcome = elevate::spawn_elevated_and_wait(
        exe,
        &["service-start", "--db", &db_arg],
        ELEVATE_TIMEOUT,
    );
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
    stop_service_via_elevation_with_exe(&exe)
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
            Err("停止后台服务超过 30 秒未完成，请稍后重试或手动停止服务。".into())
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

    // 安全边界：auto_start 传给服务安装/启动命令的 --db 不会保留相对路径，并锚定到受保护的 ProgramData 目录
    #[test]
    fn c28_resolve_service_db_path_absolutizes_relative_db_to_exe_dir() {
        let exe = std::env::temp_dir()
            .join("find_stutter_auto_start_dir")
            .join("find-stutter.exe");
        let resolved = resolve_service_db_path(&exe, Path::new("stutter.db"));
        assert!(resolved.is_absolute());
        assert_eq!(resolved, find_stutter_core::security::default_db_path());

        let explicit = std::env::temp_dir().join("custom_dir").join("my.db");
        assert_eq!(resolve_service_db_path(&exe, &explicit), explicit);
    }
}