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
                "服务未注册且 UAC 提权被拒绝（请手动以管理员身份运行 find-stutter-service install）"
                    .to_string()
            }
            Self::Skipped => "服务自动启动已关闭（跳过）".to_string(),
            Self::ExeNotFound => {
                "找不到 find-stutter-service.exe（未构建？请运行 cargo build --release -p find-stutter-service）"
                    .to_string()
            }
            Self::StartFailed(r) => format!("自动启动服务失败: {}（请手动运行 find-stutter-service start）", r),
        }
    }


    pub fn is_ok(&self) -> bool {
        matches!(
            self,
            Self::AlreadyRunning | Self::Started | Self::InstalledAndStarted
        )
    }
}

const ELEVATE_TIMEOUT: Duration = Duration::from_secs(30);


const POST_START_POLL: Duration = Duration::from_millis(1500);


pub fn auto_start_disabled() -> bool {
    std::env::var_os("FIND_STUTTER_SKIP_SERVICE").is_some()
}


pub fn ensure_service_running(db_path: &Path) -> AutoStartResult {
    if auto_start_disabled() {
        log::info!("服务自动启动已关闭（环境变量/配置），跳过");
        return AutoStartResult::Skipped;
    }

    ensure_service_running_with_exe(find_service_exe(), db_path)
}


pub fn ensure_service_running_with_exe(
    exe: Option<PathBuf>,
    db_path: &Path,
) -> AutoStartResult {
    let Some(exe) = exe else {
        return AutoStartResult::ExeNotFound;
    };


    let initial_code = match run_service_cmd(&exe, &["status"]) {
        Ok(c) => c,
        Err(e) => return AutoStartResult::StartFailed(format!("status 调用失败: {}", e)),
    };

    match initial_code {
        status_code::RUNNING => {


            match read_heartbeat_status(db_path) {
                HeartbeatStatus::Present => AutoStartResult::AlreadyRunning,
                HeartbeatStatus::Missing => {
                    log::warn!(
                        "SCM 标记 Running 但 db {} 缺 service_heartbeat，疑似旧版本 service，主动 stop + start 升级",
                        db_path.display()
                    );
                    restart_via_elevation(&exe)
                }
                HeartbeatStatus::NoDb | HeartbeatStatus::DbError => {


                    AutoStartResult::AlreadyRunning
                }
            }
        }
        status_code::NOT_FOUND => install_and_start_via_elevation(&exe),
        status_code::STOPPED => start_via_elevation(&exe),
        _ => AutoStartResult::StartFailed(format!(
            "service status 退出码 {} (非预期状态)",
            initial_code
        )),
    }
}


#[derive(Debug)]
enum HeartbeatStatus {

    Present,

    Missing,

    NoDb,

    DbError,
}


fn restart_via_elevation(exe: &Path) -> AutoStartResult {

    let outcome = elevate::spawn_elevated_and_wait(exe, &["install"], ELEVATE_TIMEOUT);
    log::info!("install (升级) 提权结果: {}", outcome.message());

    match outcome {
        ElevateOutcome::Ok(0) => {
            std::thread::sleep(POST_START_POLL);
            match run_service_cmd(exe, &["status"]) {
                Ok(0) => {


                    AutoStartResult::InstalledAndStarted
                }
                Ok(c) => AutoStartResult::StartFailed(format!(
                    "install 升级后 status 非 0 (code={})",
                    c
                )),
                Err(e) => AutoStartResult::StartFailed(format!("install 升级后 status 失败: {}", e)),
            }
        }
        ElevateOutcome::UacDenied => AutoStartResult::StartFailed(
            "UAC 提权被拒绝（无法升级 service binary）".into(),
        ),
        ElevateOutcome::Ok(code) => AutoStartResult::StartFailed(format!(
            "install 退出码非 0: {}",
            code
        )),
        ElevateOutcome::ShellFailed(c) => AutoStartResult::StartFailed(format!(
            "提权 ShellExecuteExW 失败 (code={})",
            c
        )),
        ElevateOutcome::Timeout => AutoStartResult::StartFailed(
            "install 30s 内未退出".into(),
        ),
        ElevateOutcome::Unsupported => AutoStartResult::StartFailed(
            "当前 OS 不支持 UAC 提权".into(),
        ),
        ElevateOutcome::Os(e) => AutoStartResult::StartFailed(format!("提权 OS 错误: {}", e)),
    }
}


fn read_heartbeat_status(db_path: &Path) -> HeartbeatStatus {
    use rusqlite::OpenFlags;

    if !db_path.exists() {
        return HeartbeatStatus::NoDb;
    }

    let conn = match rusqlite::Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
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


fn install_and_start_via_elevation(exe: &Path) -> AutoStartResult {
    log::info!("service 未注册，请求 UAC 提权以执行 install-start");
    let outcome = elevate::spawn_elevated_and_wait(exe, &["install-start"], ELEVATE_TIMEOUT);
    log::info!("install-start 提权结果: {}", outcome.message());

    match outcome {
        ElevateOutcome::Ok(0) => {
            std::thread::sleep(POST_START_POLL);
            match run_service_cmd(exe, &["status"]) {
                Ok(0) => AutoStartResult::InstalledAndStarted,
                Ok(c) => AutoStartResult::StartFailed(format!(
                    "install-start 退出 0 但 status 仍非 0 (code={})",
                    c
                )),
                Err(e) => AutoStartResult::StartFailed(format!("install-start 后 status 失败: {}", e)),
            }
        }
        ElevateOutcome::UacDenied => AutoStartResult::NotRegistered,
        ElevateOutcome::Ok(code) => AutoStartResult::StartFailed(format!(
            "install-start 退出码非 0: {}",
            code
        )),
        ElevateOutcome::ShellFailed(c) => AutoStartResult::StartFailed(format!(
            "提权 ShellExecuteExW 失败 (code={})",
            c
        )),
        ElevateOutcome::Timeout => AutoStartResult::StartFailed(
            "install-start 30s 内未退出（SCM 可能卡住）".into(),
        ),
        ElevateOutcome::Unsupported => AutoStartResult::StartFailed(
            "当前 OS 不支持 UAC 提权（请手动管理员运行 install）".into(),
        ),
        ElevateOutcome::Os(e) => AutoStartResult::StartFailed(format!("提权 OS 错误: {}", e)),
    }
}


fn start_via_elevation(exe: &Path) -> AutoStartResult {
    log::info!("service 已注册但未运行，请求 UAC 提权以执行 start");
    let outcome = elevate::spawn_elevated_and_wait(exe, &["start"], ELEVATE_TIMEOUT);
    log::info!("start 提权结果: {}", outcome.message());

    match outcome {
        ElevateOutcome::Ok(0) => {
            std::thread::sleep(POST_START_POLL);
            match run_service_cmd(exe, &["status"]) {
                Ok(0) => AutoStartResult::Started,
                Ok(c) => AutoStartResult::StartFailed(format!(
                    "start 退出 0 但 status 仍非 0 (code={})",
                    c
                )),
                Err(e) => AutoStartResult::StartFailed(format!("start 后 status 失败: {}", e)),
            }
        }
        ElevateOutcome::UacDenied => AutoStartResult::StartFailed(
            "UAC 提权被拒绝（服务已注册但未运行）".into(),
        ),
        ElevateOutcome::Ok(code) => AutoStartResult::StartFailed(format!(
            "start 退出码非 0: {}",
            code
        )),
        ElevateOutcome::ShellFailed(c) => AutoStartResult::StartFailed(format!(
            "提权 ShellExecuteExW 失败 (code={})",
            c
        )),
        ElevateOutcome::Timeout => AutoStartResult::StartFailed("start 30s 内未退出".into()),
        ElevateOutcome::Unsupported => AutoStartResult::StartFailed(
            "当前 OS 不支持 UAC 提权".into(),
        ),
        ElevateOutcome::Os(e) => AutoStartResult::StartFailed(format!("提权 OS 错误: {}", e)),
    }
}


fn find_service_exe() -> Option<PathBuf> {
    let candidates = collect_exe_candidates();
    candidates.into_iter().find(|p| p.exists())
}

fn collect_exe_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();

    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            out.push(dir.join("find-stutter-service.exe"));
            out.push(dir.join("find-stutter-service"));
        }
    }

    if let Ok(cwd) = std::env::current_dir() {
        out.push(cwd.join("find-stutter-service.exe"));
        out.push(cwd.join("find-stutter-service"));
    }

    if let Some(p) = which_service_exe() {
        out.push(p);
    }

    out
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

#[cfg(windows)]
fn which_service_exe() -> Option<PathBuf> {
    let output = hidden_command("where")
        .arg("find-stutter-service")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&output.stdout);
    s.lines().next().map(|l| PathBuf::from(l.trim()))
}

#[cfg(not(windows))]
fn which_service_exe() -> Option<PathBuf> {
    let output = hidden_command("which")
        .arg("find-stutter-service")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&output.stdout);
    s.lines().next().map(|l| PathBuf::from(l.trim()))
}


fn run_service_cmd(exe: &Path, args: &[&str]) -> std::io::Result<i32> {
    let output = hidden_command(exe)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()?;
    if !output.status.success() && !output.stdout.is_empty() {
        if let Ok(s) = std::str::from_utf8(&output.stdout) {
            for line in s.lines() {
                log::info!("[service {}] {}", args.join(" "), line);
            }
        }
    }
    Ok(output.status.code().unwrap_or(-1))
}
