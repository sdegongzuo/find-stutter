// 升级与启动后的真实状态校验：SCM 注册路径、运行进程身份、创建时间与本实例心跳，不再只看 status 退出码或旧心跳。
use std::path::Path;

pub const SERVICE_NAME: &str = "FindStutter";
// 心跳 timestamp 与进程创建时间的允许偏差（毫秒），覆盖亚秒取整误差。
const HEARTBEAT_CLOCK_TOLERANCE_MS: i64 = 500;
// 1601-01-01 到 1970-01-01 的 100ns FILETIME tick 数。
#[cfg(windows)]
const FILETIME_UNIX_EPOCH_OFFSET_TICKS: u64 = 116_444_736_000_000_000;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct TableCount {
    pub table: String,
    pub rows: i64,
}

pub fn parse_command_line(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_token = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                has_token = true;
            }
            '\\' => {
                let mut slashes = 1usize;
                while chars.peek() == Some(&'\\') {
                    chars.next();
                    slashes += 1;
                }
                if chars.peek() == Some(&'"') {
                    if in_quotes {
                        for _ in 0..slashes / 2 { cur.push('\\'); }
                        if slashes % 2 == 1 {
                            chars.next();
                            cur.push('"');
                        }
                        has_token = true;
                    } else {
                        for _ in 0..slashes / 2 { cur.push('\\'); }
                        if slashes % 2 == 1 {
                            chars.next();
                            in_quotes = true;
                        } else {
                            cur.push('\\');
                        }
                        has_token = true;
                    }
                } else {
                    for _ in 0..slashes { cur.push('\\'); }
                    has_token = true;
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_token {
                    args.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        args.push(cur);
    }
    args
}

// C28/C37：SCM 注册命令行固定为 "<exe>" service-scm，不带 --db（数据库固定 default_db_path()）。
pub fn expected_service_launch_tokens(expected_exe: &Path, _db_path: &Path) -> Vec<String> {
    vec![
        expected_exe.to_string_lossy().into_owned(),
        "service-scm".to_string(),
    ]
}

pub fn launch_matches(line: &str, expected_exe: &Path, _db_path: &Path) -> bool {
    let args = parse_command_line(line);
    args.len() == 2
        && args[1] == "service-scm"
        && crate::security::paths_eq_ci(Path::new(&args[0]), expected_exe)
}

// 打开并检查服务数据库完整性及心跳表是否真实有数据（替代原 migration::verify_service_database，不含任何迁移）。
pub fn verify_service_database(db_path: &Path) -> anyhow::Result<()> {
    let conn = rusqlite::Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    let integrity: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    anyhow::ensure!(integrity == "ok", "数据库完整性检查失败: {integrity}");
    let has_heartbeat: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='service_heartbeat'",
        [],
        |r| r.get(0),
    )?;
    anyhow::ensure!(has_heartbeat > 0, "运行实例尚未写入数据库心跳表");
    let hb: i64 = conn.query_row("SELECT COUNT(*) FROM service_heartbeat", [], |r| r.get(0))?;
    anyhow::ensure!(hb > 0, "运行实例数据库心跳为空");
    Ok(())
}

/// C28：替换服务 EXE / 修改 SCM 之前的只读兼容性前置检查。
/// 仅允许 user_version <= logger::SCHEMA_VERSION 的可读 SQLite 库；纯增量新增表不影响判定，绝不修改库内容。
pub fn check_service_db_compatible(db_path: &Path) -> anyhow::Result<()> {
    let meta = match std::fs::symlink_metadata(db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    anyhow::ensure!(meta.is_file(), "固定库路径不是普通文件: {}", db_path.display());
    let conn = rusqlite::Connection::open_with_flags(
        db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|e| anyhow::anyhow!("固定库不是有效 SQLite 数据库或不可读（拒绝升级）: {e}"))?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let user_version: i64 = conn
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .map_err(|e| anyhow::anyhow!("读取固定库 PRAGMA user_version 失败（拒绝升级）: {e}"))?;
    anyhow::ensure!(
        user_version <= crate::logger::SCHEMA_VERSION,
        "固定库 schema 版本 user_version={user_version} 高于本程序支持的 {}，拒绝升级（未改动服务 EXE 或 SCM 注册）",
        crate::logger::SCHEMA_VERSION
    );
    let core_non_tables: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('samples', 'stutter_events', 'service_heartbeat') AND type <> 'table'",
        [],
        |r| r.get(0),
    )?;
    anyhow::ensure!(core_non_tables == 0, "固定库核心表结构异常（存在同名非表对象），拒绝升级");
    Ok(())
}

fn parse_heartbeat_ms(raw: &str) -> Option<i64> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Some(dt.timestamp_millis());
    }
    raw.trim().parse::<i64>().ok()
}

const HEARTBEAT_MAX_AGE_MS: i64 = 90_000;

fn heartbeat_is_fresh_for_pid(
    row_pid: i64,
    instance_id: &str,
    startup_seq: i64,
    timestamp: &str,
    expected_pid: u32,
    now_ms: i64,
) -> Option<i64> {
    if row_pid != i64::from(expected_pid) || instance_id.is_empty() || startup_seq < 2 {
        return None;
    }
    let hb_ms = parse_heartbeat_ms(timestamp)?;
    // C28: 心跳不仅要属于当前实例，还要新鲜（服务循环长期卡死时旧心跳不算健康运行）。
    // C28: 允许正常 60s 落盘周期和调度延迟。
    if now_ms - hb_ms <= HEARTBEAT_MAX_AGE_MS && hb_ms - now_ms <= HEARTBEAT_CLOCK_TOLERANCE_MS * 120 {
        Some(hb_ms)
    } else {
        None
    }
}

fn heartbeat_matches_instance(
    row_pid: i64,
    instance_id: &str,
    startup_seq: i64,
    timestamp: &str,
    expected_pid: u32,
    process_created_ms: i64,
    now_ms: i64,
) -> bool {
    heartbeat_is_fresh_for_pid(row_pid, instance_id, startup_seq, timestamp, expected_pid, now_ms)
        .is_some_and(|hb_ms| hb_ms >= process_created_ms - HEARTBEAT_CLOCK_TOLERANCE_MS)
}

// C28: 标准用户不能打开 SYSTEM 进程 token（OpenProcessToken 被拒），改查 SCM 服务账户配置确认运行身份为 LocalSystem。
#[cfg(windows)]
pub fn query_service_start_name(service_name: &str) -> anyhow::Result<Option<String>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT,
        SERVICE_QUERY_CONFIG,
    };
    let wname = crate::security::wide(service_name);
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;
        let svc = match OpenServiceW(scm, PCWSTR(wname.as_ptr()), SERVICE_QUERY_CONFIG) {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                let code = e.code().0 & 0xFFFF;
                if code == ERROR_SERVICE_DOES_NOT_EXIST.0 as i32 {
                    return Ok(None);
                }
                return Err(e.into());
            }
        };
        let mut needed = 0u32;
        let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
        anyhow::ensure!(needed > 0, "无法查询服务配置大小");
        let mut buf = vec![0u8; needed as usize];
        let res = QueryServiceConfigW(
            svc,
            Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
            needed,
            &mut needed,
        );
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res?;
        let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
        let account = cfg.lpServiceStartName.to_string()?;
        Ok(Some(account))
    }
}

#[cfg(not(windows))]
pub fn query_service_start_name(_service_name: &str) -> anyhow::Result<Option<String>> { Ok(None) }

#[cfg(windows)]
pub fn query_service_binary_path(service_name: &str) -> anyhow::Result<Option<String>> {
    Ok(query_service_launch(service_name)?.map(|(path, _)| path))
}

#[cfg(windows)]
fn query_service_launch(service_name: &str) -> anyhow::Result<Option<(String, bool)>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT,
        SERVICE_QUERY_CONFIG,
    };
    let wname = crate::security::wide(service_name);
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;
        let svc = match OpenServiceW(scm, PCWSTR(wname.as_ptr()), SERVICE_QUERY_CONFIG) {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                let code = e.code().0 & 0xFFFF;
                if code == ERROR_SERVICE_DOES_NOT_EXIST.0 as i32 {
                    return Ok(None);
                }
                return Err(e.into());
            }
        };
        let mut needed = 0u32;
        let _ = QueryServiceConfigW(svc, None, 0, &mut needed);
        anyhow::ensure!(needed > 0, "无法查询服务配置大小");
        let mut buf = vec![0u8; needed as usize];
        let res = QueryServiceConfigW(
            svc,
            Some(buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW),
            needed,
            &mut needed,
        );
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res?;
        let cfg = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
        let text = cfg.lpBinaryPathName.to_string()?;
        Ok(Some((text, cfg.dwStartType != windows::Win32::System::Services::SERVICE_DISABLED)))
    }
}

#[cfg(windows)]
pub fn verify_service_config(expected_exe: &Path, db_path: &Path) -> anyhow::Result<String> {
    let (line, enabled) = query_service_launch(SERVICE_NAME)?
        .ok_or_else(|| anyhow::anyhow!("服务未注册"))?;
    anyhow::ensure!(enabled, "服务已禁用，需要重新安装");
    anyhow::ensure!(
        launch_matches(&line, expected_exe, db_path),
        "SCM 注册路径或启动参数不符（期望 \"{}\" service-scm，实际: {line}）",
        expected_exe.display()
    );
    Ok(line)
}

#[cfg(windows)]
pub struct ServiceStatusSnapshot {
    pub running: bool,
    pub stopped: bool,
    pub pid: u32,
}

#[cfg(windows)]
pub fn query_service_status(service_name: &str) -> anyhow::Result<Option<ServiceStatusSnapshot>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };
    let wname = crate::security::wide(service_name);
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;
        let svc = match OpenServiceW(scm, PCWSTR(wname.as_ptr()), SERVICE_QUERY_STATUS) {
            Ok(s) => s,
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                let code = e.code().0 & 0xFFFF;
                if code == ERROR_SERVICE_DOES_NOT_EXIST.0 as i32 {
                    return Ok(None);
                }
                return Err(e.into());
            }
        };
        let mut buf = [0u8; std::mem::size_of::<SERVICE_STATUS_PROCESS>()];
        let mut needed = 0u32;
        let res = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            Some(&mut buf),
            &mut needed,
        );
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        res?;
        let status = std::ptr::read_unaligned(buf.as_ptr().cast::<SERVICE_STATUS_PROCESS>());
        Ok(Some(ServiceStatusSnapshot {
            running: status.dwCurrentState == SERVICE_RUNNING,
            stopped: status.dwCurrentState == windows::Win32::System::Services::SERVICE_STOPPED,
            pid: status.dwProcessId,
        }))
    }
}

#[cfg(windows)]
fn process_creation_unix_ms(pid: u32) -> anyhow::Result<i64> {
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)?;
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let res = GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user);
        let _ = CloseHandle(process);
        res?;
        let ticks = ((creation.dwHighDateTime as u64) << 32) | u64::from(creation.dwLowDateTime);
        anyhow::ensure!(ticks > 0, "进程 {pid} 创建时间为零");
        let unix_ticks = ticks
            .checked_sub(FILETIME_UNIX_EPOCH_OFFSET_TICKS)
            .ok_or_else(|| anyhow::anyhow!("进程 {pid} 创建时间早于 Unix epoch"))?;
        Ok((unix_ticks / 10_000) as i64)
    }
}

#[cfg(windows)]
fn verify_scm_and_open_heartbeat(
    expected_exe: &Path,
) -> anyhow::Result<(std::path::PathBuf, u32)> {
    let fixed_db = crate::security::default_db_path();
    let _ = verify_service_config(expected_exe, &fixed_db)?;
    let snap = query_service_status(SERVICE_NAME)?
        .ok_or_else(|| anyhow::anyhow!("服务未注册"))?;
    anyhow::ensure!(snap.running, "服务未处于 SCM Running 状态");
    anyhow::ensure!(snap.pid != 0, "服务进程 PID 无效");
    // C1: LocalSystem 账户由 SCM 配置直接确认（普通用户查 SCM 无需打开 SYSTEM token；LocalSystem 即 S-1-5-18 高权限）。
    let start_name = query_service_start_name(SERVICE_NAME)?;
    let is_system_account = start_name.as_deref().is_some_and(|s| {
        s.eq_ignore_ascii_case("LocalSystem")
            || s.eq_ignore_ascii_case("NT AUTHORITY\\SYSTEM")
            || s.eq_ignore_ascii_case(".\\LocalSystem")
    });
    anyhow::ensure!(is_system_account, "服务账户不是 LocalSystem（实际: {start_name:?}）");
    Ok((fixed_db, snap.pid))
}

#[cfg(windows)]
fn read_heartbeat_row(fixed_db: &Path) -> anyhow::Result<(i64, String, i64, String)> {
    let conn = rusqlite::Connection::open_with_flags(
        fixed_db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(2))?;
    conn.query_row(
        "SELECT pid, instance_id, startup_seq, timestamp FROM service_heartbeat WHERE id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )
    .map_err(|e| anyhow::anyhow!("读取固定库服务心跳失败: {e}"))
}

// C28/C1：普通用户无法对 LocalSystem 服务调用 OpenProcess/QueryFullProcessImageNameW/GetProcessTimes；
// 改用无需提权的 SCM 配置 + 运行态 PID + LocalSystem 账户 + 受保护库新鲜心跳完成验收（提权侧仍须调 verify_service_running）。
#[cfg(windows)]
pub fn verify_service_running_unprivileged(expected_exe: &Path, _db_path: &Path) -> anyhow::Result<u32> {
    let (fixed_db, pid) = verify_scm_and_open_heartbeat(expected_exe)?;
    let (row_pid, instance_id, startup_seq, timestamp) = read_heartbeat_row(&fixed_db)?;
    anyhow::ensure!(
        heartbeat_is_fresh_for_pid(
            row_pid,
            &instance_id,
            startup_seq,
            &timestamp,
            pid,
            chrono::Utc::now().timestamp_millis(),
        )
        .is_some(),
        "心跳不属于当前服务实例或已过期（pid={row_pid}/{pid}, instance_id={instance_id:?}, startup_seq={startup_seq}, ts={timestamp}）",
    );
    Ok(pid)
}

// C28/C1：验收 Running 必须同时满足 SCM 配置、真实 SCM PID、进程创建时间、SYSTEM 身份以及该实例 seq>=2 的心跳。
#[cfg(windows)]
pub fn verify_service_running(expected_exe: &Path, _db_path: &Path) -> anyhow::Result<u32> {
    let (fixed_db, pid) = verify_scm_and_open_heartbeat(expected_exe)?;
    let Some(actual_exe) = crate::security::process_exe_path(pid) else {
        anyhow::bail!("无法查询服务进程可执行路径");
    };
    anyhow::ensure!(
        crate::security::paths_eq_ci(&actual_exe, expected_exe),
        "运行中的服务进程路径不符（实际: {}）",
        actual_exe.display()
    );
    let created_ms = process_creation_unix_ms(pid)?;
    let (row_pid, instance_id, startup_seq, timestamp) = read_heartbeat_row(&fixed_db)?;
    anyhow::ensure!(
        heartbeat_matches_instance(
            row_pid,
            &instance_id,
            startup_seq,
            &timestamp,
            pid,
            created_ms,
            chrono::Utc::now().timestamp_millis(),
        ),
        "心跳不属于当前服务实例或未完成启动确认（pid={row_pid}/{pid}, instance_id={instance_id:?}, startup_seq={startup_seq}, ts={timestamp}, proc_created_ms={created_ms}）",
    );
    Ok(pid)
}

#[cfg(not(windows))]
pub fn query_service_binary_path(_service_name: &str) -> anyhow::Result<Option<String>> { Ok(None) }
#[cfg(not(windows))]
pub fn verify_service_config(_expected_exe: &Path, _db_path: &Path) -> anyhow::Result<String> { anyhow::bail!("非 Windows") }
#[cfg(not(windows))]
pub struct ServiceStatusSnapshot { pub running: bool, pub stopped: bool, pub pid: u32 }
#[cfg(not(windows))]
pub fn query_service_status(_service_name: &str) -> anyhow::Result<Option<ServiceStatusSnapshot>> { Ok(None) }
#[cfg(not(windows))]
pub fn verify_service_running_unprivileged(_expected_exe: &Path, _db_path: &Path) -> anyhow::Result<u32> { anyhow::bail!("非 Windows") }
#[cfg(not(windows))]
pub fn verify_service_running(_expected_exe: &Path, _db_path: &Path) -> anyhow::Result<u32> { anyhow::bail!("非 Windows") }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_requires_fresh_timestamp_not_just_seq() {
        let now = 1_800_000_000_000i64;
        let ts_now = chrono::DateTime::from_timestamp_millis(now).unwrap().to_rfc3339();
        assert!(heartbeat_matches_instance(1234, "inst", 2, &ts_now, 1234, now - 60_000, now));
        let ts_old = chrono::DateTime::from_timestamp_millis(now - 600_000).unwrap().to_rfc3339();
        assert!(!heartbeat_matches_instance(1234, "inst", 2, &ts_old, 1234, now - 3_600_000, now));
        let regular = chrono::DateTime::from_timestamp_millis(now - 60_000).unwrap().to_rfc3339();
        assert!(heartbeat_matches_instance(1234, "inst", 2, &regular, 1234, now - 120_000, now));
        let ts_stale = chrono::DateTime::from_timestamp_millis(now - 91_000).unwrap().to_rfc3339();
        assert!(!heartbeat_matches_instance(1234, "inst", 2, &ts_stale, 1234, now - 3_600_000, now));
        let ts_future = chrono::DateTime::from_timestamp_millis(now + 120_000).unwrap().to_rfc3339();
        assert!(!heartbeat_matches_instance(1234, "inst", 2, &ts_future, 1234, now - 3_600_000, now));
    }

    #[test]
    fn launch_line_requires_service_scm_without_db_override() {
        let exe = Path::new(r"C:\Program Files\FindStutter\bin\find-stutter-service.exe");
        let db = Path::new(r"C:\ProgramData\FindStutter\stutter.db");
        let line = r#""C:\Program Files\FindStutter\bin\find-stutter-service.exe" service-scm"#;
        assert!(launch_matches(line, exe, db));
        assert!(!launch_matches(
            r#""C:\Program Files\FindStutter\bin\find-stutter-service.exe" service-scm --db C:\evil.db"#,
            exe,
            db
        ));
        assert!(!launch_matches(r#"C:\evil.exe service-scm"#, exe, db));
        assert_eq!(expected_service_launch_tokens(exe, db), vec![exe.to_string_lossy().to_string(), "service-scm".into()]);
    }

    #[test]
    fn heartbeat_accepts_only_matching_instance_pid_seq_and_time() {
        let base_ms = 1_800_000_000_000i64;
        let ts = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(base_ms + 10)
            .unwrap().to_rfc3339();
        assert!(heartbeat_matches_instance(4242, "inst-a", 2, &ts, 4242, base_ms, base_ms + 10));
        assert!(heartbeat_matches_instance(4242, "inst-a", 3, &ts, 4242, base_ms, base_ms + 10));
        // 旧 PID、空 instance_id、startup_seq=0/1、早于进程创建的旧心跳均拒绝。
        assert!(!heartbeat_matches_instance(41, "inst-a", 2, &ts, 4242, base_ms, base_ms + 10));
        assert!(!heartbeat_matches_instance(4242, "", 2, &ts, 4242, base_ms, base_ms + 10));
        assert!(!heartbeat_matches_instance(4242, "inst-a", 1, &ts, 4242, base_ms, base_ms + 10));
        assert!(!heartbeat_matches_instance(4242, "inst-a", 0, &ts, 4242, base_ms, base_ms + 10));
        let stale = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(base_ms - 60_000)
            .unwrap().to_rfc3339();
        assert!(!heartbeat_matches_instance(4242, "inst-a", 2, stale.as_str(), 4242, base_ms, base_ms + 10));
    }

    #[test]
    fn check_service_db_compatible_gates_user_version_and_corrupt_files() {
        let dir = std::env::temp_dir().join(format!("fs_db_compat_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.db");
        assert!(check_service_db_compatible(&missing).is_ok());

        let ok_db = dir.join("ok.db");
        {
            let conn = rusqlite::Connection::open(&ok_db).unwrap();
            conn.execute_batch(
                "CREATE TABLE samples(id INTEGER); CREATE TABLE extra_pure_additive(id TEXT); PRAGMA user_version = 1;"
            ).unwrap();
        }
        assert!(check_service_db_compatible(&ok_db).is_ok());

        {
            let conn = rusqlite::Connection::open(&ok_db).unwrap();
            conn.execute_batch("PRAGMA user_version = 2;").unwrap();
        }
        assert!(check_service_db_compatible(&ok_db).is_err());

        let bad_db = dir.join("corrupt.db");
        std::fs::write(&bad_db, b"this is not a sqlite database at all").unwrap();
        assert!(check_service_db_compatible(&bad_db).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
