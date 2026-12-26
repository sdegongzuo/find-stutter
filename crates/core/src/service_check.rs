// 升级与启动后的真实状态校验：SCM 注册路径、运行进程身份及数据库路径，不再只看 status 退出码或副本哈希。
use std::path::Path;

pub const SERVICE_NAME: &str = "FindStutter";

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

pub fn expected_service_launch_tokens(expected_exe: &Path, db_path: &Path) -> Vec<String> {
    vec![
        expected_exe.to_string_lossy().into_owned(),
        "service-scm".to_string(),
        "--db".to_string(),
        db_path.to_string_lossy().into_owned(),
    ]
}

pub fn launch_matches(line: &str, expected_exe: &Path, db_path: &Path) -> bool {
    let args = parse_command_line(line);
    if args.len() < 4 || args[1] != "service-scm" || args[2] != "--db" {
        return false;
    }
    crate::security::paths_eq_ci(Path::new(&args[0]), expected_exe)
        && crate::security::paths_eq_ci(Path::new(&args[3]), db_path)
}

#[cfg(windows)]
pub fn query_service_binary_path(service_name: &str) -> anyhow::Result<Option<String>> {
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
        Ok(Some(text))
    }
}

#[cfg(windows)]
pub fn verify_service_config(expected_exe: &Path, db_path: &Path) -> anyhow::Result<String> {
    let line = query_service_binary_path(SERVICE_NAME)?
        .ok_or_else(|| anyhow::anyhow!("服务未注册"))?;
    anyhow::ensure!(
        launch_matches(&line, expected_exe, db_path),
        "SCM 注册路径或数据库参数不符（实际: {line}）"
    );
    Ok(line)
}

#[cfg(windows)]
pub struct ServiceStatusSnapshot {
    pub running: bool,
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
        let status = &*(buf.as_ptr() as *const SERVICE_STATUS_PROCESS);
        Ok(Some(ServiceStatusSnapshot {
            running: status.dwCurrentState == SERVICE_RUNNING,
            pid: status.dwProcessId,
        }))
    }
}

#[cfg(windows)]
pub fn verify_service_running(expected_exe: &Path, db_path: &Path) -> anyhow::Result<u32> {
    let _ = verify_service_config(expected_exe, db_path)?;
    let snap = query_service_status(SERVICE_NAME)?
        .ok_or_else(|| anyhow::anyhow!("服务未注册"))?;
    anyhow::ensure!(snap.running, "服务未处于运行状态");
    anyhow::ensure!(snap.pid != 0, "服务进程 PID 无效");
    let Some(actual_exe) = crate::security::process_exe_path(snap.pid) else {
        anyhow::bail!("无法查询服务进程可执行路径");
    };
    anyhow::ensure!(
        crate::security::paths_eq_ci(&actual_exe, expected_exe),
        "运行中的服务进程路径不符（实际: {}）",
        actual_exe.display()
    );
    anyhow::ensure!(
        crate::security::process_user_sid_string(snap.pid).as_deref() == Some("S-1-5-18"),
        "运行中的服务进程不是 SYSTEM 身份"
    );
    anyhow::ensure!(
        crate::security::process_is_elevated(snap.pid),
        "运行中的服务进程未提权"
    );
    Ok(snap.pid)
}

#[cfg(not(windows))]
pub fn query_service_binary_path(_service_name: &str) -> anyhow::Result<Option<String>> { Ok(None) }
#[cfg(not(windows))]
pub fn verify_service_config(_expected_exe: &Path, _db_path: &Path) -> anyhow::Result<String> { anyhow::bail!("非 Windows") }
#[cfg(not(windows))]
pub struct ServiceStatusSnapshot { pub running: bool, pub pid: u32 }
#[cfg(not(windows))]
pub fn query_service_status(_service_name: &str) -> anyhow::Result<Option<ServiceStatusSnapshot>> { Ok(None) }
#[cfg(not(windows))]
pub fn verify_service_running(_expected_exe: &Path, _db_path: &Path) -> anyhow::Result<u32> { anyhow::bail!("非 Windows") }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn launch_line_requires_exact_exe_and_db() {
        let exe = Path::new(r"C:\Program Files\FindStutter\bin\find-stutter-service.exe");
        let db = Path::new(r"C:\ProgramData\FindStutter\stutter.db");
        let line = r#""C:\Program Files\FindStutter\bin\find-stutter-service.exe" service-scm --db C:\ProgramData\FindStutter\stutter.db"#;
        assert!(launch_matches(line, exe, db));
        let other = Path::new(r"C:\ProgramData\FindStutter\other.db");
        assert!(!launch_matches(line, exe, other));
        assert!(!launch_matches(r"C:\evil.exe service-scm --db C:\ProgramData\FindStutter\stutter.db", exe, db));
    }
}
