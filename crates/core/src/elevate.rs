use std::ffi::OsStr;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevateOutcome {
    Ok(i32),

    UacDenied,

    ShellFailed(i32),

    Timeout,

    Unsupported,

    Os(String),
}

impl ElevateOutcome {
    pub fn message(&self) -> String {
        match self {
            Self::Ok(0) => "提权进程成功完成（退出码 0）".to_string(),
            Self::Ok(c) => format!("提权进程完成但退出码非 0: {}", c),
            Self::UacDenied => "UAC 弹窗被用户拒绝（点「否」或 ESC）".to_string(),
            Self::ShellFailed(c) => format!("ShellExecuteExW 失败 (code={})", c),
            Self::Timeout => "提权进程超时未退出".to_string(),
            Self::Unsupported => "当前 OS 不支持 UAC 提权（非 Windows）".to_string(),
            Self::Os(e) => format!("OS 字符串转换失败: {}", e),
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok(0))
    }
}

pub fn spawn_elevated_and_wait(exe: &Path, args: &[&str], timeout: Duration) -> ElevateOutcome {
    if !cfg!(windows) {
        return ElevateOutcome::Unsupported;
    }
    if !exe.exists() {
        return ElevateOutcome::ShellFailed(0);
    }

    #[cfg(windows)]
    {
        spawn_elevated_and_wait_impl(exe, args, timeout)
    }
}

#[cfg(windows)]
fn spawn_elevated_and_wait_impl(exe: &Path, args: &[&str], timeout: Duration) -> ElevateOutcome {
    use windows::Win32::Foundation::{CloseHandle, HWND, WAIT_EVENT, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{
        SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    use windows::core::PCWSTR;

    let mut cmd_line: Vec<u16> = args
        .iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
        .encode_utf16()
        .collect();
    cmd_line.push(0);

    let lp_verb = wide_string(OsStr::new("runas"));
    let lp_file = wide_string(exe.as_os_str());

    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI,
        hwnd: HWND(std::ptr::null_mut()),
        lpVerb: PCWSTR(lp_verb.as_ptr()),
        lpFile: PCWSTR(lp_file.as_ptr()),
        lpParameters: PCWSTR(cmd_line.as_ptr()),
        lpDirectory: PCWSTR::null(),

        nShow: SW_HIDE.0,
        lpClass: PCWSTR::null(),
        ..Default::default()
    };

    let result = unsafe { ShellExecuteExW(&mut info) };
    if let Err(e) = result {
        let code = e.code().0;
        if code == 1223 || code == 0x800704C7u32 as i32 {
            return ElevateOutcome::UacDenied;
        }
        return ElevateOutcome::Os(format!("ShellExecuteExW HRESULT 0x{:08X}", code as u32));
    }

    let h_process = info.hProcess;
    if h_process.is_invalid() {
        return ElevateOutcome::ShellFailed(0);
    }

    let wait_result = unsafe { WaitForSingleObject(h_process, timeout.as_millis() as u32) };
    match wait_result {
        WAIT_EVENT(0) => {
            let mut exit_code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(h_process, &mut exit_code) };
            unsafe {
                let _ = CloseHandle(h_process);
            }
            if ok.is_ok() {
                ElevateOutcome::Ok(exit_code as i32)
            } else {
                ElevateOutcome::Os("GetExitCodeProcess failed".into())
            }
        }
        WAIT_TIMEOUT => {
            unsafe {
                let _ = CloseHandle(h_process);
            }
            ElevateOutcome::Timeout
        }
        _ => {
            unsafe {
                let _ = CloseHandle(h_process);
            }
            ElevateOutcome::Os(format!("WaitForSingleObject 异常: {:?}", wait_result))
        }
    }
}

#[cfg(windows)]
fn wide_string(s: &OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut out = String::from("\"");
    let mut n = 0;
    for c in arg.chars() {
        if c == '\\' {
            n += 1;
            continue;
        }
        out.extend(std::iter::repeat_n(
            '\\',
            if c == '"' { 2 * n + 1 } else { n },
        ));
        out.push(c);
        n = 0;
    }
    out.extend(std::iter::repeat_n('\\', 2 * n));
    out.push('"');
    out
}

#[test]
fn c28_elevation_arguments() {
    for (input, expected) in [
        ("", "\"\""),
        ("abc", "abc"),
        ("a\tb", "\"a\tb\""),
        ("C:\\My App\\", "\"C:\\My App\\\\\""),
        ("a\"b", "\"a\\\"b\""),
        ("a\\\\\"", "\"a\\\\\\\\\\\"\""),
    ] {
        assert_eq!(quote_windows_arg(input), expected);
    }
}

fn known_folder(id: &windows::core::GUID) -> anyhow::Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::UI::Shell::{KF_FLAG_DEFAULT, SHGetKnownFolderPath};
    unsafe {
        let path = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None)?;
        let base = std::path::PathBuf::from(std::ffi::OsString::from_wide(path.as_wide()));
        windows::Win32::System::Com::CoTaskMemFree(Some(path.0.cast()));
        Ok(base)
    }
}

pub fn service_copy_dir() -> std::path::PathBuf {
    known_folder(&windows::Win32::UI::Shell::FOLDERID_ProgramFiles)
        .expect("无法获取系统程序目录")
        .join("FindStutter")
        .join("bin")
}

pub fn cleanup_legacy_copy(previous: &std::path::Path) {
    use std::os::windows::fs::MetadataExt;
    let Ok(base) = known_folder(&windows::Win32::UI::Shell::FOLDERID_LocalAppData) else {
        return;
    };
    let file = base.join("FindStutter").join("find-stutter-service.exe");
    let command = previous.to_string_lossy().to_ascii_lowercase();
    let path = file.to_string_lossy().to_ascii_lowercase();
    if !(command == path
        || command.starts_with(&format!("{path} "))
        || command.starts_with(&format!("\"{path}\"")))
    {
        return;
    }
    if file
        .ancestors()
        .all(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & 0x400 == 0))
        && let Err(e) = std::fs::remove_file(&file)
    {
        log::warn!("旧服务副本清理失败 {e}");
    }
}

pub fn service_copy_path() -> std::path::PathBuf {
    service_copy_dir().join("find-stutter-service.exe")
}

pub fn refresh_service_copy() -> anyhow::Result<()> {
    use std::fs;
    use windows::Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::Authorization::*,
        Security::*,
        Storage::FileSystem::*,
    };
    use windows::core::{HSTRING, w};
    let dir = service_copy_dir();
    let dst = service_copy_path();
    for p in dir.ancestors().collect::<Vec<_>>().into_iter().rev() {
        check_service_path(p)?;
        if p == dir || Some(p) == dir.parent() {
            if !p.try_exists()? {
                fs::create_dir(p)?;
            }
            check_service_path(p)?;
            unsafe {
                let mut sd = PSECURITY_DESCRIPTOR::default();
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    w!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;AU)"),
                    SDDL_REVISION_1,
                    &mut sd,
                    None,
                )?;
                let result = SetFileSecurityW(
                    &HSTRING::from(p),
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    sd,
                )
                .ok();
                let _ = LocalFree(Some(HLOCAL(sd.0)));
                result?;
            }
        }
    }
    check_service_path(&dst)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!("service-{}-{nanos}.tmp", std::process::id()));
    check_service_path(&tmp)?;
    let mut output = fs::File::create_new(&tmp)?;
    let result = (|| -> anyhow::Result<()> {
        let source = std::env::current_exe()?;
        let expected_hash = crate::security::sha256_file(&source)?;
        let mut input = fs::File::open(&source)?;
        std::io::copy(&mut input, &mut output)?;
        output.set_modified(input.metadata()?.modified()?)?;
        output.sync_all()?;
        drop(output);
        unsafe {
            MoveFileExW(
                &HSTRING::from(tmp.as_path()),
                &HSTRING::from(dst.as_path()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )?;
        }
        anyhow::ensure!(
            crate::security::sha256_file(&dst)? == expected_hash,
            "服务副本内容校验失败"
        );
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

pub fn service_copy_matches(exe: &std::path::Path) -> bool {
    let dst = service_copy_path();
    match (
        crate::security::sha256_file(exe),
        crate::security::sha256_file(&dst),
    ) {
        (Ok(src), Ok(dst)) => src == dst,
        _ => false,
    }
}
fn check_service_path(path: &std::path::Path) -> anyhow::Result<()> {
    use std::fs;
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    match fs::symlink_metadata(path) {
        Ok(m) => {
            anyhow::ensure!(
                m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
                "拒绝重解析路径 {}",
                path.display()
            );
            if m.is_file() {
                crate::security::ensure_single_hardlink(path)?;
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

pub fn ensure_no_reparse_in_chain(path: &std::path::Path) -> anyhow::Result<()> {
    check_service_path(path)?;
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        check_service_path(std::path::Path::new(&sidecar))?;
    }
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        check_service_path(ancestor)?;
    }
    Ok(())
}

#[test]
fn c28_service_path_rejects_reparse_points() {
    let users = known_folder(&windows::Win32::UI::Shell::FOLDERID_UserProfiles).unwrap();
    let alias = users.join("All Users");
    if alias.is_symlink() {
        assert!(check_service_path(&alias).is_err());
    }
    assert!(service_copy_path().is_absolute());
}

#[test]
fn c28_reparse_chain_rejects_junction() {
    let base = std::env::temp_dir().join(format!(
        "find-stutter-junction-{}",
        std::process::id()
    ));
    let target = base.join("target");
    let link = base.join("link");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&target).unwrap();
    let cmd = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("cmd.exe");
    let status = std::process::Command::new(cmd)
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&link)
        .arg(&target)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(ensure_no_reparse_in_chain(&link).is_err());
    assert!(ensure_no_reparse_in_chain(&link.join("stutter.db")).is_err());
    assert!(ensure_no_reparse_in_chain(&target.join("stutter.db")).is_ok());
    let _ = std::fs::remove_dir(&link);
    let _ = std::fs::remove_dir_all(&base);
}
