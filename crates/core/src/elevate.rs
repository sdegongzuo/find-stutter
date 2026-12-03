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


pub fn spawn_elevated_and_wait(
    exe: &Path,
    args: &[&str],
    timeout: Duration,
) -> ElevateOutcome {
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
fn spawn_elevated_and_wait_impl(
    exe: &Path,
    args: &[&str],
    timeout: Duration,
) -> ElevateOutcome {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HWND, WAIT_EVENT, WAIT_TIMEOUT};
    use windows::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject,
    };


    let mut cmd_line: Vec<u16> = vec![];
    for (i, a) in args.iter().enumerate() {
        if i > 0 {
            cmd_line.push(' ' as u16);
        }
        if a.contains(' ') || a.contains('\t') {
            cmd_line.push('"' as u16);
            for c in a.encode_utf16() {
                cmd_line.push(c);
            }
            cmd_line.push('"' as u16);
        } else {
            for c in a.encode_utf16() {
                cmd_line.push(c);
            }
        }
    }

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
