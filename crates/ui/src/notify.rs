use chrono::{DateTime, Utc};
use find_stutter_core::{NotificationConfig, Severity, StutterEvent};


pub fn should_notify(
    last_notified_at: Option<DateTime<Utc>>,
    event: &StutterEvent,
    cfg: &NotificationConfig,
) -> bool {
    if !cfg.stutter_alert {
        return false;
    }
    if !severity_meets_min(event.severity, &cfg.min_severity) {
        return false;
    }


    match last_notified_at {
        Some(last) => event.timestamp > last,
        None => true,
    }
}


pub fn severity_meets_min(sev: Severity, min_severity: &str) -> bool {
    let rank = |s: Severity| match s {
        Severity::Minor => 1,
        Severity::Major => 2,
        Severity::Critical => 3,
    };
    let min_rank = match min_severity.trim().to_ascii_lowercase().as_str() {
        "minor" => 1,
        "major" => 2,
        "critical" => 3,
        _ => 3,
    };
    rank(sev) >= min_rank
}


pub fn show_stutter_notification(event: &StutterEvent) {
    let title = match event.severity {
        Severity::Major => "find-stutter: 检测到卡顿 (Major)",
        Severity::Critical => "find-stutter: 检测到严重卡顿 (Critical)",
        Severity::Minor => "find-stutter: 检测到卡顿 (Minor)",
    };
    let mut culprit_lines = String::new();
    if !event.culprits.is_empty() {
        let top: Vec<String> = event
            .culprits
            .iter()
            .take(3)

            .map(|p| format!("{} ({:.0}%, {}MB)", p.name, p.cpu_usage_percent, p.mem_used_mb))
            .collect();
        culprit_lines = format!("\n元凶进程: {}", top.join("; "));
    }
    let body = format!(
        "持续 {}ms\n{}{}",
        event.duration_ms,
        event.causes.join("; "),
        culprit_lines
    );

    #[cfg(windows)]
    show_balloon(title, &body, event.severity);

    #[cfg(not(windows))]
    log::info!("[notify] {} {}", title, body);
}


#[cfg(windows)]
fn show_balloon(title: &str, body: &str, severity: Severity) {
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIIF_ERROR, NIIF_WARNING,
        NOTIFYICONDATAW, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, LoadIconW, HWND_MESSAGE, IDI_APPLICATION,
        WINDOW_EX_STYLE, WS_OVERLAPPED,
    };

    unsafe {

        let class_name = windows::core::PCWSTR("STATIC".encode_utf16().collect::<Vec<_>>().as_ptr());
        let hwnd = match CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class_name,
            windows::core::PCWSTR::null(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            None,
            None,
        ) {
            Ok(h) => h,
            Err(e) => {
                log::warn!("notify: CreateWindowExW failed: {}", e);
                return;
            }
        };

        let icon = LoadIconW(None, IDI_APPLICATION).unwrap_or_default();
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_ICON | NIF_INFO | NIF_MESSAGE;
        nid.uCallbackMessage = 0x8000;
        nid.hIcon = icon;

        write_wide(&mut nid.szInfo, body);
        write_wide(&mut nid.szInfoTitle, title);
        nid.dwInfoFlags = match severity {
            Severity::Critical => NIIF_ERROR,
            Severity::Major => NIIF_WARNING,
            Severity::Minor => NIIF_WARNING,
        };


        let _ = Shell_NotifyIconW(NIM_ADD, &nid);
        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);

        std::thread::sleep(std::time::Duration::from_millis(200));
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        let _ = DestroyWindow(hwnd);
    }
}


#[cfg(windows)]
fn write_wide(dst: &mut [u16], s: &str) {
    let mut it = s.encode_utf16();
    for slot in dst.iter_mut() {
        *slot = it.next().unwrap_or(0);
        if *slot == 0 {
            break;
        }
    }
}
