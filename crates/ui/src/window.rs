use raw_window_handle::HasWindowHandle;
use slint::ComponentHandle;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::UI::Shell::{DefSubclassProc, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    DefWindowProcW,
    GetWindowLongPtrW, GetWindowRect, GWL_EXSTYLE, GWL_STYLE, IsIconic,
    SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SWP_SHOWWINDOW,
    SW_RESTORE, HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCLIENT, HTLEFT, HTRIGHT, HTTOP,
    HTTOPLEFT, HTTOPRIGHT, WM_ENTERSIZEMOVE, WM_EXITSIZEMOVE, WM_GETMINMAXINFO, WM_NCHITTEST,
    WM_NCLBUTTONDOWN, WM_SYSCOMMAND, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW, WS_EX_TRANSPARENT,
    WS_THICKFRAME, MINMAXINFO,
};
use windows::Win32::UI::HiDpi::GetDpiForWindow;

use crate::Overlay;


static SIZE_MOVE_ACTIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);


static SIZE_MOVE_STARTED_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);


const SIZE_MOVE_STALE_MS: u64 = 30_000;


pub fn size_move_active() -> bool {
    if !SIZE_MOVE_ACTIVE.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    let started = SIZE_MOVE_STARTED_MS.load(std::sync::atomic::Ordering::Relaxed);
    if started != 0 && unix_millis().saturating_sub(started) > SIZE_MOVE_STALE_MS {
        SIZE_MOVE_ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
        SIZE_MOVE_STARTED_MS.store(0, std::sync::atomic::Ordering::Relaxed);
        log::warn!(
            "拖拽标志超过 {}s 未收到 WM_EXITSIZEMOVE，疑似丢失，强制复位（定时器恢复刷新）",
            SIZE_MOVE_STALE_MS / 1000
        );
        return false;
    }
    true
}


fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}


pub fn set_click_through_for(window: &Overlay, enable: bool) -> Result<(), String> {
    let hwnd = extract_hwnd(window).ok_or("cannot extract HWND from Slint window")?;
    apply_click_through(hwnd, enable);
    Ok(())
}

fn extract_hwnd(window: &Overlay) -> Option<HWND> {
    extract_hwnd_from(window.window())
}


pub fn extract_hwnd_from(win: &slint::Window) -> Option<HWND> {
    let handle = win.window_handle();
    use raw_window_handle::RawWindowHandle;
    let raw = handle.window_handle().ok()?;
    match raw.as_raw() {
        RawWindowHandle::Win32(h) => Some(HWND(h.hwnd.get() as *mut _)),
        _ => None,
    }
}


#[cfg(windows)]
pub fn hide_console_for_gui() {
    if !cfg!(debug_assertions) {
        unsafe {
            let _ = windows::Win32::System::Console::FreeConsole();
        }
    }
}

#[cfg(not(windows))]
pub fn hide_console_for_gui() {}


#[cfg(windows)]
pub fn attach_parent_console_for_cli() {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{
        AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };

    fn ok(h: windows::core::Result<HANDLE>) -> bool {
        match h {
            Ok(h) => !h.is_invalid(),
            Err(_) => false,
        }
    }

    unsafe {
        if ok(GetStdHandle(STD_OUTPUT_HANDLE)) || ok(GetStdHandle(STD_ERROR_HANDLE)) {
            return;
        }
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
pub fn attach_parent_console_for_cli() {}


pub fn ensure_tool_window_for(win: &slint::Window) {
    if let Some(hwnd) = extract_hwnd_from(win) {
        ensure_tool_window(hwnd);
    }
}

pub fn is_minimized(win: &slint::Window) -> bool {
    extract_hwnd_from(win).is_some_and(|hwnd| unsafe { IsIconic(hwnd).as_bool() })
}


fn ensure_tool_window(hwnd: HWND) {
    apply_ex_style(hwnd, toggle_tool_window_bits);
}


pub fn ensure_app_window_for(win: &slint::Window) {
    if let Some(hwnd) = extract_hwnd_from(win) {
        ensure_app_window(hwnd);
    }
}

fn ensure_app_window(hwnd: HWND) {
    apply_ex_style(hwnd, toggle_app_window_bits);
}


fn apply_ex_style(hwnd: HWND, f: fn(isize) -> isize) {
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_style = f(style);
        if new_style != style {
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_style);

            let _ = SetWindowPos(
                hwnd,
                None,
                0,
                0,
                0,
                0,
                SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER,
            );
        }
    }
}


fn toggle_tool_window_bits(style: isize) -> isize {
    let tool = WS_EX_TOOLWINDOW.0 as isize;
    let appwin = WS_EX_APPWINDOW.0 as isize;
    (style | tool) & !appwin
}


fn toggle_app_window_bits(style: isize) -> isize {
    let tool = WS_EX_TOOLWINDOW.0 as isize;
    let appwin = WS_EX_APPWINDOW.0 as isize;
    (style | appwin) & !tool
}


// C5: 唤起窗口时强制突破前台锁带到最前，平常不置顶（切其他应用退后），置顶模式则保持 HWND_TOPMOST
pub fn bring_to_front_ex(win: &slint::Window, keep_topmost: bool) {
    use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, HWND_NOTOPMOST,
        HWND_TOPMOST, SW_SHOW,
    };

    let Some(hwnd) = extract_hwnd_from(win) else {
        return;
    };
    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }

        let fg = GetForegroundWindow();
        let cur_tid = GetCurrentThreadId();
        let fg_tid = if !fg.0.is_null() {
            GetWindowThreadProcessId(fg, None)
        } else {
            0
        };
        let attached = fg_tid != 0 && fg_tid != cur_tid
            && AttachThreadInput(fg_tid, cur_tid, true).as_bool();

        let _ = SetWindowPos(
            hwnd,
            Some(HWND_TOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        );
        if !keep_topmost {
            let _ = SetWindowPos(
                hwnd,
                Some(HWND_NOTOPMOST),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            );
        }
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(Some(hwnd));

        if attached {
            let _ = AttachThreadInput(fg_tid, cur_tid, false);
        }
    }
}

pub fn bring_to_front(win: &slint::Window) {
    bring_to_front_ex(win, false);
}

// C5: 切换「进程详情」临时浮在其他应用最上面或恢复普通窗口层级
pub fn set_always_on_top(win: &slint::Window, topmost: bool) {
    use windows::Win32::UI::WindowsAndMessaging::{HWND_NOTOPMOST, HWND_TOPMOST};

    let Some(hwnd) = extract_hwnd_from(win) else {
        return;
    };
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            Some(if topmost { HWND_TOPMOST } else { HWND_NOTOPMOST }),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

pub fn minimize_window(win: &slint::Window) {
    use windows::Win32::UI::WindowsAndMessaging::SW_MINIMIZE;

    if let Some(hwnd) = extract_hwnd_from(win) {
        unsafe {
            let _ = ShowWindow(hwnd, SW_MINIMIZE);
        }
    }
}

pub fn start_native_drag(win: &slint::Window) {
    use windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
    use windows::Win32::UI::WindowsAndMessaging::{
        PostMessageW, SendMessageW, HTCAPTION, WM_LBUTTONUP,
    };

    if let Some(hwnd) = extract_hwnd_from(win) {
        unsafe {
            let _ = ReleaseCapture();
            let _ = SendMessageW(
                hwnd,
                WM_NCLBUTTONDOWN,
                Some(WPARAM(HTCAPTION as usize)),
                Some(LPARAM(0)),
            );
            let _ = PostMessageW(Some(hwnd), WM_LBUTTONUP, WPARAM(0), LPARAM(0));
        }
    }
}

pub fn cursor_screen_px() -> Option<(i32, i32)> {
    use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;

    let mut pt = POINT::default();
    if unsafe { GetCursorPos(&mut pt) }.is_ok() {
        Some((pt.x, pt.y))
    } else {
        None
    }
}

pub fn cursor_in_title_bar(win: &slint::Window, max_logical_y: f32) -> bool {
    use windows::Win32::Graphics::Gdi::ScreenToClient;
    use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;

    let Some(hwnd) = extract_hwnd_from(win) else {
        return false;
    };
    let mut pt = POINT::default();
    if unsafe { GetCursorPos(&mut pt) }.is_err() {
        return false;
    }
    if !unsafe { ScreenToClient(hwnd, &mut pt) }.as_bool() {
        return false;
    }
    let scale = win.scale_factor().max(0.5);
    let y_logical = pt.y as f32 / scale;
    y_logical >= 0.0 && y_logical <= max_logical_y
}

// C1: 无边框窗口在双屏上按当前屏幕工作区最大化并记住还原尺寸，避免覆盖任务栏或无法还原
pub fn maximize_to_work_area(win: &slint::Window) -> Option<(i32, i32, i32, i32)> {
    let prev = native_rect(win)?;
    let (l, t, r, b) = monitor_work_area_for_window(win)?;
    let w = (r - l).max(1);
    let h = (b - t).max(1);
    set_window_rect(win, l, t, w, h);
    win.set_position(slint::PhysicalPosition::new(l, t));
    win.set_size(slint::PhysicalSize::new(w as u32, h as u32));
    Some(prev)
}

pub fn restore_window_rect(win: &slint::Window, rect: (i32, i32, i32, i32)) {
    let (x, y, w, h) = clamp_rect_to_nearest_monitor(rect.0, rect.1, rect.2, rect.3);
    set_window_rect(win, x, y, w, h);
    win.set_position(slint::PhysicalPosition::new(x, y));
    win.set_size(slint::PhysicalSize::new(w.max(1) as u32, h.max(1) as u32));
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppWindowInfo {
    pub hwnd: usize,
    pub pid: u32,
    pub title: String,
}

#[cfg(windows)]
pub fn visible_windows_by_pid() -> std::collections::HashMap<u32, Vec<AppWindowInfo>> {
    use std::collections::HashMap;
    use windows::core::BOOL;
    use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
        IsWindowVisible, GW_OWNER,
    };

    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        unsafe {
            if !IsWindowVisible(hwnd).as_bool() {
                return BOOL(1);
            }
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 {
                return BOOL(1);
            }
            let ex = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            let is_app = (ex & (WS_EX_APPWINDOW.0 as isize)) != 0;
            let is_tool = (ex & (WS_EX_TOOLWINDOW.0 as isize)) != 0;
            if is_tool && !is_app {
                return BOOL(1);
            }
            let owner = GetWindow(hwnd, GW_OWNER).unwrap_or_default();
            if !owner.0.is_null() && !is_app {
                return BOOL(1);
            }
            let mut cloaked: u32 = 0;
            if DwmGetWindowAttribute(
                hwnd,
                DWMWA_CLOAKED,
                &mut cloaked as *mut u32 as *mut _,
                std::mem::size_of::<u32>() as u32,
            )
            .is_ok()
                && cloaked != 0
            {
                return BOOL(1);
            }

            let mut buf = vec![0u16; (len as usize) + 2];
            let got = GetWindowTextW(hwnd, &mut buf);
            if got <= 0 {
                return BOOL(1);
            }
            let title = String::from_utf16_lossy(&buf[..got as usize])
                .trim()
                .to_string();
            if title.is_empty() {
                return BOOL(1);
            }

            let mut pid: u32 = 0;
            let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid == 0 {
                return BOOL(1);
            }

            let map = &mut *(lparam.0 as *mut HashMap<u32, Vec<AppWindowInfo>>);
            map.entry(pid).or_default().push(AppWindowInfo {
                hwnd: hwnd.0 as usize,
                pid,
                title,
            });
            BOOL(1)
        }
    }

    let mut map: HashMap<u32, Vec<AppWindowInfo>> = HashMap::new();
    unsafe {
        let _ = EnumWindows(Some(enum_cb), LPARAM(&mut map as *mut _ as isize));
    }
    map
}

#[cfg(not(windows))]
pub fn visible_windows_by_pid() -> std::collections::HashMap<u32, Vec<AppWindowInfo>> {
    Default::default()
}

#[cfg(windows)]
pub fn activate_hwnd(hwnd_raw: usize) {
    use windows::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, IsWindow, SW_SHOW,
    };

    if hwnd_raw == 0 {
        return;
    }
    let hwnd = HWND(hwnd_raw as *mut _);
    unsafe {
        if !IsWindow(Some(hwnd)).as_bool() {
            return;
        }
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }
        let fg = GetForegroundWindow();
        let cur_tid = GetCurrentThreadId();
        let fg_tid = if !fg.0.is_null() {
            GetWindowThreadProcessId(fg, None)
        } else {
            0
        };
        let attached = fg_tid != 0
            && fg_tid != cur_tid
            && AttachThreadInput(fg_tid, cur_tid, true).as_bool();
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        if attached {
            let _ = AttachThreadInput(fg_tid, cur_tid, false);
        }
    }
}

#[cfg(not(windows))]
pub fn activate_hwnd(_hwnd_raw: usize) {}

// C1: 双屏环境下恢复上次窗口位置时确保落点仍在当前已连接屏幕的可见工作区内
pub fn clamp_rect_to_nearest_monitor(x: i32, y: i32, w: i32, h: i32) -> (i32, i32, i32, i32) {
    let cx = x + w / 2;
    let cy = y + h / 2;
    if let Some(work) = monitor_work_area_at(cx, cy) {
        clamp_rect_to_work(x, y, w, h, work)
    } else {
        (x, y, w, h)
    }
}


pub fn set_window_rect(win: &slint::Window, x: i32, y: i32, w: i32, h: i32) {
    #[cfg(windows)]
    if let Some(hwnd) = extract_hwnd_from(win) {


        unsafe {
            let _ = SetWindowPos(
                hwnd,
                None,
                x,
                y,
                w.max(1),
                h.max(1),
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        return;
    }

    win.set_position(slint::PhysicalPosition::new(x, y));
    win.set_size(slint::PhysicalSize::new(w.max(1) as u32, h.max(1) as u32));
}

// C35, C36: 仅移动窗口物理坐标而不触碰尺寸，供贴边隐藏平滑滑动使用
pub fn move_window_pos(win: &slint::Window, x: i32, y: i32) {
    #[cfg(windows)]
    if let Some(hwnd) = extract_hwnd_from(win) {
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                None,
                x,
                y,
                0,
                0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        return;
    }

    win.set_position(slint::PhysicalPosition::new(x, y));
}


#[cfg(windows)]
pub fn native_rect(win: &slint::Window) -> Option<(i32, i32, i32, i32)> {
    let hwnd = extract_hwnd_from(win)?;
    let mut r = windows::Win32::Foundation::RECT::default();

    unsafe { GetWindowRect(hwnd, &mut r) }
        .ok()
        .map(|_| (r.left, r.top, r.right - r.left, r.bottom - r.top))
}

#[cfg(not(windows))]
pub fn native_rect(_win: &slint::Window) -> Option<(i32, i32, i32, i32)> {
    None
}


pub fn snap_axis(pos: i32, size: i32, lo: i32, hi: i32, threshold: i32) -> i32 {
    if threshold <= 0 {
        return pos;
    }
    if (pos - lo).abs() <= threshold {
        return lo;
    }
    let far = hi - size;
    if far >= lo && (far - pos).abs() <= threshold {
        return far;
    }
    pos
}


#[cfg(windows)]
pub fn snap_to_work_area(win: &slint::Window, threshold_logical: f32) -> bool {
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
    };

    let Some(hwnd) = extract_hwnd_from(win) else {
        return false;
    };
    let Some((x, y, w, h)) = native_rect(win) else {
        return false;
    };
    let threshold = (threshold_logical * win.scale_factor()).round() as i32;
    if threshold <= 0 {
        return false;
    }

    let mut mi = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };

    let work = unsafe {
        let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if !GetMonitorInfoW(mon, &mut mi).as_bool() {
            return false;
        }
        mi.rcWork
    };

    let nx = snap_axis(x, w, work.left, work.right, threshold);
    let ny = snap_axis(y, h, work.top, work.bottom, threshold);
    if nx == x && ny == y {
        return false;
    }
    set_window_rect(win, nx, ny, w, h);
    true
}

#[cfg(not(windows))]
pub fn snap_to_work_area(_win: &slint::Window, _threshold_logical: f32) -> bool {
    false
}


#[cfg(windows)]
pub fn all_monitor_rects() -> Vec<crate::autohide::MonitorRect> {
    use windows::Win32::Graphics::Gdi::{
        EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO, MONITORINFOEXW,
    };
    use windows::core::BOOL;

    fn monitor_device_id(device: &[u16; 32]) -> u64 {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for &unit in device.iter().take_while(|&&unit| unit != 0) {
            hash ^= unit as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash
    }

    unsafe extern "system" fn collect_cb(
        hmon: HMONITOR,
        _hdc: HDC,
        _rect: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        let out = unsafe { &mut *(data.0 as *mut Vec<crate::autohide::MonitorRect>) };
        let mut mi = MONITORINFOEXW {
            monitorInfo: MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFOEXW>() as u32,
                ..Default::default()
            },
            ..Default::default()
        };
        if unsafe { GetMonitorInfoW(hmon, &mut mi.monitorInfo).as_bool() } {
            let info = mi.monitorInfo;
            out.push(crate::autohide::MonitorRect {
                id: monitor_device_id(&mi.szDevice),
                monitor: (
                    info.rcMonitor.left,
                    info.rcMonitor.top,
                    info.rcMonitor.right,
                    info.rcMonitor.bottom,
                ),
                work: (
                    info.rcWork.left,
                    info.rcWork.top,
                    info.rcWork.right,
                    info.rcWork.bottom,
                ),
            });
        }
        BOOL(1)
    }

    let mut monitors = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(collect_cb),
            LPARAM(&raw mut monitors as isize),
        );
    }
    monitors
}

#[cfg(not(windows))]
pub fn all_monitor_rects() -> Vec<crate::autohide::MonitorRect> {
    Vec::new()
}

#[cfg(windows)]
pub fn monitor_work_area_for_window(win: &slint::Window) -> Option<(i32, i32, i32, i32)> {
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
    };

    let hwnd = extract_hwnd_from(win)?;
    let mut mi = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };

    let ok = unsafe {
        let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        GetMonitorInfoW(mon, &mut mi).as_bool()
    };
    if !ok {
        return None;
    }
    Some((mi.rcWork.left, mi.rcWork.top, mi.rcWork.right, mi.rcWork.bottom))
}

#[cfg(not(windows))]
pub fn monitor_work_area_for_window(_win: &slint::Window) -> Option<(i32, i32, i32, i32)> {
    None
}


#[cfg(windows)]
pub fn monitor_work_area_at(x: i32, y: i32) -> Option<(i32, i32, i32, i32)> {
    use windows::Win32::Graphics::Gdi::{
        GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONEAREST,
    };

    let mut mi = MONITORINFO { cbSize: std::mem::size_of::<MONITORINFO>() as u32, ..Default::default() };

    let ok = unsafe {
        let mon = MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST);
        GetMonitorInfoW(mon, &mut mi).as_bool()
    };
    if !ok {
        return None;
    }
    Some((mi.rcWork.left, mi.rcWork.top, mi.rcWork.right, mi.rcWork.bottom))
}

#[cfg(not(windows))]
pub fn monitor_work_area_at(_x: i32, _y: i32) -> Option<(i32, i32, i32, i32)> {
    None
}


#[cfg(windows)]
pub fn monitor_work_area_at_cursor() -> Option<(i32, i32, i32, i32)> {
    use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;

    let mut p = POINT::default();

    unsafe { GetCursorPos(&mut p).ok()? };
    monitor_work_area_at(p.x, p.y)
}

#[cfg(not(windows))]
pub fn monitor_work_area_at_cursor() -> Option<(i32, i32, i32, i32)> {
    None
}


#[cfg(windows)]
fn system_scale() -> f32 {
    use windows::Win32::UI::HiDpi::GetDpiForSystem;


    let dpi = unsafe { GetDpiForSystem() };
    if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 }
}

#[cfg(not(windows))]
fn system_scale() -> f32 {
    1.0
}


#[cfg(windows)]
pub fn monitor_scale_at(x: i32, y: i32) -> Option<f32> {
    use windows::Win32::Graphics::Gdi::{MonitorFromPoint, MONITOR_DEFAULTTONEAREST};
    use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};


    unsafe {
        let mon = MonitorFromPoint(POINT { x, y }, MONITOR_DEFAULTTONEAREST);
        let mut dpi_x = 0u32;
        let mut dpi_y = 0u32;
        GetDpiForMonitor(mon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y).ok()?;
        if dpi_x == 0 {
            return None;
        }
        Some(dpi_x as f32 / 96.0)
    }
}

#[cfg(not(windows))]
fn monitor_scale_at(_x: i32, _y: i32) -> Option<f32> {
    None
}


pub fn plan_popup_rect_near(
    anchor_win: &slint::Window,
    win_logical_w: f32,
    win_logical_h: f32,
    gap_logical: f32,
) -> Option<(i32, i32, i32, i32)> {
    let anchor = native_rect(anchor_win)?;
    let scale = anchor_win.scale_factor();
    let w = (win_logical_w * scale).round() as i32;
    let h = (win_logical_h * scale).round() as i32;
    if w <= 1 || h <= 1 {
        return None;
    }

    let (cx, cy) = (anchor.0 + anchor.2 / 2, anchor.1 + anchor.3 / 2);
    let work = monitor_work_area_at(cx, cy)?;
    let gap = (gap_logical * scale).round() as i32;
    Some(place_popup_rect(anchor, w, h, work, gap))
}


pub const OVERLAY_AVOID_GAP_LOGICAL: f32 = 12.0;

// C15: 判断两个物理屏幕矩形是否重叠
pub fn rects_overlap(a: (i32, i32, i32, i32), b: (i32, i32, i32, i32)) -> bool {
    let (ax, ay, aw, ah) = a;
    let (bx, by, bw, bh) = b;
    aw > 0
        && ah > 0
        && bw > 0
        && bh > 0
        && ax < bx + bw
        && ax + aw > bx
        && ay < by + bh
        && ay + ah > by
}

// C15: 在屏幕工作区内规划避开悬浮窗的二级页面位置；不重叠时保持原位，重叠时优先以最小位移平移，空间不足时再沿最大可用侧微缩尺寸
pub fn avoid_overlay_rect(
    preferred: (i32, i32, i32, i32),
    overlay: (i32, i32, i32, i32),
    work: (i32, i32, i32, i32),
    gap: i32,
    min_size: (i32, i32),
) -> (i32, i32, i32, i32) {
    let base = clamp_rect_to_work(preferred.0, preferred.1, preferred.2, preferred.3, work);
    let (wl, wt, wr, wb) = work;
    let work_rect = (wl, wt, (wr - wl).max(0), (wb - wt).max(0));
    if !rects_overlap(overlay, work_rect) || !rects_overlap(base, overlay) {
        return base;
    }

    let (bx, by, bw, bh) = base;
    let (ox, oy, ow, oh) = overlay;
    let g = gap.max(0);

    for pad in [g, 0] {
        let mut best: Option<((i32, i32, i32, i32), i64)> = None;
        let candidates = [
            (bx, oy + oh + pad),
            (ox - pad - bw, by),
            (bx, oy - pad - bh),
            (ox + ow + pad, by),
        ];
        for (cx, cy) in candidates {
            if cx >= wl && cx + bw <= wr && cy >= wt && cy + bh <= wb {
                let cand = (cx, cy, bw, bh);
                if !rects_overlap(cand, overlay) {
                    let dist = (cx - bx).abs() as i64 + (cy - by).abs() as i64;
                    if best.is_none_or(|(_, best_d)| dist < best_d) {
                        best = Some((cand, dist));
                    }
                }
            }
        }
        if let Some((rect, _)) = best {
            return rect;
        }
    }

    let min_w = min_size.0.max(1).min(bw);
    let min_h = min_size.1.max(1).min(bh);
    for pad in [g, 0] {
        let regions = [
            (wl, wt, ox - pad, wb),
            (ox + ow + pad, wt, wr, wb),
            (wl, wt, wr, oy - pad),
            (wl, oy + oh + pad, wr, wb),
        ];
        #[expect(clippy::type_complexity)]
        let mut best: Option<((i32, i32, i32, i32), i64, i64)> = None;
        for (rl, rt, rr, rb) in regions {
            let rw = rr - rl;
            let rh = rb - rt;
            if rw < min_w || rh < min_h {
                continue;
            }
            let cand = clamp_rect_to_work(bx, by, bw.min(rw), bh.min(rh), (rl, rt, rr, rb));
            if rects_overlap(cand, overlay) {
                continue;
            }
            let area = cand.2 as i64 * cand.3 as i64;
            let dist = (cand.0 - bx).abs() as i64 + (cand.1 - by).abs() as i64;
            if best.is_none_or(|(_, ba, bd)| area > ba || (area == ba && dist < bd)) {
                best = Some((cand, area, dist));
            }
        }
        if let Some((rect, _, _)) = best {
            return rect;
        }
    }

    base
}

// C15: 为二级页面规划初始落点，落点在悬浮窗所在屏（或记忆屏）工作区内并自动避开可见悬浮窗
pub fn plan_secondary_rect(
    win_logical_w: f32,
    win_logical_h: f32,
    avoid_overlay: Option<&slint::Window>,
    saved: Option<(i32, i32, i32, i32)>,
) -> Option<(i32, i32, i32, i32)> {
    let overlay_rect = avoid_overlay
        .filter(|ov| ov.is_visible())
        .and_then(native_rect);

    let (preferred, work, scale) = if let Some((sx, sy, sw, sh)) = saved {
        let cx = sx + sw / 2;
        let cy = sy + sh / 2;
        let work = monitor_work_area_at(cx, cy)?;
        let scale = monitor_scale_at(cx, cy).unwrap_or_else(system_scale);
        ((sx, sy, sw, sh), work, scale)
    } else if let Some(ov) = avoid_overlay {
        if let Some(or) = native_rect(ov) {
            let cx = or.0 + or.2 / 2;
            let cy = or.1 + or.3 / 2;
            let work = monitor_work_area_at(cx, cy)?;
            let scale = ov.scale_factor().max(0.5);
            let w = (win_logical_w * scale).round() as i32;
            let h = (win_logical_h * scale).round() as i32;
            if w <= 1 || h <= 1 {
                return None;
            }
            let (l, t, r, b) = work;
            let x = l + ((r - l) - w) / 2;
            let y = t + ((b - t) - h) / 2;
            ((x, y, w, h), work, scale)
        } else {
            let rect = plan_centered_rect(win_logical_w, win_logical_h)?;
            let work = monitor_work_area_at(rect.0 + rect.2 / 2, rect.1 + rect.3 / 2)?;
            let scale = monitor_scale_at(rect.0 + rect.2 / 2, rect.1 + rect.3 / 2)
                .unwrap_or_else(system_scale);
            (rect, work, scale)
        }
    } else {
        let rect = plan_centered_rect(win_logical_w, win_logical_h)?;
        let work = monitor_work_area_at(rect.0 + rect.2 / 2, rect.1 + rect.3 / 2)?;
        let scale = monitor_scale_at(rect.0 + rect.2 / 2, rect.1 + rect.3 / 2)
            .unwrap_or_else(system_scale);
        (rect, work, scale)
    };

    if let Some(ov_rect) = overlay_rect {
        let gap = (OVERLAY_AVOID_GAP_LOGICAL * scale).round() as i32;
        let min_w = (560.0 * scale).round() as i32;
        let min_h = (340.0 * scale).round() as i32;
        Some(avoid_overlay_rect(preferred, ov_rect, work, gap, (min_w, min_h)))
    } else {
        Some(clamp_rect_to_work(
            preferred.0,
            preferred.1,
            preferred.2,
            preferred.3,
            work,
        ))
    }
}

// C15: 唤起已存在的二级页面时若被悬浮窗遮挡，则自动移开到当前屏幕不重叠区域
pub fn ensure_window_avoids_overlay(
    win: &slint::Window,
    overlay: &slint::Window,
) -> Option<(i32, i32, i32, i32)> {
    if !overlay.is_visible() {
        return None;
    }
    let cur = native_rect(win)?;
    let ov_rect = native_rect(overlay)?;
    if !rects_overlap(cur, ov_rect) {
        return None;
    }
    let work = monitor_work_area_for_window(win)?;
    let scale = win.scale_factor().max(0.5);
    let gap = (OVERLAY_AVOID_GAP_LOGICAL * scale).round() as i32;
    let min_w = (560.0 * scale).round() as i32;
    let min_h = (340.0 * scale).round() as i32;
    let next = avoid_overlay_rect(cur, ov_rect, work, gap, (min_w, min_h));
    if next == cur {
        return None;
    }
    set_window_rect(win, next.0, next.1, next.2, next.3);
    win.set_position(slint::PhysicalPosition::new(next.0, next.1));
    win.set_size(slint::PhysicalSize::new(
        next.2.max(1) as u32,
        next.3.max(1) as u32,
    ));
    Some(next)
}

pub fn plan_centered_rect(
    win_logical_w: f32,
    win_logical_h: f32,
) -> Option<(i32, i32, i32, i32)> {
    let mut p = POINT::default();

    unsafe { windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut p).ok()? };
    let work = monitor_work_area_at(p.x, p.y)?;
    let scale = monitor_scale_at(p.x, p.y).unwrap_or_else(system_scale);
    let w = (win_logical_w * scale).round() as i32;
    let h = (win_logical_h * scale).round() as i32;
    if w <= 1 || h <= 1 {
        return None;
    }
    let (l, t, r, b) = work;
    let x = l + ((r - l) - w) / 2;
    let y = t + ((b - t) - h) / 2;
    Some(clamp_rect_to_work(x, y, w, h, work))
}


pub fn clamp_position_before_show(win: &slint::Window) -> bool {
    let (Some((x, y, w, h)), Some(work)) = (
        native_rect(win),
        monitor_work_area_for_window(win),
    ) else {
        return false;
    };
    let (nx, ny, _nw, _nh) = clamp_rect_to_work(x, y, w, h, work);
    if (nx, ny) == (x, y) {
        return false;
    }
    win.set_position(slint::PhysicalPosition::new(nx, ny));
    true
}


pub fn clamp_rect_to_work(
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    work: (i32, i32, i32, i32),
) -> (i32, i32, i32, i32) {
    let (l, t, r, b) = work;
    let work_w = (r - l).max(1);
    let work_h = (b - t).max(1);
    let nw = w.clamp(1, work_w);
    let nh = h.clamp(1, work_h);


    let nx = x.clamp(l, (r - nw).max(l));
    let ny = y.clamp(t, (b - nh).max(t));
    (nx, ny, nw, nh)
}


pub fn place_popup_rect(
    anchor: (i32, i32, i32, i32),
    win_w: i32,
    win_h: i32,
    work: (i32, i32, i32, i32),
    gap: i32,
) -> (i32, i32, i32, i32) {
    let (ax, ay, _aw, ah) = anchor;
    let (_l, t, _r, b) = work;
    let below = ay + ah + gap;
    let above = ay - gap - win_h;
    let below_room = b - below;
    let above_room = ay - gap - t;
    let y = if below_room >= win_h {
        below
    } else if above_room >= win_h || above_room > below_room {

        above
    } else {
        below
    };
    clamp_rect_to_work(ax, y, win_w, win_h, work)
}


// C19: 悬浮窗变宽后只平移回工作区，不把窗口压窄，否则数字又会被屏幕边缘裁掉
pub fn shift_origin_into_work(
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    work: (i32, i32, i32, i32),
) -> (i32, i32) {
    let (l, t, r, b) = work;
    let nx = if w >= r - l {
        l
    } else {
        x.clamp(l, r - w)
    };
    let ny = if h >= b - t {
        t
    } else {
        y.clamp(t, b - h)
    };
    (nx, ny)
}

pub fn shift_overlay_for_size(win: &slint::Window, logical_w: f32, logical_h: f32) -> bool {
    let scale = win.scale_factor().max(0.5);
    let new_w = (logical_w * scale).round().max(1.0) as i32;
    let new_h = (logical_h * scale).round().max(1.0) as i32;
    let Some((x, y, _w, _h)) = native_rect(win) else {
        return false;
    };
    let Some(work) = monitor_work_area_for_window(win) else {
        return false;
    };
    let (nx, ny) = shift_origin_into_work(x, y, new_w, new_h, work);
    if nx == x && ny == y {
        return false;
    }
    win.set_position(slint::PhysicalPosition::new(nx, ny));
    true
}

pub fn fit_window_to_work(win: &slint::Window) -> bool {
    let Some((x, y, w, h)) = native_rect(win) else {
        return false;
    };

    if w <= 1 || h <= 1 {
        return false;
    }
    let Some(work) = monitor_work_area_for_window(win) else {
        return false;
    };
    let rect = clamp_rect_to_work(x, y, w, h, work);
    if rect == (x, y, w, h) {
        return false;
    }
    log::info!("窗口越出工作区 {:?}，夹回到 {:?}", (x, y, w, h), rect);
    set_window_rect(win, rect.0, rect.1, rect.2, rect.3);
    true
}


pub fn place_popup_near(
    win: &slint::Window,
    anchor_win: &slint::Window,
    gap_logical: f32,
) -> bool {
    let Some(anchor) = native_rect(anchor_win) else {
        return false;
    };


    let (w, h) = match native_rect(win) {
        Some((_, _, w, h)) => (w, h),
        None => {
            let s = win.size();
            (s.width as i32, s.height as i32)
        }
    };
    if w <= 1 || h <= 1 {
        return false;
    }

    let (cx, cy) = (anchor.0 + anchor.2 / 2, anchor.1 + anchor.3 / 2);
    let Some(work) = monitor_work_area_at(cx, cy) else {
        return false;
    };
    let gap = (gap_logical * anchor_win.scale_factor()).round() as i32;
    let rect = place_popup_rect(anchor, w, h, work, gap);
    set_window_rect(win, rect.0, rect.1, rect.2, rect.3);
    true
}


fn geometry_diverged(
    slint: (i32, i32, i32, i32),
    native: (i32, i32, i32, i32),
) -> bool {
    slint != native
}


pub fn reconcile_geometry(win: &slint::Window) -> bool {
    let Some((nx, ny, nw, nh)) = native_rect(win) else {
        return false;
    };
    let pos = win.position();
    let size = win.size();
    let slint_rect = (pos.x, pos.y, size.width as i32, size.height as i32);
    if !geometry_diverged(slint_rect, (nx, ny, nw, nh)) {
        return false;
    }
    log::info!(
        "检测到 Slint 布局与原生窗口几何脱节: slint={:?} native={:?}，经 Slint API 重新对齐",
        slint_rect,
        (nx, ny, nw, nh)
    );
    win.set_position(slint::PhysicalPosition::new(nx, ny));
    win.set_size(slint::PhysicalSize::new(nw.max(1) as u32, nh.max(1) as u32));
    true
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeMenuCmd {
    ToggleClickThrough = 2,
    Quit = 3,
    ProcessList = 4,
    Analysis = 5,
    HideOverlay = 6,
    Settings = 7,
    ToggleEventBadge = 8,
    ToggleCleanMode = 9,
    QuitWithService = 10,
    TrafficStats = 11,
    ToggleAutoHide = 12,
    LayoutStandard = 20,
    LayoutCompact = 21,
    LayoutMicro = 22,
    LayoutTwoCol = 23,
    LayoutSingleRow = 24,
}

// C33: 彻底退出停服失败或 UAC 被拒时用原生弹窗明确告知，不得假装已停服退出
pub fn show_error_dialog(title: &str, text: &str) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_OK, MB_TOPMOST};
    let w_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let w_text: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(w_text.as_ptr()),
            PCWSTR(w_title.as_ptr()),
            MB_OK | MB_ICONWARNING | MB_TOPMOST,
        );
    }
}

pub fn confirm_dialog(title: &str, text: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDYES, MB_ICONINFORMATION, MB_YESNO, MB_TOPMOST};
    let w_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let w_text: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(w_text.as_ptr()),
            PCWSTR(w_title.as_ptr()),
            MB_YESNO | MB_ICONINFORMATION | MB_TOPMOST,
        ) == IDYES
    }
}

// C27, C33, C34, C35: 悬浮窗右键菜单按「页面导航 / 外观与贴边 / 退出」三组排布，含五种布局子菜单与贴边隐藏开关
#[expect(clippy::too_many_arguments)]
pub fn show_context_menu(
    window: &Overlay,
    x_logical: f32,
    y_logical: f32,
    click_through: bool,
    allow_hide: bool,
    show_event_badge: bool,
    layout_mode: crate::skin::OverlayLayoutMode,
    autohide_enabled: bool,
) -> Option<NativeMenuCmd> {
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, TrackPopupMenu, MF_CHECKED, MF_POPUP,
        MF_SEPARATOR, MF_STRING, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    };

    let hwnd = extract_hwnd(window)?;
    let scale = window.window().scale_factor();

    unsafe {
        let hmenu = match CreatePopupMenu() {
            Ok(m) => m,
            Err(e) => {
                log::warn!("CreatePopupMenu 失败: {}", e);
                return None;
            }
        };

        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            NativeMenuCmd::ProcessList as usize,
            &windows::core::HSTRING::from("进程详情"),
        );
        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            NativeMenuCmd::TrafficStats as usize,
            &windows::core::HSTRING::from("历史流量统计"),
        );
        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            NativeMenuCmd::Analysis as usize,
            &windows::core::HSTRING::from("卡顿分析"),
        );
        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            NativeMenuCmd::Settings as usize,
            &windows::core::HSTRING::from("设置…"),
        );

        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, windows::core::PCWSTR::null());

        // C34: 悬浮窗布局尺寸子菜单
        let layout_submenu = CreatePopupMenu().ok();
        if let Some(sub) = layout_submenu {
            let entries = [
                (
                    crate::skin::OverlayLayoutMode::Standard,
                    NativeMenuCmd::LayoutStandard,
                    "标准（默认三列）",
                ),
                (
                    crate::skin::OverlayLayoutMode::Compact,
                    NativeMenuCmd::LayoutCompact,
                    "紧致（零妥协省空间）",
                ),
                (
                    crate::skin::OverlayLayoutMode::Micro,
                    NativeMenuCmd::LayoutMicro,
                    "微缩（C/M 极紧凑）",
                ),
                (
                    crate::skin::OverlayLayoutMode::TwoCol,
                    NativeMenuCmd::LayoutTwoCol,
                    "两列（常驻负载+网速）",
                ),
                (
                    crate::skin::OverlayLayoutMode::SingleRow,
                    NativeMenuCmd::LayoutSingleRow,
                    "单行（顶栏超薄条）",
                ),
            ];
            for (mode, cmd, label) in entries {
                let flags = if layout_mode == mode {
                    MF_STRING | MF_CHECKED
                } else {
                    MF_STRING
                };
                let _ = AppendMenuW(
                    sub,
                    flags,
                    cmd as usize,
                    &windows::core::HSTRING::from(label),
                );
            }
            let _ = AppendMenuW(
                hmenu,
                MF_POPUP,
                sub.0 as usize,
                &windows::core::HSTRING::from("悬浮窗尺寸"),
            );
        }

        let autohide_flags = if autohide_enabled {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        let _ = AppendMenuW(
            hmenu,
            autohide_flags,
            NativeMenuCmd::ToggleAutoHide as usize,
            &windows::core::HSTRING::from("贴边自动隐藏"),
        );

        let badge_flags = if show_event_badge {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        let _ = AppendMenuW(
            hmenu,
            badge_flags,
            NativeMenuCmd::ToggleEventBadge as usize,
            &windows::core::HSTRING::from("显示卡顿数字"),
        );
        let click_flags = if click_through {
            MF_STRING | MF_CHECKED
        } else {
            MF_STRING
        };
        let _ = AppendMenuW(
            hmenu,
            click_flags,
            NativeMenuCmd::ToggleClickThrough as usize,
            &windows::core::HSTRING::from("点击穿透"),
        );

        if allow_hide {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, windows::core::PCWSTR::null());
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                NativeMenuCmd::ToggleCleanMode as usize,
                &windows::core::HSTRING::from("纯净模式（隐藏并暂停）"),
            );
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                NativeMenuCmd::HideOverlay as usize,
                &windows::core::HSTRING::from("隐藏悬浮窗"),
            );
        }

        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, windows::core::PCWSTR::null());

        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            NativeMenuCmd::Quit as usize,
            &windows::core::HSTRING::from("退出（仅关闭界面）"),
        );
        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            NativeMenuCmd::QuitWithService as usize,
            &windows::core::HSTRING::from("彻底退出（停后台服务）"),
        );


        let (screen_x, screen_y) = cursor_screen_px().unwrap_or_else(|| {
            let (win_x, win_y) = native_rect(window.window())
                .map(|(x, y, _, _)| (x, y))
                .unwrap_or_else(|| {
                    let pos = window.window().position();
                    (pos.x, pos.y)
                });
            (
                win_x + (x_logical * scale).round() as i32,
                win_y + (y_logical * scale).round() as i32,
            )
        });

        let cmd = TrackPopupMenu(
            hmenu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            screen_x,
            screen_y,
            None,
            hwnd,
            None,
        );
        let _ = DestroyMenu(hmenu);


        reset_mouse_state_after_menu(hwnd);

        match cmd.0 as u32 {
            2 => Some(NativeMenuCmd::ToggleClickThrough),
            3 => Some(NativeMenuCmd::Quit),
            4 => Some(NativeMenuCmd::ProcessList),
            5 => Some(NativeMenuCmd::Analysis),
            6 => Some(NativeMenuCmd::HideOverlay),
            7 => Some(NativeMenuCmd::Settings),
            8 => Some(NativeMenuCmd::ToggleEventBadge),
            9 => Some(NativeMenuCmd::ToggleCleanMode),
            10 => Some(NativeMenuCmd::QuitWithService),
            11 => Some(NativeMenuCmd::TrafficStats),
            12 => Some(NativeMenuCmd::ToggleAutoHide),
            20 => Some(NativeMenuCmd::LayoutStandard),
            21 => Some(NativeMenuCmd::LayoutCompact),
            22 => Some(NativeMenuCmd::LayoutMicro),
            23 => Some(NativeMenuCmd::LayoutTwoCol),
            24 => Some(NativeMenuCmd::LayoutSingleRow),
            _ => None,
        }
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowMenuCmd {
    OpenLocation = 1,
    Kill = 2,
    KillTree = 3,
    Detail = 4,
    CopyPid = 5,
    CopyName = 6,
    ToggleCompare = 7,
    ToggleLauncher = 8,
    RelationKeepMerged = 9,
    RelationIndependent = 10,
    RelationAuto = 11,
    Restart = 12,
}

impl RowMenuCmd {
    pub fn from_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(Self::OpenLocation),
            2 => Some(Self::Kill),
            3 => Some(Self::KillTree),
            4 => Some(Self::Detail),
            5 => Some(Self::CopyPid),
            6 => Some(Self::CopyName),
            7 => Some(Self::ToggleCompare),
            8 => Some(Self::ToggleLauncher),
            9 => Some(Self::RelationKeepMerged),
            10 => Some(Self::RelationIndependent),
            11 => Some(Self::RelationAuto),
            12 => Some(Self::Restart),
            _ => None,
        }
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationChoice {

    None,

    Auto,

    KeepMerged,

    Independent,
}


pub struct RowMenuOptions<'a> {
    pub pid: i32,
    pub name: &'a str,
    pub kill_tree_enabled: bool,
    pub restart_enabled: bool,
    pub compare_enabled: bool,
    pub in_compare: bool,
    pub launcher_state: Option<bool>,
    pub relation: RelationChoice,
}


pub const VK_RBUTTON: i32 = 0x02;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowMenuOutcome {

    Command(RowMenuCmd),


    Switch,

    Cancelled,
}


pub fn show_row_menu_once(window: &slint::Window, opts: &RowMenuOptions<'_>) -> RowMenuOutcome {
    use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, TrackPopupMenu, MF_GRAYED,
        MF_SEPARATOR, MF_STRING, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    };

    let Some(hwnd) = extract_hwnd_from(window) else {
        return RowMenuOutcome::Cancelled;
    };

    let pid = opts.pid;

    unsafe {
        let hmenu = match CreatePopupMenu() {
            Ok(m) => m,
            Err(e) => {
                log::warn!("CreatePopupMenu 失败: {}", e);
                return RowMenuOutcome::Cancelled;
            }
        };

        let title = format!("{} (PID {})", opts.name, pid);
        let _ = AppendMenuW(hmenu, MF_GRAYED | MF_STRING, 0, &windows::core::HSTRING::from(&title));

        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, windows::core::PCWSTR(std::ptr::null()));


        let item_flags = if pid > 0 { MF_STRING } else { MF_GRAYED };

        if opts.compare_enabled {
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                RowMenuCmd::ToggleCompare as usize,
                &windows::core::HSTRING::from(if opts.in_compare { "移出对比" } else { "加入对比" }),
            );
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, windows::core::PCWSTR(std::ptr::null()));
        }

        let _ = AppendMenuW(
            hmenu,
            item_flags,
            RowMenuCmd::Detail as usize,
            &windows::core::HSTRING::from("查看详情"),
        );

        let _ = AppendMenuW(
            hmenu,
            item_flags,
            RowMenuCmd::OpenLocation as usize,
            &windows::core::HSTRING::from("打开文件所在的位置"),
        );
        let _ = AppendMenuW(
            hmenu,
            item_flags,
            RowMenuCmd::Kill as usize,
            &windows::core::HSTRING::from("结束任务"),
        );

        if opts.restart_enabled && pid > 0 {
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                RowMenuCmd::Restart as usize,
                &windows::core::HSTRING::from("重启"),
            );
        }

        if opts.kill_tree_enabled && pid > 0 {
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                RowMenuCmd::KillTree as usize,
                &windows::core::HSTRING::from("结束进程树"),
            );
        }

        let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, windows::core::PCWSTR(std::ptr::null()));
        let _ = AppendMenuW(
            hmenu,
            item_flags,
            RowMenuCmd::CopyPid as usize,
            &windows::core::HSTRING::from("复制 PID"),
        );
        let _ = AppendMenuW(
            hmenu,
            MF_STRING,
            RowMenuCmd::CopyName as usize,
            &windows::core::HSTRING::from("复制名称"),
        );

        if opts.launcher_state.is_some() || opts.relation != RelationChoice::None {
            let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, windows::core::PCWSTR(std::ptr::null()));
        }

        if let Some(is_launcher) = opts.launcher_state {
            let _ = AppendMenuW(
                hmenu,
                MF_STRING,
                RowMenuCmd::ToggleLauncher as usize,
                &windows::core::HSTRING::from(if is_launcher {
                    "取消「启动器」标记"
                } else {
                    "设为启动器（不归并其启动的应用）"
                }),
            );
        }

        if opts.relation != RelationChoice::None {
            if opts.relation != RelationChoice::KeepMerged {
                let _ = AppendMenuW(
                    hmenu,
                    MF_STRING,
                    RowMenuCmd::RelationKeepMerged as usize,
                    &windows::core::HSTRING::from("保持归并到启动者"),
                );
            }
            if opts.relation != RelationChoice::Independent {
                let _ = AppendMenuW(
                    hmenu,
                    MF_STRING,
                    RowMenuCmd::RelationIndependent as usize,
                    &windows::core::HSTRING::from("独立显示"),
                );
            }
            if opts.relation != RelationChoice::Auto {
                let _ = AppendMenuW(
                    hmenu,
                    MF_STRING,
                    RowMenuCmd::RelationAuto as usize,
                    &windows::core::HSTRING::from("恢复自动判定"),
                );
            }
        }


        let mut pt = windows::Win32::Foundation::POINT::default();
        let _ = GetCursorPos(&mut pt);


        let _ = GetAsyncKeyState(VK_RBUTTON);
        let cmd = TrackPopupMenu(
            hmenu,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            None,
            hwnd,
            None,
        );

        let right_clicked_away = GetAsyncKeyState(VK_RBUTTON) & 0x0001 != 0;
        let _ = DestroyMenu(hmenu);

        reset_mouse_state_after_menu(hwnd);

        match RowMenuCmd::from_id(cmd.0 as u32) {
            Some(c) => RowMenuOutcome::Command(c),
            None if right_clicked_away => RowMenuOutcome::Switch,
            None => RowMenuOutcome::Cancelled,
        }
    }
}


fn reset_mouse_state_after_menu(hwnd: HWND) {
    use windows::Win32::Foundation::{LPARAM, WPARAM};
    use windows::Win32::Graphics::Gdi::ScreenToClient;
    use windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
    use windows::Win32::UI::WindowsAndMessaging::{
        GetClientRect, GetCursorPos, PostMessageW, WM_RBUTTONUP,
    };
    unsafe {
        let _ = ReleaseCapture();


        let mut pt = windows::Win32::Foundation::POINT::default();
        if GetCursorPos(&mut pt).is_ok() {
            let _ = ScreenToClient(hwnd, &mut pt);


            let mut rc = windows::Win32::Foundation::RECT::default();
            if GetClientRect(hwnd, &mut rc).is_ok() {
                let cx = pt.x.clamp(0, rc.right.saturating_sub(1).max(0));
                let cy = pt.y.clamp(0, rc.bottom.saturating_sub(1).max(0));
                let lparam = (((cy as u32) & 0xffff) << 16) | ((cx as u32) & 0xffff);
                let _ = PostMessageW(Some(hwnd), WM_RBUTTONUP, WPARAM(0), LPARAM(lparam as isize));
            }
        }
    }
}


pub fn wait_rbutton_release() {
    use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    let mut waited = 0u32;
    unsafe {
        while ((GetAsyncKeyState(VK_RBUTTON) as u16) & 0x8000) != 0 && waited < 100 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            waited += 1;
        }
    }
}


const NATIVE_RESIZE_SUBCLASS_ID: usize = 0x46_53;


const NATIVE_RESIZE_EDGE_LOGICAL: i32 = 8;

const NATIVE_RESIZE_CORNER_LOGICAL: i32 = 24;


const WS_SIZEBOX_BIT: isize = WS_THICKFRAME.0 as isize;


fn ensure_sizebox_style(hwnd: HWND) {
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        let new_style = with_sizebox_style(style);
        if new_style != style {
            SetWindowLongPtrW(hwnd, GWL_STYLE, new_style);
            log::info!("补齐 WS_THICKFRAME（原生边缘缩放前置样式位），style={:#x}", style);
        }
    }
}


fn with_sizebox_style(style: isize) -> isize {
    style | WS_SIZEBOX_BIT
}


fn hit_test_zone(x: i32, y: i32, rect: (i32, i32, i32, i32), edge: i32, corner: i32) -> u32 {
    let (l, t, r, b) = rect;
    let in_left = x < l + edge;
    let in_right = x >= r - edge;
    let in_top = y < t + edge;
    let in_bottom = y >= b - edge;

    let near_left = x < l + corner;
    let near_right = x >= r - corner;
    let near_top = y < t + corner;
    let near_bottom = y >= b - corner;

    if near_left && near_top {
        HTTOPLEFT
    } else if near_right && near_top {
        HTTOPRIGHT
    } else if near_left && near_bottom {
        HTBOTTOMLEFT
    } else if near_right && near_bottom {
        HTBOTTOMRIGHT
    } else if in_left {
        HTLEFT
    } else if in_right {
        HTRIGHT
    } else if in_top {
        HTTOP
    } else if in_bottom {
        HTBOTTOM
    } else {
        HTCLIENT
    }
}


unsafe extern "system" fn native_resize_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {


    let prof = PROF_ENABLED.get_or_init(|| {
        std::env::var("FIND_STUTTER_PROF").as_deref() == Ok("1")
    });


    let t0 = if *prof { Some(std::time::Instant::now()) } else { None };


    let result = unsafe { native_resize_handle(hwnd, msg, wparam, lparam) };


    if let Some(t0) = t0
        && msg != WM_NCLBUTTONDOWN && msg != WM_SYSCOMMAND {
            let ms = t0.elapsed().as_millis();
            if ms >= 50 {
                log::warn!("[PROF] 窗口线程 msg=0x{:04X} 处理 {}ms", msg, ms);
            }
        }
    result
}


static PROF_ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();


unsafe fn native_resize_handle(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        match msg {
        WM_NCHITTEST => {

            let x = (lparam.0 & 0xFFFF) as u16 as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as u16 as i16 as i32;
            let mut rc = RECT::default();
            if GetWindowRect(hwnd, &mut rc).is_err() {
                return DefSubclassProc(hwnd, msg, wparam, lparam);
            }
            let dpi = GetDpiForWindow(hwnd).max(96);
            let edge = NATIVE_RESIZE_EDGE_LOGICAL * dpi as i32 / 96;
            let corner = NATIVE_RESIZE_CORNER_LOGICAL * dpi as i32 / 96;
            let ht = hit_test_zone(x, y, (rc.left, rc.top, rc.right, rc.bottom), edge, corner);
            if ht == HTCLIENT {
                DefSubclassProc(hwnd, msg, wparam, lparam)
            } else {
                LRESULT(ht as isize)
            }
        }
        WM_NCLBUTTONDOWN => {


            let ht = wparam.0 as u32;
            if (HTLEFT..=HTBOTTOMRIGHT).contains(&ht) {


                ensure_sizebox_style(hwnd);
                return DefWindowProcW(hwnd, msg, wparam, lparam);
            }
            DefSubclassProc(hwnd, msg, wparam, lparam)
        }
        windows::Win32::UI::WindowsAndMessaging::WM_NCLBUTTONDBLCLK => {
            LRESULT(0)
        }


        WM_ENTERSIZEMOVE => {
            SIZE_MOVE_ACTIVE.store(true, std::sync::atomic::Ordering::Relaxed);
            SIZE_MOVE_STARTED_MS.store(
                unix_millis(),
                std::sync::atomic::Ordering::Relaxed,
            );
            DefSubclassProc(hwnd, msg, wparam, lparam)
        }
        WM_EXITSIZEMOVE => {
            SIZE_MOVE_ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
            SIZE_MOVE_STARTED_MS.store(0, std::sync::atomic::Ordering::Relaxed);
            DefSubclassProc(hwnd, msg, wparam, lparam)
        }
        WM_GETMINMAXINFO => {
            let dpi = GetDpiForWindow(hwnd).max(96) as i32;
            let mmi = lparam.0 as *mut MINMAXINFO;
            if let Some(info) = mmi.as_mut() {
                info.ptMinTrackSize = POINT {
                x: 560 * dpi / 96,
                y: 340 * dpi / 96,
                };
            }
            DefSubclassProc(hwnd, msg, wparam, lparam)
        }
        _ => DefSubclassProc(hwnd, msg, wparam, lparam),
        }
    }
}


#[cfg(windows)]
pub fn install_native_resize(win: &slint::Window) {


    SIZE_MOVE_ACTIVE.store(false, std::sync::atomic::Ordering::Relaxed);
    SIZE_MOVE_STARTED_MS.store(0, std::sync::atomic::Ordering::Relaxed);
    if let Some(hwnd) = extract_hwnd_from(win) {


        unsafe {
            let _ = SetWindowSubclass(
                hwnd,
                Some(native_resize_proc),
                NATIVE_RESIZE_SUBCLASS_ID,
                0,
            );
        }
        ensure_sizebox_style(hwnd);
    } else {
        log::warn!("原生边缘缩放子类化失败：无法提取 HWND（500ms 后重试）");
    }
}

#[cfg(not(windows))]
pub fn install_native_resize(_win: &slint::Window) {}

#[cfg(windows)]
fn apply_click_through(hwnd: HWND, enable: bool) {
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let new_style = toggle_transparent_style(style, enable);
        SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_style);

        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            0,
            0,
            SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER,
        );
    }
}


fn toggle_transparent_style(style: isize, enable: bool) -> isize {
    let flag = WS_EX_TRANSPARENT.0 as isize;
    if enable {
        style | flag
    } else {
        style & !flag
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // C15: 二级页面不与悬浮窗重叠时保持原始偏好落点不跳动
    #[test]
    fn c15_non_overlapping_keeps_preferred_rect() {
        let work = (0, 0, 1920, 1032);
        let overlay = (1668, 0, 252, 48);
        let preferred = (480, 196, 960, 640);
        let got = avoid_overlay_rect(preferred, overlay, work, 12, (560, 340));
        assert_eq!(got, preferred);
    }

    // C15: 二级页面与边缘悬浮窗重叠时自动平移避让并留在当前屏幕工作区内
    #[test]
    fn c15_overlapping_shifts_clear_of_overlay_inside_work_area() {
        let work = (0, 0, 1920, 1032);
        let overlay = (1668, 0, 252, 48);
        let preferred = (1000, 10, 920, 640);
        let got = avoid_overlay_rect(preferred, overlay, work, 12, (560, 340));
        assert!(!rects_overlap(got, overlay), "result {got:?} still overlaps {overlay:?}");
        assert!(got.0 >= work.0 && got.0 + got.2 <= work.2);
        assert!(got.1 >= work.1 && got.1 + got.3 <= work.3);
        assert_eq!((got.2, got.3), (920, 640));
    }

    // C15: 高分屏近满屏窗口与悬浮窗重叠时沿可用侧微缩，仍保证零遮挡且留在工作区内
    #[test]
    fn c15_large_window_shrinks_minimally_to_avoid_overlay() {
        let work = (0, 0, 1920, 1020);
        let overlay = (1542, 0, 378, 72);
        let preferred = (195, 0, 1530, 1020);
        let got = avoid_overlay_rect(preferred, overlay, work, 18, (840, 510));
        assert!(!rects_overlap(got, overlay), "result {got:?} still overlaps {overlay:?}");
        assert!(got.0 >= work.0 && got.0 + got.2 <= work.2);
        assert!(got.1 >= work.1 && got.1 + got.3 <= work.3);
        assert!(got.2 >= 840 && got.3 >= 510);
    }

    // C19: 贴在屏幕右缘的悬浮窗变宽时，右缘不动，向左让出位置，宽度保持不变
    #[test]
    fn c19_right_edge_stays_when_overlay_grows() {
        let work = (0, 0, 1920, 1032);
        let (x, y) = shift_origin_into_work(1674, 40, 280, 48, work);
        assert_eq!((x, y), (1640, 40));
        assert_eq!(x + 280, work.2);
    }

    // C19: 贴在左缘或仍完整落在工作区内时，位置不因为变宽而被挪走
    #[test]
    fn c19_left_edge_and_interior_stay_put() {
        let work = (0, 0, 1920, 1032);
        assert_eq!(shift_origin_into_work(0, 40, 280, 48, work), (0, 40));
        assert_eq!(shift_origin_into_work(400, 200, 280, 48, work), (400, 200));
    }

    // C19: 贴在下缘时变高只向上挪，不把窗口压矮
    #[test]
    fn c19_bottom_edge_stays_when_overlay_grows_taller() {
        let work = (0, 0, 1920, 1032);
        let (x, y) = shift_origin_into_work(1600, 984, 246, 66, work);
        assert_eq!((x, y), (1600, 966));
        assert_eq!(y + 66, work.3);
    }

    // C15: 悬浮窗在副屏时不影响主屏上的二级窗口落点
    #[test]
    fn c15_overlay_on_other_monitor_does_not_displace_window() {
        let work = (0, 0, 1920, 1032);
        let overlay_second_monitor = (1920, 100, 252, 48);
        let preferred = (480, 196, 960, 640);
        let got = avoid_overlay_rect(preferred, overlay_second_monitor, work, 12, (560, 340));
        assert_eq!(got, preferred);
    }
}
