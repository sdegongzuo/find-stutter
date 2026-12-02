//! 悬浮窗的 Windows 原生悬停提示。

use std::{cell::RefCell, rc::Rc, time::Duration};

use slint::{ComponentHandle, Timer, TimerMode};
use windows::Win32::{
    Foundation::{HWND, LPARAM, POINT, RECT, WPARAM},
    Graphics::Gdi::ClientToScreen,
    UI::{
        Controls::{
            ICC_WIN95_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, TOOLTIPS_CLASSW,
            TTF_ABSOLUTE, TTF_TRACK, TTF_TRANSPARENT, TTM_ADDTOOLW, TTM_SETMAXTIPWIDTH,
            TTM_TRACKACTIVATE, TTM_TRACKPOSITION, TTM_UPDATETIPTEXTW, TTS_ALWAYSTIP, TTS_NOANIMATE,
            TTS_NOFADE, TTS_NOPREFIX, TTTOOLINFOW,
        },
        WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, GetCursorPos, GetWindowRect, SendMessageW,
            WINDOW_STYLE, WS_EX_NOACTIVATE, WS_EX_TOPMOST, WS_POPUP, WindowFromPoint,
        },
    },
};
use windows::core::{PCWSTR, PWSTR};

use crate::{
    Overlay,
    window::{clamp_rect_to_work, extract_hwnd_from, monitor_work_area_at},
};

pub(super) fn attach(ui: &Overlay) {
    let timer = Timer::default();
    let tooltip = Rc::new(RefCell::new(None::<NativeTooltip>));
    let weak_ui = ui.as_weak();
    ui.on_tooltip_hover(move |hit| {
        timer.stop();
        if let Some(tooltip) = tooltip.borrow().as_ref() {
            tooltip.activate(false);
        }
        if !hit {
            return;
        }

        let weak_ui = weak_ui.clone();
        let tooltip = Rc::clone(&tooltip);
        timer.start(
            TimerMode::SingleShot,
            Duration::from_millis(500),
            move || {
                let Some(ui) = weak_ui.upgrade() else { return };
                let Some(owner) = extract_hwnd_from(ui.window()) else {
                    return;
                };
                let mut cursor = POINT::default();
                // 窗口隐藏、被遮挡或启用点击穿透后，光标下的窗口可能已变。
                if unsafe { GetCursorPos(&mut cursor).is_err() || WindowFromPoint(cursor) != owner }
                {
                    return;
                }
                let text = ui.get_tooltip_text();
                if text.is_empty() {
                    return;
                }
                let mut tooltip = tooltip.borrow_mut();
                if tooltip.as_ref().is_some_and(|tip| tip.owner != owner) {
                    *tooltip = None;
                }
                if tooltip.is_none() {
                    *tooltip = NativeTooltip::new(owner);
                }
                if let Some(tooltip) = tooltip.as_mut() {
                    let scale = ui.window().scale_factor();
                    let mut row_top = POINT {
                        x: 0,
                        y: (ui.get_tooltip_anchor_y() * scale).round() as i32,
                    };
                    if unsafe { ClientToScreen(owner, &mut row_top).as_bool() } {
                        tooltip.show(&text, cursor, row_top.y, scale);
                    }
                }
            },
        );
    });
}

struct NativeTooltip {
    hwnd: HWND,
    owner: HWND,
    text: Vec<u16>,
}

impl NativeTooltip {
    fn new(owner: HWND) -> Option<Self> {
        let controls = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_WIN95_CLASSES,
        };
        if !unsafe { InitCommonControlsEx(&controls).as_bool() } {
            log::warn!("初始化 Windows 提示框控件失败");
            return None;
        }
        let hwnd = match unsafe {
            CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_NOACTIVATE,
                TOOLTIPS_CLASSW,
                PCWSTR::null(),
                WS_POPUP | WINDOW_STYLE(TTS_ALWAYSTIP | TTS_NOANIMATE | TTS_NOFADE | TTS_NOPREFIX),
                0,
                0,
                0,
                0,
                Some(owner),
                None,
                None,
                None,
            )
        } {
            Ok(hwnd) => hwnd,
            Err(err) => {
                log::warn!("创建 Windows 悬停提示框失败：{err}");
                return None;
            }
        };
        let tooltip = Self {
            hwnd,
            owner,
            text: vec![0],
        };
        let info = tooltip.tool_info();
        if unsafe {
            SendMessageW(
                hwnd,
                TTM_ADDTOOLW,
                None,
                Some(LPARAM(&raw const info as isize)),
            )
        }
        .0 == 0
        {
            log::warn!("注册 Windows 悬停提示区域失败");
            return None;
        }
        Some(tooltip)
    }

    fn tool_info(&self) -> TTTOOLINFOW {
        TTTOOLINFOW {
            // 使用 TTTOOLINFOW_V2_SIZE，兼容未启用新版通用控件清单的进程。
            cbSize: std::mem::offset_of!(TTTOOLINFOW, lpReserved) as u32,
            uFlags: TTF_ABSOLUTE | TTF_TRACK | TTF_TRANSPARENT,
            hwnd: self.owner,
            uId: 1,
            lpszText: PWSTR(self.text.as_ptr().cast_mut()),
            ..Default::default()
        }
    }

    fn activate(&self, active: bool) {
        let info = self.tool_info();
        unsafe {
            SendMessageW(
                self.hwnd,
                TTM_TRACKACTIVATE,
                Some(WPARAM(usize::from(active))),
                Some(LPARAM(&raw const info as isize)),
            );
        }
    }

    fn show(&mut self, text: &str, cursor: POINT, row_top: i32, scale: f32) {
        let Some(work) = monitor_work_area_at(cursor.x, cursor.y) else {
            return;
        };
        let text = text.encode_utf16().chain([0]).collect();
        let previous_text = std::mem::replace(&mut self.text, text);
        let info = self.tool_info();
        let width = (360.0 * scale).round() as isize;
        unsafe {
            SendMessageW(self.hwnd, TTM_SETMAXTIPWIDTH, None, Some(LPARAM(width)));
            SendMessageW(
                self.hwnd,
                TTM_UPDATETIPTEXTW,
                None,
                Some(LPARAM(&raw const info as isize)),
            );
        }
        drop(previous_text);

        let gap = (4.0 * scale).round() as i32;
        // 只有上方不足时才显示在下方，并留出鼠标指针的高度。
        let below = cursor.y + (28.0 * scale).round() as i32 + gap;
        // 原生控件在激活时才排版，按它实际创建的多行窗口尺寸做最终定位。
        self.set_position(cursor.x, below.min(work.3 - 1));
        self.activate(true);
        let mut tip_rect = RECT::default();
        if unsafe { GetWindowRect(self.hwnd, &mut tip_rect) }.is_err() {
            return;
        }
        let tip_width = tip_rect.right - tip_rect.left;
        let tip_height = tip_rect.bottom - tip_rect.top;
        let above = row_top - gap - tip_height;
        let y = if above >= work.1 { above } else { below };
        let (x, y, _, _) = clamp_rect_to_work(cursor.x, y, tip_width, tip_height, work);
        self.set_position(x, y);
    }

    fn set_position(&self, x: i32, y: i32) {
        // 坐标按 Win32 消息约定打包为两个有符号 16 位值，支持位于主屏左侧和上方的显示器。
        let position = (u32::from(x as u16) | (u32::from(y as u16) << 16)) as isize;
        unsafe { SendMessageW(self.hwnd, TTM_TRACKPOSITION, None, Some(LPARAM(position))) };
    }
}

impl Drop for NativeTooltip {
    fn drop(&mut self) {
        let _ = unsafe { DestroyWindow(self.hwnd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::UI::WindowsAndMessaging::{
        IsWindowVisible, SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos, WS_VISIBLE,
    };
    use windows::core::w;

    #[test]
    fn tracking_tooltip_follows_hovered_row() {
        let _ = env_logger::builder().is_test(true).try_init();
        let (left, top, right, bottom) = monitor_work_area_at(40, 40).unwrap();
        let owner = unsafe {
            CreateWindowExW(
                WS_EX_NOACTIVATE,
                w!("STATIC"),
                PCWSTR::null(),
                WS_POPUP | WS_VISIBLE,
                left + 32,
                top,
                16,
                16,
                None,
                None,
                None,
                None,
            )
        }
        .unwrap();
        let mut tooltip = NativeTooltip::new(owner).unwrap();
        tooltip.show(
            "悬浮提示\n第二行",
            POINT {
                x: left + 40,
                y: top + 8,
            },
            top,
            1.0,
        );

        let mut rect = RECT::default();
        unsafe { GetWindowRect(tooltip.hwnd, &mut rect) }.unwrap();
        let visible = unsafe { IsWindowVisible(tooltip.hwnd).as_bool() };
        tooltip.activate(false);
        let hidden = !unsafe { IsWindowVisible(tooltip.hwnd).as_bool() };
        let row_top = bottom - 24;
        unsafe {
            SetWindowPos(
                owner,
                None,
                right - 16,
                bottom - 76,
                16,
                76,
                SWP_NOACTIVATE | SWP_NOZORDER,
            )
        }
        .unwrap();
        tooltip.show(
            "悬浮提示\n第二行",
            POINT {
                x: right - 8,
                y: bottom - 8,
            },
            row_top,
            1.0,
        );
        let mut edge_rect = RECT::default();
        unsafe { GetWindowRect(tooltip.hwnd, &mut edge_rect) }.unwrap();
        drop(tooltip);
        unsafe { DestroyWindow(owner) }.unwrap();

        assert!(visible, "提示框应显示");
        assert!(
            rect.top >= top + 40,
            "顶边空间不足时应在下方避开指针：{rect:?}"
        );
        assert!(
            (row_top - 8..=row_top - 3).contains(&edge_rect.bottom) && edge_rect.right <= right,
            "提示框应紧贴目标行上方并保持在屏幕内：{edge_rect:?}"
        );
        assert!(hidden, "关闭悬停提示后应隐藏提示框");
    }
}
