use slint::ComponentHandle;

use crate::reader::ServiceHealth;
use crate::OverlayState;


pub struct TaskbarWindow {
    ui: crate::Taskbar,
}

impl TaskbarWindow {

    pub fn show() -> anyhow::Result<Self> {
        let ui = crate::Taskbar::new()?;
        let weak = ui.as_weak();
        ui.on_drag_moved(move |dx, dy| {
            use slint::PhysicalPosition;
            if let Some(ui) = weak.upgrade() {
                let window = ui.window();
                let scale = window.scale_factor();
                let pos = window.position();
                let new_x = pos.x + (dx as f32 * scale) as i32;
                let new_y = pos.y + (dy as f32 * scale) as i32;
                window.set_position(PhysicalPosition::new(new_x, new_y));
            }
        });
        ui.show()?;


        crate::window::ensure_tool_window_for(ui.window());


        let weak = ui.as_weak();
        slint::Timer::single_shot(std::time::Duration::from_millis(500), move || {
            if let Some(ui) = weak.upgrade() {
                crate::window::ensure_tool_window_for(ui.window());
            }
        });
        position_at_bottom_center(&ui);
        Ok(Self { ui })
    }


    pub fn window(&self) -> &slint::Window {
        self.ui.window()
    }


    pub fn apply(&self, state: &OverlayState) {
        apply_taskbar_metrics(&self.ui, state);
    }
}


#[cfg(windows)]
fn position_at_bottom_center(ui: &crate::Taskbar) {
    use windows::Win32::UI::WindowsAndMessaging::{
        SystemParametersInfoW, SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
    };
    unsafe {
        let mut rect = windows::Win32::Foundation::RECT::default();
        let ok = SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(&mut rect as *mut _ as *mut core::ffi::c_void),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        );
        if ok.is_ok() {
            let window = ui.window();
            let scale = window.scale_factor();
            let w_logical = 340.0;
            let h_logical = 28.0;
            let w_phys = (w_logical * scale) as i32;
            let h_phys = (h_logical * scale) as i32;
            let x = rect.right - w_phys - ((rect.right - rect.left - w_phys) / 2);
            let y = rect.bottom - h_phys;

            use slint::PhysicalPosition;
            window.set_position(PhysicalPosition::new(x, y));
        }
    }
}

#[cfg(not(windows))]
fn position_at_bottom_center(_ui: &crate::Taskbar) {}


pub fn apply_taskbar_metrics(ui: &crate::Taskbar, state: &OverlayState) {
    use slint::{Brush, SharedString};


    let skin = state.skin();
    ui.set_skin_bg(Brush::SolidColor(
        crate::overlay::parse_color(&skin.background_color)
            .unwrap_or(slint::Color::from_rgb_u8(0xf5, 0xf5, 0xf7)),
    ));
    ui.set_cpu_color(
        crate::overlay::parse_color(&skin.cpu_color)
            .unwrap_or(slint::Color::from_rgb_u8(0x37, 0x47, 0x4f)),
    );
    ui.set_mem_color(
        crate::overlay::parse_color(&skin.memory_color)
            .unwrap_or(slint::Color::from_rgb_u8(0x6a, 0x1b, 0x9a)),
    );
    ui.set_gpu_color(
        crate::overlay::parse_color(&skin.gpu_color)
            .unwrap_or(slint::Color::from_rgb_u8(0x00, 0x69, 0x5c)),
    );
    ui.set_net_color(
        crate::overlay::parse_color(&skin.download_color)
            .unwrap_or(slint::Color::from_rgb_u8(0x15, 0x65, 0xc0)),
    );
    ui.set_disk_color(
        crate::overlay::parse_color(&skin.disk_color)
            .unwrap_or(slint::Color::from_rgb_u8(0xad, 0x14, 0x57)),
    );
    ui.set_event_color(
        crate::overlay::parse_color(&skin.label_color)
            .unwrap_or(slint::Color::from_rgb_u8(0x54, 0x6e, 0x7a)),
    );
    ui.set_text_size(skin.font_size as f32);


    if let Some(s) = &state.last_summary {
        ui.set_cpu_text(SharedString::from(format!("CPU {:5.1}%", s.cpu_usage_percent)));
        ui.set_mem_text(SharedString::from(format!(
            "内存 {:4.1}%",
            s.mem_usage_percent
        )));
        ui.set_gpu_text(SharedString::from(
            s.gpu_usage_percent
                .map(|g| format!("GPU {:5.1}%", g))
                .unwrap_or_else(|| "GPU --".into()),
        ));
        ui.set_net_text(SharedString::from(format!(
            "↑{:>3}K ↓{:>3}K",
            s.net_sent_bps / 1024,
            s.net_recv_bps / 1024
        )));
        ui.set_disk_text(SharedString::from(format!(
            "R{:>3}K W{:>3}K",
            s.disk_read_bps / 1024,
            s.disk_write_bps / 1024
        )));
    }


    ui.set_event_text(SharedString::from(format!("卡顿 {}", state.today_event_count)));


    let (text, color) = crate::overlay::format_service_status(state.service_health);
    ui.set_service_text(text);
    ui.set_service_color(color);

    let _ = ServiceHealth::Running;
}
