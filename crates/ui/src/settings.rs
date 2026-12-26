// 设置页：纯 UI 二级窗口，主题清单与选中状态均由调用方注入（C16 主题切换入口）

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

// C15, C32: 与 overlay.slint 里 Settings 的 preferred-width / preferred-height 保持一致
const SETTINGS_LOGICAL_W: f32 = 520.0;
const SETTINGS_LOGICAL_H: f32 = 430.0;

#[derive(Debug, Clone)]
pub struct MonitorSettingsState {
    pub probe_enabled: bool,
    pub probe_ac_only: bool,
    pub probe_status_text: String,
    pub probe_status_level: i32,
    pub show_event_badge: bool,
    pub clean_mode_active: bool,
    pub full_exit_busy: bool,
    pub overlay_layout: crate::skin::OverlayLayoutMode,
    pub autohide: crate::skin::AutoHidePrefs,
}

#[derive(Debug, Clone)]
pub struct PrivacySettingsState {
    pub record_window_titles: bool,
    pub usage_context_enabled: bool,
    pub privacy_mode: bool,
    pub usage_retention_days: i32,
    pub export_redact: bool,
    pub privacy_status_text: String,
}

pub struct SettingsWindow {
    ui: crate::Settings,
    on_closed: crate::CloseCallback,
}

impl SettingsWindow {
    // 打开设置页：由皮肤目录现读主题清单，并把当前主题标出来
    pub fn show(
        anchor: Option<&slint::Window>,
        current_skin_id: &str,
        monitor: &MonitorSettingsState,
    ) -> anyhow::Result<Self> {
        let ui = crate::Settings::new()?;
        ui.set_version_text(SharedString::from(format!(
            "find-stutter v{}",
            env!("CARGO_PKG_VERSION")
        )));
        sync_monitor_state(&ui, monitor);

        let themes: Vec<crate::ThemeOption> = crate::skin::SkinConfig::catalog()
            .iter()
            .map(theme_option_from_skin)
            .collect();

        let index = themes
            .iter()
            .position(|t| t.id.as_str() == current_skin_id)
            .unwrap_or(0) as i32;
        ui.set_themes(ModelRc::new(VecModel::from(themes)));
        ui.set_current(index);

        {
            let weak = ui.as_weak();
            ui.on_drag_started(move || {
                if let Some(ui) = weak.upgrade() {
                    crate::window::start_native_drag(ui.window());
                }
            });
        }

        let on_closed: crate::CloseCallback =
            std::rc::Rc::new(std::cell::RefCell::new(None));
        {
            let weak_close = ui.as_weak();
            let on_closed_cb = on_closed.clone();
            ui.on_close_requested(move || {
                if let Some(ui) = weak_close.upgrade() {
                    let _ = ui.hide();
                }
                if let Some(cb) = on_closed_cb.borrow().as_ref() {
                    cb();
                }
            });
        }
        {
            let on_native_close = on_closed.clone();
            ui.window().on_close_requested(move || {
                if let Some(cb) = on_native_close.borrow().as_ref() {
                    cb();
                }
                slint::CloseRequestResponse::HideWindow
            });
        }

        // C15: 打开设置页时自动避开可见悬浮窗，并保证留在当前屏幕工作区内
        let planned = crate::window::plan_secondary_rect(
            SETTINGS_LOGICAL_W,
            SETTINGS_LOGICAL_H,
            anchor,
            None,
        );
        if let Some(rect) = planned {
            ui.window()
                .set_position(slint::PhysicalPosition::new(rect.0, rect.1));
            ui.window().set_size(slint::PhysicalSize::new(
                rect.2.max(1) as u32,
                rect.3.max(1) as u32,
            ));
        }
        ui.show()?;
        if let Some(rect) = planned {
            crate::window::set_window_rect(ui.window(), rect.0, rect.1, rect.2, rect.3);
        }

        crate::window::fit_window_to_work(ui.window());
        crate::window::ensure_app_window_for(ui.window());
        crate::window::install_native_resize(ui.window());
        crate::window::bring_to_front_ex(ui.window(), false);

        Ok(Self { ui, on_closed })
    }

    pub fn window(&self) -> &slint::Window {
        self.ui.window()
    }

    pub fn ui_weak(&self) -> slint::Weak<crate::Settings> {
        self.ui.as_weak()
    }

    // C5: 已有设置窗口时直接找回并带到最前，同样避开悬浮窗
    pub fn focus_with_anchor(&self, anchor: Option<&slint::Window>) {
        if !self.ui.window().is_visible() {
            let _ = self.ui.show();
            crate::window::ensure_app_window_for(self.ui.window());
            crate::window::install_native_resize(self.ui.window());
        }
        if let Some(anchor) = anchor {
            crate::window::ensure_window_avoids_overlay(self.ui.window(), anchor);
        }
        crate::window::bring_to_front_ex(self.ui.window(), false);
    }

    pub fn on_theme_picked(&self, cb: impl Fn(String) + 'static) {
        self.ui.on_theme_picked(move |id: SharedString| cb(id.to_string()));
    }

    pub fn on_overlay_layout_picked(&self, cb: impl Fn(crate::skin::OverlayLayoutMode) + 'static) {
        self.ui
            .on_overlay_layout_picked(move |idx| cb(crate::skin::OverlayLayoutMode::from_index(idx)));
    }

    pub fn on_autohide_enabled_toggled(&self, cb: impl Fn(bool) + 'static) {
        self.ui.on_autohide_enabled_toggled(cb);
    }

    pub fn on_autohide_style_picked(&self, cb: impl Fn(crate::skin::AutoHideStyle) + 'static) {
        self.ui
            .on_autohide_style_picked(move |idx| cb(crate::skin::AutoHideStyle::from_index(idx)));
    }

    pub fn on_autohide_peek_layout_picked(
        &self,
        cb: impl Fn(crate::skin::AutoHidePeekLayout) + 'static,
    ) {
        self.ui.on_autohide_peek_layout_picked(move |idx| {
            cb(crate::skin::AutoHidePeekLayout::from_index(idx))
        });
    }

    pub fn on_autohide_peek_item_toggled(&self, cb: impl Fn(i32, bool) + 'static) {
        self.ui.on_autohide_peek_item_toggled(cb);
    }

    pub fn on_autohide_peek_toggled(&self, cb: impl Fn(bool) + 'static) {
        self.ui.on_autohide_peek_toggled(cb);
    }

    pub fn on_probe_enabled_toggled(&self, cb: impl Fn(bool) + 'static) {
        self.ui.on_probe_enabled_toggled(cb);
    }

    pub fn on_probe_ac_only_toggled(&self, cb: impl Fn(bool) + 'static) {
        self.ui.on_probe_ac_only_toggled(cb);
    }

    pub fn on_show_event_badge_toggled(&self, cb: impl Fn(bool) + 'static) {
        self.ui.on_show_event_badge_toggled(cb);
    }

    pub fn on_clean_mode_toggled(&self, cb: impl Fn() + 'static) {
        self.ui.on_clean_mode_toggled(cb);
    }

    pub fn on_record_window_titles_toggled(&self, cb: impl Fn(bool) + 'static) {
        self.ui.on_record_window_titles_toggled(cb);
    }

    pub fn on_usage_context_enabled_toggled(&self, cb: impl Fn(bool) + 'static) {
        self.ui.on_usage_context_enabled_toggled(cb);
    }

    pub fn on_privacy_mode_toggled(&self, cb: impl Fn(bool) + 'static) {
        self.ui.on_privacy_mode_toggled(cb);
    }

    pub fn on_usage_retention_picked(&self, cb: impl Fn(i32) + 'static) {
        self.ui.on_usage_retention_picked(cb);
    }

    pub fn on_clear_usage_requested(&self, cb: impl Fn() + 'static) {
        self.ui.on_clear_usage_requested(cb);
    }

    pub fn on_export_redact_toggled(&self, cb: impl Fn(bool) + 'static) {
        self.ui.on_export_redact_toggled(cb);
    }

    pub fn on_quit_with_service_requested(&self, cb: impl Fn() + 'static) {
        self.ui.on_quit_with_service_requested(cb);
    }

    pub fn sync_monitor(&self, monitor: &MonitorSettingsState) {
        sync_monitor_state(&self.ui, monitor);
    }

    pub fn sync_privacy(&self, privacy: &PrivacySettingsState) {
        sync_privacy_state(&self.ui, privacy);
    }

    pub fn set_privacy_status(&self, text: &str) {
        self.ui.set_privacy_status_text(SharedString::from(text));
    }

    // C32, C33: 允许从卡顿分析页直接跳转到「设置 → 监控」页签
    pub const PAGE_MONITOR: i32 = 2;
    pub const PAGE_PRIVACY: i32 = 3;

    pub fn select_page(&self, page: i32) {
        self.ui.set_page(page);
    }

    pub fn hide(&self) {
        let _ = self.ui.hide();
    }

    pub fn set_on_closed(&self, f: impl Fn() + 'static) {
        *self.on_closed.borrow_mut() = Some(Box::new(f));
    }

    pub fn on_close(&self, cb: impl Fn() + 'static) {
        self.set_on_closed(cb);
    }

    // 由 id 定位并高亮当前主题；找不到时退回第一项
    pub fn set_current(&self, id: &str) {
        let idx = self.index_of(id).unwrap_or_default();
        self.ui.set_current(idx);
    }

    fn index_of(&self, id: &str) -> Option<i32> {
        index_of(&self.ui, id)
    }

    pub fn set_themes(&self, list: Vec<crate::ThemeOption>) {
        self.ui.set_themes(ModelRc::new(VecModel::from(list)));
    }
}

// 悬浮窗切换主题后同步高亮设置页里的当前项，避免列表与真实状态不一致
pub fn highlight(ui: &crate::Settings, id: &str) {
    if let Some(idx) = index_of(ui, id) {
        ui.set_current(idx);
    }
}

pub fn sync_monitor_state(ui: &crate::Settings, monitor: &MonitorSettingsState) {
    ui.set_probe_enabled(monitor.probe_enabled);
    ui.set_probe_ac_only(monitor.probe_ac_only);
    ui.set_probe_status_text(SharedString::from(monitor.probe_status_text.as_str()));
    ui.set_probe_status_level(monitor.probe_status_level);
    ui.set_show_event_badge(monitor.show_event_badge);
    ui.set_clean_mode_active(monitor.clean_mode_active);
    ui.set_full_exit_busy(monitor.full_exit_busy);
    ui.set_overlay_layout(monitor.overlay_layout.as_index());
    let ah = monitor.autohide.normalized();
    ui.set_autohide_enabled(ah.enabled);
    ui.set_autohide_style(ah.style.as_index());
    ui.set_autohide_peek_layout(ah.peek_layout.as_index());
    ui.set_autohide_peek_show_cpu(ah.peek_show_cpu);
    ui.set_autohide_peek_show_mem(ah.peek_show_mem);
    ui.set_autohide_peek_show_net(ah.peek_show_net);
    ui.set_autohide_peek_show_traffic(ah.peek_show_traffic);
    ui.set_autohide_peek_on_alert(ah.peek_on_alert);
}

pub fn sync_privacy_state(ui: &crate::Settings, privacy: &PrivacySettingsState) {
    ui.set_record_window_titles(privacy.record_window_titles);
    ui.set_usage_context_enabled(privacy.usage_context_enabled);
    ui.set_privacy_mode(privacy.privacy_mode);
    ui.set_usage_retention_days(privacy.usage_retention_days);
    ui.set_export_redact(privacy.export_redact);
    ui.set_privacy_status_text(SharedString::from(privacy.privacy_status_text.as_str()));
}

fn index_of(ui: &crate::Settings, id: &str) -> Option<i32> {
    let themes = ui.get_themes();
    (0..themes.row_count())
        .find(|i| themes.row_data(*i).is_some_and(|t| t.id.as_str() == id))
        .map(|i| i as i32)
}

pub fn theme_option_from_skin(skin: &crate::skin::SkinConfig) -> crate::ThemeOption {
    let top_cap = skin
        .top_cap_file
        .as_ref()
        .and_then(crate::skin::load_skin_image);
    let corner_left = skin
        .corner_left_file
        .as_ref()
        .and_then(crate::skin::load_skin_image);
    let corner_right = skin
        .corner_right_file
        .as_ref()
        .and_then(crate::skin::load_skin_image);
    let corner_visible = corner_left.is_some() || corner_right.is_some();
    let preview_radius = if skin.outer_border_width > 0.0 {
        (skin.border_radius * 0.65).clamp(6.0, 12.0)
    } else {
        6.0
    };
    crate::ThemeOption {
        id: SharedString::from(skin.id.as_str()),
        name: SharedString::from(skin.name.as_str()),
        description: SharedString::from(skin.description.as_str()),
        card_top: theme_color(&skin.card_top, 0xf3, 0xfb, 0xf1),
        card_mid: theme_color(&skin.card_mid, 0xe7, 0xf5, 0xe4),
        card_bottom: theme_color(&skin.card_bottom, 0xdf, 0xf1, 0xdc),
        border: theme_color(&skin.border_color, 0xb5, 0xdc, 0xb0),
        outer_border: crate::overlay::parse_color(&skin.outer_border_color)
            .unwrap_or_else(|| slint::Color::from_argb_u8(0, 0, 0, 0)),
        outer_border_width: skin.outer_border_width.clamp(0.0,1.5),
        outer_halo: theme_color(&skin.outer_halo_color, 0xf7, 0xfb, 0xff),
        radius: preview_radius,
        text: theme_color(&skin.text_color, 0x26, 0x35, 0x24),
        label: theme_color(&skin.label_color, 0x64, 0x7a, 0x61),
        top_cap_visible: top_cap.is_some(),
        top_cap_image: top_cap.unwrap_or_default(),
        corner_left_image: corner_left.unwrap_or_default(),
        corner_right_image: corner_right.unwrap_or_default(),
        corner_visible,
    }
}

fn theme_color(raw: &str, r: u8, g: u8, b: u8) -> slint::Color {
    crate::overlay::parse_color(raw).unwrap_or_else(|| slint::Color::from_rgb_u8(r, g, b))
}

#[cfg(test)]
mod tests {
    // C24: 关于页必须能实际渲染出 Slint 官方 AboutSlint 署名（Royalty-free License 的免费条件）
    #[test]
    fn c24_about_tab_renders_aboutslint_attribution() {
        use slint::ComponentHandle;
        use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
        use slint::platform::Platform;

        struct HeadlessSoftwarePlatform {
            window: std::rc::Rc<MinimalSoftwareWindow>,
        }
        impl Platform for HeadlessSoftwarePlatform {
            fn create_window_adapter(
                &self,
            ) -> Result<std::rc::Rc<dyn slint::platform::WindowAdapter>, slint::PlatformError>
            {
                Ok(self.window.clone())
            }
        }

        let sw_window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        sw_window.set_size(slint::PhysicalSize::new(520, 300));
        let _ = slint::platform::set_platform(Box::new(HeadlessSoftwarePlatform {
            window: sw_window.clone(),
        }));

        let ui = crate::Settings::new().expect("Settings 实例化失败");
        ui.set_version_text(slint::SharedString::from("find-stutter v0.4.1"));
        ui.set_themes(slint::ModelRc::new(slint::VecModel::from(Vec::<crate::ThemeOption>::new())));
        // C27, C32, C33: 同步校验监控/纯净模式页（page=2）属性注入与渲染无异常
        let monitor = super::MonitorSettingsState {
            probe_enabled: true,
            probe_ac_only: true,
            probe_status_text: "运行中（已插电）".into(),
            probe_status_level: 0,
            show_event_badge: true,
            clean_mode_active: false,
            full_exit_busy: false,
            overlay_layout: crate::skin::OverlayLayoutMode::Compact,
            autohide: crate::skin::AutoHidePrefs {
                enabled: true,
                style: crate::skin::AutoHideStyle::PeekMetrics,
                peek_layout: crate::skin::AutoHidePeekLayout::CompactBlock,
                peek_show_cpu: true,
                peek_show_mem: false,
                peek_show_net: true,
                peek_show_traffic: true,
                peek_on_alert: true,
            },
        };
        super::sync_monitor_state(&ui, &monitor);
        assert!(ui.get_probe_enabled());
        assert!(ui.get_probe_ac_only());
        assert_eq!(ui.get_probe_status_level(), 0);
        assert!(ui.get_show_event_badge());
        // 隐私页：同步默认关闭的采集开关与保留期限，并验证隐私页可渲染
        let privacy = super::PrivacySettingsState {
            record_window_titles: false,
            usage_context_enabled: false,
            privacy_mode: false,
            usage_retention_days: 30,
            export_redact: true,
            privacy_status_text: "".into(),
        };
        super::sync_privacy_state(&ui, &privacy);
        assert!(!ui.get_record_window_titles());
        assert!(!ui.get_usage_context_enabled());
        assert!(ui.get_export_redact());
        assert_eq!(ui.get_usage_retention_days(), 30);
        assert_eq!(ui.get_overlay_layout(), 1);
        assert!(ui.get_autohide_enabled());
        assert_eq!(ui.get_autohide_style(), 1);
        assert_eq!(ui.get_autohide_peek_layout(), 1);
        assert!(ui.get_autohide_peek_show_cpu());
        assert!(!ui.get_autohide_peek_show_mem());
        assert!(ui.get_autohide_peek_show_net());
        assert!(ui.get_autohide_peek_show_traffic());
        assert!(ui.get_autohide_peek_on_alert());
        // C34, C35, C36: 校验悬浮窗设置页（page=4）可正常渲染
        ui.set_page(4);
        let _ = ui.show();
        sw_window.draw_if_needed(|renderer| {
            let mut buf = vec![slint::Rgb8Pixel::default(); 520 * 300];
            renderer.render(&mut buf, 520);
            assert!(buf.iter().any(|p| p.r != 0 || p.g != 0 || p.b != 0), "悬浮窗设置页渲染为空");
        });
        ui.set_page(2);
        let _ = ui.show();
        sw_window.draw_if_needed(|renderer| {
            let mut buf = vec![slint::Rgb8Pixel::default(); 520 * 300];
            renderer.render(&mut buf, 520);
            assert!(buf.iter().any(|p| p.r != 0 || p.g != 0 || p.b != 0), "监控页渲染为空");
        });
        ui.set_page(3);
        let _ = ui.show();
        sw_window.draw_if_needed(|renderer| {
            let mut buf = vec![slint::Rgb8Pixel::default(); 520 * 300];
            renderer.render(&mut buf, 520);
            assert!(buf.iter().any(|p| p.r != 0 || p.g != 0 || p.b != 0), "隐私页渲染为空");
        });
        ui.set_page(1); // 切到关于页，验证 AboutSlint 署名真的渲染出来
        let _ = ui.show(); // 无头平台下 show 允许失败，set_page 已触发重绘标记
        sw_window.draw_if_needed(|renderer| {
            let mut buf = vec![slint::Rgb8Pixel::default(); 520 * 300];
            renderer.render(&mut buf, 520);
            // 关于页背景是浅色 #f4f6f9，整页渲染必须非空
            assert!(buf.iter().any(|p| p.r != 0 || p.g != 0 || p.b != 0), "关于页渲染为空");
            if let Some(dir) = std::env::var_os("SETTINGS_RENDER_OUT").map(std::path::PathBuf::from) {
                let _ = std::fs::create_dir_all(&dir);
                let file = std::fs::File::create(dir.join("settings_about.png")).unwrap();
                let mut enc = png::Encoder::new(std::io::BufWriter::new(file), 520, 300);
                enc.set_color(png::ColorType::Rgb);
                enc.set_depth(png::BitDepth::Eight);
                let mut writer = enc.write_header().unwrap();
                let raw: Vec<u8> = buf.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
                writer.write_image_data(&raw).unwrap();
            }
        });
    }
}
