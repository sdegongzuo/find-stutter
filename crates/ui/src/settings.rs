// 设置页：纯 UI 二级窗口，主题清单与选中状态均由调用方注入（C16 主题切换入口）

use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

// 与 overlay.slint 里 Settings 的 preferred-width / preferred-height 保持一致
const SETTINGS_LOGICAL_W: f32 = 520.0;
const SETTINGS_LOGICAL_H: f32 = 252.0;

pub struct SettingsWindow {
    ui: crate::Settings,
    on_closed: std::rc::Rc<std::cell::RefCell<Option<Box<dyn Fn()>>>>,
}

impl SettingsWindow {
    // 打开设置页：由皮肤目录现读主题清单，并把当前主题标出来
    pub fn show(anchor: Option<&slint::Window>, current_skin_id: &str) -> anyhow::Result<Self> {
        let ui = crate::Settings::new()?;
        ui.set_version_text(SharedString::from(format!(
            "find-stutter v{}",
            env!("CARGO_PKG_VERSION")
        )));

        let themes: Vec<crate::ThemeOption> = crate::skin::SkinConfig::catalog()
            .iter()
            .map(|skin| crate::ThemeOption {
                id: SharedString::from(skin.id.as_str()),
                name: SharedString::from(skin.name.as_str()),
                description: SharedString::from(skin.description.as_str()),
                card_top: theme_color(&skin.card_top, 0xf3, 0xfb, 0xf1),
                card_mid: theme_color(&skin.card_mid, 0xe7, 0xf5, 0xe4),
                card_bottom: theme_color(&skin.card_bottom, 0xdf, 0xf1, 0xdc),
                border: theme_color(&skin.border_color, 0xb5, 0xdc, 0xb0),
                text: theme_color(&skin.text_color, 0x26, 0x35, 0x24),
                label: theme_color(&skin.label_color, 0x64, 0x7a, 0x61),
            })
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

        let on_closed: std::rc::Rc<std::cell::RefCell<Option<Box<dyn Fn()>>>> =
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

    pub fn set_on_closed(&self, f: impl Fn() + 'static) {
        *self.on_closed.borrow_mut() = Some(Box::new(f));
    }

    pub fn on_close(&self, cb: impl Fn() + 'static) {
        self.set_on_closed(cb);
    }

    // 由 id 定位并高亮当前主题；找不到时退回第一项
    pub fn set_current(&self, id: &str) {
        let idx = match self.index_of(id) {
            Some(i) => i,
            None => 0,
        };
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

fn index_of(ui: &crate::Settings, id: &str) -> Option<i32> {
    let themes = ui.get_themes();
    (0..themes.row_count())
        .find(|i| themes.row_data(*i).is_some_and(|t| t.id.as_str() == id))
        .map(|i| i as i32)
}

// 皮肤里的颜色是 #RRGGBB / #AARRGGBB 文本，解析失败时退回各字段的既有默认色
fn theme_color(raw: &str, r: u8, g: u8, b: u8) -> slint::Color {
    crate::overlay::parse_color(raw).unwrap_or_else(|| slint::Color::from_rgb_u8(r, g, b))
}
