use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct SkinConfig {
    #[serde(skip)]
    pub id: String,

    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,

    #[serde(default = "default_width")]
    pub width: f32,
    #[serde(default = "default_height")]
    pub height: f32,
    #[serde(default = "default_bg")]
    pub background_color: String,
    #[serde(default = "default_border")]
    pub border_color: String,
    #[serde(default = "default_radius")]
    pub border_radius: f32,
    #[serde(default = "default_font_size")]
    pub font_size: f32,
    #[serde(default = "default_upload_color")]
    pub upload_color: String,
    #[serde(default = "default_download_color")]
    pub download_color: String,
    #[serde(default = "default_cpu_color")]
    pub cpu_color: String,
    #[serde(default = "default_memory_color")]
    pub memory_color: String,
    #[serde(default = "default_gpu_color")]
    pub gpu_color: String,
    #[serde(default = "default_disk_color")]
    pub disk_color: String,
    #[serde(default = "default_label_color")]
    pub label_color: String,

    #[serde(default = "default_card_top")]
    pub card_top: String,
    #[serde(default = "default_card_mid")]
    pub card_mid: String,
    #[serde(default = "default_card_bottom")]
    pub card_bottom: String,
    #[serde(default = "default_inner_border")]
    pub inner_border_color: String,
    #[serde(default = "default_divider")]
    pub divider_color: String,
    #[serde(default = "default_text_color")]
    pub text_color: String,
    #[serde(default = "default_muted_color")]
    pub muted_color: String,
    #[serde(default = "default_uplink_color")]
    pub uplink_arrow_color: String,
    #[serde(default = "default_downlink_color")]
    pub downlink_arrow_color: String,
    #[serde(default = "default_flash_top")]
    pub flash_top: String,
    #[serde(default = "default_flash_bottom")]
    pub flash_bottom: String,
    #[serde(default = "default_flash_border")]
    pub flash_border: String,
    #[serde(default = "default_divider_flash")]
    pub divider_flash_color: String,
    #[serde(default = "default_badge_bg")]
    pub badge_bg: String,
    #[serde(default = "default_badge_fg")]
    pub badge_fg: String,
    #[serde(default = "default_badge_idle_fg")]
    pub badge_idle_fg: String,
    #[serde(default = "default_badge_active_bg")]
    pub badge_active_bg: String,
    #[serde(default = "default_badge_active_border")]
    pub badge_active_border: String,
    #[serde(default = "default_badge_active_fg")]
    pub badge_active_fg: String,
    #[serde(default = "default_badge_active_dot")]
    pub badge_active_dot: String,
    #[serde(default)]
    pub outer_border_color: String,
    #[serde(default)]
    pub outer_border_width: f32,
    #[serde(default = "default_outer_halo_color")]
    pub outer_halo_color: String,
    #[serde(default = "default_edge_pad")]
    pub edge_pad: f32,
    #[serde(default = "default_badge_radius")]
    pub badge_radius: f32,
    #[serde(default)]
    pub badge_sparkle: bool,
    #[serde(default = "default_hover_bg")]
    pub hover_bg: String,
    #[serde(default = "default_badge_hover_bg")]
    pub badge_hover_bg: String,
    #[serde(default = "default_badge_hover_active_bg")]
    pub badge_hover_active_bg: String,
    #[serde(default)]
    pub top_cap: String,
    #[serde(default)]
    pub top_cap_height: f32,
    #[serde(default)]
    pub corner_left: String,
    #[serde(default)]
    pub corner_right: String,
    #[serde(default = "default_corner_width")]
    pub corner_width: f32,

    #[serde(default = "default_layout")]
    pub layout: String,

    #[serde(default)]
    pub mascot: String,

    #[serde(skip)]
    pub mascot_file: Option<PathBuf>,
    #[serde(skip)]
    pub top_cap_file: Option<PathBuf>,
    #[serde(skip)]
    pub corner_left_file: Option<PathBuf>,
    #[serde(skip)]
    pub corner_right_file: Option<PathBuf>,
}

fn default_width() -> f32 { 246.0 }
fn default_height() -> f32 { 48.0 }
fn default_layout() -> String { "card".into() }
fn default_bg() -> String { "#EAF6E8".into() }
fn default_border() -> String { "#B5DCB0".into() }
fn default_radius() -> f32 { 11.0 }
fn default_font_size() -> f32 { 15.0 }
fn default_upload_color() -> String { "#2E8540".into() }
fn default_download_color() -> String { "#3B78B5".into() }
fn default_cpu_color() -> String { "#263524".into() }
fn default_memory_color() -> String { "#263524".into() }
fn default_gpu_color() -> String { "#2E6F5E".into() }
fn default_disk_color() -> String { "#9C3D63".into() }
fn default_label_color() -> String { "#647A61".into() }
fn default_card_top() -> String { "#F3FBF1".into() }
fn default_card_mid() -> String { "#E7F5E4".into() }
fn default_card_bottom() -> String { "#DFF1DC".into() }
fn default_inner_border() -> String { "#B8FFFFFF".into() }
fn default_divider() -> String { "#C9E4C4".into() }
fn default_text_color() -> String { "#263524".into() }
fn default_muted_color() -> String { "#7C9179".into() }
fn default_uplink_color() -> String { "#2E8540".into() }
fn default_downlink_color() -> String { "#3B78B5".into() }
fn default_flash_top() -> String { "#FEF6DF".into() }
fn default_flash_bottom() -> String { "#FBE7B5".into() }
fn default_flash_border() -> String { "#E0A33A".into() }
fn default_divider_flash() -> String { "#66E0A33A".into() }
fn default_badge_bg() -> String { "#18D97706".into() }
fn default_badge_fg() -> String { "#A85D0A".into() }
fn default_badge_idle_fg() -> String { "#6C8269".into() }
fn default_badge_active_bg() -> String { "#C96A0A".into() }
fn default_badge_active_border() -> String { "#B45309".into() }
fn default_badge_active_fg() -> String { "#FFFFFF".into() }
fn default_badge_active_dot() -> String { "#FEF08A".into() }
fn default_outer_halo_color() -> String { "#F7FBFF".into() }
fn default_edge_pad() -> f32 { 6.0 }
fn default_badge_radius() -> f32 { 7.0 }
fn default_hover_bg() -> String { "#8CFFFFFF".into() }
fn default_badge_hover_bg() -> String { "#88FFFFFF".into() }
fn default_badge_hover_active_bg() -> String { "#33D97706".into() }
fn default_corner_width() -> f32 { 68.0 }

impl Default for SkinConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            description: String::new(),
            width: 246.0,
            height: 48.0,
            background_color: "#EAF6E8".into(),
            border_color: "#B5DCB0".into(),
            border_radius: 11.0,
            font_size: 15.0,
            upload_color: "#2E8540".into(),
            download_color: "#3B78B5".into(),
            cpu_color: "#263524".into(),
            memory_color: "#263524".into(),
            gpu_color: "#2E6F5E".into(),
            disk_color: "#9C3D63".into(),
            label_color: "#647A61".into(),
            card_top: default_card_top(),
            card_mid: default_card_mid(),
            card_bottom: default_card_bottom(),
            inner_border_color: default_inner_border(),
            divider_color: default_divider(),
            text_color: default_text_color(),
            muted_color: default_muted_color(),
            uplink_arrow_color: default_uplink_color(),
            downlink_arrow_color: default_downlink_color(),
            flash_top: default_flash_top(),
            flash_bottom: default_flash_bottom(),
            flash_border: default_flash_border(),
            divider_flash_color: default_divider_flash(),
            badge_bg: default_badge_bg(),
            badge_fg: default_badge_fg(),
            badge_idle_fg: default_badge_idle_fg(),
            badge_active_bg: default_badge_active_bg(),
            badge_active_border: default_badge_active_border(),
            badge_active_fg: default_badge_active_fg(),
            badge_active_dot: default_badge_active_dot(),
            outer_border_color: String::new(),
            outer_border_width: 0.0,
            outer_halo_color: default_outer_halo_color(),
            edge_pad: default_edge_pad(),
            badge_radius: default_badge_radius(),
            badge_sparkle: false,
            hover_bg: default_hover_bg(),
            badge_hover_bg: default_badge_hover_bg(),
            badge_hover_active_bg: default_badge_hover_active_bg(),
            top_cap: String::new(),
            top_cap_height: 0.0,
            corner_left: String::new(),
            corner_right: String::new(),
            corner_width: default_corner_width(),
            layout: "card".into(),
            mascot: String::new(),
            mascot_file: None,
            top_cap_file: None,
            corner_left_file: None,
            corner_right_file: None,
        }
    }
}

fn skin_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    roots.push(PathBuf::from("skins"));
    if let Ok(me) = std::env::current_exe() {
        let mut dir = me.parent().map(|p| p.to_path_buf());
        // 从 exe 所在目录逐级向上找，双击启动（cwd 在 targetelease）时也能找到仓库里的皮肤
        for _ in 0..5 {
            let Some(d) = dir else { break };
            roots.push(d.join("skins"));
            roots.push(d.join("crates").join("ui").join("skins"));
            dir = d.parent().map(|p| p.to_path_buf());
        }
    }
    roots.push(std::path::Path::new("crates").join("ui").join("skins"));
    roots
}

fn find_skin_dir(name: &str) -> Option<PathBuf> {
    skin_roots()
        .into_iter()
        .map(|root| root.join(name))
        .find(|p| p.exists())
}

fn find_skin_path(name: &str) -> Option<PathBuf> {
    find_skin_dir(name).map(|d| d.join("skin.toml"))
}

impl SkinConfig {
    pub fn load(name: &str) -> Self {
        if let Some(path) = find_skin_path(name) {
            if let Ok(content) = std::fs::read_to_string(&path) {
                let mut skin: SkinConfig = toml::from_str(&content).unwrap_or_default();
                skin.id = name.to_string();
                if let Some(dir) = find_skin_dir(name) {
                    let resolve_asset = |rel: &str| -> Option<PathBuf> {
                        if rel.is_empty() {
                            return None;
                        }
                        let p = dir.join(rel);
                        p.is_file().then_some(p)
                    };
                    skin.mascot_file = resolve_asset(&skin.mascot);
                    skin.top_cap_file = resolve_asset(&skin.top_cap);
                    skin.corner_left_file = resolve_asset(&skin.corner_left);
                    skin.corner_right_file = resolve_asset(&skin.corner_right);
                }
                return skin;
            }
        }
        let mut skin = Self::default();
        skin.id = name.to_string();
        skin
    }

    // 设置页列出磁盘上真实存在的皮肤目录，添加新皮肤后无需再改代码
    pub fn catalog() -> Vec<SkinConfig> {
        let mut names: Vec<String> = Vec::new();
        for root in skin_roots() {
            let Ok(entries) = std::fs::read_dir(&root) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.join("skin.toml").is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !names.iter().any(|n| n == name) {
                    names.push(name.to_string());
                }
            }
        }
        names.sort();
        // 一个皮肤目录都找不到时，至少把内置默认主题列出来，设置页不会空着
        if names.is_empty() {
            return vec![Self::default()];
        }
        names.iter().map(|n| Self::load(n)).collect()
    }
}

// 用户在设置页选定的主题单独保存在小 json 里，不重写 config.toml（避免丢掉注释与手工配置）
const PREF_FILE: &str = "ui_preferences.json";

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Preferences {
    #[serde(default)]
    skin: String,
    #[serde(default = "default_show_event_badge")]
    show_event_badge: bool,
}

fn default_show_event_badge() -> bool {
    true
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            skin: String::new(),
            show_event_badge: true,
        }
    }
}

fn pref_path() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(PREF_FILE)
}

fn read_preferences() -> Preferences {
    std::fs::read_to_string(pref_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn write_preferences(prefs: &Preferences) -> bool {
    let Ok(json) = serde_json::to_string_pretty(prefs) else {
        return false;
    };
    let path = pref_path();
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, json).is_err() {
        return false;
    }
    std::fs::rename(&tmp, &path).is_ok()
}

pub fn saved_skin() -> Option<String> {
    let prefs = read_preferences();
    find_skin_dir(&prefs.skin)?;
    (!prefs.skin.is_empty()).then_some(prefs.skin)
}

pub fn save_skin(name: &str) -> bool {
    let mut prefs = read_preferences();
    prefs.skin = name.to_string();
    write_preferences(&prefs)
}

// C27: 今日卡顿数字入口的显示/隐藏随主题偏好一起持久化，旧偏好文件缺少该字段时默认显示
pub fn saved_show_event_badge() -> bool {
    read_preferences().show_event_badge
}

pub fn save_show_event_badge(show: bool) -> bool {
    let mut prefs = read_preferences();
    prefs.show_event_badge = show;
    write_preferences(&prefs)
}

pub fn load_skin_image(path: &std::path::Path) -> Option<slint::Image> {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("svg"))
    {
        let data = std::fs::read(path).ok()?;
        slint::Image::load_from_svg_data(&data).ok()
    } else {
        slint::Image::load_from_path(path).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // C27: 旧偏好文件缺少显示开关时默认显示卡顿数字，显式关闭后可正确读回
    #[test]
    fn c27_preferences_default_to_showing_event_badge() {
        let legacy: Preferences = serde_json::from_str(r#"{"skin":"sakura"}"#).unwrap();
        assert!(legacy.show_event_badge);
        let hidden: Preferences =
            serde_json::from_str(r#"{"skin":"sakura","show_event_badge":false}"#).unwrap();
        assert!(!hidden.show_event_badge);
    }
}
