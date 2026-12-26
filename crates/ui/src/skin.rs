use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded_skins.rs"));
}

// C28: 皮肤装饰素材支持磁盘文件（开发热重载/外部覆盖）与内嵌字节（单 exe 开箱即用）两种来源
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkinAsset {
    File(PathBuf),
    Embedded {
        name: &'static str,
        bytes: &'static [u8],
    },
}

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
    pub mascot_file: Option<SkinAsset>,
    #[serde(skip)]
    pub top_cap_file: Option<SkinAsset>,
    #[serde(skip)]
    pub corner_left_file: Option<SkinAsset>,
    #[serde(skip)]
    pub corner_right_file: Option<SkinAsset>,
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
        // 从 exe 所在目录逐级向上找，双击启动（cwd 在 target\release）时也能找到仓库里的皮肤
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

fn find_skin_dir_in(name: &str, roots: &[PathBuf]) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    roots
        .iter()
        .map(|root| root.join(name))
        .find(|p| p.join("skin.toml").is_file())
}

fn find_embedded_skin(name: &str) -> Option<&'static embedded::EmbeddedSkin> {
    embedded::EMBEDDED_SKINS.iter().find(|s| s.id == name)
}

fn resolve_embedded_asset(skin: &'static embedded::EmbeddedSkin, rel: &str) -> Option<SkinAsset> {
    if rel.is_empty() {
        return None;
    }
    let norm = rel.replace('\\', "/");
    let norm = norm.strip_prefix("./").unwrap_or(&norm);
    skin.assets
        .iter()
        .find(|a| a.rel_path.eq_ignore_ascii_case(norm))
        .map(|a| SkinAsset::Embedded {
            name: a.rel_path,
            bytes: a.bytes,
        })
}

fn skin_exists_in(name: &str, roots: &[PathBuf]) -> bool {
    !name.is_empty() && (find_skin_dir_in(name, roots).is_some() || find_embedded_skin(name).is_some())
}

impl SkinConfig {
    pub fn load(name: &str) -> Self {
        Self::load_from_roots(name, &skin_roots())
    }

    // C28: 磁盘同名皮肤优先（保留热重载与用户自定义能力），缺失时无缝回退到内嵌皮肤与内嵌素材
    pub(crate) fn load_from_roots(name: &str, roots: &[PathBuf]) -> Self {
        if let Some(dir) = find_skin_dir_in(name, roots) {
            let toml_path = dir.join("skin.toml");
            if let Ok(content) = std::fs::read_to_string(&toml_path) {
                let mut skin: SkinConfig = toml::from_str(&content).unwrap_or_default();
                skin.id = name.to_string();
                let embedded_fallback = find_embedded_skin(name);
                let resolve_asset = |rel: &str| -> Option<SkinAsset> {
                    if rel.is_empty() {
                        return None;
                    }
                    let p = dir.join(rel);
                    if p.is_file() {
                        return Some(SkinAsset::File(p));
                    }
                    embedded_fallback.and_then(|emb| resolve_embedded_asset(emb, rel))
                };
                skin.mascot_file = resolve_asset(&skin.mascot);
                skin.top_cap_file = resolve_asset(&skin.top_cap);
                skin.corner_left_file = resolve_asset(&skin.corner_left);
                skin.corner_right_file = resolve_asset(&skin.corner_right);
                return skin;
            }
        }
        if let Some(emb) = find_embedded_skin(name) {
            let mut skin: SkinConfig = toml::from_str(emb.toml).unwrap_or_default();
            skin.id = emb.id.to_string();
            skin.mascot_file = resolve_embedded_asset(emb, &skin.mascot);
            skin.top_cap_file = resolve_embedded_asset(emb, &skin.top_cap);
            skin.corner_left_file = resolve_embedded_asset(emb, &skin.corner_left);
            skin.corner_right_file = resolve_embedded_asset(emb, &skin.corner_right);
            return skin;
        }
        Self { id: name.to_string(), ..Default::default() }
    }

    // C28: 合并磁盘皮肤与内嵌皮肤并去重排序，无外部 skins/ 目录时仍列出全部内置皮肤
    pub fn catalog() -> Vec<SkinConfig> {
        Self::catalog_from_roots(&skin_roots())
    }

    pub(crate) fn catalog_from_roots(roots: &[PathBuf]) -> Vec<SkinConfig> {
        let mut names: BTreeSet<String> = BTreeSet::new();
        for emb in embedded::EMBEDDED_SKINS {
            names.insert(emb.id.to_string());
        }
        for root in roots {
            let Ok(entries) = std::fs::read_dir(root) else {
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
                names.insert(name.to_string());
            }
        }
        if names.is_empty() {
            return vec![Self::default()];
        }
        names
            .iter()
            .map(|n| Self::load_from_roots(n, roots))
            .collect()
    }
}

// C34: 悬浮窗五种可选布局模式（标准、零妥协紧致、极致微缩、两列极窄、顶栏单行）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayLayoutMode {
    #[default]
    Standard,
    Compact,
    Micro,
    TwoCol,
    SingleRow,
}

impl OverlayLayoutMode {
    pub const ALL: [Self; 5] = [
        Self::Standard,
        Self::Compact,
        Self::Micro,
        Self::TwoCol,
        Self::SingleRow,
    ];

    pub const fn as_index(self) -> i32 {
        match self {
            Self::Standard => 0,
            Self::Compact => 1,
            Self::Micro => 2,
            Self::TwoCol => 3,
            Self::SingleRow => 4,
        }
    }

    pub const fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::Compact,
            2 => Self::Micro,
            3 => Self::TwoCol,
            4 => Self::SingleRow,
            _ => Self::Standard,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Standard => "标准",
            Self::Compact => "紧致",
            Self::Micro => "微缩",
            Self::TwoCol => "两列",
            Self::SingleRow => "单行",
        }
    }
}

// C36: 贴边自动隐藏的收起样式（仅露细触发边 / 半露精简数值）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoHideStyle {
    #[default]
    ThinEdge,
    PeekMetrics,
}

impl AutoHideStyle {
    pub const fn as_index(self) -> i32 {
        match self {
            Self::ThinEdge => 0,
            Self::PeekMetrics => 1,
        }
    }

    pub const fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::PeekMetrics,
            _ => Self::ThinEdge,
        }
    }
}

// C36: 半露精简数值的排布形态（细长条：贴边单行横条/窄宽竖条；紧凑块：原窗宽/高内多行或多列）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoHidePeekLayout {
    #[default]
    SlimStrip,
    CompactBlock,
}

impl AutoHidePeekLayout {
    pub const fn as_index(self) -> i32 {
        match self {
            Self::SlimStrip => 0,
            Self::CompactBlock => 1,
        }
    }

    pub const fn from_index(idx: i32) -> Self {
        match idx {
            1 => Self::CompactBlock,
            _ => Self::SlimStrip,
        }
    }
}

// C35, C36: 贴边自动隐藏的用户偏好（总开关、收起样式、半露排布形态、半露展示项、异常自动探头提醒）
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AutoHidePrefs {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub style: AutoHideStyle,
    #[serde(default)]
    pub peek_layout: AutoHidePeekLayout,
    #[serde(default = "default_true")]
    pub peek_show_cpu: bool,
    #[serde(default = "default_true")]
    pub peek_show_mem: bool,
    #[serde(default)]
    pub peek_show_net: bool,
    #[serde(default)]
    pub peek_show_traffic: bool,
    #[serde(default = "default_true")]
    pub peek_on_alert: bool,
}

impl Default for AutoHidePrefs {
    fn default() -> Self {
        Self {
            enabled: false,
            style: AutoHideStyle::ThinEdge,
            peek_layout: AutoHidePeekLayout::SlimStrip,
            peek_show_cpu: true,
            peek_show_mem: true,
            peek_show_net: false,
            peek_show_traffic: false,
            peek_on_alert: true,
        }
    }
}

impl AutoHidePrefs {
    // C36: 半露数值至少保留一项，防止全部取消后露出空白条
    pub const fn normalized(mut self) -> Self {
        if !self.peek_show_cpu
            && !self.peek_show_mem
            && !self.peek_show_net
            && !self.peek_show_traffic
        {
            self.peek_show_cpu = true;
            self.peek_show_mem = true;
        }
        self
    }

    pub const fn peek_has_cpu_or_mem(self) -> bool {
        self.peek_show_cpu || self.peek_show_mem
    }

    pub const fn peek_group_count(self) -> usize {
        (self.peek_has_cpu_or_mem() as usize)
            + (self.peek_show_traffic as usize)
            + (self.peek_show_net as usize)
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
    // C32: 卡顿高频探针总开关与「仅插电启用」开关，默认均开启并持久化
    #[serde(default = "default_true")]
    stutter_probe_enabled: bool,
    #[serde(default = "default_true")]
    stutter_probe_ac_only: bool,
    // 隐私开关：默认不记录完整窗口标题、默认不采集使用场景
    #[serde(default)]
    record_window_titles: bool,
    #[serde(default)]
    usage_context_enabled: bool,
    #[serde(default)]
    usage_context_consent: bool,
    #[serde(default)]
    privacy_mode: bool,
    #[serde(default = "default_usage_retention_days")]
    usage_retention_days: u32,
    #[serde(default = "default_true")]
    export_redact: bool,
    // C34: 悬浮窗布局模式持久化
    #[serde(default)]
    overlay_layout: OverlayLayoutMode,
    // C35, C36: 贴边自动隐藏偏好持久化
    #[serde(default)]
    autohide: AutoHidePrefs,
}

fn default_show_event_badge() -> bool {
    false
}

fn default_true() -> bool {
    true
}

fn default_usage_retention_days() -> u32 {
    30
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            skin: String::new(),
            show_event_badge: false,
            stutter_probe_enabled: true,
            stutter_probe_ac_only: true,
            record_window_titles: false,
            usage_context_enabled: false,
            usage_context_consent: false,
            privacy_mode: false,
            usage_retention_days: 30,
            export_redact: true,
            overlay_layout: OverlayLayoutMode::Standard,
            autohide: AutoHidePrefs::default(),
        }
    }
}

fn pref_path() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(PREF_FILE)
}

fn read_preferences_from(path: &Path) -> Preferences {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn read_preferences() -> Preferences {
    read_preferences_from(&pref_path())
}

fn write_preferences(prefs: &Preferences) -> bool {
    let Ok(json) = serde_json::to_string_pretty(prefs) else {
        return false;
    };
    let path = pref_path();
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, json).is_err() {
        let _ = std::fs::remove_file(&tmp);
        return false;
    }
    std::fs::rename(&tmp, &path).inspect_err(|_|{let _=std::fs::remove_file(&tmp);}).is_ok()
}

// C28: 已保存主题需同时识别磁盘皮肤与内嵌皮肤，无外部 skins/ 目录时不丢失用户选择
pub fn saved_skin() -> Option<String> {
    saved_skin_in(&pref_path(), &skin_roots())
}

fn saved_skin_in(pref_file: &Path, roots: &[PathBuf]) -> Option<String> {
    let prefs = read_preferences_from(pref_file);
    if !skin_exists_in(&prefs.skin, roots) {
        return None;
    }
    Some(prefs.skin)
}

pub fn save_skin(name: &str) -> bool {
    let mut prefs = read_preferences();
    prefs.skin = name.to_string();
    write_preferences(&prefs)
}

// C27: 今日卡顿数字入口默认隐藏，显示/隐藏开关随主题偏好一起持久化
pub fn saved_show_event_badge() -> bool {
    read_preferences().show_event_badge
}

pub fn save_show_event_badge(show: bool) -> bool {
    let mut prefs = read_preferences();
    prefs.show_event_badge = show;
    write_preferences(&prefs)
}

// C32: 读取和持久化卡顿高频探针的总开关与「仅插电启用」设置
pub fn saved_stutter_probe_prefs() -> find_stutter_core::power::ProbePrefs {
    let prefs = read_preferences();
    find_stutter_core::power::ProbePrefs {
        enabled: prefs.stutter_probe_enabled,
        ac_only: prefs.stutter_probe_ac_only,
    }
}

pub fn save_stutter_probe_prefs(probe: find_stutter_core::power::ProbePrefs) -> bool {
    let mut prefs = read_preferences();
    prefs.stutter_probe_enabled = probe.enabled;
    prefs.stutter_probe_ac_only = probe.ac_only;
    write_preferences(&prefs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrivacyPrefs {
    pub record_window_titles: bool,
    pub usage_context_enabled: bool,
    pub usage_context_consent: bool,
    pub privacy_mode: bool,
    pub usage_retention_days: u32,
    pub export_redact: bool,
}

impl Default for PrivacyPrefs {
    fn default() -> Self {
        Self {
            record_window_titles: false,
            usage_context_enabled: false,
            usage_context_consent: false,
            privacy_mode: false,
            usage_retention_days: 30,
            export_redact: true,
        }
    }
}

pub fn saved_privacy_prefs() -> PrivacyPrefs {
    let prefs = read_preferences();
    PrivacyPrefs {
        record_window_titles: prefs.record_window_titles,
        usage_context_enabled: prefs.usage_context_enabled,
        usage_context_consent: prefs.usage_context_consent,
        privacy_mode: prefs.privacy_mode,
        usage_retention_days: prefs.usage_retention_days.clamp(1, 3650),
        export_redact: prefs.export_redact,
    }
}

pub fn save_privacy_prefs(privacy: PrivacyPrefs) -> bool {
    let mut prefs = read_preferences();
    prefs.record_window_titles = privacy.record_window_titles;
    prefs.usage_context_enabled = privacy.usage_context_enabled;
    prefs.usage_context_consent = privacy.usage_context_consent;
    prefs.privacy_mode = privacy.privacy_mode;
    prefs.usage_retention_days = privacy.usage_retention_days.clamp(1, 3650);
    prefs.export_redact = privacy.export_redact;
    write_preferences(&prefs)
}

// C34: 读取和持久化悬浮窗布局模式
pub fn saved_overlay_layout() -> OverlayLayoutMode {
    read_preferences().overlay_layout
}

pub fn save_overlay_layout(mode: OverlayLayoutMode) -> bool {
    let mut prefs = read_preferences();
    prefs.overlay_layout = mode;
    write_preferences(&prefs)
}

// C35, C36: 读取和持久化贴边自动隐藏偏好
pub fn saved_autohide_prefs() -> AutoHidePrefs {
    read_preferences().autohide.normalized()
}

pub fn save_autohide_prefs(autohide: AutoHidePrefs) -> bool {
    let mut prefs = read_preferences();
    prefs.autohide = autohide.normalized();
    write_preferences(&prefs)
}

// C28: 同时支持磁盘路径与内嵌字节加载 SVG 和位图装饰素材
pub fn load_skin_image(asset: &SkinAsset) -> Option<slint::Image> {
    match asset {
        SkinAsset::File(path) => {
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
        SkinAsset::Embedded { name, bytes } => {
            let ext = Path::new(name)
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase());
            if ext.as_deref() == Some("svg") {
                slint::Image::load_from_svg_data(bytes).ok()
            } else {
                slint::Image::load_from_data(bytes, ext.as_deref()).ok()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "find_stutter_skin_c28_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // C27: 偏好文件缺少显示开关时默认隐藏卡顿数字，显式开启后可正确读回
    #[test]
    fn c27_preferences_default_to_hiding_event_badge() {
        let legacy: Preferences = serde_json::from_str(r#"{"skin":"sakura"}"#).unwrap();
        assert!(!legacy.show_event_badge);
        let shown: Preferences =
            serde_json::from_str(r#"{"skin":"sakura","show_event_badge":true}"#).unwrap();
        assert!(shown.show_event_badge);
    }

    // C32: 偏好文件缺省时探针默认「开启 + 仅插电启用」，关闭后可持久化读回
    #[test]
    fn c32_preferences_default_and_roundtrip_probe_settings() {
        let legacy: Preferences = serde_json::from_str(r#"{"skin":"frost"}"#).unwrap();
        assert!(legacy.stutter_probe_enabled);
        assert!(legacy.stutter_probe_ac_only);

        let custom: Preferences = serde_json::from_str(
            r#"{"skin":"frost","stutter_probe_enabled":false,"stutter_probe_ac_only":false}"#,
        )
        .unwrap();
        assert!(!custom.stutter_probe_enabled);
        assert!(!custom.stutter_probe_ac_only);
    }

    // C34, C35, C36: 偏好文件缺省时布局默认为标准、贴边隐藏默认关闭；全部选项可序列化持久化回读
    #[test]
    fn c34_c35_c36_preferences_default_and_roundtrip_layout_and_autohide() {
        let legacy: Preferences = serde_json::from_str(r#"{"skin":"frost"}"#).unwrap();
        assert_eq!(legacy.overlay_layout, OverlayLayoutMode::Standard);
        assert!(!legacy.autohide.enabled);
        assert_eq!(legacy.autohide.style, AutoHideStyle::ThinEdge);
        assert_eq!(legacy.autohide.peek_layout, AutoHidePeekLayout::SlimStrip);
        assert!(legacy.autohide.peek_show_cpu);
        assert!(legacy.autohide.peek_show_mem);
        assert!(!legacy.autohide.peek_show_net);
        assert!(!legacy.autohide.peek_show_traffic);
        assert!(legacy.autohide.peek_on_alert);

        // C36: 全部展示项为 false 时归一化回默认 CPU+内存，保证不出现空条
        let empty = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::PeekMetrics,
            peek_layout: AutoHidePeekLayout::CompactBlock,
            peek_show_cpu: false,
            peek_show_mem: false,
            peek_show_net: false,
            peek_show_traffic: false,
            peek_on_alert: true,
        }
        .normalized();
        assert!(empty.peek_show_cpu && empty.peek_show_mem);

        for mode in OverlayLayoutMode::ALL {
            assert_eq!(OverlayLayoutMode::from_index(mode.as_index()), mode);
            let prefs = Preferences {
                overlay_layout: mode,
                autohide: AutoHidePrefs {
                    enabled: true,
                    style: AutoHideStyle::PeekMetrics,
                    peek_layout: AutoHidePeekLayout::CompactBlock,
                    peek_show_cpu: false,
                    peek_show_mem: true,
                    peek_show_net: true,
                    peek_show_traffic: true,
                    peek_on_alert: false,
                },
                ..Default::default()
            };
            let json = serde_json::to_string(&prefs).unwrap();
            let decoded: Preferences = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded.overlay_layout, mode);
            assert!(decoded.autohide.enabled);
            assert_eq!(decoded.autohide.style, AutoHideStyle::PeekMetrics);
            assert_eq!(decoded.autohide.peek_layout, AutoHidePeekLayout::CompactBlock);
            assert!(!decoded.autohide.peek_show_cpu);
            assert!(decoded.autohide.peek_show_mem);
            assert!(decoded.autohide.peek_show_net);
            assert!(decoded.autohide.peek_show_traffic);
            assert!(!decoded.autohide.peek_on_alert);
        }
    }

    // C28: 无任何磁盘 skins/ 目录时仍列出全部 12 套内嵌皮肤，装饰素材均可加载为非空图像，且 saved_skin 能识别内嵌皮肤
    #[test]
    fn c28_embedded_skins_complete_and_renderable_without_disk_dir() {
        let empty_roots: Vec<PathBuf> = Vec::new();
        let catalog = SkinConfig::catalog_from_roots(&empty_roots);
        assert_eq!(catalog.len(), 12, "内嵌皮肤清单应包含全部 12 套");

        let ids: Vec<&str> = catalog.iter().map(|s| s.id.as_str()).collect();
        for expected in [
            "aurora",
            "bubble",
            "cyberpunk",
            "emerald",
            "frost",
            "ginkgo",
            "magma",
            "ocean",
            "prism",
            "sakura",
            "sunset",
            "vermilion",
        ] {
            assert!(ids.contains(&expected), "缺少内嵌皮肤: {expected}");
        }

        for id in ["frost", "sakura", "vermilion"] {
            let skin = SkinConfig::load_from_roots(id, &empty_roots);
            assert_eq!(skin.id, id);
            assert!(!skin.name.is_empty(), "{id} name 不应为空");
            for (label, asset) in [
                ("top_cap", skin.top_cap_file.as_ref()),
                ("corner_left", skin.corner_left_file.as_ref()),
                ("corner_right", skin.corner_right_file.as_ref()),
            ] {
                let asset = asset.unwrap_or_else(|| panic!("{id} 缺少内嵌素材 {label}"));
                assert!(
                    matches!(asset, SkinAsset::Embedded { .. }),
                    "{id} {label} 应来自内嵌素材"
                );
                let img = load_skin_image(asset)
                    .unwrap_or_else(|| panic!("{id} {label} 解码为 slint::Image 失败"));
                let sz = img.size();
                assert!(sz.width > 0 && sz.height > 0, "{id} {label} 图像尺寸为空: {sz:?}");
            }
            // 设置页预览卡片同样能从内嵌素材渲染出顶沿与四角装饰
            let opt = crate::settings::theme_option_from_skin(&skin);
            assert!(opt.top_cap_visible, "{id} 设置页预览缺少 top_cap");
            assert!(opt.corner_visible, "{id} 设置页预览缺少 corner");
            assert!(opt.top_cap_image.size().width > 0);
            assert!(opt.corner_left_image.size().width > 0);
            assert!(opt.corner_right_image.size().width > 0);
        }

        // 内嵌位图（PNG）同样可经 load_skin_image 直接解码为非空图像
        const TINY_PNG: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0xF0, 0x1F, 0x00, 0x05, 0x00, 0x01, 0xFF, 0x89, 0x99,
            0x3D, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        let png_img = load_skin_image(&SkinAsset::Embedded {
            name: "mascot.png",
            bytes: TINY_PNG,
        })
        .expect("内嵌 PNG 解码失败");
        assert_eq!(png_img.size().width, 1);
        assert_eq!(png_img.size().height, 1);

        // saved_skin 在无磁盘皮肤目录时必须仍能识别已选内嵌皮肤，忽略不存在的 id
        let tmp = temp_test_dir("saved");
        let pref = tmp.join(PREF_FILE);
        std::fs::write(&pref, r#"{"skin":"frost","show_event_badge":true}"#).unwrap();
        assert_eq!(
            saved_skin_in(&pref, &empty_roots).as_deref(),
            Some("frost")
        );
        std::fs::write(&pref, r#"{"skin":"no_such_theme"}"#).unwrap();
        assert_eq!(saved_skin_in(&pref, &empty_roots), None);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // C28: 磁盘存在同名皮肤时优先加载磁盘覆盖版本，新增磁盘皮肤一并合入清单
    #[test]
    fn c28_disk_skin_overrides_embedded_and_merges_into_catalog() {
        let tmp = temp_test_dir("override");
        let override_dir = tmp.join("sakura");
        std::fs::create_dir_all(&override_dir).unwrap();
        std::fs::write(
            override_dir.join("skin.toml"),
            "name = \"磁盘自定义樱花\"\ndescription = \"覆盖测试\"\ntop_cap = \"custom_cap.svg\"\n",
        )
        .unwrap();
        std::fs::write(
            override_dir.join("custom_cap.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"12\" height=\"6\"><rect width=\"12\" height=\"6\" fill=\"#ff0088\"/></svg>",
        )
        .unwrap();

        let custom_dir = tmp.join("zzz_custom");
        std::fs::create_dir_all(&custom_dir).unwrap();
        std::fs::write(custom_dir.join("skin.toml"), "name = \"自定义新皮肤\"\n").unwrap();

        let roots = vec![tmp.clone()];
        let sakura = SkinConfig::load_from_roots("sakura", &roots);
        assert_eq!(sakura.name, "磁盘自定义樱花");
        assert!(matches!(sakura.top_cap_file, Some(SkinAsset::File(_))));
        let img = load_skin_image(sakura.top_cap_file.as_ref().unwrap()).unwrap();
        assert!(img.size().width > 0 && img.size().height > 0);

        let catalog = SkinConfig::catalog_from_roots(&roots);
        assert_eq!(catalog.len(), 13, "12 套内嵌 + 1 套磁盘新增皮肤应去重后共 13 套");
        assert!(catalog.iter().any(|s| s.id == "sakura" && s.name == "磁盘自定义樱花"));
        assert!(catalog.iter().any(|s| s.id == "zzz_custom" && s.name == "自定义新皮肤"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
