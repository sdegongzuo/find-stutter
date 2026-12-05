use std::path::PathBuf;

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct SkinConfig {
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

    #[serde(default = "default_layout")]
    pub layout: String,

    #[serde(default)]
    pub mascot: String,

    #[serde(skip)]
    pub mascot_file: Option<PathBuf>,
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

impl Default for SkinConfig {
    fn default() -> Self {
        Self {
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
            layout: "card".into(),
            mascot: String::new(),
            mascot_file: None,
        }
    }
}


fn find_skin_dir(name: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();

    candidates.push(std::path::Path::new("skins").join(name));

    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            candidates.push(dir.join("skins").join(name));
        }
    }


    candidates.push(std::path::Path::new("crates").join("ui").join("skins").join(name));

    candidates.into_iter().find(|p| p.exists())
}

fn find_skin_path(name: &str) -> Option<PathBuf> {
    find_skin_dir(name).map(|d| d.join("skin.toml"))
}

impl SkinConfig {


    pub fn load(name: &str) -> Self {
        if let Some(path) = find_skin_path(name) {
            if let Ok(content) = std::fs::read_to_string(&path) {
                let mut skin: SkinConfig = toml::from_str(&content).unwrap_or_default();
                if !skin.mascot.is_empty() {
                    if let Some(dir) = find_skin_dir(name) {
                        let p = dir.join(&skin.mascot);
                        if p.is_file() {
                            skin.mascot_file = Some(p);
                        }
                    }
                }
                return skin;
            }
        }
        Self::default()
    }
}
