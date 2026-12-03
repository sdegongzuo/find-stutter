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

fn default_width() -> f32 { 314.0 }
fn default_height() -> f32 { 70.0 }
fn default_layout() -> String { "card".into() }
fn default_bg() -> String { "#FFFFFF".into() }
fn default_border() -> String { "#C0C0C8".into() }
fn default_radius() -> f32 { 8.0 }
fn default_font_size() -> f32 { 13.0 }
fn default_upload_color() -> String { "#2E7D32".into() }
fn default_download_color() -> String { "#1565C0".into() }
fn default_cpu_color() -> String { "#37474F".into() }
fn default_memory_color() -> String { "#6A1B9A".into() }
fn default_gpu_color() -> String { "#00695C".into() }
fn default_disk_color() -> String { "#AD1457".into() }
fn default_label_color() -> String { "#546E7A".into() }

impl Default for SkinConfig {
    fn default() -> Self {
        Self {
            width: 314.0,
            height: 70.0,
            background_color: "#FFFFFF".into(),
            border_color: "#C0C0C8".into(),
            border_radius: 8.0,
            font_size: 13.0,
            upload_color: "#2E7D32".into(),
            download_color: "#1565C0".into(),
            cpu_color: "#37474F".into(),
            memory_color: "#6A1B9A".into(),
            gpu_color: "#00695C".into(),
            disk_color: "#AD1457".into(),
            label_color: "#546E7A".into(),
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
