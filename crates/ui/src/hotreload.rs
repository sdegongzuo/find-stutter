use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotReloadEvent {
    ConfigChanged(PathBuf),
    SkinChanged { skin_name: String, path: PathBuf },
}

fn resolve_skins_dir(preferred: &Path) -> PathBuf {
    if preferred.exists() {
        return preferred.to_path_buf();
    }
    let workspace = Path::new("crates").join("ui").join("skins");
    if workspace.exists() {
        workspace
    } else {
        preferred.to_path_buf()
    }
}

fn absolute_or_join(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    }
}

fn file_mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn scan_skin_mtimes(skins_dir: &Path) -> HashMap<String, (PathBuf, SystemTime)> {
    let mut out = HashMap::new();
    let Ok(entries) = std::fs::read_dir(skins_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let dir_path = entry.path();
        if !dir_path.is_dir() {
            continue;
        }
        let skin_toml = dir_path.join("skin.toml");
        if let Some(mt) = file_mtime(&skin_toml) {
            let name = entry.file_name().to_string_lossy().into_owned();
            out.insert(name, (skin_toml, mt));
        }
    }
    out
}

struct WatcherState {
    enabled: bool,
    tick: u32,
    config_path: PathBuf,
    skins_dir: PathBuf,
    config_mtime: Option<SystemTime>,
    skin_mtimes: HashMap<String, (PathBuf, SystemTime)>,
}

pub struct ConfigWatcher {
    state: parking_lot::Mutex<WatcherState>,
}

impl ConfigWatcher {
    pub fn new<P1: AsRef<Path>, P2: AsRef<Path>>(
        config_path: P1,
        skins_dir: P2,
    ) -> anyhow::Result<Self> {
        let config_path = absolute_or_join(config_path.as_ref());
        let skins_dir = absolute_or_join(&resolve_skins_dir(skins_dir.as_ref()));
        let config_mtime = file_mtime(&config_path);
        let skin_mtimes = scan_skin_mtimes(&skins_dir);
        Ok(Self {
            state: parking_lot::Mutex::new(WatcherState {
                enabled: true,
                tick: 0,
                config_path,
                skins_dir,
                config_mtime,
                skin_mtimes,
            }),
        })
    }

    pub fn disabled() -> Self {
        Self {
            state: parking_lot::Mutex::new(WatcherState {
                enabled: false,
                tick: 0,
                config_path: PathBuf::new(),
                skins_dir: PathBuf::new(),
                config_mtime: None,
                skin_mtimes: HashMap::new(),
            }),
        }
    }

    pub fn try_recv(&self) -> Option<HotReloadEvent> {
        let mut st = self.state.lock();
        if !st.enabled {
            return None;
        }
        st.tick = st.tick.wrapping_add(1);
        if !st.tick.is_multiple_of(2) {
            return None;
        }
        let cur_cfg = file_mtime(&st.config_path);
        if cur_cfg.is_some() && cur_cfg != st.config_mtime {
            st.config_mtime = cur_cfg;
            return Some(HotReloadEvent::ConfigChanged(st.config_path.clone()));
        }
        let cur_skins = scan_skin_mtimes(&st.skins_dir);
        for (name, (path, mt)) in &cur_skins {
            let changed = st
                .skin_mtimes
                .get(name)
                .map(|(_, old_mt)| old_mt != mt)
                .unwrap_or(true);
            if changed {
                let ev = HotReloadEvent::SkinChanged {
                    skin_name: name.clone(),
                    path: path.clone(),
                };
                st.skin_mtimes = cur_skins;
                return Some(ev);
            }
        }
        None
    }

    pub fn clear_debounce(&self) {}
}
