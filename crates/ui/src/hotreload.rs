use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, SystemTime};

use notify::{Config as NotifyConfig, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotReloadEvent {

    ConfigChanged(PathBuf),

    SkinChanged { skin_name: String, path: PathBuf },
}


pub fn classify_change(
    event: &Event,
    config_path: &Path,
    skins_dir: &Path,
) -> Vec<HotReloadEvent> {
    if !matches!(
        event.kind,
        EventKind::Modify(_) | EventKind::Create(_) | EventKind::Any
    ) {
        return vec![];
    }

    let mut out = vec![];
    for p in &event.paths {

        if paths_equal(p, config_path) {
            out.push(HotReloadEvent::ConfigChanged(p.clone()));
            continue;
        }


        if let Some(rel) = p.strip_prefix(skins_dir).ok() {

            let parts: Vec<_> = rel.components().collect();
            if parts.len() == 2 {
                let dir_name = parts[0].as_os_str().to_string_lossy().to_string();
                let file_name = parts[1].as_os_str().to_string_lossy().to_string();
                if file_name == "skin.toml" {
                    out.push(HotReloadEvent::SkinChanged {
                        skin_name: dir_name,
                        path: p.clone(),
                    });
                    continue;
                }
            }
        }


    }
    out
}


fn paths_equal(a: &Path, b: &Path) -> bool {
    if cfg!(windows) {
        a.to_string_lossy().to_ascii_lowercase() == b.to_string_lossy().to_ascii_lowercase()
    } else {
        a == b
    }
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


pub const DEBOUNCE: Duration = Duration::from_millis(150);


pub struct ConfigWatcher {
    _watcher: RecommendedWatcher,
    rx: Receiver<HotReloadEvent>,

    last_emit: parking_lot::Mutex<Option<SystemTime>>,

    last_kind: parking_lot::Mutex<Option<HotReloadEvent>>,
}

impl ConfigWatcher {


    pub fn new<P1: AsRef<Path>, P2: AsRef<Path>>(
        config_path: P1,
        skins_dir: P2,
    ) -> notify::Result<Self> {

        let config_path = absolute_or_join(config_path.as_ref());
        let skins_dir = absolute_or_join(&resolve_skins_dir(skins_dir.as_ref()));
        let (tx, rx) = channel();
        let watch_config = config_path.clone();
        let watch_skins = skins_dir.clone();


        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                if let Ok(event) = res {
                    for ev in classify_change(&event, &watch_config, &watch_skins) {

                        let _ = tx.send(ev);
                    }
                }
            },
            NotifyConfig::default().with_poll_interval(Duration::from_secs(2)),
        )?;


        if let Some(parent) = config_path.parent() {
            if parent.exists() {
                watcher.watch(parent, RecursiveMode::NonRecursive)?;
                log::info!(
                    "ConfigWatcher: 监听目录 {}（config={}）",
                    parent.display(),
                    config_path.display()
                );
            } else {
                log::warn!(
                    "ConfigWatcher: config parent dir {:?} does not exist",
                    parent
                );
            }
        }


        if skins_dir.exists() {
            watcher.watch(&skins_dir, RecursiveMode::Recursive)?;
            log::info!("ConfigWatcher: 监听皮肤目录 {}", skins_dir.display());
        } else {
            log::warn!(
                "ConfigWatcher: skins dir {:?} does not exist (will not watch)",
                skins_dir
            );
        }

        Ok(Self {
            _watcher: watcher,
            rx,
            last_emit: parking_lot::Mutex::new(None),
            last_kind: parking_lot::Mutex::new(None),
        })
    }


    pub fn disabled() -> Self {
        let (_tx, rx) = channel();
        Self {
            _watcher: RecommendedWatcher::new(|_| {}, NotifyConfig::default()).unwrap(),
            rx,
            last_emit: parking_lot::Mutex::new(None),
            last_kind: parking_lot::Mutex::new(None),
        }
    }


    pub fn try_recv(&self) -> Option<HotReloadEvent> {

        let mut latest = None;
        while let Ok(ev) = self.rx.try_recv() {
            latest = Some(ev);
        }
        let ev = latest?;

        let now = SystemTime::now();
        let mut last_emit = self.last_emit.lock();
        let mut last_kind = self.last_kind.lock();


        if let (Some(prev_t), Some(prev_k)) = (*last_emit, last_kind.as_ref()) {
            if prev_k == &ev {
                if now
                    .duration_since(prev_t)
                    .map(|d| d < DEBOUNCE)
                    .unwrap_or(true)
                {
                    return None;
                }
            }
        }

        *last_emit = Some(now);
        *last_kind = Some(ev.clone());
        Some(ev)
    }


    pub fn clear_debounce(&self) {
        *self.last_emit.lock() = None;
        *self.last_kind.lock() = None;
    }


}
