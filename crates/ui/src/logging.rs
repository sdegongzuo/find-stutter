use std::io::Write;
use std::path::PathBuf;


pub const LOG_FILE: &str = "gui.log";


static LOG_PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();


fn config_dir() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    let dir = me.parent()?;
    dir.ancestors()
        .find(|anc| anc.join("config.toml").exists())
        .map(|anc| anc.to_path_buf())
}


fn log_candidates() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(dir) = config_dir() {
        push(dir.join(LOG_FILE));
    }
    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            push(dir.join(LOG_FILE));
        }
    }
    push(PathBuf::from(LOG_FILE));
    out
}


fn open_first_writable() -> (Option<std::fs::File>, PathBuf) {
    let cands = log_candidates();
    for p in &cands {
        if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            return (Some(f), p.clone());
        }
    }
    (None, cands.into_iter().next().unwrap_or_else(|| PathBuf::from(LOG_FILE)))
}


struct FileSink {
    file: Option<std::fs::File>,
}

impl FileSink {
    fn from_file(file: Option<std::fs::File>) -> Self {
        Self { file }
    }
}

impl Write for FileSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Some(f) = self.file.as_mut() {
            let _ = f.write_all(buf);
            let _ = f.flush();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(f) = self.file.as_mut() {
            let _ = f.flush();
        }
        Ok(())
    }
}


pub fn init() {
    let mut builder =
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"));
    if cfg!(debug_assertions) {

        builder.write_style(env_logger::WriteStyle::Auto);
    } else {
        let (file, path) = open_first_writable();
        let _ = LOG_PATH.set(path);
        builder.target(env_logger::Target::Pipe(Box::new(FileSink::from_file(
            file,
        ))));
    }
    let _ = builder

        .format(|buf, record| {
            writeln!(
                buf,
                "[{} PID={} {} {}] {}",
                buf.timestamp(),
                std::process::id(),
                record.level(),
                record.target(),
                record.args()
            )
        })
        .try_init();
}


pub fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "未知位置".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "非字符串 panic 负载".to_string()
        };
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");

        let bt = std::backtrace::Backtrace::force_capture();
        let text = format!(
            "[{ts}] PANIC 位置={loc}\n[{ts}] PANIC 信息={payload}\n[{ts}] 线程={:?}\n{bt}\n",
            std::thread::current().name()
        );

        let path = LOG_PATH
            .get()
            .cloned()
            .or_else(|| log_candidates().into_iter().next())
            .unwrap_or_else(|| PathBuf::from(LOG_FILE));
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = f.write_all(text.as_bytes());
            let _ = f.flush();
        }
        let _ = std::io::stderr().write_all(text.as_bytes());
        prev(info);
    }));
}
