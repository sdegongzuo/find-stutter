use clap::Parser;
use find_stutter_core::Config;
use find_stutter_service::{cli::Cli, cli::Commands, install, service, ServiceStatusInfo};


fn diag_log(msg: &str) {
    use std::io::Write;
    let dir = match std::env::current_exe() {
        Ok(me) => me.parent().map(|p| p.to_path_buf()),
        Err(_) => None,
    };
    let path = match dir {
        Some(d) => d.join("find-stutter-service.diag.log"),
        None => return,
    };
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(
            f,
            "[{}] [{}] {}",
            chrono::Utc::now().to_rfc3339(),
            std::process::id(),
            msg
        );
    }
}

fn main() -> anyhow::Result<()> {
    env_logger::init();
    diag_log(&format!("main() entered, args={:?}", std::env::args().collect::<Vec<_>>()));


    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unknown panic".to_string()
        };
        let loc = if let Some(l) = info.location() {
            format!(" ({})", l)
        } else {
            String::new()
        };
        diag_log(&format!("PANIC: {}{}", msg, loc));
        prev_hook(info);
    }));

    let cli = Cli::parse();
    diag_log(&format!("subcommand: {:?}", cli.command));

    match cli.command {
        None => {


            diag_log("No subcommand: entering SCM service mode");
            service::run_scm()
        }
        Some(Commands::Run) => {
            diag_log("Run: setting up ctrl-c handler");

            let _ = ctrlc::set_handler(|| {
                log::info!("Ctrl-C received, stopping...");
                service::request_stop();
            });
            let config = Config::load(&cli.config).unwrap_or_else(|e| {
                log::warn!("config load failed ({}), using defaults", e);
                diag_log(&format!("Run: config load failed: {}", e));
                Config::default()
            });
            diag_log(&format!(
                "Run: config loaded, db={}, interval={}ms",
                config.storage.db_path, config.sampling.interval_ms
            ));
            let r = service::run_foreground(config);
            diag_log(&format!("Run: foreground returned: {:?}", r));
            r
        }

        Some(Commands::Install) => {
            diag_log("Install: start");
            install::install().map_err(anyhow::Error::from)?;
            println!("Service installed: {}", service::SERVICE_NAME);
            diag_log("Install: success");
            Ok(())
        }

        Some(Commands::Uninstall) => {
            install::uninstall().map_err(anyhow::Error::from)?;
            println!("Service uninstalled: {}", service::SERVICE_NAME);
            Ok(())
        }

        Some(Commands::Start) => {
            install::start().map_err(anyhow::Error::from)?;
            println!("Service start requested");
            Ok(())
        }

        Some(Commands::Stop) => {
            install::stop().map_err(anyhow::Error::from)?;
            println!("Service stop requested");
            Ok(())
        }

        Some(Commands::InstallStart) => {


            install::install().map_err(anyhow::Error::from)?;
            println!("Service installed and started: {}", service::SERVICE_NAME);
            Ok(())
        }

        Some(Commands::Restart) => {

            diag_log("Restart: start");
            install::restart().map_err(anyhow::Error::from)?;
            println!("Service restarted: {}", service::SERVICE_NAME);
            diag_log("Restart: success");
            Ok(())
        }

        Some(Commands::Status) => {
            let s = install::status().map_err(anyhow::Error::from)?;
            println!(
                "{} ({})",
                install::status_to_string(&s),
                service::SERVICE_NAME
            );


            let code = match s {
                ServiceStatusInfo::Running => 0,
                ServiceStatusInfo::NotFound => 2,
                ServiceStatusInfo::Stopped
                | ServiceStatusInfo::StartPending
                | ServiceStatusInfo::StopPending
                | ServiceStatusInfo::ContinuePending
                | ServiceStatusInfo::PausePending
                | ServiceStatusInfo::Paused => 1,
            };

            std::process::exit(code);
        }
    }
}
