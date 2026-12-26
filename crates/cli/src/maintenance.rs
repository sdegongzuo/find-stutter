use anyhow::Context;
use find_stutter_core::{Config, Logger};
use rusqlite::OpenFlags;


struct DbStats {
    file_mb: f64,
    page_count: i64,
    freelist_pages: i64,
    minute_rows: i64,
}

fn collect_stats(db_path: &str) -> anyhow::Result<DbStats> {
    let conn = rusqlite::Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(3))?;
    let page_count: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
    let freelist_pages: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
    let minute_rows: i64 = conn.query_row(
        "SELECT COUNT(*) FROM samples WHERE length(timestamp) = 19",
        [],
        |r| r.get(0),
    )?;
    let file_mb = std::fs::metadata(db_path)
        .map(|m| m.len() as f64 / (1024.0 * 1024.0))
        .unwrap_or(0.0);
    Ok(DbStats { file_mb, page_count, freelist_pages, minute_rows })
}

fn json(v: serde_json::Value) {
    println!("{}", serde_json::to_string(&v).unwrap_or_default());
}

fn mb(pages: i64, page_size: i64) -> f64 {
    (pages.max(0) * page_size) as f64 / (1024.0 * 1024.0)
}


pub fn run(skip_vacuum: bool) -> anyhow::Result<()> {
    // 受保护数据库只允许 SYSTEM/管理员写入：普通权限的查询/导出保持只读，维护需显式以管理员运行
    anyhow::ensure!(
        find_stutter_core::security::process_is_elevated(std::process::id()),
        "维护命令需要管理员权限（受保护的数据库只允许后台服务和管理员写入），请以管理员身份运行"
    );
    let config = Config::load_or_default("config.toml");
    let hot_days = config.storage.hot_retention_days as i64;
    let db_path = config.storage.db_path.clone();


    let svc = crate::service_status::status_json();
    let svc_running = svc["scm"]["state"].as_str() == Some("running");

    let before = collect_stats(&db_path)
        .with_context(|| format!("打开数据库失败: {}", db_path))?;
    json(serde_json::json!({
        "phase": "start",
        "db": db_path,
        "file_mb": before.file_mb,
        "minute_rows_before": before.minute_rows,
        "service_running": svc_running,
        "hint": if svc_running { "服务运行中：降采样可与写库并发；VACUUM 需独占，失败请以管理员执行 find-stutter service-stop 后重跑" } else { "" },
    }));

    let logger = Logger::new(&config.storage)?;
    let inserted = if hot_days > 0 {
        let n = logger.downsample_cold_samples_all(hot_days)?;
        json(serde_json::json!({"phase": "downsample", "hot_days": hot_days, "inserted_minute_rows": n}));
        n
    } else {
        json(serde_json::json!({"phase": "downsample", "status": "skipped", "reason": "hot_retention_days=0"}));
        0
    };
    if config.resource_track.enabled {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let compacted = find_stutter_core::resource_store::compact_cold_minutes(logger.conn(), now_ms, 1000)?;
        let _ = logger.cleanup_resource(&config.resource_track);
        json(serde_json::json!({"phase": "compact_cold_minutes", "compacted_hours": compacted}));
    }

    let mid = collect_stats(&db_path)?;
    let page_size: i64 = 4096;
    let free_ratio = mid.freelist_pages as f64 / mid.page_count.max(1) as f64;
    let auto_vac: i64 = logger.conn().query_row("PRAGMA auto_vacuum", [], |r| r.get(0)).unwrap_or(0);

    if skip_vacuum {
        json(serde_json::json!({"phase": "vacuum", "status": "skipped", "reason": "--skip-vacuum"}));
    } else if auto_vac != 2 && !svc_running {
        json(serde_json::json!({"phase": "vacuum", "status": "started", "reason": "enable_incremental_auto_vacuum", "reclaimable_mb": mb(mid.freelist_pages, page_size)}));
        let _ = logger.conn().execute_batch("PRAGMA auto_vacuum = INCREMENTAL;");
        match logger.vacuum() {
            Ok(()) => json(serde_json::json!({"phase": "vacuum", "status": "ok", "auto_vacuum": "INCREMENTAL"})),
            Err(e) => json(serde_json::json!({"phase": "vacuum", "status": "failed", "error": e.to_string()})),
        }
    } else if mid.freelist_pages == 0 || free_ratio < 0.05 {
        json(serde_json::json!({"phase": "vacuum", "status": "skipped", "reason": "空闲页不足 5%，无可回收空间", "free_ratio": free_ratio}));
    } else {
        json(serde_json::json!({"phase": "vacuum", "status": "started", "reclaimable_mb": mb(mid.freelist_pages, page_size), "free_ratio": free_ratio}));
        match logger.vacuum() {
            Ok(()) => json(serde_json::json!({"phase": "vacuum", "status": "ok"})),
            Err(e) => {

                json(serde_json::json!({
                    "phase": "vacuum", "status": "failed", "error": e.to_string(),
                    "hint": "服务并发写库导致独占失败：以管理员执行 find-stutter service-stop 后重跑本命令",
                }));
            }
        }
    }

    let after = collect_stats(&db_path)?;
    json(serde_json::json!({
        "phase": "done",
        "file_mb_before": before.file_mb,
        "file_mb_after": after.file_mb,
        "minute_rows_after": after.minute_rows,
        "inserted_minute_rows": inserted,
    }));
    Ok(())
}
