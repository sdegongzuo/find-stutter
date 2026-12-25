use crate::desktop_probe::DesktopProbeController;
use find_stutter_core::power::WaitOutcome;
use find_stutter_core::resource_store::{self, insert_usage_context};
use find_stutter_core::win32::{sample_usage_context, usage_context_should_record};
use rusqlite::Connection;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub fn start(db_path: String, controller: Arc<DesktopProbeController>) {
    let spawned = std::thread::Builder::new()
        .name("usage-context".into())
        .spawn(move || collect_loop(&db_path, controller));
    if let Err(err) = spawned {
        log::warn!("使用场景采集线程没有启动: {err}");
    }
}

fn collect_loop(db_path: &str, controller: Arc<DesktopProbeController>) {
    let Ok(conn) = Connection::open(db_path) else {
        log::warn!("使用场景采集打不开数据库");
        return;
    };
    let _ = conn.busy_timeout(Duration::from_millis(800));
    let _ = conn.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=0;",
    );
    if let Err(err) = resource_store::ensure_schema(&conn) {
        log::warn!("使用场景采集建表失败: {err}");
        return;
    }
    let mut prev_visible = HashSet::new();
    let mut last = None;
    let mut last_record = Instant::now() - Duration::from_secs(120);
    let mut last_flush = Instant::now();
    let mut pending: Vec<find_stutter_core::win32::UsageContextSnapshot> = Vec::new();
    let mut reported = false;
    loop {
        let snap = sample_usage_context(&prev_visible);
        let next_visible: HashSet<u32> = snap.visible.iter().map(|row| row.pid).collect();
        let elapsed = last_record.elapsed().as_millis() as u64;
        if usage_context_should_record(last.as_ref(), &snap, elapsed) {
            prev_visible = next_visible;
            last = Some(snap.clone());
            last_record = Instant::now();
            pending.push(snap);
        } else {
            prev_visible = next_visible;
        }
        // C2: 切窗事件在内存中攒批，每 60 秒或满 32 条统一单事务落盘，避免每次切窗触发整页 WAL 写入。
        if !pending.is_empty() && (pending.len() >= 32 || last_flush.elapsed() >= Duration::from_secs(60)) {
            let wrote = (|| -> anyhow::Result<()> {
                let tx = conn.unchecked_transaction()?;
                for item in &pending {
                    insert_usage_context(&tx, item)?;
                }
                tx.commit()?;
                Ok(())
            })();
            match wrote {
                Ok(()) => {
                    pending.clear();
                    last_flush = Instant::now();
                    reported = false;
                }
                Err(err) => {
                    if pending.len() > 128 {
                        let drop_n = pending.len() - 128;
                        pending.drain(0..drop_n);
                    }
                    if !reported {
                        log::warn!("使用场景落盘失败: {err}");
                        reported = true;
                    }
                }
            }
        }
        let gate = controller.power_gate();
        // C31, C33: 现代待机或纯净暂停模式期间阻塞挂起，零定时唤醒
        match gate.wait_or_block(Duration::from_secs(2), || {
            gate.in_standby() || controller.is_clean_paused()
        }) {
            WaitOutcome::Stopped => break,
            WaitOutcome::ResumedFromBlock | WaitOutcome::Elapsed => {}
        }
    }
}
