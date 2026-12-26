use crate::desktop_probe::DesktopProbeController;
use crate::skin;
use find_stutter_core::power::WaitOutcome;
use find_stutter_core::service_data::{DataRequest, send_data_request};
use find_stutter_core::win32::{sample_usage_context, usage_context_should_record};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// 清除使用记录与采集线程共用：清除时提升代际并在同一把锁内与 AppendUsage 串行，避免旧缓存回写。
static USAGE_IO_LOCK: Mutex<()> = Mutex::new(());
static USAGE_CLEAR_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn begin_clear_epoch() -> u64 {
    USAGE_CLEAR_EPOCH.fetch_add(1, Ordering::SeqCst) + 1
}

pub fn lock_usage_io() -> std::sync::MutexGuard<'static, ()> {
    USAGE_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// 落盘前复核：采集仍开启且期间没有发生清除操作，旧缓存才允许发送
fn usage_still_current(recording: bool, observed_epoch: u64, latest_epoch: u64) -> bool {
    recording && observed_epoch == latest_epoch
}

pub fn start(db_path: String, controller: Arc<DesktopProbeController>) {
    let spawned = std::thread::Builder::new()
        .name("usage-context".into())
        .spawn(move || collect_loop(&db_path, controller));
    if let Err(err) = spawned {
        log::warn!("使用场景采集线程没有启动: {err}");
    }
}

fn collect_loop(db_path: &str, controller: Arc<DesktopProbeController>) {
    let db_path = Path::new(db_path);
    let mut prev_visible = HashSet::new();
    let mut last = None;
    let mut last_record = Instant::now() - Duration::from_secs(120);
    let mut last_flush = Instant::now();
    let mut pending: Vec<find_stutter_core::win32::UsageContextSnapshot> = Vec::new();
    let mut reported = false;
    let mut last_probe_prefs: Option<find_stutter_core::power::ProbePrefs> = None;
    let mut last_privacy_sync: Option<(u32, bool, bool, bool)> = None;
    let mut clear_epoch = USAGE_CLEAR_EPOCH.load(Ordering::Acquire);
    loop {
        let prefs = skin::saved_privacy_prefs();
        let probe_prefs = skin::saved_stutter_probe_prefs();
        // C32: 探针偏好变化时同步给服务端持久化到受保护数据目录
        if last_probe_prefs != Some(probe_prefs) {
            let req = DataRequest::SetProbePrefs {
                enabled: probe_prefs.enabled,
                ac_only: probe_prefs.ac_only,
            };
            if send_data_request(db_path, &req, 150).is_some_and(|r| r.ok) {
                last_probe_prefs = Some(probe_prefs);
            }
        }

        let recording = prefs.usage_context_enabled
            && prefs.usage_context_consent
            && !prefs.privacy_mode;
        let epoch_now = USAGE_CLEAR_EPOCH.load(Ordering::Acquire);
        if epoch_now != clear_epoch {
            pending.clear();
            clear_epoch = epoch_now;
            last_flush = Instant::now();
        }
        if recording {
            let include_titles = prefs.record_window_titles && !prefs.privacy_mode;
            let snap = sample_usage_context(&prev_visible, include_titles);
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
        } else {
            prev_visible.clear();
            last = None;
            // 关闭采集或隐私模式：立刻丢弃尚未落盘的内存缓存，避免关闭后继续写入
            pending.clear();
            last_flush = Instant::now();
        }

        // 界面只读数据库：使用记录经服务端受校验管道批量落盘
        if !pending.is_empty() && (pending.len() >= 32 || last_flush.elapsed() >= Duration::from_secs(60)) {
            let _guard = lock_usage_io();
            let latest_prefs = skin::saved_privacy_prefs();
            let latest_recording = latest_prefs.usage_context_enabled
                && latest_prefs.usage_context_consent
                && !latest_prefs.privacy_mode;
            let latest_epoch = USAGE_CLEAR_EPOCH.load(Ordering::Acquire);
            if !usage_still_current(latest_recording, clear_epoch, latest_epoch) {
                pending.clear();
                clear_epoch = latest_epoch;
                last_flush = Instant::now();
            } else {
                let req = DataRequest::AppendUsage {
                    events: pending.clone(),
                    retention_days: latest_prefs.usage_retention_days,
                };
                match send_data_request(db_path, &req, 300) {
                    Some(resp) if resp.ok => {
                        pending.clear();
                        last_flush = Instant::now();
                        reported = false;
                    }
                    _ => {
                        if pending.len() > 128 {
                            let drop_n = pending.len() - 128;
                            pending.drain(0..drop_n);
                        }
                        if !reported {
                            log::warn!("使用场景落盘失败：后台服务未就绪或不可用");
                            reported = true;
                        }
                    }
                }
            }
        }

        // 保留期限变化时通知服务端清理过期记录
        let key = (
            prefs.usage_retention_days,
            prefs.usage_context_enabled,
            prefs.privacy_mode,
            prefs.usage_context_consent,
        );
        if last_privacy_sync != Some(key) {
            let req = DataRequest::PurgeUsage {
                retention_days: prefs.usage_retention_days,
            };
            if send_data_request(db_path, &req, 150).is_some_and(|r| r.ok) {
                last_privacy_sync = Some(key);
            }
        }

        let gate = controller.power_gate();
        // C31, C33: 现代待机或纯净暂停模式期间阻塞挂起，零定时唤醒
        match gate.wait_or_block(Duration::from_secs(2), || {
            gate.in_standby() || controller.is_clean_paused()
        }) {
            WaitOutcome::Stopped => {
                if !pending.is_empty() {
                    let _guard = lock_usage_io();
                    let latest_prefs = skin::saved_privacy_prefs();
                    let latest_recording = latest_prefs.usage_context_enabled
                        && latest_prefs.usage_context_consent
                        && !latest_prefs.privacy_mode;
                    let latest_epoch = USAGE_CLEAR_EPOCH.load(Ordering::Acquire);
                    if usage_still_current(latest_recording, clear_epoch, latest_epoch) {
                        let req = DataRequest::AppendUsage {
                            events: pending.clone(),
                            retention_days: latest_prefs.usage_retention_days,
                        };
                        let _ = send_data_request(db_path, &req, 300);
                    }
                }
                break;
            }
            WaitOutcome::ResumedFromBlock | WaitOutcome::Elapsed => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_epoch_or_privacy_off_discards_pending_usage() {
        let before = USAGE_CLEAR_EPOCH.load(Ordering::Acquire);
        let next = begin_clear_epoch();
        assert!(next > before);
        assert_eq!(USAGE_CLEAR_EPOCH.load(Ordering::Acquire), next);
        assert!(usage_still_current(true, next, next));
        assert!(!usage_still_current(false, next, next));
        assert!(!usage_still_current(true, next, next + 1));
    }
}
