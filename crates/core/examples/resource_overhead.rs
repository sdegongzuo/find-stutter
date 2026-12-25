//! Compare one process-table sample per second with and without the resource tracker.
//! Prints one JSON object. Does not touch the installed database.

use std::thread;
use std::time::{Duration, Instant};

use find_stutter_core::collector::Collector;
use find_stutter_core::resource_track::{IngestInput, ResourceTracker};
use find_stutter_core::types::ResourceTrackConfig;
use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount, GetProcessTimes};

fn main() {
    let secs = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(20);
    let before = phase(secs, false);
    let after = phase(secs, true);
    println!(
        "{}",
        serde_json::json!({
            "host": "windows",
            "seconds_each": secs,
            "before": before,
            "after": after,
        })
    );
}

fn phase(secs: u64, track: bool) -> serde_json::Value {
    let mut collector = Collector::new();
    let mut tracker = ResourceTracker::new(ResourceTrackConfig::default());
    let start_cpu = cpu_100ns();
    let start_mem = mem();
    let started = Instant::now();
    let mut durations = Vec::new();
    let mut alerts = 0usize;
    while started.elapsed() < Duration::from_secs(secs) {
        let tick = Instant::now();
        let sample = if track {
            collector.collect_tracking(false, false)
        } else {
            collector.collect_with_process_refresh(false, false)
        };
        if track {
            tracker.ingest(IngestInput {
                ts_ms: sample.timestamp.timestamp_millis(),
                processes_ok: collector.processes_ok(),
                rows: collector.process_rows(),
                cpu: collector.process_cpu(),
                cpu_known: collector.process_cpu_known(),
                sys_handles: collector.sys_handles(),
                sys_avail_bytes: collector.sys_avail_bytes(),
                sys_commit_bytes: collector.sys_commit_bytes(),
                process_count: collector.sampled_process_count(),
            });
            alerts += tracker.take_snapshots().len();
        }
        durations.push(tick.elapsed().as_micros() as u64);
        let rest = Duration::from_millis(1000).saturating_sub(tick.elapsed());
        thread::sleep(rest);
    }
    let end_mem = mem();
    let cpu_ms = (cpu_100ns().saturating_sub(start_cpu)) / 10_000;
    serde_json::json!({
        "samples": durations.len(),
        "sample_us": stats(&durations),
        "cpu_ms": cpu_ms,
        "working_set_bytes": end_mem.0,
        "private_bytes": end_mem.1,
        "handles": end_mem.2,
        "working_set_delta_bytes": end_mem.0 as i64 - start_mem.0 as i64,
        "private_delta_bytes": end_mem.1 as i64 - start_mem.1 as i64,
        "handle_delta": end_mem.2 as i64 - start_mem.2 as i64,
        "alerts": alerts,
        "tracked": track,
    })
}

fn stats(values: &[u64]) -> serde_json::Value {
    if values.is_empty() {
        return serde_json::json!({"avg": 0, "p95": 0, "max": 0});
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let avg = values.iter().sum::<u64>() / values.len() as u64;
    let p95 = sorted[((values.len() - 1) as f64 * 0.95) as usize];
    serde_json::json!({"avg": avg, "p95": p95, "max": sorted[sorted.len() - 1]})
}

fn cpu_100ns() -> u64 {
    let mut created = FILETIME::default();
    let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        let _ = GetProcessTimes(GetCurrentProcess(), &mut created, &mut exited, &mut kernel, &mut user);
    }
    filetime(kernel) + filetime(user)
}

fn filetime(value: FILETIME) -> u64 {
    ((value.dwHighDateTime as u64) << 32) | value.dwLowDateTime as u64
}

fn mem() -> (usize, usize, u32) {
    let mut info = PROCESS_MEMORY_COUNTERS_EX { cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32, ..Default::default() };
    unsafe {
        let _ = GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut info as *mut _ as *mut _,
            info.cb,
        );
    }
    let mut handles = 0u32;
    unsafe {
        let _ = GetProcessHandleCount(GetCurrentProcess(), &mut handles);
    }
    (info.WorkingSetSize, info.PrivateUsage, handles)
}
