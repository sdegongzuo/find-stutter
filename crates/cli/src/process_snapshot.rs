use find_stutter_core::{Collector, Sample};
use serde_json::{json, Value};
use std::time::Duration;


const CPU_BASELINE_WAIT: Duration = Duration::from_millis(250);


pub fn snapshot_json(limit: usize) -> anyhow::Result<Value> {
    let mut collector = Collector::new();


    std::thread::sleep(CPU_BASELINE_WAIT);
    let sample: Sample = collector.collect();
    Ok(sample_to_json(&sample, limit))
}


pub fn sample_to_json(s: &Sample, limit: usize) -> Value {
    let mut procs: Vec<find_stutter_core::ProcessBrief> = s.top_processes.clone();


    procs.truncate(limit);
    let top: Vec<Value> = procs
        .iter()
        .map(|p| {
            json!({
                "pid": p.pid,
                "name": p.name,
                "cpu_usage": p.cpu_usage_percent,
                "mem_used_mb": p.mem_used_mb,
                "exe_path": p.exe_path,
                "handle_count": p.handle_count,
                "gdi_objects": p.gdi_objects,
                "user_objects": p.user_objects,
                "io_read_bps": p.io_read_bps,
                "io_write_bps": p.io_write_bps,
            })
        })
        .collect();
    json!({
        "timestamp": s.timestamp.to_rfc3339(),
        "summary": {
            "cpu_usage": s.cpu_usage_percent,
            "cpu_freq_mhz": s.cpu_freq_mhz,
            "mem_usage_percent": s.mem_usage_percent,
            "mem_available_mb": s.mem_available_mb,
            "disk_read_bps": s.disk_read_bps,
            "disk_write_bps": s.disk_write_bps,
            "net_sent_bps": s.net_sent_bps,
            "net_recv_bps": s.net_recv_bps,
            "gpu_usage": s.gpu_usage_percent,
            "cpu_temp": s.cpu_temp_celsius,
            "process_count": s.process_count,
            "thread_count": s.thread_count,
        },
        "top_processes": top,
    })
}
