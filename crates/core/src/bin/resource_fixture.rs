//! Controlled process used by the resource-tracking acceptance test.
//! It creates a small number of handles or a few megabytes, then releases them.

use std::env;
use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Threading::CreateEventW;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    match mode {
        "handles" => handles(&args),
        "memory" => memory(&args),
        "staged" => staged(&args),
        "children" => children(&args),
        "same-name" => same_name(&args),
        "siblings" => siblings(&args),
        "hold" => thread::sleep(Duration::from_millis(flag(&args, "--ms", 1000))),
        _ => {
            eprintln!("usage: resource-fixture handles|memory|staged|children|same-name|siblings|hold");
            std::process::exit(2);
        }
    }
}

fn flag(args: &[String], name: &str, default: u64) -> u64 {
    args.windows(2)
        .find(|pair| pair[0] == name)
        .and_then(|pair| pair[1].parse().ok())
        .unwrap_or(default)
}

fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|arg| arg == name)
}

fn alloc_handles(count: usize) -> Vec<HANDLE> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if let Ok(handle) = unsafe { CreateEventW(None, true, false, None) } {
            out.push(handle);
        }
    }
    out
}

fn free_handles(handles: Vec<HANDLE>) {
    for handle in handles {
        unsafe {
            let _ = CloseHandle(handle);
        }
    }
}

fn handles(args: &[String]) {
    let count = flag(args, "--count", 200) as usize;
    let hold = flag(args, "--hold-ms", 1000);
    let owned = alloc_handles(count);
    println!("pid={} handles={}", std::process::id(), owned.len());
    let _ = io::stdout().flush();
    thread::sleep(Duration::from_millis(hold));
    if has(args, "--release") {
        free_handles(owned);
        thread::sleep(Duration::from_millis(flag(args, "--after-ms", 400)));
    }
}

fn memory(args: &[String]) {
    let mb = flag(args, "--mb", 32) as usize;
    let hold = flag(args, "--hold-ms", 1000);
    let mut buf = vec![0u8; mb.saturating_mul(1024 * 1024)];
    for byte in buf.iter_mut().step_by(4096) {
        *byte = 1;
    }
    println!("pid={} bytes={}", std::process::id(), buf.len());
    let _ = io::stdout().flush();
    thread::sleep(Duration::from_millis(hold));
    if has(args, "--release") {
        drop(buf);
        thread::sleep(Duration::from_millis(flag(args, "--after-ms", 400)));
    }
}

fn staged(args: &[String]) {
    let step = flag(args, "--step", 80) as usize;
    let steps = flag(args, "--steps", 3) as usize;
    let interval = flag(args, "--interval-ms", 800);
    let mut owned = Vec::new();
    for _ in 0..steps {
        owned.extend(alloc_handles(step));
        println!("pid={} handles={}", std::process::id(), owned.len());
        let _ = io::stdout().flush();
        thread::sleep(Duration::from_millis(interval));
    }
    if has(args, "--release") {
        free_handles(owned);
        thread::sleep(Duration::from_millis(flag(args, "--after-ms", 400)));
    }
}

fn children(args: &[String]) {
    let count = flag(args, "--count", 2) as usize;
    let handles = flag(args, "--handles", 60);
    let hold = flag(args, "--hold-ms", 1500);
    let exe = env::current_exe().expect("current exe");
    let mut kids = Vec::new();
    for _ in 0..count {
        let child = Command::new(&exe)
            .args(["handles", "--count", &handles.to_string(), "--hold-ms", &hold.to_string(), "--release"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");
        kids.push(child);
    }
    let ids: Vec<String> = kids.iter().map(|child| child.id().to_string()).collect();
    println!("parent={} children={}", std::process::id(), ids.join(","));
    let _ = io::stdout().flush();
    if has(args, "--parent-exit-first") {
        std::process::exit(0);
    }
    for child in &mut kids {
        let _ = child.wait();
    }
    let own = alloc_handles(40);
    thread::sleep(Duration::from_millis(hold));
    free_handles(own);
}

fn same_name(args: &[String]) {
    let hold = flag(args, "--hold-ms", 1500);
    let count = flag(args, "--count", 150);
    let exe = env::current_exe().expect("current exe");
    let mut kids = Vec::new();
    for _ in 0..2 {
        let child = Command::new(&exe)
            .args(["handles", "--count", &count.to_string(), "--hold-ms", &hold.to_string(), "--release"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn twin");
        kids.push(child);
    }
    let ids: Vec<String> = kids.iter().map(|child| child.id().to_string()).collect();
    println!("twins={}", ids.join(","));
    let _ = io::stdout().flush();
    for child in &mut kids {
        let _ = child.wait();
    }
}

// C2: 模拟一个拥有大量同级进程的应用自己短暂暴涨后退出。
fn siblings(args: &[String]) {
    let count = flag(args, "--count", 100) as usize;
    let hold = flag(args, "--hold-ms", 2500);
    let handles = flag(args, "--handles", 400) as usize;
    let spike_ms = flag(args, "--spike-ms", 900);
    let exe = env::current_exe().expect("current exe");
    let mut kids = Vec::new();
    for _ in 0..count {
        let child = Command::new(&exe)
            .args(["hold", "--ms", &hold.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sibling");
        kids.push(child);
    }
    println!("parent={} children={}", std::process::id(), count);
    let _ = io::stdout().flush();
    let owned = alloc_handles(handles);
    thread::sleep(Duration::from_millis(spike_ms));
    free_handles(owned);
}
