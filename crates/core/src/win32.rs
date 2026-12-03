use crate::types::{ProcessModule, WindowsEventRecord};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows::Win32::System::EventLog::{
    CloseEventLog, OpenEventLogW, ReadEventLogW, EVENTLOG_SEQUENTIAL_READ, EVENTLOGRECORD,
    READ_EVENT_LOG_READ_FLAGS,
};


const EVENTLOG_BACKWARDS_READ: READ_EVENT_LOG_READ_FLAGS = READ_EVENT_LOG_READ_FLAGS(4);


const EVENT_READ_BUF: usize = 64 * 1024;

const MAX_RECORDS: usize = 5000;


fn for_each_module(pid: u32, mut f: impl FnMut(&MODULEENTRY32W)) -> Option<()> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) }.ok()?;
    let mut me: MODULEENTRY32W = MODULEENTRY32W::default();
    me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
    let mut first = unsafe { Module32FirstW(snapshot, &mut me).is_ok() };
    while first {
        f(&me);
        me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        first = unsafe { Module32NextW(snapshot, &mut me).is_ok() };
    }
    unsafe {
        let _ = CloseHandle(snapshot);
    }
    Some(())
}


pub fn snapshot_process_modules(pid: u32, process_name: &str) -> Vec<ProcessModule> {
    let mut out = Vec::new();
    for_each_module(pid, |me| {
        let path = decode_utf16(&me.szExePath);
        out.push(ProcessModule {
            pid,
            process_name: process_name.to_string(),
            module_path: path,
            module_size: me.modBaseSize as u64,
        });
    });
    out
}


fn decode_utf16(arr: &[u16]) -> String {
    let end = arr.iter().position(|&c| c == 0).unwrap_or(arr.len());
    String::from_utf16_lossy(&arr[..end])
}


pub fn read_windows_events(since_unix_secs: i64, until_unix_secs: i64) -> Vec<WindowsEventRecord> {
    let mut out = Vec::new();
    for channel in ["System", "Application"] {
        let log_name: Vec<u16> = channel.encode_utf16().chain(std::iter::once(0)).collect();
        let Ok(h) = (unsafe { OpenEventLogW(PCWSTR::null(), PCWSTR(log_name.as_ptr())) }) else {
            continue;
        };
        let records = read_channel(h, channel, since_unix_secs, until_unix_secs);
        unsafe {
            let _ = CloseEventLog(h);
        }
        out.extend(records);
    }
    out
}

fn read_channel(
    h: HANDLE,
    channel: &str,
    since_unix_secs: i64,
    until_unix_secs: i64,
) -> Vec<WindowsEventRecord> {
    let mut out = Vec::new();
    let mut buf_size: usize = EVENT_READ_BUF;
    let mut buf: Vec<u8> = Vec::new();
    let mut reads: u32 = 0;
    loop {
        reads += 1;
        if reads > MAX_RECORDS as u32 {
            break;
        }
        buf.resize(buf_size, 0);
        let mut bytes_read: u32 = 0;
        let mut needed: u32 = 0;
        let flags = READ_EVENT_LOG_READ_FLAGS(EVENTLOG_SEQUENTIAL_READ.0 | EVENTLOG_BACKWARDS_READ.0);
        let r = unsafe {
            ReadEventLogW(
                h,
                flags,
                0,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len() as u32,
                &mut bytes_read,
                &mut needed,
            )
        };
        match r {
            Ok(()) => {
                if bytes_read == 0 {
                    break;
                }
                let n = bytes_read as usize;
                let mut off = 0usize;
                let header_size = std::mem::size_of::<EVENTLOGRECORD>();
                while off + header_size <= n {
                    let rec: EVENTLOGRECORD = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(off) as *const EVENTLOGRECORD)
                    };
                    let length = rec.Length as usize;
                    if length == 0 || off + length > n {
                        break;
                    }
                    let ts = rec.TimeGenerated as i64;
                    if ts < since_unix_secs {

                        return out;
                    }
                    if ts <= until_unix_secs {
                        if let Some(ev) = parse_record(&buf[off..off + length], channel, ts, rec) {
                            out.push(ev);
                        }
                    }
                    off += length;
                }

                if n == buf_size {
                    continue;
                }
                break;
            }
            Err(e) => {

                let code = (e.code().0 as u32) & 0xFFFF;
                if code == ERROR_INSUFFICIENT_BUFFER.0 {
                    buf_size = (buf_size * 2).min(4 * 1024 * 1024);
                    continue;
                }

                break;
            }
        }
    }
    out
}


fn parse_record(buf: &[u8], channel: &str, ts: i64, rec: EVENTLOGRECORD) -> Option<WindowsEventRecord> {
    let header_size = std::mem::size_of::<EVENTLOGRECORD>();
    if buf.len() < header_size {
        return None;
    }

    let source = read_utf16_z(buf, header_size);
    if source.is_empty() {
        return None;
    }

    let id = rec.EventID & 0xFFFF;
    let level = match rec.EventType.0 {
        1 => "Error",
        2 => "Warning",
        4 => "Information",
        _ => "Other",
    };

    let mut message = String::new();
    let so = rec.StringOffset as usize;
    if so >= header_size && so < buf.len() {
        let mut p = so;
        for _ in 0..rec.NumStrings {
            if p >= buf.len() {
                break;
            }
            match read_utf16_z_at(buf, p) {
                Some((s, next)) => {
                    if !s.is_empty() {
                        if !message.is_empty() {
                            message.push(' ');
                        }
                        message.push_str(&s);
                    }
                    p = next;
                }
                None => break,
            }
        }
    }
    if message.chars().count() > 512 {
        message = message.chars().take(512).collect();
    }
    Some(WindowsEventRecord {
        channel: channel.to_string(),
        provider: source,
        win_event_id: id,
        level: level.to_string(),
        message,
        ts: format_ts(ts),
    })
}


fn read_utf16_z_at(buf: &[u8], start: usize) -> Option<(String, usize)> {
    let mut end = start;
    while end + 1 < buf.len() {
        let u = u16::from_le_bytes([buf[end], buf[end + 1]]);
        if u == 0 {
            let s = String::from_utf16_lossy(&buf[start..end]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<u16>>());
            return Some((s, end + 2));
        }
        end += 2;
    }
    None
}


fn read_utf16_z(buf: &[u8], start: usize) -> String {
    if start >= buf.len() {
        return String::new();
    }
    read_utf16_z_at(buf, start).map(|(s, _)| s).unwrap_or_default()
}


fn format_ts(unix_secs: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(unix_secs, 0)
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| unix_secs.to_string())
}


pub fn snapshot_module_addrs(pid: u32) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for_each_module(pid, |me| {
        let path = decode_utf16(&me.szExePath);
        out.push((path, me.modBaseAddr as u64, me.modBaseSize as u64));
    });
    out
}
