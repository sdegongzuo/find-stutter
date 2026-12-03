use crate::types::{ProcessBrief, StackSample};
use crate::win32::snapshot_module_addrs;
use log::warn;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, WIN32_ERROR};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CLASSIC_EVENT_ID, CloseTrace, ControlTraceW, EVENT_HEADER_EXT_TYPE_STACK_TRACE32,
    EVENT_HEADER_EXT_TYPE_STACK_TRACE64, EVENT_HEADER_EXTENDED_DATA_ITEM, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_PROFILE,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    ProcessTrace, StartTraceW, TraceSetInformation, TraceStackTracingInfo, WNODE_FLAG_TRACED_GUID,
};


const KERNEL_SESSION: &str = "NT Kernel Logger";

const SYSTEM_TRACE_CONTROL_GUID: GUID = GUID::from_u128(0x9e814aad_3204_11d2_9a82_006008a86939);

const PERF_INFO_GUID: GUID = GUID::from_u128(0xce1dbfb4_137e_4da6_87b0_3f59aa102cbc);

const SAMPLED_PROFILE_OPCODE: u8 = 46;

const STACKWALK_OPCODE: u8 = 32;


const SAMPLE_WINDOW_MS: u64 = 1_200;

const MAX_HOTSPOTS: usize = 20;


#[derive(Debug, Clone, Copy)]
struct RawFrame {
    pid: u32,
    address: u64,
}


static SINK: OnceLock<Arc<Mutex<Vec<RawFrame>>>> = OnceLock::new();


static SAW_EXT_STACK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn sink() -> Arc<Mutex<Vec<RawFrame>>> {
    SINK.get_or_init(|| Arc::new(Mutex::new(Vec::new()))).clone()
}


fn push_frames(frames: Vec<RawFrame>) {
    if frames.is_empty() {
        return;
    }
    if let Ok(mut s) = sink().lock() {
        s.extend(frames);
    }
}


unsafe fn parse_stack_ext(item: &EVENT_HEADER_EXTENDED_DATA_ITEM, pid: u32) -> Vec<RawFrame> {
    unsafe {
        let data_size = item.DataSize as usize;
        if data_size <= 8 || item.DataPtr == 0 {
            return Vec::new();
        }
        let base = (item.DataPtr as *const u8).add(8);
        let mut out = Vec::new();
        match item.ExtType as u32 {
            EVENT_HEADER_EXT_TYPE_STACK_TRACE64 => {
                let count = (data_size - 8) / 8;
                let addrs = base as *const u64;
                out.reserve(count);
                for i in 0..count {
                    let addr = std::ptr::read_unaligned(addrs.add(i));
                    if addr != 0 {
                        out.push(RawFrame { pid, address: addr });
                    }
                }
            }
            EVENT_HEADER_EXT_TYPE_STACK_TRACE32 => {
                let count = (data_size - 8) / 4;
                let addrs = base as *const u32;
                out.reserve(count);
                for i in 0..count {
                    let addr = std::ptr::read_unaligned(addrs.add(i)) as u64;
                    if addr != 0 {
                        out.push(RawFrame { pid, address: addr });
                    }
                }
            }
            _ => {}
        }
        out
    }
}


unsafe fn parse_stack_walk(user_data: *const u8, len: usize) -> Vec<RawFrame> {
    unsafe {
        if user_data.is_null() || len < 16 {
            return Vec::new();
        }
        let pid = std::ptr::read_unaligned(user_data.add(8) as *const u32);
        let count = (len - 16) / 8;
        let addrs = user_data.add(16) as *const u64;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let addr = std::ptr::read_unaligned(addrs.add(i));
            if addr != 0 {
                out.push(RawFrame { pid, address: addr });
            }
        }
        out
    }
}


unsafe extern "system" fn etw_event_callback(record: *mut EVENT_RECORD) {
    unsafe {
        if record.is_null() {
            return;
        }
        let rec = &*record;
        let opcode = rec.EventHeader.EventDescriptor.Opcode;

        if opcode == SAMPLED_PROFILE_OPCODE {
            if rec.ExtendedData.is_null() || rec.ExtendedDataCount == 0 {
                return;
            }
            let pid = rec.EventHeader.ProcessId;
            let items = std::slice::from_raw_parts(rec.ExtendedData, rec.ExtendedDataCount as usize);
            let mut out = Vec::new();
            for item in items {
                out.extend(parse_stack_ext(item, pid));
            }
            if !out.is_empty() {
                SAW_EXT_STACK.store(true, std::sync::atomic::Ordering::Relaxed);
                push_frames(out);
            }
        } else if opcode == STACKWALK_OPCODE {
            if SAW_EXT_STACK.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            push_frames(parse_stack_walk(rec.UserData as *const u8, rec.UserDataLength as usize));
        }
    }
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SampleStats {

    pub raw_frames: usize,

    pub hotspots: usize,

    pub culprits: usize,
}


#[derive(Debug)]
enum StartError {

    Fatal(String),

    Retryable(String),
}

impl StartError {
    fn message(&self) -> &str {
        match self {
            Self::Fatal(m) | Self::Retryable(m) => m,
        }
    }

    fn is_fatal(&self) -> bool {
        matches!(self, Self::Fatal(_))
    }
}


pub struct StackSampler {

    enabled: std::sync::atomic::AtomicBool,


    reason: Mutex<Option<String>>,
}

impl StackSampler {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            enabled: std::sync::atomic::AtomicBool::new(true),
            reason: Mutex::new(None),
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(std::sync::atomic::Ordering::Relaxed)
    }


    pub fn disabled_reason(&self) -> Option<String> {
        self.reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }


    fn note_failure(&self, err: StartError) {
        let mut guard = self.reason.lock().unwrap_or_else(|e| e.into_inner());
        if guard.as_deref() != Some(err.message()) {
            if err.is_fatal() {
                warn!("ETW 调用栈采样不可用（{}），该层静默关闭", err.message());
            } else {
                warn!(
                    "ETW 调用栈采样本次启动失败（{}），下个卡顿事件重试",
                    err.message()
                );
            }
        }
        *guard = Some(err.message().to_string());
        if err.is_fatal() {
            self.enabled.store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }


    pub fn sample(&self, culprits: &[ProcessBrief]) -> Vec<StackSample> {
        self.sample_with_stats(culprits).0
    }


    pub fn sample_with_stats(&self, culprits: &[ProcessBrief]) -> (Vec<StackSample>, SampleStats) {
        let mut stats = SampleStats {
            culprits: culprits.len(),
            ..Default::default()
        };
        if !self.enabled() || culprits.is_empty() {
            return (Vec::new(), stats);
        }
        match run_sample_window() {
            Ok(frames) => {
                stats.raw_frames = frames.len();
                let samples = aggregate_stack_samples(&frames, culprits, &snapshot_module_addrs);
                stats.hotspots = samples.len();
                (samples, stats)
            }
            Err(e) => {

                self.note_failure(e);
                (Vec::new(), stats)
            }
        }
    }
}


fn start_session() -> Result<CONTROLTRACE_HANDLE, StartError> {
    unsafe {
        let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let name: Vec<u16> = KERNEL_SESSION
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let total = props_size + name.len() * 2;


        let mut buf: Vec<u64> = vec![0; total.div_ceil(8)];

        std::ptr::copy_nonoverlapping(
            name.as_ptr() as *const u8,
            (buf.as_mut_ptr() as *mut u8).add(props_size),
            name.len() * 2,
        );
        let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
        (*props).Wnode.BufferSize = total as u32;

        (*props).Wnode.Guid = SYSTEM_TRACE_CONTROL_GUID;

        (*props).Wnode.ClientContext = 1;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;

        (*props).BufferSize = 16;
        (*props).MinimumBuffers = 8;
        (*props).MaximumBuffers = 64;
        (*props).FlushTimer = 1;
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props).EnableFlags = EVENT_TRACE_FLAG_PROFILE;
        (*props).LoggerNameOffset = props_size as u32;
        (*props).LogFileNameOffset = 0;

        let mut handle = CONTROLTRACE_HANDLE::default();
        let rc = StartTraceW(&mut handle, PCWSTR(name.as_ptr()), props);


        if rc == ERROR_ALREADY_EXISTS {
            return Err(StartError::Retryable(
                "NT Kernel Logger 会话已被其他程序占用（如 WPR / xperf）".to_string(),
            ));
        }
        if rc != WIN32_ERROR(0) {
            if rc == ERROR_ACCESS_DENIED {
                return Err(StartError::Fatal(format!(
                    "StartTraceW 拒绝访问，需要管理员 / LocalSystem: 0x{:08X}",
                    rc.0
                )));
            }
            return Err(StartError::Retryable(format!(
                "StartTraceW 失败: 0x{:08X}",
                rc.0
            )));
        }


        let mut ids = [CLASSIC_EVENT_ID {
            EventGuid: PERF_INFO_GUID,
            Type: SAMPLED_PROFILE_OPCODE,
            Reserved: [0; 7],
        }];
        let rc = TraceSetInformation(
            handle,
            TraceStackTracingInfo,
            ids.as_mut_ptr() as *const core::ffi::c_void,
            std::mem::size_of_val(&ids) as u32,
        );
        if rc != WIN32_ERROR(0) {
            stop_session(handle);
            return Err(StartError::Retryable(format!(
                "TraceSetInformation(TraceStackTracingInfo) 失败: 0x{:08X}",
                rc.0
            )));
        }
        Ok(handle)
    }
}


fn stop_session(handle: CONTROLTRACE_HANDLE) {
    unsafe {
        let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let mut props: EVENT_TRACE_PROPERTIES = EVENT_TRACE_PROPERTIES::default();
        props.Wnode.BufferSize = props_size as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.LoggerNameOffset = props_size as u32;
        let rc = ControlTraceW(handle, PCWSTR::null(), &mut props, EVENT_TRACE_CONTROL_STOP);
        if rc == WIN32_ERROR(0) {
            return;
        }
        let name: Vec<u16> = KERNEL_SESSION
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut props2: EVENT_TRACE_PROPERTIES = EVENT_TRACE_PROPERTIES::default();
        props2.Wnode.BufferSize = props_size as u32;
        props2.LoggerNameOffset = props_size as u32;
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name.as_ptr()),
            &mut props2,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}


fn run_sample_window() -> Result<Vec<RawFrame>, StartError> {
    let session = start_session()?;
    unsafe {

        if let Ok(mut s) = sink().lock() {
            s.clear();
        }
        SAW_EXT_STACK.store(false, std::sync::atomic::Ordering::Relaxed);

        let mut logger_name: Vec<u16> = KERNEL_SESSION
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let logger_ptr = logger_name.as_mut_ptr();
        let mut logfile: EVENT_TRACE_LOGFILEW = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(logger_ptr),
            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(etw_event_callback),
            },
            ..EVENT_TRACE_LOGFILEW::default()
        };
        let trace = OpenTraceW(&mut logfile);
        if trace.Value == u64::MAX || trace.Value == 0 {
            stop_session(session);
            return Err(StartError::Retryable(
                "OpenTraceW 失败（实时会话打不开）".to_string(),
            ));
        }

        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let worker = match std::thread::Builder::new()
            .name("etw-stack".into())
            .spawn(move || {
                let _ = ProcessTrace(&[trace], None, None);
                let _ = done_tx.send(());
            }) {
            Ok(w) => w,
            Err(e) => {


                stop_session(session);
                let _ = CloseTrace(trace);
                return Err(StartError::Retryable(format!(
                    "ETW 采样线程创建失败: {}",
                    e
                )));
            }
        };
        std::thread::sleep(Duration::from_millis(SAMPLE_WINDOW_MS));

        stop_session(session);

        match done_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(()) => {
                let _ = worker.join();
                let _ = CloseTrace(trace);

                drop(logger_name);
            }
            Err(_) => {


                warn!("ProcessTrace 未在 3s 内返回，放弃本次采样线程（泄漏 logger_name，不做 UAF）");
                std::mem::forget(logger_name);
                std::mem::forget(worker);
            }
        }
        let frames = match sink().lock() {
            Ok(v) => v.clone(),
            Err(_) => Vec::new(),
        };
        Ok(frames)
    }
}


fn aggregate_stack_samples(
    frames: &[RawFrame],
    culprits: &[ProcessBrief],
    modules_of: &impl Fn(u32) -> Vec<(String, u64, u64)>,
) -> Vec<StackSample> {

    let names: HashMap<u32, String> = culprits.iter().map(|c| (c.pid, c.name.clone())).collect();

    let mut maps: HashMap<u32, Vec<(String, u64, u64)>> = HashMap::new();
    for pid in names.keys() {
        let mods = modules_of(*pid);
        if !mods.is_empty() {
            maps.insert(*pid, mods);
        }
    }
    let mut tally: HashMap<(u32, String, String, u64), u64> = HashMap::new();
    for f in frames {
        let Some(mods) = maps.get(&f.pid) else {
            continue;
        };
        let Some((path, rva)) = resolve_address(mods, f.address) else {
            continue;
        };
        let name = names.get(&f.pid).cloned().unwrap_or_default();
        *tally.entry((f.pid, name, path, rva)).or_insert(0) += 1;
    }
    let mut out: Vec<StackSample> = tally
        .into_iter()
        .map(|((pid, name, module, rva), sample_count)| StackSample {
            pid,
            process_name: name,
            module,
            rva,
            sample_count,
        })
        .collect();
    out.sort_by_key(|s| std::cmp::Reverse(s.sample_count));
    out.truncate(MAX_HOTSPOTS);
    out
}


fn resolve_address(mods: &[(String, u64, u64)], address: u64) -> Option<(String, u64)> {
    for (path, base, size) in mods {
        if address >= *base && address < base.saturating_add(*size) {
            return Some((path.clone(), address - *base));
        }
    }
    None
}
