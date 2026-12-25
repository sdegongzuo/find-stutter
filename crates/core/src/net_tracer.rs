use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use log::{info, warn};


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PidBytes {
    pub sent_bytes: u64,
    pub recv_bytes: u64,
    pub local_sent_bytes: u64,
    pub local_recv_bytes: u64,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetRate {
    pub pid: u32,
    pub session_id: u64,
    pub process_start_100ns: u64,
    pub sent_bps: u64,
    pub recv_bps: u64,
    pub sent_delta_bytes: u64,
    pub recv_delta_bytes: u64,
    pub local_sent_delta_bytes: u64,
    pub local_recv_delta_bytes: u64,
    pub sent_session_total_bytes: u64,
    pub recv_session_total_bytes: u64,
}


#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetTick {
    pub rates: Vec<NetRate>,
    pub reused_pids: Vec<u32>,
}


#[cfg_attr(not(windows), allow(dead_code))]
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);


#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetSession {
    pub id: u64,
    pub started_at_unix_secs: i64,
}

impl NetSession {


    pub fn start_after(previous: u64) -> Self {
        let candidate = previous.saturating_add(1);
        let id = loop {
            let current = NEXT_SESSION_ID.load(Ordering::SeqCst);

            let next = current.max(candidate);
            match NEXT_SESSION_ID.compare_exchange(
                current,
                next.saturating_add(1),
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break next,
                Err(_) => continue,
            }
        };
        Self { id, started_at_unix_secs: chrono::Utc::now().timestamp() }
    }


    pub fn with_id(id: u64) -> Self {
        Self { id, started_at_unix_secs: chrono::Utc::now().timestamp() }
    }


    #[cfg_attr(not(windows), allow(dead_code))]
    fn start_new() -> Self {
        Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::SeqCst),
            started_at_unix_secs: chrono::Utc::now().timestamp(),
        }
    }
}


pub struct NetTracer {
    enabled: Arc<AtomicBool>,
    session: NetSession,
    last_cumulative_by_pid: HashMap<u32, PidBytes>,
    process_start_100ns_by_pid: HashMap<u32, u64>,
    last_tick_at: Option<std::time::Instant>,
    #[cfg(windows)]
    control: Option<windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE>,
    #[cfg(windows)]
    consumer: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)]
    done: Option<std::sync::mpsc::Receiver<()>>,
}

impl NetTracer {

    pub fn start() -> Self {
        Self::start_with_session(NetSession::start_new())
    }


    pub fn start_with_session(session: NetSession) -> Self {
        #[cfg(windows)]
        {
            match backtrace_impl::start(Arc::new(AtomicBool::new(false))) {
                Ok((control, consumer, done, enabled)) => {
                    info!(
                        "进程网络采集已启动（Kernel-Network ETW 实时会话, session={}, started_at={}）",
                        session.id,
                        session.started_at_unix_secs
                    );
                    Self {
                        enabled,
                        session,
                        last_cumulative_by_pid: HashMap::new(),
                        process_start_100ns_by_pid: HashMap::new(),
                        last_tick_at: None,
                        control: Some(control),
                        consumer: Some(consumer),
                        done: Some(done),
                    }
                }
                Err(e) => {
                    warn!("进程网络采集初始化失败，该能力静默关闭: {e}");
                    Self {
                        enabled: Arc::new(AtomicBool::new(false)),
                        session,
                        last_cumulative_by_pid: HashMap::new(),
                        process_start_100ns_by_pid: HashMap::new(),
                        last_tick_at: None,
                        control: None,
                        consumer: None,
                        done: None,
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            warn!("进程网络采集仅支持 Windows，已关闭");
            Self {
                enabled: Arc::new(AtomicBool::new(false)),
                session,
                last_cumulative_by_pid: HashMap::new(),
                process_start_100ns_by_pid: HashMap::new(),
                last_tick_at: None,
            }
        }
    }


    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }


    pub fn session(&self) -> NetSession {
        self.session
    }


    pub fn take_rates(&mut self, start_times: Option<&HashMap<u32, u64>>) -> NetTick {
        if !self.enabled() {
            self.last_cumulative_by_pid.clear();
            self.last_tick_at = None;
            return NetTick::default();
        }
        let now_at = std::time::Instant::now();
        let dt = self
            .last_tick_at
            .map(|t| now_at.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);
        self.last_tick_at = Some(now_at);

        let session_id = self.session.id;
        self.collect_tick(dt, start_times, session_id)
    }


    fn collect_tick(
        &mut self,
        dt: f64,
        start_times: Option<&HashMap<u32, u64>>,
        session_id: u64,
    ) -> NetTick {
        self.collect_tick_with(
            dt,
            start_times,
            session_id,
            current_totals,
            start_times_for,
        )
    }


    fn collect_tick_with<F, R>(
        &mut self,
        dt: f64,
        start_times: Option<&HashMap<u32, u64>>,
        session_id: u64,
        snapshot: F,
        resolve_start_times: R,
    ) -> NetTick
    where
        F: FnOnce() -> HashMap<u32, PidBytes>,
        R: FnOnce(&[u32]) -> HashMap<u32, u64>,
    {
        let reused_pids = match start_times {
            Some(t) => self.sync_instances(t),
            None => Vec::new(),
        };

        let cur = snapshot();
        self.fill_unknown_start_times(&cur, start_times, resolve_start_times);
        let mut rates = self.compute_rates(cur, dt, session_id);
        if !reused_pids.is_empty() {
            rates.retain(|r| !reused_pids.contains(&r.pid));
            for pid in &reused_pids {
                self.last_cumulative_by_pid.remove(pid);
            }
        }
        NetTick {
            rates,
            reused_pids,
        }
    }


    fn fill_unknown_start_times<R>(
        &mut self,
        cur: &HashMap<u32, PidBytes>,
        synced: Option<&HashMap<u32, u64>>,
        resolve: R,
    ) where
        R: FnOnce(&[u32]) -> HashMap<u32, u64>,
    {
        let mut unknown: Vec<u32> = cur
            .keys()
            .copied()
            .filter(|pid| !self.process_start_100ns_by_pid.contains_key(pid))
            .collect();
        if unknown.is_empty() {
            return;
        }

        if let Some(all) = synced {
            let mut still_unknown = Vec::new();
            for pid in unknown.iter().copied() {
                match all.get(&pid) {
                    Some(started) => {
                        self.process_start_100ns_by_pid.insert(pid, *started);
                    }
                    None => still_unknown.push(pid),
                }
            }
            unknown = still_unknown;
        }
        if unknown.is_empty() {
            return;
        }

        for (pid, started) in resolve(&unknown) {
            self.process_start_100ns_by_pid.insert(pid, started);
        }
    }


    fn compute_rates(
        &mut self,
        cur: HashMap<u32, PidBytes>,
        dt: f64,
        session_id: u64,
    ) -> Vec<NetRate> {
        let mut out = Vec::with_capacity(cur.len());
        for (pid, now) in cur.iter() {
            let prev = self.last_cumulative_by_pid.get(pid);
            let raw_sent_delta = now.sent_bytes.saturating_sub(prev.map_or(0, |p| p.sent_bytes));
            let raw_recv_delta = now.recv_bytes.saturating_sub(prev.map_or(0, |p| p.recv_bytes));
            let local_sent_delta_bytes =
                now.local_sent_bytes.saturating_sub(prev.map_or(0, |p| p.local_sent_bytes));
            let local_recv_delta_bytes =
                now.local_recv_bytes.saturating_sub(prev.map_or(0, |p| p.local_recv_bytes));
            let sent_delta_bytes = raw_sent_delta.saturating_sub(local_sent_delta_bytes);
            let recv_delta_bytes = raw_recv_delta.saturating_sub(local_recv_delta_bytes);
            let (sent_bps, recv_bps) = if prev.is_some() && dt > 0.0 {
                (
                    (sent_delta_bytes as f64 / dt) as u64,
                    (recv_delta_bytes as f64 / dt) as u64,
                )
            } else {
                (0, 0)
            };
            out.push(NetRate {
                pid: *pid,
                session_id,
                process_start_100ns: self.process_start_100ns_by_pid.get(pid).copied().unwrap_or(0),
                sent_bps,
                recv_bps,
                sent_delta_bytes,
                recv_delta_bytes,
                local_sent_delta_bytes,
                local_recv_delta_bytes,
                sent_session_total_bytes: now.sent_bytes.saturating_sub(now.local_sent_bytes),
                recv_session_total_bytes: now.recv_bytes.saturating_sub(now.local_recv_bytes),
            });
        }
        self.last_cumulative_by_pid = cur;
        out
    }


    pub fn retain_alive(&mut self, alive: &impl Fn(u32) -> bool) {
        self.last_cumulative_by_pid.retain(|pid, _| alive(*pid));
        self.process_start_100ns_by_pid.retain(|pid, _| alive(*pid));
        if !self.enabled() {
            return;
        }
        #[cfg(windows)]
        backtrace_impl::retain_alive(alive);
    }


    pub fn sync_instances(&mut self, start_times: &HashMap<u32, u64>) -> Vec<u32> {
        let mut reused = Vec::new();
        for (pid, started) in start_times.iter() {
            if !self.last_cumulative_by_pid.contains_key(pid)
                && !self.process_start_100ns_by_pid.contains_key(pid)
            {
                continue;
            }
            match self.process_start_100ns_by_pid.insert(*pid, *started) {
                Some(prev) if prev != *started => {
                    reused.push(*pid);
                    self.last_cumulative_by_pid.remove(pid);
                }
                _ => {}
            }
        }
        if !reused.is_empty() {


            #[cfg(windows)]
            {
                if self.enabled() {
                    backtrace_impl::forget_pids(&reused);
                }
            }
        }
        reused
    }


    pub fn totals_len(&self) -> usize {
        if !self.enabled() {
            return 0;
        }
        current_totals().len()
    }
}

impl Drop for NetTracer {
    fn drop(&mut self) {
        #[cfg(windows)]
        {

            backtrace_impl::stop_session(self.control.take());
            if let Some(done) = self.done.take() {


                match done.recv_timeout(std::time::Duration::from_secs(3)) {
                    Ok(()) => {
                        if let Some(h) = self.consumer.take() {
                            let _ = h.join();
                        }
                    }
                    Err(_) => {
                        warn!("ETW 网络消费线程未在 3s 内退出，放弃 join（不阻塞服务停止）");
                        if let Some(h) = self.consumer.take() {
                            std::mem::forget(h);
                        }
                    }
                }
            }
        }
    }
}


#[cfg(windows)]
mod backtrace_impl {
    use super::PidBytes;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, WIN32_ERROR};
    use windows::Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
        CONTROLTRACE_HANDLE, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
        EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
        EVENT_TRACE_REAL_TIME_MODE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
        WNODE_FLAG_TRACED_GUID,
    };
    use windows::core::{GUID, PCWSTR};


    const SESSION_NAME: &str = "find-stutter-net";

    const NET_PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);

    const KEYWORD_IPV4: u64 = 0x8000_0000_0000_0010;
    const KEYWORD_IPV6: u64 = 0x8000_0000_0000_0020;


    const SENT_IDS: [u16; 4] = [10, 26, 42, 58];

    const RECV_IDS: [u16; 4] = [11, 27, 43, 59];

    const IPV6_IDS: [u16; 4] = [26, 27, 58, 59];

    static STATE: OnceLock<Arc<Mutex<HashMap<u32, PidBytes>>>> = OnceLock::new();

    fn state() -> Arc<Mutex<HashMap<u32, PidBytes>>> {
        STATE.get_or_init(|| Arc::new(Mutex::new(HashMap::new()))).clone()
    }


    fn is_ipv4_loopback(addr: u32) -> bool {
        addr.to_le_bytes()[0] == 127
    }


    fn ipv4_peer_is_loopback(data: &[u8], _is_sent: bool) -> bool {
        if data.len() < 16 {
            return false;
        }
        let daddr = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
        let saddr = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);
        is_ipv4_loopback(daddr) && is_ipv4_loopback(saddr)
    }


    fn ipv6_peer_is_loopback(data: &[u8], _is_sent: bool) -> bool {
        if data.len() < 40 {
            return false;
        }
        let daddr = &data[8..24];
        let saddr = &data[24..40];
        let is_loopback = |addr: &[u8]| addr[..15].iter().all(|b| *b == 0) && addr[15] == 1;
        is_loopback(daddr) && is_loopback(saddr)
    }


    unsafe extern "system" fn net_event_callback(record: *mut EVENT_RECORD) {
        unsafe {
            if record.is_null() {
                return;
            }
            let rec = &*record;
            let id = rec.EventHeader.EventDescriptor.Id;
            let is_sent = SENT_IDS.contains(&id);
            let is_recv = RECV_IDS.contains(&id);
            if !is_sent && !is_recv {
                return;
            }

            if rec.UserData.is_null() || (rec.UserDataLength as usize) < 8 {
                return;
            }
            let available = rec.UserDataLength as usize;
            let data = std::slice::from_raw_parts(rec.UserData as *const u8, available);
            let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;
            if pid == 0 || size == 0 {
                return;
            }
            let stays_local = if IPV6_IDS.contains(&id) {
                ipv6_peer_is_loopback(data, is_sent)
            } else {
                ipv4_peer_is_loopback(data, is_sent)
            };
            let st = state();

            let mut guard = match st.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let entry = guard.entry(pid).or_default();
            if is_sent {
                entry.sent_bytes = entry.sent_bytes.saturating_add(size);
                if stays_local {
                    entry.local_sent_bytes = entry.local_sent_bytes.saturating_add(size);
                }
            } else {
                entry.recv_bytes = entry.recv_bytes.saturating_add(size);
                if stays_local {
                    entry.local_recv_bytes = entry.local_recv_bytes.saturating_add(size);
                }
            }
        }
    }


    #[expect(clippy::type_complexity)]
    pub(super) fn start(enabled: Arc<AtomicBool>) -> Result<
        (
            CONTROLTRACE_HANDLE,
            std::thread::JoinHandle<()>,
            std::sync::mpsc::Receiver<()>,
            Arc<AtomicBool>,
        ),
        String,
    > {


        stop_session(None);
        let handle = start_session()?;

        {
            let st = state();
            if let Ok(mut g) = st.lock() {
                g.clear();
            }
        }
        unsafe {

            let _ = EnableTraceEx2(handle, &NET_PROVIDER, 0, 0, 0, 0, 0, None);
            let keyword = KEYWORD_IPV4 | KEYWORD_IPV6;
            let rc = EnableTraceEx2(handle, &NET_PROVIDER, 1, 0, keyword, 0, 0, None);
            if rc != WIN32_ERROR(0) {
                stop_session(Some(handle));
                let hint = if rc == ERROR_ACCESS_DENIED {
                    "（需要管理员或 LocalSystem 权限）"
                } else {
                    ""
                };
                return Err(format!("EnableTraceEx2 失败: 0x{:08X}{hint}", rc.0));
            }


            enabled.store(true, Ordering::SeqCst);


            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();


            let shared_enabled = enabled.clone();
            let consumer = std::thread::Builder::new()
                .name("etw-net".into())
                .stack_size(128 * 1024)
                .spawn(move || {
                    {


                        let mut name: Vec<u16> =
                            SESSION_NAME.encode_utf16().chain(std::iter::once(0)).collect();
                        let mut logfile: EVENT_TRACE_LOGFILEW = EVENT_TRACE_LOGFILEW {
                            LoggerName: windows::core::PWSTR(name.as_mut_ptr()),
                            Anonymous1: EVENT_TRACE_LOGFILEW_0 {
                                LogFileMode: PROCESS_TRACE_MODE_REAL_TIME
                                    | PROCESS_TRACE_MODE_EVENT_RECORD,
                            },
                            Anonymous2: EVENT_TRACE_LOGFILEW_1 {
                                EventRecordCallback: Some(net_event_callback),
                            },
                            ..EVENT_TRACE_LOGFILEW::default()
                        };
                        let trace = OpenTraceW(&mut logfile);
                        if trace.Value == 0 || trace.Value == u64::MAX {
                            let _ = ready_tx.send(Err(
                                "OpenTraceW 失败（实时会话无法打开）".to_string()
                            ));


                            shared_enabled.store(false, Ordering::SeqCst);

                            let _ = done_tx.send(());
                            return;
                        }
                        let _ = ready_tx.send(Ok(()));

                        let _ = ProcessTrace(&[trace], None, None);
                        let _ = CloseTrace(trace);
                    }

                    shared_enabled.store(false, Ordering::SeqCst);

                    let _ = done_tx.send(());
                })
                .map_err(|e| {
                    stop_session(Some(handle));
                    format!("ETW 网络消费线程创建失败: {e}")
                })?;


            match ready_rx.recv_timeout(std::time::Duration::from_secs(3)) {
                Ok(Ok(())) => Ok((handle, consumer, done_rx, enabled)),
                Ok(Err(e)) => {
                    stop_session(Some(handle));
                    Err(e)
                }
                Err(_) => {
                    stop_session(Some(handle));
                    Err("ETW 消费线程启动超时（OpenTrace 未就绪）".to_string())
                }
            }
        }
    }

    fn start_session() -> Result<CONTROLTRACE_HANDLE, String> {
        unsafe {
            let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            let name: Vec<u16> = SESSION_NAME.encode_utf16().chain(std::iter::once(0)).collect();
            let total = props_size + name.len() * 2;


            let mut buf: Vec<u64> = vec![0; total.div_ceil(8)];
            std::ptr::copy_nonoverlapping(
                name.as_ptr() as *const u8,
                (buf.as_mut_ptr() as *mut u8).add(props_size),
                name.len() * 2,
            );
            let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
            (*props).Wnode.BufferSize = total as u32;
            (*props).Wnode.Guid = GUID::zeroed();
            (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;

            (*props).BufferSize = 16;
            (*props).MinimumBuffers = 4;
            (*props).MaximumBuffers = 24;
            (*props).FlushTimer = 1;
            (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*props).EnableFlags = Default::default();
            (*props).LoggerNameOffset = props_size as u32;
            (*props).LogFileNameOffset = 0;
            let mut handle = CONTROLTRACE_HANDLE::default();
            let rc = StartTraceW(&mut handle, PCWSTR(name.as_ptr()), props);
            if rc != WIN32_ERROR(0) {
                if rc == ERROR_ALREADY_EXISTS {


                    return Err("会话名 find-stutter-net 已被占用（疑似上一实例残留）".to_string());
                }
                if rc == ERROR_ACCESS_DENIED {
                    return Err(format!(
                        "StartTraceW 拒绝访问（需要管理员或 LocalSystem 权限）: 0x{:08X}",
                        rc.0
                    ));
                }
                return Err(format!("StartTraceW 失败: 0x{:08X}", rc.0));
            }
            Ok(handle)
        }
    }


    pub(super) fn stop_session(handle: Option<CONTROLTRACE_HANDLE>) {
        unsafe {
            let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
            if let Some(h) = handle {
                let mut props: EVENT_TRACE_PROPERTIES = EVENT_TRACE_PROPERTIES::default();
                props.Wnode.BufferSize = props_size as u32;
                props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
                props.LoggerNameOffset = props_size as u32;
                if ControlTraceW(h, PCWSTR::null(), &mut props, EVENT_TRACE_CONTROL_STOP)
                    == WIN32_ERROR(0)
                {
                    return;
                }
            }
            let name: Vec<u16> = SESSION_NAME.encode_utf16().chain(std::iter::once(0)).collect();
            let mut props: EVENT_TRACE_PROPERTIES = EVENT_TRACE_PROPERTIES::default();
            props.Wnode.BufferSize = props_size as u32;
            props.LoggerNameOffset = props_size as u32;
            let _ = ControlTraceW(
                Default::default(),
                PCWSTR(name.as_ptr()),
                &mut props,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }


    pub(super) fn retain_alive(alive: &impl Fn(u32) -> bool) {
        let st = state();
        match st.lock() {
            Ok(mut g) => g.retain(|pid, _| alive(*pid)),
            Err(poisoned) => poisoned.into_inner().retain(|pid, _| alive(*pid)),
        }
    }


    pub(super) fn forget_pids(pids: &[u32]) {
        if pids.is_empty() {
            return;
        }
        let st = state();
        match st.lock() {
            Ok(mut g) => {
                for pid in pids {
                    g.remove(pid);
                }
            }
            Err(poisoned) => {
                let mut g = poisoned.into_inner();
                for pid in pids {
                    g.remove(pid);
                }
            }
        }
    }


    pub(super) fn snapshot() -> HashMap<u32, PidBytes> {
        let st = state();
        match st.lock() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}


fn current_totals() -> HashMap<u32, PidBytes> {
    #[cfg(windows)]
    {
        backtrace_impl::snapshot()
    }
    #[cfg(not(windows))]
    {
        HashMap::new()
    }
}


pub fn alive_instances() -> HashMap<u32, u64> {
    crate::win32::process_instances_snapshot()
}

pub fn start_times_for(pids: &[u32]) -> HashMap<u32, u64> {
    pids.iter()
        .copied()
        .filter_map(|pid| pid_start_and_name(pid, false).map(|(start, _)| (pid, start)))
        .collect()
}

pub fn process_names_for(pids: &[u32]) -> HashMap<(u32, u64), String> {
    pids.iter()
        .copied()
        .filter_map(|pid| {
            let (start, name) = pid_start_and_name(pid, true)?;
            (!name.is_empty()).then_some(((pid, start), name))
        })
        .collect()
}

#[cfg(windows)]
fn pid_start_and_name(pid: u32, want_name: bool) -> Option<(u64, String)> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    if pid == 0 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut create = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let times_ok = GetProcessTimes(h, &mut create, &mut exit, &mut kernel, &mut user).is_ok();
        let start = if times_ok {
            let raw = ((create.dwHighDateTime as u64) << 32) | (create.dwLowDateTime as u64);
            (raw / 10_000_000).saturating_sub(11_644_473_600)
        } else {
            0
        };
        let mut name = String::new();
        if want_name {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            if QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
                .is_ok()
            {
                let full = String::from_utf16_lossy(&buf[..len as usize]);
                name = full
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&full)
                    .to_string();
            }
        }
        let _ = CloseHandle(h);
        if !times_ok && name.is_empty() {
            return None;
        }
        Some((start, name))
    }
}

#[cfg(not(windows))]
fn pid_start_and_name(_pid: u32, _want_name: bool) -> Option<(u64, String)> {
    None
}
