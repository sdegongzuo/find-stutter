//! 进程级网络流量采集（ETW `Microsoft-Windows-Kernel-Network`）。
//!
//! 背景（2026-11-02 修复）：进程详情页原先把 `IO_COUNTERS.OtherTransferCount`
//! 当作网络字节，导致「网络」列几乎恒为 0、累计值还被非网络 I/O 污染。
//! Windows 没有「给我某进程网速」的廉价 API（`GetProcessIoCounters` 只给
//! read/write/other 三类，socket 收发不在其中；`GetExtendedTcpTable` 只有连接
//! 清单、没有字节数），任务管理器那一列本身就是 ETW 得来的，这里走同一条路。
//!
//! 事件来源：manifest provider `Microsoft-Windows-Kernel-Network`
//! `{7DD42A49-5329-4832-8DFD-43D979153A88}`，按 IPv4/IPv6 关键字开启，
//! 只消费「数据收发」事件（payload 前 8 字节固定为 `PID: u32, size: u32`）：
//!
//! | 协议  | 发送 | 接收 |
//! |-------|------|------|
//! | TCPv4 | 10   | 11   |
//! | TCPv6 | 26   | 27   |
//! | UDPv4 | 42   | 43   |
//! | UDPv6 | 58   | 59   |
//!
//! 权限：该 provider 属于内核侧，**普通用户进程启用会被拒**（`ERROR_ACCESS_DENIED`，
//! 实测 0x5）。因此采集必须跑在有内核会话权限的上下文——本项目的
//! `find-stutter-service`（SCM 注册为 LocalSystem）正是这样的上下文。
//! 前台 `Run` 调试时通常拿不到权限，此时 `enabled() == false`，调用方降级
//! （UI 显示「—」而不是 0，避免把「没权限」伪装成「没流量」）。
//!
//! 可用性是**运行期可变**的：`ProcessTrace` 返回（会话被停 / provider 被关 /
//! 会话被系统回收）后回调不再累加，消费线程会把共享的 `enabled` 置 false，
//! 主循环下一拍就能写 enabled=0 落库。详见 [`NetTracer`] 的注释——这是 2026-12
//! 修复的「采集断流被显示成没流量」问题的核心。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use log::{info, warn};

/// 事件归属的进程与字节数（payload 首个 DWORD 为 PID，第二个为字节数）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PidBytes {
    pub sent: u64,
    pub recv: u64,
}

/// 一次采样窗口的读数：速率已按实际窗口时长归一化为 B/s + 累计值。
///
/// 速率必须由采集器归一化，不能把「本窗口字节数」直接落库：服务侧 tick 周期是
/// `interval_ms` + 本轮采集耗时（实际略大于标称值），下游若按「每行 = 1 秒」
/// 换算会高估。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetRate {
    pub pid: u32,
    /// 本窗口平均发送速率（B/s）
    pub sent_bps: u64,
    /// 本窗口平均接收速率（B/s）
    pub recv_bps: u64,
    /// 自 ETW 会话开始以来的累计发送字节数
    pub sent_total: u64,
    /// 自 ETW 会话开始以来的累计接收字节数
    pub recv_total: u64,
}

/// 会话号计数器：进程内单调递增，每成功建一次实时会话 +1。
///
/// 非 Windows 平台没有真实会话（只有测试会走 `start_new`），故放行死代码告警。
#[cfg_attr(not(windows), allow(dead_code))]
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// 一次 ETW 采集会话的标识。
///
/// 为什么需要它：`sent_total/recv_total` 是「自本会话开始」的累计，会话重建
/// （服务重启 / 会话被停掉后重开）后从 0 重算。库里的旧行还没过期（保留
/// 180s，UI 查 60s，必然重叠），两代数据混在一起会把旧会话的速率算进平均值。
///
/// 当前**不落库**：`process_net` 的列定义在 `logger.rs`，加 `session_id` 列不在
/// 本任务的文件所有权范围内。UI 侧改用「同一 pid 的累计值回落」识别换代
/// （见 `process_list::ProcessNetReader::read`），在没有新列的前提下得到等价效果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetSession {
    /// 会话号（0 = 本次运行从未成功启动过采集）
    pub id: u64,
    /// 会话开始时刻（Unix 秒）
    pub started_at: i64,
}

impl NetSession {
    /// 分配新会话号并记录开始时刻。
    ///
    /// 非 Windows 平台不会启动采集（只有测试会调用），故放行死代码告警。
    #[cfg_attr(not(windows), allow(dead_code))]
    fn start_new() -> Self {
        Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::SeqCst),
            started_at: chrono::Utc::now().timestamp(),
        }
    }
}

/// 进程网络采集器。
///
/// `enabled == false` 表示采集**不可用**，有两种成因：ETW 初始化失败（无权限 /
/// 会话被占 / 平台不支持），或**会话中途断开**（消费线程的 `ProcessTrace`
/// 返回）。后者过去是不可见的——`enabled` 曾是只在 `start()` 里赋值一次的普通
/// `bool`，消费线程退出后它仍为 true，于是服务继续每拍写一批「0 速率」行、每
/// 60s 把 `net_tracer_status` 刷成 enabled=1，GUI 端「行是否还在更新」的陈旧
/// 判定被彻底绕过：采不到被显示成「没流量」，且能一直保持下去。
///
/// 因此 `enabled` 改为 `Arc<AtomicBool>` 并与消费线程共享：线程在 `ProcessTrace`
/// 返回后置 false，主循环下一拍即可观测（`enabled()` 必须每拍重新取，不能缓存）。
pub struct NetTracer {
    /// 采集是否可用（与消费线程共享，运行期间会变化）
    enabled: Arc<AtomicBool>,
    /// 本会话标识（诊断 / 会话隔离，见 [`NetSession`]）
    session: NetSession,
    /// 上一次快照，用于算增量（diff）。pid 换代时清掉重开基线。
    last: HashMap<u32, PidBytes>,
    /// pid → 进程启动时间（Unix 秒）。pid 会被系统复用，只有「pid + 启动时间」
    /// 才唯一标识一个进程实例；[`NetTracer::sync_instances`] 用它识别换代。
    instances: HashMap<u32, u64>,
    /// 上一次取数时刻（用 Instant：不受系统时钟调整影响，窗口时长更准）。
    last_at: Option<std::time::Instant>,
    #[cfg(windows)]
    control: Option<windows::Win32::System::Diagnostics::Etw::CONTROLTRACE_HANDLE>,
    #[cfg(windows)]
    consumer: Option<std::thread::JoinHandle<()>>,
    /// 消费线程的退出通知：Drop 用它**带超时**地等线程结束（停不掉会话时
    /// `ProcessTrace` 永不返回，直接 join 会把服务停止永久挂住）。
    #[cfg(windows)]
    done: Option<std::sync::mpsc::Receiver<()>>,
}

impl NetTracer {
    /// 启动常驻采集。失败静默降级（不 panic、不阻塞调用方）。
    pub fn start() -> Self {
        #[cfg(windows)]
        {
            // 标志从 false 起：真实可用性由 `backtrace_impl::start` 在会话就绪后
            // 置 true、在消费线程退出时置 false。`Err` 分支丢弃这个 Arc。
            match backtrace_impl::start(Arc::new(AtomicBool::new(false))) {
                Ok((control, consumer, done, enabled)) => {
                    let session = NetSession::start_new();
                    info!(
                        "进程网络采集已启动（Kernel-Network ETW 实时会话, session={}, started_at={}）",
                        session.id,
                        session.started_at
                    );
                    Self {
                        enabled,
                        session,
                        last: HashMap::new(),
                        instances: HashMap::new(),
                        last_at: None,
                        control: Some(control),
                        consumer: Some(consumer),
                        done: Some(done),
                    }
                }
                Err(e) => {
                    warn!("进程网络采集初始化失败，该能力静默关闭: {e}");
                    Self {
                        enabled: Arc::new(AtomicBool::new(false)),
                        session: NetSession::default(),
                        last: HashMap::new(),
                        instances: HashMap::new(),
                        last_at: None,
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
                session: NetSession::default(),
                last: HashMap::new(),
                instances: HashMap::new(),
                last_at: None,
            }
        }
    }

    /// 采集当前是否可用。
    ///
    /// **必须每拍重新调用，不要缓存**：消费线程中途退出时会在下一拍把这个值翻成
    /// false（见结构体注释），缓存了就等于又退回「采不到被当成没流量」。
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::SeqCst)
    }

    /// 本会话标识（诊断用；会话重建后与上一次不同）。
    pub fn session(&self) -> NetSession {
        self.session
    }

    /// 取一次读数：返回**当前所有有累计记录的进程**，速率为本窗口平均值（B/s）。
    ///
    /// 不做「速率 > 0」过滤：调用方需要靠 0 速率行维持「累计值不过期」，
    /// 否则静默进程的累计网络会在 UI 上从几 MB 掉成 0。
    /// 首次调用没有基线，速率全为 0（累计值正常）。
    pub fn take_rates(&mut self) -> Vec<NetRate> {
        if !self.enabled() {
            // 采集不可用：清掉 diff 基线，避免恢复后拿「断流期间涨的字节」算出一个
            // 巨大的假速率（累计值本身没问题，是「自会话开始」的真实累计）。
            self.last.clear();
            self.last_at = None;
            return Vec::new();
        }
        let now_at = std::time::Instant::now();
        let dt = self
            .last_at
            .map(|t| now_at.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);
        self.last_at = Some(now_at);

        let cur = current_totals();
        self.compute_rates(cur, dt)
    }

    /// 由「本窗口累计值快照 + 窗口时长」算出速率，并推进 diff 基线。
    ///
    /// 从 [`Self::take_rates`] 里拆出来的原因：ETW 侧的真实快照只能在真机上取，
    /// 而这里的逻辑（首次无基线、换代重开基线、dt 为 0 时不除零）全是纯状态机，
    /// 拆开就能用合成数据直接断言。`take_rates` 只负责取快照和算 dt。
    fn compute_rates(&mut self, cur: HashMap<u32, PidBytes>, dt: f64) -> Vec<NetRate> {
        let mut out = Vec::with_capacity(cur.len());
        for (pid, now) in cur.iter() {
            // 「本窗口只建立基线、速率报 0」的四种情况，统一由 prev 是否存在判定：
            // 1) 首次取数（还没有任何基线）；
            // 2) pid 刚换代（`sync_instances` 删掉了旧基线）；
            // 3) 基线被 `retain_alive` / 断流清空过；
            // 4) 窗口时长为 0（同一时刻取了两次）。
            // 这几种情况下若拿 `unwrap_or_default()` 当 0 去减，进程「自建进程以来」
            // 的累计字节会被整块算成一个窗口的速率，冒出一个巨大的假尖峰。
            let (sent_bps, recv_bps) = match self.last.get(pid) {
                Some(prev) if dt > 0.0 => {
                    let sent_bytes = now.sent.saturating_sub(prev.sent);
                    let recv_bytes = now.recv.saturating_sub(prev.recv);
                    ((sent_bytes as f64 / dt) as u64, (recv_bytes as f64 / dt) as u64)
                }
                _ => (0, 0),
            };
            out.push(NetRate {
                pid: *pid,
                sent_bps,
                recv_bps,
                sent_total: now.sent,
                recv_total: now.recv,
            });
        }
        self.last = cur;
        out
    }

    /// 剔除已退出进程的累计值（防 pid 复用串味 + 内存增长）。
    ///
    /// 由调用方定期用当前进程表做存活判定传入；不在存活集合里的 pid 会被丢弃，
    /// 其累计值随之归零（进程已退出，UI 不再展示）。
    pub fn retain_alive(&mut self, alive: &impl Fn(u32) -> bool) {
        // 采集不可用时也要清理本地表：否则断流期间旧基线一直占内存，且（万一）
        // 恢复后会把已退出的 pid 重新算进速率。
        self.last.retain(|pid, _| alive(*pid));
        self.instances.retain(|pid, _| alive(*pid));
        if !self.enabled() {
            return;
        }
        #[cfg(windows)]
        backtrace_impl::retain_alive(alive);
    }

    /// 按「pid + 进程启动时间」同步进程实例表，返回发生**换代**（同一 pid 换了
    /// 另一个进程实例）的 pid 列表。
    ///
    /// 为什么需要实例标识：pid 会被系统复用，进程退出后其 pid 很快可能被新进程
    /// 拿走。ETW 只按 pid 累计，于是新进程一上来就「继承」了旧进程的累计值——
    /// 表现为某个刚启动的进程网络累计值莫名其妙是几百 MB；速率也会因基线错位
    /// 失真（累计值回落时 `saturating_sub` 得 0，看起来像断流）。
    ///
    /// 判定规则：本模块记录 pid → 启动时间；再次看到同一 pid 但启动时间变了，
    /// 即视为换了实例，丢弃该 pid 的累计基线。首次见到的 pid 不算换代（没有旧
    /// 实例可换）。
    ///
    /// `start_times` 由调用方用同一份进程表快照提供（见 [`alive_instances`]），
    /// 避免这里再枚举一次进程（几千进程的 sysinfo 枚举是几十毫秒级）。
    ///
    /// 只对「已有网络累计基线」的 pid 记账（`last` 里有的），没采到过字节的进程
    /// 直接跳过：它们没有累计值可串味，判实例没有意义，跳过还能把 `instances`
    /// 的规模压到「真正在联网的进程」量级（几十个，而不是全系统几千个）。
    pub fn sync_instances(&mut self, start_times: &HashMap<u32, u64>) -> Vec<u32> {
        let mut reused = Vec::new();
        for (pid, started) in start_times.iter() {
            if !self.last.contains_key(pid) && !self.instances.contains_key(pid) {
                continue;
            }
            match self.instances.insert(*pid, *started) {
                Some(prev) if prev != *started => {
                    reused.push(*pid);
                    // 换代：丢掉上一代实例的累计基线，速率从下一拍重新起算。
                    // 删掉基线后，下一拍 `compute_rates` 因 `last.get(pid) == None`
                    // 只重开基线、速率报 0（避免新实例的历史累计变成一个假尖峰）。
                    self.last.remove(pid);
                }
                _ => {}
            }
        }
        if !reused.is_empty() {
            // 光清 `last` 不够：累计值真正的来源是 ETW 侧的 pid 累加表。复用的 pid
            // 是「存活」的，`retain_alive` 不会剔除它，于是新一代实例会一直继承
            // 上一代的累计字节。必须显式要求 ETW 侧忘掉这些 pid。
            #[cfg(windows)]
            {
                if self.enabled() {
                    backtrace_impl::forget_pids(&reused);
                }
            }
        }
        reused
    }

    /// 当前累计值条数（不推进 diff 基线），仅用于诊断日志。
    ///
    /// 采集不可用时恒为 0：此时 ETW 侧的检查表已无意义，报非零会让日志误导排查。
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
            // 先按句柄停会话解除 ProcessTrace 阻塞，再回收线程。
            backtrace_impl::stop_session(self.control.take());
            if let Some(done) = self.done.take() {
                // 会话停不掉时 ProcessTrace 永不返回，直接 join 会把服务停止永久挂住
                // （与 stack_sampler 那边同样的 3s 上限）。超时只放弃线程句柄，
                // 进程退出时 OS 会回收，比卡死服务强。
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

// ---------------------------------------------------------------------------
// 平台实现
// ---------------------------------------------------------------------------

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

    /// 会话名（同一时间系统内同名会话仅一个实例）
    const SESSION_NAME: &str = "find-stutter-net";
    /// Microsoft-Windows-Kernel-Network
    const NET_PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
    /// IPv4 / IPv6 关键字（manifest 里这两个位控制数据事件，高位为 provider 基础关键字）
    const KEYWORD_IPV4: u64 = 0x8000_0000_0000_0010;
    const KEYWORD_IPV6: u64 = 0x8000_0000_0000_0020;

    /// 发送类事件：TCPv4 / TCPv6 / UDPv4 / UDPv6
    const SENT_IDS: [u16; 4] = [10, 26, 42, 58];
    /// 接收类事件：TCPv4 / TCPv6 / UDPv4 / UDPv6
    const RECV_IDS: [u16; 4] = [11, 27, 43, 59];

    static STATE: OnceLock<Arc<Mutex<HashMap<u32, PidBytes>>>> = OnceLock::new();

    fn state() -> Arc<Mutex<HashMap<u32, PidBytes>>> {
        STATE.get_or_init(|| Arc::new(Mutex::new(HashMap::new()))).clone()
    }

    /// ETW 实时回调：只处理数据收发事件，累加 (pid, 方向) 字节。
    ///
    /// 用 payload 首字段 PID 而不是 `EventHeader.ProcessId`：网络事件常在内核
    /// 上下文产生，事件头里的 PID 可能是 System（4）；payload 里的 PID 才是
    /// 事件归属的进程（MSDN：Send 事件带发起进程、Receive 事件带目标进程）。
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
            // payload 前 8 字节固定：PID(u32) + size(u32)
            if rec.UserData.is_null() || (rec.UserDataLength as usize) < 8 {
                return;
            }
            let data = std::slice::from_raw_parts(rec.UserData as *const u8, 8);
            let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;
            if pid == 0 || size == 0 {
                return;
            }
            let st = state();
            // 回调线程绝不 panic 传播：锁中毒时取回内部值继续累加
            let mut guard = match st.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            let entry = guard.entry(pid).or_default();
            if is_sent {
                entry.sent = entry.sent.saturating_add(size);
            } else {
                entry.recv = entry.recv.saturating_add(size);
            }
        }
    }

    /// 启动会话 + 启用 provider + 后台消费线程。任一步失败返回可读原因。
    ///
    /// 三个返回值：会话控制句柄、消费线程句柄、线程退出通知（线程结束时发送，
    /// 供 `Drop` 带超时等待），外加**共享的可用性标志**——消费线程退出时负责
    /// 把它翻成 false，这是「采集中途断掉」能被主循环观测到的唯一途径。
    pub(super) fn start(enabled: Arc<AtomicBool>) -> Result<
        (
            CONTROLTRACE_HANDLE,
            std::thread::JoinHandle<()>,
            std::sync::mpsc::Receiver<()>,
            Arc<AtomicBool>,
        ),
        String,
    > {
        // 先停掉可能残留的同名会话：服务崩溃/被强杀时实时会话不会自动注销，
        // 复用那个「没人消费」的会话会导致事件堆积，必须重新建。
        stop_session(None);
        let handle = start_session()?;
        // 先清空历史累计（服务重启后不应继承上一轮的值）
        {
            let st = state();
            if let Ok(mut g) = st.lock() {
                g.clear();
            }
        }
        unsafe {
            // 清理可能存在的残留启用状态（失败可忽略）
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

            // 从这里开始采集视为可用：标志先置 true，再由消费线程在退出时置 false。
            // 顺序很关键——若放到线程启动之后再置 true，线程「极快失败退出」时
            // 会把 false 覆盖回 true，标志就永久失真了。此处提前置 true 也不怕
            // 后续失败：`Err` 分支会整个丢掉这个 Arc（`NetTracer` 自建 false 标志）。
            enabled.store(true, Ordering::SeqCst);

            // 消费线程自己完成 OpenTrace → ProcessTrace → CloseTrace：
            // `EVENT_TRACE_LOGFILEW` 与 `LoggerName` 的缓冲必须存活到 CloseTrace，
            // 放在线程里生命周期最清晰（放外面给别的线程用是悬垂指针）。
            let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
            let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
            // 消费线程持有同一个可用性标志：`ProcessTrace` 返回即代表会话已结束
            // （被停掉 / provider 被关闭 / 会话被系统回收），此后回调不会再累加，
            // 必须立刻把 enabled 置 false，否则主循环还会拿冻结的累计值算出一堆
            // 0 速率行，GUI 侧看起来就是「进程都不联网了」。
            let shared_enabled = enabled.clone();
            let consumer = std::thread::Builder::new()
                .name("etw-net".into())
                .spawn(move || {
                    {
                        // 关键：实时会话必须显式绑定会话名。不设 LoggerName 时
                        // OpenTrace 默认连 "NT Kernel Logger"，拿到的是另一个会话，
                        // 于是 ProcessTrace 立刻返回、回调永远收不到事件
                        // （表现为：会话建好、enabled=true，但一个字节都采不到）。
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
                            // 这条早退路径绕过了下面的 store(false)，必须自己补上：
                            // 否则 `enabled` 会停在启动时置的 true（虽然本路径下
                            // 外层会丢弃这个 Arc，但保留「线程退出即不可用」的不变式
                            // 更不容易在将来改动时留下破口）。
                            shared_enabled.store(false, Ordering::SeqCst);
                            // 通知 Drop：线程已退出，不必等满 3s 超时
                            let _ = done_tx.send(());
                            return;
                        }
                        let _ = ready_tx.send(Ok(()));
                        // 阻塞直到会话被停止
                        let _ = ProcessTrace(&[trace], None, None);
                        let _ = CloseTrace(trace);
                    }
                    // 退出即不可用：先翻标志（主循环下一拍就能看到），再发退出通知。
                    shared_enabled.store(false, Ordering::SeqCst);
                    // 退出通知必须在 CloseTrace 之后：Drop 收到它才认为可以 join
                    let _ = done_tx.send(());
                })
                .map_err(|e| {
                    stop_session(Some(handle));
                    format!("ETW 网络消费线程创建失败: {e}")
                })?;

            // 等消费线程确认 OpenTrace 成功后再返回，避免「enabled=true 但没数据」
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
            // 按 8 字节对齐分配：`Vec<u8>` 的 align 是 1，强转成 `*mut EVENT_TRACE_PROPERTIES`
            // （align 8）属于 UB（heap 恰好给对齐地址，但类型系统不保证）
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
            // 网络事件量级大（大流量下载每秒可达数千条），缓冲区给足
            (*props).BufferSize = 64;
            (*props).MinimumBuffers = 16;
            (*props).MaximumBuffers = 128;
            (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            (*props).EnableFlags = Default::default();
            (*props).LoggerNameOffset = props_size as u32;
            (*props).LogFileNameOffset = 0;
            let mut handle = CONTROLTRACE_HANDLE::default();
            let rc = StartTraceW(&mut handle, PCWSTR(name.as_ptr()), props);
            if rc != WIN32_ERROR(0) {
                if rc == ERROR_ALREADY_EXISTS {
                    // 走到这里说明 `start()` 开头的按名 `stop_session(None)` 也没清掉残留会话。
                    // 此时 `handle` 是无效值，继续用它会得到一堆「看不懂的」错误码，
                    // 直接当成失败、把原因说清楚。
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

    /// 停止并清理会话（幂等；失败仅记日志）。
    ///
    /// 有句柄时先按句柄停——只影响我们自己开的这个会话；失败（或本来就没句柄，
    /// 如启动前清残留）再按会话名兜底。按名停会把同名会话一起杀掉，所以不是首选。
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

    /// 剔除已退出进程的累计值。
    pub(super) fn retain_alive(alive: &impl Fn(u32) -> bool) {
        let st = state();
        match st.lock() {
            Ok(mut g) => g.retain(|pid, _| alive(*pid)),
            Err(poisoned) => poisoned.into_inner().retain(|pid, _| alive(*pid)),
        }
    }

    /// 丢弃指定 pid 的累计值。
    ///
    /// 用于 pid 复用：新进程实例不能继承旧实例的累计字节（否则界面上会出现
    /// 「刚启动的进程累计 300MB」这种明显错误的数据）。`retain_alive` 帮不上忙——
    /// 复用的 pid 是**存活的**，只是换了实例。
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

    /// 复制当前累计值快照。
    pub(super) fn snapshot() -> HashMap<u32, PidBytes> {
        let st = state();
        match st.lock() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

/// 取当前累计值快照（非 Windows 平台恒为空）。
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

/// 当前存活进程的「pid → 启动时间（Unix 秒）」表，即进程实例标识。
///
/// 一张表同时服务两件事，因此取代了原来只返回 `HashSet<u32>` 的 `alive_pids`：
/// `contains_key` 是存活判定，`start_time` 是实例判别，一次 sysinfo 枚举全够
/// （几千进程的枚举是几十毫秒级，值得合并）。
///
/// 用 `sysinfo` 的 `Process::start_time()`（底层同样是 FILETIME 转换，秒级精度）。
/// 秒级精度足够：pid 复用意味着旧进程已退出、新进程已创建，两者启动时间不会
/// 落在同一秒内（Windows 的 pid 分配也要走一次进程创建）。
pub fn alive_instances() -> HashMap<u32, u64> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    sys.processes()
        .iter()
        .map(|(pid, p)| (pid.as_u32(), p.start_time()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 造一个「没有真实 ETW 会话」的采集器（`enabled` 可指定）。
    ///
    /// 用例末尾统一 `mem::forget`：`Drop` 会按会话名兜底调 `ControlTraceW` 停
    /// 名叫 `find-stutter-net` 的会话，而测试机上可能正跑着真实服务——单元测试
    /// 不该去动系统级独占资源。
    fn tracer(enabled: bool) -> NetTracer {
        NetTracer {
            enabled: Arc::new(AtomicBool::new(enabled)),
            session: NetSession::default(),
            last: HashMap::new(),
            instances: HashMap::new(),
            last_at: None,
            #[cfg(windows)]
            control: None,
            #[cfg(windows)]
            consumer: None,
            #[cfg(windows)]
            done: None,
        }
    }

    #[test]
    fn take_snapshot_without_etw_returns_empty() {
        let mut t = tracer(false);
        assert!(!t.enabled());
        assert!(t.take_rates().is_empty());
        assert_eq!(t.totals_len(), 0);
        t.retain_alive(&|_| true);
        std::mem::forget(t);
    }

    /// 核心状态机：消费线程退出（`ProcessTrace` 返回）后，采集必须立刻表现为
    /// 不可用，否则主循环会继续写 0 速率行、并把 status 刷成 enabled=1，
    /// GUI 端「采不到」就被伪装成「没流量」。
    #[test]
    fn enabled_flag_flips_when_consumer_exits() {
        let flag = Arc::new(AtomicBool::new(true));
        let mut t = NetTracer {
            enabled: flag.clone(),
            session: NetSession::default(),
            last: HashMap::new(),
            instances: HashMap::new(),
            last_at: None,
            #[cfg(windows)]
            control: None,
            #[cfg(windows)]
            consumer: None,
            #[cfg(windows)]
            done: None,
        };
        assert!(t.enabled(), "刚启动时可用");
        // 模拟消费线程在 ProcessTrace 返回后置 false
        flag.store(false, Ordering::SeqCst);
        assert!(!t.enabled(), "线程退出后主循环必须立刻观测到不可用");
        assert!(t.take_rates().is_empty(), "不可用时不产出任何读数（不写 0 速率行）");
        assert_eq!(t.totals_len(), 0);
        std::mem::forget(t);
    }

    /// 断流期间要丢掉 diff 基线：否则（万一会话恢复）拿「断电期间涨的累计差」
    /// 除以一个很小的 dt，会算出一个巨大的假速率。
    #[test]
    fn take_rates_clears_baseline_when_disabled() {
        let mut t = tracer(false);
        t.last.insert(4321, PidBytes { sent: 9999, recv: 8888 });
        t.last_at = Some(std::time::Instant::now());
        assert!(t.take_rates().is_empty());
        assert!(t.last.is_empty(), "不可用时必须清掉 diff 基线");
        assert!(t.last_at.is_none(), "窗口起点也要清，恢复后从零重新计时");
        std::mem::forget(t);
    }

    /// pid 复用：同一 pid 换了进程实例（启动时间变化）必须被识别，并丢掉上一代
    /// 的累计基线——否则新进程会「继承」旧进程几百 MB 的网络累计。
    #[test]
    fn sync_instances_detects_pid_reuse() {
        let mut t = tracer(true);

        // 没有网络累计的 pid 不记账（见 sync_instances 注释）：先让 pid 100 有基线
        t.last.insert(100, PidBytes { sent: 5_000, recv: 1_000 });

        let mut gen1 = HashMap::new();
        gen1.insert(100u32, 1_000u64);
        // 首次见到 pid 100：只建立基线，不算换代（没有旧实例可换）
        assert!(t.sync_instances(&gen1).is_empty(), "首次出现不构成 pid 复用");
        // 同一 pid、同一启动时间：稳定实例，不报换代
        assert!(t.sync_instances(&gen1).is_empty(), "同一实例反复同步不应报复用");

        // pid 100 被复用：启动时间变了
        let mut gen2 = HashMap::new();
        gen2.insert(100u32, 2_000u64);
        assert_eq!(t.sync_instances(&gen2), vec![100], "启动时间变化 = 换了实例");
        assert!(
            t.instances.get(&100).copied() == Some(2_000),
            "实例表要更新成新一代的启动时间，否则下一拍会重复报同一个换代"
        );
        assert!(
            !t.last.contains_key(&100),
            "换代必须丢掉旧实例的累计基线，新进程从 0 重新累计"
        );
        // 换代后再次同步同一实例：不再重复报
        assert!(t.sync_instances(&gen2).is_empty());
        std::mem::forget(t);
    }

    /// 首次取数没有基线：速率全 0、累计照常给出（否则首个窗口会凭空冒出巨量速率）。
    #[test]
    fn first_rate_window_reports_zero_but_keeps_totals() {
        let mut t = tracer(true);
        let mut cur = HashMap::new();
        cur.insert(11u32, PidBytes { sent: 4_000, recv: 6_000 });
        let out = t.compute_rates(cur, 1.0);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].sent_bps, out[0].recv_bps), (0, 0), "首次无基线 → 速率 0");
        assert_eq!(out[0].sent_total, 4_000);
        assert_eq!(out[0].recv_total, 6_000, "累计值必须是真实值，不能跟着速率一起归零");
        std::mem::forget(t);
    }

    /// 正常 diff：本窗口增量 ÷ 窗口时长（B/s），并推进基线。
    #[test]
    fn rates_are_normalized_by_window_duration() {
        let mut t = tracer(true);
        let mut first = HashMap::new();
        first.insert(11u32, PidBytes { sent: 0, recv: 0 });
        t.compute_rates(first, 1.0);
        let mut second = HashMap::new();
        second.insert(11u32, PidBytes { sent: 2_000, recv: 4_000 });
        // 窗口 2 秒 → 2000/2 = 1000 B/s、4000/2 = 2000 B/s
        let out = t.compute_rates(second, 2.0);
        assert_eq!(out[0].sent_bps, 1_000);
        assert_eq!(out[0].recv_bps, 2_000);
        std::mem::forget(t);
    }

    /// dt 为 0（同一时刻取两次）不能除零，也不能产生非零速率。
    #[test]
    fn zero_window_does_not_divide() {
        let mut t = tracer(true);
        let mut first = HashMap::new();
        first.insert(11u32, PidBytes { sent: 0, recv: 0 });
        t.compute_rates(first, 0.0);
        let mut second = HashMap::new();
        second.insert(11u32, PidBytes { sent: 1_000, recv: 1_000 });
        let out = t.compute_rates(second, 0.0);
        assert_eq!((out[0].sent_bps, out[0].recv_bps), (0, 0), "dt=0 时速率必须为 0");
        assert_eq!(out[0].sent_total, 1_000, "累计值不受 dt 影响");
        std::mem::forget(t);
    }

    /// 换代后的第一拍：速率必须报 0（重开基线），累计照常。
    ///
    /// 若不这样处理，删掉基线后 `prev` 退化成 0，新实例「自建进程以来」的累计
    /// 会被整块算成一个窗口的速率，冒出一个巨大的假尖峰。
    #[test]
    fn reused_pid_emits_zero_rate_for_one_window() {
        let mut t = tracer(true);
        let mut first = HashMap::new();
        first.insert(100u32, 1_000u64);
        let mut cur = HashMap::new();
        cur.insert(100u32, PidBytes { sent: 0, recv: 0 });
        t.compute_rates(cur, 1.0);
        // 有了基线才记账（见 sync_instances 注释）
        t.sync_instances(&first);

        // pid 100 被复用
        let mut gen2 = HashMap::new();
        gen2.insert(100u32, 2_000u64);
        assert_eq!(t.sync_instances(&gen2), vec![100]);

        // 新实例已经累计了 800_000 字节（建进程后一直在传）
        let mut after = HashMap::new();
        after.insert(100u32, PidBytes { sent: 500_000, recv: 300_000 });
        let out = t.compute_rates(after, 1.0);
        assert_eq!(
            (out[0].sent_bps, out[0].recv_bps),
            (0, 0),
            "换代第一拍只重开基线，不能把 80 万字节全算进这 1 秒"
        );
        assert_eq!(out[0].sent_total, 500_000, "累计值照实上报");

        // 下一拍正常计算：0 → 501_000 = 1000 B/s
        let mut next = HashMap::new();
        next.insert(100u32, PidBytes { sent: 501_000, recv: 300_000 });
        let out2 = t.compute_rates(next, 1.0);
        assert_eq!(out2[0].sent_bps, 1_000, "重开基线后恢复正常的窗口差分");
        std::mem::forget(t);
    }

    /// 没有网络累计的 pid 不进入实例表（避免把全系统几千个进程都记一遍）。
    #[test]
    fn sync_instances_ignores_pids_without_traffic() {
        let mut t = tracer(true);
        let mut all = HashMap::new();
        for pid in 1u32..=500 {
            all.insert(pid, 1_000u64);
        }
        assert!(t.sync_instances(&all).is_empty());
        assert!(
            t.instances.is_empty(),
            "只有 ETW 真正采到过字节的 pid 才需要判实例"
        );
        // 有基线之后才纳入记账
        t.last.insert(42, PidBytes { sent: 10, recv: 20 });
        t.sync_instances(&all);
        assert_eq!(t.instances.len(), 1, "只跟踪有累计基线的那个 pid");
        assert_eq!(t.instances.get(&42).copied(), Some(1_000));
        std::mem::forget(t);
    }

    /// 会话号必须单调递增且互不相同（会话隔离/诊断的基础）。
    #[test]
    fn session_ids_are_monotonic() {
        let a = NetSession::start_new();
        let b = NetSession::start_new();
        assert!(b.id > a.id, "每次建会话都应分配更大的会话号");
        assert!(a.started_at > 0, "会话开始时刻必须是有效的 Unix 秒");
        assert_eq!(
            NetSession::default(),
            NetSession { id: 0, started_at: 0 },
            "默认值表示「本次运行从未成功启动采集」"
        );
    }

    #[test]
    fn pid_bytes_default_is_zero() {
        let b = PidBytes::default();
        assert_eq!((b.sent, b.recv), (0, 0));
    }
}
