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
///
/// 每条读数都带两个**实例标识**（见 `SPEC-process-net-instance`）：
/// `session_id` 说明这批累计属于哪一次 ETW 采集会话，`pid_start` 说明属于该 pid
/// 的哪一个进程实例。落库后 UI 直接比字段判定换代，不必再靠「累计值回落」去猜
/// ——后者在新一代首笔累计 ≥ 旧值时会识别失败。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetRate {
    pub pid: u32,
    /// ETW 会话代号（与 `NetSession::id` 一致；会话重建 +1）
    pub session_id: u64,
    /// 进程启动时间（Unix 秒）；0 = 未知（最近一次 sysinfo 快照里没有这个 pid）
    pub pid_start: u64,
    /// 本窗口平均发送速率（B/s）
    pub sent_bps: u64,
    /// 本窗口平均接收速率（B/s）
    pub recv_bps: u64,
    /// 本窗口发送和接收的原始字节增量，供每日汇总使用。
    pub sent_bytes: u64,
    pub recv_bytes: u64,
    /// 自 ETW 会话开始以来的累计发送字节数
    pub sent_total: u64,
    /// 自 ETW 会话开始以来的累计接收字节数
    pub recv_total: u64,
}

/// 一次取数的结果：本拍读数 + 本拍识别出的 pid 复用（换代）列表。
///
/// 返回值从 `Vec<NetRate>` 升级成结构体的原因：调用方需要知道「本拍有没有换代」
/// 来打诊断日志，而换代那一拍的读数已被刻意剔除，不能靠「读数为空」反推。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetTick {
    /// 本拍可落库的读数
    pub rates: Vec<NetRate>,
    /// 本拍发生换代的 pid（这些 pid 的读数已从 `rates` 中剔除）
    pub reused_pids: Vec<u32>,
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
/// 现在**随每条 `NetRate` 落库**（`process_net.session_id`，列定义见
/// `logger.rs`，契约见 `SPEC-process-net-instance`）：UI 直接比较会话号判定
/// 换代，不再依赖「同一 pid 的累计值回落」那套猜测。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetSession {
    /// 会话号（0 = 本次运行从未成功启动过采集）
    pub id: u64,
    /// 会话开始时刻（Unix 秒）
    pub started_at: i64,
}

impl NetSession {
    /// 在进程内计数与持久化旧值之上分配下一代会话号。
    /// 只创建一次服务实例时，`start()` 仍可独立使用。
    pub fn start_after(previous: u64) -> Self {
        let candidate = previous.saturating_add(1);
        let id = loop {
            let current = NEXT_SESSION_ID.load(Ordering::SeqCst);
            // 返回 next，同时把计数器推进到 next+1：连续分配也必须严格递增。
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
        Self { id, started_at: chrono::Utc::now().timestamp() }
    }

    /// 使用服务从数据库分配的会话号（0 留给从未成功启动的采集器）。
    pub fn with_id(id: u64) -> Self {
        Self { id, started_at: chrono::Utc::now().timestamp() }
    }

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
        Self::start_with_session(NetSession::start_new())
    }

    /// 使用指定会话号启动；服务在启动前从状态表读取旧值，保证跨进程不重复。
    pub fn start_with_session(session: NetSession) -> Self {
        #[cfg(windows)]
        {
            // 标志从 false 起：真实可用性由 `backtrace_impl::start` 在会话就绪后
            // 置 true、在消费线程退出时置 false。`Err` 分支丢弃这个 Arc。
            match backtrace_impl::start(Arc::new(AtomicBool::new(false))) {
                Ok((control, consumer, done, enabled)) => {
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
                        // 保留已分配会话号：它已作为持久化高水位写入状态表，
                        // 失败时归零会让下次重启重复使用旧行所属的会话号。
                        session,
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
                session,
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
    ///
    /// **顺序（SPEC-process-net-instance §语义约定 4）**：`start_times` 必须在
    /// **取 ETW 快照之前**喂进来——本方法内部先 [`Self::sync_instances`] 识别换代
    /// （并对复用的 pid 请求 ETW 侧 forget），**再**取快照算速率。调换过来的后果
    /// 有两个，都在「新进程继承旧累计」这一条线上：
    /// 1. 上一代实例的累计差被算成一个窗口的速率；
    /// 2. 本拍读数已经打上新一代的 `pid_start`，但 `sent_total/recv_total` 仍是
    ///    上一代的值——读取侧按「会话号 + 启动时间」选行，会把这份继承来的累计
    ///    当成新实例的可信数据。
    ///
    /// `start_times` 为 `None` 表示本拍不做全表同步（服务只在 `net_instance_every`
    /// 那一拍做一次 sysinfo 全表枚举）；此时新出现的 pid 由 `fill_unknown_start_times`
    /// 定向补查，避免新进程的 `pid_start` 长时间写 0 被读取侧当成「未知实例」丢掉。
    pub fn take_rates(&mut self, start_times: Option<&HashMap<u32, u64>>) -> NetTick {
        if !self.enabled() {
            // 采集不可用：清掉 diff 基线，避免恢复后拿「断流期间涨的字节」算出一个
            // 巨大的假速率（累计值本身没问题，是「自会话开始」的真实累计）。
            self.last.clear();
            self.last_at = None;
            return NetTick::default();
        }
        let now_at = std::time::Instant::now();
        let dt = self
            .last_at
            .map(|t| now_at.duration_since(t).as_secs_f64())
            .unwrap_or(0.0);
        self.last_at = Some(now_at);

        let session_id = self.session.id;
        self.collect_tick(dt, start_times, session_id)
    }

    /// 一拍采集：**先同步实例、再取快照**（顺序固定在这里，调用方无从搞反）。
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

    /// [`Self::collect_tick`] 的实现。快照做成闭包（而不是由调用方先取好传进来）
    /// 是为了让「取快照必须在 `sync_instances` 之后」这条不变式只有一处实现：
    /// 真机上闭包是 [`current_totals`]（读 ETW 侧累加表），测试里换成合成数据，
    /// 就能直接断言「换代那一拍的读数不会继承旧累计」。否则测试只能照着生产代码
    /// 重抄一遍顺序，抄错了也测不出来。
    ///
    /// 两个闭包分别代表「读 ETW 快照」与「定向补查启动时间」，测试里换成合成实现
    /// 就不会碰真实 ETW 会话和 sysinfo，断言可完全确定。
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
        // ① 先识别换代：`sync_instances` 丢掉旧实例的 diff 基线，并在真机上要求
        //    ETW 侧忘掉这些 pid 的累计。
        let reused_pids = match start_times {
            Some(t) => self.sync_instances(t),
            None => Vec::new(),
        };
        // ② 再取快照。顺序反过来的话，①之前取到的「新进程 + 上一代累计」会被算成
        //    一个窗口的速率，并作为新一代实例的首笔累计落库——正是 SPEC 里那个 bug。
        let cur = snapshot();
        self.fill_unknown_start_times(&cur, start_times, resolve_start_times);
        let mut rates = self.compute_rates(cur, dt, session_id);
        if !reused_pids.is_empty() {
            // 换代这一拍的读数一律不落库。原因：ETW 侧的 `forget_pids` 与本次快照
            // 之间存在竞态（事件仍可能在 forget 之后、快照之前落进累加表），快照里
            // 可能还带着上一代实例的累计；而这条读数打的是**新一代**的 session_id /
            // pid_start，读取侧会把它当成新实例的可信数据。宁可这一拍少一行
            // （读取侧按 60s 窗口取值，缺 1~2 拍无影响），也不能写一行错值。
            // 同时清掉本拍刚建立的基线，下一拍按「无基线」重新起算（速率报 0）。
            rates.retain(|r| !reused_pids.contains(&r.pid));
            for pid in &reused_pids {
                self.last.remove(pid);
            }
        }
        NetTick {
            rates,
            reused_pids,
        }
    }

    /// 给「还没有实例记录」的 pid 补全启动时间：优先用本拍已有的全表快照，
    /// 缺失的再做定向补查。
    ///
    /// 为什么不每拍全表枚举：sysinfo 全表枚举是全采集链路上最贵的一项（几十毫秒），
    /// 服务只在 `net_instance_every`（1 分钟）那一拍做一次。而新进程随时可能出现，
    /// 若它的 `pid_start` 一直写 0，读取侧会按「未知实例」丢弃它的所有行——表现为
    /// 「刚开的应用联网了但看不到流量」，最长持续一个同步周期。定向查询只碰本拍
    /// 新出现的几个 pid，代价与新增进程数成正比。
    ///
    /// 查不到（进程已退出等）就保持缺失，下一拍再试：`instances` 里不留 0 值，
    /// 否则就永远补不上了。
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
            .filter(|pid| !self.instances.contains_key(pid))
            .collect();
        if unknown.is_empty() {
            return;
        }
        // 本拍正好有一份全表快照时直接用它：`sync_instances` 只给「已有累计基线」的
        // pid 记账（见其注释），本拍刚出现的 pid 它不记，但快照里本来就有答案，
        // 没必要再枚举一次 sysinfo。
        if let Some(all) = synced {
            let mut still_unknown = Vec::new();
            for pid in unknown.iter().copied() {
                match all.get(&pid) {
                    Some(started) => {
                        self.instances.insert(pid, *started);
                    }
                    None => still_unknown.push(pid),
                }
            }
            unknown = still_unknown;
        }
        if unknown.is_empty() {
            return;
        }
        // 补查集合天然有界：它只包含「ETW 有累计记录、但实例表里没有」的 pid，
        // 正常运行时就是本拍刚联网的那几个；已退出的 pid 会在下个同步节拍被
        // `retain_alive` 连同 ETW 累计一起清掉，所以不会逐拍累积。
        for (pid, started) in resolve(&unknown) {
            self.instances.insert(pid, started);
        }
    }

    /// 由「本窗口累计值快照 + 窗口时长」算出速率，并推进 diff 基线。
    ///
    /// 从 [`Self::take_rates`] 里拆出来的原因：ETW 侧的真实快照只能在真机上取，
    /// 而这里的逻辑（首次无基线、换代重开基线、dt 为 0 时不除零）全是纯状态机，
    /// 拆开就能用合成数据直接断言。
    ///
    /// `session_id` 只用于给读数打会话标识（原样写进 `NetRate`），不参与任何速率
    /// 计算；做成显式参数而不是从 `self` 读，是为了让测试能直接构造「会话 1 与
    /// 会话 2 的读数」来断言换代语义。`pid_start` 从 `instances` 查，因此
    /// `collect_tick` 里它已经在 sync 之后被更新过。
    fn compute_rates(
        &mut self,
        cur: HashMap<u32, PidBytes>,
        dt: f64,
        session_id: u64,
    ) -> Vec<NetRate> {
        let mut out = Vec::with_capacity(cur.len());
        for (pid, now) in cur.iter() {
            // 「本窗口只建立基线、速率报 0」的四种情况，统一由 prev 是否存在判定：
            // 1) 首次取数（还没有任何基线）；
            // 2) pid 刚换代（`sync_instances` 删掉了旧基线）；
            // 3) 基线被 `retain_alive` / 断流清空过；
            // 4) 窗口时长为 0（同一时刻取了两次）。
            // 这几种情况下若拿 `unwrap_or_default()` 当 0 去减，进程「自建进程以来」
            // 的累计字节会被整块算成一个窗口的速率，冒出一个巨大的假尖峰。
            // 新进程首拍的累计本身就是已采集的字节，只有速率需要等下一拍。
            let prev = self.last.get(pid);
            let sent_bytes = now.sent.saturating_sub(prev.map_or(0, |p| p.sent));
            let recv_bytes = now.recv.saturating_sub(prev.map_or(0, |p| p.recv));
            let (sent_bps, recv_bps) = if prev.is_some() && dt > 0.0 {
                ((sent_bytes as f64 / dt) as u64, (recv_bytes as f64 / dt) as u64)
            } else {
                (0, 0)
            };
            out.push(NetRate {
                pid: *pid,
                session_id,
                // 快照里没有这个 pid = 启动时间未知，按契约写 0（读取侧据此判为不可信）
                pid_start: self.instances.get(pid).copied().unwrap_or(0),
                sent_bps,
                recv_bps,
                sent_bytes,
                recv_bytes,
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
    start_times_of(&sys, sys.processes().keys().copied())
}

/// 只查指定 pid 的启动时间（定向刷新，查不到的 pid 不出现在结果里）。
///
/// 与 [`alive_instances`] 的分工：全表枚举只在 `net_instance_every`（1 分钟）那一拍
/// 做一次，用于换代判定与存活清理；而新出现的进程随时可能冒出来，它若一直拿不到
/// `pid_start`（写 0），读取侧会按「未知实例」丢掉它的所有行——表现为「刚开的
/// 应用在联网，但网络列一直没有数」。这里只刷新本拍新出现的少数 pid，
/// 代价与新增进程数成正比，不会退化成每拍全表枚举。
///
/// 非 Windows 平台同样走 sysinfo（测试里只断言「查不到返回空」，不依赖具体平台）。
pub fn start_times_for(pids: &[u32]) -> HashMap<u32, u64> {
    let (sys, wanted) = refresh_selected_processes(pids);
    start_times_of(&sys, wanted)
}

/// 定向读取进程名，并返回启动时间供调用方校验 PID 是否仍属于原实例。
pub fn process_names_for(pids: &[u32]) -> HashMap<(u32, u64), String> {
    let (sys, wanted) = refresh_selected_processes(pids);
    wanted
        .into_iter()
        .filter_map(|pid| {
            let process = sys.process(pid)?;
            let name = process.name().to_string_lossy();
            (!name.is_empty()).then(|| ((pid.as_u32(), process.start_time()), name.into_owned()))
        })
        .collect()
}

fn refresh_selected_processes(pids: &[u32]) -> (sysinfo::System, Vec<sysinfo::Pid>) {
    let wanted: Vec<_> = pids.iter().map(|pid| sysinfo::Pid::from_u32(*pid)).collect();
    let mut sys = sysinfo::System::new();
    if !wanted.is_empty() {
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&wanted), true);
    }
    (sys, wanted)
}

/// 从已刷新的 `System` 里取出这些 pid 的启动时间（缺失即跳过）。
fn start_times_of(
    sys: &sysinfo::System,
    pids: impl IntoIterator<Item = sysinfo::Pid>,
) -> HashMap<u32, u64> {
    pids.into_iter()
        .filter_map(|pid| {
            sys.process(pid)
                .map(|p| (pid.as_u32(), p.start_time()))
        })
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

    /// 造一个指定会话号的采集器：读数要能打出 session_id，会话重建的语义
    /// 才测得到（`tracer` 的会话号恒为 0 = 「从未成功启动过采集」）。
    fn tracer_with_session(enabled: bool, session_id: u64) -> NetTracer {
        let mut t = tracer(enabled);
        t.session = NetSession {
            id: session_id,
            started_at: 1_700_000_000,
        };
        t
    }

    /// 一拍合成取数：把「ETW 快照」和「定向补查启动时间」都换成测试构造的数据，
    /// 其余路径（sync → 快照 → 算速率 → 填实例字段）与生产完全一致。
    ///
    /// `probe` 是「查不到」的默认实现（返回空表），因此 `pid_start` 只可能来自
    /// `start_times` 快照——这正是要断言的语义：实例标识只能来自同步进来的进程表。
    fn tick_with(
        t: &mut NetTracer,
        dt: f64,
        start_times: Option<&HashMap<u32, u64>>,
        cur: &[(u32, PidBytes)],
    ) -> NetTick {
        // `probe` 的类型信息全在 trait bound 上，闭包自写返回类型免得靠推断
        let probe = |_: &[u32]| -> HashMap<u32, u64> { HashMap::new() };
        tick_with_probe(t, dt, start_times, cur, probe)
    }

    /// 同上，但可以指定「定向补查」的结果（模拟运行时新出现的进程）。
    fn tick_with_probe<F>(
        t: &mut NetTracer,
        dt: f64,
        start_times: Option<&HashMap<u32, u64>>,
        cur: &[(u32, PidBytes)],
        probe: F,
    ) -> NetTick
    where
        F: FnOnce(&[u32]) -> HashMap<u32, u64>,
    {
        let snapshot: Vec<(u32, PidBytes)> = cur.to_vec();
        let session_id = t.session.id;
        // 显式标注闭包返回类型：`collect()` 的目标类型由这里确定，别让类型推断去猜
        let snap = move || -> HashMap<u32, PidBytes> { snapshot.into_iter().collect() };
        t.collect_tick_with(dt, start_times, session_id, snap, probe)
    }

    #[test]
    fn take_snapshot_without_etw_returns_empty() {
        let mut t = tracer(false);
        assert!(!t.enabled());
        let tick = t.take_rates(None);
        assert!(tick.rates.is_empty());
        assert!(tick.reused_pids.is_empty());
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
        assert!(
            t.take_rates(None).rates.is_empty(),
            "不可用时不产出任何读数（不写 0 速率行）"
        );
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
        assert!(t.take_rates(None).rates.is_empty());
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
        let out = t.compute_rates(cur, 1.0, 1);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].sent_bps, out[0].recv_bps), (0, 0), "首次无基线 → 速率 0");
        assert_eq!((out[0].sent_bytes, out[0].recv_bytes), (4_000, 6_000));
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
        t.compute_rates(first, 1.0, 1);
        let mut second = HashMap::new();
        second.insert(11u32, PidBytes { sent: 2_000, recv: 4_000 });
        // 窗口 2 秒 → 2000/2 = 1000 B/s、4000/2 = 2000 B/s
        let out = t.compute_rates(second, 2.0, 1);
        assert_eq!(out[0].sent_bps, 1_000);
        assert_eq!(out[0].recv_bps, 2_000);
        assert_eq!((out[0].sent_bytes, out[0].recv_bytes), (2_000, 4_000));
        std::mem::forget(t);
    }

    /// dt 为 0（同一时刻取两次）不能除零，也不能产生非零速率。
    #[test]
    fn zero_window_does_not_divide() {
        let mut t = tracer(true);
        let mut first = HashMap::new();
        first.insert(11u32, PidBytes { sent: 0, recv: 0 });
        t.compute_rates(first, 0.0, 1);
        let mut second = HashMap::new();
        second.insert(11u32, PidBytes { sent: 1_000, recv: 1_000 });
        let out = t.compute_rates(second, 0.0, 1);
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
        t.compute_rates(cur, 1.0, 1);
        // 有了基线才记账（见 sync_instances 注释）
        t.sync_instances(&first);

        // pid 100 被复用
        let mut gen2 = HashMap::new();
        gen2.insert(100u32, 2_000u64);
        assert_eq!(t.sync_instances(&gen2), vec![100]);

        // 新实例已经累计了 800_000 字节（建进程后一直在传）
        let mut after = HashMap::new();
        after.insert(100u32, PidBytes { sent: 500_000, recv: 300_000 });
        let out = t.compute_rates(after, 1.0, 1);
        assert_eq!(
            (out[0].sent_bps, out[0].recv_bps),
            (0, 0),
            "换代第一拍只重开基线，不能把 80 万字节全算进这 1 秒"
        );
        assert_eq!(out[0].sent_total, 500_000, "累计值照实上报");

        // 下一拍正常计算：0 → 501_000 = 1000 B/s
        let mut next = HashMap::new();
        next.insert(100u32, PidBytes { sent: 501_000, recv: 300_000 });
        let out2 = t.compute_rates(next, 1.0, 1);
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

    // ===== 实例标识（session_id / pid_start）与「先同步、后取数」顺序 =====

    /// 核心回归：**先 sync_instances 再取快照**。
    ///
    /// 旧顺序（先取数、后同步）下，识别出 pid 复用的那一拍已经先用上一代基线把
    /// 「新进程 + 旧进程累计」算成一行落库，新进程首笔就继承了旧累计。这里用一份
    /// 「换代后仍带着上一代累计」的快照模拟那一刻，断言：
    /// 1. 该 pid 被判定为换代；
    /// 2. 本拍**不产出**该 pid 的读数（宁可少一行，也不写继承来的累计）；
    /// 3. 本拍之后不留旧基线，下一拍按无基线重新起算。
    #[test]
    fn sync_runs_before_snapshot_so_new_instance_inherits_nothing() {
        let mut t = tracer_with_session(true, 7);
        // 稳态：pid 200 上一拍已有累计基线
        t.last.insert(200, PidBytes { sent: 1_000, recv: 1_000 });
        let gen1 = HashMap::from([(200u32, 5_000u64)]);
        assert!(t.sync_instances(&gen1).is_empty(), "首次同步只记账，不算换代");
        assert_eq!(t.instances.get(&200).copied(), Some(5_000));

        // pid 200 被复用（启动时间 5_000 → 6_000）。同一拍 ETW 快照里仍是
        // 「上一代累计 + 新实例已经传的字节」——正是继承的味道。
        let gen2 = HashMap::from([(200u32, 6_000u64)]);
        let stale = PidBytes { sent: 900_000, recv: 800_000 };
        let tick = tick_with(&mut t, 1.0, Some(&gen2), &[(200, stale)]);
        assert_eq!(tick.reused_pids, vec![200], "启动时间变化必须被识别为换代");
        assert!(
            tick.rates.is_empty(),
            "换代这一拍必须整体丢弃：带着上一代累计的行会伪装成新实例的可信数据"
        );
        assert!(
            !t.last.contains_key(&200),
            "换代拍之后不留基线，下一拍必须按「无基线」重新起算"
        );

        // 下一拍：新实例自建进程以来的真实累计是 1_000 / 500
        let fresh = PidBytes { sent: 1_000, recv: 500 };
        let tick2 = tick_with(&mut t, 1.0, None, &[(200, fresh)]);
        assert_eq!(tick2.rates.len(), 1, "换代后的下一拍恢复出数");
        assert_eq!(
            (tick2.rates[0].sent_bps, tick2.rates[0].recv_bps),
            (0, 0),
            "新实例首笔只建基线，速率报 0"
        );
        assert_eq!(tick2.rates[0].sent_total, 1_000, "累计值是新一代自己的，不是旧累计");
        assert_eq!(
            tick2.rates[0].pid_start, 6_000,
            "读数必须打上新一代实例的启动时间，读取侧才能据此选行"
        );
        std::mem::forget(t);
    }

    /// session_id 随读数落库，且会话重建后与上一代不同。
    ///
    /// 库里的旧行要保留 180s（UI 查 60s，两代必然重叠），读取侧能区分两代的唯一
    /// 依据就是这个字段：会话重建后新一代的行必须打新会话号，否则旧会话的累计会
    /// 被算进新会话。
    #[test]
    fn session_id_is_carried_and_changes_on_rebuild() {
        // 上一代会话号取一个不可能与 NEXT_SESSION_ID 撞上的值（后者从 1 起）
        let old_session = 0xABCDu64;
        let mut t = tracer_with_session(true, old_session);
        t.last.insert(300, PidBytes::default());
        let start_times = HashMap::from([(300u32, 11_000u64)]);
        let tick = tick_with(&mut t, 1.0, Some(&start_times), &[(300, PidBytes { sent: 10, recv: 20 })]);
        assert_eq!(tick.rates.len(), 1);
        assert_eq!(tick.rates[0].session_id, old_session, "读数必须带上本会话号");
        std::mem::forget(t);

        // 会话重建（服务重启 / ETW 会话重开）：会话号由 NetSession::start_new 分配
        let rebuilt = NetSession::start_new();
        assert!(rebuilt.id != old_session, "重建后会话号必须与上一代不同");
        let mut t2 = tracer_with_session(true, rebuilt.id);
        t2.last.insert(300, PidBytes::default());
        let tick2 = tick_with(&mut t2, 1.0, Some(&start_times), &[(300, PidBytes { sent: 10, recv: 20 })]);
        assert_eq!(
            tick2.rates[0].session_id, rebuilt.id,
            "新会话的行必须打新会话号，旧行据此被读取侧排除"
        );
        assert!(
            tick2.rates[0].session_id != tick.rates[0].session_id,
            "两代会话号必须不同，否则旧行的累计会被算进新会话"
        );
        std::mem::forget(t2);
    }

    /// 取不到启动时间（进程表里没有该 pid）时必须写 0 = 未知，不能拿旧值顶替。
    #[test]
    fn pid_start_is_zero_when_unknown() {
        let mut t = tracer_with_session(true, 3);
        // 同步快照里没有它、定向补查也查不到（模拟刚退出 / 权限不足的进程）
        let ghost: u32 = 0xFFFF_FFFE;
        let tick = tick_with(&mut t, 1.0, None, &[(ghost, PidBytes { sent: 1, recv: 2 })]);
        assert_eq!(tick.rates.len(), 1);
        assert_eq!(
            tick.rates[0].pid_start, 0,
            "取不到启动时间必须写 0（未知实例），不能伪造成一个看似可信的值"
        );
        assert_eq!(tick.rates[0].sent_total, 1, "累计值照常上报，只标识位缺失");
        // 失败结果不能被缓存成 0：下一拍要能补上
        assert!(
            !t.instances.contains_key(&ghost),
            "查不到时不能往实例表里塞 0，否则后面永远补不上真实启动时间"
        );
        std::mem::forget(t);
    }

    /// 同步节拍之间新出现的进程：用定向补查拿到 pid_start，不必等下一次全表枚举。
    ///
    /// 否则新进程的行会长时间带 pid_start=0，读取侧按契约把它判为不可信而丢弃，
    /// 表现为「刚开的应用联网了但看不到流量」，最长持续一个同步周期（1 分钟）。
    #[test]
    fn unknown_instance_is_probed_without_full_enumeration() {
        let mut t = tracer_with_session(true, 5);
        let fresh_pid = 500u32;
        let probed = std::cell::RefCell::new(Vec::<u32>::new());
        let tick = tick_with_probe(
            &mut t,
            1.0,
            None,
            &[(fresh_pid, PidBytes { sent: 3, recv: 4 })],
            |pids: &[u32]| {
                probed.borrow_mut().extend_from_slice(pids);
                HashMap::from([(fresh_pid, 1_660_000_000u64)])
            },
        );
        assert_eq!(tick.rates.len(), 1);
        let probed_once = probed.borrow().clone();
        assert_eq!(
            probed_once,
            vec![fresh_pid],
            "只补查本拍缺少实例记录的 pid"
        );
        assert_eq!(
            tick.rates[0].pid_start, 1_660_000_000,
            "补查到的启动时间必须随本拍读数落库"
        );
        // 已经知道实例的 pid 不再重复补查（避免每拍都进 sysinfo）
        let probed2 = std::cell::RefCell::new(Vec::<u32>::new());
        let _ = tick_with_probe(
            &mut t,
            1.0,
            None,
            &[(fresh_pid, PidBytes { sent: 9, recv: 10 })],
            |pids: &[u32]| -> HashMap<u32, u64> {
                probed2.borrow_mut().extend_from_slice(pids);
                HashMap::new()
            },
        );
        let probed_again = probed2.borrow().clone();
        assert!(probed_again.is_empty(), "已知实例不该再触发定向补查");
        std::mem::forget(t);
    }

    /// 已知实例：pid_start 取自同步进来的进程表快照（不额外枚举进程）。
    ///
    /// 同时覆盖「本拍新出现、但已在全表快照里」的 pid：`sync_instances` 只给有累计
    /// 基线的 pid 记账，新 pid 它不记，但快照里本来就有答案，不该再去 sysinfo 查一遍
    /// （同步那一拍的全表枚举本身就是最贵的一项，能复用就复用）。
    #[test]
    fn pid_start_comes_from_synced_snapshot() {
        let mut t = tracer_with_session(true, 4);
        t.last.insert(400, PidBytes::default());
        let start_times = HashMap::from([
            (400u32, 1_650_000_000u64),
            (401u32, 1_650_000_500u64),
        ]);
        let tick = tick_with(
            &mut t,
            1.0,
            Some(&start_times),
            &[
                (400, PidBytes { sent: 7, recv: 8 }),
                (401, PidBytes { sent: 9, recv: 10 }),
            ],
        );
        let by_pid = |pid: u32| {
            tick.rates
                .iter()
                .find(|r| r.pid == pid)
                .expect("读数里必须有这个 pid")
        };
        assert_eq!(by_pid(400).pid_start, 1_650_000_000);
        assert_eq!(
            by_pid(401).pid_start, 1_650_000_500,
            "本拍新出现但已在全表快照里的 pid，也要直接拿到启动时间，不必等下一次同步"
        );
        std::mem::forget(t);
    }
}
