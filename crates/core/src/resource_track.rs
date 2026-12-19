use crate::resource_diag::{is_system_kernel_process, system_handle_ceiling};
use crate::resource_history::{HistoryTick, InstKey as HistKey, MinuteHistory, ProcSample};
use crate::types::ResourceTrackConfig;
use crate::win32::TableProcess;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_SLOTS: usize = 4096;
const MAX_POINTS: usize = 250_000;
// C2: 一次异常保留的进程上限。触发主体永远优先，其余角色按贡献排位，满了淘汰辅助进程。
const MAX_ACTORS: usize = 96;
const MAX_OPEN: usize = 32;
const NAME_CAP: usize = 16_384;

static NEXT_SESSION: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Pattern {
    Release = 1,
    Spike = 2,
    SustainedHigh = 3,
    SustainedGrowth = 4,
    SuspectedLeak = 5,
}

impl Pattern {
    fn as_str(self) -> &'static str {
        match self {
            Pattern::Release => "release",
            Pattern::Spike => "spike",
            Pattern::SustainedHigh => "sustained_high",
            Pattern::SustainedGrowth => "sustained_growth",
            Pattern::SuspectedLeak => "suspected_leak",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct InstKey {
    pid: u32,
    created_at: u64,
    generation: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SeriesPoint {
    pub ts_ms: i64,
    pub cpu_x100: Option<u32>,
    pub handles: Option<u32>,
    pub threads: Option<u32>,
    pub commit: Option<u64>,
    pub working_set: Option<u64>,
    pub private_working_set: Option<u64>,
    pub read_delta: Option<u64>,
    pub write_delta: Option<u64>,
    pub gap_before: bool,
}

#[derive(Clone, Debug)]
pub struct SysSeriesPoint {
    pub ts_ms: i64,
    pub handles: Option<u32>,
    pub avail_bytes: Option<u64>,
    pub commit_bytes: Option<u64>,
    pub gap_before: bool,
}

pub fn encode_process_series(points: &[SeriesPoint]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + points.len() * 24);
    out.extend_from_slice(b"P1");
    out.extend_from_slice(&(points.len().min(u16::MAX as usize) as u16).to_le_bytes());
    for p in points.iter().take(u16::MAX as usize) {
        out.extend_from_slice(&p.ts_ms.to_le_bytes());
        let mut mask = 0u16;
        if p.handles.is_some() { mask |= 1; }
        if p.threads.is_some() { mask |= 2; }
        if p.commit.is_some() { mask |= 4; }
        if p.working_set.is_some() { mask |= 8; }
        if p.private_working_set.is_some() { mask |= 16; }
        if p.cpu_x100.is_some() { mask |= 32; }
        if p.read_delta.is_some() { mask |= 64; }
        if p.write_delta.is_some() { mask |= 128; }
        if p.gap_before { mask |= 0x100; }
        out.extend_from_slice(&mask.to_le_bytes());
        if let Some(v) = p.handles { out.extend_from_slice(&v.to_le_bytes()); }
        if let Some(v) = p.threads { out.extend_from_slice(&v.to_le_bytes()); }
        if let Some(v) = p.commit { out.extend_from_slice(&v.to_le_bytes()); }
        if let Some(v) = p.working_set { out.extend_from_slice(&v.to_le_bytes()); }
        if let Some(v) = p.private_working_set { out.extend_from_slice(&v.to_le_bytes()); }
        if let Some(v) = p.cpu_x100 { out.extend_from_slice(&v.to_le_bytes()); }
        if let Some(v) = p.read_delta { out.extend_from_slice(&v.to_le_bytes()); }
        if let Some(v) = p.write_delta { out.extend_from_slice(&v.to_le_bytes()); }
    }
    out
}

pub fn decode_process_series(blob: &[u8]) -> Option<Vec<SeriesPoint>> {
    if blob.len() >= 2 && &blob[..2] == b"P1" {
        return decode_process_series_raw(blob);
    }
    // C2: 库里的新曲线是 zlib 包住的 P1，升级前的原始 P1 也要能读。
    let inflated = crate::resource_history::zlib_decompress(blob)?;
    decode_process_series_raw(&inflated)
}

fn decode_process_series_raw(blob: &[u8]) -> Option<Vec<SeriesPoint>> {
    if blob.len() < 4 || &blob[0..2] != b"P1" {
        return None;
    }
    let mut r = Rd { b: blob, i: 2 };
    let n = r.u16()? as usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let ts_ms = r.i64()?;
        let mask = r.u16()?;
        out.push(SeriesPoint {
            ts_ms,
            handles: if mask & 1 != 0 { Some(r.u32()?) } else { None },
            threads: if mask & 2 != 0 { Some(r.u32()?) } else { None },
            commit: if mask & 4 != 0 { Some(r.u64()?) } else { None },
            working_set: if mask & 8 != 0 { Some(r.u64()?) } else { None },
            private_working_set: if mask & 16 != 0 { Some(r.u64()?) } else { None },
            cpu_x100: if mask & 32 != 0 { Some(r.u32()?) } else { None },
            read_delta: if mask & 64 != 0 { Some(r.u64()?) } else { None },
            write_delta: if mask & 128 != 0 { Some(r.u64()?) } else { None },
            gap_before: mask & 0x100 != 0,
        });
    }
    Some(out)
}

pub fn encode_system_series(points: &[SysSeriesPoint]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + points.len() * 24);
    out.extend_from_slice(b"S1");
    out.extend_from_slice(&(points.len().min(u16::MAX as usize) as u16).to_le_bytes());
    for p in points.iter().take(u16::MAX as usize) {
        out.extend_from_slice(&p.ts_ms.to_le_bytes());
        let mut mask = 0u8;
        if p.handles.is_some() { mask |= 1; }
        if p.avail_bytes.is_some() { mask |= 2; }
        if p.commit_bytes.is_some() { mask |= 4; }
        if p.gap_before { mask |= 8; }
        out.push(mask);
        if let Some(v) = p.handles { out.extend_from_slice(&v.to_le_bytes()); }
        if let Some(v) = p.avail_bytes { out.extend_from_slice(&v.to_le_bytes()); }
        if let Some(v) = p.commit_bytes { out.extend_from_slice(&v.to_le_bytes()); }
    }
    out
}

pub fn decode_system_series(blob: &[u8]) -> Option<Vec<SysSeriesPoint>> {
    if blob.len() >= 2 && &blob[..2] == b"S1" {
        return decode_system_series_raw(blob);
    }
    let inflated = crate::resource_history::zlib_decompress(blob)?;
    decode_system_series_raw(&inflated)
}

fn decode_system_series_raw(blob: &[u8]) -> Option<Vec<SysSeriesPoint>> {
    if blob.len() < 4 || &blob[0..2] != b"S1" {
        return None;
    }
    let mut r = Rd { b: blob, i: 2 };
    let n = r.u16()? as usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let ts_ms = r.i64()?;
        let mask = r.u8()?;
        out.push(SysSeriesPoint {
            ts_ms,
            handles: if mask & 1 != 0 { Some(r.u32()?) } else { None },
            avail_bytes: if mask & 2 != 0 { Some(r.u64()?) } else { None },
            commit_bytes: if mask & 4 != 0 { Some(r.u64()?) } else { None },
            gap_before: mask & 8 != 0,
        });
    }
    Some(out)
}

struct Rd<'a> {
    b: &'a [u8],
    i: usize,
}

impl Rd<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let end = self.i.checked_add(n)?;
        let s = self.b.get(self.i..end)?;
        self.i = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> { Some(self.take(1)?[0]) }
    fn u16(&mut self) -> Option<u16> { Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?)) }
    fn u32(&mut self) -> Option<u32> { Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?)) }
    fn u64(&mut self) -> Option<u64> { Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?)) }
    fn i64(&mut self) -> Option<i64> { Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?)) }
}

#[derive(Clone, Debug)]
pub struct PersistSeries {
    pub pid: u32,
    pub created_at: u64,
    pub generation: u32,
    pub blob: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct PersistActor {
    pub pid: u32,
    pub created_at: u64,
    pub generation: u32,
    pub creation_known: bool,
    pub name: String,
    pub parent_pid: Option<u32>,
    pub parent_created_at: Option<u64>,
    pub parent_known: bool,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub role: String,
    pub parent_link: String,
    pub exited: bool,
    pub recovered: bool,
    pub born_in_window: bool,
    pub data_complete: bool,
    pub attribution: String,
    pub handles_start: Option<i64>,
    pub handles_peak: Option<i64>,
    pub handles_end: Option<i64>,
    pub handles_peak_ms: Option<i64>,
    pub handles_growth: Option<i64>,
    pub handles_released: Option<i64>,
    pub handles_released_on_exit: Option<i64>,
    pub commit_start: Option<i64>,
    pub commit_peak: Option<i64>,
    pub commit_end: Option<i64>,
    pub commit_peak_ms: Option<i64>,
    pub commit_growth: Option<i64>,
    pub commit_released: Option<i64>,
    pub commit_released_on_exit: Option<i64>,
    pub threads_start: Option<i64>,
    pub threads_peak: Option<i64>,
    pub threads_end: Option<i64>,
    pub threads_peak_ms: Option<i64>,
    pub threads_growth: Option<i64>,
    pub threads_released: Option<i64>,
    pub ws_start: Option<i64>,
    pub ws_peak: Option<i64>,
    pub ws_end: Option<i64>,
    pub private_ws_start: Option<i64>,
    pub private_ws_peak: Option<i64>,
    pub private_ws_end: Option<i64>,
    pub cpu_peak_x100: Option<i64>,
    pub tree_handles_peak: Option<i64>,
    pub tree_handles_peak_ms: Option<i64>,
    pub tree_handles_growth: Option<i64>,
    pub tree_commit_peak: Option<i64>,
    pub tree_commit_peak_ms: Option<i64>,
    pub tree_commit_growth: Option<i64>,
    pub rank_handles: Option<i64>,
    /// 这次异常真正触发的进程。树根和子进程角色不能拿来代替它。
    pub subject: bool,
    pub exe_path: Option<String>,
    pub file_version: Option<String>,
    pub process_role: String,
    pub framework: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PersistSnapshot {
    pub track_key: String,
    pub prev_track_key: Option<String>,
    pub started_ms: i64,
    pub triggered_ms: i64,
    pub last_triggered_ms: i64,
    pub peak_ms: Option<i64>,
    pub peak_metric: String,
    pub ended_ms: Option<i64>,
    pub recovered_ms: Option<i64>,
    pub coverage_start_ms: i64,
    pub coverage_end_ms: Option<i64>,
    pub kind: String,
    pub status: String,
    pub patterns_json: String,
    pub metrics_json: String,
    pub trigger_json: String,
    pub complete: bool,
    pub truncated: bool,
    pub segment_index: u32,
    pub sys_handles_start: Option<i64>,
    pub sys_handles_peak: Option<i64>,
    pub sys_handles_end: Option<i64>,
    pub sys_avail_start: Option<i64>,
    pub sys_avail_low: Option<i64>,
    pub sys_avail_end: Option<i64>,
    pub sys_commit_start: Option<i64>,
    pub sys_commit_peak: Option<i64>,
    pub sys_commit_end: Option<i64>,
    pub unattributed_handles: Option<i64>,
    pub updated_ms: i64,
    pub ever_sent: bool,
    pub actors: Vec<PersistActor>,
    pub series: Vec<PersistSeries>,
    pub system_series: Vec<u8>,
}

pub struct IngestInput<'a> {
    pub ts_ms: i64,
    pub processes_ok: bool,
    pub rows: &'a [TableProcess],
    pub cpu: &'a HashMap<u32, f32>,
    pub cpu_known: &'a HashSet<u32>,
    pub sys_handles: Option<u32>,
    pub sys_avail_bytes: Option<u64>,
    pub sys_commit_bytes: Option<u64>,
    pub process_count: u32,
}

const PT_NONE_U32: u32 = u32::MAX;
const PT_GAP_BIT: u32 = 1 << 30;
const PT_MEM_HI_MASK: u32 = 0x3FF; // 10 bits high + 32 bits low = 42-bit exact bytes (up to 4 TiB)

struct Pt {
    ts_ms: i64,
    commit_lo: u32,
    ws_lo: u32,
    private_ws_lo: u32,
    mem_hi_flags: u32,
    handles: u32,
    threads: u32,
    cpu_x100: u32,
    read_delta: u32,
    write_delta: u32,
}

impl Pt {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ts_ms: i64,
        cpu_x100: Option<u32>,
        handles: u32,
        threads: u32,
        commit: u64,
        ws: u64,
        private_ws: u64,
        read_delta: Option<u64>,
        write_delta: Option<u64>,
        gap_before: bool,
    ) -> Self {
        let pack_mem = |v: u64| -> (u32, u32) {
            let clamped = v.min((1u64 << 42) - 1);
            (clamped as u32, ((clamped >> 32) as u32) & PT_MEM_HI_MASK)
        };
        let (commit_lo, commit_hi) = pack_mem(commit);
        let (ws_lo, ws_hi) = pack_mem(ws);
        let (private_ws_lo, pws_hi) = pack_mem(private_ws);
        let mut mem_hi_flags = commit_hi | (ws_hi << 10) | (pws_hi << 20);
        if gap_before {
            mem_hi_flags |= PT_GAP_BIT;
        }
        let pack_opt_u64 = |v: Option<u64>| match v {
            Some(n) => n.min((PT_NONE_U32 - 1) as u64) as u32,
            None => PT_NONE_U32,
        };
        Self {
            ts_ms,
            commit_lo,
            ws_lo,
            private_ws_lo,
            mem_hi_flags,
            handles,
            threads,
            cpu_x100: cpu_x100.map_or(PT_NONE_U32, |v| v.min(PT_NONE_U32 - 1)),
            read_delta: pack_opt_u64(read_delta),
            write_delta: pack_opt_u64(write_delta),
        }
    }

    #[inline]
    fn commit(&self) -> u64 {
        ((self.mem_hi_flags & PT_MEM_HI_MASK) as u64) << 32 | self.commit_lo as u64
    }

    #[inline]
    fn ws(&self) -> u64 {
        (((self.mem_hi_flags >> 10) & PT_MEM_HI_MASK) as u64) << 32 | self.ws_lo as u64
    }

    #[inline]
    fn private_ws(&self) -> u64 {
        (((self.mem_hi_flags >> 20) & PT_MEM_HI_MASK) as u64) << 32 | self.private_ws_lo as u64
    }

    #[inline]
    fn gap_before(&self) -> bool {
        (self.mem_hi_flags & PT_GAP_BIT) != 0
    }

    #[inline]
    fn cpu_x100(&self) -> Option<u32> {
        (self.cpu_x100 != PT_NONE_U32).then_some(self.cpu_x100)
    }

    #[inline]
    fn read_delta(&self) -> Option<u64> {
        (self.read_delta != PT_NONE_U32).then_some(self.read_delta as u64)
    }

    #[inline]
    fn write_delta(&self) -> Option<u64> {
        (self.write_delta != PT_NONE_U32).then_some(self.write_delta as u64)
    }

    #[inline]
    fn same_metrics(&self, other: &Self) -> bool {
        self.commit_lo == other.commit_lo
            && self.ws_lo == other.ws_lo
            && self.private_ws_lo == other.private_ws_lo
            && (self.mem_hi_flags & !PT_GAP_BIT) == (other.mem_hi_flags & !PT_GAP_BIT)
            && self.handles == other.handles
            && self.threads == other.threads
            && self.cpu_x100 == other.cpu_x100
            && self.read_delta == other.read_delta
            && self.write_delta == other.write_delta
    }
}

struct Slot {
    key: InstKey,
    name_id: u32,
    parent_pid: Option<u32>,
    parent_created_at: Option<u64>,
    parent_known: bool,
    first_seen_ms: i64,
    last_seen_ms: i64,
    exited: bool,
    appeared: bool,
    free: bool,
    last_read: Option<u64>,
    last_write: Option<u64>,
    points: VecDeque<Pt>,
    anchor_ms: i64,
    anchor_handles: u32,
    anchor_commit: u64,
    anchor_threads: u32,
    up_handles: u32,
    up_commit: u32,
    up_threads: u32,
    high_windows: u32,
    high_anchor_ms: i64,
    max_handles: u32,
    max_commit: u64,
    first_handles: u32,
    data_gap: bool,
    exe_path: Option<String>,
    file_version: Option<String>,
    process_role: String,
    framework: Option<String>,
}

struct EvActor {
    key: InstKey,
    name_id: u32,
    parent_pid: Option<u32>,
    parent_created_at: Option<u64>,
    parent_known: bool,
    first_seen_ms: i64,
    last_seen_ms: i64,
    exited: bool,
    appeared: bool,
    subject: bool,
    series: Vec<SeriesPoint>,
    data_gap: bool,
    exe_path: Option<String>,
    file_version: Option<String>,
    process_role: String,
    framework: Option<String>,
}

struct OpenEvent {
    _local_id: u64,
    track_key: String,
    prev_track_key: Option<String>,
    started_ms: i64,
    first_triggered_ms: i64,
    last_triggered_ms: i64,
    ended_ms: Option<i64>,
    recovered_ms: Option<i64>,
    patterns: BTreeSet<Pattern>,
    metrics: BTreeSet<String>,
    roots: Vec<InstKey>,
    subjects: Vec<InstKey>,
    system: bool,
    actors: Vec<EvActor>,
    sys: Vec<SysSeriesPoint>,
    complete: bool,
    truncated: bool,
    segment_index: u32,
    last_flush_ms: i64,
    ever_sent: bool,
    dirty: bool,
    interrupted: bool,
    unattributed_handles: Option<i64>,
    saw_gap: bool,
    window_ms: u64,
    trigger_delta: i64,
    missing_subjects: u32,
    settle_until_ms: Option<i64>,
    stabilized: bool,
}

struct Trigger {
    pattern: Pattern,
    metric: &'static str,
    root: Option<InstKey>,
    subject: Option<InstKey>,
    system: bool,
    actors: Vec<InstKey>,
    window_ms: u64,
    delta: i64,
    unattributed: Option<i64>,
}

struct SysKeep {
    ts_ms: i64,
    handles: Option<u32>,
    avail: Option<u64>,
    commit: Option<u64>,
    process_count: u32,
    gap_before: bool,
}

fn hist_key(key: InstKey) -> HistKey {
    HistKey { pid: key.pid, created_at: key.created_at, generation: key.generation }
}

pub struct ResourceTracker {
    cfg: ResourceTrackConfig,
    session: u64,
    next_local: u64,
    names: Vec<String>,
    name_index: HashMap<String, u32>,
    slots: Vec<Slot>,
    free_list: Vec<usize>,
    live: HashMap<InstKey, usize>,
    sys: VecDeque<SysKeep>,
    events: Vec<OpenEvent>,
    outbound: Vec<PersistSnapshot>,
    last_ts: Option<i64>,
    primed: bool,
    broke: bool,
    overflow: u64,
    ring_capped: bool,
    generation_hint: HashMap<u32, u32>,
    last_gap: bool,
    version_cache: crate::win32::FileVersionCache,
    identity_override: Option<crate::win32::ProcessIdentity>,
}

impl ResourceTracker {
    pub fn new(cfg: ResourceTrackConfig) -> Self {
        let n = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
        // C2: 服务重启后 PID 可能被复用。事件键带上本次启动的纳秒时间和进程号，避免新事件覆盖旧事件。
        let boot = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let session = boot ^ ((std::process::id() as u64) << 32) ^ n.rotate_left(17);
        Self {
            cfg,
            session,
            next_local: 1,
            names: Vec::new(),
            name_index: HashMap::new(),
            slots: Vec::new(),
            free_list: Vec::new(),
            live: HashMap::new(),
            sys: VecDeque::new(),
            events: Vec::new(),
            outbound: Vec::new(),
            last_ts: None,
            primed: false,
            broke: false,
            overflow: 0,
            ring_capped: false,
            generation_hint: HashMap::new(),
            last_gap: false,
            version_cache: crate::win32::FileVersionCache::default(),
            identity_override: None,
        }
    }

    /// C2: 测试注入已经解析好的角色，不再打开真实进程，也不读取命令行。
    pub fn inject_identity(&mut self, identity: crate::win32::ProcessIdentity) {
        self.identity_override = Some(identity);
    }

    pub fn slot_count(&self) -> usize {
        self.slots.iter().filter(|s| !s.free).count()
    }

    pub fn open_count(&self) -> usize {
        self.events.len()
    }

    pub fn ingest(&mut self, input: IngestInput<'_>) {
        let max_gap = self.cfg.max_sample_gap_ms as i64;
        let gap = self.broke
            || self.last_ts.is_some_and(|prev| {
                let d = input.ts_ms - prev;
                d > max_gap || d < 0
            });
        if !input.processes_ok {
            self.broke = true;
            self.last_gap = true;
            self.push_sys(&input, true);
            self.mark_open_gap();
            self.last_ts = Some(input.ts_ms);
            self.flush_due(input.ts_ms);
            return;
        }
        self.ingest_rows(&input, gap);
        self.push_sys(&input, gap);
        self.evict(input.ts_ms);
        // C2: 采样中断时仍要评估新出生的进程。已经在跟踪的进程由各自的间隔判断挡住，不会把中断当成增长。
        let triggers = self.collect_triggers(input.ts_ms);
        self.absorb(triggers, input.ts_ms);
        if gap {
            self.mark_open_gap();
        }
        self.follow_open(gap);
        self.finish_events(input.ts_ms);
        self.flush_due(input.ts_ms);
        self.last_gap = gap;
        self.broke = false;
        self.primed = true;
        self.last_ts = Some(input.ts_ms);
    }

    pub fn feed_history(&self, hist: &mut MinuteHistory) -> Option<crate::resource_history::ClosedMinute> {
        let Some(ts) = self.last_ts else { return None };
        let mut gone = Vec::new();
        for slot in &self.slots {
            if slot.free {
                continue;
            }
            if slot.exited {
                gone.push(hist_key(slot.key));
            }
        }
        for key in &gone {
            hist.mark_exited(*key);
        }
        let mut procs = Vec::new();
        for slot in &self.slots {
            if slot.free || slot.exited || slot.last_seen_ms != ts {
                continue;
            }
            let Some(pt) = slot.points.back() else { continue };
            if pt.ts_ms != ts {
                continue;
            }
            procs.push(ProcSample {
                key: hist_key(slot.key),
                name: self.name_of(slot.name_id),
                parent_pid: slot.parent_pid,
                parent_created_at: slot.parent_created_at,
                parent_known: slot.parent_known,
                cpu_x100: pt.cpu_x100(),
                handles: Some(pt.handles),
                threads: Some(pt.threads),
                commit: Some(pt.commit()),
                working_set: Some(pt.ws()),
                private_ws: Some(pt.private_ws()),
                read_delta: pt.read_delta(),
                write_delta: pt.write_delta(),
                exe_path: slot.exe_path.clone(),
                file_version: slot.file_version.clone(),
                role: slot.process_role.clone(),
                framework: slot.framework.clone(),
            });
        }
        let sys = self.sys.back().filter(|s| s.ts_ms == ts);
        hist.push(&HistoryTick {
            ts_ms: ts,
            gap: self.last_gap,
            procs,
            sys_handles: sys.and_then(|s| s.handles).map(|v| u64::from(v)),
            sys_avail: sys.and_then(|s| s.avail),
            sys_commit: sys.and_then(|s| s.commit),
        })
    }

    pub fn take_snapshots(&mut self) -> Vec<PersistSnapshot> {
        std::mem::take(&mut self.outbound)
    }

    pub fn ack_sent(&mut self, keys: &[String]) {
        for ev in &mut self.events {
            if keys.iter().any(|k| k == &ev.track_key) {
                ev.ever_sent = true;
            }
        }
    }

    pub fn return_unsent(&mut self, snaps: Vec<PersistSnapshot>) {
        for snap in snaps {
            if self.outbound.iter().any(|s| s.track_key == snap.track_key) {
                continue;
            }
            self.enqueue(snap);
        }
    }

    pub fn shutdown(&mut self, ts_ms: i64) {
        for ev in &mut self.events {
            if ev.ended_ms.is_none() {
                ev.ended_ms = Some(ts_ms);
                ev.complete = false;
                ev.interrupted = true;
                ev.dirty = true;
                ev.last_flush_ms = 0;
                if ev.patterns.is_empty() {
                    ev.saw_gap = true;
                }
            }
        }
        self.flush_due(ts_ms);
    }

    fn intern(&mut self, name: &str) -> u32 {
        if let Some(id) = self.name_index.get(name) {
            return *id;
        }
        if self.names.len() >= NAME_CAP {
            self.ring_capped = true;
            return 0;
        }
        let id = self.names.len() as u32;
        self.names.push(name.to_string());
        self.name_index.insert(name.to_string(), id);
        id
    }

    fn name_of(&self, id: u32) -> String {
        self.names.get(id as usize).cloned().unwrap_or_default()
    }

    fn ingest_rows(&mut self, input: &IngestInput<'_>, gap: bool) {
        let mut seen: HashSet<InstKey> = HashSet::new();
        for row in input.rows {
            let key = self.key_for(row.pid, row.created_at);
            seen.insert(key);
            let cpu = if input.cpu_known.contains(&row.pid) {
                input.cpu.get(&row.pid).map(|v| (*v * 100.0).round().max(0.0) as u32)
            } else {
                None
            };
            if let Some(idx) = self.live.get(&key).copied() {
                self.push_point(idx, input.ts_ms, row, cpu, gap);
            } else if let Some(idx) = self.alloc(key, row, input.ts_ms) {
                // C2: 创建时间晚于上一拍的进程是这中间才出现的。采样中断不能把它已经拿着的资源当成没有增长。
                let appeared = self.primed && (!gap || born_since(row.created_at, self.last_ts));
                self.slots[idx].appeared = appeared;
                self.push_point(idx, input.ts_ms, row, cpu, gap);
            }
        }
        let missing: Vec<InstKey> = self
            .live
            .keys()
            .copied()
            .filter(|k| !seen.contains(k))
            .collect();
        for key in missing {
            if let Some(idx) = self.live.get(&key).copied() {
                self.slots[idx].exited = true;
            }
        }
        self.refresh_parents(input.ts_ms);
    }

    fn refresh_parents(&mut self, ts: i64) {
        let keys: Vec<InstKey> = self.live.keys().copied().collect();
        for key in keys {
            let Some(idx) = self.live.get(&key).copied() else { continue };
            if self.slots[idx].parent_known || self.slots[idx].exited {
                continue;
            }
            let Some(pid) = self.slots[idx].parent_pid else { continue };
            let created = self.slots[idx].key.created_at;
            let first_seen = self.slots[idx].first_seen_ms;
            let (parent_pid, parent_created_at, known) = self.resolve_parent(pid, created, first_seen, ts);
            if !known {
                continue;
            }
            if let Some(created) = parent_created_at {
                if (InstKey { pid, created_at: created, generation: 0 }) == key {
                    continue;
                }
            }
            self.slots[idx].parent_pid = parent_pid;
            self.slots[idx].parent_created_at = parent_created_at;
            self.slots[idx].parent_known = true;
        }
    }

    fn key_for(&mut self, pid: u32, created_at: u64) -> InstKey {
        if created_at != 0 {
            return InstKey { pid, created_at, generation: 0 };
        }
        if let Some((key, _)) = self.live.iter().find(|(k, _)| k.pid == pid && k.created_at == 0) {
            return *key;
        }
        let generation = self.generation_hint.get(&pid).copied().unwrap_or(0) + 1;
        self.generation_hint.insert(pid, generation);
        InstKey { pid, created_at: 0, generation }
    }

    fn alloc(&mut self, key: InstKey, row: &TableProcess, ts: i64) -> Option<usize> {
        if self.live.len() >= MAX_SLOTS {
            self.ring_capped = true;
            return None;
        }
        let (parent_pid, parent_created_at, parent_known) = self.resolve_parent(row.parent_pid, row.created_at, ts, ts);
        let name_id = self.intern(&row.name);
        let ident = if let Some(fixed) = &self.identity_override {
            fixed.clone()
        } else {
            crate::win32::query_process_identity(key.pid, &mut self.version_cache)
        };
        let slot = Slot {
            key,
            name_id,
            parent_pid,
            parent_created_at,
            parent_known,
            first_seen_ms: ts,
            last_seen_ms: ts,
            exited: false,
            appeared: false,
            free: false,
            last_read: None,
            last_write: None,
            points: VecDeque::new(),
            anchor_ms: ts,
            anchor_handles: row.handle_count,
            anchor_commit: row.commit_bytes,
            anchor_threads: row.thread_count,
            up_handles: 0,
            up_commit: 0,
            up_threads: 0,
            high_windows: 0,
            high_anchor_ms: ts,
            max_handles: row.handle_count,
            max_commit: row.commit_bytes,
            first_handles: row.handle_count,
            data_gap: false,
            exe_path: ident.exe_path,
            file_version: ident.file_version,
            process_role: ident.role,
            framework: ident.framework,
        };
        let idx = if let Some(i) = self.free_list.pop() {
            self.slots[i] = slot;
            i
        } else {
            self.slots.push(slot);
            self.slots.len() - 1
        };
        self.live.insert(key, idx);
        Some(idx)
    }

    fn resolve_parent(&self, parent_pid: u32, child_created_at: u64, child_first_seen_ms: i64, now: i64) -> (Option<u32>, Option<u64>, bool) {
        if parent_pid == 0 {
            return (None, None, false);
        }
        let mut best: Option<&Slot> = None;
        for slot in &self.slots {
            if slot.free || slot.key.pid != parent_pid {
                continue;
            }
            // C2: PID 会被复用。父进程必须早于子进程出现且当时还活着，否则宁可不归因。
            if slot.first_seen_ms > child_first_seen_ms {
                continue;
            }
            if child_created_at != 0 && slot.key.created_at != 0 && slot.key.created_at > child_created_at {
                continue;
            }
            if slot.exited && slot.last_seen_ms < child_first_seen_ms {
                continue;
            }
            if best.is_none_or(|b| slot.last_seen_ms >= b.last_seen_ms) {
                best = Some(slot);
            }
        }
        if let Some(slot) = best {
            let fresh = !slot.exited || now - slot.last_seen_ms <= self.cfg.max_sample_gap_ms as i64;
            if fresh && slot.key.created_at != 0 {
                return (Some(parent_pid), Some(slot.key.created_at), true);
            }
            if fresh && slot.key.created_at == 0 {
                return (Some(parent_pid), None, false);
            }
        }
        (Some(parent_pid), None, false)
    }

    fn push_point(&mut self, idx: usize, ts: i64, row: &TableProcess, cpu: Option<u32>, gap: bool) {
        let slot = &mut self.slots[idx];
        let read_delta = match slot.last_read {
            Some(prev) if row.read_bytes >= prev => Some(row.read_bytes - prev),
            Some(_) => None,
            None => None,
        };
        let write_delta = match slot.last_write {
            Some(prev) if row.write_bytes >= prev => Some(row.write_bytes - prev),
            Some(_) => None,
            None => None,
        };
        slot.last_read = Some(row.read_bytes);
        slot.last_write = Some(row.write_bytes);
        if gap {
            slot.data_gap = true;
        }
        slot.last_seen_ms = ts;
        slot.exited = false;
        slot.max_handles = slot.max_handles.max(row.handle_count);
        slot.max_commit = slot.max_commit.max(row.commit_bytes);
        if let Some(back) = slot.points.back_mut() {
            if back.ts_ms == ts {
                let gap_before = gap || back.gap_before();
                *back = Pt::new(
                    ts,
                    cpu,
                    row.handle_count,
                    row.thread_count,
                    row.commit_bytes,
                    row.working_set,
                    row.private_working_set,
                    read_delta,
                    write_delta,
                    gap_before,
                );
                return;
            }
        }
        let pt = Pt::new(
            ts,
            cpu,
            row.handle_count,
            row.thread_count,
            row.commit_bytes,
            row.working_set,
            row.private_working_set,
            read_delta,
            write_delta,
            gap,
        );
        let len = slot.points.len();
        if !gap && len >= 2 {
            let prev = &slot.points[len - 1];
            let prev2 = &slot.points[len - 2];
            let max_span = (self.cfg.max_sample_gap_ms as i64).min(5_000);
            if !prev.gap_before()
                && prev.same_metrics(&pt)
                && prev2.same_metrics(&pt)
                && ts.saturating_sub(prev2.ts_ms) <= max_span
            {
                slot.points[len - 1].ts_ms = ts;
                return;
            }
        }
        slot.points.push_back(pt);
    }

    fn push_sys(&mut self, input: &IngestInput<'_>, gap: bool) {
        if let Some(back) = self.sys.back_mut() {
            if back.ts_ms == input.ts_ms {
                back.handles = input.sys_handles;
                back.avail = input.sys_avail_bytes;
                back.commit = input.sys_commit_bytes;
                back.process_count = input.process_count;
                back.gap_before = gap || back.gap_before;
                return;
            }
        }
        self.sys.push_back(SysKeep {
            ts_ms: input.ts_ms,
            handles: input.sys_handles,
            avail: input.sys_avail_bytes,
            commit: input.sys_commit_bytes,
            process_count: input.process_count,
            gap_before: gap,
        });
    }

    fn evict(&mut self, now: i64) {
        let keep = now - self.cfg.retain_secs as i64 * 1000;
        for slot in &mut self.slots {
            if slot.free {
                continue;
            }
            while slot.points.front().is_some_and(|p| p.ts_ms < keep) {
                slot.points.pop_front();
            }
        }
        while self.sys.front().is_some_and(|p| p.ts_ms < keep) {
            self.sys.pop_front();
        }
        let stale: Vec<InstKey> = self
            .slots
            .iter()
            .filter(|s| !s.free && s.exited && s.points.is_empty() && s.last_seen_ms < keep)
            .map(|s| s.key)
            .collect();
        for key in stale {
            self.free_key(key);
        }
        let mut guard = 0;
        while self.point_count() > MAX_POINTS && guard < 10_000 {
            guard += 1;
            let victim = self
                .slots
                .iter()
                .enumerate()
                .filter(|(_, s)| !s.free && s.exited && s.points.len() > 1)
                .min_by_key(|(_, s)| s.points.front().map(|p| p.ts_ms).unwrap_or(i64::MAX))
                .map(|(i, _)| i);
            let Some(idx) = victim else { break };
            self.slots[idx].points.pop_front();
            self.ring_capped = true;
        }
    }

    fn point_count(&self) -> usize {
        self.slots.iter().filter(|s| !s.free).map(|s| s.points.len()).sum()
    }

    fn free_key(&mut self, key: InstKey) {
        let Some(idx) = self.live.remove(&key) else { return };
        let slot = &mut self.slots[idx];
        slot.free = true;
        slot.points = VecDeque::new();
        slot.exe_path = None;
        slot.file_version = None;
        slot.process_role = String::new();
        slot.framework = None;
        self.free_list.push(idx);
        if self.generation_hint.len() > MAX_SLOTS {
            let live_pids: HashSet<u32> = self.live.keys().map(|k| k.pid).collect();
            self.generation_hint.retain(|pid, _| live_pids.contains(pid));
            self.generation_hint.shrink_to(self.generation_hint.len().max(512));
        }
    }

    fn collect_triggers(&mut self, now: i64) -> Vec<Trigger> {
        let mut triggers = Vec::new();
        let cfg = self.cfg.clone();
        if let Some((delta, span)) = self.sys_delta(|s| s.handles.map(|v| v as i64), now, cfg.system_handle_window_ms) {
            if span >= 1000 && delta >= cfg.system_handle_growth as i64 {
                let (actors, unattr) = self.explain_handles(now, cfg.system_handle_window_ms, true);
                triggers.push(Trigger {
                    pattern: Pattern::Spike,
                    metric: "system_handles",
                    root: None,
                    subject: None,
                    system: true,
                    actors,
                    window_ms: cfg.system_handle_window_ms,
                    delta,
                    unattributed: unattr,
                });
            }
            if span >= 1000 && delta <= -(cfg.system_handle_drop as i64) {
                let (actors, unattr) = self.explain_handles(now, cfg.system_handle_drop_window_ms, false);
                triggers.push(Trigger {
                    pattern: Pattern::Release,
                    metric: "system_handles",
                    root: None,
                    subject: None,
                    system: true,
                    actors,
                    window_ms: cfg.system_handle_drop_window_ms,
                    delta,
                    unattributed: unattr,
                });
            }
        }
        if let Some((delta, span)) = self.sys_delta(|s| s.avail.map(|v| v as i64), now, cfg.system_avail_window_ms) {
            if span >= 1000 && -delta >= cfg.system_avail_drop_bytes as i64 {
                let actors = self.top_commit_gainers(now, cfg.system_avail_window_ms);
                triggers.push(Trigger {
                    pattern: Pattern::Spike,
                    metric: "system_available_memory",
                    root: None,
                    subject: None,
                    system: true,
                    actors,
                    window_ms: cfg.system_avail_window_ms,
                    delta: -delta,
                    unattributed: None,
                });
            }
        }
        let keys: Vec<InstKey> = self.live.keys().copied().collect();
        let mut process_hit: HashSet<InstKey> = HashSet::new();
        let mut commit_hit: HashSet<InstKey> = HashSet::new();
        for key in keys {
            let Some(idx) = self.live.get(&key).copied() else { continue };
            if self.slots[idx].exited || self.slots[idx].points.back().map(|p| p.ts_ms) != Some(now) {
                continue;
            }
            self.roll_sustained(idx, now);
            let name = self.name_of(self.slots[idx].name_id);
            let system = is_system_kernel_process(key.pid, &name);
            if let Some((delta, span)) = self.slot_delta(idx, now, cfg.process_handle_window_ms, |p| p.handles as i64) {
                let fire = span >= 1000 && delta >= cfg.process_handle_growth as i64 && !system;
                let sys_fire = span >= 1000 && delta >= cfg.system_handle_growth as i64 && system;
                if fire || sys_fire {
                    process_hit.insert(key);
                    triggers.push(self.process_trigger(key, Pattern::Spike, "process_handles", cfg.process_handle_window_ms, delta));
                }
            }
            if let Some((delta, span)) = self.slot_delta(idx, now, cfg.process_commit_window_ms, |p| p.commit() as i64) {
                if span >= 1000 && delta >= cfg.process_commit_growth_bytes as i64 {
                    commit_hit.insert(key);
                    triggers.push(self.process_trigger(key, Pattern::Spike, "process_commit", cfg.process_commit_window_ms, delta));
                }
            }
            if let Some((delta, span)) = self.slot_delta(idx, now, cfg.process_thread_window_ms, |p| p.threads as i64) {
                if span >= 1000 && delta >= cfg.process_thread_growth as i64 && !system {
                    triggers.push(self.process_trigger(key, Pattern::Spike, "process_threads", cfg.process_thread_window_ms, delta));
                }
            }
            let up_h = self.slots[idx].up_handles;
            let up_c = self.slots[idx].up_commit;
            let up_t = self.slots[idx].up_threads;
            let high_windows = self.slots[idx].high_windows;
            let handles_now = self.slots[idx].points.back().map(|p| p.handles).unwrap_or(0);
            let max_h = self.slots[idx].max_handles;
            if up_h >= cfg.sustained_windows && !system {
                let near = handles_now.saturating_mul(10) >= max_h.saturating_mul(8);
                let pattern = if near { Pattern::SuspectedLeak } else { Pattern::SustainedGrowth };
                triggers.push(self.process_trigger(key, pattern, "process_handles", cfg.sustained_window_ms, up_h as i64));
            }
            if up_c >= cfg.sustained_windows {
                triggers.push(self.process_trigger(key, Pattern::SustainedGrowth, "process_commit", cfg.sustained_window_ms, up_c as i64));
            }
            if up_t >= cfg.sustained_windows && !system {
                triggers.push(self.process_trigger(key, Pattern::SustainedGrowth, "process_threads", cfg.sustained_window_ms, up_t as i64));
            }
            if high_windows >= cfg.sustained_windows && up_h == 0 {
                triggers.push(self.process_trigger(key, Pattern::SustainedHigh, "process_handles", cfg.sustained_window_ms, handles_now as i64));
            }
        }
        let roots = self.group_roots();
        for (root, members) in roots {
            if !members.iter().any(|k| process_hit.contains(k)) {
                if let Some(delta) = self.tree_handle_delta(&members, now, cfg.process_handle_window_ms) {
                    if delta >= cfg.app_handle_growth as i64 {
                        let actors = self.group_actors(root, &members);
                        triggers.push(Trigger {
                            pattern: Pattern::Spike,
                            metric: "app_handles",
                            root: Some(root),
                            subject: Some(root),
                            system: false,
                            actors,
                            window_ms: cfg.process_handle_window_ms,
                            delta,
                            unattributed: None,
                        });
                    }
                }
            }
            if !members.iter().any(|k| commit_hit.contains(k)) {
                if let Some(delta) = self.tree_commit_delta(&members, now, cfg.process_commit_window_ms) {
                    if delta >= cfg.app_commit_growth_bytes as i64 {
                        let actors = self.group_actors(root, &members);
                        triggers.push(Trigger {
                            pattern: Pattern::Spike,
                            metric: "app_commit",
                            root: Some(root),
                            subject: Some(root),
                            system: false,
                            actors,
                            window_ms: cfg.process_commit_window_ms,
                            delta,
                            unattributed: None,
                        });
                    }
                }
            }
        }
        triggers
    }

    fn group_actors(&self, root: InstKey, members: &[InstKey]) -> Vec<InstKey> {
        let mut actors = members.to_vec();
        actors.extend(self.ancestor_keys(root));
        actors.sort_by_key(|k| (k.pid, k.created_at, k.generation));
        actors.dedup();
        actors
    }

    fn roll_sustained(&mut self, idx: usize, now: i64) {
        let window = self.cfg.sustained_window_ms as i64;
        let step_h = (self.cfg.process_handle_growth / self.cfg.sustained_windows.max(1)).max(1);
        let step_c = (self.cfg.process_commit_growth_bytes / self.cfg.sustained_windows.max(1) as u64).max(1);
        let step_t = (self.cfg.process_thread_growth / self.cfg.sustained_windows.max(1)).max(1);
        let Some(cur) = self.slots[idx].points.back() else { return };
        let handles = cur.handles;
        let commit = cur.commit();
        let threads = cur.threads;
        let anchor_ms = self.slots[idx].anchor_ms;
        if now - anchor_ms < window {
            return;
        }
        let dh = handles as i64 - self.slots[idx].anchor_handles as i64;
        let dc = commit as i64 - self.slots[idx].anchor_commit as i64;
        let dt = threads as i64 - self.slots[idx].anchor_threads as i64;
        // C2: 计数器只表示「连续每个窗口都在涨」。一旦增长停下（哪怕高位稳定）就清零，
        // 否则初始化/缓存预热后长期稳定的软件会被反复标成持续增长或疑似泄漏。
        if dh >= step_h as i64 {
            self.slots[idx].up_handles = self.slots[idx].up_handles.saturating_add(1);
        } else {
            self.slots[idx].up_handles = 0;
        }
        if dc >= step_c as i64 {
            self.slots[idx].up_commit = self.slots[idx].up_commit.saturating_add(1);
        } else {
            self.slots[idx].up_commit = 0;
        }
        if dt >= step_t as i64 {
            self.slots[idx].up_threads = self.slots[idx].up_threads.saturating_add(1);
        } else {
            self.slots[idx].up_threads = 0;
        }
        self.slots[idx].anchor_handles = handles;
        self.slots[idx].anchor_commit = commit;
        self.slots[idx].anchor_threads = threads;
        self.slots[idx].anchor_ms = now;
        let name = self.name_of(self.slots[idx].name_id);
        let system = is_system_kernel_process(self.slots[idx].key.pid, &name);
        let count = self.sys.back().map(|s| s.process_count).unwrap_or(0);
        // C2/C6: 高位判定和进程自己刚出现时的基线比，增长后长期稳定才能被单独识别；
        // System 的日常高句柄继续走进程数换算的天花板，不会误报。
        let high = if system {
            let ceiling = system_handle_ceiling(count.max(1) as usize, self.cfg.process_handle_high);
            handles >= ceiling
        } else {
            handles >= self.cfg.process_handle_high
                && handles >= self.slots[idx].first_handles.saturating_add(step_h)
        };
        if now - self.slots[idx].high_anchor_ms >= window {
            if high {
                self.slots[idx].high_windows = self.slots[idx].high_windows.saturating_add(1);
            } else {
                self.slots[idx].high_windows = 0;
            }
            self.slots[idx].high_anchor_ms = now;
        }
    }

    fn process_trigger(&self, key: InstKey, pattern: Pattern, metric: &'static str, window_ms: u64, delta: i64) -> Trigger {
        let root = self.walk_root(key);
        let mut actors = self.ancestor_keys(key);
        if !actors.contains(&key) {
            actors.push(key);
        }
        Trigger {
            pattern,
            metric,
            root: Some(root),
            subject: Some(key),
            system: false,
            actors,
            window_ms,
            delta,
            unattributed: None,
        }
    }

    fn walk_root(&self, start: InstKey) -> InstKey {
        let mut cur = start;
        for _ in 0..32 {
            let Some(slot) = self.slot_ref(cur) else { break };
            if !slot.parent_known {
                break;
            }
            let (Some(pid), Some(created)) = (slot.parent_pid, slot.parent_created_at) else { break };
            let parent = InstKey { pid, created_at: created, generation: 0 };
            if parent == cur || self.slot_ref(parent).is_none() {
                break;
            }
            cur = parent;
        }
        cur
    }

    fn ancestor_keys(&self, start: InstKey) -> Vec<InstKey> {
        let mut out = vec![start];
        let mut cur = start;
        for _ in 0..32 {
            let Some(slot) = self.slot_ref(cur) else { break };
            if !slot.parent_known {
                break;
            }
            let (Some(pid), Some(created)) = (slot.parent_pid, slot.parent_created_at) else { break };
            let parent = InstKey { pid, created_at: created, generation: 0 };
            if parent == cur || out.contains(&parent) {
                break;
            }
            out.push(parent);
            cur = parent;
        }
        out
    }

    fn slot_ref(&self, key: InstKey) -> Option<&Slot> {
        let idx = *self.live.get(&key)?;
        let slot = self.slots.get(idx)?;
        (!slot.free).then_some(slot)
    }

    fn group_roots(&self) -> Vec<(InstKey, Vec<InstKey>)> {
        let mut groups: HashMap<InstKey, Vec<InstKey>> = HashMap::new();
        let keys: Vec<InstKey> = self.live.keys().copied().collect();
        for key in keys {
            let root = self.walk_root(key);
            groups.entry(root).or_default().push(key);
        }
        groups.into_iter().collect()
    }

    fn tree_handle_delta(&self, members: &[InstKey], now: i64, window_ms: u64) -> Option<i64> {
        let mut then_sum = 0i64;
        let mut now_sum = 0i64;
        for key in members {
            let slot = self.slot_ref(*key)?;
            let (delta, span) = self.slot_delta_ref(slot, now, window_ms, |p| p.handles as i64)?;
            if span < 1000 {
                return None;
            }
            let cur = slot.points.back()?.handles as i64;
            now_sum += cur;
            then_sum += cur - delta;
        }
        Some(now_sum - then_sum)
    }

    fn tree_commit_delta(&self, members: &[InstKey], now: i64, window_ms: u64) -> Option<i64> {
        let mut delta_sum = 0i64;
        for key in members {
            let slot = self.slot_ref(*key)?;
            let (delta, span) = self.slot_delta_ref(slot, now, window_ms, |p| p.commit() as i64)?;
            if span < 1000 {
                return None;
            }
            delta_sum += delta;
        }
        Some(delta_sum)
    }

    fn absorb(&mut self, triggers: Vec<Trigger>, now: i64) {
        for trig in triggers {
            if trig.actors.is_empty() && trig.root.is_none() && trig.subject.is_none() && !trig.system {
                continue;
            }
            if let Some(idx) = self.find_merge(&trig, now) {
                self.merge_trigger(idx, &trig, now);
            } else {
                if self.open_event_count() >= MAX_OPEN {
                    // C2: 开事件数满了也不能把无关异常折进别人的事件，否则触发主体会彻底丢失。
                    self.close_oldest(now);
                }
                self.open_event(&trig, now);
            }
        }
    }

    fn open_event_count(&self) -> usize {
        self.events.iter().filter(|ev| ev.ended_ms.is_none()).count()
    }


    fn close_oldest(&mut self, now: i64) {
        let oldest = self
            .events
            .iter()
            .enumerate()
            .filter(|(_, ev)| ev.ended_ms.is_none())
            .min_by_key(|(_, ev)| ev.first_triggered_ms)
            .map(|(i, _)| i);
        if let Some(idx) = oldest {
            // C2: 触发主体还没记录退出时不能就此丢掉事件，否则进程稍后退出释放的资源永远看不到了。
            // 保留事件继续跟踪退出状态，但不再占用开事件名额，并在一段有限时间内收尾。
            let tracking = self.events[idx]
                .actors
                .iter()
                .any(|a| a.subject && !a.exited);
            let ev = &mut self.events[idx];
            ev.ended_ms = Some(now);
            ev.recovered_ms = None;
            ev.truncated = true;
            ev.complete = false;
            ev.dirty = true;
            if tracking {
                ev.settle_until_ms =
                    Some(now + self.cfg.post_secs.max(1) as i64 * 1000);
            }
        }
        self.flush_due(now);
    }

    fn find_merge(&self, trig: &Trigger, now: i64) -> Option<usize> {
        let gap = self.cfg.merge_gap_ms as i64;
        self.events.iter().position(|ev| {
            let fresh = ev.ended_ms.is_none() || now - ev.last_triggered_ms <= gap;
            if !fresh {
                return false;
            }
            // C2: 只有同一个触发主体的后续变化才并进原事件。
            // 共同启动者、系统快照里顺带出现的进程，都不能把两次异常折成一次。
            match trig.subject {
                Some(subject) => ev.subjects.contains(&subject),
                None => {
                    trig.system
                        && ev.system
                        && ev.subjects.is_empty()
                        && ev.metrics.iter().any(|metric| metric_kind(metric) == metric_kind(trig.metric))
                }
            }
        })
    }

    fn open_event(&mut self, trig: &Trigger, now: i64) {
        let local_id = self.next_local;
        self.next_local += 1;
        let track_key = format!("{:016x}-{:016x}", self.session, local_id);
        let started = self.window_start(now);
        let mut ev = OpenEvent {
            _local_id: local_id,
            track_key,
            prev_track_key: None,
            started_ms: started,
            first_triggered_ms: now,
            last_triggered_ms: now,
            ended_ms: None,
            recovered_ms: None,
            patterns: BTreeSet::new(),
            metrics: BTreeSet::new(),
            roots: Vec::new(),
            subjects: trig.subject.into_iter().collect(),
            system: trig.system,
            actors: Vec::new(),
            sys: Vec::new(),
            complete: !self.ring_capped && self.overflow == 0,
            truncated: false,
            segment_index: 0,
            last_flush_ms: 0,
            ever_sent: false,
            dirty: true,
            interrupted: false,
            unattributed_handles: trig.unattributed,
            saw_gap: false,
            window_ms: trig.window_ms,
            trigger_delta: trig.delta,
            missing_subjects: 0,
            settle_until_ms: None,
            stabilized: false,
        };
        ev.patterns.insert(trig.pattern);
        ev.metrics.insert(trig.metric.to_string());
        if let Some(root) = trig.root {
            ev.roots.push(root);
        }
        self.copy_sys_into(&mut ev, started);
        let keys = self.trigger_actor_order(trig);
        for (key, subject) in keys {
            if let Some(actor) = self.build_actor(key, started, subject) {
                push_actor(&mut ev, actor);
            }
        }
        self.events.push(ev);
    }

    fn trigger_actor_order(&self, trig: &Trigger) -> Vec<(InstKey, bool)> {
        let mut out: Vec<(InstKey, bool)> = Vec::new();
        let mut push = |key: InstKey, subject: bool| {
            if !out.iter().any(|(k, _)| *k == key) {
                out.push((key, subject));
            }
        };
        if let Some(subject) = trig.subject {
            push(subject, true);
        }
        if let Some(root) = trig.root {
            push(root, false);
        }
        for key in &trig.actors {
            push(*key, Some(*key) == trig.subject);
            for anc in self.ancestor_keys(*key) {
                push(anc, Some(anc) == trig.subject);
            }
        }
        out
    }

    fn merge_trigger(&mut self, idx: usize, trig: &Trigger, now: i64) {
        let old_started = self.events[idx].started_ms;
        let new_started = self.window_start(now).min(old_started);
        self.events[idx].patterns.insert(trig.pattern);
        self.events[idx].metrics.insert(trig.metric.to_string());
        self.events[idx].dirty = true;
        self.events[idx].last_flush_ms = 0;
        // C2: 最近两分钟已经走平时，高位或出生时的重复触发不再把上次触发时刻往后推，否则自动结案永远等不到。
        let quiet = plateau_metrics_stable(&self.events[idx], now)
            && matches!(trig.pattern, Pattern::SustainedHigh | Pattern::Spike);
        if !quiet {
            self.events[idx].last_triggered_ms = now;
        }
        if self.events[idx].window_ms < trig.window_ms {
            self.events[idx].window_ms = trig.window_ms;
        }
        if trig.delta.abs() > self.events[idx].trigger_delta.abs() {
            self.events[idx].trigger_delta = trig.delta;
        }
        if trig.unattributed.is_some() {
            self.events[idx].unattributed_handles = trig.unattributed;
        }
        if let Some(root) = trig.root {
            if !self.events[idx].roots.contains(&root) {
                self.events[idx].roots.push(root);
            }
        }
        if let Some(subject) = trig.subject {
            if !self.events[idx].subjects.contains(&subject) {
                self.events[idx].subjects.push(subject);
            }
        }
        if new_started < old_started {
            self.events[idx].started_ms = new_started;
            let sys_points: Vec<SysSeriesPoint> = self
                .sys
                .iter()
                .filter(|s| s.ts_ms >= new_started)
                .map(|s| SysSeriesPoint {
                    ts_ms: s.ts_ms,
                    handles: s.handles,
                    avail_bytes: s.avail,
                    commit_bytes: s.commit,
                    gap_before: s.gap_before,
                })
                .collect();
            let older: Vec<(InstKey, Vec<SeriesPoint>)> = self.events[idx]
                .actors
                .iter()
                .map(|a| {
                    let points = self
                        .slot_ref(a.key)
                        .map(|slot| {
                            slot.points
                                .iter()
                                .filter(|p| p.ts_ms >= new_started && p.ts_ms < old_started)
                                .map(point_from)
                                .collect()
                        })
                        .unwrap_or_default();
                    (a.key, points)
                })
                .collect();
            self.events[idx].sys = sys_points;
            for (key, points) in older {
                if let Some(actor) = self.events[idx].actors.iter_mut().find(|a| a.key == key) {
                    if !points.is_empty() {
                        let mut merged = points;
                        merged.append(&mut actor.series);
                        actor.series = merged;
                    }
                }
            }
        }
        let keys = self.trigger_actor_order(trig);
        let built: Vec<Option<EvActor>> = keys
            .iter()
            .map(|(key, subject)| self.build_actor(*key, self.events[idx].started_ms, *subject))
            .collect();
        for actor in built.into_iter().flatten() {
            push_actor(&mut self.events[idx], actor);
        }
    }

    fn build_actor(&self, key: InstKey, started: i64, subject: bool) -> Option<EvActor> {
        let slot = self.slot_ref(key)?;
        Some(EvActor {
            key,
            name_id: slot.name_id,
            parent_pid: slot.parent_pid,
            parent_created_at: slot.parent_created_at,
            parent_known: slot.parent_known,
            first_seen_ms: slot.first_seen_ms,
            last_seen_ms: slot.last_seen_ms,
            exited: slot.exited,
            // C2: 只有在这个事件的历史窗口内出生的进程才算「从 0 涨上来」。
            appeared: slot.appeared && slot.first_seen_ms >= started,
            subject,
            series: slot
                .points
                .iter()
                .filter(|p| p.ts_ms >= started)
                .map(point_from)
                .collect(),
            data_gap: slot.data_gap,
            exe_path: slot.exe_path.clone(),
            file_version: slot.file_version.clone(),
            process_role: slot.process_role.clone(),
            framework: slot.framework.clone(),
        })
    }

    fn copy_sys_into(&self, ev: &mut OpenEvent, started: i64) {
        for s in &self.sys {
            if s.ts_ms >= started {
                ev.sys.push(SysSeriesPoint {
                    ts_ms: s.ts_ms,
                    handles: s.handles,
                    avail_bytes: s.avail,
                    commit_bytes: s.commit,
                    gap_before: s.gap_before,
                });
            }
        }
    }

    fn window_start(&self, now: i64) -> i64 {
        let retain = self.cfg.retain_secs as i64 * 1000;
        let want = now - retain;
        let oldest = self.sys.front().map(|s| s.ts_ms).unwrap_or(want);
        want.max(oldest)
    }

    fn pull_children(&mut self) {
        // C2: 只沿触发主体展开。应用级异常（app_*）才按应用根展开整棵树；
        // 普通进程异常不能把共同启动者下面互不相关的兄弟进程吸进来。
        let parents: Vec<(usize, InstKey)> = self
            .events
            .iter()
            .enumerate()
            .filter(|(_, ev)| ev.ended_ms.is_none())
            .flat_map(|(ei, ev)| {
                let app_level = ev.metrics.iter().any(|m| m.starts_with("app_"));
                ev.actors
                    .iter()
                    .filter(move |actor| actor.subject || (app_level && ev.roots.contains(&actor.key)))
                    .map(move |actor| (ei, actor.key))
            })
            .collect();
        let mut extra: Vec<(usize, InstKey)> = Vec::new();
        for (ei, parent) in parents {
            for slot in &self.slots {
                if slot.free || slot.exited || !slot.parent_known {
                    continue;
                }
                let linked = slot.parent_pid == Some(parent.pid) && slot.parent_created_at == Some(parent.created_at);
                if linked
                    && !self.events[ei].actors.iter().any(|actor| actor.key == slot.key)
                    && !extra.iter().any(|(e, key)| *e == ei && *key == slot.key)
                {
                    extra.push((ei, slot.key));
                }
            }
        }
        for (ei, key) in extra {
            let started = self.events[ei].started_ms;
            if let Some(actor) = self.build_actor(key, started, false) {
                push_actor(&mut self.events[ei], actor);
            }
        }
    }

    fn follow_open(&mut self, gap: bool) {
        self.pull_children();
        let sys_point = self.sys.back().map(|s| SysSeriesPoint {
            ts_ms: s.ts_ms,
            handles: s.handles,
            avail_bytes: s.avail,
            commit_bytes: s.commit,
            gap_before: s.gap_before || gap,
        });
        let plan: Vec<(usize, InstKey)> = self
            .events
            .iter()
            .enumerate()
            .flat_map(|(ei, ev)| ev.actors.iter().map(move |actor| (ei, actor.key)))
            .collect();
        let mut updates = Vec::new();
        for (ei, key) in plan {
            let last_ts = self.events[ei]
                .actors
                .iter()
                .find(|a| a.key == key)
                .and_then(|a| a.series.last().map(|p| p.ts_ms))
                .unwrap_or(0);
            let Some(slot_idx) = self.live.get(&key).copied() else { continue };
            let slot = &self.slots[slot_idx];
            let Some(pt) = slot.points.back() else { continue };
            if pt.ts_ms < last_ts {
                continue;
            }
            updates.push((
                ei,
                key,
                point_from(pt),
                slot.exited,
                slot.last_seen_ms,
                slot.data_gap,
                slot.parent_pid,
                slot.parent_created_at,
                slot.parent_known,
            ));
        }
        for (ei, key, pt, exited, last_seen, data_gap, parent_pid, parent_created_at, parent_known) in updates {
            let Some(ev) = self.events.get_mut(ei) else { continue };
            let Some(actor) = ev.actors.iter_mut().find(|a| a.key == key) else { continue };
            if gap || pt.gap_before {
                actor.data_gap = true;
                ev.saw_gap = true;
                ev.complete = false;
            }
            if data_gap {
                actor.data_gap = true;
            }
            actor.exited = exited;
            actor.last_seen_ms = last_seen;
            actor.parent_pid = parent_pid;
            actor.parent_created_at = parent_created_at;
            actor.parent_known = parent_known;
            match actor.series.last_mut() {
                Some(last) if last.ts_ms == pt.ts_ms => *last = pt,
                _ => actor.series.push(pt),
            }
            ev.dirty = true;
        }
        if let Some(point) = sys_point {
            for ev in &mut self.events {
                if ev.ended_ms.is_some() {
                    continue;
                }
                if gap || point.gap_before {
                    ev.saw_gap = true;
                    ev.complete = false;
                }
                match ev.sys.last_mut() {
                    Some(last) if last.ts_ms == point.ts_ms => *last = point.clone(),
                    _ => ev.sys.push(point.clone()),
                }
                ev.dirty = true;
            }
        }
    }

    fn mark_open_gap(&mut self) {
        for ev in &mut self.events {
            ev.saw_gap = true;
            ev.complete = false;
            ev.dirty = true;
        }
    }

    fn finish_events(&mut self, now: i64) {
        let post = self.cfg.post_secs as i64 * 1000;
        let cap = self.cfg.max_event_secs.max(1) as i64 * 1000;
        let ratio = self.cfg.recovery_ratio;
        // C2: 事件收尾后触发主体可能还活着，进程稍后退出释放的资源也要能补记。
        let alive: HashSet<InstKey> = self
            .live
            .iter()
            .filter(|(_, idx)| !self.slots[**idx].exited)
            .map(|(key, _)| *key)
            .collect();
        let mut segment_from: Vec<usize> = Vec::new();
        for (i, ev) in self.events.iter_mut().enumerate() {
            if ev.ended_ms.is_some() {
                if ev.settle_until_ms.is_some() && ev.recovered_ms.is_none() {
                    let status = judge_status(ev, ratio);
                    if status != "ongoing" {
                        ev.recovered_ms = recovery_time(ev, ratio);
                        ev.dirty = true;
                    }
                }
                continue;
            }
            let status = judge_status(ev, ratio);
            // C2: 指标已经在高位走平就结案，不再每到时长上限就切出下一段。
            if status == "ongoing"
                && now.saturating_sub(ev.last_triggered_ms) >= plateau_idle_ms(ev)
                && plateau_metrics_stable(ev, now)
            {
                ev.ended_ms = Some(now);
                ev.stabilized = true;
                ev.dirty = true;
                continue;
            }
            let age = now - ev.first_triggered_ms;
            if age >= cap && status == "ongoing" {
                segment_from.push(i);
                continue;
            }
            let settling = ev.subjects.iter().any(|key| alive.contains(key));
            if status != "ongoing" {
                if ev.recovered_ms.is_none() {
                    ev.recovered_ms = recovery_time(ev, ratio);
                }
                if now >= ev.last_triggered_ms + post {
                    ev.ended_ms = Some(now);
                    ev.dirty = true;
                    if settling {
                        ev.settle_until_ms = Some(now + post);
                    }
                }
            } else if age >= cap {
                ev.ended_ms = Some(now);
                ev.truncated = true;
                ev.dirty = true;
                if settling {
                    ev.settle_until_ms = Some(now + post);
                }
            }
        }
        for idx in segment_from.into_iter().rev() {
            self.segment_event(idx, now);
        }
    }

    fn segment_event(&mut self, idx: usize, now: i64) {
        self.events[idx].ended_ms = Some(now);
        self.events[idx].truncated = true;
        self.events[idx].dirty = true;
        let prev = self.events[idx].track_key.clone();
        let seg = self.events[idx].segment_index + 1;
        let patterns = self.events[idx].patterns.clone();
        let metrics = self.events[idx].metrics.clone();
        let roots = self.events[idx].roots.clone();
        let subjects = self.events[idx].subjects.clone();
        let system = self.events[idx].system;
        let missing_subjects = self.events[idx].missing_subjects;
        let keys: Vec<(InstKey, bool)> = self.events[idx]
            .actors
            .iter()
            .map(|a| (a.key, a.subject))
            .collect();
        let local_id = self.next_local;
        self.next_local += 1;
        let started = now - self.cfg.post_secs.min(self.cfg.retain_secs) as i64 * 1000;
        let mut ev = OpenEvent {
            _local_id: local_id,
            track_key: format!("{:016x}-{:016x}", self.session, local_id),
            prev_track_key: Some(prev),
            started_ms: started,
            first_triggered_ms: now,
            last_triggered_ms: now,
            ended_ms: None,
            recovered_ms: None,
            patterns,
            metrics,
            roots,
            subjects,
            system,
            actors: Vec::new(),
            sys: Vec::new(),
            complete: false,
            truncated: false,
            segment_index: seg,
            last_flush_ms: 0,
            ever_sent: false,
            dirty: true,
            interrupted: false,
            unattributed_handles: self.events[idx].unattributed_handles,
            saw_gap: false,
            window_ms: self.events[idx].window_ms,
            trigger_delta: self.events[idx].trigger_delta,
            missing_subjects,
            settle_until_ms: None,
            stabilized: false,
        };
        self.copy_sys_into(&mut ev, started);
        for (key, subject) in keys {
            if let Some(actor) = self.build_actor(key, started, subject) {
                push_actor(&mut ev, actor);
            }
        }
        self.events.push(ev);
    }

    fn flush_due(&mut self, now: i64) {
        let interval = self.cfg.flush_interval_ms as i64;
        let due: Vec<usize> = self
            .events
            .iter()
            .enumerate()
            .filter(|(_, ev)| {
                ev.dirty
                    && (!ev.ever_sent
                        || ev.ended_ms.is_some()
                        || now - ev.last_flush_ms >= interval)
            })
            .map(|(i, _)| i)
            .collect();
        for idx in due {
            let snap = self.build_snapshot(idx, now);
            self.events[idx].dirty = false;
            self.events[idx].last_flush_ms = now;
            self.enqueue(snap);
        }
        // C2: 只在收尾窗口内保留已结束的事件继续等进程退出；主体全部退出或到期就丢弃。
        self.events.retain(|ev| match ev.settle_until_ms {
            None => ev.ended_ms.is_none(),
            Some(until) => now < until && ev.actors.iter().any(|a| a.subject && !a.exited),
        });
    }

    fn enqueue(&mut self, snap: PersistSnapshot) {
        if let Some(pos) = self.outbound.iter().position(|s| s.track_key == snap.track_key) {
            self.outbound[pos] = snap;
            return;
        }
        // C2: 队列满时只淘汰仍在进行中的中间快照。已经结束的异常必须留下来，等写进数据库。
        let cap = (self.cfg.max_queue.max(1) as usize).max(1);
        let ongoing = self.outbound.iter().filter(|s| s.ended_ms.is_none()).count();
        if snap.ended_ms.is_none() && ongoing >= cap {
            if let Some(pos) = self.outbound.iter().position(|s| s.ended_ms.is_none()) {
                self.outbound.remove(pos);
                self.overflow += 1;
            }
        }
        self.outbound.push(snap);
    }

    fn build_snapshot(&self, idx: usize, now: i64) -> PersistSnapshot {
        let ev = &self.events[idx];
        let judged = judge_status(ev, self.cfg.recovery_ratio);
        let status = if ev.stabilized {
            "stabilized"
        } else if ev.interrupted && judged == "ongoing" {
            "interrupted"
        } else if ev.saw_gap && judged == "ongoing" {
            "insufficient"
        } else {
            judged
        };
        let peak_metric = peak_metric(ev);
        let peak_ms = peak_time(ev, peak_metric);
        // C2: started_ms 取所有触发指标里最早的移动时刻；coverage 才是采集窗口的起点。
        let onset = ev
            .metrics
            .iter()
            .filter_map(|m| onset_ms(ev, m))
            .min()
            .unwrap_or(ev.first_triggered_ms);
        // C2: 恢复时刻必须落在开始之后，否则时长会是负数。
        let recovered = ev.recovered_ms.filter(|ts| *ts >= onset);
        let actors = self.snapshot_actors(ev, peak_ms);
        let series = ev
            .actors
            .iter()
            .map(|a| PersistSeries {
                pid: a.key.pid,
                created_at: a.key.created_at,
                generation: a.key.generation,
                blob: encode_process_series(&a.series),
            })
            .collect();
        let (hs, hp, he) = opt_triplet(ev.sys.iter().map(|s| (s.ts_ms, s.handles.map(|v| v as i64))));
        let (avs, avl, ave) = opt_low(ev.sys.iter().map(|s| s.avail_bytes));
        let (cs, cp, ce) = opt_triplet(ev.sys.iter().map(|s| (s.ts_ms, s.commit_bytes.map(|v| v as i64))));
        let kind = ev.patterns.iter().next_back().map(|p| p.as_str()).unwrap_or("spike");
        let patterns: Vec<&str> = ev.patterns.iter().map(|p| p.as_str()).collect();
        let metrics: Vec<&str> = ev.metrics.iter().map(|s| s.as_str()).collect();
        let trigger = serde_json::json!({
            "window_ms": ev.window_ms,
            "delta": ev.trigger_delta,
            "metrics": metrics,
            "patterns": patterns,
            "peak_metric": peak_metric,
            "unattributed_handles": ev.unattributed_handles,
            "ring_capped": self.ring_capped,
            "queue_overflow": self.overflow,
            "missing_subjects": ev.missing_subjects,
            "truncated": ev.truncated,
        });
        PersistSnapshot {
            track_key: ev.track_key.clone(),
            prev_track_key: ev.prev_track_key.clone(),
            started_ms: onset,
            triggered_ms: ev.first_triggered_ms,
            last_triggered_ms: ev.last_triggered_ms,
            peak_ms: Some(peak_ms),
            peak_metric: peak_metric.to_string(),
            ended_ms: recovered.or(ev.ended_ms),
            recovered_ms: recovered,
            coverage_start_ms: ev.started_ms,
            coverage_end_ms: ev.ended_ms,
            kind: kind.to_string(),
            status: status.to_string(),
            patterns_json: serde_json::to_string(&patterns).unwrap_or_else(|_| "[]".into()),
            metrics_json: serde_json::to_string(&metrics).unwrap_or_else(|_| "[]".into()),
            trigger_json: trigger.to_string(),
            complete: ev.complete
                && !ev.saw_gap
                && self.overflow == 0
                && !self.ring_capped
                && ev.missing_subjects == 0,
            truncated: ev.truncated || ev.missing_subjects > 0,
            segment_index: ev.segment_index,
            sys_handles_start: hs,
            sys_handles_peak: hp,
            sys_handles_end: he,
            sys_avail_start: avs,
            sys_avail_low: avl,
            sys_avail_end: ave,
            sys_commit_start: cs,
            sys_commit_peak: cp,
            sys_commit_end: ce,
            unattributed_handles: ev.unattributed_handles,
            updated_ms: now,
            ever_sent: ev.ever_sent,
            actors,
            series,
            system_series: encode_system_series(&ev.sys),
        }
    }

    fn snapshot_actors(&self, ev: &OpenEvent, peak_ms: i64) -> Vec<PersistActor> {
        let ratio = self.cfg.recovery_ratio;
        let max_gap = self.cfg.max_sample_gap_ms as i64;
        let mut seen = HashSet::new();
        let mut rows: Vec<PersistActor> = Vec::new();
        for actor in &ev.actors {
            if seen.insert(actor.key) {
                rows.push(actor_row(actor, &self.name_of(actor.name_id), ratio));
            }
        }
        let root_keys: Vec<InstKey> = if !ev.roots.is_empty() {
            ev.roots.clone()
        } else {
            // C2: 系统级异常没有显式根节点时，按事件里观察到的父子链还原，子进程不能被当成主进程。
            let mut roots = Vec::new();
            for actor in &ev.actors {
                let root = self.walk_root_in_event(ev, actor.key);
                if ev.actors.iter().any(|a| a.key == root) && !roots.contains(&root) {
                    roots.push(root);
                }
            }
            roots
        };
        for root in root_keys {
            let mut member_keys = HashSet::new();
            let members: Vec<&EvActor> = ev
                .actors
                .iter()
                .filter(|a| (self.walk_root_in_event(ev, a.key) == root || a.key == root) && member_keys.insert(a.key))
                .collect();
            if members.is_empty() {
                continue;
            }
            let align: Vec<AlignMember<'_>> = members
                .iter()
                .map(|a| AlignMember {
                    first_ms: a.first_seen_ms,
                    last_ms: a.last_seen_ms,
                    exited: a.exited,
                    appeared: a.appeared,
                    points: &a.series,
                })
                .collect();
            let handle_peak = aligned_handle_peak(&align, max_gap);
            let commit_peak = aligned_commit_peak(&align, max_gap);
            if let Some(row) = rows.iter_mut().find(|r| r.pid == root.pid && r.created_at == root.created_at && r.generation == root.generation) {
                row.role = "root".into();
                if let Some((peak, ts, growth)) = handle_peak {
                    row.tree_handles_peak = Some(peak);
                    row.tree_handles_peak_ms = Some(ts);
                    row.tree_handles_growth = growth;
                }
                if let Some((peak, ts, growth)) = commit_peak {
                    row.tree_commit_peak = Some(peak);
                    row.tree_commit_peak_ms = Some(ts);
                    row.tree_commit_growth = growth;
                }
            }
        }
        for row in &mut rows {
            if row.role.is_empty() {
                row.role = "child".into();
            }
        }
        let mut order: Vec<(usize, i64)> = rows
            .iter()
            .enumerate()
            .map(|(i, row)| {
                let actor = ev.actors.iter().find(|a| a.key.pid == row.pid && a.key.created_at == row.created_at && a.key.generation == row.generation);
                let value = actor.and_then(|a| value_at_handles(a, peak_ms, max_gap)).unwrap_or(-1);
                (i, value)
            })
            .collect();
        order.sort_by(|a, b| b.1.cmp(&a.1));
        let mut rank = 1i64;
        for (idx, value) in order {
            if value >= 0 {
                rows[idx].rank_handles = Some(rank);
                rank += 1;
            }
        }
        rows
    }

    fn walk_root_in_event(&self, ev: &OpenEvent, start: InstKey) -> InstKey {
        let mut cur = start;
        for _ in 0..32 {
            let Some(actor) = ev.actors.iter().find(|a| a.key == cur) else { break };
            if !actor.parent_known {
                break;
            }
            let (Some(pid), Some(created)) = (actor.parent_pid, actor.parent_created_at) else { break };
            let parent = InstKey { pid, created_at: created, generation: 0 };
            if parent == cur || !ev.actors.iter().any(|a| a.key == parent) {
                break;
            }
            cur = parent;
        }
        cur
    }

    fn sys_delta(&self, pick: impl Fn(&SysKeep) -> Option<i64>, now: i64, window_ms: u64) -> Option<(i64, i64)> {
        let target = now - window_ms as i64;
        if self.sys.iter().any(|s| s.ts_ms > target && s.gap_before) {
            return None;
        }
        let cur = self.sys.back().and_then(|s| pick(s))?;
        if let Some(past) = self.sys.iter().rev().find(|s| s.ts_ms <= target) {
            let span = now - past.ts_ms;
            if span > window_ms as i64 + self.cfg.max_sample_gap_ms as i64 {
                return None;
            }
            let then = pick(past)?;
            return Some((cur - then, span));
        }
        let first = self.sys.front()?;
        let span = now - first.ts_ms;
        if span < 1000 || first.gap_before {
            return None;
        }
        let then = pick(first)?;
        Some((cur - then, span))
    }

    fn slot_delta(&self, idx: usize, now: i64, window_ms: u64, pick: impl Fn(&Pt) -> i64) -> Option<(i64, i64)> {
        self.slot_delta_ref(&self.slots[idx], now, window_ms, pick)
    }

    fn slot_delta_ref(&self, slot: &Slot, now: i64, window_ms: u64, pick: impl Fn(&Pt) -> i64) -> Option<(i64, i64)> {
        let target = now - window_ms as i64;
        if slot.exited && slot.last_seen_ms <= target {
            return Some((0, now.saturating_sub(target).max(0)));
        }
        // C2: 窗口内出生没有更早的基线。发现它的那一拍即使赶上采样中断，出生时的占用仍然是增长；
        // 但活过窗口长度之后已有窗口起点的真实基线，必须按区间差分计算，不能把绝对存量当成每秒新增长。
        if slot.appeared && slot.first_seen_ms > target {
            let first = slot.points.front()?;
            let cur_pt = slot.points.back()?;
            let cur = if slot.exited { 0 } else { pick(cur_pt) };
            let level = if slot.exited {
                cur - pick(first)
            } else {
                slot.points.iter().map(|p| pick(p)).max().unwrap_or(cur)
            };
            if slot.points.len() == 1 {
                return Some((level, 1000));
            }
            let span = now - first.ts_ms;
            if span < 1000 {
                return None;
            }
            return Some((level, span));
        }
        if slot.points.iter().any(|p| p.ts_ms > target && p.gap_before()) {
            return None;
        }
        let cur_pt = slot.points.back()?;
        let cur = if slot.exited { 0 } else { pick(cur_pt) };
        if let Some(past) = slot.points.iter().rev().find(|p| p.ts_ms <= target) {
            let span = now - past.ts_ms;
            if span > window_ms as i64 + self.cfg.max_sample_gap_ms as i64 {
                return None;
            }
            return Some((cur - pick(past), span));
        }
        let first = slot.points.front()?;
        let span = now - first.ts_ms;
        if span < 1000 || first.gap_before() {
            return None;
        }
        Some((cur - pick(first), span))
    }

    fn explain_handles(&self, now: i64, window_ms: u64, positive: bool) -> (Vec<InstKey>, Option<i64>) {
        let mut rows: Vec<(InstKey, i64)> = Vec::new();
        let keys: Vec<InstKey> = self.slots.iter().filter(|s| !s.free).map(|s| s.key).collect();
        for key in keys {
            let Some(slot) = self.slot_ref(key) else { continue };
            if let Some((delta, span)) = self.slot_delta_ref(slot, now, window_ms, |p| p.handles as i64) {
                if span >= 1000 {
                    rows.push((key, delta));
                }
            }
        }
        let sys = self.sys_delta(|s| s.handles.map(|v| v as i64), now, window_ms);
        let explained: i64 = rows.iter().map(|(_, d)| *d).sum();
        let unattr = sys.map(|(d, _)| d - explained);
        let floor = (self.cfg.process_handle_growth / 10).max(1) as i64;
        rows.retain(|(_, d)| if positive { *d > 0 } else { *d < 0 });
        rows.sort_by_key(|(_, d)| if positive { -*d } else { *d });
        let mut actors = Vec::new();
        let mut picked = 0usize;
        for (key, delta) in rows {
            let keep = if positive { delta >= floor } else { delta <= -floor };
            if !keep && picked >= 8 {
                break;
            }
            if actors.contains(&key) {
                continue;
            }
            actors.push(key);
            picked += 1;
            for anc in self.ancestor_keys(key) {
                if !actors.contains(&anc) && actors.len() < MAX_ACTORS {
                    actors.push(anc);
                }
            }
            if actors.len() >= MAX_ACTORS {
                break;
            }
        }
        (actors, unattr)
    }

    fn top_commit_gainers(&self, now: i64, window_ms: u64) -> Vec<InstKey> {
        let mut rows = Vec::new();
        let keys: Vec<InstKey> = self.live.keys().copied().collect();
        for key in keys {
            let Some(idx) = self.live.get(&key).copied() else { continue };
            if let Some((delta, span)) = self.slot_delta(idx, now, window_ms, |p| p.commit() as i64) {
                if span >= 1000 && delta > 0 {
                    rows.push((key, delta));
                }
            }
        }
        rows.sort_by_key(|(_, d)| -*d);
        rows.into_iter().take(8).map(|(k, _)| k).collect()
    }
}

fn actor_contribution(actor: &EvActor) -> i64 {
    let span = |pick: fn(&SeriesPoint) -> Option<i64>| {
        let mut min_v = i64::MAX;
        let mut max_v = i64::MIN;
        for point in &actor.series {
            if let Some(v) = pick(point) {
                min_v = min_v.min(v);
                max_v = max_v.max(v);
            }
        }
        if max_v >= min_v { max_v - min_v } else { 0 }
    };
    span(|p| p.handles.map(|v| v as i64))
        + span(|p| p.threads.map(|v| v as i64))
        + span(|p| p.commit.map(|v| v as i64)) / 4096
}

fn is_anchor(ev: &OpenEvent, actor: &EvActor) -> bool {
    if ev.roots.contains(&actor.key) {
        return true;
    }
    ev.actors.iter().any(|other| {
        other.subject
            && other.parent_known
            && other.parent_pid == Some(actor.key.pid)
            && other.parent_created_at == Some(actor.key.created_at)
    })
}

fn push_actor(ev: &mut OpenEvent, actor: EvActor) -> bool {
    if let Some(existing) = ev.actors.iter_mut().find(|a| a.key == actor.key) {
        if actor.subject {
            existing.subject = true;
            if !ev.subjects.contains(&actor.key) {
                ev.subjects.push(actor.key);
            }
        }
        return true;
    }
    if actor.subject && !ev.subjects.contains(&actor.key) {
        ev.subjects.push(actor.key);
    }
    if ev.actors.len() >= MAX_ACTORS {
        // C2: 满员时先淘汰贡献最低的普通辅助进程。父进程和触发主体留下来；
        // 触发主体实在放不下时记一笔缺失，而不是悄悄丢掉。
        let incoming_subject = actor.subject;
        let evict = if incoming_subject {
            ev.actors
                .iter()
                .enumerate()
                .filter(|(_, a)| !a.subject && !is_anchor(ev, a))
                .min_by_key(|(_, a)| actor_contribution(a))
                .map(|(i, _)| i)
                .or_else(|| ev.actors.iter().position(|a| !a.subject))
        } else {
            None
        };
        match evict {
            Some(pos) => {
                ev.actors.remove(pos);
                ev.truncated = true;
                ev.complete = false;
            }
            None => {
                if incoming_subject {
                    ev.missing_subjects += 1;
                }
                ev.truncated = true;
                ev.complete = false;
                return false;
            }
        }
    }
    ev.actors.push(actor);
    true
}

fn filetime_unix_ms(filetime: u64) -> Option<i64> {
    const UNIX_EPOCH_100NS: u64 = 11_644_473_600_000_0000;
    let ticks = filetime.checked_sub(UNIX_EPOCH_100NS)?;
    i64::try_from(ticks / 10_000).ok()
}

fn born_since(created_at: u64, previous_ms: Option<i64>) -> bool {
    let Some(prev) = previous_ms else { return false };
    let Some(created_ms) = filetime_unix_ms(created_at) else { return false };
    created_ms.saturating_add(2_000) >= prev
}

fn point_from(p: &Pt) -> SeriesPoint {
    SeriesPoint {
        ts_ms: p.ts_ms,
        cpu_x100: p.cpu_x100(),
        handles: Some(p.handles),
        threads: Some(p.threads),
        commit: Some(p.commit()),
        working_set: Some(p.ws()),
        private_working_set: Some(p.private_ws()),
        read_delta: p.read_delta(),
        write_delta: p.write_delta(),
        gap_before: p.gap_before(),
    }
}

struct Span {
    start: Option<i64>,
    peak: Option<i64>,
    end: Option<i64>,
    peak_ms: Option<i64>,
    growth: Option<i64>,
    released: Option<i64>,
    released_on_exit: Option<i64>,
}

fn birth_span(mut span: Span, appeared: bool) -> Span {
    // C2: 窗口内出生且采样里没有更低基线时，出生本身就是增长。
    // 已经采到基线再上涨的，只算上涨的那一段，不能把原有占用算成这次异常。
    if appeared && span.growth.unwrap_or(0) == 0 {
        span.growth = span.peak;
    }
    span
}

fn span_values(points: &[(i64, Option<i64>, bool)], exited: bool) -> Span {
    let mut segments: Vec<Vec<(i64, i64)>> = vec![Vec::new()];
    for (ts, value, gap) in points {
        if *gap && segments.last().is_some_and(|s| !s.is_empty()) {
            segments.push(Vec::new());
        }
        if let Some(v) = value {
            segments.last_mut().unwrap().push((*ts, *v));
        }
    }
    let flat: Vec<(i64, i64)> = segments.iter().flatten().copied().collect();
    let start = flat.first().map(|(_, v)| *v);
    let end = flat.last().map(|(_, v)| *v);
    let (peak, peak_ms) = flat.iter().fold((None, None), |(bp, bt), (ts, v)| {
        if bp.is_none_or(|p: i64| *v > p) {
            (Some(*v), Some(*ts))
        } else {
            (bp, bt)
        }
    });
    let same = start.zip(peak).is_some_and(|(s, p)| {
        segments.iter().any(|seg| {
            seg.iter().any(|(_, v)| *v == s) && seg.iter().any(|(_, v)| *v == p)
        })
    });
    let growth = if same { start.zip(peak).map(|(s, p)| p - s) } else { None };
    let released = peak.zip(end).map(|(p, e)| (p - e).max(0));
    let released_on_exit = if exited { end } else { end.map(|_| 0) };
    Span { start, peak, end, peak_ms, growth, released, released_on_exit }
}

fn actor_row(actor: &EvActor, name: &str, ratio: f32) -> PersistActor {
    let handles = span_values(
        &actor.series.iter().map(|p| (p.ts_ms, p.handles.map(|v| v as i64), p.gap_before)).collect::<Vec<_>>(),
        actor.exited,
    );
    let commit = span_values(
        &actor.series.iter().map(|p| (p.ts_ms, p.commit.map(|v| v as i64), p.gap_before)).collect::<Vec<_>>(),
        actor.exited,
    );
    let threads = span_values(
        &actor.series.iter().map(|p| (p.ts_ms, p.threads.map(|v| v as i64), p.gap_before)).collect::<Vec<_>>(),
        actor.exited,
    );
    let ws = span_values(
        &actor.series.iter().map(|p| (p.ts_ms, p.working_set.map(|v| v as i64), p.gap_before)).collect::<Vec<_>>(),
        actor.exited,
    );
    let private_ws = span_values(
        &actor.series.iter().map(|p| (p.ts_ms, p.private_working_set.map(|v| v as i64), p.gap_before)).collect::<Vec<_>>(),
        actor.exited,
    );
    let cpu_peak = actor.series.iter().filter_map(|p| p.cpu_x100).max();
    let handles = birth_span(handles, actor.appeared);
    let commit = birth_span(commit, actor.appeared);
    let threads = birth_span(threads, actor.appeared);
    let ws = birth_span(ws, actor.appeared);
    let private_ws = birth_span(private_ws, actor.appeared);
    let parts = [&handles, &commit, &threads];
    let climbed = |span: &Span| match (span.start, span.peak) {
        (Some(start), Some(peak)) => peak > start,
        _ => false,
    };
    // C2: 恢复只看真正上涨过的指标。出生时就带着的基线不算，句柄回落也不能掩盖仍在高位的内存或线程。
    let climbed_n = parts.iter().filter(|span| climbed(span)).count();
    let recovered = if climbed_n > 0 {
        parts.iter().filter(|span| climbed(span)).all(|span| metric_recovered(span, ratio, actor.exited))
    } else {
        let born = parts.iter().filter(|span| span.growth.unwrap_or(0) > 0).count();
        born > 0 && parts.iter().filter(|span| span.growth.unwrap_or(0) > 0).all(|span| metric_recovered(span, ratio, actor.exited))
    };
    let attribution = if actor.appeared { "born_in_window" } else { "process_delta" };
    let parent_link = if actor.parent_pid.is_none() {
        "none"
    } else if actor.parent_known {
        "observed"
    } else {
        "unknown"
    };
    PersistActor {
        pid: actor.key.pid,
        created_at: actor.key.created_at,
        generation: actor.key.generation,
        creation_known: actor.key.created_at != 0,
        name: name.to_string(),
        parent_pid: actor.parent_pid,
        parent_created_at: actor.parent_created_at,
        parent_known: actor.parent_known,
        first_seen_ms: actor.first_seen_ms,
        last_seen_ms: actor.last_seen_ms,
        role: String::new(),
        parent_link: parent_link.into(),
        exited: actor.exited,
        recovered,
        born_in_window: actor.appeared,
        data_complete: !actor.data_gap,
        attribution: attribution.into(),
        handles_start: handles.start,
        handles_peak: handles.peak,
        handles_end: handles.end,
        handles_peak_ms: handles.peak_ms,
        handles_growth: handles.growth,
        handles_released: handles.released,
        handles_released_on_exit: handles.released_on_exit,
        commit_start: commit.start,
        commit_peak: commit.peak,
        commit_end: commit.end,
        commit_peak_ms: commit.peak_ms,
        commit_growth: commit.growth,
        commit_released: commit.released,
        commit_released_on_exit: commit.released_on_exit,
        threads_start: threads.start,
        threads_peak: threads.peak,
        threads_end: threads.end,
        threads_peak_ms: threads.peak_ms,
        threads_growth: threads.growth,
        threads_released: threads.released,
        ws_start: ws.start,
        ws_peak: ws.peak,
        ws_end: ws.end,
        private_ws_start: private_ws.start,
        private_ws_peak: private_ws.peak,
        private_ws_end: private_ws.end,
        cpu_peak_x100: cpu_peak.map(|v| v as i64),
        tree_handles_peak: None,
        tree_handles_peak_ms: None,
        tree_handles_growth: None,
        tree_commit_peak: None,
        tree_commit_peak_ms: None,
        tree_commit_growth: None,
        rank_handles: None,
        subject: actor.subject,
        exe_path: actor.exe_path.clone(),
        file_version: actor.file_version.clone(),
        process_role: actor.process_role.clone(),
        framework: actor.framework.clone(),
    }
}

fn metric_recovered(span: &Span, ratio: f32, exited: bool) -> bool {
    let (Some(growth), Some(peak), Some(released)) = (span.growth, span.peak, span.released) else {
        return false;
    };
    if growth <= 0 {
        return true;
    }
    // C2: 进程退出时 Windows 会释放它剩下的句柄等资源，退出本身也算恢复。
    let freed = if exited { peak } else { released };
    freed as f32 >= ratio * growth as f32
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MetricKind {
    Handles,
    Commit,
    Threads,
    AvailableMemory,
}

fn metric_kind(metric: &str) -> MetricKind {
    if metric.contains("available_memory") {
        MetricKind::AvailableMemory
    } else if metric.contains("thread") {
        MetricKind::Threads
    } else if metric.contains("commit") {
        MetricKind::Commit
    } else {
        MetricKind::Handles
    }
}

fn actor_values(actor: &EvActor, kind: MetricKind) -> Vec<(i64, i64)> {
    actor
        .series
        .iter()
        .filter_map(|p| {
            let v = match kind {
                MetricKind::Handles => p.handles.map(|v| v as i64),
                MetricKind::Commit => p.commit.map(|v| v as i64),
                MetricKind::Threads => p.threads.map(|v| v as i64),
                MetricKind::AvailableMemory => None,
            };
            v.map(|v| (p.ts_ms, v))
        })
        .collect()
}

fn actor_span(actor: &EvActor, kind: MetricKind) -> Span {
    birth_span(
        span_values(
            &actor
                .series
                .iter()
                .map(|p| {
                    (
                        p.ts_ms,
                        match kind {
                            MetricKind::Handles => p.handles.map(|v| v as i64),
                            MetricKind::Commit => p.commit.map(|v| v as i64),
                            MetricKind::Threads => p.threads.map(|v| v as i64),
                            MetricKind::AvailableMemory => None,
                        },
                        p.gap_before,
                    )
                })
                .collect::<Vec<_>>(),
            actor.exited,
        ),
        actor.appeared,
    )
}

fn sys_values(ev: &OpenEvent, kind: MetricKind) -> Vec<(i64, i64)> {
    ev.sys
        .iter()
        .filter_map(|s| {
            let v = match kind {
                MetricKind::Handles => s.handles.map(|v| v as i64),
                MetricKind::Commit => s.commit_bytes.map(|v| v as i64),
                MetricKind::AvailableMemory => s.avail_bytes.map(|v| v as i64),
                MetricKind::Threads => None,
            };
            v.map(|v| (s.ts_ms, v))
        })
        .collect()
}

fn sys_span(ev: &OpenEvent, kind: MetricKind) -> Span {
    let values = sys_values(ev, kind);
    let start = values.first().map(|(_, v)| *v);
    let end = values.last().map(|(_, v)| *v);
    let (peak, peak_ms) = line_peak(&values);
    Span {
        start,
        peak,
        end,
        peak_ms,
        growth: start.zip(peak).map(|(s, p)| p - s),
        released: peak.zip(end).map(|(p, e)| (p - e).max(0)),
        released_on_exit: None,
    }
}

fn line_peak(values: &[(i64, i64)]) -> (Option<i64>, Option<i64>) {
    values.iter().fold((None, None), |(best, best_ts), (ts, v)| {
        if best.is_none_or(|b| *v > b) {
            (Some(*v), Some(*ts))
        } else {
            (best, best_ts)
        }
    })
}

fn available_recovered(ev: &OpenEvent, ratio: f32) -> Option<bool> {
    let values = sys_values(ev, MetricKind::AvailableMemory);
    let start = values.first().map(|(_, v)| *v)?;
    let low = values.iter().map(|(_, v)| *v).min()?;
    let end = values.last().map(|(_, v)| *v)?;
    if start <= low {
        return None;
    }
    Some((end - low) as f32 >= ratio * (start - low) as f32)
}

fn subject_actors<'a>(ev: &'a OpenEvent) -> Vec<&'a EvActor> {
    let subject = ev.actors.iter().filter(|a| a.subject).collect::<Vec<_>>();
    if subject.is_empty() {
        ev.actors.iter().collect()
    } else {
        subject
    }
}

fn scope_actors<'a>(ev: &'a OpenEvent, metric: &str) -> Vec<&'a EvActor> {
    if metric.starts_with("app_") && !ev.roots.is_empty() {
        ev.actors
            .iter()
            .filter(|a| {
                ev.roots
                    .iter()
                    .any(|root| *root == a.key || walk_root_in_actors(ev, a.key) == *root)
            })
            .collect()
    } else {
        subject_actors(ev)
    }
}

fn walk_root_in_actors(ev: &OpenEvent, start: InstKey) -> InstKey {
    let mut cur = start;
    for _ in 0..32 {
        let Some(actor) = ev.actors.iter().find(|a| a.key == cur) else { break };
        if !actor.parent_known {
            break;
        }
        let (Some(pid), Some(created)) = (actor.parent_pid, actor.parent_created_at) else { break };
        let next = InstKey { pid, created_at: created, generation: 0 };
        if !ev.actors.iter().any(|a| a.key == next) || next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn metric_recovered_event(ev: &OpenEvent, metric: &str, ratio: f32) -> Option<bool> {
    let kind = metric_kind(metric);
    if metric.starts_with("system_") {
        if kind == MetricKind::AvailableMemory {
            return available_recovered(ev, ratio);
        }
        let span = sys_span(ev, kind);
        if span.growth.is_none() {
            return None;
        }
        return Some(metric_recovered(&span, ratio, false));
    }
    let scope = scope_actors(ev, metric);
    if scope.is_empty() {
        return None;
    }
    if scope.iter().any(|a| a.data_gap) {
        return None;
    }
    Some(scope.iter().all(|a| metric_recovered(&actor_span(a, kind), ratio, a.exited)))
}

const PLATEAU_WINDOW_MS: i64 = 120_000;
const PLATEAU_IDLE_MS: i64 = 300_000;
const PLATEAU_BORN_IDLE_MS: i64 = 120_000;

fn plateau_idle_ms(ev: &OpenEvent) -> i64 {
    let subjects: Vec<&EvActor> = ev.actors.iter().filter(|actor| actor.subject).collect();
    if !subjects.is_empty() && subjects.iter().all(|actor| actor.appeared) {
        PLATEAU_BORN_IDLE_MS
    } else {
        PLATEAU_IDLE_MS
    }
}

fn plateau_metrics_stable(ev: &OpenEvent, now: i64) -> bool {
    let subjects: Vec<&EvActor> = ev.actors.iter().filter(|actor| actor.subject).collect();
    if subjects.is_empty() {
        return system_plateau_stable(ev, now);
    }
    subjects.iter().all(|actor| actor_plateau_stable(actor, now))
}

fn actor_plateau_stable(actor: &EvActor, now: i64) -> bool {
    series_plateau_stable(&actor_values(actor, MetricKind::Commit), now, 32 * 1024 * 1024, 8)
        && series_plateau_stable(&actor_values(actor, MetricKind::Handles), now, 200, 5)
        && series_plateau_stable(&actor_values(actor, MetricKind::Threads), now, 8, 10)
}

fn system_plateau_stable(ev: &OpenEvent, now: i64) -> bool {
    let commit = sys_values(ev, MetricKind::Commit);
    let handles = sys_values(ev, MetricKind::Handles);
    let threads = sys_values(ev, MetricKind::Threads);
    let any = !commit.is_empty() || !handles.is_empty() || !threads.is_empty();
    any
        && series_plateau_stable(&commit, now, 32 * 1024 * 1024, 8)
        && series_plateau_stable(&handles, now, 200, 5)
        && series_plateau_stable(&threads, now, 8, 10)
}

fn series_plateau_stable(values: &[(i64, i64)], now: i64, abs_floor: i64, pct: i64) -> bool {
    if values.is_empty() {
        return true;
    }
    let peak = values.iter().map(|(_, value)| *value).max().unwrap_or(0).max(0);
    let start = now.saturating_sub(PLATEAU_WINDOW_MS);
    let mut min_v = i64::MAX;
    let mut max_v = i64::MIN;
    let mut n = 0i32;
    for (ts, value) in values {
        if *ts >= start && *ts <= now {
            min_v = min_v.min(*value);
            max_v = max_v.max(*value);
            n += 1;
        }
    }
    if n < 2 {
        return false;
    }
    let limit = abs_floor.max(peak.saturating_mul(pct) / 100);
    max_v - min_v < limit
}

fn judge_status(ev: &OpenEvent, ratio: f32) -> &'static str {
    if ev.patterns.len() == 1 && ev.patterns.contains(&Pattern::Release) {
        return "recovered";
    }
    let mut checked = 0usize;
    let mut all_recovered = true;
    let mut insufficient = false;
    for metric in &ev.metrics {
        match metric_recovered_event(ev, metric, ratio) {
            Some(true) => checked += 1,
            Some(false) => {
                checked += 1;
                all_recovered = false;
            }
            None => insufficient = true,
        }
    }
    if checked > 0 && all_recovered {
        return "recovered";
    }
    if !ev.actors.is_empty() && ev.actors.iter().all(|a| a.exited) {
        return "exited";
    }
    if insufficient || ev.saw_gap {
        return "insufficient";
    }
    "ongoing"
}

fn recovery_baseline(actor: &EvActor, kind: MetricKind, values: &[(i64, i64)]) -> i64 {
    if actor.appeared {
        let span = actor_span(actor, kind);
        // C2: 只有看不到上涨前基线时，恢复才按从 0 涨到峰值来算。
        if span.growth.is_some() && span.growth == span.peak && span.peak.unwrap_or(0) > 0 {
            return 0;
        }
    }
    values.first().map(|(_, v)| *v).unwrap_or(0)
}

fn first_recovered_ts(values: &[(i64, i64)], baseline: i64, ratio: f32) -> Option<i64> {
    // C2: 峰值之前的低点不是恢复。只在峰值之后找，恢复时刻才不会早于开始时刻。
    let peak = values.iter().map(|(_, v)| *v).max()?;
    let peak_idx = values.iter().position(|(_, v)| *v == peak)?;
    if peak <= baseline {
        return None;
    }
    let need = ratio * (peak - baseline) as f32;
    values[peak_idx + 1..]
        .iter()
        .find(|(_, v)| (peak - *v) as f32 >= need)
        .map(|(ts, _)| *ts)
}

fn metric_recovery_ts(ev: &OpenEvent, metric: &str, ratio: f32) -> Option<i64> {
    let kind = metric_kind(metric);
    if metric.starts_with("system_") {
        if kind == MetricKind::AvailableMemory {
            let values = sys_values(ev, kind);
            let start = values.first().map(|(_, v)| *v)?;
            let low = values.iter().map(|(_, v)| *v).min()?;
            let low_idx = values.iter().position(|(_, v)| *v == low)?;
            if start <= low {
                return None;
            }
            let need = ratio * (start - low) as f32;
            // C2: 低点之前的回升不是恢复，否则恢复时刻会落在开始之前。
            return values[low_idx + 1..]
                .iter()
                .find(|(_, v)| (*v - low) as f32 >= need)
                .map(|(ts, _)| *ts);
        }
        let values = sys_values(ev, kind);
        let baseline = values.first().map(|(_, v)| *v)?;
        return first_recovered_ts(&values, baseline, ratio);
    }
    let mut latest: Option<i64> = None;
    for actor in scope_actors(ev, metric) {
        let values = actor_values(actor, kind);
        if values.is_empty() {
            return None;
        }
        let ts = if actor.exited {
            // C2: 退出时释放，恢复时间就是最后一次看到它的时刻。
            actor.last_seen_ms
        } else {
            let baseline = recovery_baseline(actor, kind, &values);
            first_recovered_ts(&values, baseline, ratio)?
        };
        latest = Some(latest.map_or(ts, |l: i64| l.max(ts)));
    }
    latest
}

fn recovery_time(ev: &OpenEvent, ratio: f32) -> Option<i64> {
    let mut latest: Option<i64> = None;
    let mut any = false;
    for metric in &ev.metrics {
        let ts = metric_recovery_ts(ev, metric, ratio)?;
        any = true;
        latest = Some(latest.map_or(ts, |l: i64| l.max(ts)));
    }
    if any {
        return latest;
    }
    ev.actors.iter().filter(|a| a.exited).map(|a| a.last_seen_ms).max()
}

fn peak_metric(ev: &OpenEvent) -> &'static str {
    if ev.metrics.iter().any(|m| m.contains("thread")) {
        "threads"
    } else if ev.metrics.iter().any(|m| m.contains("available_memory")) {
        "available_memory"
    } else if ev.metrics.iter().any(|m| m.contains("commit")) {
        "commit"
    } else {
        "handles"
    }
}

fn peak_time(ev: &OpenEvent, metric: &str) -> i64 {
    let release_only = ev.patterns.len() == 1 && ev.patterns.contains(&Pattern::Release);
    let kind = metric_kind(metric);
    if metric.starts_with("system_") {
        let values = sys_values(ev, kind);
        if kind == MetricKind::AvailableMemory {
            if let Some((ts, _)) = values.iter().min_by_key(|(_, v)| *v) {
                return *ts;
            }
        } else if release_only {
            if let Some((ts, _)) = values.iter().min_by_key(|(_, v)| *v) {
                return *ts;
            }
        } else if let Some((ts, _)) = values.iter().max_by_key(|(_, v)| *v) {
            return *ts;
        }
    }
    ev.actors
        .iter()
        .filter_map(|a| {
            let values = actor_values(a, kind);
            values.into_iter().max_by_key(|(_, v)| *v)
        })
        .max_by_key(|(_, v)| *v)
        .map(|(ts, _)| ts)
        .unwrap_or(ev.first_triggered_ms)
}

fn onset_ms(ev: &OpenEvent, metric: &str) -> Option<i64> {
    let release = ev.patterns.len() == 1 && ev.patterns.contains(&Pattern::Release);
    let kind = metric_kind(metric);
    let values = if metric.starts_with("system_") {
        sys_values(ev, kind)
    } else {
        // C2: 口径和峰值一致——取变化幅度最大的那个触发主体，避免拿到别的进程的时间。
        let mut chosen: Option<Vec<(i64, i64)>> = None;
        let mut best_range = -1i64;
        for actor in scope_actors(ev, metric) {
            let series = actor_values(actor, kind);
            if series.len() < 2 {
                continue;
            }
            let range = (series[series.len() - 1].1 - series[0].1).abs();
            if range > best_range {
                best_range = range;
                chosen = Some(series);
            }
        }
        chosen.unwrap_or_default()
    };
    let baseline = values.first().map(|(_, v)| *v)?;
    let mut result = None;
    for (ts, value) in &values {
        let moved = if release { *value < baseline } else { *value > baseline };
        if moved {
            result = Some(*ts);
            break;
        }
    }
    result
}

fn opt_triplet(values: impl Iterator<Item = (i64, Option<i64>)>) -> (Option<i64>, Option<i64>, Option<i64>) {
    let vals: Vec<(i64, i64)> = values.filter_map(|(ts, v)| v.map(|v| (ts, v))).collect();
    let start = vals.first().map(|(_, v)| *v);
    let end = vals.last().map(|(_, v)| *v);
    let peak = vals.iter().map(|(_, v)| *v).max();
    (start, peak, end)
}

fn opt_low(values: impl Iterator<Item = Option<u64>>) -> (Option<i64>, Option<i64>, Option<i64>) {
    let vals: Vec<i64> = values.filter_map(|v| v.map(|v| v as i64)).collect();
    let start = vals.first().copied();
    let end = vals.last().copied();
    let low = vals.iter().copied().min();
    (start, low, end)
}

pub struct AlignMember<'a> {
    pub first_ms: i64,
    pub last_ms: i64,
    pub exited: bool,
    pub appeared: bool,
    pub points: &'a [SeriesPoint],
}

pub fn aligned_handle_peak(members: &[AlignMember<'_>], max_gap_ms: i64) -> Option<(i64, i64, Option<i64>)> {
    aligned_peak(members, max_gap_ms, |p| p.handles.map(|v| v as i64))
}

fn aligned_commit_peak(members: &[AlignMember<'_>], max_gap_ms: i64) -> Option<(i64, i64, Option<i64>)> {
    aligned_peak(members, max_gap_ms, |p| p.commit.map(|v| v as i64))
}

fn aligned_peak(members: &[AlignMember<'_>], max_gap_ms: i64, pick: impl Fn(&SeriesPoint) -> Option<i64>) -> Option<(i64, i64, Option<i64>)> {
    let mut times = BTreeSet::new();
    for m in members {
        for p in m.points {
            times.insert(p.ts_ms);
        }
    }
    let mut best: Option<(i64, i64)> = None;
    let mut start: Option<i64> = None;
    for ts in times {
        let mut sum = 0i64;
        let mut ok = true;
        for m in members {
            match align_value(m, ts, max_gap_ms, &pick) {
                Some(v) => sum += v,
                None => ok = false,
            }
        }
        if !ok {
            continue;
        }
        if start.is_none() {
            start = Some(sum);
        }
        if best.is_none_or(|(peak, _)| sum > peak) {
            best = Some((sum, ts));
        }
    }
    let born_only = !members.is_empty() && members.iter().all(|m| m.appeared);
    best.map(|(peak, ts)| {
        // C2: 全体都在窗口内出生、且第一个对齐点已经是峰值时，出生就是增长。
        // 对齐序列里能看到基线时，增长只算基线到峰值。
        let growth = start.map(|s| if born_only && s == peak { peak } else { peak - s });
        (peak, ts, growth)
    })
}

fn align_value(m: &AlignMember<'_>, ts: i64, max_gap_ms: i64, pick: &impl Fn(&SeriesPoint) -> Option<i64>) -> Option<i64> {
    if let Some(p) = m.points.iter().rev().find(|p| p.ts_ms == ts) {
        return pick(p);
    }
    if m.exited && ts > m.last_ms {
        return Some(0);
    }
    if ts < m.first_ms {
        return Some(0);
    }
    if let Some(p) = m.points.iter().rev().find(|p| p.ts_ms <= ts) {
        if ts - p.ts_ms <= max_gap_ms && !p.gap_before {
            return pick(p);
        }
    }
    None
}

fn value_at_handles(actor: &EvActor, ts: i64, max_gap: i64) -> Option<i64> {
    let m = AlignMember {
        first_ms: actor.first_seen_ms,
        last_ms: actor.last_seen_ms,
        exited: actor.exited,
        appeared: actor.appeared,
        points: &actor.series,
    };
    align_value(&m, ts, max_gap, &|p| p.handles.map(|v| v as i64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ResourceTrackConfig {
        ResourceTrackConfig {
            enabled: true,
            retain_secs: 30,
            post_secs: 3,
            system_handle_growth: 50,
            system_handle_window_ms: 5_000,
            process_handle_growth: 30,
            process_handle_window_ms: 5_000,
            process_handle_high: 500,
            process_commit_growth_bytes: 1_000,
            process_commit_window_ms: 5_000,
            system_avail_drop_bytes: 5_000,
            system_avail_window_ms: 5_000,
            process_thread_growth: 10,
            process_thread_window_ms: 5_000,
            system_handle_drop: 80,
            system_handle_drop_window_ms: 5_000,
            app_handle_growth: 40,
            app_commit_growth_bytes: 1_000,
            sustained_windows: 3,
            sustained_window_ms: 1_000,
            recovery_ratio: 0.7,
            merge_gap_ms: 5_000,
            max_sample_gap_ms: 5_000,
            max_event_secs: 30,
            detail_retention_days: 7,
            summary_retention_days: 30,
            max_series_bytes: 1024 * 1024,
            max_queue: 4,
            flush_interval_ms: 0,
            minute_retention_hours: 24,
            max_minute_bytes: 128 * 1024 * 1024,
        }
    }

    fn row(pid: u32, created: u64, parent: u32, name: &str, handles: u32, commit: u64, threads: u32) -> TableProcess {
        TableProcess {
            pid,
            parent_pid: parent,
            name: name.into(),
            created_at: created,
            cpu_time_100ns: 0,
            working_set: 1024 * 1024,
            commit_bytes: commit,
            private_working_set: commit / 2,
            handle_count: handles,
            thread_count: threads,
            read_bytes: 0,
            write_bytes: 0,
        }
    }

    fn feed(tr: &mut ResourceTracker, ts: i64, rows: &[TableProcess], handles: Option<u32>, avail: Option<u64>) {
        let cpu = HashMap::new();
        let known = HashSet::new();
        tr.ingest(IngestInput {
            ts_ms: ts,
            processes_ok: true,
            rows,
            cpu: &cpu,
            cpu_known: &known,
            sys_handles: handles,
            sys_avail_bytes: avail,
            sys_commit_bytes: None,
            process_count: rows.len() as u32 + 40,
        });
    }

    fn latest(tr: &mut ResourceTracker) -> Option<PersistSnapshot> {
        tr.take_snapshots().pop()
    }

    fn actor<'a>(snap: &'a PersistSnapshot, name: &str) -> &'a PersistActor {
        snap.actors.iter().find(|a| a.name == name).unwrap_or_else(|| panic!("missing {name}"))
    }

    #[test]
    // C2: 序列编码必须保留 CPU 未知状态，Agent 才不会把缺数据读成 0。
    fn series_codec_roundtrip_keeps_unknown_cpu() {
        let points = vec![SeriesPoint {
            ts_ms: 10,
            cpu_x100: None,
            handles: Some(4),
            threads: Some(1),
            commit: Some(9),
            working_set: None,
            private_working_set: Some(3),
            read_delta: None,
            write_delta: Some(0),
            gap_before: true,
        }];
        let back = decode_process_series(&encode_process_series(&points)).unwrap();
        assert_eq!(back, points);
    }

    #[test]
    // C2: 低 CPU 的句柄暴涨在进程退出并释放后仍要能找回。
    fn low_cpu_handle_spike_is_kept_after_exit_and_release() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 1_700_000_000_000;
        for i in 0..4 {
            feed(&mut tr, t0 + i * 1000, &[row(50, 100, 7, "quiet.exe", 10, 100, 2)], Some(1000), Some(8000));
        }
        assert!(latest(&mut tr).is_none());
        feed(&mut tr, t0 + 4000, &[row(50, 100, 7, "quiet.exe", 80, 100, 2)], Some(1070), Some(8000));
        let snap = latest(&mut tr).expect("spike");
        let a = actor(&snap, "quiet.exe");
        assert!(a.handles_growth.unwrap() >= 70);
        assert_eq!(a.parent_pid, Some(7));
        assert_eq!(a.parent_link, "unknown");
        assert!(!a.exited);
        feed(&mut tr, t0 + 5000, &[row(50, 100, 7, "quiet.exe", 12, 100, 2)], Some(1002), Some(8000));
        feed(&mut tr, t0 + 6000, &[], Some(1000), Some(8000));
        feed(&mut tr, t0 + 7000, &[], Some(1000), Some(8000));
        let end = latest(&mut tr).expect("after exit");
        let a = actor(&end, "quiet.exe");
        assert!(a.exited);
        assert!(a.recovered);
        assert_eq!(end.status, "recovered");
        assert!(end.ended_ms.is_some());
        assert!(a.handles_peak.unwrap() >= 80);
        assert!(decode_process_series(&end.series[0].blob).unwrap().len() >= 4);
    }

    #[test]
    // C2: 一直高位运行的进程不能被当成新出生的异常。
    fn existing_high_process_is_not_a_birth_spike() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 1_800_000_000_000;
        feed(&mut tr, t0, &[row(9, 5, 0, "resident.exe", 90_000, 10, 1)], Some(90_000), Some(100));
        feed(&mut tr, t0 + 1000, &[row(9, 5, 0, "resident.exe", 90_000, 10, 1)], Some(90_000), Some(100));
        assert!(latest(&mut tr).is_none());
    }

    #[test]
    // C6: System 日常高句柄基线不告警，突然跳变才告警。
    fn system_flat_baseline_does_not_alert_and_jump_does() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 1_900_000_000_000;
        for i in 0..6 {
            feed(&mut tr, t0 + i * 1000, &[row(4, 1, 0, "System", 20_000, 10, 100)], Some(20_000), Some(1000));
        }
        assert!(latest(&mut tr).is_none(), "flat System under ceiling must stay quiet");
        feed(&mut tr, t0 + 6000, &[row(4, 1, 0, "System", 20_200, 10, 100)], Some(20_200), Some(1000));
        let snap = latest(&mut tr).expect("system growth");
        assert!(snap.metrics_json.contains("system_handles") || snap.actors.iter().any(|a| a.name == "System"));
    }

    #[test]
    // C2: 持续增长按窗口累计，单次阈值不等于泄漏。
    fn sustained_growth_is_not_a_single_threshold_leak() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_000_000_000_000;
        for (i, h) in [10u32, 25, 45, 70].into_iter().enumerate() {
            feed(&mut tr, t0 + i as i64 * 1000, &[row(3, 9, 0, "grow.exe", h, 10, 1)], Some(1000 + h), Some(1000));
        }
        let snap = tr
            .take_snapshots()
            .into_iter()
            .find(|s| s.actors.iter().any(|a| a.name == "grow.exe"))
            .expect("growth");
        assert!(snap.patterns_json.contains("suspected_leak"), "{}", snap.patterns_json);
        let mut flat = ResourceTracker::new(cfg());
        for i in 0..8 {
            feed(&mut flat, t0 + i * 1000, &[row(3, 9, 0, "flat.exe", 40, 10, 1)], Some(1040), Some(1000));
        }
        assert!(latest(&mut flat).is_none());
    }

    #[test]
    // C2: 应用树峰值按同一时刻对齐求和，不重复计时。
    fn children_sum_without_double_counting_peaks() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_100_000_000_000;
        let tick = |tr: &mut ResourceTracker, i: i64, a: u32, b: u32| {
            feed(tr, t0 + i * 1000, &[
                row(1, 10, 0, "app.exe", 5, 10, 1),
                row(2, 11, 1, "a.exe", a, 10, 1),
                row(3, 12, 1, "b.exe", b, 10, 1),
            ], Some(5000 + a + b), Some(1000));
        };
        tick(&mut tr, 0, 5, 5);
        tick(&mut tr, 1, 5, 5);
        tick(&mut tr, 2, 30, 30);
        let snap = latest(&mut tr).expect("app");
        let root = actor(&snap, "app.exe");
        assert_eq!(root.role, "root");
        assert_eq!(root.parent_link, "none");
        assert!(root.tree_handles_peak.unwrap() <= 5 + 30 + 30);
        assert!(root.tree_handles_peak.unwrap() < 30 + 30 + 30);
        assert_eq!(actor(&snap, "a.exe").parent_created_at, Some(10));
        assert_eq!(actor(&snap, "a.exe").parent_link, "observed");
    }

    #[test]
    // C2: 子进程先于父进程出现在列表时仍能建立父子关系。
    fn child_listed_before_parent_still_links() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_150_000_000_000;
        let rows = |handles: u32| {
            vec![
                row(2, 11, 1, "child.exe", handles, 10, 1),
                row(1, 10, 0, "app.exe", 5, 10, 1),
            ]
        };
        feed(&mut tr, t0, &rows(10), Some(1000), Some(1000));
        feed(&mut tr, t0 + 1000, &rows(80), Some(1100), Some(1000));
        let snap = latest(&mut tr).expect("linked");
        let child = actor(&snap, "child.exe");
        assert_eq!(child.parent_link, "observed");
        assert_eq!(child.parent_created_at, Some(10));
        assert_eq!(child.parent_pid, Some(1));
    }

    #[test]
    // C2: 服务停止时未结束事件要标记为 interrupted，而不是永远 ongoing。
    fn shutdown_marks_a_still_open_event_interrupted() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_180_000_000_000;
        for i in 0..3 {
            feed(&mut tr, t0 + i * 1000, &[row(9, 50, 0, "open.exe", 10, 10, 1)], Some(1000), Some(1000));
        }
        feed(&mut tr, t0 + 3000, &[row(9, 50, 0, "open.exe", 80, 10, 1)], Some(1080), Some(1000));
        tr.shutdown(t0 + 3000);
        let snap = latest(&mut tr).expect("shutdown");
        assert_eq!(snap.status, "interrupted");
        assert!(snap.ended_ms.is_some());
        assert!(!snap.complete);
    }

    #[test]
    // C2: 一出生就高资源的进程，出生本身就是增长。
    fn process_born_already_high_counts_the_birth_as_growth() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_170_000_000_000;
        feed(&mut tr, t0, &[], Some(1000), Some(1000));
        feed(&mut tr, t0 + 1000, &[], Some(1000), Some(1000));
        feed(&mut tr, t0 + 2000, &[row(9, 50, 0, "born.exe", 80, 10, 1)], Some(1080), Some(1000));
        feed(&mut tr, t0 + 3000, &[row(9, 50, 0, "born.exe", 80, 10, 1)], Some(1080), Some(1000));
        let snap = latest(&mut tr).expect("birth");
        let born = actor(&snap, "born.exe");
        assert!(born.born_in_window);
        assert_eq!(born.handles_growth, Some(80));
        assert_eq!(born.attribution, "born_in_window");
    }

    #[test]
    // C2: 进程退出导致的总量下降要归因到退出进程。
    fn exit_drops_are_attributed_instead_of_left_unknown() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_160_000_000_000;
        for i in 0..3 {
            feed(&mut tr, t0 + i * 1000, &[row(9, 50, 0, "burst.exe", 200, 10, 1)], Some(5000), Some(1000));
        }
        assert!(latest(&mut tr).is_none());
        feed(&mut tr, t0 + 3000, &[], Some(4800), Some(1000));
        let snap = latest(&mut tr).expect("release");
        assert!(snap.metrics_json.contains("system_handle"));
        let burst = actor(&snap, "burst.exe");
        assert!(burst.exited);
        assert_eq!(burst.handles_released_on_exit, Some(200));
        assert_eq!(snap.unattributed_handles, Some(0));
    }

    #[test]
    // C2: 父进程已经退出，子进程又正好在采样中断后第一次出现时，仍要记下句柄增长和启动者。
    fn child_born_on_a_gap_after_the_parent_exits_is_still_recorded() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 1_700_000_000_000i64;
        let parent_created = unix_ms_to_filetime(t0 - 5_000);
        let child_created = unix_ms_to_filetime(t0 + 1_200);
        let parent = row(1, parent_created, 0, "parent.exe", 10, 10, 1);
        let child = row(2, child_created, 1, "child.exe", 220, 10, 1);
        feed(&mut tr, t0, &[parent.clone()], Some(100), Some(100));
        feed(&mut tr, t0 + 1_000, &[parent], Some(100), Some(100));
        feed(&mut tr, t0 + 7_000, &[child], Some(320), Some(100));
        let snaps = tr.take_snapshots();
        let child_actor = snaps
            .iter()
            .flat_map(|snap| &snap.actors)
            .find(|actor| actor.name == "child.exe")
            .expect("child born during a gap was not recorded");
        assert!(child_actor.handles_growth.unwrap_or(0) >= 150, "{child_actor:?}");
        assert_eq!(child_actor.parent_pid, Some(1));
        assert!(
            snaps.iter().all(|snap| snap.actors.iter().all(|actor| actor.name != "parent.exe" || actor.handles_growth.unwrap_or(0) < 150)),
            "the gap was turned into the parent's growth"
        );
    }

    fn unix_ms_to_filetime(ms: i64) -> u64 {
        (ms as u64).saturating_mul(10_000).saturating_add(11_644_473_600_000_0000)
    }

    #[test]
    // C2: 父进程退出后子进程仍保留身份和父子关系。
    fn parent_exit_keeps_identity_and_child_survives() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_200_000_000_000;
        feed(&mut tr, t0, &[row(1, 10, 0, "parent.exe", 10, 10, 1), row(2, 20, 1, "child.exe", 10, 10, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 1000, &[row(1, 10, 0, "parent.exe", 80, 10, 1), row(2, 20, 1, "child.exe", 10, 10, 1)], Some(180), Some(100));
        feed(&mut tr, t0 + 2000, &[row(2, 20, 1, "child.exe", 10, 10, 1)], Some(100), Some(100));
        let snap = latest(&mut tr).expect("event");
        let child = actor(&snap, "child.exe");
        assert_eq!(child.parent_created_at, Some(10));
        assert_eq!(child.parent_link, "observed");
        assert!(!child.exited);
        assert!(actor(&snap, "parent.exe").exited);
    }

    #[test]
    // C2: PID 复用必须区分为不同进程实例。
    fn pid_reuse_is_a_different_instance() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_300_000_000_000;
        feed(&mut tr, t0, &[row(8, 100, 0, "same.exe", 10, 10, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 1000, &[row(8, 100, 0, "same.exe", 90, 10, 1)], Some(180), Some(100));
        feed(&mut tr, t0 + 2000, &[row(8, 200, 0, "same.exe", 10, 10, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 3000, &[row(8, 200, 0, "same.exe", 70, 10, 1)], Some(170), Some(100));
        let snaps = tr.take_snapshots();
        let old = snaps
            .iter()
            .flat_map(|s| &s.actors)
            .find(|a| a.created_at == 100)
            .expect("old instance");
        let new = snaps
            .iter()
            .flat_map(|s| &s.actors)
            .find(|a| a.created_at == 200)
            .expect("new instance");
        assert!(old.exited);
        assert!(!new.exited);
        assert_ne!(old.created_at, new.created_at);
    }

    #[test]
    // C2: 采样中断后不能把未知当成增长。
    fn gap_does_not_turn_unknown_into_growth() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_400_000_000_000;
        feed(&mut tr, t0, &[row(4, 1, 0, "app.exe", 10, 10, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 1000, &[row(4, 1, 0, "app.exe", 10, 10, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 20_000, &[row(4, 1, 0, "app.exe", 10_000, 10, 1)], Some(20_000), Some(100));
        assert!(latest(&mut tr).is_none());
    }

    #[test]
    // C2: 一次采样失败不能把进程资源清零。
    fn failed_sample_does_not_zero_the_process() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_500_000_000_000;
        feed(&mut tr, t0, &[row(4, 1, 0, "app.exe", 40, 10, 1)], Some(100), Some(100));
        let cpu = HashMap::new();
        let known = HashSet::new();
        tr.ingest(IngestInput {
            ts_ms: t0 + 1000,
            processes_ok: false,
            rows: &[],
            cpu: &cpu,
            cpu_known: &known,
            sys_handles: None,
            sys_avail_bytes: None,
            sys_commit_bytes: None,
            process_count: 0,
        });
        feed(&mut tr, t0 + 2000, &[row(4, 1, 0, "app.exe", 40, 10, 1)], Some(100), Some(100));
        assert!(latest(&mut tr).is_none());
        assert_eq!(tr.slot_count(), 1);
    }

    #[test]
    // C2: 对齐后的峰值不能等于各成员峰值直接相加。
    fn aligned_peak_is_not_the_sum_of_individual_peaks() {
        let a = vec![
            SeriesPoint { ts_ms: 0, cpu_x100: None, handles: Some(10), threads: None, commit: None, working_set: None, private_working_set: None, read_delta: None, write_delta: None, gap_before: false },
            SeriesPoint { ts_ms: 1, cpu_x100: None, handles: Some(100), threads: None, commit: None, working_set: None, private_working_set: None, read_delta: None, write_delta: None, gap_before: false },
            SeriesPoint { ts_ms: 2, cpu_x100: None, handles: Some(10), threads: None, commit: None, working_set: None, private_working_set: None, read_delta: None, write_delta: None, gap_before: false },
        ];
        let b = vec![
            SeriesPoint { ts_ms: 0, cpu_x100: None, handles: Some(10), threads: None, commit: None, working_set: None, private_working_set: None, read_delta: None, write_delta: None, gap_before: false },
            SeriesPoint { ts_ms: 1, cpu_x100: None, handles: Some(10), threads: None, commit: None, working_set: None, private_working_set: None, read_delta: None, write_delta: None, gap_before: false },
            SeriesPoint { ts_ms: 2, cpu_x100: None, handles: Some(100), threads: None, commit: None, working_set: None, private_working_set: None, read_delta: None, write_delta: None, gap_before: false },
        ];
        let members = [
            AlignMember { first_ms: 0, last_ms: 2, exited: false, appeared: false, points: &a },
            AlignMember { first_ms: 0, last_ms: 2, exited: false, appeared: false, points: &b },
        ];
        let (peak, _, _) = aligned_handle_peak(&members, 1000).unwrap();
        assert_eq!(peak, 110);
    }

    #[test]
    // C2: 相邻异常合并成一个事件，待写队列保持有界。
    fn adjacent_spikes_merge_and_queue_stays_bounded() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_600_000_000_000;
        feed(&mut tr, t0, &[row(1, 1, 0, "a.exe", 10, 1, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 1000, &[row(1, 1, 0, "a.exe", 10, 1, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 2000, &[row(1, 1, 0, "a.exe", 80, 1, 1)], Some(200), Some(100));
        feed(&mut tr, t0 + 3000, &[row(1, 1, 0, "a.exe", 160, 1, 1)], Some(300), Some(100));
        // C2: 同一进程的连续上涨并成一件事；系统总量变化单独成一件事，不再互相吞并。
        let snaps = tr.take_snapshots();
        assert!(snaps.len() <= 4, "queue grew: {}", snaps.len());
        let process_events = snaps
            .iter()
            .filter(|s| s.metrics_json.contains("process_handles") && !s.metrics_json.contains("system_handles"))
            .count();
        assert_eq!(process_events, 1, "adjacent process spikes were not merged");
    }

    #[test]
    // C2: 内存释放要可见并能判定恢复。
    fn memory_release_is_visible() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_700_000_000_000;
        feed(&mut tr, t0, &[row(1, 1, 0, "mem.exe", 10, 100, 1)], Some(100), Some(20_000));
        feed(&mut tr, t0 + 1000, &[row(1, 1, 0, "mem.exe", 10, 100, 1)], Some(100), Some(20_000));
        feed(&mut tr, t0 + 2000, &[row(1, 1, 0, "mem.exe", 10, 5_000, 1)], Some(100), Some(10_000));
        let snap = latest(&mut tr).expect("commit");
        let a = actor(&snap, "mem.exe");
        assert!(a.commit_growth.unwrap() >= 4_000);
        feed(&mut tr, t0 + 5000, &[row(1, 1, 0, "mem.exe", 10, 150, 1)], Some(100), Some(19_000));
        feed(&mut tr, t0 + 6000, &[row(1, 1, 0, "mem.exe", 10, 150, 1)], Some(100), Some(19_000));
        let end = latest(&mut tr).expect("released");
        assert!(actor(&end, "mem.exe").recovered);
    }

    // C2: 一次异常里进程数超过上限时，触发主体必须优先保留，辅助子进程可被淘汰。
    // C2: 同级进程超过上限时，触发主体必须优先保留。
    #[test]
    fn triggering_process_survives_many_siblings() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_800_000_000_000;
        let boss = row(500, 1, 0, "boss.exe", 10, 10, 1);
        let mut rows = vec![boss.clone()];
        for i in 0..150u32 {
            rows.push(row(1000 + i, 2, 500, &format!("kid{i}.exe"), 10, 10, 1));
        }
        feed(&mut tr, t0, &rows, Some(2000), Some(1000));
        feed(&mut tr, t0 + 1000, &rows, Some(2000), Some(1000));
        let mut spike = rows;
        spike[0] = row(500, 1, 0, "boss.exe", 400, 10, 1);
        feed(&mut tr, t0 + 2000, &spike, Some(2400), Some(1000));
        let snap = tr
            .take_snapshots()
            .into_iter()
            .find(|s| s.actors.iter().any(|a| a.name == "boss.exe"))
            .expect("boss event");
        assert!(snap.actors.len() <= MAX_ACTORS, "actors={}", snap.actors.len());
        let boss_actor = actor(&snap, "boss.exe");
        assert!(boss_actor.handles_growth.unwrap() >= 300, "{boss_actor:?}");
    }

    // C2: 共同启动者下面的兄弟进程各自触发时，不能被按共同祖先并成一个异常。
    // C2: 共同启动者下面的兄弟进程不能并成一个异常。
    #[test]
    fn siblings_with_a_shared_launcher_stay_separate_events() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_850_000_000_000;
        let base = [
            row(600, 1, 0, "launcher.exe", 10, 10, 1),
            row(601, 2, 600, "a.exe", 10, 10, 1),
            row(602, 3, 600, "b.exe", 10, 10, 1),
        ];
        feed(&mut tr, t0, &base, Some(1000), Some(1000));
        feed(&mut tr, t0 + 1000, &base, Some(1000), Some(1000));
        feed(
            &mut tr,
            t0 + 2000,
            &[
                row(600, 1, 0, "launcher.exe", 10, 10, 1),
                row(601, 2, 600, "a.exe", 310, 10, 1),
                row(602, 3, 600, "b.exe", 10, 10, 1),
            ],
            Some(1000),
            Some(1000),
        );
        feed(
            &mut tr,
            t0 + 3000,
            &[
                row(600, 1, 0, "launcher.exe", 10, 10, 1),
                row(601, 2, 600, "a.exe", 310, 10, 1),
                row(602, 3, 600, "b.exe", 310, 10, 1),
            ],
            Some(1000),
            Some(1000),
        );
        let snaps = tr.take_snapshots();
        let a_only = snaps.iter().any(|s| {
            s.actors.iter().any(|a| a.name == "a.exe") && !s.actors.iter().any(|a| a.name == "b.exe")
        });
        let b_only = snaps.iter().any(|s| {
            s.actors.iter().any(|a| a.name == "b.exe") && !s.actors.iter().any(|a| a.name == "a.exe")
        });
        assert!(a_only && b_only, "siblings were merged");
    }

    // C2: PID 复用后，创建时间晚于子进程的「父进程」不能被当成真实父进程。
    // C2: PID 复用后不能建立错误的父子关系。
    #[test]
    fn reused_parent_pid_is_not_linked() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_900_000_000_000;
        let rows = |child_handles: u32| {
            [
                row(700, 5_000, 0, "late.exe", 10, 10, 1),
                row(701, 3_000, 700, "child.exe", child_handles, 10, 1),
            ]
        };
        feed(&mut tr, t0, &rows(10), Some(1000), Some(1000));
        feed(&mut tr, t0 + 1000, &rows(400), Some(1000), Some(1000));
        let snap = tr
            .take_snapshots()
            .into_iter()
            .find(|s| s.actors.iter().any(|a| a.name == "child.exe"))
            .expect("child event");
        let child = actor(&snap, "child.exe");
        assert!(!child.parent_known, "{child:?}");
        assert_eq!(child.parent_link, "unknown");
    }

    // C2: 峰值的时刻必须按实际触发的指标记录，而不是永远用句柄峰值的时间。
    // C2: 峰值时刻要按实际触发的指标记录。
    #[test]
    fn peak_time_follows_the_triggering_metric() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_950_000_000_000;
        feed(&mut tr, t0, &[row(1, 1, 0, "mix.exe", 10, 100, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 1000, &[row(1, 1, 0, "mix.exe", 300, 100, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 2000, &[row(1, 1, 0, "mix.exe", 300, 2_000_000, 1)], Some(100), Some(100));
        let snap = latest(&mut tr).expect("mixed event");
        assert_eq!(snap.peak_metric, "commit");
        assert_eq!(snap.peak_ms, Some(t0 + 2000));
        assert_eq!(actor(&snap, "mix.exe").handles_peak_ms, Some(t0 + 1000));
        assert_eq!(snap.started_ms, t0 + 1000);
    }

    // C2: 服务重启后相同进程和序号也不能生成相同事件键，否则会覆盖历史事件。
    // C2: 服务重启后事件键不能重复，避免覆盖历史事件。
    #[test]
    fn sessions_do_not_share_track_keys() {
        let mut first = ResourceTracker::new(cfg());
        let mut second = ResourceTracker::new(cfg());
        let t0 = 3_000_000_000_000;
        for tr in [&mut first, &mut second] {
            feed(tr, t0, &[row(1, 1, 0, "same.exe", 10, 10, 1)], Some(100), Some(100));
            feed(tr, t0 + 1000, &[row(1, 1, 0, "same.exe", 90, 10, 1)], Some(100), Some(100));
        }
        let a = latest(&mut first).expect("first");
        let b = latest(&mut second).expect("second");
        assert_ne!(a.track_key, b.track_key);
    }

    // C2: 只有触发指标的回落才算恢复，其他进程的内存回落不能把事件判成已恢复。
    // C2: 恢复只按触发指标判断，无关进程的回落不算恢复。
    #[test]
    fn recovery_is_judged_on_the_triggering_metric() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 3_050_000_000_000;
        feed(
            &mut tr,
            t0,
            &[
                row(800, 1, 0, "holder.exe", 10, 1_000, 1),
                row(801, 2, 800, "helper.exe", 10, 5_000_000, 1),
            ],
            Some(1000),
            Some(1000),
        );
        feed(
            &mut tr,
            t0 + 1000,
            &[
                row(800, 1, 0, "holder.exe", 10, 5_000_000, 1),
                row(801, 2, 800, "helper.exe", 10, 1_000, 1),
            ],
            Some(1000),
            Some(1000),
        );
        let snap = tr
            .take_snapshots()
            .into_iter()
            .find(|s| s.actors.iter().any(|a| a.name == "holder.exe"))
            .expect("holder event");
        assert_eq!(snap.status, "ongoing", "helper memory drop must not count as recovery");
    }

    // C2: 增长停下后高位稳定应识别为高位稳定，而不是一路持续报疑似泄漏。
    // C2: 增长后转为高位稳定要单独识别，不再持续报疑似泄漏。
    #[test]
    fn growth_then_flat_is_sustained_high_not_a_leak() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 3_100_000_000_000;
        let mut last = None;
        for (i, h) in [10u32, 300, 600, 600, 600, 600, 600, 600, 600].into_iter().enumerate() {
            feed(&mut tr, t0 + i as i64 * 1000, &[row(3, 9, 0, "plateau.exe", h, 10, 1)], Some(1000), Some(1000));
            last = tr
                .take_snapshots()
                .into_iter()
                .find(|s| s.actors.iter().any(|a| a.name == "plateau.exe"))
                .or(last);
        }
        let snap = last.expect("plateau event");
        assert!(snap.patterns_json.contains("sustained_high"), "{}", snap.patterns_json);
        assert!(!snap.patterns_json.contains("suspected_leak"), "{}", snap.patterns_json);
    }

    // C2: 单个进程内存增长不到阈值时，应用整体内存增长仍要能被发现。
    // C2: 单进程内存增长不到阈值时，应用整体内存增长仍要能被发现。
    #[test]
    fn app_level_commit_growth_is_detected() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 3_150_000_000_000;
        let rows = |a: u64, b: u64| {
            [
                row(900, 1, 0, "suite.exe", 10, 100, 1),
                row(901, 2, 900, "one.exe", 10, a, 1),
                row(902, 3, 900, "two.exe", 10, b, 1),
            ]
        };
        feed(&mut tr, t0, &rows(100, 100), Some(1000), Some(1000));
        feed(&mut tr, t0 + 1000, &rows(100, 100), Some(1000), Some(1000));
        feed(&mut tr, t0 + 2000, &rows(700, 700), Some(1000), Some(1000));
        let snap = tr
            .take_snapshots()
            .into_iter()
            .find(|s| s.metrics_json.contains("app_commit"))
            .expect("app commit event");
        let root = actor(&snap, "suite.exe");
        assert_eq!(root.role, "root");
        assert!(root.tree_commit_growth.unwrap_or(0) >= 1_000, "{root:?}");
    }

    // C2: 开事件名额用尽被迫收尾时，触发主体退出后仍要补上退出和释放信息。
    #[test]
    fn force_closed_event_still_records_the_subject_exit() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 3_200_000_000_000;
        let mut rows: Vec<TableProcess> = (1..=(MAX_OPEN as u32 + 2))
            .map(|pid| row(pid, 10, 0, &format!("p{pid}.exe"), 10, 10, 1))
            .collect();
        feed(&mut tr, t0, &rows, Some(10_000), Some(1_000));
        for r in rows.iter_mut() {
            r.handle_count = 110;
        }
        feed(&mut tr, t0 + 1000, &rows, Some(10_000), Some(1_000));
        assert_eq!(tr.open_event_count(), MAX_OPEN);
        rows.remove(0);
        feed(&mut tr, t0 + 2000, &rows, Some(10_000), Some(1_000));
        let ev = tr
            .take_snapshots()
            .into_iter()
            .filter(|s| s.actors.iter().any(|a| a.pid == 1))
            .next_back()
            .expect("p1 event");
        let p1 = ev.actors.iter().find(|a| a.pid == 1).expect("p1 actor");
        assert!(p1.exited, "exit lost after force close: {p1:?}");
        assert!(p1.handles_released_on_exit.unwrap_or(0) >= 100, "{p1:?}");
        assert_ne!(ev.status, "ongoing", "{:?}", ev.status);
    }

    #[test]
    // C2: 先在高位稳住再上涨、随后回到原位，增长和恢复都按这段上涨计算。
    fn stable_baseline_growth_is_not_measured_from_zero() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 3_500_000_000_000;
        feed(&mut tr, t0, &[], Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 1_000, &[row(1, 1, 0, "resident.exe", 10_000, 10, 1)], Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 2_000, &[row(1, 1, 0, "resident.exe", 10_000, 10, 1)], Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 3_000, &[row(1, 1, 0, "resident.exe", 15_000, 10, 1)], Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 4_000, &[row(1, 1, 0, "resident.exe", 10_000, 10, 1)], Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 7_000, &[row(1, 1, 0, "resident.exe", 10_000, 10, 1)], Some(1_000), Some(1_000));
        let end = tr
            .take_snapshots()
            .into_iter()
            .filter(|s| s.actors.iter().any(|a| a.name == "resident.exe"))
            .next_back()
            .expect("resident");
        let resident = actor(&end, "resident.exe");
        assert_eq!(resident.handles_growth, Some(5_000), "{resident:?}");
        assert_eq!(resident.handles_released, Some(5_000), "{resident:?}");
        assert!(resident.recovered, "{resident:?}");
        assert_eq!(end.status, "recovered", "{}", end.status);
    }

    #[test]
    // C2: 线程数回到原位才算恢复，句柄回落不能把线程异常说成已经结束。
    fn thread_spike_stays_open_until_threads_come_back() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 3_400_000_000_000;
        feed(&mut tr, t0, &[row(1, 1, 0, "pool.exe", 100, 10, 4)], Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 1_000, &[row(1, 1, 0, "pool.exe", 100, 10, 4)], Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 2_000, &[row(1, 1, 0, "pool.exe", 20, 10, 40)], Some(1_000), Some(1_000));
        let snap = latest(&mut tr).expect("threads");
        assert!(snap.metrics_json.contains("process_threads"), "{}", snap.metrics_json);
        assert_eq!(snap.status, "ongoing", "{}", snap.status);
        feed(&mut tr, t0 + 3_000, &[row(1, 1, 0, "pool.exe", 20, 10, 4)], Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 6_000, &[row(1, 1, 0, "pool.exe", 20, 10, 4)], Some(1_000), Some(1_000));
        let end = tr
            .take_snapshots()
            .into_iter()
            .filter(|s| s.actors.iter().any(|a| a.name == "pool.exe"))
            .next_back()
            .expect("threads recovered");
        assert_eq!(end.status, "recovered", "{}", end.status);
        assert!(actor(&end, "pool.exe").recovered, "{:?}", actor(&end, "pool.exe"));
    }

    #[test]
    // C2: 系统级异常没有单独点名根进程时，子进程不能被标成主进程。
    fn system_event_does_not_mark_a_child_as_root() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 3_600_000_000_000;
        feed(
            &mut tr,
            t0,
            &[row(1, 10, 0, "app.exe", 10, 10, 1), row(2, 11, 1, "worker.exe", 10, 10, 1)],
            Some(1_000),
            Some(1_000),
        );
        feed(
            &mut tr,
            t0 + 1_000,
            &[row(1, 10, 0, "app.exe", 40, 10, 1), row(2, 11, 1, "worker.exe", 40, 10, 1)],
            Some(1_100),
            Some(1_000),
        );
        let snaps = tr.take_snapshots();
        let sys = snaps
            .iter()
            .find(|s| s.metrics_json.contains("system_handles"))
            .expect("system event");
        assert_eq!(actor(sys, "app.exe").role, "root");
        assert_eq!(actor(sys, "worker.exe").role, "child");
    }

    #[test]
    // C2: 系统句柄跳变不能把另一个进程的异常吞掉。
    fn system_spike_does_not_swallow_the_triggering_process() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 3_300_000_000_000;
        let base = [
            row(1, 1, 0, "launcher.exe", 10, 10, 1),
            row(2, 2, 1, "quiet.exe", 10, 10, 1),
            row(3, 3, 1, "loud.exe", 10, 10, 1),
        ];
        feed(&mut tr, t0, &base, Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 1_000, &base, Some(1_000), Some(1_000));
        feed(
            &mut tr,
            t0 + 2_000,
            &[
                row(1, 1, 0, "launcher.exe", 10, 10, 1),
                row(2, 2, 1, "quiet.exe", 10, 10, 1),
                row(3, 3, 1, "loud.exe", 400, 10, 1),
            ],
            Some(2_000),
            Some(1_000),
        );
        let snaps = tr.take_snapshots();
        let loud = snaps
            .iter()
            .find(|s| {
                s.metrics_json.contains("process_handles")
                    && s.actors.iter().any(|a| a.name == "loud.exe" && a.handles_growth.unwrap_or(0) >= 300)
            })
            .expect("loud process event");
        assert!(!loud.metrics_json.contains("system_handles"), "{}", loud.metrics_json);
        assert!(loud.actors.iter().all(|a| a.name != "quiet.exe"), "unrelated sibling was absorbed");
    }

    #[test]
    // C2: 进行中的快照可以被挤掉，已经结束的异常必须还能取出来。
    fn finished_events_survive_a_full_queue() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 3_700_000_000_000;
        let mut rows: Vec<_> = (1..=6u32)
            .map(|pid| row(pid, 10, 0, &format!("q{pid}.exe"), 10, 10, 1))
            .collect();
        feed(&mut tr, t0, &rows, Some(1_000), Some(1_000));
        for row in rows.iter_mut() {
            row.handle_count = 80;
        }
        feed(&mut tr, t0 + 1_000, &rows, Some(1_000), Some(1_000));
        for row in rows.iter_mut() {
            row.handle_count = 10;
        }
        feed(&mut tr, t0 + 2_000, &rows, Some(1_000), Some(1_000));
        feed(&mut tr, t0 + 5_000, &rows, Some(1_000), Some(1_000));
        let snaps = tr.take_snapshots();
        let mut ended = BTreeSet::new();
        for snap in &snaps {
            if snap.status == "recovered" {
                for actor in &snap.actors {
                    if actor.name.starts_with('q') && actor.handles_growth.unwrap_or(0) >= 70 {
                        ended.insert(actor.pid);
                    }
                }
            }
        }
        assert_eq!(ended.len(), 6, "lost finished events: {ended:?}");
    }

    #[test]
    // C2: 恢复时刻必须在峰值之后，不能把峰值前的低点当成已经恢复。
    fn recovery_time_is_after_the_peak_so_duration_is_not_negative() {
        let values = [(0, 50), (1_000, 10), (2_000, 400), (3_000, 40)];
        assert_eq!(first_recovered_ts(&values, 50, 0.7), Some(3_000));

        let mut tr = ResourceTracker::new(cfg());
        let t0 = 4_100_000_000_000;
        let handles = [50u32, 10, 400, 40, 40, 40, 40];
        let mut end = None;
        for (i, h) in handles.into_iter().enumerate() {
            feed(&mut tr, t0 + i as i64 * 1_000, &[row(11, 11, 0, "dip.exe", h, 10, 1)], Some(1_000), Some(8_000));
            end = tr
                .take_snapshots()
                .into_iter()
                .filter(|s| s.actors.iter().any(|a| a.name == "dip.exe"))
                .next_back()
                .or(end);
        }
        let snap = end.expect("dip event");
        let recovered = snap.recovered_ms.expect("recovered");
        let peak = snap.peak_ms.expect("peak");
        assert!(recovered >= snap.started_ms, "recovered {recovered} before start {}", snap.started_ms);
        assert!(recovered >= peak, "recovered {recovered} before peak {peak}");
        assert_eq!(recovered, t0 + 3_000);
    }

    #[test]
    // C2: 可用内存的回升只从最低点之后算，低点之前的高值不是恢复。
    fn available_memory_recovers_only_after_the_low() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 4_200_000_000_000;
        let avail = [20_000u64, 15_000, 1_000, 18_000, 18_000, 18_000, 18_000];
        let mut end = None;
        for (i, bytes) in avail.into_iter().enumerate() {
            feed(&mut tr, t0 + i as i64 * 1_000, &[row(12, 12, 0, "mem.exe", 10, 10, 1)], Some(1_000), Some(bytes));
            end = tr
                .take_snapshots()
                .into_iter()
                .filter(|s| s.metrics_json.contains("system_available_memory"))
                .next_back()
                .or(end);
        }
        let snap = end.expect("avail event");
        let recovered = snap.recovered_ms.expect("recovered");
        let sys = decode_system_series(&snap.system_series).expect("system series");
        let low_ts = sys
            .iter()
            .min_by_key(|point| point.avail_bytes.unwrap_or(u64::MAX))
            .map(|point| point.ts_ms)
            .expect("low");
        assert!(recovered >= snap.started_ms, "recovered {recovered} before start {}", snap.started_ms);
        assert!(recovered > low_ts, "recovered {recovered} is not after the low {low_ts}");
        assert_eq!(recovered, t0 + 3_000);
        assert_eq!(low_ts, t0 + 2_000);
    }

    fn long_cfg(max_event_secs: u64) -> ResourceTrackConfig {
        let mut cfg = cfg();
        cfg.max_event_secs = max_event_secs;
        cfg
    }

    #[test]
    // C2: 高位走平后自动结案，不再每到时长上限就切出下一段。
    fn flat_high_stabilizes_without_splitting() {
        let mut tr = ResourceTracker::new(long_cfg(10_000));
        let t0 = 4_300_000_000_000;
        let step = 4_000i64;
        let jump = t0 + 12_000;
        let mut saw_later_segment = false;
        let mut at_200 = None;
        let mut at_280 = None;
        let mut stabilized_at = None;
        let mut now = t0;
        while now <= jump + 440_000 {
            let handles = if now < jump { 10 } else { 4_000 };
            feed(&mut tr, now, &[row(13, 13, 0, "flat.exe", handles, 10, 1)], Some(1_000), Some(8_000));
            for snap in tr.take_snapshots() {
                if !snap.actors.iter().any(|a| a.name == "flat.exe") {
                    continue;
                }
                if stabilized_at.is_none() && snap.segment_index > 0 {
                    saw_later_segment = true;
                }
                if now == jump + 200_000 {
                    at_200 = Some(snap.status.clone());
                }
                if now == jump + 280_000 {
                    at_280 = Some(snap.status.clone());
                }
                if stabilized_at.is_none() && snap.status == "stabilized" {
                    stabilized_at = Some((now, snap.segment_index));
                }
            }
            now += step;
        }
        assert!(!saw_later_segment, "a flat high was split into another segment");
        assert_ne!(at_200.as_deref(), Some("stabilized"));
        assert_ne!(at_280.as_deref(), Some("stabilized"));
        let (when, segment) = stabilized_at.expect("flat high never stabilized");
        assert!(when > jump + 280_000, "closed at {when}, before the five-minute idle");
        assert_eq!(segment, 0);
    }

    #[test]
    // C2: 窗口内才出现、并且已经稳住的进程，两分钟就结案，不用再等五分钟。
    fn born_flat_stabilizes_sooner_than_an_existing_process() {
        let mut tr = ResourceTracker::new(long_cfg(10_000));
        let t0 = 4_400_000_000_000;
        feed(&mut tr, t0, &[], Some(1_000), Some(8_000));
        let birth = t0 + 4_000;
        let mut at_80 = None;
        let mut stabilized_at = None;
        let mut split = false;
        let mut now = birth;
        while now <= birth + 160_000 {
            feed(&mut tr, now, &[row(14, 14, 0, "born.exe", 4_000, 10, 1)], Some(1_000), Some(8_000));
            for snap in tr.take_snapshots() {
                if !snap.actors.iter().any(|a| a.name == "born.exe") {
                    continue;
                }
                if now == birth + 80_000 {
                    at_80 = Some(snap.status.clone());
                }
                if stabilized_at.is_none() && snap.segment_index > 0 {
                    split = true;
                }
                if stabilized_at.is_none() && snap.status == "stabilized" {
                    let born = actor(&snap, "born.exe").born_in_window;
                    stabilized_at = Some((now, snap.segment_index, born));
                }
            }
            now += 4_000;
        }
        assert_ne!(at_80.as_deref(), Some("stabilized"));
        assert!(!split, "a born flat process was split");
        let (when, segment, born) = stabilized_at.expect("born process never stabilized");
        assert!(born);
        assert!(when < birth + 300_000, "closed at {when}, used the five-minute idle");
        assert_eq!(segment, 0);
    }

    #[test]
    // C2: 指标还在涨时仍按原时长切开，不能被走平结案挡住。
    fn still_climbing_keeps_splitting_instead_of_stabilizing() {
        let mut tr = ResourceTracker::new(long_cfg(5));
        let t0 = 4_500_000_000_000;
        let mut later = false;
        let mut stabilized = false;
        for i in 0..14 {
            let handles = 10 + i * 100;
            feed(&mut tr, t0 + i as i64 * 1_000, &[row(15, 15, 0, "climb.exe", handles, 10, 1)], Some(1_000), Some(8_000));
            for snap in tr.take_snapshots() {
                if !snap.actors.iter().any(|a| a.name == "climb.exe") {
                    continue;
                }
                if snap.segment_index >= 1 && snap.prev_track_key.is_some() {
                    later = true;
                }
                if snap.status == "stabilized" {
                    stabilized = true;
                }
            }
        }
        assert!(later, "a still-climbing event was not split");
        assert!(!stabilized, "a still-climbing event was closed as stabilized");
    }

    #[test]
    // C2: 启动后新出生的进程在活过采样窗口后已有真实基线，不能再把稳定存量当成每秒新增长反复触发异常。
    fn born_process_does_not_refire_after_window_elapses() {
        let mut cfg = ResourceTrackConfig::default();
        cfg.process_commit_growth_bytes = 500;
        cfg.process_commit_window_ms = 5_000;
        cfg.post_secs = 2;
        let mut tr = ResourceTracker::new(cfg);
        let t0 = 5_000_000_000_000;
        // 先预热一拍，让后续出现的进程被标记为 appeared=true
        feed(&mut tr, t0, &[row(1, 1, 0, "base.exe", 50, 100, 1)], Some(50), Some(10_000));
        let _ = tr.take_snapshots();
        // 新进程出生即带 1000 commit（超过阈值 500），随后保持平稳 30 秒
        let mut refired_after_window = false;
        for sec in 1..=30 {
            let now = t0 + sec * 1_000;
            feed(
                &mut tr,
                now,
                &[
                    row(1, 1, 0, "base.exe", 50, 100, 1),
                    row(200, 200, 1, "steady_born.exe", 50, 1000, 1),
                ],
                Some(100),
                Some(9_000),
            );
            for snap in tr.take_snapshots() {
                // 超过出生窗口(5s) + 稳定收尾后，不应再开出新的异常事件
                if sec >= 15 && snap.started_ms > t0 + 10_000 {
                    refired_after_window = true;
                }
            }
        }
        assert!(!refired_after_window, "steady born process kept re-triggering after window elapsed");
    }
}
