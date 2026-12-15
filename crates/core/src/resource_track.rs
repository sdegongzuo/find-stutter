use crate::resource_diag::{is_system_kernel_process, system_handle_ceiling};
use crate::types::ResourceTrackConfig;
use crate::win32::TableProcess;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_SLOTS: usize = 4096;
const MAX_POINTS: usize = 250_000;
const MAX_ACTORS: usize = 48;
const MAX_OPEN: usize = 8;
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
}

#[derive(Clone, Debug)]
pub struct PersistSnapshot {
    pub track_key: String,
    pub prev_track_key: Option<String>,
    pub started_ms: i64,
    pub triggered_ms: i64,
    pub peak_ms: Option<i64>,
    pub ended_ms: Option<i64>,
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

struct Pt {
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
    data_gap: bool,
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
    series: Vec<SeriesPoint>,
    data_gap: bool,
}

struct OpenEvent {
    _local_id: u64,
    track_key: String,
    prev_track_key: Option<String>,
    started_ms: i64,
    triggered_ms: i64,
    ended_ms: Option<i64>,
    patterns: BTreeSet<Pattern>,
    metrics: BTreeSet<String>,
    roots: Vec<InstKey>,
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
}

struct Trigger {
    pattern: Pattern,
    metric: &'static str,
    root: Option<InstKey>,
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
}

impl ResourceTracker {
    pub fn new(cfg: ResourceTrackConfig) -> Self {
        let n = NEXT_SESSION.fetch_add(1, Ordering::Relaxed);
        let session = n << 32 | (std::process::id() as u64 & 0xffff_ffff);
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
        }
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
            self.push_sys(&input, true);
            self.mark_open_gap(input.ts_ms);
            self.last_ts = Some(input.ts_ms);
            self.flush_due(input.ts_ms);
            return;
        }
        self.ingest_rows(&input, gap);
        self.push_sys(&input, gap);
        self.evict(input.ts_ms);
        if !gap {
            let triggers = self.collect_triggers(input.ts_ms, input.process_count);
            self.absorb(triggers, input.ts_ms);
        } else {
            self.mark_open_gap(input.ts_ms);
        }
        self.follow_open(input.ts_ms, gap);
        self.finish_events(input.ts_ms);
        self.flush_due(input.ts_ms);
        self.broke = false;
        self.primed = true;
        self.last_ts = Some(input.ts_ms);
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
            } else if let Some(idx) = self.alloc(key, row, input.ts_ms, gap) {
                let appeared = self.primed && !gap;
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
            let (parent_pid, parent_created_at, known) = self.resolve_parent(pid, ts);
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

    fn alloc(&mut self, key: InstKey, row: &TableProcess, ts: i64, _gap: bool) -> Option<usize> {
        if self.live.len() >= MAX_SLOTS {
            self.ring_capped = true;
            return None;
        }
        let (parent_pid, parent_created_at, parent_known) = self.resolve_parent(row.parent_pid, ts);
        let name_id = self.intern(&row.name);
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
            data_gap: false,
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

    fn resolve_parent(&self, parent_pid: u32, now: i64) -> (Option<u32>, Option<u64>, bool) {
        if parent_pid == 0 {
            return (None, None, false);
        }
        let mut best: Option<&Slot> = None;
        for slot in &self.slots {
            if slot.free || slot.key.pid != parent_pid {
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
        if slot.name_id == 0 && !row.name.is_empty() {
            // name filled on the next intern from the caller when the slot is new
        }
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
                *back = Pt {
                    ts_ms: ts,
                    cpu_x100: cpu,
                    handles: row.handle_count,
                    threads: row.thread_count,
                    commit: row.commit_bytes,
                    ws: row.working_set,
                    private_ws: row.private_working_set,
                    read_delta,
                    write_delta,
                    gap_before: gap || back.gap_before,
                };
                return;
            }
        }
        slot.points.push_back(Pt {
            ts_ms: ts,
            cpu_x100: cpu,
            handles: row.handle_count,
            threads: row.thread_count,
            commit: row.commit_bytes,
            ws: row.working_set,
            private_ws: row.private_working_set,
            read_delta,
            write_delta,
            gap_before: gap,
        });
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
        self.slots[idx].free = true;
        self.slots[idx].points.clear();
        self.free_list.push(idx);
    }

    fn collect_triggers(&mut self, now: i64, _process_count: u32) -> Vec<Trigger> {
        let mut triggers = Vec::new();
        let cfg = self.cfg.clone();
        if let Some((delta, span)) = self.sys_delta(|s| s.handles.map(|v| v as i64), now, cfg.system_handle_window_ms) {
            if span >= 1000 && delta >= cfg.system_handle_growth as i64 {
                let (actors, unattr) = self.explain_handles(now, cfg.system_handle_window_ms, true);
                triggers.push(Trigger {
                    pattern: Pattern::Spike,
                    metric: "system_handles",
                    root: None,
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
                    actors,
                    window_ms: cfg.system_avail_window_ms,
                    delta: -delta,
                    unattributed: None,
                });
            }
        }
        let keys: Vec<InstKey> = self.live.keys().copied().collect();
        let mut process_hit: HashSet<InstKey> = HashSet::new();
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
            if let Some((delta, span)) = self.slot_delta(idx, now, cfg.process_commit_window_ms, |p| p.commit as i64) {
                if span >= 1000 && delta >= cfg.process_commit_growth_bytes as i64 {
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
            if members.iter().any(|k| process_hit.contains(k)) {
                continue;
            }
            if let Some(delta) = self.tree_handle_delta(&members, now, cfg.process_handle_window_ms) {
                if delta >= cfg.app_handle_growth as i64 {
                    let mut actors = members;
                    actors.extend(self.ancestor_keys(root));
                    actors.sort_by_key(|k| (k.pid, k.created_at, k.generation));
                    actors.dedup();
                    triggers.push(Trigger {
                        pattern: Pattern::Spike,
                        metric: "app_handles",
                        root: Some(root),
                        actors,
                        window_ms: cfg.process_handle_window_ms,
                        delta,
                        unattributed: None,
                    });
                }
            }
        }
        triggers
    }

    fn roll_sustained(&mut self, idx: usize, now: i64) {
        let window = self.cfg.sustained_window_ms as i64;
        let step_h = (self.cfg.process_handle_growth / self.cfg.sustained_windows.max(1)).max(1);
        let step_c = (self.cfg.process_commit_growth_bytes / self.cfg.sustained_windows.max(1) as u64).max(1);
        let step_t = (self.cfg.process_thread_growth / self.cfg.sustained_windows.max(1)).max(1);
        let Some(cur) = self.slots[idx].points.back() else { return };
        let handles = cur.handles;
        let commit = cur.commit;
        let threads = cur.threads;
        let anchor_ms = self.slots[idx].anchor_ms;
        if now - anchor_ms < window {
            return;
        }
        let dh = handles as i64 - self.slots[idx].anchor_handles as i64;
        let dc = commit as i64 - self.slots[idx].anchor_commit as i64;
        let dt = threads as i64 - self.slots[idx].anchor_threads as i64;
        if dh >= step_h as i64 {
            self.slots[idx].up_handles = self.slots[idx].up_handles.saturating_add(1);
        } else if dh < 0 && -dh >= (step_h / 2) as i64 {
            self.slots[idx].up_handles = 0;
        }
        if dc >= step_c as i64 {
            self.slots[idx].up_commit = self.slots[idx].up_commit.saturating_add(1);
        } else if dc < 0 && -dc >= (step_c / 2) as i64 {
            self.slots[idx].up_commit = 0;
        }
        if dt >= step_t as i64 {
            self.slots[idx].up_threads = self.slots[idx].up_threads.saturating_add(1);
        } else if dt < 0 && -dt >= (step_t / 2) as i64 {
            self.slots[idx].up_threads = 0;
        }
        self.slots[idx].anchor_handles = handles;
        self.slots[idx].anchor_commit = commit;
        self.slots[idx].anchor_threads = threads;
        self.slots[idx].anchor_ms = now;
        let name = self.name_of(self.slots[idx].name_id);
        let system = is_system_kernel_process(self.slots[idx].key.pid, &name);
        let count = self.sys.back().map(|s| s.process_count).unwrap_or(0) as usize;
        let high = if system {
            let ceiling = system_handle_ceiling(count.max(1), self.cfg.process_handle_high);
            handles >= ceiling
        } else if let Some(base) = baseline_handles(&self.slots[idx], now, self.cfg.process_handle_window_ms as i64) {
            handles >= self.cfg.process_handle_high && handles >= base.saturating_add(step_h)
        } else {
            false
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

    fn absorb(&mut self, triggers: Vec<Trigger>, now: i64) {
        for trig in triggers {
            if trig.actors.is_empty() && trig.root.is_none() && !trig.metric.starts_with("system_") {
                continue;
            }
            if let Some(idx) = self.find_merge(&trig, now) {
                self.merge_trigger(idx, &trig, now);
            } else if self.events.len() >= MAX_OPEN {
                let idx = self.events.len() - 1;
                self.events[idx].truncated = true;
                self.events[idx].complete = false;
                self.merge_trigger(idx, &trig, now);
                self.overflow += 1;
            } else {
                self.open_event(&trig, now);
            }
        }
    }

    fn find_merge(&self, trig: &Trigger, now: i64) -> Option<usize> {
        let gap = self.cfg.merge_gap_ms as i64;
        self.events.iter().position(|ev| {
            let related = trig.actors.iter().any(|k| ev.actors.iter().any(|a| a.key == *k))
                || trig.root.is_some_and(|r| ev.roots.contains(&r))
                || (trig.root.is_none() && ev.metrics.iter().any(|m| m.starts_with("system_")));
            related && (ev.ended_ms.is_none() || now - ev.triggered_ms <= gap)
        })
    }

    fn open_event(&mut self, trig: &Trigger, now: i64) {
        let local_id = self.next_local;
        self.next_local += 1;
        let track_key = format!("{:016x}:{:016x}", self.session, local_id);
        let started = self.window_start(now);
        let mut ev = OpenEvent {
            _local_id: local_id,
            track_key,
            prev_track_key: None,
            started_ms: started,
            triggered_ms: now,
            ended_ms: None,
            patterns: BTreeSet::new(),
            metrics: BTreeSet::new(),
            roots: Vec::new(),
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
        };
        ev.patterns.insert(trig.pattern);
        ev.metrics.insert(trig.metric.to_string());
        if let Some(root) = trig.root {
            ev.roots.push(root);
        }
        self.copy_sys_into(&mut ev, started, now);
        let keys = self.limit_actors(&trig.actors);
        for key in keys {
            self.attach_actor(&mut ev, key, started);
        }
        self.events.push(ev);
    }

    fn merge_trigger(&mut self, idx: usize, trig: &Trigger, now: i64) {
        let started = self.events[idx].started_ms;
        self.events[idx].patterns.insert(trig.pattern);
        self.events[idx].metrics.insert(trig.metric.to_string());
        self.events[idx].dirty = true;
        self.events[idx].triggered_ms = now;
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
        let keys = self.limit_actors(&trig.actors);
        for key in keys {
            if self.events[idx].actors.iter().any(|a| a.key == key) {
                continue;
            }
            if self.events[idx].actors.len() >= MAX_ACTORS {
                self.events[idx].truncated = true;
                self.events[idx].complete = false;
                break;
            }
            self.attach_actor_at(idx, key, started);
        }
    }

    fn limit_actors(&self, keys: &[InstKey]) -> Vec<InstKey> {
        let mut out: Vec<InstKey> = keys.to_vec();
        for key in keys {
            for anc in self.ancestor_keys(*key) {
                if !out.contains(&anc) {
                    out.push(anc);
                }
            }
        }
        if out.len() > MAX_ACTORS {
            out.truncate(MAX_ACTORS);
        }
        out
    }

    fn attach_actor(&mut self, ev: &mut OpenEvent, key: InstKey, started: i64) {
        let Some(slot) = self.slot_ref(key) else { return };
        let mut actor = EvActor {
            key,
            name_id: slot.name_id,
            parent_pid: slot.parent_pid,
            parent_created_at: slot.parent_created_at,
            parent_known: slot.parent_known,
            first_seen_ms: slot.first_seen_ms,
            last_seen_ms: slot.last_seen_ms,
            exited: slot.exited,
            appeared: slot.appeared,
            series: Vec::new(),
            data_gap: slot.data_gap,
        };
        for p in &slot.points {
            if p.ts_ms >= started {
                actor.series.push(point_from(p));
            }
        }
        ev.actors.push(actor);
    }

    fn attach_actor_at(&mut self, idx: usize, key: InstKey, started: i64) {
        let Some(slot_idx) = self.live.get(&key).copied() else { return };
        let slot = &self.slots[slot_idx];
        let actor = EvActor {
            key,
            name_id: slot.name_id,
            parent_pid: slot.parent_pid,
            parent_created_at: slot.parent_created_at,
            parent_known: slot.parent_known,
            first_seen_ms: slot.first_seen_ms,
            last_seen_ms: slot.last_seen_ms,
            exited: slot.exited,
            appeared: slot.appeared,
            series: slot
                .points
                .iter()
                .filter(|p| p.ts_ms >= started)
                .map(point_from)
                .collect(),
            data_gap: slot.data_gap,
        };
        self.events[idx].actors.push(actor);
    }

    fn copy_sys_into(&self, ev: &mut OpenEvent, started: i64, _now: i64) {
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
        let parents: Vec<(usize, InstKey)> = self
            .events
            .iter()
            .enumerate()
            .flat_map(|(ei, ev)| ev.actors.iter().map(move |actor| (ei, actor.key)))
            .collect();
        let mut extra = Vec::new();
        for (ei, parent) in parents {
            if self.events[ei].actors.len() + extra.iter().filter(|(e, _)| *e == ei).count() >= MAX_ACTORS {
                continue;
            }
            for slot in &self.slots {
                if slot.free || slot.exited || !slot.parent_known {
                    continue;
                }
                let linked = slot.parent_pid == Some(parent.pid) && slot.parent_created_at == Some(parent.created_at);
                if linked && !self.events[ei].actors.iter().any(|actor| actor.key == slot.key) && !extra.iter().any(|(e, key)| *e == ei && *key == slot.key) {
                    extra.push((ei, slot.key));
                }
            }
        }
        for (ei, key) in extra {
            if self.events[ei].actors.len() >= MAX_ACTORS {
                self.events[ei].truncated = true;
                self.events[ei].complete = false;
                continue;
            }
            let started = self.events[ei].started_ms;
            self.attach_actor_at(ei, key, started);
        }
    }

    fn follow_open(&mut self, _now: i64, gap: bool) {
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

    fn mark_open_gap(&mut self, _now: i64) {
        for ev in &mut self.events {
            ev.saw_gap = true;
            ev.complete = false;
            ev.dirty = true;
        }
    }

    fn finish_events(&mut self, now: i64) {
        let post = self.cfg.post_secs as i64 * 1000;
        let cap = self.cfg.max_event_secs.max(1) as i64 * 1000;
        let mut segment_from: Vec<usize> = Vec::new();
        for (i, ev) in self.events.iter_mut().enumerate() {
            if ev.ended_ms.is_some() {
                continue;
            }
            let status = judge_status(ev, self.cfg.recovery_ratio);
            let age = now - ev.started_ms;
            if age >= cap && matches!(status, "ongoing") {
                segment_from.push(i);
                continue;
            }
            if now >= ev.triggered_ms + post && status != "ongoing" {
                ev.ended_ms = Some(now);
                ev.dirty = true;
            } else if age >= cap {
                ev.ended_ms = Some(now);
                ev.truncated = true;
                ev.dirty = true;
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
        let keys: Vec<InstKey> = self.events[idx].actors.iter().map(|a| a.key).collect();
        let local_id = self.next_local;
        self.next_local += 1;
        let started = now - self.cfg.post_secs.min(self.cfg.retain_secs) as i64 * 1000;
        let mut ev = OpenEvent {
            _local_id: local_id,
            track_key: format!("{:016x}:{:016x}", self.session, local_id),
            prev_track_key: Some(prev),
            started_ms: started,
            triggered_ms: now,
            ended_ms: None,
            patterns,
            metrics,
            roots,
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
        };
        self.copy_sys_into(&mut ev, started, now);
        for key in keys {
            if ev.actors.len() >= MAX_ACTORS {
                break;
            }
            self.attach_actor(&mut ev, key, started);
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
        self.events.retain(|ev| ev.ended_ms.is_none());
    }

    fn enqueue(&mut self, snap: PersistSnapshot) {
        if let Some(pos) = self.outbound.iter().position(|s| s.track_key == snap.track_key) {
            self.outbound[pos] = snap;
            return;
        }
        let cap = (self.cfg.max_queue.max(1) as usize).max(1);
        if self.outbound.len() >= cap {
            if let Some(pos) = self.outbound.iter().position(|s| s.ever_sent && s.ended_ms.is_none()) {
                self.outbound.remove(pos);
            } else if !self.outbound.is_empty() {
                self.outbound.remove(0);
            }
            self.overflow += 1;
        }
        self.outbound.push(snap);
    }

    fn build_snapshot(&self, idx: usize, now: i64) -> PersistSnapshot {
        let ev = &self.events[idx];
        let judged = judge_status(ev, self.cfg.recovery_ratio);
        let status = if ev.interrupted && judged == "ongoing" {
            "interrupted"
        } else if ev.saw_gap && judged == "ongoing" {
            "insufficient"
        } else {
            judged
        };
        let peak_ms = peak_time(ev);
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
            "unattributed_handles": ev.unattributed_handles,
            "ring_capped": self.ring_capped,
            "queue_overflow": self.overflow,
        });
        PersistSnapshot {
            track_key: ev.track_key.clone(),
            prev_track_key: ev.prev_track_key.clone(),
            started_ms: ev.started_ms,
            triggered_ms: ev.triggered_ms,
            peak_ms: Some(peak_ms),
            ended_ms: ev.ended_ms,
            kind: kind.to_string(),
            status: status.to_string(),
            patterns_json: serde_json::to_string(&patterns).unwrap_or_else(|_| "[]".into()),
            metrics_json: serde_json::to_string(&metrics).unwrap_or_else(|_| "[]".into()),
            trigger_json: trigger.to_string(),
            complete: ev.complete && !ev.saw_gap && self.overflow == 0 && !self.ring_capped,
            truncated: ev.truncated,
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
        let root_keys: Vec<InstKey> = if ev.roots.is_empty() {
            rows.iter().map(|r| InstKey { pid: r.pid, created_at: r.created_at, generation: r.generation }).collect()
        } else {
            ev.roots.clone()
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
        if slot.points.iter().any(|p| p.ts_ms > target && p.gap_before) {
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
        if slot.appeared {
            let first = slot.points.front()?;
            let span = now - first.ts_ms;
            if slot.points.len() == 1 {
                let delta = if slot.exited { cur - pick(first) } else { cur };
                return Some((delta, 1000));
            }
            if span < 1000 {
                return None;
            }
            return Some((cur - pick(first), span));
        }
        let first = slot.points.front()?;
        let span = now - first.ts_ms;
        if span < 1000 || first.gap_before {
            return None;
        }
        Some((cur - pick(first), span))
    }

    fn explain_handles(&self, now: i64, window_ms: u64, positive: bool) -> (Vec<InstKey>, Option<i64>) {
        let mut rows: Vec<(InstKey, i64)> = Vec::new();
        let mut unknown = false;
        let keys: Vec<InstKey> = self.slots.iter().filter(|s| !s.free).map(|s| s.key).collect();
        for key in keys {
            let Some(slot) = self.slot_ref(key).or_else(|| self.slots.iter().find(|s| !s.free && s.key == key)) else { continue };
            match self.slot_delta_ref(slot, now, window_ms, |p| p.handles as i64) {
                Some((delta, span)) if span >= 1000 => rows.push((key, delta)),
                Some(_) => unknown = true,
                None => {
                    if slot.points.len() > 1 {
                        unknown = true;
                    }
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
        if unknown {
            (actors, unattr)
        } else {
            (actors, unattr)
        }
    }

    fn top_commit_gainers(&self, now: i64, window_ms: u64) -> Vec<InstKey> {
        let mut rows = Vec::new();
        let keys: Vec<InstKey> = self.live.keys().copied().collect();
        for key in keys {
            let Some(idx) = self.live.get(&key).copied() else { continue };
            if let Some((delta, span)) = self.slot_delta(idx, now, window_ms, |p| p.commit as i64) {
                if span >= 1000 && delta > 0 {
                    rows.push((key, delta));
                }
            }
        }
        rows.sort_by_key(|(_, d)| -*d);
        rows.into_iter().take(8).map(|(k, _)| k).collect()
    }
}

fn point_from(p: &Pt) -> SeriesPoint {
    SeriesPoint {
        ts_ms: p.ts_ms,
        cpu_x100: p.cpu_x100,
        handles: Some(p.handles),
        threads: Some(p.threads),
        commit: Some(p.commit),
        working_set: Some(p.ws),
        private_working_set: Some(p.private_ws),
        read_delta: p.read_delta,
        write_delta: p.write_delta,
        gap_before: p.gap_before,
    }
}

fn baseline_handles(slot: &Slot, now: i64, short_window: i64) -> Option<u32> {
    let mut vals: Vec<u32> = slot
        .points
        .iter()
        .filter(|p| p.ts_ms <= now - short_window)
        .map(|p| p.handles)
        .collect();
    if vals.len() < 3 {
        return None;
    }
    vals.sort_unstable();
    Some(vals[vals.len() / 2])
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
    if appeared {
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
    let recovered = metric_recovered(&handles, ratio) || metric_recovered(&commit, ratio) || metric_recovered(&threads, ratio);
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
    }
}

fn metric_recovered(span: &Span, ratio: f32) -> bool {
    match (span.growth, span.released) {
        (Some(g), Some(r)) if g > 0 => r as f32 >= ratio * g as f32,
        _ => false,
    }
}

fn judge_status(ev: &OpenEvent, ratio: f32) -> &'static str {
    if ev.patterns.len() == 1 && ev.patterns.contains(&Pattern::Release) {
        return "recovered";
    }
    let handles = if ev.metrics.iter().any(|m| m.contains("handle") && m.starts_with("system")) {
        span_values(
            &ev.sys.iter().map(|s| (s.ts_ms, s.handles.map(|v| v as i64), s.gap_before)).collect::<Vec<_>>(),
            false,
        )
    } else if let Some(root) = ev.roots.first().or_else(|| ev.actors.first().map(|a| &a.key)) {
        let actor = ev.actors.iter().find(|a| &a.key == root);
        match actor {
            Some(actor) => birth_span(
                span_values(
                    &actor.series.iter().map(|p| (p.ts_ms, p.handles.map(|v| v as i64), p.gap_before)).collect::<Vec<_>>(),
                    actor.exited,
                ),
                actor.appeared,
            ),
            None => Span { start: None, peak: None, end: None, peak_ms: None, growth: None, released: None, released_on_exit: None },
        }
    } else {
        Span { start: None, peak: None, end: None, peak_ms: None, growth: None, released: None, released_on_exit: None }
    };
    if metric_recovered(&handles, ratio) {
        return "recovered";
    }
    let commit_recovered = ev.actors.iter().any(|a| {
        let span = birth_span(
            span_values(
                &a.series.iter().map(|p| (p.ts_ms, p.commit.map(|v| v as i64), p.gap_before)).collect::<Vec<_>>(),
                a.exited,
            ),
            a.appeared,
        );
        metric_recovered(&span, ratio)
    });
    if commit_recovered && ev.metrics.iter().any(|m| m.contains("commit") || m.contains("memory")) {
        return "recovered";
    }
    if !ev.actors.is_empty() && ev.actors.iter().all(|a| a.exited) {
        return "exited";
    }
    if ev.saw_gap && handles.growth.is_none() {
        return "insufficient";
    }
    "ongoing"
}

fn peak_time(ev: &OpenEvent) -> i64 {
    let release_only = ev.patterns.len() == 1 && ev.patterns.contains(&Pattern::Release);
    if ev.metrics.iter().any(|m| m.starts_with("system_")) {
        if release_only {
            if let Some(s) = ev.sys.iter().filter_map(|s| s.handles.map(|h| (h, s.ts_ms))).min_by_key(|(h, _)| *h) {
                return s.1;
            }
        } else if let Some(s) = ev.sys.iter().filter_map(|s| s.handles.map(|h| (h, s.ts_ms))).max_by_key(|(h, _)| *h) {
            return s.1;
        }
    }
    ev.actors
        .iter()
        .flat_map(|a| a.series.iter().filter_map(|p| p.handles.map(|h| (h, p.ts_ms))))
        .max_by_key(|(h, _)| *h)
        .map(|(_, ts)| ts)
        .unwrap_or(ev.triggered_ms)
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
        let growth = if born_only { Some(peak) } else { start.map(|s| peak - s) };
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
    fn existing_high_process_is_not_a_birth_spike() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 1_800_000_000_000;
        feed(&mut tr, t0, &[row(9, 5, 0, "resident.exe", 90_000, 10, 1)], Some(90_000), Some(100));
        feed(&mut tr, t0 + 1000, &[row(9, 5, 0, "resident.exe", 90_000, 10, 1)], Some(90_000), Some(100));
        assert!(latest(&mut tr).is_none());
    }

    #[test]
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
    fn sustained_growth_is_not_a_single_threshold_leak() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_000_000_000_000;
        for (i, h) in [10u32, 25, 45, 70].into_iter().enumerate() {
            feed(&mut tr, t0 + i as i64 * 1000, &[row(3, 9, 0, "grow.exe", h, 10, 1)], Some(1000 + h), Some(1000));
        }
        let snap = latest(&mut tr).expect("growth");
        assert!(snap.patterns_json.contains("suspected_leak"), "{}", snap.patterns_json);
        let mut flat = ResourceTracker::new(cfg());
        for i in 0..8 {
            feed(&mut flat, t0 + i * 1000, &[row(3, 9, 0, "flat.exe", 40, 10, 1)], Some(1040), Some(1000));
        }
        assert!(latest(&mut flat).is_none());
    }

    #[test]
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
    fn pid_reuse_is_a_different_instance() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_300_000_000_000;
        feed(&mut tr, t0, &[row(8, 100, 0, "same.exe", 10, 10, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 1000, &[row(8, 100, 0, "same.exe", 90, 10, 1)], Some(180), Some(100));
        feed(&mut tr, t0 + 2000, &[row(8, 200, 0, "same.exe", 10, 10, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 3000, &[row(8, 200, 0, "same.exe", 70, 10, 1)], Some(170), Some(100));
        let snaps = tr.take_snapshots();
        let snap = snaps.last().unwrap();
        let old = snap.actors.iter().find(|a| a.created_at == 100).unwrap();
        let new = snap.actors.iter().find(|a| a.created_at == 200).unwrap();
        assert!(old.exited);
        assert!(!new.exited);
        assert_ne!(old.created_at, new.created_at);
    }

    #[test]
    fn gap_does_not_turn_unknown_into_growth() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_400_000_000_000;
        feed(&mut tr, t0, &[row(4, 1, 0, "app.exe", 10, 10, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 1000, &[row(4, 1, 0, "app.exe", 10, 10, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 20_000, &[row(4, 1, 0, "app.exe", 10_000, 10, 1)], Some(20_000), Some(100));
        assert!(latest(&mut tr).is_none());
    }

    #[test]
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
    fn adjacent_spikes_merge_and_queue_stays_bounded() {
        let mut tr = ResourceTracker::new(cfg());
        let t0 = 2_600_000_000_000;
        feed(&mut tr, t0, &[row(1, 1, 0, "a.exe", 10, 1, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 1000, &[row(1, 1, 0, "a.exe", 10, 1, 1)], Some(100), Some(100));
        feed(&mut tr, t0 + 2000, &[row(1, 1, 0, "a.exe", 80, 1, 1)], Some(200), Some(100));
        feed(&mut tr, t0 + 3000, &[row(1, 1, 0, "a.exe", 160, 1, 1)], Some(300), Some(100));
        assert_eq!(tr.open_count(), 1);
        let snaps = tr.take_snapshots();
        assert!(snaps.len() <= 4);
    }

    #[test]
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
}
