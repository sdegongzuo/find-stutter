use std::collections::HashMap;

/// 进程实例。创建时间为 0 时用 generation 区分 PID 复用。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InstKey {
    pub pid: u32,
    pub created_at: u64,
    pub generation: u32,
}

/// 一次已经采到的进程样本。没有采到的字段保持 None，不能用 0 代替。
#[derive(Clone, Debug)]
pub struct ProcSample {
    pub key: InstKey,
    pub name: String,
    pub parent_pid: Option<u32>,
    pub parent_created_at: Option<u64>,
    pub parent_known: bool,
    pub cpu_x100: Option<u32>,
    pub handles: Option<u32>,
    pub threads: Option<u32>,
    pub commit: Option<u64>,
    pub working_set: Option<u64>,
    pub private_ws: Option<u64>,
    pub read_delta: Option<u64>,
    pub write_delta: Option<u64>,
    pub exe_path: Option<String>,
    pub file_version: Option<String>,
    pub role: String,
    pub framework: Option<String>,
}

#[derive(Clone, Debug)]
pub struct HistoryTick {
    pub ts_ms: i64,
    /// 这一拍和上一拍之间采样中断、时钟回拨或间隔超过上限。
    pub gap: bool,
    pub procs: Vec<ProcSample>,
    pub sys_handles: Option<u64>,
    pub sys_avail: Option<u64>,
    pub sys_commit: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Level {
    pub first: Option<i64>,
    pub last: Option<i64>,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub peak_ms: Option<i64>,
    pub wsum: u128,
    pub weight_ms: u64,
    pub samples: u32,
    pub max_growth: i64,
    pub max_drop: i64,
}

impl Level {
    pub fn absent() -> Self {
        Self::new()
    }

    fn new() -> Self {
        Self {
            first: None,
            last: None,
            min: None,
            max: None,
            peak_ms: None,
            wsum: 0,
            weight_ms: 0,
            samples: 0,
            max_growth: 0,
            max_drop: 0,
        }
    }

    fn push(&mut self, ts: i64, value: i64, weight_ms: u32) {
        if self.first.is_none() {
            self.first = Some(value);
        }
        let prev_min = self.min.unwrap_or(value);
        let prev_max = self.max.unwrap_or(value);
        self.max_growth = self.max_growth.max(value - prev_min);
        self.max_drop = self.max_drop.max(prev_max - value);
        self.last = Some(value);
        self.min = Some(self.min.map(|v| v.min(value)).unwrap_or(value));
        if self.max.is_none_or(|v| value >= v) {
            self.max = Some(value);
            self.peak_ms = Some(ts);
        }
        if weight_ms > 0 && value >= 0 {
            self.wsum += value as u128 * u128::from(weight_ms);
            self.weight_ms += u64::from(weight_ms);
        }
        self.samples += 1;
    }

    pub fn mean(&self) -> Option<f64> {
        (self.weight_ms > 0).then(|| self.wsum as f64 / self.weight_ms as f64)
    }
}

/// 把同一进程按时间排好的分钟水位合成一段。平均值用权重相加，不用各分钟平均值再平均。
pub fn merge_levels(parts: &[Level]) -> Level {
    let mut out = Level::new();
    let mut run_min: Option<i64> = None;
    let mut run_max: Option<i64> = None;
    for part in parts {
        if let (Some(prev), Some(max)) = (run_min, part.max) {
            out.max_growth = out.max_growth.max(max - prev);
        }
        if let (Some(prev), Some(min)) = (run_max, part.min) {
            out.max_drop = out.max_drop.max(prev - min);
        }
        out.max_growth = out.max_growth.max(part.max_growth);
        out.max_drop = out.max_drop.max(part.max_drop);
        if out.first.is_none() {
            out.first = part.first;
        }
        if part.last.is_some() {
            out.last = part.last;
        }
        if let Some(v) = part.min {
            out.min = Some(out.min.map(|m| m.min(v)).unwrap_or(v));
            run_min = Some(run_min.map(|m| m.min(v)).unwrap_or(v));
        }
        if let Some(v) = part.max {
            if out.max.is_none_or(|m| v >= m) {
                out.max = Some(v);
                out.peak_ms = part.peak_ms;
            }
            run_max = Some(run_max.map(|m| m.max(v)).unwrap_or(v));
        }
        out.wsum += part.wsum;
        out.weight_ms += part.weight_ms;
        out.samples += part.samples;
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProcMinute {
    pub key: InstKey,
    pub name: String,
    pub parent_pid: Option<u32>,
    pub parent_created_at: Option<u64>,
    pub parent_known: bool,
    pub samples: u32,
    pub weight_ms: u64,
    pub gap: bool,
    pub exited: bool,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub cpu: Level,
    pub handles: Level,
    pub threads: Level,
    pub commit: Level,
    pub working_set: Level,
    pub private_ws: Level,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_peak_bps: Option<u64>,
    pub write_peak_bps: Option<u64>,
    pub io_reset: bool,
    pub exe_path: Option<String>,
    pub file_version: Option<String>,
    pub role: String,
    pub framework: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TreePeak {
    pub root: InstKey,
    pub handles: Option<i64>,
    pub handles_ms: Option<i64>,
    pub commit: Option<i64>,
    pub commit_ms: Option<i64>,
    pub skipped: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SysMinute {
    pub handles: Level,
    pub avail: Level,
    pub commit: Level,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClosedMinute {
    pub start_ms: i64,
    pub complete: bool,
    pub gap: bool,
    pub ticks: u32,
    pub procs: Vec<ProcMinute>,
    pub trees: Vec<TreePeak>,
    pub sys: SysMinute,
}

struct Live {
    name: String,
    parent_pid: Option<u32>,
    parent_created_at: Option<u64>,
    parent_known: bool,
    first_ts: Option<i64>,
    last_ts: Option<i64>,
    exited: bool,
    gap: bool,
    samples: u32,
    cpu: Level,
    handles: Level,
    threads: Level,
    commit: Level,
    working_set: Level,
    private_ws: Level,
    read_bytes: u64,
    write_bytes: u64,
    read_peak_bps: Option<u64>,
    write_peak_bps: Option<u64>,
    io_reset: bool,
    exe_path: Option<String>,
    file_version: Option<String>,
    role: String,
    framework: Option<String>,
}

struct TreeAcc {
    handles: Option<i64>,
    handles_ms: Option<i64>,
    commit: Option<i64>,
    commit_ms: Option<i64>,
    skipped: u32,
}

pub struct MinuteHistory {
    nominal_ms: u32,
    max_gap_ms: u32,
    minute: Option<i64>,
    ticks: u32,
    gap: bool,
    live: HashMap<InstKey, Live>,
    trees: HashMap<InstKey, TreeAcc>,
    sys_handles: Level,
    sys_avail: Level,
    sys_commit: Level,
}

impl MinuteHistory {
    pub fn new(nominal_ms: u32, max_gap_ms: u32) -> Self {
        Self {
            nominal_ms: nominal_ms.max(1),
            max_gap_ms: max_gap_ms.max(1),
            minute: None,
            ticks: 0,
            gap: false,
            live: HashMap::new(),
            trees: HashMap::new(),
            sys_handles: Level::new(),
            sys_avail: Level::new(),
            sys_commit: Level::new(),
        }
    }

    pub fn push(&mut self, tick: &HistoryTick) -> Option<ClosedMinute> {
        let minute = tick.ts_ms.div_euclid(60_000) * 60_000;
        let closed = if self.minute.is_some_and(|open| open != minute) {
            self.take(true)
        } else {
            None
        };
        if self.minute.is_none() {
            self.minute = Some(minute);
        }
        if tick.gap {
            self.gap = true;
        }
        self.ticks += 1;
        self.push_sys(tick);
        let present: Vec<InstKey> = tick.procs.iter().map(|p| p.key).collect();
        for proc in &tick.procs {
            self.push_proc(tick.ts_ms, tick.gap, proc);
        }
        // C2: 还没被告知退出、这一拍又没出现的进程，不能当成 0。整棵树这一拍的合计因此不可用。
        let missing: Vec<InstKey> = self
            .live
            .iter()
            .filter(|(key, live)| !live.exited && !present.contains(key))
            .map(|(key, _)| *key)
            .collect();
        self.note_trees(tick.ts_ms, &present, &missing);
        closed
    }

    pub fn mark_exited(&mut self, key: InstKey) {
        if let Some(live) = self.live.get_mut(&key) {
            live.exited = true;
        }
    }

    pub fn preview(&self) -> Option<ClosedMinute> {
        self.minute.map(|start| self.snapshot(start, false))
    }

    fn push_sys(&mut self, tick: &HistoryTick) {
        let weight = self.nominal_ms;
        if let Some(v) = tick.sys_handles {
            self.sys_handles.push(tick.ts_ms, v as i64, weight);
        }
        if let Some(v) = tick.sys_avail {
            self.sys_avail.push(tick.ts_ms, v as i64, weight);
        }
        if let Some(v) = tick.sys_commit {
            self.sys_commit.push(tick.ts_ms, v as i64, weight);
        }
    }

    fn push_proc(&mut self, ts: i64, gap: bool, proc: &ProcSample) {
        let weight = self.weight_for(proc.key, ts, gap);
        let live = self.live.entry(proc.key).or_insert_with(|| Live {
            name: proc.name.clone(),
            parent_pid: proc.parent_pid,
            parent_created_at: proc.parent_created_at,
            parent_known: proc.parent_known,
            first_ts: None,
            last_ts: None,
            exited: false,
            gap: false,
            samples: 0,
            cpu: Level::new(),
            handles: Level::new(),
            threads: Level::new(),
            commit: Level::new(),
            working_set: Level::new(),
            private_ws: Level::new(),
            read_bytes: 0,
            write_bytes: 0,
            read_peak_bps: None,
            write_peak_bps: None,
            io_reset: false,
            exe_path: proc.exe_path.clone(),
            file_version: proc.file_version.clone(),
            role: proc.role.clone(),
            framework: proc.framework.clone(),
        });
        fill_identity(live, proc);
        if proc.parent_known {
            live.parent_pid = proc.parent_pid;
            live.parent_created_at = proc.parent_created_at;
            live.parent_known = true;
        }
        if !proc.name.is_empty() && live.name != proc.name {
            live.name.clone_from(&proc.name);
        }
        live.exited = false;
        // C2: 同一分钟里要记住第一次采到的时刻。跨分钟后 samples 会清零，不能沿用上一分钟的起点。
        if live.samples == 0 {
            live.first_ts = Some(ts);
        }
        live.samples += 1;
        if gap {
            live.gap = true;
        }
        if let Some(v) = proc.cpu_x100 {
            live.cpu.push(ts, i64::from(v), weight);
        }
        if let Some(v) = proc.handles {
            live.handles.push(ts, i64::from(v), weight);
        }
        if let Some(v) = proc.threads {
            live.threads.push(ts, i64::from(v), weight);
        }
        if let Some(v) = proc.commit {
            live.commit.push(ts, v as i64, weight);
        }
        if let Some(v) = proc.working_set {
            live.working_set.push(ts, v as i64, weight);
        }
        if let Some(v) = proc.private_ws {
            live.private_ws.push(ts, v as i64, weight);
        }
        // C2: 计数器回绕或间隔中断时增量为空，不能把回绕差写成巨大的读写量。
        match proc.read_delta {
            Some(v) if !gap => {
                live.read_bytes = live.read_bytes.saturating_add(v);
                live.read_peak_bps = Some(peak_rate(live.read_peak_bps, v, weight));
            }
            Some(_) | None if live.samples > 1 => live.io_reset = true,
            _ => {}
        }
        match proc.write_delta {
            Some(v) if !gap => {
                live.write_bytes = live.write_bytes.saturating_add(v);
                live.write_peak_bps = Some(peak_rate(live.write_peak_bps, v, weight));
            }
            Some(_) | None if live.samples > 1 => live.io_reset = true,
            _ => {}
        }
        live.last_ts = Some(ts);
    }

    fn weight_for(&mut self, key: InstKey, ts: i64, gap: bool) -> u32 {
        let Some(live) = self.live.get(&key) else {
            return self.nominal_ms;
        };
        let Some(prev) = live.last_ts else {
            return self.nominal_ms;
        };
        let dt = ts - prev;
        if gap || dt <= 0 || dt > i64::from(self.max_gap_ms) {
            self.nominal_ms
        } else {
            dt as u32
        }
    }

    fn note_trees(&mut self, ts: i64, present: &[InstKey], missing: &[InstKey]) {
        // C2: 每一层父进程都记自己这棵子树的同时峰值。继续追到祖先进程会答不上「这对父子合计多少」。
        let mut groups: HashMap<InstKey, Vec<InstKey>> = HashMap::new();
        let keys: Vec<InstKey> = self.live.keys().copied().collect();
        for key in keys {
            let live = &self.live[&key];
            if live.exited {
                continue;
            }
            let mut cur = key;
            let mut guard = 0;
            loop {
                groups.entry(cur).or_default().push(key);
                guard += 1;
                if guard >= 16 {
                    break;
                }
                let Some(node) = self.live.get(&cur) else { break };
                if !node.parent_known {
                    break;
                }
                let Some(pid) = node.parent_pid else { break };
                let Some(created) = node.parent_created_at else { break };
                let parent = InstKey { pid, created_at: created, generation: 0 };
                if parent == cur || !self.live.contains_key(&parent) {
                    break;
                }
                cur = parent;
            }
        }
        for (root, members) in groups {
            let acc = self.trees.entry(root).or_insert_with(|| TreeAcc {
                handles: None,
                handles_ms: None,
                commit: None,
                commit_ms: None,
                skipped: 0,
            });
            let incomplete = members.iter().any(|key| missing.contains(key) || !present.contains(key));
            if incomplete {
                acc.skipped += 1;
                continue;
            }
            let mut handles = 0i64;
            let mut commit = 0i64;
            let mut handles_ok = true;
            let mut commit_ok = true;
            for key in &members {
                let live = &self.live[key];
                match live.handles.last {
                    Some(v) => handles += v,
                    None => handles_ok = false,
                }
                match live.commit.last {
                    Some(v) => commit += v,
                    None => commit_ok = false,
                }
            }
            if handles_ok && acc.handles.is_none_or(|v| handles >= v) {
                acc.handles = Some(handles);
                acc.handles_ms = Some(ts);
            }
            if commit_ok && acc.commit.is_none_or(|v| commit >= v) {
                acc.commit = Some(commit);
                acc.commit_ms = Some(ts);
            }
            if !handles_ok || !commit_ok {
                acc.skipped += 1;
            }
        }
    }

    fn take(&mut self, complete: bool) -> Option<ClosedMinute> {
        let start = self.minute?;
        let snap = self.snapshot(start, complete);
        self.minute = None;
        self.ticks = 0;
        self.gap = false;
        self.sys_handles = Level::new();
        self.sys_avail = Level::new();
        self.sys_commit = Level::new();
        self.trees.clear();
        for live in self.live.values_mut() {
            live.gap = false;
            live.samples = 0;
            live.first_ts = None;
            live.cpu = Level::new();
            live.handles = Level::new();
            live.threads = Level::new();
            live.commit = Level::new();
            live.working_set = Level::new();
            live.private_ws = Level::new();
            live.read_bytes = 0;
            live.write_bytes = 0;
            live.read_peak_bps = None;
            live.write_peak_bps = None;
            live.io_reset = false;
        }
        self.live.retain(|_, live| !live.exited);
        Some(snap)
    }

    fn snapshot(&self, start: i64, complete: bool) -> ClosedMinute {
        let mut procs: Vec<ProcMinute> = self
            .live
            .iter()
            .filter(|(_, live)| live.samples > 0)
            .map(|(key, live)| ProcMinute {
                key: *key,
                name: live.name.clone(),
                parent_pid: live.parent_pid,
                parent_created_at: live.parent_created_at,
                parent_known: live.parent_known,
                samples: live.samples,
                weight_ms: live.handles.weight_ms,
                gap: live.gap,
                exited: live.exited,
                first_seen_ms: live.first_ts.unwrap_or(start),
                last_seen_ms: live.last_ts.unwrap_or(start),
                cpu: live.cpu.clone(),
                handles: live.handles.clone(),
                threads: live.threads.clone(),
                commit: live.commit.clone(),
                working_set: live.working_set.clone(),
                private_ws: live.private_ws.clone(),
                read_bytes: live.read_bytes,
                write_bytes: live.write_bytes,
                read_peak_bps: live.read_peak_bps,
                write_peak_bps: live.write_peak_bps,
                io_reset: live.io_reset,
                exe_path: live.exe_path.clone(),
                file_version: live.file_version.clone(),
                role: live.role.clone(),
                framework: live.framework.clone(),
            })
            .collect();
        procs.sort_by_key(|p| (p.key.pid, p.key.created_at, p.key.generation));
        let mut trees: Vec<TreePeak> = self
            .trees
            .iter()
            .map(|(root, acc)| TreePeak {
                root: *root,
                handles: acc.handles,
                handles_ms: acc.handles_ms,
                commit: acc.commit,
                commit_ms: acc.commit_ms,
                skipped: acc.skipped,
            })
            .collect();
        trees.sort_by_key(|t| t.root.pid);
        ClosedMinute {
            start_ms: start,
            complete,
            gap: self.gap,
            ticks: self.ticks,
            procs,
            trees,
            sys: SysMinute {
                handles: self.sys_handles.clone(),
                avail: self.sys_avail.clone(),
                commit: self.sys_commit.clone(),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DecodedProc {
    pub instance_id: u32,
    pub samples: u32,
    pub gap: bool,
    pub exited: bool,
    pub io_reset: bool,
    pub cpu: Level,
    pub handles: Level,
    pub threads: Level,
    pub commit: Level,
    pub working_set: Level,
    pub private_ws: Level,
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_peak_bps: Option<u64>,
    pub write_peak_bps: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DecodedTree {
    pub root_instance: u32,
    pub handles: Option<i64>,
    pub handles_ms: Option<i64>,
    pub commit: Option<i64>,
    pub commit_ms: Option<i64>,
    pub skipped: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DecodedMinute {
    pub start_ms: i64,
    pub complete: bool,
    pub gap: bool,
    pub ticks: u32,
    pub procs: Vec<DecodedProc>,
    pub trees: Vec<DecodedTree>,
    pub sys: SysMinute,
}

struct Wr<'a> {
    b: &'a mut Vec<u8>,
}

impl Wr<'_> {
    fn u(&mut self, mut v: u64) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            self.b.push(byte);
            if v == 0 {
                break;
            }
        }
    }
    fn i(&mut self, v: i64) {
        self.u(((v << 1) ^ (v >> 63)) as u64);
    }
}

struct Rd2<'a> {
    b: &'a [u8],
    i: usize,
}

impl Rd2<'_> {
    fn u(&mut self) -> Option<u64> {
        let mut out = 0u64;
        let mut shift = 0;
        loop {
            let byte = *self.b.get(self.i)?;
            self.i += 1;
            out |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(out);
            }
            shift += 7;
            if shift > 63 {
                return None;
            }
        }
    }
    fn i(&mut self) -> Option<i64> {
        let u = self.u()?;
        Some(((u >> 1) as i64) ^ -((u & 1) as i64))
    }
}

fn level_is_flat(level: &Level) -> bool {
    let Some(first) = level.first else { return false };
    level.last == Some(first)
        && level.min == Some(first)
        && level.max == Some(first)
        && level.max_growth == 0
        && level.max_drop == 0
        && first >= 0
        && level.wsum == first as u128 * u128::from(level.weight_ms)
}

fn shared_flat(proc: &ProcMinute) -> Option<(u64, i64)> {
    let levels = [&proc.cpu, &proc.handles, &proc.threads, &proc.commit, &proc.working_set, &proc.private_ws];
    let mut timing = None;
    for level in levels {
        if level.first.is_none() {
            continue;
        }
        if !level_is_flat(level) || level.samples != proc.samples {
            return None;
        }
        let peak = level.peak_ms?;
        match timing {
            None => timing = Some((level.weight_ms, peak)),
            Some((weight, prev)) if weight == level.weight_ms && prev == peak => {}
            _ => return None,
        }
    }
    timing
}

fn tree_is_the_process(minute: &ClosedMinute, tree: &TreePeak) -> bool {
    if tree.skipped != 0 {
        return false;
    }
    minute.procs.iter().any(|proc| {
        proc.key == tree.root
            && proc.handles.max == tree.handles
            && proc.commit.max == tree.commit
    })
}

fn put_level(w: &mut Wr, level: &Level, start_ms: i64, compact: bool) {
    let Some(first) = level.first else {
        w.b.push(0);
        return;
    };
    if level_is_flat(level) {
        w.b.push(1);
        w.i(first);
        if !compact {
            w.u(level.weight_ms);
            w.u(u64::from(level.samples));
            w.i(level.peak_ms.unwrap_or(start_ms) - start_ms);
        }
        return;
    }
    w.b.push(2);
    w.i(first);
    w.i(level.last.unwrap_or(first));
    w.i(level.min.unwrap_or(first));
    w.i(level.max.unwrap_or(first));
    w.i(level.peak_ms.unwrap_or(start_ms) - start_ms);
    w.u(level.weight_ms);
    w.u(u64::from(level.samples));
    w.u(level.wsum.min(u128::from(u64::MAX)) as u64);
    w.i(level.max_growth);
    w.i(level.max_drop);
}

fn get_level(r: &mut Rd2, start_ms: i64, shared: Option<(u64, u32, i64)>) -> Option<Level> {
    let tag = *r.b.get(r.i)?;
    r.i += 1;
    if tag == 0 {
        return Some(Level::new());
    }
    let first = r.i()?;
    let mut level = Level::new();
    if tag == 1 {
        let (weight, samples, off) = if let Some(shared) = shared {
            shared
        } else {
            (r.u()?, r.u()? as u32, r.i()?)
        };
        level.first = Some(first);
        level.last = Some(first);
        level.min = Some(first);
        level.max = Some(first);
        level.peak_ms = Some(start_ms + off);
        level.weight_ms = weight;
        level.samples = samples;
        if first >= 0 {
            level.wsum = first as u128 * weight as u128;
        }
        return Some(level);
    }
    if tag != 2 {
        return None;
    }
    let last = r.i()?;
    let min = r.i()?;
    let max = r.i()?;
    let off = r.i()?;
    let weight = r.u()?;
    let samples = r.u()? as u32;
    let wsum = r.u()?;
    level.first = Some(first);
    level.last = Some(last);
    level.min = Some(min);
    level.max = Some(max);
    level.peak_ms = Some(start_ms + off);
    level.weight_ms = weight;
    level.samples = samples;
    level.wsum = u128::from(wsum);
    level.max_growth = r.i()?;
    level.max_drop = r.i()?;
    Some(level)
}

// C2: 新分钟块先压成 zlib，读的时候仍要能解开服务升级前写下的原始 H1。
pub fn zlib_compress_lv3(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(3));
    enc.write_all(raw)?;
    enc.finish()
}

pub fn zlib_compress_lv6(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::new(6));
    enc.write_all(raw)?;
    enc.finish()
}

pub fn zstd_compress_lv6(raw: &[u8]) -> std::io::Result<Vec<u8>> {
    zstd::bulk::compress(raw, 6)
}

pub fn zstd_decompress(blob: &[u8]) -> Option<Vec<u8>> {
    let out = zstd::stream::decode_all(blob).ok()?;
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

pub fn zlib_decompress(blob: &[u8]) -> Option<Vec<u8>> {
    use flate2::read::ZlibDecoder;
    use std::io::Read;
    let mut dec = ZlibDecoder::new(blob);
    let mut out = Vec::new();
    dec.read_to_end(&mut out).ok()?;
    if out.is_empty() {
        return None;
    }
    Some(out)
}

pub fn encode_minute(minute: &ClosedMinute, ids: &HashMap<InstKey, u32>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + minute.procs.len() * 48);
    buf.extend_from_slice(b"H1");
    let mut flags = 0u8;
    if minute.complete {
        flags |= 1;
    }
    if minute.gap {
        flags |= 2;
    }
    buf.push(flags);
    let mut w = Wr { b: &mut buf };
    w.u(u64::from(minute.ticks));
    w.i(minute.start_ms);
    put_level(&mut w, &minute.sys.handles, minute.start_ms, false);
    put_level(&mut w, &minute.sys.avail, minute.start_ms, false);
    put_level(&mut w, &minute.sys.commit, minute.start_ms, false);
    // C2: 只有自己、峰值就等于该进程最大值的树不进块。对齐之后的合计仍从多进程树里读。
    let trees: Vec<&TreePeak> = minute.trees.iter().filter(|t| {
        ids.contains_key(&t.root) && !tree_is_the_process(minute, t)
    }).collect();
    w.u(trees.len() as u64);
    for tree in trees {
        w.u(u64::from(ids[&tree.root]));
        w.i(tree.handles.unwrap_or(-1));
        w.i(tree.handles_ms.unwrap_or(0));
        w.i(tree.commit.unwrap_or(-1));
        w.i(tree.commit_ms.unwrap_or(0));
        w.u(u64::from(tree.skipped));
    }
    let procs: Vec<&ProcMinute> = minute.procs.iter().filter(|p| ids.contains_key(&p.key)).collect();
    w.u(procs.len() as u64);
    for proc in procs {
        w.u(u64::from(ids[&proc.key]));
        let shared = shared_flat(proc);
        let io = proc.read_bytes != 0
            || proc.write_bytes != 0
            || proc.read_peak_bps.is_some()
            || proc.write_peak_bps.is_some();
        let mut bits = 0u64;
        if proc.exited { bits |= 1; }
        if proc.gap { bits |= 2; }
        if proc.io_reset { bits |= 4; }
        if shared.is_some() { bits |= 8; }
        if io { bits |= 16; }
        w.u(bits);
        w.u(u64::from(proc.samples));
        if let Some((weight, peak)) = shared {
            w.u(weight);
            w.i(peak - minute.start_ms);
        }
        put_level(&mut w, &proc.cpu, minute.start_ms, shared.is_some());
        put_level(&mut w, &proc.handles, minute.start_ms, shared.is_some());
        put_level(&mut w, &proc.threads, minute.start_ms, shared.is_some());
        put_level(&mut w, &proc.commit, minute.start_ms, shared.is_some());
        put_level(&mut w, &proc.working_set, minute.start_ms, shared.is_some());
        put_level(&mut w, &proc.private_ws, minute.start_ms, shared.is_some());
        if io {
            w.u(proc.read_bytes);
            w.u(proc.write_bytes);
            w.u(proc.read_peak_bps.unwrap_or(0));
            w.u(proc.write_peak_bps.unwrap_or(0));
        }
    }
    buf
}

pub fn decode_minute(blob: &[u8]) -> Option<DecodedMinute> {
    if blob.len() >= 2 && &blob[..2] == b"H1" {
        return decode_minute_h1(blob);
    }
    let inflated = zlib_decompress(blob)?;
    decode_minute_h1(&inflated)
}

fn decode_minute_h1(blob: &[u8]) -> Option<DecodedMinute> {
    if blob.len() < 3 || &blob[0..2] != b"H1" {
        return None;
    }
    let flags = *blob.get(2)?;
    let mut r = Rd2 { b: blob, i: 3 };
    let ticks = r.u()? as u32;
    let start_ms = r.i()?;
    let sys = SysMinute {
        handles: get_level(&mut r, start_ms, None)?,
        avail: get_level(&mut r, start_ms, None)?,
        commit: get_level(&mut r, start_ms, None)?,
    };
    let n_trees = r.u()? as usize;
    let mut trees = Vec::with_capacity(n_trees);
    for _ in 0..n_trees {
        let root = r.u()? as u32;
        let handles = r.i()?;
        let handles_ms = r.i()?;
        let commit = r.i()?;
        let commit_ms = r.i()?;
        let skipped = r.u()? as u32;
        trees.push(DecodedTree {
            root_instance: root,
            handles: (handles >= 0).then_some(handles),
            handles_ms: (handles >= 0).then_some(handles_ms),
            commit: (commit >= 0).then_some(commit),
            commit_ms: (commit >= 0).then_some(commit_ms),
            skipped,
        });
    }
    let n = r.u()? as usize;
    let mut procs = Vec::with_capacity(n);
    for _ in 0..n {
        let instance_id = r.u()? as u32;
        let bits = r.u()?;
        let samples = r.u()? as u32;
        let shared = if bits & 8 != 0 {
            Some((r.u()?, samples, r.i()?))
        } else {
            None
        };
        let cpu = get_level(&mut r, start_ms, shared)?;
        let handles = get_level(&mut r, start_ms, shared)?;
        let threads = get_level(&mut r, start_ms, shared)?;
        let commit = get_level(&mut r, start_ms, shared)?;
        let working_set = get_level(&mut r, start_ms, shared)?;
        let private_ws = get_level(&mut r, start_ms, shared)?;
        let (read_bytes, write_bytes, read_peak_bps, write_peak_bps) = if bits & 16 != 0 {
            let read_bytes = r.u()?;
            let write_bytes = r.u()?;
            let read_peak = r.u()?;
            let write_peak = r.u()?;
            (read_bytes, write_bytes, (read_peak > 0).then_some(read_peak), (write_peak > 0).then_some(write_peak))
        } else {
            (0, 0, None, None)
        };
        procs.push(DecodedProc {
            instance_id,
            samples,
            gap: bits & 2 != 0,
            exited: bits & 1 != 0,
            io_reset: bits & 4 != 0,
            cpu,
            handles,
            threads,
            commit,
            working_set,
            private_ws,
            read_bytes,
            write_bytes,
            read_peak_bps,
            write_peak_bps,
        });
    }
    Some(DecodedMinute {
        start_ms,
        complete: flags & 1 != 0,
        gap: flags & 2 != 0,
        ticks,
        procs,
        trees,
        sys,
    })
}

fn fill_identity(live: &mut Live, proc: &ProcSample) {
    if live.exe_path.is_none() {
        live.exe_path.clone_from(&proc.exe_path);
    }
    if live.file_version.is_none() {
        live.file_version.clone_from(&proc.file_version);
    }
    if live.role.is_empty() {
        live.role.clone_from(&proc.role);
    }
    if live.framework.is_none() {
        live.framework.clone_from(&proc.framework);
    }
}

fn peak_rate(prev: Option<u64>, bytes: u64, weight_ms: u32) -> u64 {
    let rate = if weight_ms == 0 {
        0
    } else {
        bytes.saturating_mul(1000) / u64::from(weight_ms)
    };
    prev.unwrap_or(0).max(rate)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pid: u32, created: u64) -> InstKey {
        InstKey { pid, created_at: created, generation: 0 }
    }

    fn proc(pid: u32, created: u64, handles: u32, commit: u64) -> ProcSample {
        ProcSample {
            key: key(pid, created),
            name: format!("p{pid}.exe"),
            parent_pid: None,
            parent_created_at: None,
            parent_known: false,
            cpu_x100: Some(100),
            handles: Some(handles),
            threads: Some(4),
            commit: Some(commit),
            working_set: Some(commit / 2),
            private_ws: Some(commit / 2),
            read_delta: Some(0),
            write_delta: Some(0),
            exe_path: None,
            file_version: None,
            role: String::new(),
            framework: None,
        }
    }

    fn hist() -> MinuteHistory {
        MinuteHistory::new(1000, 5000)
    }

    #[test]
    fn short_lived_process_keeps_the_only_sample() {
        let mut h = hist();
        let closed = h.push(&HistoryTick {
            ts_ms: 1_000,
            gap: false,
            procs: vec![proc(7, 99, 40, 1000)],
            sys_handles: Some(10),
            sys_avail: None,
            sys_commit: None,
        });
        assert!(closed.is_none());
        let cur = h.preview().unwrap();
        assert!(!cur.complete);
        assert_eq!(cur.procs.len(), 1);
        assert_eq!(cur.procs[0].handles.first, Some(40));
        assert_eq!(cur.procs[0].handles.last, Some(40));
        assert_eq!(cur.procs[0].samples, 1);
        assert!(cur.procs[0].cpu.mean().is_some());
    }

    #[test]
    fn uneven_weights_are_not_a_plain_average() {
        let mut h = hist();
        let t0 = 60_000;
        h.push(&tick(t0, &[(1, 10)]));
        h.push(&tick(t0 + 1_000, &[(1, 10)]));
        h.push(&tick(t0 + 4_000, &[(1, 40)]));
        let cur = h.preview().unwrap();
        let level = &cur.procs[0].handles;
        // 权重 1000、1000、3000。普通平均是 20，加权平均是 28。
        assert_eq!(level.weight_ms, 5_000);
        assert!((level.mean().unwrap() - 28.0).abs() < 0.01);
    }

    #[test]
    fn minutes_merge_by_weight_not_by_averaging_averages() {
        let mut h = hist();
        h.push(&tick(1_000, &[(1, 0)]));
        h.push(&tick(4_000, &[(1, 0)]));
        let first = h.push(&tick(61_000, &[(1, 100)])).unwrap();
        let early = first.procs[0].handles.clone();
        let late = h.preview().unwrap().procs[0].handles.clone();
        let merged = merge_levels(&[early, late]);
        let naive = (first.procs[0].handles.mean().unwrap() + h.preview().unwrap().procs[0].handles.mean().unwrap()) / 2.0;
        assert!((merged.mean().unwrap() - 20.0).abs() < 0.01);
        assert!((naive - 50.0).abs() < 0.01);
    }

    #[test]
    fn growth_crosses_the_minute_without_adding_separate_peaks() {
        let mut h = hist();
        h.push(&tick(1_000, &[(1, 10)]));
        h.push(&tick(2_000, &[(1, 12)]));
        let first = h.push(&tick(61_000, &[(1, 100)])).unwrap();
        let merged = merge_levels(&[
            first.procs[0].handles.clone(),
            h.preview().unwrap().procs[0].handles.clone(),
        ]);
        assert_eq!(merged.max_growth, 90);
        assert_eq!(merged.max, Some(100));
        assert_eq!(merged.first, Some(10));
    }

    #[test]
    fn pid_reuse_stays_two_instances() {
        let mut h = hist();
        let mut a = proc(5, 10, 3, 10);
        a.name = "a.exe".into();
        let mut b = proc(5, 80, 9, 10);
        b.key.generation = 0;
        b.name = "b.exe".into();
        h.push(&HistoryTick {
            ts_ms: 2_000,
            gap: false,
            procs: vec![a, b],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        let cur = h.preview().unwrap();
        assert_eq!(cur.procs.len(), 2);
        assert_eq!(cur.procs[0].name, "a.exe");
        assert_eq!(cur.procs[1].name, "b.exe");
        assert_ne!(cur.procs[0].key.created_at, cur.procs[1].key.created_at);
    }

    #[test]
    fn gap_and_counter_reset_do_not_invent_io() {
        let mut h = hist();
        let mut first = proc(3, 1, 8, 100);
        first.read_delta = None;
        first.write_delta = None;
        h.push(&HistoryTick {
            ts_ms: 1_000,
            gap: false,
            procs: vec![first],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        let mut second = proc(3, 1, 8, 100);
        second.read_delta = None;
        second.write_delta = Some(50);
        h.push(&HistoryTick {
            ts_ms: 30_000,
            gap: true,
            procs: vec![second],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        let row = &h.preview().unwrap().procs[0];
        assert!(row.gap);
        assert_eq!(row.read_bytes, 0);
        assert_eq!(row.write_bytes, 0);
        assert!(row.io_reset);
        assert_eq!(row.handles.last, Some(8));
        assert!(row.cpu.samples == 2);
    }

    #[test]
    fn missing_cpu_stays_unknown() {
        let mut h = hist();
        let mut row = proc(4, 1, 2, 10);
        row.cpu_x100 = None;
        h.push(&HistoryTick {
            ts_ms: 1_000,
            gap: false,
            procs: vec![row],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        let cpu = &h.preview().unwrap().procs[0].cpu;
        assert_eq!(cpu.samples, 0);
        assert!(cpu.mean().is_none());
        assert!(cpu.first.is_none());
    }

    #[test]
    fn tree_peak_is_not_the_sum_of_member_peaks() {
        let mut h = hist();
        let mut parent = proc(1, 10, 10, 100);
        parent.parent_known = false;
        let mut child = proc(2, 20, 1, 50);
        child.parent_pid = Some(1);
        child.parent_created_at = Some(10);
        child.parent_known = true;
        h.push(&HistoryTick {
            ts_ms: 1_000,
            gap: false,
            procs: vec![parent.clone(), child.clone()],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        parent.handles = Some(10);
        child.handles = Some(100);
        h.push(&HistoryTick {
            ts_ms: 2_000,
            gap: false,
            procs: vec![parent.clone(), child.clone()],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        parent.handles = Some(80);
        child.handles = Some(10);
        h.push(&HistoryTick {
            ts_ms: 3_000,
            gap: false,
            procs: vec![parent, child],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        let cur = h.preview().unwrap();
        let tree = cur.trees.iter().find(|t| t.root.pid == 1).unwrap();
        assert_eq!(tree.handles, Some(110));
        let parent_peak = cur.procs.iter().find(|p| p.key.pid == 1).unwrap().handles.max.unwrap();
        let child_peak = cur.procs.iter().find(|p| p.key.pid == 2).unwrap().handles.max.unwrap();
        assert!(tree.handles.unwrap() < parent_peak + child_peak);
    }

    #[test]
    // C2: 父进程上面还有祖先时，仍要能读出以这个父进程为根的同时峰值，不能只剩最顶上那棵。
    fn parent_tree_peak_stays_when_a_grandparent_exists() {
        let mut h = hist();
        let grand = proc(1, 10, 10, 100);
        let mut parent = proc(2, 20, 10, 100);
        parent.parent_pid = Some(1);
        parent.parent_created_at = Some(10);
        parent.parent_known = true;
        let mut child = proc(3, 30, 1, 50);
        child.parent_pid = Some(2);
        child.parent_created_at = Some(20);
        child.parent_known = true;
        let push = |h: &mut MinuteHistory, ts: i64, g: u32, p: u32, c: u32| {
            let mut grand = grand.clone();
            let mut parent = parent.clone();
            let mut child = child.clone();
            grand.handles = Some(g);
            parent.handles = Some(p);
            child.handles = Some(c);
            h.push(&HistoryTick {
                ts_ms: ts,
                gap: false,
                procs: vec![grand, parent, child],
                sys_handles: None,
                sys_avail: None,
                sys_commit: None,
            });
        };
        push(&mut h, 1_000, 10, 10, 1);
        push(&mut h, 2_000, 10, 10, 100);
        push(&mut h, 3_000, 10, 80, 10);
        let cur = h.preview().unwrap();
        let parent_tree = cur.trees.iter().find(|t| t.root.pid == 2).unwrap();
        let grand_tree = cur.trees.iter().find(|t| t.root.pid == 1).unwrap();
        assert_eq!(parent_tree.handles, Some(110));
        assert_eq!(grand_tree.handles, Some(120));
        assert_ne!(parent_tree.handles, grand_tree.handles);
        let parent_peak = cur.procs.iter().find(|p| p.key.pid == 2).unwrap().handles.max.unwrap();
        let child_peak = cur.procs.iter().find(|p| p.key.pid == 3).unwrap().handles.max.unwrap();
        assert!(parent_tree.handles.unwrap() < parent_peak + child_peak);
    }

    #[test]
    fn a_missing_child_does_not_count_as_zero() {
        let mut h = hist();
        let parent = proc(1, 10, 10, 100);
        let mut child = proc(2, 20, 50, 100);
        child.parent_pid = Some(1);
        child.parent_created_at = Some(10);
        child.parent_known = true;
        h.push(&HistoryTick {
            ts_ms: 1_000,
            gap: false,
            procs: vec![parent.clone(), child],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        h.push(&HistoryTick {
            ts_ms: 2_000,
            gap: false,
            procs: vec![parent],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        let tree = h.preview().unwrap().trees.into_iter().find(|t| t.root.pid == 1).unwrap();
        assert_eq!(tree.handles, Some(60));
        assert!(tree.skipped >= 1);
    }

    #[test]
    fn exit_removes_the_process_from_later_tree_sums() {
        let mut h = hist();
        let parent = proc(1, 10, 10, 100);
        let mut child = proc(2, 20, 50, 100);
        child.parent_pid = Some(1);
        child.parent_created_at = Some(10);
        child.parent_known = true;
        h.push(&HistoryTick {
            ts_ms: 1_000,
            gap: false,
            procs: vec![parent.clone(), child.clone()],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
        h.mark_exited(child.key);
        parent_only(parent, &mut h);
        let tree = h.preview().unwrap().trees.into_iter().find(|t| t.root.pid == 1).unwrap();
        assert_eq!(tree.handles, Some(60));
        assert_eq!(tree.skipped, 0);
    }

    fn parent_only(parent: ProcSample, h: &mut MinuteHistory) {
        h.push(&HistoryTick {
            ts_ms: 2_000,
            gap: false,
            procs: vec![parent],
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        });
    }

    fn tick(ts: i64, rows: &[(u32, u32)]) -> HistoryTick {
        HistoryTick {
            ts_ms: ts,
            gap: false,
            procs: rows.iter().map(|(pid, handles)| proc(*pid, 1, *handles, 100)).collect(),
            sys_handles: None,
            sys_avail: None,
            sys_commit: None,
        }
    }

    #[test]
    fn minute_blob_roundtrip_keeps_flat_values() {
        let mut h = hist();
        h.push(&tick(1_000, &[(3, 40), (4, 80)]));
        let minute = h.preview().unwrap();
        let ids: HashMap<_, _> = minute.procs.iter().enumerate().map(|(i, p)| (p.key, (i + 1) as u32)).collect();
        let blob = encode_minute(&minute, &ids);
        let back = decode_minute(&blob).unwrap();
        assert!(back.complete == false);
        assert_eq!(back.procs.len(), 2);
        assert_eq!(back.procs[0].handles.first, Some(40));
        assert_eq!(back.procs[0].handles.mean().unwrap() as i64, 40);
        assert_eq!(back.procs[1].handles.max, Some(80));
    }

    #[test]
    fn a_thousand_flat_processes_stay_under_the_day_budget() {
        let mut h = hist();
        let procs: Vec<_> = (1..=1000).map(|pid| proc(pid, 10, 200, 8_000_000)).collect();
        h.push(&HistoryTick {
            ts_ms: 5_000,
            gap: false,
            procs,
            sys_handles: Some(180_000),
            sys_avail: Some(4_000_000_000),
            sys_commit: Some(20_000_000_000),
        });
        let minute = h.preview().unwrap();
        let ids: HashMap<_, _> = minute.procs.iter().map(|p| (p.key, p.key.pid)).collect();
        let started = std::time::Instant::now();
        let blob = encode_minute(&minute, &ids);
        let encode_us = started.elapsed().as_micros();
        let back = decode_minute(&blob).unwrap();
        assert_eq!(back.procs.len(), 1000);
        assert_eq!(back.sys.handles.first, Some(180_000));
        let day = blob.len() as u64 * 1440;
        eprintln!("minute_bytes={} encode_us={} extrapolated_day_bytes={}", blob.len(), encode_us, day);
        assert!(day < 96 * 1024 * 1024, "day bytes {day}");
    }
}
