//! 无 GUI 依赖的共享资源对比引擎（C20、C21、C22、C23）。
//!
//! 桌面对比浮窗（`crates/ui`）与无头 CLI（`crates/cli`）共用同一套多组分组、
//! 父子重叠去重、时间对齐聚合与快照序列化口径。

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// 曲线保留窗口：默认 5 分钟，可配置在 1~5 分钟之间。
pub const DEFAULT_WINDOW_SECS: u64 = 300;
pub const MIN_WINDOW_SECS: u64 = 60;
pub const MAX_WINDOW_SECS: u64 = 300;
/// 默认采样间隔 1s。
pub const SAMPLE_INTERVAL_MS: u64 = 1_000;
/// JSON 快照协议版本。
pub const COMPARE_SCHEMA_VERSION: u32 = 1;

/// 浮窗展示模式：差值（默认）或总和。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareViewMode {
    #[default]
    Diff,
    Total,
}

/// 一个对比对象：整应用（`g:<group_key>`），或某个具体子进程（`p:<pid>`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareTarget {
    /// 行标识：组行为 `g:<group_key>`，子进程为 `p:<pid>`。
    pub key: String,
    pub pid: u32,
    pub is_group: bool,
    /// 对象自身名称。
    pub name: String,
    /// 所属主应用名称（整应用时等于自身名称）。
    pub app_name: String,
    /// 列表与浮窗里显示的标签，子进程附带所属应用与 PID。
    pub label: String,
}

/// 一个对比组（A、B、C… 或 CLI 自定义组名），包含 1 到多个对比对象。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareGroup {
    pub id: String,
    pub members: Vec<CompareTarget>,
}

impl CompareGroup {
    pub fn new(id: impl Into<String>, members: Vec<CompareTarget>) -> Self {
        Self {
            id: id.into(),
            members,
        }
    }

    /// 组标题：单成员时直接用成员名，多成员时用 `<id> 组`。
    pub fn display_title(&self) -> String {
        if self.members.len() == 1 {
            self.members[0].name.clone()
        } else if self.id.len() == 1 && self.id.chars().all(|c| c.is_ascii_alphabetic()) {
            format!("{} 组", self.id)
        } else {
            self.id.clone()
        }
    }

    /// 组副标题摘要（紧凑表头用）。
    pub fn summary_subtitle(&self) -> String {
        match self.members.len() {
            0 => "空组".to_string(),
            1 => {
                let t = &self.members[0];
                if t.is_group {
                    if t.app_name.is_empty() || t.app_name == t.name {
                        "整应用".to_string()
                    } else {
                        format!("整应用 · {}", t.app_name)
                    }
                } else {
                    format!("{} · PID {}", t.app_name, t.pid)
                }
            }
            2 => format!("{}、{}", self.members[0].name, self.members[1].name),
            n => format!("{}、{} +{}", self.members[0].name, self.members[1].name, n - 2),
        }
    }
}

/// C20: 多组对比选择集（不设 4 项上限，支持 A、B、C… 多组与成员挪组）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareSelection {
    groups: Vec<CompareGroup>,
}

impl CompareSelection {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_groups(groups: Vec<CompareGroup>) -> Self {
        let mut sel = Self::default();
        for g in groups {
            if !g.members.is_empty() {
                sel.groups.push(g);
            }
        }
        sel
    }

    pub fn len(&self) -> usize {
        self.groups.iter().map(|g| g.members.len()).sum()
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, key: &str) -> bool {
        self.groups
            .iter()
            .any(|g| g.members.iter().any(|m| m.key == key))
    }

    pub fn group_of(&self, key: &str) -> Option<&str> {
        self.groups.iter().find_map(|g| {
            g.members
                .iter()
                .any(|m| m.key == key)
                .then_some(g.id.as_str())
        })
    }

    pub fn groups(&self) -> &[CompareGroup] {
        &self.groups
    }

    /// 返回下一个未使用的默认组号（A、B、C…Z、G27…）。
    pub fn next_group_id(&self) -> String {
        for b in b'A'..=b'Z' {
            let cand = (b as char).to_string();
            if !self.groups.iter().any(|g| g.id == cand) {
                return cand;
            }
        }
        let mut idx = 27usize;
        loop {
            let cand = format!("G{idx}");
            if !self.groups.iter().any(|g| g.id == cand) {
                return cand;
            }
            idx += 1;
        }
    }

    /// 加入或移出；返回操作后是否仍在对比中。
    /// 首次加入进 A 组，第 2 项自动进 B 组，后续默认进当前人数最少的组。
    pub fn toggle(&mut self, target: CompareTarget) -> bool {
        if self.contains(&target.key) {
            self.remove(&target.key);
            return false;
        }
        let target_group = if self.groups.is_empty() {
            "A".to_string()
        } else if self.groups.len() == 1 {
            if self.groups[0].id == "A" {
                "B".to_string()
            } else {
                self.next_group_id()
            }
        } else {
            self.groups
                .iter()
                .min_by_key(|g| g.members.len())
                .map(|g| g.id.clone())
                .unwrap_or_else(|| "A".to_string())
        };
        self.add_to_group(target, &target_group);
        true
    }

    /// 将对象加入指定组（若已在其他组则迁移过去）。
    pub fn add_to_group(&mut self, target: CompareTarget, group_id: &str) {
        let gid = group_id.trim();
        let gid = if gid.is_empty() { "A" } else { gid };
        self.remove(&target.key);
        if let Some(group) = self.groups.iter_mut().find(|g| g.id == gid) {
            group.members.push(target);
        } else {
            self.groups.push(CompareGroup {
                id: gid.to_string(),
                members: vec![target],
            });
        }
    }

    /// 把已有成员挪到指定组（不存在则自动新建该组）。
    pub fn set_member_group(&mut self, key: &str, group_id: &str) -> bool {
        let Some(target) = self.take_member(key) else {
            return false;
        };
        self.add_to_group(target, group_id);
        true
    }

    /// 将成员切换到下一个已有组；若已在最后一个组且当前组人数 > 1，则自动建新组（C、D…）并迁入；
    /// 否则循环回到第 1 组。返回迁移后的组 ID。
    pub fn cycle_member_group(&mut self, key: &str) -> Option<String> {
        let cur_idx = self
            .groups
            .iter()
            .position(|g| g.members.iter().any(|m| m.key == key))?;
        let cur_len = self.groups[cur_idx].members.len();
        let next_id = if cur_idx + 1 < self.groups.len() {
            self.groups[cur_idx + 1].id.clone()
        } else if cur_len > 1 {
            self.next_group_id()
        } else {
            self.groups[0].id.clone()
        };
        if self.set_member_group(key, &next_id) {
            Some(next_id)
        } else {
            None
        }
    }

    /// 将成员拆到一个全新组（用于显式「+新组」）。
    pub fn move_to_new_group(&mut self, key: &str) -> Option<String> {
        let next_id = self.next_group_id();
        if self.set_member_group(key, &next_id) {
            Some(next_id)
        } else {
            None
        }
    }

    fn take_member(&mut self, key: &str) -> Option<CompareTarget> {
        let mut found = None;
        for g in &mut self.groups {
            if let Some(pos) = g.members.iter().position(|m| m.key == key) {
                found = Some(g.members.remove(pos));
                break;
            }
        }
        self.groups.retain(|g| !g.members.is_empty());
        found
    }

    pub fn remove(&mut self, key: &str) {
        let _ = self.take_member(key);
    }

    pub fn clear(&mut self) {
        self.groups.clear();
    }

    pub fn all_targets(&self) -> Vec<CompareTarget> {
        self.groups
            .iter()
            .flat_map(|g| g.members.iter().cloned())
            .collect()
    }

    pub fn all_keys(&self) -> Vec<String> {
        self.groups
            .iter()
            .flat_map(|g| g.members.iter().map(|m| m.key.clone()))
            .collect()
    }

    /// 兼容旧调用：按加入展平顺序返回所有对象。
    pub fn items(&self) -> Vec<CompareTarget> {
        self.all_targets()
    }

    /// 兼容旧调用：返回所有 key。
    pub fn keys(&self) -> Vec<String> {
        self.all_keys()
    }
}

/// 把搜索框内容拆成多个关键词（`|`、逗号、空格分隔）。
pub fn split_keywords(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for part in raw.split(['|', ',', '\u{FF0C}', ' ', '\t', '\u{3000}']) {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        let lower = token.to_lowercase();
        if seen.iter().any(|s| s == &lower) {
            continue;
        }
        seen.push(lower);
        out.push(token.to_string());
    }
    out
}

/// 任一关键词命中任一字段即为命中；没有关键词时不过滤。
pub fn matches_any_keyword(keywords: &[String], haystacks: &[String]) -> bool {
    if keywords.is_empty() {
        return true;
    }
    let fields: Vec<String> = haystacks.iter().map(|h| h.to_lowercase()).collect();
    keywords.iter().any(|kw| {
        let needle = kw.trim().to_lowercase();
        !needle.is_empty() && fields.iter().any(|f| f.contains(&needle))
    })
}

/// 单个 PID 的实时指标（用于同组部分重叠时的精确去重）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PidMetric {
    pub pid: u32,
    pub cpu_pct: f32,
    pub private_working_set: u64,
    pub commit: u64,
    pub net_bps: u64,
    pub net_total: u64,
    pub disk_bps: u64,
}

/// 某个对比对象在某一时刻的指标采样。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CompareSample {
    pub key: String,
    /// 进程或应用是否仍在运行。
    pub alive: bool,
    pub cpu_pct: f32,
    pub private_working_set: u64,
    pub commit: u64,
    pub net_bps: u64,
    pub net_total: u64,
    pub disk_bps: u64,
    /// 本次采样覆盖到的实际存活 PID 列表（用于同组父子重叠去重）。
    #[serde(default)]
    pub pids: Vec<u32>,
    /// 可选：按 PID 拆分的细粒度指标，部分重叠时只累加未计入的 PID。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pid_metrics: Vec<PidMetric>,
}

/// C20: 同组父子重叠去重记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DedupRecord {
    pub group_id: String,
    pub skipped_key: String,
    pub covered_by_key: String,
    pub overlapped_pids: Vec<u32>,
    pub partial: bool,
}

/// 实时 6 项指标快照（前 5 项在浮窗主表展示）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricValues {
    pub cpu_pct: f64,
    pub private_working_set: u64,
    pub commit: u64,
    pub net_bps: u64,
    pub net_total: u64,
    pub disk_bps: u64,
}

/// 带符号差值指标（`left - right`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct SignedMetricValues {
    pub cpu_pct: f64,
    pub private_working_set: i64,
    pub commit: i64,
    pub net_bps: i64,
    pub net_total: i64,
    pub disk_bps: i64,
}

/// 窗口内 4 项指标的均值与峰值。
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct WindowStats {
    pub sample_count: usize,
    pub cpu_avg: f64,
    pub cpu_peak: f64,
    pub private_working_set_avg: f64,
    pub private_working_set_peak: f64,
    pub memory_avg: f64,
    pub memory_peak: f64,
    pub net_avg: f64,
    pub net_peak: f64,
}

/// 窗口内带符号差值的均值与最大绝对差（保留符号）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct SignedWindowStats {
    pub sample_count: usize,
    pub cpu_avg: f64,
    pub cpu_peak: f64,
    pub private_working_set_avg: f64,
    pub private_working_set_peak: f64,
    pub memory_avg: f64,
    pub memory_peak: f64,
    pub net_avg: f64,
    pub net_peak: f64,
}

/// 对齐时间点上的非负指标。
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct AlignedPoint {
    pub at_ms: u64,
    pub cpu_pct: f64,
    pub private_working_set: u64,
    pub commit: u64,
    pub net_bps: u64,
}

/// 对齐时间点上的带符号差值。
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct SignedAlignedPoint {
    pub at_ms: u64,
    pub cpu_pct: f64,
    pub private_working_set: i64,
    pub commit: i64,
    pub net_bps: i64,
}

/// 单个成员的快照状态。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemberSnapshot {
    pub key: String,
    pub pid: u32,
    pub is_group: bool,
    pub name: String,
    pub app_name: String,
    pub label: String,
    pub alive: bool,
    pub has_current: bool,
    pub deduplicated_by: Option<String>,
    pub live_pids: Vec<u32>,
    pub current: MetricValues,
    pub window_stats: WindowStats,
}

/// 单个对比组的快照状态。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroupSnapshot {
    pub id: String,
    pub name: String,
    pub subtitle: String,
    pub alive: bool,
    pub has_current: bool,
    pub alive_member_count: usize,
    pub total_member_count: usize,
    pub frozen_at_ms: Option<u64>,
    pub members: Vec<MemberSnapshot>,
    pub deduplicated: Vec<DedupRecord>,
    pub current: MetricValues,
    pub window_stats: WindowStats,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub series: Vec<AlignedPoint>,
}

/// 全组总和快照（`Σ G_i`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TotalSnapshot {
    pub label: String,
    pub has_current: bool,
    pub current: MetricValues,
    pub window_stats: WindowStats,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub series: Vec<AlignedPoint>,
}

/// 两组差值快照（`left - right`）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffSnapshot {
    pub left_group_id: String,
    pub right_group_id: String,
    pub label: String,
    pub has_current: bool,
    pub current: SignedMetricValues,
    pub window_stats: SignedWindowStats,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub series: Vec<SignedAlignedPoint>,
}

/// 完整对比会话快照（CLI JSON 输出与 `--from-window` 共用）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompareSessionSnapshot {
    pub schema_version: u32,
    pub source: String,
    pub captured_at: String,
    pub updated_at_unix_ms: u64,
    pub window_pid: Option<u32>,
    pub window_secs: u64,
    pub sample_interval_ms: u64,
    pub sample_count: usize,
    pub paused: bool,
    pub view_mode: CompareViewMode,
    pub groups: Vec<GroupSnapshot>,
    pub total: Option<TotalSnapshot>,
    pub diff: Option<DiffSnapshot>,
}

#[derive(Debug, Clone)]
struct MemberState {
    alive: bool,
    has_current: bool,
    /// 最后一次存活采样（退出后仅保留用于展示/累计网络，不计入组实时占用）。
    last_live: MetricValues,
    /// C22: 退出前已知的累计网络最大值，退出后继续计入组总和。
    last_known_net_total: u64,
    /// 最近一次存活 PID 清单。
    last_pids: Vec<u32>,
    /// 本次 tick 是否被同组整应用覆盖（去重）。
    dedup_by: Option<String>,
    /// 历史上是否曾被同组整应用覆盖（防止退出后把已被父应用统计的 net_total 重复累加）。
    ever_covered_by_in_group: Option<String>,
    frozen_at_ms: Option<u64>,
    points: VecDeque<AlignedPoint>,
}

impl MemberState {
    fn new() -> Self {
        Self {
            alive: true,
            has_current: false,
            last_live: MetricValues::default(),
            last_known_net_total: 0,
            last_pids: Vec::new(),
            dedup_by: None,
            ever_covered_by_in_group: None,
            frozen_at_ms: None,
            points: VecDeque::new(),
        }
    }

    fn window_stats(&self) -> WindowStats {
        compute_window_stats(self.points.iter().copied())
    }
}

#[derive(Debug, Clone, Default)]
struct GroupRuntime {
    alive: bool,
    has_current: bool,
    alive_member_count: usize,
    current: MetricValues,
    deduplicated: Vec<DedupRecord>,
    frozen_at_ms: Option<u64>,
    /// 该组自身的对齐历史序列（全员退出时冻结，保留退出前曲线与峰值，C12）。
    points: VecDeque<AlignedPoint>,
}

#[derive(Debug, Clone)]
struct GroupTickContribution {
    alive: bool,
    point: AlignedPoint,
}

#[derive(Debug, Clone)]
struct AlignedTick {
    at_ms: u64,
    groups: BTreeMap<String, GroupTickContribution>,
}

/// 共享资源对比引擎：维护多组、去重、时间对齐序列与窗口统计。
#[derive(Debug, Clone)]
pub struct CompareEngine {
    window_secs: u64,
    sample_interval_ms: u64,
    paused: bool,
    groups: Vec<CompareGroup>,
    members: HashMap<String, MemberState>,
    group_runtime: HashMap<String, GroupRuntime>,
    ticks: VecDeque<AlignedTick>,
    last_now_ms: u64,
}

impl Default for CompareEngine {
    fn default() -> Self {
        Self::with_config(DEFAULT_WINDOW_SECS, SAMPLE_INTERVAL_MS)
    }
}

impl CompareEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_window(window_secs: u64) -> Self {
        Self::with_config(window_secs, SAMPLE_INTERVAL_MS)
    }

    pub fn with_config(window_secs: u64, sample_interval_ms: u64) -> Self {
        Self {
            window_secs: window_secs.clamp(MIN_WINDOW_SECS, MAX_WINDOW_SECS),
            sample_interval_ms: sample_interval_ms.max(100),
            paused: false,
            groups: Vec::new(),
            members: HashMap::new(),
            group_runtime: HashMap::new(),
            ticks: VecDeque::new(),
            last_now_ms: 0,
        }
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    pub fn sample_interval_ms(&self) -> u64 {
        self.sample_interval_ms
    }

    pub fn set_window_secs(&mut self, secs: u64) {
        self.window_secs = secs.clamp(MIN_WINDOW_SECS, MAX_WINDOW_SECS);
        let now = self.last_now_ms;
        self.trim(now);
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    /// 暂停时不再追加采样点，但当前实时值仍会刷新。
    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn groups(&self) -> &[CompareGroup] {
        &self.groups
    }

    pub fn all_keys(&self) -> Vec<String> {
        self.groups
            .iter()
            .flat_map(|g| g.members.iter().map(|m| m.key.clone()))
            .collect()
    }

    /// 同步分组配置；保留仍存在成员的历史，若组结构发生变化则按现有成员重新对齐。
    pub fn set_groups(&mut self, groups: Vec<CompareGroup>) {
        if self.groups == groups {
            return;
        }
        let valid_keys: HashSet<String> = groups
            .iter()
            .flat_map(|g| g.members.iter().map(|m| m.key.clone()))
            .collect();
        self.members.retain(|k, _| valid_keys.contains(k));
        for g in &groups {
            for m in &g.members {
                self.members
                    .entry(m.key.clone())
                    .or_insert_with(MemberState::new);
            }
        }
        // 分组结构变动时，清掉旧的组合对齐历史，避免旧分组口径混进新分组曲线
        let group_ids: HashSet<String> = groups.iter().map(|g| g.id.clone()).collect();
        self.group_runtime.retain(|id, _| group_ids.contains(id));
        for g in &groups {
            let rt = self.group_runtime.entry(g.id.clone()).or_default();
            rt.points.clear();
            rt.frozen_at_ms = None;
            rt.deduplicated.clear();
        }
        for m in self.members.values_mut() {
            m.ever_covered_by_in_group = None;
            m.dedup_by = None;
        }
        self.ticks.clear();
        self.groups = groups;
    }

    /// 重置起点：清空历史曲线与均/峰，保留分组与成员。
    pub fn reset(&mut self) {
        for m in self.members.values_mut() {
            m.points.clear();
            m.frozen_at_ms = None;
        }
        for rt in self.group_runtime.values_mut() {
            rt.points.clear();
            rt.frozen_at_ms = None;
        }
        self.ticks.clear();
    }

    /// 推入同一时刻的一批原始采样，执行同组父子去重并推进时间对齐序列。
    pub fn push(&mut self, now_ms: u64, samples: &[CompareSample]) {
        self.last_now_ms = self.last_now_ms.max(now_ms);
        let sample_map: HashMap<&str, &CompareSample> =
            samples.iter().map(|s| (s.key.as_str(), s)).collect();

        // 1. 更新每个成员的存活状态与独立历史
        for group in &self.groups {
            for target in &group.members {
                let state = self
                    .members
                    .entry(target.key.clone())
                    .or_insert_with(MemberState::new);
                state.dedup_by = None;
                if let Some(s) = sample_map.get(target.key.as_str()) {
                    if s.alive {
                        state.alive = true;
                        state.has_current = true;
                        state.frozen_at_ms = None;
                        state.last_pids = if s.pids.is_empty() && !target.is_group && target.pid > 0
                        {
                            vec![target.pid]
                        } else {
                            s.pids.clone()
                        };
                        state.last_known_net_total = state.last_known_net_total.max(s.net_total);
                        state.last_live = MetricValues {
                            cpu_pct: f64::from(s.cpu_pct),
                            private_working_set: s.private_working_set,
                            commit: s.commit,
                            net_bps: s.net_bps,
                            net_total: s.net_total,
                            disk_bps: s.disk_bps,
                        };
                        if !self.paused {
                            state.points.push_back(AlignedPoint {
                                at_ms: now_ms,
                                cpu_pct: f64::from(s.cpu_pct),
                                private_working_set: s.private_working_set,
                                commit: s.commit,
                                net_bps: s.net_bps,
                            });
                        }
                    } else {
                        state.alive = false;
                        if state.frozen_at_ms.is_none() {
                            state.frozen_at_ms = Some(now_ms);
                        }
                    }
                } else {
                    state.alive = false;
                    if state.frozen_at_ms.is_none() {
                        state.frozen_at_ms = Some(now_ms);
                    }
                }
            }
        }

        // 2. 按组聚合 + 同组父子重叠去重（C20、C22）
        let mut tick_groups: BTreeMap<String, GroupTickContribution> = BTreeMap::new();
        for group in &self.groups {
            let mut ordered: Vec<&CompareTarget> = group.members.iter().collect();
            // 整应用优先于单进程，确保父应用覆盖子进程
            ordered.sort_by_key(|t| if t.is_group { 0u8 } else { 1u8 });

            let mut counted_pids: HashMap<u32, String> = HashMap::new();
            let mut dedup_records: Vec<DedupRecord> = Vec::new();
            let mut agg = MetricValues::default();
            let mut alive_count = 0usize;
            let mut any_has_current = false;

            for target in ordered {
                let sample_opt = sample_map.get(target.key.as_str()).copied();
                let (is_alive, has_cur, last_net_total, ever_covered, pids) = {
                    let st = &self.members[&target.key];
                    (
                        st.alive,
                        st.has_current,
                        st.last_known_net_total,
                        st.ever_covered_by_in_group.clone(),
                        st.last_pids.clone(),
                    )
                };
                if has_cur {
                    any_has_current = true;
                }

                if is_alive {
                    alive_count += 1;
                    let Some(s) = sample_opt else {
                        continue;
                    };
                    if !pids.is_empty() {
                        let mut overlapped: Vec<u32> = Vec::new();
                        let mut covered_by: Option<String> = None;
                        for &pid in &pids {
                            if let Some(owner) = counted_pids.get(&pid) {
                                overlapped.push(pid);
                                if covered_by.is_none() {
                                    covered_by = Some(owner.clone());
                                }
                            }
                        }

                        if overlapped.len() == pids.len() {
                            // 全部 PID 已被同组其他对象覆盖：跳过计费，记录去重
                            let owner = covered_by.unwrap_or_default();
                            if let Some(st) = self.members.get_mut(&target.key) {
                                st.dedup_by = Some(owner.clone());
                                st.ever_covered_by_in_group = Some(owner.clone());
                            }
                            dedup_records.push(DedupRecord {
                                group_id: group.id.clone(),
                                skipped_key: target.key.clone(),
                                covered_by_key: owner,
                                overlapped_pids: overlapped,
                                partial: false,
                            });
                            continue;
                        } else if !overlapped.is_empty() && !s.pid_metrics.is_empty() {
                            // 部分重叠且提供了按 PID 细粒度指标：只累加未覆盖的 PID
                            let owner = covered_by.unwrap_or_default();
                            for pm in &s.pid_metrics {
                                if let std::collections::hash_map::Entry::Vacant(e) = counted_pids.entry(pm.pid) {
                                    e.insert(target.key.clone());
                                    agg.cpu_pct += f64::from(pm.cpu_pct);
                                    agg.private_working_set =
                                        agg.private_working_set.saturating_add(pm.private_working_set);
                                    agg.commit = agg.commit.saturating_add(pm.commit);
                                    agg.net_bps = agg.net_bps.saturating_add(pm.net_bps);
                                    agg.net_total = agg.net_total.saturating_add(pm.net_total);
                                    agg.disk_bps = agg.disk_bps.saturating_add(pm.disk_bps);
                                }
                            }
                            dedup_records.push(DedupRecord {
                                group_id: group.id.clone(),
                                skipped_key: target.key.clone(),
                                covered_by_key: owner,
                                overlapped_pids: overlapped,
                                partial: true,
                            });
                            continue;
                        } else {
                            for &pid in &pids {
                                counted_pids.entry(pid).or_insert_with(|| target.key.clone());
                            }
                        }
                    }

                    agg.cpu_pct += f64::from(s.cpu_pct);
                    agg.private_working_set =
                        agg.private_working_set.saturating_add(s.private_working_set);
                    agg.commit = agg.commit.saturating_add(s.commit);
                    agg.net_bps = agg.net_bps.saturating_add(s.net_bps);
                    agg.net_total = agg.net_total.saturating_add(s.net_total);
                    agg.disk_bps = agg.disk_bps.saturating_add(s.disk_bps);
                } else {
                    // C22: 已退出成员不再计入组实时占用，但退出前的累计网络继续计入组总和
                    // （若它之前已被同组整应用覆盖则不重复累加）
                    if ever_covered.is_none() {
                        agg.net_total = agg.net_total.saturating_add(last_net_total);
                    }
                }
            }

            let rt = self.group_runtime.entry(group.id.clone()).or_default();
            rt.alive_member_count = alive_count;
            rt.has_current = any_has_current;
            rt.deduplicated = dedup_records;

            if alive_count > 0 {
                rt.alive = true;
                rt.frozen_at_ms = None;
                rt.current = agg;
                let pt = AlignedPoint {
                    at_ms: now_ms,
                    cpu_pct: agg.cpu_pct,
                    private_working_set: agg.private_working_set,
                    commit: agg.commit,
                    net_bps: agg.net_bps,
                };
                if !self.paused {
                    rt.points.push_back(pt);
                }
                tick_groups.insert(
                    group.id.clone(),
                    GroupTickContribution {
                        alive: true,
                        point: pt,
                    },
                );
            } else {
                // 全员退出：冻结本组曲线与峰值（C12），实时占用归零但保留累计网络（C22）
                rt.alive = false;
                if rt.frozen_at_ms.is_none() {
                    rt.frozen_at_ms = Some(now_ms);
                }
                rt.current = MetricValues {
                    cpu_pct: 0.0,
                    private_working_set: 0,
                    commit: 0,
                    net_bps: 0,
                    net_total: agg.net_total,
                    disk_bps: 0,
                };
                tick_groups.insert(
                    group.id.clone(),
                    GroupTickContribution {
                        alive: false,
                        point: AlignedPoint {
                            at_ms: now_ms,
                            cpu_pct: 0.0,
                            private_working_set: 0,
                            commit: 0,
                            net_bps: 0,
                        },
                    },
                );
            }
        }

        if !self.paused && !tick_groups.is_empty() {
            // 至少有一个组存活时才向全局对齐时间轴追加点；全员都退出时冻结全局总和/差值曲线
            if tick_groups.values().any(|g| g.alive) {
                self.ticks.push_back(AlignedTick {
                    at_ms: now_ms,
                    groups: tick_groups,
                });
            }
        }

        self.trim(now_ms);
    }

    fn max_points(&self) -> usize {
        ((self.window_secs * 1000) / self.sample_interval_ms.max(1)).max(2) as usize
    }

    fn trim(&mut self, now_ms: u64) {
        let keep_from = now_ms.saturating_sub(self.window_secs * 1000);
        let max_points = self.max_points();
        for m in self.members.values_mut() {
            if m.frozen_at_ms.is_none() {
                while m.points.front().is_some_and(|p| p.at_ms < keep_from) {
                    m.points.pop_front();
                }
            }
            while m.points.len() > max_points {
                m.points.pop_front();
            }
        }
        for rt in self.group_runtime.values_mut() {
            if rt.frozen_at_ms.is_none() {
                while rt.points.front().is_some_and(|p| p.at_ms < keep_from) {
                    rt.points.pop_front();
                }
            }
            while rt.points.len() > max_points {
                rt.points.pop_front();
            }
        }
        let any_alive = self.group_runtime.values().any(|rt| rt.alive);
        if any_alive {
            while self.ticks.front().is_some_and(|t| t.at_ms < keep_from) {
                self.ticks.pop_front();
            }
        }
        while self.ticks.len() > max_points {
            self.ticks.pop_front();
        }
    }

    /// 构造与时间对齐的完整对比快照（UI 渲染与 CLI JSON 输出共用同一结果）。
    pub fn snapshot(
        &self,
        source: &str,
        view_mode: CompareViewMode,
        include_series: bool,
        window_pid: Option<u32>,
    ) -> CompareSessionSnapshot {
        let mut group_snaps = Vec::with_capacity(self.groups.len());
        for g in &self.groups {
            let rt = self.group_runtime.get(&g.id);
            let mut member_snaps = Vec::with_capacity(g.members.len());
            for t in &g.members {
                let st = self.members.get(&t.key);
                let alive = st.map(|s| s.alive).unwrap_or(true);
                let has_current = st.map(|s| s.has_current).unwrap_or(false);
                let current = st
                    .map(|s| {
                        if s.alive {
                            s.last_live
                        } else {
                            MetricValues {
                                net_total: s.last_known_net_total,
                                ..MetricValues::default()
                            }
                        }
                    })
                    .unwrap_or_default();
                member_snaps.push(MemberSnapshot {
                    key: t.key.clone(),
                    pid: t.pid,
                    is_group: t.is_group,
                    name: t.name.clone(),
                    app_name: t.app_name.clone(),
                    label: t.label.clone(),
                    alive,
                    has_current,
                    deduplicated_by: st.and_then(|s| s.dedup_by.clone()),
                    live_pids: if alive {
                        st.map(|s| s.last_pids.clone()).unwrap_or_default()
                    } else {
                        Vec::new()
                    },
                    current,
                    window_stats: st.map(|s| s.window_stats()).unwrap_or_default(),
                });
            }

            let pts: Vec<AlignedPoint> = rt
                .map(|r| r.points.iter().copied().collect())
                .unwrap_or_default();
            let window_stats = compute_window_stats(pts.iter().copied());
            group_snaps.push(GroupSnapshot {
                id: g.id.clone(),
                name: g.display_title(),
                subtitle: g.summary_subtitle(),
                alive: rt.map(|r| r.alive).unwrap_or(true),
                has_current: rt.map(|r| r.has_current).unwrap_or(false),
                alive_member_count: rt.map(|r| r.alive_member_count).unwrap_or(0),
                total_member_count: g.members.len(),
                frozen_at_ms: rt.and_then(|r| r.frozen_at_ms),
                members: member_snaps,
                deduplicated: rt.map(|r| r.deduplicated.clone()).unwrap_or_default(),
                current: rt.map(|r| r.current).unwrap_or_default(),
                window_stats,
                series: if include_series { pts } else { Vec::new() },
            });
        }

        // 全组总和（2 组及以上时生成；对齐同一采样时刻计算均/峰，C21）
        let total = if self.groups.len() >= 2 {
            let total_series: Vec<AlignedPoint> = self
                .ticks
                .iter()
                .map(|tick| {
                    let mut p = AlignedPoint {
                        at_ms: tick.at_ms,
                        ..AlignedPoint::default()
                    };
                    for g in &self.groups {
                        if let Some(contrib) = tick.groups.get(&g.id) {
                            p.cpu_pct += contrib.point.cpu_pct;
                            p.private_working_set = p
                                .private_working_set
                                .saturating_add(contrib.point.private_working_set);
                            p.commit = p.commit.saturating_add(contrib.point.commit);
                            p.net_bps = p.net_bps.saturating_add(contrib.point.net_bps);
                        }
                    }
                    p
                })
                .collect();
            let has_current = group_snaps.iter().all(|g| g.has_current);
            let mut cur = MetricValues::default();
            if has_current {
                for g in &group_snaps {
                    cur.cpu_pct += g.current.cpu_pct;
                    cur.private_working_set = cur
                        .private_working_set
                        .saturating_add(g.current.private_working_set);
                    cur.commit = cur.commit.saturating_add(g.current.commit);
                    cur.net_bps = cur.net_bps.saturating_add(g.current.net_bps);
                    cur.net_total = cur.net_total.saturating_add(g.current.net_total);
                    cur.disk_bps = cur.disk_bps.saturating_add(g.current.disk_bps);
                }
            }
            let label = if self.groups.len() == 2 {
                format!("总和 {}+{}", self.groups[0].id, self.groups[1].id)
            } else {
                format!("总和 ({} 组)", self.groups.len())
            };
            let window_stats = compute_window_stats(total_series.iter().copied());
            Some(TotalSnapshot {
                label,
                has_current,
                current: cur,
                window_stats,
                series: if include_series {
                    total_series
                } else {
                    Vec::new()
                },
            })
        } else {
            None
        };

        // 差值（2 组及以上时计算第 1 组 − 第 2 组，对齐同一采样时刻计算均/峰，C21）
        let diff = if self.groups.len() >= 2 {
            let left_id = &self.groups[0].id;
            let right_id = &self.groups[1].id;
            let diff_series: Vec<SignedAlignedPoint> = self
                .ticks
                .iter()
                .map(|tick| {
                    let l = tick
                        .groups
                        .get(left_id)
                        .map(|c| c.point)
                        .unwrap_or_default();
                    let r = tick
                        .groups
                        .get(right_id)
                        .map(|c| c.point)
                        .unwrap_or_default();
                    SignedAlignedPoint {
                        at_ms: tick.at_ms,
                        cpu_pct: l.cpu_pct - r.cpu_pct,
                        private_working_set: l.private_working_set as i64
                            - r.private_working_set as i64,
                        commit: l.commit as i64 - r.commit as i64,
                        net_bps: l.net_bps as i64 - r.net_bps as i64,
                    }
                })
                .collect();
            let has_current = group_snaps[0].has_current && group_snaps[1].has_current;
            let current = if has_current {
                let l = group_snaps[0].current;
                let r = group_snaps[1].current;
                SignedMetricValues {
                    cpu_pct: l.cpu_pct - r.cpu_pct,
                    private_working_set: l.private_working_set as i64
                        - r.private_working_set as i64,
                    commit: l.commit as i64 - r.commit as i64,
                    net_bps: l.net_bps as i64 - r.net_bps as i64,
                    net_total: l.net_total as i64 - r.net_total as i64,
                    disk_bps: l.disk_bps as i64 - r.disk_bps as i64,
                }
            } else {
                SignedMetricValues::default()
            };
            let window_stats = compute_signed_window_stats(diff_series.iter().copied());
            Some(DiffSnapshot {
                left_group_id: left_id.clone(),
                right_group_id: right_id.clone(),
                label: format!("差值 {left_id}−{right_id}"),
                has_current,
                current,
                window_stats,
                series: if include_series {
                    diff_series
                } else {
                    Vec::new()
                },
            })
        } else {
            None
        };

        let now_utc = chrono::Utc::now();
        CompareSessionSnapshot {
            schema_version: COMPARE_SCHEMA_VERSION,
            source: source.to_string(),
            captured_at: now_utc.to_rfc3339(),
            updated_at_unix_ms: now_utc.timestamp_millis().max(0) as u64,
            window_pid,
            window_secs: self.window_secs,
            sample_interval_ms: self.sample_interval_ms,
            sample_count: self.ticks.len(),
            paused: self.paused,
            view_mode,
            groups: group_snaps,
            total,
            diff,
        }
    }

    /// 供图表渲染使用：返回指定组的相对时间点 `(-age_secs, y)`（退出冻结时时间轴停在退出时刻）。
    pub fn group_chart_points(
        &self,
        group_id: &str,
        now_ms: u64,
        pick: impl Fn(&AlignedPoint) -> f64,
    ) -> Vec<(f64, f64)> {
        let Some(rt) = self.group_runtime.get(group_id) else {
            return Vec::new();
        };
        let anchor = rt.frozen_at_ms.unwrap_or(now_ms);
        rt.points
            .iter()
            .map(|p| {
                let age = anchor.saturating_sub(p.at_ms) as f64 / 1000.0;
                (-age, pick(p))
            })
            .collect()
    }

    /// 供图表渲染使用：返回全组对齐总和的相对时间点 `(-age_secs, Σ y)`。
    pub fn total_chart_points(
        &self,
        now_ms: u64,
        pick: impl Fn(&AlignedPoint) -> f64,
    ) -> Vec<(f64, f64)> {
        if self.ticks.is_empty() {
            return Vec::new();
        }
        let any_alive = self.group_runtime.values().any(|rt| rt.alive);
        let anchor = if any_alive {
            now_ms
        } else {
            self.ticks.back().map(|t| t.at_ms).unwrap_or(now_ms)
        };
        self.ticks
            .iter()
            .map(|tick| {
                let mut sum_pt = AlignedPoint {
                    at_ms: tick.at_ms,
                    ..AlignedPoint::default()
                };
                for g in &self.groups {
                    if let Some(c) = tick.groups.get(&g.id) {
                        sum_pt.cpu_pct += c.point.cpu_pct;
                        sum_pt.private_working_set = sum_pt
                            .private_working_set
                            .saturating_add(c.point.private_working_set);
                        sum_pt.commit = sum_pt.commit.saturating_add(c.point.commit);
                        sum_pt.net_bps = sum_pt.net_bps.saturating_add(c.point.net_bps);
                    }
                }
                let age = anchor.saturating_sub(tick.at_ms) as f64 / 1000.0;
                (-age, pick(&sum_pt))
            })
            .collect()
    }
}

fn compute_window_stats(iter: impl Iterator<Item = AlignedPoint>) -> WindowStats {
    let mut n = 0usize;
    let mut cpu_sum = 0.0;
    let mut pws_sum = 0.0;
    let mut mem_sum = 0.0;
    let mut net_sum = 0.0;
    let mut cpu_peak = 0.0f64;
    let mut pws_peak = 0.0f64;
    let mut mem_peak = 0.0f64;
    let mut net_peak = 0.0f64;
    for p in iter {
        n += 1;
        let cpu = p.cpu_pct;
        let pws = p.private_working_set as f64;
        let mem = p.commit as f64;
        let net = p.net_bps as f64;
        cpu_sum += cpu;
        pws_sum += pws;
        mem_sum += mem;
        net_sum += net;
        cpu_peak = cpu_peak.max(cpu);
        pws_peak = pws_peak.max(pws);
        mem_peak = mem_peak.max(mem);
        net_peak = net_peak.max(net);
    }
    if n == 0 {
        return WindowStats::default();
    }
    let denom = n as f64;
    WindowStats {
        sample_count: n,
        cpu_avg: cpu_sum / denom,
        cpu_peak,
        private_working_set_avg: pws_sum / denom,
        private_working_set_peak: pws_peak,
        memory_avg: mem_sum / denom,
        memory_peak: mem_peak,
        net_avg: net_sum / denom,
        net_peak,
    }
}

fn compute_signed_window_stats(iter: impl Iterator<Item = SignedAlignedPoint>) -> SignedWindowStats {
    let mut n = 0usize;
    let mut cpu_sum = 0.0;
    let mut pws_sum = 0.0;
    let mut mem_sum = 0.0;
    let mut net_sum = 0.0;
    let mut cpu_peak = 0.0f64;
    let mut pws_peak = 0.0f64;
    let mut mem_peak = 0.0f64;
    let mut net_peak = 0.0f64;
    for p in iter {
        n += 1;
        let cpu = p.cpu_pct;
        let pws = p.private_working_set as f64;
        let mem = p.commit as f64;
        let net = p.net_bps as f64;
        cpu_sum += cpu;
        pws_sum += pws;
        mem_sum += mem;
        net_sum += net;
        if cpu.abs() > cpu_peak.abs() {
            cpu_peak = cpu;
        }
        if pws.abs() > pws_peak.abs() {
            pws_peak = pws;
        }
        if mem.abs() > mem_peak.abs() {
            mem_peak = mem;
        }
        if net.abs() > net_peak.abs() {
            net_peak = net;
        }
    }
    if n == 0 {
        return SignedWindowStats::default();
    }
    let denom = n as f64;
    SignedWindowStats {
        sample_count: n,
        cpu_avg: cpu_sum / denom,
        cpu_peak,
        private_working_set_avg: pws_sum / denom,
        private_working_set_peak: pws_peak,
        memory_avg: mem_sum / denom,
        memory_peak: mem_peak,
        net_avg: net_sum / denom,
        net_peak,
    }
}

/// 差值文案：按单位给出绝对差（`%`、`bytes`、`bps`）或倍数（其余）。
pub fn diff_text(a: f64, b: f64, unit: &str) -> String {
    signed_diff_text(a - b, unit)
}

/// 已知带符号差值 `d` 时直接格式化文案。
pub fn signed_diff_text(d: f64, unit: &str) -> String {
    match unit {
        "%" | "pct" => {
            if d.abs() < 0.05 {
                "持平".to_string()
            } else {
                format!("{d:+.1}%")
            }
        }
        "bytes" | "B" | "MB" => {
            if d.abs() < 1.0 {
                "持平".to_string()
            } else {
                format!(
                    "{}{}",
                    if d > 0.0 { "+" } else { "-" },
                    fmt_amount(d.abs(), false)
                )
            }
        }
        "bps" | "B/s" => {
            if d.abs() < 1.0 {
                "持平".to_string()
            } else {
                format!(
                    "{}{}",
                    if d > 0.0 { "+" } else { "-" },
                    fmt_amount(d.abs(), true)
                )
            }
        }
        _ => "—".to_string(),
    }
}

/// 倍数文案：a 相对 b 是高还是低多少倍。
pub fn ratio_text(a: f64, b: f64) -> String {
    if b.abs() < f64::EPSILON {
        return if a.abs() < f64::EPSILON {
            "持平".to_string()
        } else {
            "仅前者".to_string()
        };
    }
    let r = a / b;
    if (r - 1.0).abs() < 0.05 {
        "持平".to_string()
    } else if r > 1.0 {
        format!("高 {r:.1} 倍")
    } else {
        format!("低 {:.1} 倍", 1.0 / r)
    }
}

/// 差值是否值得高亮。
pub fn diff_hot(a: f64, b: f64, unit: &str) -> bool {
    signed_diff_hot(a - b, unit)
}

pub fn signed_diff_hot(d: f64, unit: &str) -> bool {
    let abs = d.abs();
    match unit {
        "%" | "pct" => abs >= 2.0,
        "bytes" | "B" | "MB" => abs >= 10.0 * 1024.0 * 1024.0,
        "bps" | "B/s" => abs >= 100.0 * 1024.0,
        _ => false,
    }
}

pub fn fmt_amount(v: f64, per_sec: bool) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let body = if v >= GB {
        format!("{:.2} GB", v / GB)
    } else if v >= MB {
        if v >= 10.0 * MB {
            format!("{:.0} MB", v / MB)
        } else {
            format!("{:.1} MB", v / MB)
        }
    } else if v >= KB {
        format!("{:.0} KB", v / KB)
    } else {
        format!("{:.0} B", v)
    };
    if per_sec {
        format!("{body}/s")
    } else {
        body
    }
}

/// C23: 当前运行的对比浮窗快照文件路径（放在系统临时目录，跨工作目录共享）。
pub fn window_snapshot_path() -> PathBuf {
    std::env::temp_dir().join("find-stutter-compare-window.json")
}

/// 原子写入对比浮窗快照。
pub fn save_window_snapshot(snapshot: &CompareSessionSnapshot) -> std::io::Result<()> {
    save_window_snapshot_to(&window_snapshot_path(), snapshot)
}

pub fn save_window_snapshot_to(
    path: &Path,
    snapshot: &CompareSessionSnapshot,
) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_vec(snapshot)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(&tmp, json)?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        // Windows 上目标文件被读时 rename 偶发失败，回退直接覆盖
        let _ = std::fs::copy(&tmp, path).map_err(|_| e)?;
        let _ = std::fs::remove_file(&tmp);
    }
    Ok(())
}

/// 读取对比浮窗快照。
pub fn load_window_snapshot() -> anyhow::Result<CompareSessionSnapshot> {
    load_window_snapshot_from(&window_snapshot_path())
}

pub fn load_window_snapshot_from(path: &Path) -> anyhow::Result<CompareSessionSnapshot> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("未找到运行中的对比浮窗快照（{}）：{e}", path.display()))?;
    let snap: CompareSessionSnapshot = serde_json::from_str(&raw)
        .map_err(|e| anyhow::anyhow!("对比浮窗快照解析失败：{e}"))?;
    Ok(snap)
}

/// 关闭浮窗时清理快照文件。
pub fn remove_window_snapshot() {
    let _ = std::fs::remove_file(window_snapshot_path());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target_app(key: &str, name: &str) -> CompareTarget {
        CompareTarget {
            key: key.to_string(),
            pid: 100,
            is_group: true,
            name: name.to_string(),
            app_name: name.to_string(),
            label: name.to_string(),
        }
    }

    fn target_proc(pid: u32, name: &str, app: &str) -> CompareTarget {
        CompareTarget {
            key: format!("p:{pid}"),
            pid,
            is_group: false,
            name: name.to_string(),
            app_name: app.to_string(),
            label: format!("{name}（{app} · PID {pid}）"),
        }
    }

    #[expect(clippy::too_many_arguments)]
    fn sample_with_pids(
        key: &str,
        alive: bool,
        cpu: f32,
        pws: u64,
        commit: u64,
        net_bps: u64,
        net_total: u64,
        pids: Vec<u32>,
    ) -> CompareSample {
        CompareSample {
            key: key.to_string(),
            alive,
            cpu_pct: cpu,
            private_working_set: pws,
            commit,
            net_bps,
            net_total,
            disk_bps: 0,
            pids,
            pid_metrics: Vec::new(),
        }
    }

    // C21: 错峰峰值必须按对齐时间点计算，peak(A+B) <= peak(A) + peak(B)
    #[test]
    fn c21_staggered_peaks_are_time_aligned_for_total_and_diff() {
        let mut engine = CompareEngine::with_window(60);
        engine.set_groups(vec![
            CompareGroup::new("A", vec![target_app("g:a", "AppA")]),
            CompareGroup::new("B", vec![target_app("g:b", "AppB")]),
        ]);
        // t=0: A=60, B=10 -> A+B=70, A-B=+50
        engine.push(
            0,
            &[
                sample_with_pids("g:a", true, 60.0, 100, 200, 1000, 1000, vec![1]),
                sample_with_pids("g:b", true, 10.0, 50, 100, 200, 200, vec![2]),
            ],
        );
        // t=1000: A=10, B=50 -> A+B=60, A-B=-40
        engine.push(
            1_000,
            &[
                sample_with_pids("g:a", true, 10.0, 100, 200, 100, 1100, vec![1]),
                sample_with_pids("g:b", true, 50.0, 250, 400, 900, 1100, vec![2]),
            ],
        );

        let snap = engine.snapshot("headless", CompareViewMode::Total, true, None);
        let ga = &snap.groups[0];
        let gb = &snap.groups[1];
        let total = snap.total.as_ref().unwrap();
        let diff = snap.diff.as_ref().unwrap();

        assert!((ga.window_stats.cpu_peak - 60.0).abs() < 1e-6);
        assert!((gb.window_stats.cpu_peak - 50.0).abs() < 1e-6);
        // 错峰总和峰值为 70，严格小于 60 + 50 = 110
        assert!((total.window_stats.cpu_peak - 70.0).abs() < 1e-6);
        assert!(total.window_stats.cpu_peak <= ga.window_stats.cpu_peak + gb.window_stats.cpu_peak);
        assert!((total.window_stats.cpu_avg - 65.0).abs() < 1e-6);

        // 差值均值 = (+50 + -40)/2 = +5.0；最大绝对差带符号为 +50.0
        assert!((diff.window_stats.cpu_avg - 5.0).abs() < 1e-6);
        assert!((diff.window_stats.cpu_peak - 50.0).abs() < 1e-6);
    }

    // C20: 同组内整应用 + 子进程重叠必须自动去重，不重复计费
    #[test]
    fn c20_same_group_parent_child_deduplication() {
        let mut engine = CompareEngine::with_window(60);
        engine.set_groups(vec![
            CompareGroup::new(
                "A",
                vec![
                    target_proc(101, "chrome.exe", "Chrome"),
                    target_app("g:chrome", "Chrome"),
                ],
            ),
            CompareGroup::new("B", vec![target_app("g:code", "VS Code")]),
        ]);
        engine.push(
            0,
            &[
                sample_with_pids("g:chrome", true, 30.0, 300, 400, 500, 5000, vec![100, 101]),
                sample_with_pids("p:101", true, 12.0, 120, 150, 200, 2000, vec![101]),
                sample_with_pids("g:code", true, 15.0, 200, 250, 100, 1000, vec![200]),
            ],
        );

        let snap = engine.snapshot("headless", CompareViewMode::Diff, false, None);
        let ga = &snap.groups[0];
        // A 组不能把 p:101 重复算一遍，应等于 g:chrome 的 30% / 300 / 400 / 5000
        assert!((ga.current.cpu_pct - 30.0).abs() < 1e-6);
        assert_eq!(ga.current.private_working_set, 300);
        assert_eq!(ga.current.commit, 400);
        assert_eq!(ga.current.net_total, 5000);
        assert_eq!(ga.deduplicated.len(), 1);
        assert_eq!(ga.deduplicated[0].skipped_key, "p:101");
        assert_eq!(ga.deduplicated[0].covered_by_key, "g:chrome");
        assert_eq!(ga.deduplicated[0].overlapped_pids, vec![101]);
    }

    // C22: 成员中途退出后不再计入组实时占用，但退出前累计网络继续计入组总和并保留退出前峰值
    #[test]
    fn c22_exited_member_zeros_live_keeps_net_total_and_history() {
        let mut engine = CompareEngine::with_window(60);
        engine.set_groups(vec![
            CompareGroup::new(
                "A",
                vec![
                    target_proc(10, "worker1", "App"),
                    target_proc(11, "worker2", "App"),
                ],
            ),
            CompareGroup::new("B", vec![target_proc(20, "other", "Other")]),
        ]);
        engine.push(
            0,
            &[
                sample_with_pids("p:10", true, 40.0, 100, 200, 500, 4000, vec![10]),
                sample_with_pids("p:11", true, 20.0, 50, 80, 100, 1000, vec![11]),
                sample_with_pids("p:20", true, 10.0, 40, 60, 50, 500, vec![20]),
            ],
        );
        // t=1000: worker1 退出
        engine.push(
            1_000,
            &[
                sample_with_pids("p:10", false, 0.0, 0, 0, 0, 0, vec![]),
                sample_with_pids("p:11", true, 25.0, 60, 90, 120, 1500, vec![11]),
                sample_with_pids("p:20", true, 10.0, 40, 60, 50, 600, vec![20]),
            ],
        );

        let snap = engine.snapshot("headless", CompareViewMode::Total, true, None);
        let ga = &snap.groups[0];
        assert!(ga.alive);
        assert_eq!(ga.alive_member_count, 1);
        // 实时占用只剩 worker2
        assert!((ga.current.cpu_pct - 25.0).abs() < 1e-6);
        assert_eq!(ga.current.private_working_set, 60);
        // 累计网络保留 worker1 退出前的 4000 + worker2 当前的 1500 = 5500
        assert_eq!(ga.current.net_total, 5500);
        // A 组峰值仍保留 t=0 时的 40+20 = 60%
        assert!((ga.window_stats.cpu_peak - 60.0).abs() < 1e-6);
        // worker1 自身峰值保留 40%
        let m1 = ga.members.iter().find(|m| m.key == "p:10").unwrap();
        assert!(!m1.alive);
        assert!((m1.window_stats.cpu_peak - 40.0).abs() < 1e-6);
    }

    // C20 & C21: 支持 3+ 组（A、B、C），无 4 项上限，总和汇总全部组
    #[test]
    fn c20_c21_multi_group_selection_and_total() {
        let mut sel = CompareSelection::new();
        for i in 1..=6u32 {
            assert!(sel.toggle(target_proc(i, &format!("p{i}"), "App")));
        }
        assert_eq!(sel.len(), 6);
        // 挪到新组 C
        let gid = sel.move_to_new_group("p:5").unwrap();
        assert_eq!(gid, "C");
        assert!(sel.set_member_group("p:6", "C"));
        assert_eq!(sel.group_count(), 3);

        let mut engine = CompareEngine::with_window(60);
        engine.set_groups(sel.groups().to_vec());
        engine.push(
            0,
            &[
                sample_with_pids("p:1", true, 10.0, 10, 10, 10, 10, vec![1]),
                sample_with_pids("p:2", true, 20.0, 20, 20, 20, 20, vec![2]),
                sample_with_pids("p:3", true, 5.0, 5, 5, 5, 5, vec![3]),
                sample_with_pids("p:4", true, 5.0, 5, 5, 5, 5, vec![4]),
                sample_with_pids("p:5", true, 15.0, 15, 15, 15, 15, vec![5]),
                sample_with_pids("p:6", true, 5.0, 5, 5, 5, 5, vec![6]),
            ],
        );
        let snap = engine.snapshot("headless", CompareViewMode::Total, false, None);
        assert_eq!(snap.groups.len(), 3);
        let total = snap.total.as_ref().unwrap();
        assert!((total.current.cpu_pct - 60.0).abs() < 1e-6);
        assert_eq!(total.current.commit, 60);
    }
}
