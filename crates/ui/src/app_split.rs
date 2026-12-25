//! 独立应用边界判定（启动器拉起的独立应用自动拆分）。
//!
//! 判定链按优先级：C10 手动规则 → 自学习铁证（父退出子仍活）→ 作业对象「父亡子灭」强绑定
//! → 寄生/内嵌组件 → 独立应用身份自动识别（软件身份 + 程序形态 + 启动者角色）。
//! 任何一步检测失败都往「不拆」方向退（C9：宁可少拆不可误拆）。

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use crate::process_list::ProcessRow;

/// 被拆出的独立应用的启动来源。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginInfo {
    pub launcher_pid: u32,
    pub launcher_name: String,
}

/// 用户对某条「启动者 → 被启动者」关系的手动纠偏。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelationMode {
    KeepMerged,
    Independent,
}

impl RelationMode {
    fn as_str(self) -> &'static str {
        match self {
            RelationMode::KeepMerged => "keep",
            RelationMode::Independent => "split",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "keep" => Some(RelationMode::KeepMerged),
            "split" => Some(RelationMode::Independent),
            _ => None,
        }
    }
}

const STATE_FILE: &str = "process_split_state.json";

/// 手动规则 + 自学习记忆，持久化到磁盘（C10）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SplitSettings {
    pub launcher_exes: BTreeSet<String>,
    pub relations: BTreeMap<String, RelationMode>,
    pub survived: BTreeSet<String>,
    pub launcher_roles: BTreeSet<String>,
}

/// 一次分组判定的结果。
#[derive(Debug, Clone, Default)]
pub struct SplitOutcome {
    /// 每个进程归属的顶级组根 PID。
    pub owner_of: HashMap<u32, u32>,
    /// 被拆出的独立应用根 PID → 启动来源。
    pub origins: HashMap<u32, OriginInfo>,
    /// 手动规则或同 EXE 父子被拆出的根；后续合并不得再吞并它们（C8/C10）。
    pub independent_roots: HashSet<u32>,
}

/// 落盘用的镜像结构：字符串化便于向后兼容。
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
struct PersistedSettings {
    launcher_exes: BTreeSet<String>,
    relations: BTreeMap<String, String>,
    survived: BTreeSet<String>,
    launcher_roles: BTreeSet<String>,
}

fn relation_key(parent_exe: &str, child_exe: &str) -> String {
    format!("{}>{}", parent_exe.to_ascii_lowercase(), child_exe.to_ascii_lowercase())
}

fn state_file_path() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(STATE_FILE)
}

impl SplitSettings {
    pub fn load() -> Self {
        let raw = std::fs::read_to_string(state_file_path()).ok();
        Self::from_json(raw.as_deref())
    }

    /// 从 JSON 文本解析；读不到或格式坏掉都退回默认。
    pub fn from_json(raw: Option<&str>) -> Self {
        let Some(raw) = raw else {
            return Self::default();
        };
        let Ok(p) = serde_json::from_str::<PersistedSettings>(raw) else {
            log::warn!("{STATE_FILE} 解析失败，分组记忆退回默认");
            return Self::default();
        };
        let mut out = Self {
            launcher_exes: p.launcher_exes.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
            relations: BTreeMap::new(),
            survived: p.survived.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
            launcher_roles: p.launcher_roles.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
        };
        for (k, v) in p.relations {
            if let Some(mode) = RelationMode::parse(&v) {
                out.relations.insert(k.to_ascii_lowercase(), mode);
            }
        }
        out
    }

    pub fn to_json(&self) -> String {
        let p = PersistedSettings {
            launcher_exes: self.launcher_exes.clone(),
            relations: self
                .relations
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().to_string()))
                .collect(),
            survived: self.survived.clone(),
            launcher_roles: self.launcher_roles.clone(),
        };
        serde_json::to_string_pretty(&p).unwrap_or_else(|_| "{}".to_string())
    }

    /// 原子写：先写临时文件再 rename，避免半截文件。
    pub fn save(&self) -> bool {
        Self::write_to(&state_file_path(), &self.to_json())
    }

    fn write_to(path: &std::path::Path, json: &str) -> bool {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, json).is_err() {
            log::warn!("分组记忆写入临时文件失败: {}", tmp.display());
            return false;
        }
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            log::warn!("分组记忆落盘失败: {}", path.display());
            return false;
        }
        true
    }

    pub fn set_launcher(&mut self, exe_lower: &str, on: bool) {
        let key = exe_lower.to_ascii_lowercase();
        if on {
            self.launcher_exes.insert(key);
        } else {
            self.launcher_exes.remove(&key);
        }
    }

    pub fn is_launcher(&self, exe_lower: &str) -> bool {
        self.launcher_exes.contains(&exe_lower.to_ascii_lowercase())
    }

    pub fn set_relation(&mut self, parent_exe: &str, child_exe: &str, mode: Option<RelationMode>) {
        let key = relation_key(parent_exe, child_exe);
        match mode {
            Some(m) => {
                self.relations.insert(key, m);
            }
            None => {
                self.relations.remove(&key);
            }
        }
    }

    pub fn relation(&self, parent_exe: &str, child_exe: &str) -> Option<RelationMode> {
        self.relations.get(&relation_key(parent_exe, child_exe)).copied()
    }

    fn survived_key(parent_exe: &str, child_exe: &str) -> String {
        relation_key(parent_exe, child_exe)
    }

    pub fn has_survived(&self, parent_exe: &str, child_exe: &str) -> bool {
        self.survived.contains(&Self::survived_key(parent_exe, child_exe))
    }

    pub fn is_learned_launcher(&self, exe_lower: &str) -> bool {
        self.launcher_roles.contains(&exe_lower.to_ascii_lowercase())
    }

    /// 观察一次进程快照：父进程已消失而它上次拉起的子进程仍在 → 记为「父亡子存」铁证。
    pub fn observe_survival(&mut self, rows: &[ProcessRow]) {
        let mut st = learn_state();
        let changed = observe_survival_into(&mut st, rows);
        let ctx = ProbeContext::from_rows(rows, &HashMap::new());
        let learned = observe_launcher_roles_into(&mut st, rows, &ctx);
        drop(st);
        if changed.survived.is_empty() && learned.is_empty() {
            return;
        }
        for (parent_exe, child_exe) in changed.survived {
            self.survived.insert(Self::survived_key(&parent_exe, &child_exe));
        }
        for exe in learned {
            self.launcher_roles.insert(exe);
        }
        if !self.save() {
            log::warn!("分组记忆已更新但落盘失败");
        }
    }
}

/// 一次观察里学到的内容（纯数据，便于测试注入）。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct LearnedFacts {
    pub survived: Vec<(String, String)>,
    pub launcher_roles: Vec<String>,
}

/// 自学习用的进程内状态。
#[derive(Debug, Default)]
pub struct LearnState {
    /// 上次观察到的 (父 PID → 父 exe)，含父进程创建时间防 PID 复用。
    parent_seen: HashMap<u32, (String, Option<u64>)>,
    /// 上次观察到的 (子 PID → (父 PID, 子 exe))。
    child_seen: HashMap<u32, (u32, String)>,
    /// 已经记过「父消失」事件的 PID，防抖。
    parent_gone_reported: HashSet<u32>,
    /// 某 exe 拉起过的独立应用产品身份集合。
    launched_identities: HashMap<String, BTreeSet<String>>,
}

impl LearnState {
    pub fn new() -> Self {
        Self::default()
    }
}

fn learn_state() -> std::sync::MutexGuard<'static, LearnState> {
    static STATE: OnceLock<Mutex<LearnState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(LearnState::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// 纯逻辑：把一次快照喂进学习状态，返回新学到的铁证。
pub fn observe_survival_into(state: &mut LearnState, rows: &[ProcessRow]) -> LearnedFacts {
    let mut out = LearnedFacts::default();
    let alive: HashMap<u32, &ProcessRow> = rows.iter().map(|r| (r.pid, r)).collect();

    // 上一轮里记录过的父进程，这一轮已经不在 rows 里了
    let gone: Vec<(u32, String, Option<u64>)> = state
        .parent_seen
        .iter()
        .filter(|(pid, _)| !alive.contains_key(pid))
        .map(|(pid, (exe, created))| (*pid, exe.clone(), *created))
        .collect();

    for (parent_pid, parent_exe, parent_created) in gone {
        if !state.parent_gone_reported.insert(parent_pid) {
            continue; // 防抖：同一个父进程消失只记一次
        }
        for (child_pid, (child_parent, child_exe)) in &state.child_seen {
            if *child_parent != parent_pid {
                continue;
            }
            let Some(child_row) = alive.get(child_pid) else {
                continue;
            };
            // PID 复用保护：父进程身份没变才认
            if parent_created.is_some() && child_row.created_at.is_some()
                && child_row.created_at < parent_created
            {
                continue;
            }
            if is_parasitic_component(child_exe) {
                continue;
            }
            if is_system_entry(&parent_exe) {
                continue;
            }
            // 同名父子进程随父进程退出是常规生命周期，不能据此拆成独立应用。
            if child_exe.as_str() == parent_exe.as_str() {
                continue;
            }
            out.survived.push((parent_exe.clone(), child_exe.clone()));
        }
    }

    // 刷新本轮快照
    let mut next_parents: HashMap<u32, (String, Option<u64>)> = HashMap::new();
    let mut next_children: HashMap<u32, (u32, String)> = HashMap::new();
    for r in rows {
        let child_exe = r.name.to_ascii_lowercase();
        next_children.insert(r.pid, (r.parent_pid, child_exe));
        if let Some(p) = alive.get(&r.parent_pid) {
            next_parents.insert(p.pid, (p.name.to_ascii_lowercase(), p.created_at));
        }
    }
    state.parent_seen = next_parents;
    state.child_seen = next_children;
    // PID 复用：消失过的 PID 又活回来了，就允许它下次消失时再记一次
    state.parent_gone_reported.retain(|pid| !alive.contains_key(pid));
    if state.parent_gone_reported.len() > 4096 {
        state.parent_gone_reported.clear();
    }
    out
}

/// 纯逻辑：统计「某 exe 拉起过几个不同产品身份的独立应用」，够 2 个即视为启动器。
pub fn observe_launcher_roles_into(
    state: &mut LearnState,
    rows: &[ProcessRow],
    ctx: &ProbeContext,
) -> Vec<String> {
    let alive: HashMap<u32, &ProcessRow> = rows.iter().map(|r| (r.pid, r)).collect();
    let mut learned = Vec::new();
    for r in rows {
        let Some(parent) = alive.get(&r.parent_pid) else {
            continue;
        };
        let parent_exe = parent.name.to_ascii_lowercase();
        let child_exe = r.name.to_ascii_lowercase();
        if is_parasitic_component(&child_exe) || is_system_entry(&parent_exe) {
            continue;
        }
        if child_exe == parent_exe {
            continue;
        }
        let Some(identity) = product_identity(r, ctx) else {
            continue;
        };
        if product_identity(parent, ctx).as_deref() == Some(identity.as_str()) {
            continue;
        }
        if !looks_independent(r, ctx) {
            continue;
        }
        let set = state.launched_identities.entry(parent_exe.clone()).or_default();
        set.insert(identity);
        if set.len() >= 2 && !learned.contains(&parent_exe) {
            learned.push(parent_exe);
        }
    }
    learned
}

/// 产品身份：安装根目录 + 产品家族（版本信息里的 ProductName / CompanyName）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProductIdentity {
    pub install_root: Option<String>,
    pub product: String,
    pub company: String,
}

impl ProductIdentity {
    fn same_root(&self, other: &Self) -> bool {
        match (&self.install_root, &other.install_root) {
            (Some(a), Some(b)) => path_is_within(a, b) || path_is_within(b, a),
            _ => false,
        }
    }

    fn same_family(&self, other: &Self) -> bool {
        if !self.product.is_empty() && !other.product.is_empty() {
            return self.product == other.product;
        }
        self.product.is_empty()
            && other.product.is_empty()
            && !self.company.is_empty()
            && self.company == other.company
    }
}

/// a 是否等于 b 或落在 b 的子目录里。
fn path_is_within(a: &str, b: &str) -> bool {
    a == b || (a.starts_with(b) && a.as_bytes().get(b.len()) == Some(&b'\\'))
}

/// 两个身份是否属于同一软件：Some(true)=同一软件，Some(false)=不同软件，None=判不出来。
pub fn same_identity(a: Option<&ProductIdentity>, b: Option<&ProductIdentity>) -> Option<bool> {
    let (a, b) = (a?, b?);
    if a.same_root(b) || a.same_family(b) {
        Some(true)
    } else {
        Some(false)
    }
}

/// 归一化产品名/公司名：小写、只留字母数字、去掉公司后缀。
pub fn normalize_label(raw: &str) -> String {
    let mut out: String = raw
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect();
    for suffix in ["corporation", "limited", "gmbh", "llc", "ltd", "inc"] {
        if out.len() > suffix.len() && out.ends_with(suffix) {
            out.truncate(out.len() - suffix.len());
            break;
        }
    }
    out
}

/// 通用目录：本身不代表某个软件，继续往上找。
const GENERIC_DIRS: &[&str] = &[
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "appdata",
    "local",
    "roaming",
    "locallow",
    "packages",
    "microsoft",
    "windows",
    "bin",
    "lib",
    "libs",
    "x86",
    "x64",
    "runtime",
    "runtimes",
    "resources",
    "app",
    "application",
    "applications",
    "programs",
    "common",
    "shared",
    "data",
    "cache",
    "install",
    "installer",
    "setup",
    "updates",
    "update",
    "download",
    "downloads",
    "public",
    "default",
    "all users",
];

/// 运行时/系统目录：路径里出现这些就认不出软件身份。
const RUNTIME_DIRS: &[&str] = &[
    "node_modules",
    "temp",
    "tmp",
    "windows",
    "system32",
    "syswow64",
    "winsxs",
    "windowsapps",
];

/// 安装根目录：exe 所在目录向上找到第一层「不是通用运行时/系统目录」的目录。
pub fn install_root_of(exe_path: &str) -> Option<String> {
    let lower = exe_path.to_ascii_lowercase().replace('/', "\\");
    let mut parts: Vec<&str> = lower.split('\\').collect();
    if parts.len() < 2 {
        return None;
    }
    parts.pop(); // exe 文件名
    let drive = parts.remove(0);
    if parts.iter().any(|p| RUNTIME_DIRS.contains(p)) {
        return None;
    }
    for i in (0..parts.len()).rev() {
        if !GENERIC_DIRS.contains(&parts[i]) {
            return Some(format!("{}\\{}", drive, parts[..=i].join("\\")));
        }
    }
    None
}

/// PE 子系统：GUI 视为独立桌面图形软件，CUI 视为命令行/后台工具。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Subsystem {
    Gui,
    Cui,
    #[default]
    Unknown,
}

/// 进程在判定里用到的身份/形态/作业对象答案；测试可整体注入，不碰本机进程。
pub struct ProbeContext {
    /// key 为 row_key(row)：注入的软件身份。
    pub identities: HashMap<String, ProductIdentity>,
    /// key 为 row_key(row)：注入的 PE 子系统。
    pub subsystems: HashMap<String, Subsystem>,
    /// key 为子进程 PID：注入的「父亡子灭」强绑定结论。
    pub job_bound: HashMap<u32, bool>,
    /// 有可见窗口的 PID。
    pub window_pids: HashSet<u32>,
    /// 是否允许回落到真实系统探测（测试里关掉）。
    pub allow_system: bool,
    job_snapshot: OnceLock<Option<JobSnapshot>>,
}

/// 进程身份/形态缓存的键：优先完整路径，其次 exe 名。
pub fn row_key(row: &ProcessRow) -> String {
    match row.exe_path.as_deref() {
        Some(p) if !p.is_empty() => p.to_ascii_lowercase(),
        _ => row.name.to_ascii_lowercase(),
    }
}

impl ProbeContext {
    /// 全注入上下文：所有系统探测都关掉。
    pub fn injected() -> Self {
        Self {
            identities: HashMap::new(),
            subsystems: HashMap::new(),
            job_bound: HashMap::new(),
            window_pids: HashSet::new(),
            allow_system: false,
            job_snapshot: OnceLock::new(),
        }
    }

    /// 生产上下文：注入表为空，缺失项回落到真实系统探测。
    pub fn from_rows(
        rows: &[ProcessRow],
        windows: &HashMap<u32, Vec<crate::window::AppWindowInfo>>,
    ) -> Self {
        let mut cache = job_cache();
        if cache.len() > rows.len().saturating_mul(2) {
            let live: HashSet<_> = rows.iter().map(|row| (row.pid, row.created_at)).collect();
            cache.retain(|key, _| live.contains(key));
            cache.shrink_to_fit();
        }
        Self {
            identities: HashMap::new(),
            subsystems: HashMap::new(),
            job_bound: HashMap::new(),
            window_pids: windows.keys().copied().collect(),
            allow_system: cfg!(windows),
            job_snapshot: OnceLock::new(),
        }
    }

    pub fn identity_of(&self, row: &ProcessRow) -> Option<ProductIdentity> {
        if let Some(v) = self.identities.get(&row_key(row)) {
            return Some(v.clone());
        }
        if !self.allow_system {
            return None;
        }
        system_identity(row)
    }

    pub fn subsystem_of(&self, row: &ProcessRow) -> Subsystem {
        if let Some(v) = self.subsystems.get(&row_key(row)) {
            return *v;
        }
        if !self.allow_system {
            return Subsystem::Unknown;
        }
        match system_exe_path(row) {
            Some(path) => cached_subsystem(&path.to_ascii_lowercase()),
            None => Subsystem::Unknown,
        }
    }

    pub fn has_window(&self, pid: u32) -> bool {
        self.window_pids.contains(&pid)
    }

    /// 子进程是否被父进程用作业对象「父亡子灭」强绑定；检测失败一律 false（不拆）。
    pub fn is_job_bound(&self, child: &ProcessRow, parent: &ProcessRow) -> bool {
        if let Some(v) = self.job_bound.get(&child.pid) {
            return *v;
        }
        if !self.allow_system {
            return false;
        }
        let key = (child.pid, child.created_at);
        {
            let cache = job_cache();
            if let Some(v) = cache.get(&key) {
                return *v;
            }
        }
        let result = probe_job_binding(&self.job_snapshot, child.pid, parent.pid);
        job_cache().insert(key, result);
        result
    }
}

fn job_cache() -> std::sync::MutexGuard<'static, HashMap<(u32, Option<u64>), bool>> {
    #[expect(clippy::type_complexity)]
    static CACHE: OnceLock<Mutex<HashMap<(u32, Option<u64>), bool>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn system_identity(row: &ProcessRow) -> Option<ProductIdentity> {
    let path = system_exe_path(row)?;
    let lower = path.to_ascii_lowercase();
    let info = cached_version_info(&lower);
    Some(ProductIdentity {
        install_root: install_root_of(&lower),
        product: info.as_ref().map(|i| normalize_label(&i.product)).unwrap_or_default(),
        company: info.as_ref().map(|i| normalize_label(&i.company)).unwrap_or_default(),
    })
}

fn cached_version_info(path: &str) -> Option<VersionInfo> {
    static CACHE: OnceLock<Mutex<HashMap<String, Option<VersionInfo>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = guard.get(path) {
        return v.clone();
    }
    let v = file_version_info(path);
    guard.insert(path.to_string(), v.clone());
    v
}

fn cached_subsystem(path: &str) -> Subsystem {
    static CACHE: OnceLock<Mutex<HashMap<String, Subsystem>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(v) = guard.get(path) {
        return *v;
    }
    let v = pe_subsystem(path).unwrap_or_default();
    guard.insert(path.to_string(), v);
    v
}

/// 版本信息里我们关心的三个字段。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VersionInfo {
    pub product: String,
    pub company: String,
    pub description: String,
}

fn system_exe_path(row: &ProcessRow) -> Option<String> {
    match row.exe_path.as_deref() {
        Some(p) if !p.is_empty() => Some(p.to_string()),
        _ => process_exe_path(row.pid),
    }
}

/// 学习用的产品身份键：安装根目录优先，其次产品名。
fn product_identity(row: &ProcessRow, ctx: &ProbeContext) -> Option<String> {
    let id = ctx.identity_of(row)?;
    id.install_root
        .clone()
        .or_else(|| (!id.product.is_empty()).then(|| id.product.clone()))
}

/// 是否具备独立桌面软件形态（PE 头为准；读不出 PE 头时用可见窗口兜底）。
fn looks_independent(row: &ProcessRow, ctx: &ProbeContext) -> bool {
    match ctx.subsystem_of(row) {
        Subsystem::Gui => true,
        Subsystem::Cui => false,
        Subsystem::Unknown => ctx.has_window(row.pid),
    }
}

/// 父子之间该不该断开。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    Merge,
    Split,
}

/// 五级判定链。
fn link_decision(
    child: &ProcessRow,
    parent: &ProcessRow,
    ctx: &ProbeContext,
    settings: &SplitSettings,
) -> (Link, bool) {
    let parent_exe = parent.name.to_ascii_lowercase();
    let child_exe = child.name.to_ascii_lowercase();

    // (1) 用户手动规则（C10）
    if settings.is_launcher(&parent_exe) {
        return (Link::Split, true);
    }
    match settings.relation(&parent_exe, &child_exe) {
        Some(RelationMode::KeepMerged) => return (Link::Merge, false),
        Some(RelationMode::Independent) => return (Link::Split, true),
        None => {}
    }

    // (2) 自学习铁证：父退出子仍活
    if child_exe != parent_exe && settings.has_survived(&parent_exe, &child_exe) {
        return (Link::Split, false);
    }

    // (4) 寄生/内嵌组件始终跟随宿主
    if is_parasitic_component(&child_exe) {
        return (Link::Merge, false);
    }

    // (5) 启动者角色：系统入口与自学习启动器都不吞并所启动的应用
    let launcher_like = is_system_entry(&parent_exe) || settings.is_learned_launcher(&parent_exe);

    // (5) 软件身份 + 程序形态
    let auto_split = if launcher_like {
        // 自学习启动器拉起同 EXE 子进程时，属于应用自身多进程树（Electron/Chromium 等）；
        // 系统入口下的同名子进程（如命令行嵌套）仍保持独立会话。
        child_exe != parent_exe || is_system_entry(&parent_exe)
    } else if child_exe == parent_exe {
        false
    } else {
        match same_identity(ctx.identity_of(parent).as_ref(), ctx.identity_of(child).as_ref()) {
            Some(false) => looks_independent(child, ctx),
            _ => false,
        }
    };

    if !auto_split {
        return (Link::Merge, false);
    }

    // (3) 系统级「父亡子灭」强绑定：只在将要拆开时检测，命中就不拆（C9）
    if ctx.is_job_bound(child, parent) {
        return (Link::Merge, false);
    }
    (Link::Split, child_exe == parent_exe)
}

/// 现有分组边界（与 process_list 的名单一致，主代理保留作兜底）。
fn is_group_boundary(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "explorer.exe"
            | "services.exe"
            | "svchost.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "smss.exe"
            | "csrss.exe"
            | "sihost.exe"
            | "userinit.exe"
            | "taskhostw.exe"
            | "runtimebroker.exe"
            | "dllhost.exe"
            | "dwm.exe"
            | "applicationframehost.exe"
            | "startmenuexperiencehost.exe"
            | "searchhost.exe"
            | "searchapp.exe"
            | "shellexperiencehost.exe"
            | "powertoys.runner.exe"
            | "powertoys.run.exe"
            | "wt.exe"
            | "windowsterminal.exe"
            | "conhost.exe"
            | "system"
            | "[system process]"
            | "registry"
            | "memory compression"
    )
}

/// 按五级判定规则计算每个进程的归属组根。
pub fn resolve_ownership(
    rows: &[ProcessRow],
    windows: &HashMap<u32, Vec<crate::window::AppWindowInfo>>,
    settings: &SplitSettings,
) -> SplitOutcome {
    let ctx = ProbeContext::from_rows(rows, windows);
    resolve_ownership_with(rows, &ctx, settings)
}

/// 可注入探测上下文的判定入口（测试用，不碰本机进程）。
pub fn resolve_ownership_with(
    rows: &[ProcessRow],
    ctx: &ProbeContext,
    settings: &SplitSettings,
) -> SplitOutcome {
    let by_pid: HashMap<u32, &ProcessRow> = rows.iter().map(|r| (r.pid, r)).collect();
    let mut outcome = SplitOutcome {
        owner_of: HashMap::with_capacity(rows.len()),
        origins: HashMap::new(),
        independent_roots: HashSet::new(),
    };

    for r in rows {
        let mut cur = r.pid;
        let mut root = r.pid;
        let mut visited: HashSet<u32> = HashSet::new();
        visited.insert(cur);
        while let Some(cur_row)=by_pid.get(&cur){
            let p = cur_row.parent_pid;
            if p == 0 || p == cur {
                break;
            }
            if !visited.insert(p) {
                break; // parent_pid 成环
            }
            let Some(parent_row) = by_pid.get(&p) else {
                break;
            };
            let cur_lower = cur_row.name.to_ascii_lowercase();
            if is_group_boundary(&cur_lower) {
                // 边界进程只沿同名父进程向上合并（现有行为）
                if parent_row.name.eq_ignore_ascii_case(&cur_row.name)
                    && cur_lower != "svchost.exe"
                {
                    root = p;
                    cur = p;
                    continue;
                }
                break;
            }
            if is_group_boundary(&parent_row.name.to_ascii_lowercase()) {
                record_origin(&mut outcome, root, p, parent_row);
                break;
            }
            match link_decision(cur_row, parent_row, ctx, settings) {
                (Link::Merge, _) => {
                    root = p;
                    cur = p;
                }
                (Link::Split, independent) => {
                    if independent {
                        outcome.independent_roots.insert(root);
                    }
                    record_origin(&mut outcome, root, p, parent_row);
                    break;
                }
            }
        }
        outcome.owner_of.insert(r.pid, root);
    }
    outcome
}

fn record_origin(outcome: &mut SplitOutcome, root: u32, launcher_pid: u32, launcher: &ProcessRow) {
    outcome.origins.entry(root).or_insert_with(|| OriginInfo {
        launcher_pid,
        launcher_name: launcher.name.clone(),
    });
}

/// 内嵌/寄生组件（网页内核、崩溃上报、打印预览代理等），固定跟随宿主。
pub fn is_parasitic_component(exe_lower: &str) -> bool {
    let name = exe_lower.to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    PARASITIC_MARKERS.iter().any(|m| stem.contains(m))
}

const PARASITIC_MARKERS: &[&str] = &[
    // 网页内嵌内核
    "webview2",
    "webview",
    "cefsubproc",
    "libcef",
    "cefsharp",
    // 崩溃上报
    "crashpad",
    "crashreport",
    "crashreporter",
    "sentry",
    "bugreport",
    "werfault",
    "wermgr",
    // 打印/预览代理
    "prevhost",
    "printfilterpipeline",
    "splwow64",
    // 输入法与输入法代理
    "imebroker",
    "inputmethod",
    "textservicesframework",
    "sogoucloud",
    "qqime",
];

/// 系统天然入口（桌面、开始菜单、终端外壳等），不吞并所启动的应用。
pub fn is_system_entry(exe_lower: &str) -> bool {
    matches!(
        exe_lower,
        "explorer.exe"
            | "startmenuexperiencehost.exe"
            | "searchhost.exe"
            | "searchapp.exe"
            | "shellexperiencehost.exe"
            | "wt.exe"
            | "windowsterminal.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "conhost.exe"
            | "powertoys.runner.exe"
            | "powertoys.run.exe"
            | "services.exe"
            | "svchost.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "smss.exe"
            | "csrss.exe"
            | "sihost.exe"
            | "userinit.exe"
            | "taskhostw.exe"
            | "runtimebroker.exe"
            | "dllhost.exe"
            | "dwm.exe"
            | "applicationframehost.exe"
            | "backgroundtaskhost.exe"
            | "wmiprvse.exe"
            | "fontdrvhost.exe"
            | "rundll32.exe"
            | "system"
            | "[system process]"
            | "registry"
            | "memory compression"
    )
}

/// 系统里所有作业对象句柄（owner PID + 句柄值）。
struct JobSnapshot {
    jobs: Vec<(u32, usize)>,
}

#[cfg(windows)]
fn capture_job_snapshot() -> Option<JobSnapshot> {
    let job_index = job_type_index()?;
    let mut jobs = Vec::new();
    find_stutter_core::win32::visit_system_handles(|pid, handle, type_index| {
        if type_index == job_index {
            jobs.push((pid, handle));
        }
    })?;
    Some(JobSnapshot { jobs })
}

#[cfg(not(windows))]
fn probe_job_binding(_snapshot: &OnceLock<Option<JobSnapshot>>, _child_pid: u32, _parent_pid: u32) -> bool {
    false
}

#[cfg(windows)]
fn probe_job_binding(snapshot: &OnceLock<Option<JobSnapshot>>, child_pid: u32, parent_pid: u32) -> bool {
    use windows::core::BOOL;
    use windows::Win32::Foundation::{CloseHandle, DuplicateHandle, DUPLICATE_HANDLE_OPTIONS, HANDLE};
    use windows::Win32::System::JobObjects::IsProcessInJob;
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const JOB_OBJECT_QUERY: u32 = 0x0004;

    unsafe {
        let Ok(child) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, child_pid) else {
            return false;
        };
        let parent = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, parent_pid).ok();
        let mut result = false;
        let mut in_any = BOOL(0);
        let in_job = IsProcessInJob(child, None, &mut in_any).is_ok() && in_any.as_bool();
        let parent_can_share_job = parent.is_some_and(|ph| {
            let mut flag = BOOL(0);
            IsProcessInJob(ph, None, &mut flag).is_err() || flag.as_bool()
        });
        if let Some(snapshot) = (in_job && parent_can_share_job)
            .then(|| snapshot.get_or_init(capture_job_snapshot).as_ref())
            .flatten()
        {
            for (owner_pid, handle_value) in &snapshot.jobs {
                let Ok(owner) = OpenProcess(PROCESS_DUP_HANDLE, false, *owner_pid) else {
                    continue;
                };
                let mut dup = HANDLE::default();
                let dup_ok = DuplicateHandle(
                    owner,
                    HANDLE(*handle_value as *mut std::ffi::c_void),
                    GetCurrentProcess(),
                    &mut dup,
                    JOB_OBJECT_QUERY,
                    false,
                    DUPLICATE_HANDLE_OPTIONS(0),
                )
                .is_ok();
                let _ = CloseHandle(owner);
                if !dup_ok {
                    continue;
                }
                let mut contains = BOOL(0);
                if IsProcessInJob(child, Some(dup), &mut contains).is_ok() && contains.as_bool() {
                    // 父进程也在同一作业里 → 父施加的强绑定；父不在其中 → 祖先/系统兼容作业
                    let parent_in = match parent {
                        Some(ph) => {
                            let mut b = BOOL(0);
                            IsProcessInJob(ph, Some(dup), &mut b).is_ok() && b.as_bool()
                        }
                        None => false,
                    };
                    if parent_in && job_kill_on_close(dup) {
                        result = true;
                    }
                }
                let _ = CloseHandle(dup);
                if result {
                    break;
                }
            }
        }
        let _ = CloseHandle(child);
        if let Some(ph) = parent {
            let _ = CloseHandle(ph);
        }
        result
    }
}

#[cfg(windows)]
fn job_kill_on_close(job: windows::Win32::Foundation::HANDLE) -> bool {
    use windows::Win32::System::JobObjects::{
        JobObjectBasicLimitInformation, QueryInformationJobObject,
        JOBOBJECT_BASIC_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    let mut info: JOBOBJECT_BASIC_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        QueryInformationJobObject(
            Some(job),
            JobObjectBasicLimitInformation,
            &mut info as *mut _ as *mut std::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_BASIC_LIMIT_INFORMATION>() as u32,
            None,
        )
    };
    ok.is_ok() && info.LimitFlags.0 & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.0 != 0
}

/// Job 对象类型索引（各系统版本不同，运行时从类型表里查）。
#[cfg(windows)]
fn job_type_index() -> Option<u16> {
    static CACHE: OnceLock<Option<u16>> = OnceLock::new();
    *CACHE.get_or_init(resolve_job_type_index)
}

#[cfg(windows)]
fn resolve_job_type_index() -> Option<u16> {
    const OBJECT_TYPES_INFORMATION: u32 = 3;
    const SIZE: usize = 512 * 1024;
    let mut buf = vec![0u8; SIZE];
    let mut need: u32 = 0;
    let st = unsafe {
        ntdll::NtQueryObject(
            std::ptr::null_mut(),
            OBJECT_TYPES_INFORMATION,
            buf.as_mut_ptr() as *mut std::ffi::c_void,
            SIZE as u32,
            &mut need,
        )
    };
    if st != 0 {
        return None;
    }
    let count = u32::from_ne_bytes(buf.get(0..4)?.try_into().ok()?) as usize;
    let base = buf.as_ptr() as usize;
    let end = base + SIZE;
    let mut ptr = base + std::mem::size_of::<usize>();
    for _ in 0..count {
        if ptr + 104 > end {
            break;
        }
        let len = unsafe { *(ptr as *const u16) } as usize;
        let max_len = unsafe { *((ptr + 2) as *const u16) } as usize;
        let str_ptr = unsafe { *((ptr + 8) as *const usize) };
        let type_index = unsafe { *((ptr + 90) as *const u8) } as u16;
        if len > 0 && str_ptr >= base && str_ptr + len <= end {
            let slice = unsafe { std::slice::from_raw_parts(str_ptr as *const u16, len / 2) };
            if String::from_utf16_lossy(slice) == "Job" {
                return Some(type_index);
            }
        }
        let next = (str_ptr.saturating_add(max_len) + 7) & !7;
        if next <= ptr || next >= end {
            break;
        }
        ptr = next;
    }
    None
}

#[cfg(windows)]
mod ntdll {
    #[link(name = "ntdll")]
    unsafe extern "system" {
        pub fn NtQueryObject(
            handle: *mut core::ffi::c_void,
            class: u32,
            buf: *mut core::ffi::c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            attrs: *mut core::ffi::c_void,
            disposition: u32,
            flags: u32,
            template: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;
        pub fn ReadFile(
            file: *mut core::ffi::c_void,
            buf: *mut u8,
            len: u32,
            read: *mut u32,
            overlapped: *mut core::ffi::c_void,
        ) -> i32;
    }
}

#[cfg(windows)]
fn process_exe_path(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 32 * 1024];
        let mut len = buf.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        result.ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

#[cfg(not(windows))]
fn process_exe_path(_pid: u32) -> Option<String> {
    None
}

#[cfg(windows)]
fn file_version_info(path: &str) -> Option<VersionInfo> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    let path_w: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let size = unsafe { GetFileVersionInfoSizeW(windows::core::PCWSTR(path_w.as_ptr()), None) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            windows::core::PCWSTR(path_w.as_ptr()),
            Some(0),
            size,
            buf.as_mut_ptr() as *mut _,
        )
    };
    if ok.is_err() {
        return None;
    }
    let trans_block: Vec<u16> = "\\VarFileInfo\\Translation"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut trans_len = 0u32;
    let mut trans_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let ok_t = unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const _,
            windows::core::PCWSTR(trans_block.as_ptr()),
            &mut trans_ptr,
            &mut trans_len,
        )
    };
    if !ok_t.as_bool() || trans_len == 0 || trans_ptr.is_null() {
        return None;
    }
    let trans = unsafe {
        std::slice::from_raw_parts(trans_ptr as *const u16, (trans_len as usize) / 2)
    };
    if trans.is_empty() {
        return None;
    }
    let (lang, codepage) = (trans[0], trans[1]);
    let read = |field: &str| -> String {
        let sub = format!("\\StringFileInfo\\{:04X}{:04X}\\{}", lang, codepage, field);
        let sub_w: Vec<u16> = sub.encode_utf16().chain(std::iter::once(0)).collect();
        let mut len = 0u32;
        let mut p: *mut std::ffi::c_void = std::ptr::null_mut();
        let ok = unsafe {
            VerQueryValueW(
                buf.as_ptr() as *const _,
                windows::core::PCWSTR(sub_w.as_ptr()),
                &mut p,
                &mut len,
            )
        };
        if !ok.as_bool() || len == 0 || p.is_null() {
            return String::new();
        }
        let slice = unsafe {
            std::slice::from_raw_parts(p as *const u16, (len as usize).saturating_sub(1))
        };
        String::from_utf16_lossy(slice).trim().to_string()
    };
    Some(VersionInfo {
        product: read("ProductName"),
        company: read("CompanyName"),
        description: read("FileDescription"),
    })
}

#[cfg(not(windows))]
fn file_version_info(_path: &str) -> Option<VersionInfo> {
    None
}

/// 读 DOS 头 + NT 头拿 PE 子系统；读不出就 Unknown（往不拆方向退）。
#[cfg(windows)]
fn pe_subsystem(path: &str) -> Option<Subsystem> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    const HEAD: usize = 64 * 1024;
    let path_w: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // CreateFileW / ReadFile 在 windows 0.101 里被 feature 门控，这里直接声明宽字符版本
    let file = unsafe {
        ntdll::CreateFileW(
            path_w.as_ptr(),
            0x8000_0000, // GENERIC_READ
            0x1 | 0x2 | 0x4, // FILE_SHARE_READ|WRITE|DELETE
            std::ptr::null_mut(),
            3, // OPEN_EXISTING
            0x80, // FILE_ATTRIBUTE_NORMAL
            std::ptr::null_mut(),
        )
    };
    if file.is_null() || file as isize == -1 {
        return None;
    }
    let mut head = vec![0u8; HEAD];
    let mut read = 0u32;
    let ok = unsafe {
        ntdll::ReadFile(file, head.as_mut_ptr(), HEAD as u32, &mut read, std::ptr::null_mut())
    };
    let _ = unsafe { CloseHandle(HANDLE(file)) };
    if ok == 0 {
        return None;
    }
    let head = &head[..read as usize];
    if head.len() < 0x40 || &head[0..2] != b"MZ" {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(head.get(0x3C..0x40)?.try_into().ok()?) as usize;
    if head.get(e_lfanew..e_lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let opt = e_lfanew + 24;
    let sub_off = opt + 68;
    let value = u16::from_le_bytes(head.get(sub_off..sub_off + 2)?.try_into().ok()?);
    match value {
        2 => Some(Subsystem::Gui),
        3 => Some(Subsystem::Cui),
        _ => Some(Subsystem::Unknown),
    }
}

#[cfg(not(windows))]
fn pe_subsystem(_path: &str) -> Option<Subsystem> {
    None
}
#[cfg(test)]
mod tests {
    use super::*;

    fn row(pid: u32, parent: u32, name: &str, path: Option<&str>) -> ProcessRow {
        ProcessRow {
            pid,
            created_at: Some(1_000 + pid as u64),
            handle_count: None,
            thread_count: None,
            parent_pid: parent,
            name: name.to_string(),
            display_name: name.to_string(),
            exe_path: path.map(|p| p.to_string()),
            exe_path_verified: path.is_some(),
            cpu_usage: 0.0,
            memory_bytes: 0,
            physical_mem_bytes: 0,
            memory_pct: 0.0,
            physical_mem_pct: 0.0,
            disk_read_bps: 0,
            disk_write_bps: 0,
            net_bps: 0,
            net_total_bytes: 0,
            net_known: false,
            ports: Vec::new(),
            status: "运行中".into(),
        }
    }

    fn ident(root: Option<&str>, product: &str, company: &str) -> ProductIdentity {
        ProductIdentity {
            install_root: root.map(|r| r.to_ascii_lowercase()),
            product: normalize_label(product),
            company: normalize_label(company),
        }
    }

    /// 全注入上下文：身份与子系统都按路径给死，不碰本机进程。
    fn ctx_with(idents: &[(&str, ProductIdentity)], subs: &[(&str, Subsystem)]) -> ProbeContext {
        let mut ctx = ProbeContext::injected();
        for (k, v) in idents {
            ctx.identities.insert(k.to_ascii_lowercase(), v.clone());
        }
        for (k, v) in subs {
            ctx.subsystems.insert(k.to_ascii_lowercase(), *v);
        }
        ctx
    }

    #[test]
    fn 系统入口不吞并所启动的应用() {
        let launcher = row(100, 0, "explorer.exe", Some(r"c:\windows\explorer.exe"));
        let app = row(200, 100, "notepad.exe", Some(r"c:\program files\app\notepad.exe"));
        let rows = vec![launcher, app];
        let ctx = ctx_with(
            &[
                (r"c:\windows\explorer.exe", ident(None, "", "")),
                (r"c:\program files\app\notepad.exe", ident(Some(r"c:\program files\app"), "Notepad", "Microsoft")),
            ],
            &[(r"c:\program files\app\notepad.exe", Subsystem::Gui)],
        );
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 200, "explorer 启动的应用应独立成组");
        assert_eq!(out.owner_of[&100], 100);
        assert_eq!(out.origins[&200].launcher_pid, 100);
        assert_eq!(out.origins[&200].launcher_name, "explorer.exe");
    }

    #[test]
    fn 同一安装根目录继续归并() {
        let host = row(100, 0, "host.exe", Some(r"c:\program files\acme\host.exe"));
        let helper = row(200, 100, "helper.exe", Some(r"c:\program files\acme\bin\helper.exe"));
        let rows = vec![host, helper];
        let ctx = ctx_with(
            &[
                (r"c:\program files\acme\host.exe", ident(Some(r"c:\program files\acme"), "Acme", "Acme Inc")),
                (r"c:\program files\acme\bin\helper.exe", ident(Some(r"c:\program files\acme\bin"), "Acme", "Acme Inc")),
            ],
            &[(r"c:\program files\acme\bin\helper.exe", Subsystem::Gui)],
        );
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 100, "同一安装根目录下的子进程应挂靠父进程");
        assert!(out.origins.is_empty());
    }

    #[test]
    fn 同一产品家族跨目录继续归并() {
        let host = row(100, 0, "host.exe", Some(r"c:\program files\acme\host.exe"));
        let helper = row(200, 100, "helper.exe", Some(r"c:\users\me\appdata\local\acme\helper.exe"));
        let rows = vec![host, helper];
        let ctx = ctx_with(
            &[
                (r"c:\program files\acme\host.exe", ident(Some(r"c:\program files\acme"), "Acme Studio", "Acme Inc")),
                (r"c:\users\me\appdata\local\acme\helper.exe", ident(Some(r"c:\users\me\appdata\local\acme"), "Acme Studio", "Acme Inc")),
            ],
            &[(r"c:\users\me\appdata\local\acme\helper.exe", Subsystem::Gui)],
        );
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 100, "同一产品家族应继续归并");
    }

    #[test]
    fn 不同根目录且为图形界面则拆出() {
        let launcher = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let app = row(200, 100, "app.exe", Some(r"c:\program files\other\app.exe"));
        let rows = vec![launcher, app];
        let ctx = ctx_with(
            &[
                (r"c:\program files\launcher\launcher.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
                (r"c:\program files\other\app.exe", ident(Some(r"c:\program files\other"), "Other", "O Co")),
            ],
            &[(r"c:\program files\other\app.exe", Subsystem::Gui)],
        );
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 200, "身份不同且形态为 GUI 应拆出");
        assert_eq!(out.origins[&200].launcher_pid, 100);
    }

    #[test]
    fn 命令行工具默认继续挂靠() {
        let launcher = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let tool = row(200, 100, "tool.exe", Some(r"c:\program files\other\tool.exe"));
        let rows = vec![launcher, tool];
        let ctx = ctx_with(
            &[
                (r"c:\program files\launcher\launcher.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
                (r"c:\program files\other\tool.exe", ident(Some(r"c:\program files\other"), "Other", "O Co")),
            ],
            &[(r"c:\program files\other\tool.exe", Subsystem::Cui)],
        );
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 100, "CUI 工具默认挂靠");
        assert!(out.origins.is_empty());
    }

    #[test]
    fn 寄生组件始终跟随宿主() {
        let host = row(100, 0, "host.exe", Some(r"c:\program files\host\host.exe"));
        let webview = row(200, 100, "msedgewebview2.exe", Some(r"c:\program files\other\webview\msedgewebview2.exe"));
        let crashpad = row(300, 200, "crashpad_handler.exe", Some(r"c:\program files\other\crashpad_handler.exe"));
        let rows = vec![host, webview, crashpad];
        let ctx = ctx_with(
            &[
                (r"c:\program files\host\host.exe", ident(Some(r"c:\program files\host"), "Host", "H Co")),
                (r"c:\program files\other\webview\msedgewebview2.exe", ident(Some(r"c:\program files\other\webview"), "WebView", "M Co")),
                (r"c:\program files\other\crashpad_handler.exe", ident(Some(r"c:\program files\other"), "Crash", "C Co")),
            ],
            &[
                (r"c:\program files\other\webview\msedgewebview2.exe", Subsystem::Gui),
                (r"c:\program files\other\crashpad_handler.exe", Subsystem::Gui),
            ],
        );
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 100, "网页内嵌内核应跟随宿主");
        assert_eq!(out.owner_of[&300], 100, "崩溃上报器应跟随宿主");
    }

    #[test]
    fn 手动规则优先于自动判定() {
        let launcher = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let app = row(200, 100, "app.exe", Some(r"c:\program files\launcher\app.exe"));
        let rows = vec![launcher, app];
        let ctx = ctx_with(
            &[
                (r"c:\program files\launcher\launcher.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
                (r"c:\program files\launcher\app.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
            ],
            &[(r"c:\program files\launcher\app.exe", Subsystem::Gui)],
        );
        let mut s = SplitSettings::default();
        s.set_launcher("launcher.exe", true);
        let out = resolve_ownership_with(&rows, &ctx, &s);
        assert_eq!(out.owner_of[&200], 200, "手动启动器规则应优先");

        let mut s2 = SplitSettings::default();
        s2.set_relation("launcher.exe", "app.exe", Some(RelationMode::KeepMerged));
        let out2 = resolve_ownership_with(&rows, &ctx, &s2);
        assert_eq!(out2.owner_of[&200], 100, "手动保持归并应压过自动判定");
    }

    #[test]
    fn survived_记忆生效() {
        let launcher = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let app = row(200, 100, "app.exe", Some(r"c:\program files\launcher\app.exe"));
        let rows = vec![launcher, app];
        let ctx = ctx_with(
            &[
                (r"c:\program files\launcher\launcher.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
                (r"c:\program files\launcher\app.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
            ],
            &[(r"c:\program files\launcher\app.exe", Subsystem::Cui)],
        );
        let mut s = SplitSettings::default();
        assert_eq!(resolve_ownership_with(&rows, &ctx, &s).owner_of[&200], 100);
        s.survived.insert("launcher.exe>app.exe".to_string());
        let out = resolve_ownership_with(&rows, &ctx, &s);
        assert_eq!(out.owner_of[&200], 200, "父退出子仍活的铁证应拆开");
    }

    #[test]
    fn 作业对象强绑定时不拆() {
        let launcher = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let app = row(200, 100, "app.exe", Some(r"c:\program files\other\app.exe"));
        let rows = vec![launcher, app];
        let mut ctx = ctx_with(
            &[
                (r"c:\program files\launcher\launcher.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
                (r"c:\program files\other\app.exe", ident(Some(r"c:\program files\other"), "Other", "O Co")),
            ],
            &[(r"c:\program files\other\app.exe", Subsystem::Gui)],
        );
        assert_eq!(
            resolve_ownership_with(&rows, &ctx, &SplitSettings::default()).owner_of[&200],
            200
        );
        ctx.job_bound.insert(200, true);
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 100, "父亡子灭强绑定不得误拆");
    }

    #[cfg(windows)]
    #[test]
    fn c9_windows_probe_finds_a_shared_kill_on_close_job() {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows::Win32::System::Threading::CREATE_NO_WINDOW;

        let job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.unwrap();
        let _job_guard = unsafe { OwnedHandle::from_raw_handle(job.0) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            )
        }.unwrap();

        let spawn_job_member = || {
            let shell = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join("System32/WindowsPowerShell/v1.0/powershell.exe");
            let mut child = Command::new(shell)
                .args(["-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 15"])
                .creation_flags(CREATE_NO_WINDOW.0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let assigned = unsafe { AssignProcessToJobObject(job, HANDLE(child.as_raw_handle())) };
            if assigned.is_err() {
                let _ = child.kill();
                let _ = child.wait();
            }
            assigned.unwrap();
            child
        };
        let mut parent = spawn_job_member();
        let mut child = spawn_job_member();
        let snapshot = OnceLock::new();
        assert!(!probe_job_binding(&snapshot, child.id(), 0));
        assert!(snapshot.get().is_none());
        assert!(probe_job_binding(&snapshot, child.id(), parent.id()));
        let _=child.kill();
        let _=parent.kill();
        let _=child.wait();
        let _=parent.wait();
    }

    #[test]
    fn 拆出的独立应用带走全部下属子树() {
        let launcher = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let app = row(200, 100, "app.exe", Some(r"c:\program files\other\app.exe"));
        let sub1 = row(300, 200, "app-worker.exe", Some(r"c:\program files\other\worker.exe"));
        let sub2 = row(400, 300, "app-helper.exe", Some(r"c:\program files\other\helper.exe"));
        let rows = vec![launcher, app, sub1, sub2];
        let ctx = ctx_with(
            &[
                (r"c:\program files\launcher\launcher.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
                (r"c:\program files\other\app.exe", ident(Some(r"c:\program files\other"), "Other", "O Co")),
                (r"c:\program files\other\worker.exe", ident(Some(r"c:\program files\other"), "Other", "O Co")),
                (r"c:\program files\other\helper.exe", ident(Some(r"c:\program files\other"), "Other", "O Co")),
            ],
            &[(r"c:\program files\other\app.exe", Subsystem::Gui)],
        );
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 200);
        assert_eq!(out.owner_of[&300], 200, "断点以下整棵子树归新根");
        assert_eq!(out.owner_of[&400], 200, "断点以下整棵子树归新根");
        assert_eq!(out.origins[&200].launcher_pid, 100);
    }

    #[test]
    fn parent_pid_成环时终止() {
        let a = row(100, 200, "a.exe", Some(r"c:\program files\a\a.exe"));
        let b = row(200, 100, "b.exe", Some(r"c:\program files\b\b.exe"));
        let rows = vec![a, b];
        let ctx = ProbeContext::injected();
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert!(out.owner_of.contains_key(&100));
        assert!(out.owner_of.contains_key(&200));
        assert!(out.owner_of[&100] == 100 || out.owner_of[&100] == 200);
    }

    #[test]
    fn 同名合并边界保持不变() {
        let root = row(100, 0, "explorer.exe", Some(r"c:\windows\explorer.exe"));
        let child = row(200, 100, "explorer.exe", Some(r"c:\windows\explorer.exe"));
        let rows = vec![root, child];
        let ctx = ProbeContext::injected();
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 100, "边界进程沿同名父进程向上合并");

        let s1 = row(300, 0, "svchost.exe", Some(r"c:\windows\system32\svchost.exe"));
        let s2 = row(400, 300, "svchost.exe", Some(r"c:\windows\system32\svchost.exe"));
        let rows2 = vec![s1, s2];
        let out2 = resolve_ownership_with(&rows2, &ctx, &SplitSettings::default());
        assert_eq!(out2.owner_of[&400], 400, "svchost 各自成组");
    }

    #[test]
    fn 安装根目录跳过通用目录() {
        assert_eq!(
            install_root_of(r"C:\Program Files\Acme\bin\app.exe"),
            Some(r"c:\program files\acme".to_string())
        );
        assert_eq!(install_root_of(r"C:\Users\me\AppData\Local\Temp\app.exe"), None);
        assert_eq!(install_root_of(r"C:\Windows\System32\notepad.exe"), None);
        assert_eq!(install_root_of(r"C:\app\node_modules\x\app.exe"), None);
    }

    #[test]
    fn 父子身份比较() {
        let a = ident(Some(r"c:\program files\acme"), "Acme", "Acme Inc");
        let b = ident(Some(r"c:\program files\acme\bin"), "Acme", "Acme Inc");
        let c = ident(Some(r"c:\program files\other"), "Other", "O Co");
        assert_eq!(same_identity(Some(&a), Some(&b)), Some(true));
        assert_eq!(same_identity(Some(&a), Some(&c)), Some(false));
        assert_eq!(same_identity(None, Some(&a)), None);
    }

    #[test]
    fn 产品名归一化() {
        assert_eq!(normalize_label("Acme Inc."), "acme");
        assert_eq!(normalize_label("ACME Corporation"), "acme");
        assert_eq!(normalize_label("Acme Studio"), "acmestudio");
    }

    #[test]
    fn 父进程消失而子进程存活时学到铁证() {
        let mut st = LearnState::new();
        let parent = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let child = row(200, 100, "app.exe", Some(r"c:\program files\other\app.exe"));
        assert!(observe_survival_into(&mut st, &[parent, child.clone()]).survived.is_empty());
        let learned = observe_survival_into(&mut st, &[child]);
        assert_eq!(
            learned.survived,
            vec![("launcher.exe".to_string(), "app.exe".to_string())]
        );
        let again = observe_survival_into(&mut st, &[row(200, 100, "app.exe", Some(r"c:\program files\other\app.exe"))]);
        assert!(again.survived.is_empty(), "同一个父进程消失只记一次");
    }

    #[test]
    fn 寄生组件与系统入口不产生铁证() {
        let mut st = LearnState::new();
        let parent = row(100, 0, "explorer.exe", Some(r"c:\windows\explorer.exe"));
        let child = row(200, 100, "app.exe", Some(r"c:\program files\other\app.exe"));
        observe_survival_into(&mut st, &[parent, child.clone()]);
        assert!(observe_survival_into(&mut st, &[child]).survived.is_empty());

        let mut st2 = LearnState::new();
        let p2 = row(300, 0, "host.exe", Some(r"c:\program files\host\host.exe"));
        let c2 = row(400, 300, "crashpad_handler.exe", Some(r"c:\program files\other\crashpad_handler.exe"));
        observe_survival_into(&mut st2, &[p2, c2.clone()]);
        assert!(observe_survival_into(&mut st2, &[c2]).survived.is_empty());
    }

    #[test]
    fn 拉起两个不同产品即学成启动器() {
        let mut st = LearnState::new();
        let launcher = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let app1 = row(200, 100, "app1.exe", Some(r"c:\program files\one\app1.exe"));
        let app2 = row(300, 100, "app2.exe", Some(r"c:\program files\two\app2.exe"));
        let rows = vec![launcher, app1, app2];
        let ctx = ctx_with(
            &[
                (r"c:\program files\launcher\launcher.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
                (r"c:\program files\one\app1.exe", ident(Some(r"c:\program files\one"), "One", "A Co")),
                (r"c:\program files\two\app2.exe", ident(Some(r"c:\program files\two"), "Two", "B Co")),
            ],
            &[
                (r"c:\program files\one\app1.exe", Subsystem::Gui),
                (r"c:\program files\two\app2.exe", Subsystem::Gui),
            ],
        );
        let learned = observe_launcher_roles_into(&mut st, &rows, &ctx);
        assert_eq!(learned, vec!["launcher.exe".to_string()]);
    }

    #[test]
    fn 自学习启动器拉起的对象一律拆开() {
        let launcher = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let app = row(200, 100, "app.exe", Some(r"c:\program files\launcher\app.exe"));
        let rows = vec![launcher, app];
        let ctx = ctx_with(
            &[
                (r"c:\program files\launcher\launcher.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
                (r"c:\program files\launcher\app.exe", ident(Some(r"c:\program files\launcher"), "Launcher", "L Co")),
            ],
            &[(r"c:\program files\launcher\app.exe", Subsystem::Cui)],
        );
        let mut s = SplitSettings::default();
        s.launcher_roles.insert("launcher.exe".to_string());
        let out = resolve_ownership_with(&rows, &ctx, &s);
        assert_eq!(out.owner_of[&200], 200, "自学习启动器拉起的对象一律拆开");
    }

    #[test]
    fn c9_c25_same_exe_learned_facts_keep_app_tree_together() {
        let parent = row(100, 0, "DeepSeek Harness.exe", Some(r"d:\app\dsh\app\DeepSeek Harness.exe"));
        let child = row(200, 100, "DeepSeek Harness.exe", Some(r"d:\app\dsh\app\DeepSeek Harness.exe"));
        let rows = vec![parent, child];
        let ctx = ctx_with(
            &[
                (r"d:\app\dsh\app\DeepSeek Harness.exe", ident(Some(r"d:\app\dsh"), "DeepSeek Harness", "DeepSeek")),
            ],
            &[(r"d:\app\dsh\app\DeepSeek Harness.exe", Subsystem::Gui)],
        );
        let mut s = SplitSettings::default();
        s.survived.insert("deepseek harness.exe>deepseek harness.exe".to_string());
        s.launcher_roles.insert("deepseek harness.exe".to_string());
        let out = resolve_ownership_with(&rows, &ctx, &s);
        assert_eq!(out.owner_of[&200], 100, "同 EXE 父子属于同一应用多进程树，不能因自学习记录拆开");
        assert!(!out.independent_roots.contains(&200));
    }

    #[test]
    fn c8_c10_manual_rules_still_split_same_exe_and_mark_independent() {
        let parent = row(100, 0, "app.exe", Some(r"c:\program files\acme\app.exe"));
        let child = row(200, 100, "app.exe", Some(r"c:\program files\acme\app.exe"));
        let rows = vec![parent, child];
        let ctx = ctx_with(
            &[(r"c:\program files\acme\app.exe", ident(Some(r"c:\program files\acme"), "Acme", "Acme Inc"))],
            &[(r"c:\program files\acme\app.exe", Subsystem::Gui)],
        );
        let mut s = SplitSettings::default();
        s.set_launcher("app.exe", true);
        let out = resolve_ownership_with(&rows, &ctx, &s);
        assert_eq!(out.owner_of[&200], 200);
        assert!(out.independent_roots.contains(&200));
        assert_eq!(out.origins[&200].launcher_pid, 100);

        let mut rel = SplitSettings::default();
        rel.set_relation("app.exe", "app.exe", Some(RelationMode::Independent));
        let out2 = resolve_ownership_with(&rows, &ctx, &rel);
        assert_eq!(out2.owner_of[&200], 200);
        assert!(out2.independent_roots.contains(&200));
    }

    #[test]
    fn c9_system_entry_same_exe_children_stay_separate() {
        let parent = row(100, 0, "cmd.exe", Some(r"c:\windows\system32\cmd.exe"));
        let child = row(200, 100, "cmd.exe", Some(r"c:\windows\system32\cmd.exe"));
        let rows = vec![parent, child];
        let ctx = ctx_with(
            &[(r"c:\windows\system32\cmd.exe", ident(Some(r"c:\windows\system32"), "", ""))],
            &[(r"c:\windows\system32\cmd.exe", Subsystem::Cui)],
        );
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 200);
        assert!(out.independent_roots.contains(&200));
    }

    #[test]
    fn c9_same_exe_survival_is_not_learned_as_evidence() {
        let mut st = LearnState::new();
        let parent = row(100, 0, "node.exe", Some(r"c:\program files\node\node.exe"));
        let child = row(200, 100, "node.exe", Some(r"c:\program files\node\node.exe"));
        observe_survival_into(&mut st, &[parent, child.clone()]);
        let learned = observe_survival_into(&mut st, &[child]);
        assert!(learned.survived.is_empty(), "同 EXE 父子随父退出是常规生命周期，不产生独立应用铁证");
    }

    #[test]
    fn 设置读写往返() {
        let mut s = SplitSettings::default();
        s.set_launcher("Launcher.EXE", true);
        s.set_relation("A.EXE", "B.EXE", Some(RelationMode::Independent));
        s.survived.insert("a.exe>b.exe".to_string());
        s.launcher_roles.insert("a.exe".to_string());
        let json = s.to_json();
        let back = SplitSettings::from_json(Some(&json));
        assert!(back.is_launcher("launcher.exe"));
        assert_eq!(back.relation("a.exe", "b.exe"), Some(RelationMode::Independent));
        assert!(back.has_survived("a.exe", "b.exe"));
        assert!(back.is_learned_launcher("a.exe"));
    }

    #[test]
    fn 读不到或坏掉都退回默认() {
        assert_eq!(SplitSettings::from_json(None).launcher_exes.len(), 0);
        assert_eq!(SplitSettings::from_json(Some("{ not json")).survived.len(), 0);
        let partial = SplitSettings::from_json(Some(r#"{"launcher_exes":["a.exe"]}"#));
        assert!(partial.is_launcher("a.exe"));
        assert!(partial.survived.is_empty());
    }

    #[test]
    fn 手动关系可清除() {
        let mut s = SplitSettings::default();
        s.set_relation("a.exe", "b.exe", Some(RelationMode::KeepMerged));
        assert_eq!(s.relation("a.exe", "b.exe"), Some(RelationMode::KeepMerged));
        s.set_relation("a.exe", "b.exe", None);
        assert_eq!(s.relation("a.exe", "b.exe"), None);
        s.set_launcher("a.exe", true);
        s.set_launcher("a.exe", false);
        assert!(!s.is_launcher("a.exe"));
    }

    #[test]
    fn 身份判不出来时不拆() {
        let launcher = row(100, 0, "launcher.exe", Some(r"c:\program files\launcher\launcher.exe"));
        let app = row(200, 100, "app.exe", Some(r"c:\program files\other\app.exe"));
        let rows = vec![launcher, app];
        let ctx = ProbeContext::injected();
        let out = resolve_ownership_with(&rows, &ctx, &SplitSettings::default());
        assert_eq!(out.owner_of[&200], 100, "探测失败时宁可少拆不可误拆");
    }

    #[test]
    fn 寄生与入口名单() {
        assert!(is_parasitic_component("msedgewebview2.exe"));
        assert!(is_parasitic_component("crashpad_handler.exe"));
        assert!(is_parasitic_component("sentry-crash.exe"));
        assert!(is_parasitic_component("werfault.exe"));
        assert!(!is_parasitic_component("notepad.exe"));
        assert!(is_system_entry("explorer.exe"));
        assert!(is_system_entry("wt.exe"));
        assert!(is_system_entry("pwsh.exe"));
        assert!(!is_system_entry("notepad.exe"));
    }
}
