//! C23: 面向 Agent 的无头 `compare` 子命令与浮窗快照读取。
//!
//! 与桌面对比浮窗共用 `find_stutter_core::compare::CompareEngine`，
//! 不依赖也不拉起任何 GUI 窗口，输出稳定、自描述的 JSON。

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use find_stutter_core::compare::{
    load_window_snapshot, load_window_snapshot_from, CompareEngine, CompareGroup, CompareSample,
    CompareSessionSnapshot, CompareTarget, CompareViewMode, PidMetric,
};
use find_stutter_core::win32::{CpuUsageTable, TableProcess};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const EXIT_OK: i32 = 0;
pub const EXIT_NO_MATCH: i32 = 3;
pub const EXIT_NO_WINDOW: i32 = 4;

#[derive(Debug, Clone)]
pub struct CompareCliOptions {
    pub group_a: Vec<String>,
    pub group_b: Vec<String>,
    pub groups: Vec<String>,
    pub duration: String,
    pub interval: String,
    pub mode: String,
    pub series: bool,
    pub from_window: bool,
    pub window_snapshot_path: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnmatchedSpec {
    pub group_id: String,
    pub spec: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompareCliOutput {
    pub ok: bool,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmatched: Vec<UnmatchedSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<CompareSessionSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedSpec {
    Pid(u32),
    Proc(String),
    App(String),
    Auto(String),
}

impl ParsedSpec {
    fn parse(raw: &str) -> Self {
        let s = raw.trim();
        if let Some(rest) = s.strip_prefix("pid:").or_else(|| s.strip_prefix("PID:"))
            && let Ok(pid) = rest.trim().parse::<u32>() {
                return Self::Pid(pid);
            }
        if let Some(rest) = s.strip_prefix("proc:").or_else(|| s.strip_prefix("PROC:")) {
            return Self::Proc(rest.trim().to_string());
        }
        if let Some(rest) = s.strip_prefix("app:").or_else(|| s.strip_prefix("APP:")) {
            return Self::App(rest.trim().to_string());
        }
        if let Ok(pid) = s.parse::<u32>() {
            return Self::Pid(pid);
        }
        Self::Auto(s.to_string())
    }
}

/// 解析持续时间 / 采样间隔：支持 `5`、`5s`、`500ms`、`1m`。
pub fn parse_duration_arg(raw: &str) -> anyhow::Result<Duration> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        anyhow::bail!("时间参数不能为空");
    }
    if let Some(ms) = s.strip_suffix("ms") {
        let v: u64 = ms
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("无法解析时间参数 \"{raw}\""))?;
        return Ok(Duration::from_millis(v));
    }
    if let Some(secs) = s.strip_suffix('s') {
        let v: f64 = secs
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("无法解析时间参数 \"{raw}\""))?;
        if !v.is_finite() || v < 0.0 {
            anyhow::bail!("时间参数不能为负: \"{raw}\"");
        }
        return Ok(Duration::from_secs_f64(v));
    }
    if let Some(mins) = s.strip_suffix('m') {
        let v: f64 = mins
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("无法解析时间参数 \"{raw}\""))?;
        if !v.is_finite() || v < 0.0 {
            anyhow::bail!("时间参数不能为负: \"{raw}\"");
        }
        return Ok(Duration::from_secs_f64(v * 60.0));
    }
    let v: f64 = s
        .parse()
        .map_err(|_| anyhow::anyhow!("无法解析时间参数 \"{raw}\"（示例：3s、500ms、1m）"))?;
    if !v.is_finite() || v < 0.0 {
        anyhow::bail!("时间参数不能为负: \"{raw}\"");
    }
    Ok(Duration::from_secs_f64(v))
}

/// 解析 `--a`、`--b`、`--group NAME=SPEC` 为有序 `(group_id, Vec<spec>)` 列表。
pub fn parse_group_specs(
    group_a: &[String],
    group_b: &[String],
    groups: &[String],
) -> anyhow::Result<Vec<(String, Vec<String>)>> {
    let mut order: Vec<String> = Vec::new();
    let mut map: HashMap<String, Vec<String>> = HashMap::new();

    let mut push_spec = |gid: &str, spec: &str| {
        let gid = gid.trim();
        let spec = spec.trim();
        if gid.is_empty() || spec.is_empty() {
            return;
        }
        if !map.contains_key(gid) {
            order.push(gid.to_string());
        }
        map.entry(gid.to_string())
            .or_default()
            .push(spec.to_string());
    };

    for s in group_a {
        push_spec("A", s);
    }
    for s in group_b {
        push_spec("B", s);
    }
    for entry in groups {
        let Some((gid, spec)) = entry.split_once('=') else {
            anyhow::bail!(
                "--group 参数格式应为 NAME=SPEC（例如 --group C=docker），收到 \"{entry}\""
            );
        };
        if gid.trim().is_empty() || spec.trim().is_empty() {
            anyhow::bail!("--group 参数组名与目标均不能为空，收到 \"{entry}\"");
        }
        push_spec(gid, spec);
    }

    Ok(order
        .into_iter()
        .filter_map(|id| map.remove(&id).map(|specs| (id, specs)))
        .collect())
}

fn parse_view_mode(raw: &str) -> anyhow::Result<CompareViewMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "diff" | "difference" => Ok(CompareViewMode::Diff),
        "total" | "sum" => Ok(CompareViewMode::Total),
        other => anyhow::bail!("不支持的 --mode \"{other}\"（可选：diff 或 total）"),
    }
}

/// 执行 `compare` 子命令，返回 `(JSON, exit_code)`。
pub fn run_compare(opts: &CompareCliOptions) -> anyhow::Result<(Value, i32)> {
    if opts.from_window {
        let res = match &opts.window_snapshot_path {
            Some(p) => load_window_snapshot_from(p),
            None => load_window_snapshot(),
        };
        return match res {
            Ok(mut snap) => {
                if !opts.series {
                    for g in &mut snap.groups {
                        g.series.clear();
                    }
                    if let Some(t) = &mut snap.total {
                        t.series.clear();
                    }
                    if let Some(d) = &mut snap.diff {
                        d.series.clear();
                    }
                }
                let out = CompareCliOutput {
                    ok: true,
                    exit_code: EXIT_OK,
                    error: None,
                    unmatched: Vec::new(),
                    snapshot: Some(snap),
                };
                Ok((serde_json::to_value(out)?, EXIT_OK))
            }
            Err(e) => {
                let out = CompareCliOutput {
                    ok: false,
                    exit_code: EXIT_NO_WINDOW,
                    error: Some(e.to_string()),
                    unmatched: Vec::new(),
                    snapshot: None,
                };
                Ok((serde_json::to_value(out)?, EXIT_NO_WINDOW))
            }
        };
    }

    let group_specs = parse_group_specs(&opts.group_a, &opts.group_b, &opts.groups)?;
    if group_specs.is_empty() {
        anyhow::bail!(
            "请至少指定一个对比组（示例：--a chrome --b code 或 --group A=chrome --group B=code --group C=docker），或使用 --from-window 读取当前对比浮窗"
        );
    }

    let duration = parse_duration_arg(&opts.duration)?;
    let interval = parse_duration_arg(&opts.interval)?.max(Duration::from_millis(100));
    let view_mode = parse_view_mode(&opts.mode)?;

    let mut cpu_table = CpuUsageTable::default();
    cpu_table.refresh();

    // 基线等待，让第一次正式采样即可得到有效 CPU%
    let baseline_wait = interval.min(Duration::from_millis(250));
    std::thread::sleep(baseline_wait);
    cpu_table.refresh();

    // C23: 先收集所有精确命中的根 PID，防止模糊子串回退抢走其他组已精确匹配的目标
    let self_pid = std::process::id();
    let mut exact_claimed_pids: HashSet<u32> = HashSet::new();
    for (_gid, specs) in &group_specs {
        for raw in specs {
            let parsed = ParsedSpec::parse(raw);
            for pid in resolve_exact_pids(&cpu_table.rows, &parsed, self_pid) {
                exact_claimed_pids.insert(pid);
            }
        }
    }

    let mut resolved_groups: Vec<CompareGroup> = Vec::new();
    let mut target_specs: HashMap<String, ParsedSpec> = HashMap::new();
    let mut unmatched: Vec<UnmatchedSpec> = Vec::new();

    for (gid, specs) in &group_specs {
        let mut members: Vec<CompareTarget> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        for raw in specs {
            let parsed = ParsedSpec::parse(raw);
            let matched =
                resolve_target_pids(&cpu_table.rows, &parsed, self_pid, &exact_claimed_pids);
            if matched.is_empty() {
                unmatched.push(UnmatchedSpec {
                    group_id: gid.clone(),
                    spec: raw.clone(),
                });
                continue;
            }
            let target = build_cli_target(&cpu_table.rows, &parsed, raw, &matched);
            if seen_keys.insert(target.key.clone()) {
                target_specs.insert(target.key.clone(), parsed);
                members.push(target);
            }
        }
        if !members.is_empty() {
            resolved_groups.push(CompareGroup::new(gid.clone(), members));
        }
    }

    // 任意请求组完全未命中时返回 EXIT_NO_MATCH，同时输出结构化 JSON 便于 Agent 修正
    if resolved_groups.len() < group_specs.len() {
        let out = CompareCliOutput {
            ok: false,
            exit_code: EXIT_NO_MATCH,
            error: Some("部分对比组未匹配到任何存活进程".to_string()),
            unmatched,
            snapshot: None,
        };
        return Ok((serde_json::to_value(out)?, EXIT_NO_MATCH));
    }

    let window_secs = duration.as_secs().clamp(60, 300);
    let interval_ms = interval.as_millis() as u64;
    let mut engine = CompareEngine::with_config(window_secs, interval_ms);
    engine.set_groups(resolved_groups);

    let nb_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1) as f32;
    let db_path = crate::query::db_path_from_config();
    let live_shm = find_stutter_core::live_shm::LiveShmReader::open(std::path::Path::new(&db_path));
    let mut net_conn = rusqlite::Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok();
    if let Some(conn) = net_conn.as_ref() {
        let _ = conn.execute_batch(
            "PRAGMA cache_size = -64; PRAGMA temp_store = FILE; PRAGMA mmap_size = 0;",
        );
    }

    let mut prev_io: HashMap<u32, (u64, u64)> = cpu_table
        .rows
        .iter()
        .map(|r| (r.pid, (r.read_bytes, r.write_bytes)))
        .collect();
    let mut prev_io_at = Instant::now();

    let started = Instant::now();
    let mut tick_idx = 0usize;
    loop {
        if tick_idx > 0 {
            let elapsed = started.elapsed();
            if elapsed >= duration {
                break;
            }
            let next_at = interval.saturating_mul(tick_idx as u32);
            if let Some(wait) = next_at.checked_sub(elapsed) {
                std::thread::sleep(wait.min(duration.saturating_sub(elapsed)));
            }
            cpu_table.refresh();
        }

        let now_instant = Instant::now();
        let io_dt = now_instant
            .saturating_duration_since(prev_io_at)
            .as_secs_f64()
            .max(0.001);
        let net_map = read_process_net_map(&mut net_conn, live_shm.as_ref());

        let samples = sample_targets_from_table(
            &engine,
            &target_specs,
            &cpu_table,
            nb_cpus,
            &prev_io,
            io_dt,
            &net_map,
            self_pid,
            &exact_claimed_pids,
        );
        let now_ms = started.elapsed().as_millis() as u64;
        engine.push(now_ms, &samples);

        prev_io = cpu_table
            .rows
            .iter()
            .map(|r| (r.pid, (r.read_bytes, r.write_bytes)))
            .collect();
        prev_io_at = now_instant;
        tick_idx += 1;

        if duration.is_zero() || started.elapsed() >= duration {
            break;
        }
    }

    let snap = engine.snapshot("headless", view_mode, opts.series, None);
    let out = CompareCliOutput {
        ok: true,
        exit_code: EXIT_OK,
        error: None,
        unmatched,
        snapshot: Some(snap),
    };
    Ok((serde_json::to_value(out)?, EXIT_OK))
}

fn strip_exe(name: &str) -> &str {
    name.strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".EXE"))
        .unwrap_or(name)
}

fn has_exe_suffix(name: &str) -> bool {
    name.ends_with(".exe") || name.ends_with(".EXE")
}

// C8: 独立服务与外壳进程不并入启动者的整应用子树统计
fn is_independent_boundary(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "explorer.exe"
            | "services.exe"
            | "svchost.exe"
            | "conhost.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wt.exe"
            | "windowsterminal.exe"
            | "find-stutter-service.exe"
    )
}

// C23: 按名称匹配时排除当前一次性 CLI 进程自身，避免采样自污染
fn resolve_exact_pids(rows: &[TableProcess], spec: &ParsedSpec, self_pid: u32) -> Vec<u32> {
    match spec {
        ParsedSpec::Pid(pid) => rows
            .iter()
            .any(|r| r.pid == *pid)
            .then_some(vec![*pid])
            .unwrap_or_default(),
        ParsedSpec::Proc(raw) | ParsedSpec::App(raw) | ParsedSpec::Auto(raw) => {
            let needle = strip_exe(raw).to_ascii_lowercase();
            let roots: Vec<u32> = rows
                .iter()
                .filter(|r| r.pid != self_pid)
                .filter(|r| {
                    strip_exe(&r.name).eq_ignore_ascii_case(&needle)
                        || r.name.eq_ignore_ascii_case(raw)
                })
                .map(|r| r.pid)
                .collect();
            if matches!(spec, ParsedSpec::Proc(_)) || roots.is_empty() {
                roots
            } else {
                expand_descendants(rows, &roots, self_pid)
            }
        }
    }
}

fn resolve_target_pids(
    rows: &[TableProcess],
    spec: &ParsedSpec,
    self_pid: u32,
    exact_claimed_pids: &HashSet<u32>,
) -> Vec<u32> {
    match spec {
        ParsedSpec::Pid(pid) => rows
            .iter()
            .any(|r| r.pid == *pid)
            .then_some(vec![*pid])
            .unwrap_or_default(),
        ParsedSpec::Proc(raw) => {
            let exact = resolve_exact_pids(rows, spec, self_pid);
            if !exact.is_empty() || has_exe_suffix(raw) {
                return exact;
            }
            let needle = strip_exe(raw).to_ascii_lowercase();
            rows.iter()
                .filter(|r| r.pid != self_pid && !exact_claimed_pids.contains(&r.pid))
                .filter(|r| r.name.to_ascii_lowercase().contains(&needle))
                .map(|r| r.pid)
                .collect()
        }
        ParsedSpec::App(raw) | ParsedSpec::Auto(raw) => {
            let exact = resolve_exact_pids(rows, spec, self_pid);
            if !exact.is_empty() || has_exe_suffix(raw) {
                return exact;
            }
            let needle = strip_exe(raw).to_ascii_lowercase();
            let roots: Vec<u32> = rows
                .iter()
                .filter(|r| r.pid != self_pid && !exact_claimed_pids.contains(&r.pid))
                .filter(|r| r.name.to_ascii_lowercase().contains(&needle))
                .map(|r| r.pid)
                .collect();
            expand_descendants(rows, &roots, self_pid)
        }
    }
}

fn expand_descendants(rows: &[TableProcess], roots: &[u32], self_pid: u32) -> Vec<u32> {
    let root_set: HashSet<u32> = roots.iter().copied().collect();
    let by_pid: HashMap<u32, &TableProcess> = rows.iter().map(|r| (r.pid, r)).collect();
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for r in rows {
        if r.pid == self_pid {
            continue;
        }
        if r.parent_pid != 0 && r.parent_pid != r.pid {
            children_map.entry(r.parent_pid).or_default().push(r.pid);
        }
    }
    let mut visited: HashSet<u32> = HashSet::new();
    let mut stack: Vec<u32> = roots.to_vec();
    let mut out: Vec<u32> = Vec::new();
    while let Some(pid) = stack.pop() {
        if visited.insert(pid) {
            out.push(pid);
            if let Some(kids) = children_map.get(&pid) {
                for &k in kids {
                    if visited.contains(&k) {
                        continue;
                    }
                    if !root_set.contains(&k)
                        && by_pid.get(&k).is_some_and(|kr| is_independent_boundary(&kr.name))
                    {
                        continue;
                    }
                    stack.push(k);
                }
            }
        }
    }
    out.sort_unstable();
    out
}

fn build_cli_target(
    rows: &[TableProcess],
    spec: &ParsedSpec,
    raw: &str,
    matched_pids: &[u32],
) -> CompareTarget {
    match spec {
        ParsedSpec::Pid(pid) => {
            let name = rows
                .iter()
                .find(|r| r.pid == *pid)
                .map(|r| r.name.clone())
                .unwrap_or_else(|| format!("PID {pid}"));
            CompareTarget {
                key: format!("p:{pid}"),
                pid: *pid,
                is_group: false,
                name: name.clone(),
                app_name: name.clone(),
                label: format!("{name}（PID {pid}）"),
            }
        }
        ParsedSpec::Proc(s) => {
            let key = format!("g:proc:{}", s.to_ascii_lowercase());
            let first_pid = matched_pids.first().copied().unwrap_or(0);
            CompareTarget {
                key,
                pid: first_pid,
                is_group: true,
                name: s.clone(),
                app_name: s.clone(),
                label: s.clone(),
            }
        }
        ParsedSpec::App(s) | ParsedSpec::Auto(s) => {
            let key = format!("g:app:{}", s.to_ascii_lowercase());
            let needle = strip_exe(s).to_ascii_lowercase();
            // 优先从直接命中关键词的根进程取主 PID 与展示名，避免取到子进程名
            let root_row = matched_pids
                .iter()
                .filter_map(|pid| rows.iter().find(|r| r.pid == *pid))
                .find(|r| {
                    strip_exe(&r.name).eq_ignore_ascii_case(&needle)
                        || r.name.eq_ignore_ascii_case(s)
                })
                .or_else(|| {
                    matched_pids
                        .iter()
                        .filter_map(|pid| rows.iter().find(|r| r.pid == *pid))
                        .find(|r| r.name.to_ascii_lowercase().contains(&needle))
                });
            let first_pid = root_row
                .map(|r| r.pid)
                .or_else(|| matched_pids.first().copied())
                .unwrap_or(0);
            let display = root_row
                .map(|r| strip_exe(&r.name).to_string())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| raw.to_string());
            CompareTarget {
                key,
                pid: first_pid,
                is_group: true,
                name: display.clone(),
                app_name: display.clone(),
                label: display,
            }
        }
    }
}

#[expect(clippy::too_many_arguments)]
fn sample_targets_from_table(
    engine: &CompareEngine,
    target_specs: &HashMap<String, ParsedSpec>,
    cpu_table: &CpuUsageTable,
    nb_cpus: f32,
    prev_io: &HashMap<u32, (u64, u64)>,
    io_dt: f64,
    net_map: &HashMap<u32, (u64, u64)>,
    self_pid: u32,
    exact_claimed_pids: &HashSet<u32>,
) -> Vec<CompareSample> {
    let row_by_pid: HashMap<u32, &TableProcess> =
        cpu_table.rows.iter().map(|r| (r.pid, r)).collect();

    let mut samples = Vec::new();
    for g in engine.groups() {
        for t in &g.members {
            let pids = target_specs
                .get(&t.key)
                .map(|spec| {
                    resolve_target_pids(&cpu_table.rows, spec, self_pid, exact_claimed_pids)
                })
                .unwrap_or_default();
            if pids.is_empty() {
                samples.push(CompareSample {
                    key: t.key.clone(),
                    alive: false,
                    ..CompareSample::default()
                });
                continue;
            }
            let mut cpu_sum = 0.0f32;
            let mut pws_sum = 0u64;
            let mut commit_sum = 0u64;
            let mut net_bps_sum = 0u64;
            let mut net_total_sum = 0u64;
            let mut disk_bps_sum = 0u64;
            let mut pid_metrics = Vec::with_capacity(pids.len());

            for &pid in &pids {
                let Some(r) = row_by_pid.get(&pid) else {
                    continue;
                };
                let raw_cpu = cpu_table.cpu.get(&pid).copied().unwrap_or(0.0);
                let cpu_pct = (raw_cpu / nb_cpus).clamp(0.0, 100.0);
                let (net_bps, net_total) = net_map.get(&pid).copied().unwrap_or((0, 0));
                let disk_bps = prev_io
                    .get(&pid)
                    .map(|&(pr, pw)| {
                        let dr = r.read_bytes.saturating_sub(pr);
                        let dw = r.write_bytes.saturating_sub(pw);
                        ((dr.saturating_add(dw)) as f64 / io_dt) as u64
                    })
                    .unwrap_or(0);

                cpu_sum += cpu_pct;
                pws_sum = pws_sum.saturating_add(r.private_working_set);
                commit_sum = commit_sum.saturating_add(r.commit_bytes);
                net_bps_sum = net_bps_sum.saturating_add(net_bps);
                net_total_sum = net_total_sum.saturating_add(net_total);
                disk_bps_sum = disk_bps_sum.saturating_add(disk_bps);

                pid_metrics.push(PidMetric {
                    pid,
                    cpu_pct,
                    private_working_set: r.private_working_set,
                    commit: r.commit_bytes,
                    net_bps,
                    net_total,
                    disk_bps,
                });
            }

            samples.push(CompareSample {
                key: t.key.clone(),
                alive: true,
                cpu_pct: cpu_sum.clamp(0.0, 100.0),
                private_working_set: pws_sum,
                commit: commit_sum,
                net_bps: net_bps_sum,
                net_total: net_total_sum,
                disk_bps: disk_bps_sum,
                pids,
                pid_metrics,
            });
        }
    }
    samples
}

fn read_process_net_map(
    conn_opt: &mut Option<rusqlite::Connection>,
    live_shm: Option<&find_stutter_core::live_shm::LiveShmReader>,
) -> HashMap<u32, (u64, u64)> {
    if let Some(snap) = live_shm.and_then(|r| r.read()) {
        let now = chrono::Utc::now();
        let fresh = snap.heartbeat_utc().is_some_and(|hb| {
            now.signed_duration_since(hb) < chrono::Duration::seconds(10)
        });
        if fresh {
            if !snap.net_enabled {
                return HashMap::new();
            }
            return snap
                .proc_net
                .iter()
                .map(|r| (r.pid, (r.sent_bps.saturating_add(r.recv_bps), r.sent_total.saturating_add(r.recv_total))))
                .collect();
        }
    }
    let Some(conn) = conn_opt.as_ref() else {
        return HashMap::new();
    };
    let now = chrono::Utc::now();
    // C23: 与 UI 侧保持同一网络会话过滤口径
    let status = conn
        .query_row(
            "SELECT enabled, session_id FROM net_tracer_status \
             WHERE id = 1 AND substr(updated_at, 1, 19) >= ?1",
            rusqlite::params![(now - chrono::Duration::minutes(5))
                .format("%Y-%m-%dT%H:%M:%S")
                .to_string()],
            |r| Ok((r.get::<_, i64>(0)? == 1, r.get::<_, i64>(1)?.max(0) as u64)),
        )
        .ok();
    let Some((true, current_session)) = status else {
        return HashMap::new();
    };
    let since = now.timestamp() - 180;
    let rate_since = now.timestamp() - 5;
    let Ok(mut stmt) = conn.prepare(
        "SELECT pid, sent_bps, recv_bps, sent_total, recv_total, ts, session_id \
         FROM process_net WHERE ts >= ?1 ORDER BY ts",
    ) else {
        return HashMap::new();
    };
    let Ok(rows) = stmt.query_map(rusqlite::params![since], |r| {
        Ok((
            r.get::<_, i64>(0)? as u32,
            r.get::<_, i64>(1)?.max(0) as u64,
            r.get::<_, i64>(2)?.max(0) as u64,
            r.get::<_, i64>(3)?.max(0) as u64,
            r.get::<_, i64>(4)?.max(0) as u64,
            r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?.max(0) as u64,
        ))
    }) else {
        return HashMap::new();
    };
    let mut acc: HashMap<u32, (u64, u32, u64)> = HashMap::new();
    for row in rows.flatten() {
        let (pid, sb, rb, st, rt, ts, sid) = row;
        if current_session != 0 && sid != current_session {
            continue;
        }
        let e = acc.entry(pid).or_insert((0, 0, 0));
        if ts >= rate_since {
            e.0 = e.0.saturating_add(sb.saturating_add(rb));
            e.1 += 1;
        }
        e.2 = e.2.max(st.saturating_add(rt));
    }
    acc.into_iter()
        .map(|(pid, (bps_sum, cnt, total))| {
            let bps = if cnt > 0 { bps_sum / cnt as u64 } else { 0 };
            (pid, (bps, total))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use find_stutter_core::compare::save_window_snapshot_to;

    // C23: 参数解析支持 --a/--b 快捷方式与 --group NAME=SPEC 任意多组
    #[test]
    fn c23_parse_multi_group_specs_and_durations() {
        let groups = parse_group_specs(
            &["chrome".into(), "edge".into()],
            &["code".into()],
            &["C=docker".into(), "C=wsl".into(), "D=pid:1234".into()],
        )
        .unwrap();
        assert_eq!(groups.len(), 4);
        assert_eq!(groups[0], ("A".into(), vec!["chrome".into(), "edge".into()]));
        assert_eq!(groups[1], ("B".into(), vec!["code".into()]));
        assert_eq!(groups[2], ("C".into(), vec!["docker".into(), "wsl".into()]));
        assert_eq!(groups[3], ("D".into(), vec!["pid:1234".into()]));

        assert_eq!(parse_duration_arg("5").unwrap(), Duration::from_secs(5));
        assert_eq!(parse_duration_arg("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(
            parse_duration_arg("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(parse_duration_arg("1m").unwrap(), Duration::from_secs(60));
        assert!(parse_duration_arg("-1s").is_err());
    }

    // C23: 无头 compare 端到端测试（采样当前测试进程自身，输出有效 JSON 且退出码为 0）
    #[test]
    fn c23_headless_compare_self_pid_outputs_structured_json() {
        let my_pid = std::process::id();
        let opts = CompareCliOptions {
            group_a: vec![format!("pid:{my_pid}")],
            group_b: vec![format!("pid:{my_pid}")],
            groups: Vec::new(),
            duration: "200ms".into(),
            interval: "100ms".into(),
            mode: "total".into(),
            series: true,
            from_window: false,
            window_snapshot_path: None,
        };
        let (val, code) = run_compare(&opts).unwrap();
        assert_eq!(code, EXIT_OK);
        assert_eq!(val["ok"], true);
        assert_eq!(val["snapshot"]["source"], "headless");
        assert_eq!(val["snapshot"]["view_mode"], "total");
        assert_eq!(val["snapshot"]["groups"].as_array().unwrap().len(), 2);
        assert!(val["snapshot"]["total"].is_object());
        assert!(val["snapshot"]["diff"].is_object());
    }

    // C23: 未命中任何进程时返回退出码 3 且输出结构化 JSON
    #[test]
    fn c23_headless_compare_unmatched_returns_exit_code_3() {
        let opts = CompareCliOptions {
            group_a: vec!["__definitely_nonexistent_app_xyz_99999__".into()],
            group_b: Vec::new(),
            groups: Vec::new(),
            duration: "100ms".into(),
            interval: "100ms".into(),
            mode: "diff".into(),
            series: false,
            from_window: false,
            window_snapshot_path: None,
        };
        let (val, code) = run_compare(&opts).unwrap();
        assert_eq!(code, EXIT_NO_MATCH);
        assert_eq!(val["ok"], false);
        assert_eq!(val["unmatched"].as_array().unwrap().len(), 1);
    }

    // C23: --from-window 读取对比浮窗快照并逐字段一致
    #[test]
    fn c23_from_window_reads_saved_snapshot() {
        let mut engine = CompareEngine::with_window(60);
        engine.set_groups(vec![
            CompareGroup::new(
                "A",
                vec![CompareTarget {
                    key: "p:1".into(),
                    pid: 1,
                    is_group: false,
                    name: "alpha".into(),
                    app_name: "Alpha".into(),
                    label: "alpha".into(),
                }],
            ),
            CompareGroup::new(
                "B",
                vec![CompareTarget {
                    key: "p:2".into(),
                    pid: 2,
                    is_group: false,
                    name: "beta".into(),
                    app_name: "Beta".into(),
                    label: "beta".into(),
                }],
            ),
        ]);
        engine.push(
            0,
            &[
                CompareSample {
                    key: "p:1".into(),
                    alive: true,
                    cpu_pct: 12.5,
                    private_working_set: 100,
                    commit: 200,
                    net_bps: 300,
                    net_total: 400,
                    disk_bps: 0,
                    pids: vec![1],
                    pid_metrics: vec![],
                },
                CompareSample {
                    key: "p:2".into(),
                    alive: true,
                    cpu_pct: 7.5,
                    private_working_set: 50,
                    commit: 100,
                    net_bps: 100,
                    net_total: 100,
                    disk_bps: 0,
                    pids: vec![2],
                    pid_metrics: vec![],
                },
            ],
        );
        let snap = engine.snapshot("window", CompareViewMode::Total, true, Some(4242));
        let tmp = std::env::temp_dir().join(format!(
            "find-stutter-test-win-snap-{}.json",
            std::process::id()
        ));
        save_window_snapshot_to(&tmp, &snap).unwrap();

        let opts = CompareCliOptions {
            group_a: Vec::new(),
            group_b: Vec::new(),
            groups: Vec::new(),
            duration: "1s".into(),
            interval: "1s".into(),
            mode: "diff".into(),
            series: true,
            from_window: true,
            window_snapshot_path: Some(tmp.clone()),
        };
        let (val, code) = run_compare(&opts).unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(code, EXIT_OK);
        assert_eq!(val["ok"], true);
        assert_eq!(val["snapshot"]["source"], "window");
        assert_eq!(val["snapshot"]["window_pid"], 4242);
        assert_eq!(val["snapshot"]["total"]["current"]["cpu_pct"], 20.0);
        assert_eq!(val["snapshot"]["diff"]["current"]["cpu_pct"], 5.0);
    }

    // C23/C8: 按名称匹配排除 CLI 自身进程，且不把已精确归属其他组的独立服务误判进来
    #[test]
    fn c23_c8_excludes_self_pid_and_independent_service_boundary() {
        let rows = vec![
            TableProcess {
                pid: 100,
                parent_pid: 1,
                name: "find-stutter.exe".into(),
                ..TableProcess::default()
            },
            TableProcess {
                pid: 200,
                parent_pid: 100,
                name: "find-stutter.exe".into(),
                ..TableProcess::default()
            },
            TableProcess {
                pid: 300,
                parent_pid: 100,
                name: "find-stutter-service.exe".into(),
                ..TableProcess::default()
            },
        ];
        let spec_a = ParsedSpec::parse("find-stutter");
        let spec_b = ParsedSpec::parse("find-stutter-service");
        let claimed: HashSet<u32> = resolve_exact_pids(&rows, &spec_a, 200)
            .into_iter()
            .chain(resolve_exact_pids(&rows, &spec_b, 200))
            .collect();
        let matched_a = resolve_target_pids(&rows, &spec_a, 200, &claimed);
        let matched_b = resolve_target_pids(&rows, &spec_b, 200, &claimed);
        assert_eq!(matched_a, vec![100]);
        assert_eq!(matched_b, vec![300]);

        let rows_only_svc = vec![rows[2].clone()];
        let claimed_svc: HashSet<u32> =
            resolve_exact_pids(&rows_only_svc, &spec_b, 200).into_iter().collect();
        let unmatched_gui = resolve_target_pids(&rows_only_svc, &spec_a, 200, &claimed_svc);
        assert!(unmatched_gui.is_empty());
    }
}
