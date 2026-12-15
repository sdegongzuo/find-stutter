//! C2: 把本机已经采到的进程、异常、分钟曲线和卡顿读成一份可追溯的诊断。
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::resource_history::decode_minute;
use crate::resource_store::{self, TrendRequest};
use crate::resource_trend::TrendMetric;
use chrono::{DateTime, Utc};
use rusqlite::types::{Value as SqlValue, ValueRef};
use rusqlite::Connection;
use serde_json::{json, Map, Value};

// C2: 异常前后各两分钟的系统采样，按真实采样时刻对齐。
const AROUND_MS: i64 = 120_000;
const SIMILAR_RUNTIME_RATIO: f64 = 1.5;

type Record = Map<String, Value>;

#[derive(Clone, Debug)]
pub struct InvestigateQuery {
    pub name: Option<String>,
    pub pid: Option<u32>,
    pub instance_id: Option<i64>,
    pub event_id: Option<i64>,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub metric: String,
}

impl Default for InvestigateQuery {
    fn default() -> Self {
        Self {
            name: None,
            pid: None,
            instance_id: None,
            event_id: None,
            from_ms: None,
            to_ms: None,
            metric: "commit".to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Level {
    ConfirmedFact,
    ReasonableInference,
    SuspectedAnomaly,
    InsufficientEvidence,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Self::ConfirmedFact => "confirmed_fact",
            Self::ReasonableInference => "reasonable_inference",
            Self::SuspectedAnomaly => "suspected_anomaly",
            Self::InsufficientEvidence => "insufficient_evidence",
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ParentLink {
    Resolved(i64),
    Unknown,
    NotInDb,
    Ambiguous,
}

#[derive(Clone, Debug)]
struct Instance {
    id: i64,
    pid: i64,
    created_at: i64,
    generation: i64,
    creation_known: bool,
    name: String,
    parent_pid: Option<i64>,
    parent_created_at: Option<i64>,
    parent_known: bool,
    first_seen: i64,
    last_seen: i64,
    exe_path: Option<String>,
    file_version: Option<String>,
    role: Option<String>,
    framework: Option<String>,
    meta_present: bool,
}

#[derive(Clone, Debug, Default)]
struct MetricNums {
    start: Option<i64>,
    peak: Option<i64>,
    end: Option<i64>,
    peak_ms: Option<i64>,
    growth: Option<i64>,
    released: Option<i64>,
    released_on_exit: Option<i64>,
    tree_peak: Option<i64>,
    tree_peak_ms: Option<i64>,
}

#[derive(Clone, Debug)]
struct ActorFact {
    event_id: i64,
    instance_id: i64,
    subject: bool,
    exited: bool,
    recovered: bool,
    commit: MetricNums,
    handles: MetricNums,
    threads: MetricNums,
    ws: MetricNums,
    private_ws: MetricNums,
    cpu_peak_x100: Option<i64>,
}

#[derive(Clone, Debug)]
struct EventFact {
    id: i64,
    started_ms: i64,
    triggered_ms: i64,
    ended_ms: Option<i64>,
    status: String,
    unattributed_handles: Option<i64>,
}

struct Cycle {
    root: i64,
    members: Vec<i64>,
}

pub fn investigate_json(conn: &rusqlite::Connection, q: &InvestigateQuery) -> anyhow::Result<serde_json::Value> {
    let requested = q.metric.trim();
    let (metric, metric_error) = match TrendMetric::parse(if requested.is_empty() { "commit" } else { requested }) {
        Some(m) => (m.as_str().to_string(), None),
        None => (String::new(), Some(format!("不认识的指标 {requested}"))),
    };
    let instances = load_instances(conn)?;
    let parents = parent_links(&instances);
    let actors = load_actors(conn)?;
    let events = load_events(conn)?;
    let by_id = index_instances(&instances);

    let mut conclusions = Vec::new();
    let request_window = match (q.from_ms, q.to_ms) {
        (Some(from), Some(to)) if from <= to => Some((from, to)),
        (Some(from), Some(to)) => {
            conclusions.push(conclude(
                Level::InsufficientEvidence,
                format!("查询时间 {from} 晚于 {to}，这段范围没有使用"),
                &[],
                &[],
                &[],
                None,
                "none",
                &[],
            ));
            None
        }
        _ => None,
    };

    let early_chain = match q.event_id {
        Some(id) if resource_store::tables_ready(conn) => Some(load_chain(conn, id)),
        Some(id) => Some(json!({
            "ok": false,
            "found": false,
            "id": id,
            "error": "resource tables are not initialized",
        })),
        None => None,
    };
    let early_ids = early_chain.as_ref().map(chain_instance_ids).unwrap_or_default();

    let selection = select_focus(q, &instances, &actors, &early_ids, &metric);
    if !has_target(q) {
        conclusions.push(conclude(
            Level::InsufficientEvidence,
            "没有指定进程名、pid、实例或异常事件".to_string(),
            &[],
            &[],
            &[],
            request_window,
            "none",
            &["process_instances"],
        ));
    } else if selection.focus_id.is_none() {
        conclusions.push(conclude(
            Level::InsufficientEvidence,
            selection
                .empty_reason
                .clone()
                .unwrap_or_else(|| "没有对得上的进程实例".to_string()),
            &[],
            q.event_id.iter().copied().collect::<Vec<_>>().as_slice(),
            &[],
            request_window,
            "none",
            &["process_instances"],
        ));
    }

    let focus = selection.focus_id.and_then(|id| by_id.get(&id).copied());
    let app = focus.map(|inst| app_of(inst, &by_id, &parents));
    let mut cycles = Vec::new();
    let mut member_ids: Vec<i64> = Vec::new();
    if let Some(app) = &app {
        let identity = identity_ids(&instances, &app.name, app.exe.as_deref());
        cycles = build_cycles(&identity, &instances, &parents);
        let mut seen = BTreeSet::new();
        for cycle in &cycles {
            for id in &cycle.members {
                seen.insert(*id);
            }
        }
        member_ids = seen.into_iter().collect();
    }

    let event_id = if q.event_id.is_some() {
        q.event_id
    } else {
        choose_event(&events, &actors, &member_ids, request_window)
    };
    let chain = if q.event_id.is_some() {
        early_chain
    } else if let Some(id) = event_id {
        if resource_store::tables_ready(conn) {
            Some(load_chain(conn, id))
        } else {
            Some(json!({"ok": false, "found": false, "id": id}))
        }
    } else {
        None
    };

    let chain_window = chain.as_ref().and_then(chain_span);
    let anomaly = if chain_window.is_some() { chain_window } else { request_window };
    let window_basis = if chain_window.is_some() {
        "event"
    } else if request_window.is_some() {
        "request"
    } else {
        "none"
    };

    if let Some(inst) = focus {
        if let Some(eid) = q.event_id {
            if !early_ids.is_empty() && !early_ids.contains(&inst.id) && !member_ids.iter().any(|id| early_ids.contains(id)) {
                conclusions.push(conclude(
                    Level::ConfirmedFact,
                    format!("实例 {} 不在异常 {eid} 的参与者里", inst.id),
                    &[inst.id],
                    &[eid],
                    &[],
                    anomaly,
                    "none",
                    &["resource_anomaly_actors", "process_instances"],
                ));
            }
        }
    }

    let identity_json = process_identity(q, focus, &instances, &parents, &by_id, &selection, &member_ids);
    if let Some(note) = identity_json.get("pid_reuse_claim").and_then(|v| v.as_str()) {
        let ids = member_ids.clone();
        conclusions.push(conclude(
            Level::ConfirmedFact,
            note.to_string(),
            &ids,
            &[],
            &[],
            anomaly.or(request_window),
            "none",
            &["process_instances"],
        ));
    }
    let (launch_json, launch_notes) = launch_cycles(
        &cycles,
        &instances,
        &by_id,
        &parents,
        &actors,
        &metric,
        metric_error.as_deref(),
        request_window,
    );
    conclusions.extend(launch_notes);

    let (lifecycle_json, trend_json, life_notes) = lifecycle_and_trend(
        conn,
        q,
        focus,
        &metric,
        metric_error.as_deref(),
        event_id,
        chain.as_ref(),
        anomaly,
        request_window,
        &events,
        &actors,
        &member_ids,
    )?;
    conclusions.extend(life_notes);

    let (usage_json, usage_notes) = usage_context(conn, anomaly, &instances, &member_ids)?;
    conclusions.extend(usage_notes);

    let (impact_json, impact_notes) = system_and_stutter(
        conn,
        anomaly,
        window_basis,
        &metric,
        focus,
        &member_ids,
        &instances,
        &actors,
        &events,
        event_id,
    )?;
    conclusions.extend(impact_notes);

    let (deep_json, deep_notes) = deep_attribution(conn, anomaly, focus, &instances, &member_ids)?;
    conclusions.extend(deep_notes);

    let found = focus.is_some();
    Ok(json!({
        "ok": true,
        "query": "investigate",
        "found": found,
        "request": {
            "name": q.name,
            "pid": q.pid,
            "instance_id": q.instance_id,
            "event_id": q.event_id,
            "from_ms": q.from_ms,
            "to_ms": q.to_ms,
            "metric": q.metric,
            "metric_used": if metric.is_empty() { Value::Null } else { json!(metric) },
            "metric_error": metric_error,
        },
        "unit": unit_of(&metric),
        "anomaly_window": window_json(anomaly),
        "window_basis": window_basis,
        "process_identity": identity_json,
        "launch_cycles": launch_json,
        "lifecycle": lifecycle_json,
        "trend": trend_json,
        "usage_context": usage_json,
        "system_impact_and_stutter": impact_json,
        "deep_attribution": deep_json,
        "conclusions": conclusions,
    }))
}

fn conclude(
    level: Level,
    claim: String,
    instance_ids: &[i64],
    event_ids: &[i64],
    stutter_ids: &[i64],
    time_range: Option<(i64, i64)>,
    precision: &str,
    tables: &[&str],
) -> Value {
    let mut ids = instance_ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let mut events = event_ids.to_vec();
    events.sort_unstable();
    events.dedup();
    let mut stutters = stutter_ids.to_vec();
    stutters.sort_unstable();
    stutters.dedup();
    json!({
        "level": level.as_str(),
        "claim": claim,
        "evidence_refs": {
            "instance_id": ids.first().copied(),
            "instance_ids": ids,
            "event_ids": events,
            "stutter_ids": stutters,
            "time_range": time_range.map(|(from_ms, to_ms)| json!({"from_ms": from_ms, "to_ms": to_ms})).unwrap_or(Value::Null),
            "precision": precision,
            "source_tables": tables,
        },
    })
}

fn window_json(window: Option<(i64, i64)>) -> Value {
    match window {
        Some((from_ms, to_ms)) => json!({
            "from_ms": from_ms,
            "to_ms": to_ms,
            "from": ms_text(from_ms),
            "to": ms_text(to_ms),
        }),
        None => Value::Null,
    }
}

fn has_target(q: &InvestigateQuery) -> bool {
    q.instance_id.is_some()
        || q.pid.is_some()
        || q.event_id.is_some()
        || q.name.as_deref().is_some_and(|s| !s.trim().is_empty())
}

fn name_needle(q: &InvestigateQuery) -> Option<&str> {
    q.name.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

struct Selection {
    focus_id: Option<i64>,
    seed_ids: Vec<i64>,
    ambiguous: bool,
    empty_reason: Option<String>,
    event_contains_target: Option<bool>,
}

fn select_focus(
    q: &InvestigateQuery,
    instances: &[Instance],
    actors: &[ActorFact],
    event_members: &HashSet<i64>,
    metric: &str,
) -> Selection {
    if !has_target(q) {
        return Selection {
            focus_id: None,
            seed_ids: Vec::new(),
            ambiguous: false,
            empty_reason: Some("没有指定要查的对象".into()),
            event_contains_target: None,
        };
    }
    let mut seeds: Vec<&Instance> = if q.instance_id.is_some() || q.pid.is_some() || name_needle(q).is_some() {
        instances.iter().filter(|inst| filters_match(inst, q)).collect()
    } else {
        Vec::new()
    };
    let mut event_contains_target = None;
    if q.event_id.is_some() {
        if seeds.is_empty() && q.instance_id.is_none() && q.pid.is_none() && name_needle(q).is_none() {
            seeds = instances.iter().filter(|inst| event_members.contains(&inst.id)).collect();
        } else if q.instance_id.is_none() && !event_members.is_empty() {
            let hit: Vec<&Instance> = seeds.iter().copied().filter(|inst| event_members.contains(&inst.id)).collect();
            event_contains_target = Some(!hit.is_empty());
            if !hit.is_empty() {
                seeds = hit;
            }
        } else if let Some(id) = q.instance_id {
            event_contains_target = Some(event_members.contains(&id));
        }
    }
    if q.instance_id.is_some() && seeds.is_empty() {
        return Selection {
            focus_id: None,
            seed_ids: Vec::new(),
            ambiguous: false,
            empty_reason: Some("给出的实例号不在 process_instances 里".into()),
            event_contains_target,
        };
    }
    if seeds.is_empty() {
        let reason = if q.event_id.is_some() && name_needle(q).is_none() && q.pid.is_none() {
            "这次异常里没有能对上进程实例的参与者".to_string()
        } else {
            "没有对得上的进程实例".to_string()
        };
        return Selection {
            focus_id: None,
            seed_ids: Vec::new(),
            ambiguous: false,
            empty_reason: Some(reason),
            event_contains_target,
        };
    }
    let names: BTreeSet<String> = seeds.iter().map(|inst| inst.name.to_ascii_lowercase()).collect();
    let focus = pick_focus(&seeds, actors, q.event_id, metric);
    Selection {
        focus_id: focus.map(|inst| inst.id),
        seed_ids: seeds.iter().map(|inst| inst.id).collect(),
        ambiguous: names.len() > 1,
        empty_reason: None,
        event_contains_target,
    }
}

fn filters_match(inst: &Instance, q: &InvestigateQuery) -> bool {
    if let Some(id) = q.instance_id {
        if inst.id != id {
            return false;
        }
    }
    if let Some(pid) = q.pid {
        if inst.pid != i64::from(pid) {
            return false;
        }
    }
    if let Some(needle) = name_needle(q) {
        let name_ok = contains_ignore(&inst.name, needle);
        let exe_ok = inst.exe_path.as_deref().is_some_and(|path| {
            contains_ignore(path, needle) || contains_ignore(file_name(path), needle)
        });
        if !name_ok && !exe_ok {
            return false;
        }
    }
    true
}

fn pick_focus<'a>(
    seeds: &[&'a Instance],
    actors: &[ActorFact],
    event_id: Option<i64>,
    metric: &str,
) -> Option<&'a Instance> {
    if let Some(eid) = event_id {
        if let Some(inst) = seeds.iter().copied().find(|inst| {
            actors.iter().any(|actor| actor.event_id == eid && actor.instance_id == inst.id && actor.subject)
        }) {
            return Some(inst);
        }
        let ranked = seeds.iter().copied().max_by_key(|inst| {
            let growth = actors
                .iter()
                .filter(|actor| actor.event_id == eid && actor.instance_id == inst.id)
                .filter_map(|actor| actor.metric(metric).growth)
                .max()
                .unwrap_or(i64::MIN);
            (growth, inst.last_seen, inst.id)
        });
        if ranked.is_some() && seeds.len() > 1 {
            return ranked;
        }
    }
    seeds.iter().copied().max_by_key(|inst| (inst.last_seen, inst.id))
}

struct AppId {
    name: String,
    exe: Option<String>,
}

fn app_of(focus: &Instance, by_id: &HashMap<i64, &Instance>, parents: &HashMap<i64, ParentLink>) -> AppId {
    let top = top_same_identity(focus.id, by_id, parents);
    let inst = by_id.get(&top).copied().unwrap_or(focus);
    AppId {
        name: inst.name.clone(),
        exe: inst.exe_path.clone().filter(|s| !s.is_empty()),
    }
}

fn top_same_identity(id: i64, by_id: &HashMap<i64, &Instance>, parents: &HashMap<i64, ParentLink>) -> i64 {
    let mut cur = id;
    for _ in 0..64 {
        let Some(ParentLink::Resolved(parent)) = parents.get(&cur).copied() else {
            break;
        };
        if parent == cur {
            break;
        }
        let (Some(child), Some(parent_inst)) = (by_id.get(&cur), by_id.get(&parent)) else {
            break;
        };
        if !same_identity(child, parent_inst) {
            break;
        }
        cur = parent;
    }
    cur
}

fn same_identity(a: &Instance, b: &Instance) -> bool {
    a.name.eq_ignore_ascii_case(&b.name)
        || match (a.exe_path.as_deref(), b.exe_path.as_deref()) {
            (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() => x.eq_ignore_ascii_case(y),
            _ => false,
        }
}

fn identity_ids(instances: &[Instance], name: &str, exe: Option<&str>) -> Vec<i64> {
    instances
        .iter()
        .filter(|inst| {
            inst.name.eq_ignore_ascii_case(name)
                || exe.is_some_and(|exe| inst.exe_path.as_deref().is_some_and(|path| path.eq_ignore_ascii_case(exe)))
        })
        .map(|inst| inst.id)
        .collect()
}

fn build_cycles(identity: &[i64], instances: &[Instance], parents: &HashMap<i64, ParentLink>) -> Vec<Cycle> {
    let idset: HashSet<i64> = identity.iter().copied().collect();
    let mut children_of: HashMap<i64, Vec<i64>> = HashMap::new();
    for inst in instances {
        if let Some(ParentLink::Resolved(parent)) = parents.get(&inst.id).copied() {
            children_of.entry(parent).or_default().push(inst.id);
        }
    }
    let mut roots: Vec<&Instance> = instances
        .iter()
        .filter(|inst| idset.contains(&inst.id))
        .filter(|inst| match parents.get(&inst.id).copied() {
            Some(ParentLink::Resolved(parent)) if idset.contains(&parent) => false,
            _ => true,
        })
        .collect();
    roots.sort_by_key(|inst| (inst.first_seen, inst.created_at, inst.generation, inst.id));
    roots
        .into_iter()
        .map(|root| Cycle {
            root: root.id,
            members: descendants(root.id, &children_of),
        })
        .collect()
}

fn descendants(root: i64, children_of: &HashMap<i64, Vec<i64>>) -> Vec<i64> {
    let mut out = vec![root];
    let mut seen = HashSet::from([root]);
    let mut index = 0;
    while index < out.len() {
        if let Some(kids) = children_of.get(&out[index]) {
            let mut kids = kids.clone();
            kids.sort_unstable();
            for kid in kids {
                if seen.insert(kid) {
                    out.push(kid);
                }
            }
        }
        index += 1;
    }
    out
}

fn choose_event(
    events: &[EventFact],
    actors: &[ActorFact],
    members: &[i64],
    request: Option<(i64, i64)>,
) -> Option<i64> {
    if members.is_empty() {
        return None;
    }
    let member_set: HashSet<i64> = members.iter().copied().collect();
    let mut hits: Vec<&EventFact> = events
        .iter()
        .filter(|event| actors.iter().any(|actor| actor.event_id == event.id && member_set.contains(&actor.instance_id)))
        .filter(|event| match request {
            Some((from, to)) => ranges_overlap(event.started_ms, event.ended_ms, from, to),
            None => true,
        })
        .collect();
    hits.sort_by_key(|event| (event.triggered_ms, event.id));
    hits.last().map(|event| event.id)
}

fn ranges_overlap(start: i64, end: Option<i64>, from: i64, to: i64) -> bool {
    start < to && end.unwrap_or(i64::MAX) > from
}

fn process_identity(
    q: &InvestigateQuery,
    focus: Option<&Instance>,
    instances: &[Instance],
    parents: &HashMap<i64, ParentLink>,
    by_id: &HashMap<i64, &Instance>,
    selection: &Selection,
    members: &[i64],
) -> Value {
    let meta = meta_flags(instances);
    let mut reuse = Vec::new();
    let mut by_pid: BTreeMap<i64, Vec<&Instance>> = BTreeMap::new();
    for id in members {
        if let Some(inst) = by_id.get(id) {
            by_pid.entry(inst.pid).or_default().push(*inst);
        }
    }
    let mut reuse_claim = None;
    for (pid, group) in &by_pid {
        let mut keys: BTreeSet<(i64, i64)> = BTreeSet::new();
        for inst in group {
            keys.insert((inst.created_at, inst.generation));
        }
        if keys.len() < 2 {
            continue;
        }
        let rows: Vec<Value> = group
            .iter()
            .map(|inst| {
                json!({
                    "instance_id": inst.id,
                    "created_at": inst.created_at,
                    "generation": inst.generation,
                    "name": inst.name,
                })
            })
            .collect();
        reuse.push(json!({"pid": pid, "instances": rows}));
    }
    if let Some(first) = reuse.first() {
        if let Some(pid) = first.get("pid").and_then(|v| v.as_i64()) {
            reuse_claim = Some(format!(
                "pid {pid} 对应多个 (created_at, generation)，这些启动已按实例分开"
            ));
        }
    }
    let focus_json = focus.map(|inst| instance_json(inst, parents.get(&inst.id).copied().unwrap_or(ParentLink::Unknown))).unwrap_or(Value::Null);
    json!({
        "match_rule": "name 按进程名或可执行文件名大小写不敏感包含。pid、instance_id 按给定值精确匹配。实例之间用 (pid, created_at, generation) 区分，同一个 pid 不会并成一条。",
        "meta_columns": meta,
        "focus": focus_json,
        "ambiguous_name": selection.ambiguous,
        "seed_instance_ids": selection.seed_ids,
        "event_contains_target": selection.event_contains_target,
        "pid_reuse": reuse,
        "pid_reuse_claim": reuse_claim,
        "requested_event_id": q.event_id,
        "instance_count_loaded": instances.len(),
    })
}

fn meta_flags(instances: &[Instance]) -> Value {
    let present = instances.iter().any(|inst| inst.meta_present);
    json!({
        "exe_path": present,
        "file_version": present,
        "role": present,
        "framework": present,
    })
}

fn instance_json(inst: &Instance, link: ParentLink) -> Value {
    json!({
        "instance_id": inst.id,
        "pid": inst.pid,
        "created_at": inst.created_at,
        "generation": inst.generation,
        "creation_known": inst.creation_known,
        "created_at_text": filetime_text(inst.created_at, inst.creation_known),
        "name": inst.name,
        "exe_path": inst.exe_path,
        "file_version": inst.file_version,
        "role": inst.role,
        "framework": inst.framework,
        "role_match": role_match(inst, link),
        "parent_instance_id": match link {
            ParentLink::Resolved(id) => json!(id),
            _ => Value::Null,
        },
        "parent_link": match link {
            ParentLink::Resolved(_) => "resolved",
            ParentLink::Unknown => "unknown",
            ParentLink::NotInDb => "not_in_db",
            ParentLink::Ambiguous => "ambiguous",
        },
        "first_seen_ms": inst.first_seen,
        "last_seen_ms": inst.last_seen,
        "runtime_ms": runtime_ms(inst),
    })
}

fn role_match(inst: &Instance, link: ParentLink) -> &'static str {
    if inst.role.as_ref().is_some_and(|role| !role.is_empty()) {
        return "stored";
    }
    match link {
        ParentLink::Resolved(_) | ParentLink::Unknown => "inferred_by_structure",
        ParentLink::NotInDb | ParentLink::Ambiguous => "unknown",
    }
}

fn runtime_ms(inst: &Instance) -> Option<i64> {
    (inst.last_seen >= inst.first_seen).then_some(inst.last_seen - inst.first_seen)
}

fn launch_cycles(
    cycles: &[Cycle],
    instances: &[Instance],
    by_id: &HashMap<i64, &Instance>,
    parents: &HashMap<i64, ParentLink>,
    actors: &[ActorFact],
    metric: &str,
    metric_error: Option<&str>,
    request: Option<(i64, i64)>,
) -> (Value, Vec<Value>) {
    let mut notes = Vec::new();
    let cycle_count = cycles.len();
    // C2: 历史启动少于 3 次时不编造正常基线。
    let baseline_status = if cycle_count < 3 { "insufficient_samples" } else { "observed" };
    let mut cycle_json = Vec::new();
    let mut known_peaks: Vec<i64> = Vec::new();
    let mut version_peaks: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let mut unknown_versions = 0usize;
    for cycle in cycles {
        let Some(root) = by_id.get(&cycle.root).copied() else { continue };
        let member_refs: Vec<&Instance> = cycle.members.iter().filter_map(|id| by_id.get(id).copied()).collect();
        let facts = cycle_metric(&member_refs, actors, metric, metric_error);
        if let Some(peak) = facts.highest {
            known_peaks.push(peak.value);
            match root.file_version.clone() {
                Some(version) => version_peaks.entry(version).or_default().push(peak.value),
                None => unknown_versions += 1,
            }
        } else if root.file_version.is_none() {
            unknown_versions += 1;
        }
        let residuals = residual_json(root, &member_refs, actors);
        let in_request = request.map(|(from, to)| ranges_overlap(root.first_seen, Some(root.last_seen), from, to));
        cycle_json.push(json!({
            "root": instance_json(root, parents.get(&root.id).copied().unwrap_or(ParentLink::Unknown)),
            "members": member_refs.iter().map(|inst| instance_json(inst, parents.get(&inst.id).copied().unwrap_or(ParentLink::Unknown))).collect::<Vec<_>>(),
            "file_version": root.file_version,
            "runtime_ms": runtime_ms(root),
            "in_request_window": in_request,
            "metric": facts.json,
            "residuals": residuals,
        }));
        if !residuals.is_empty() {
            let child = residuals[0].get("instance_id").and_then(|v| v.as_i64()).unwrap_or(root.id);
            notes.push(conclude(
                Level::ReasonableInference,
                format!(
                    "根实例 {} 最后一次被看到是 {}，子实例 {child} 在那之后仍有采样，视为残留进程",
                    root.id, root.last_seen
                ),
                &[root.id, child],
                &[],
                &[],
                request,
                "none",
                &["process_instances"],
            ));
        }
    }
    let similar = similar_pairs(&cycle_json);
    let same_version: Vec<Value> = version_peaks
        .iter()
        .filter(|(_, peaks)| peaks.len() >= 2)
        .map(|(version, peaks)| json!({"file_version": version, "peaks": peaks, "use_as_baseline": false}))
        .collect();
    let different_version: Vec<Value> = if version_peaks.len() >= 2 {
        version_peaks
            .iter()
            .map(|(version, peaks)| {
                json!({
                    "file_version": version,
                    "peaks": peaks,
                    "highest_peak": peaks.iter().copied().max(),
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    let intervals = recurrence(&cycle_json);
    let median = if cycle_count >= 3 { median_i64(&known_peaks) } else { None };
    if baseline_status == "insufficient_samples" {
        notes.push(conclude(
            Level::InsufficientEvidence,
            format!("这个应用有 {cycle_count} 次启动记录，少于 3 次，没有足够样本形成基线"),
            &cycles.iter().map(|c| c.root).collect::<Vec<_>>(),
            &[],
            &[],
            request,
            "none",
            &["process_instances"],
        ));
    } else {
        notes.push(conclude(
            Level::ConfirmedFact,
            format!("这个应用有 {cycle_count} 次启动记录。各次峰值按各自时刻列出，不同时刻的峰值没有相加"),
            &cycles.iter().map(|c| c.root).collect::<Vec<_>>(),
            &[],
            &[],
            request,
            "none",
            &["process_instances", "resource_anomaly_actors"],
        ));
    }
    if !different_version.is_empty() {
        notes.push(conclude(
            Level::ConfirmedFact,
            "不同文件版本的峰值分开列出，各自保留自己的峰值时刻".to_string(),
            &cycles.iter().map(|c| c.root).collect::<Vec<_>>(),
            &[],
            &[],
            request,
            "none",
            &["process_instances", "resource_anomaly_actors"],
        ));
    }
    let body = json!({
        "cycle_count": cycle_count,
        "baseline_status": baseline_status,
        "baseline_note": if cycle_count < 3 {
            "历史启动周期少于 3 次，这里不给出基线"
        } else {
            "已观测启动达到 3 次。observed_median_peak 是这些峰值的中位数，用来描述已看到的记录"
        },
        "use_as_baseline": false,
        "observed_median_peak": median,
        "similar_runtime_rule": "两段运行时长都有记录，且较长的一段不超过较短一段的 1.5 倍",
        "similar_runtime_max_ratio": SIMILAR_RUNTIME_RATIO,
        "similar_runtime_pairs": similar,
        "same_version": same_version,
        "different_version": different_version,
        "version_unknown_cycles": unknown_versions,
        "recurrence_intervals_ms": intervals,
        "recurrence_note": if cycle_count < 3 {
            "启动次数少于 3，复现间隔只列出读到的差值，不判断这个间隔算不算异常"
        } else {
            "复现间隔是相邻两次根进程 first_seen_ms 的差"
        },
        "peak_sum_policy": "各进程、各启动的峰值保持分开。没有同一采样时刻的树峰值时，simultaneous_peak 为 null",
        "cycles": cycle_json,
    });
    (body, notes)
}

struct PeakAt {
    value: i64,
    at: Option<i64>,
    instance_id: i64,
}

struct CycleMetric {
    json: Value,
    highest: Option<PeakAt>,
}

fn cycle_metric(members: &[&Instance], actors: &[ActorFact], metric: &str, metric_error: Option<&str>) -> CycleMetric {
    if let Some(err) = metric_error {
        return CycleMetric {
            json: json!({"error": err, "simultaneous_peak": null, "simultaneous_peak_basis": "unaligned_not_summed"}),
            highest: None,
        };
    }
    if metric.is_empty() {
        return CycleMetric {
            json: json!({"simultaneous_peak": null, "simultaneous_peak_basis": "unaligned_not_summed"}),
            highest: None,
        };
    }
    let ids: HashSet<i64> = members.iter().map(|inst| inst.id).collect();
    let mut per_instance = Vec::new();
    let mut highest: Option<PeakAt> = None;
    let mut tree: Option<PeakAt> = None;
    let mut exit_parts = Vec::new();
    for inst in members {
        let rows: Vec<&ActorFact> = actors.iter().filter(|actor| actor.instance_id == inst.id && ids.contains(&actor.instance_id)).collect();
        let nums: Vec<MetricNums> = rows.iter().map(|actor| actor.metric(metric)).collect();
        let peak = best_peak(inst.id, nums.iter().map(|n| (n.peak, n.peak_ms)));
        let tree_peak = best_peak(inst.id, nums.iter().map(|n| (n.tree_peak, n.tree_peak_ms)));
        if let Some(peak) = &peak {
            if highest.as_ref().is_none_or(|cur| peak.value > cur.value) {
                highest = Some(PeakAt { value: peak.value, at: peak.at, instance_id: inst.id });
            }
        }
        if let Some(tree_peak) = &tree_peak {
            if tree.as_ref().is_none_or(|cur| tree_peak.value > cur.value) {
                tree = Some(PeakAt { value: tree_peak.value, at: tree_peak.at, instance_id: inst.id });
            }
        }
        let exit_release = nums.iter().filter_map(|n| n.released_on_exit).max();
        if exit_release.is_some() {
            exit_parts.push(exit_release);
        }
        per_instance.push(json!({
            "instance_id": inst.id,
            "pid": inst.pid,
            "created_at": inst.created_at,
            "generation": inst.generation,
            "name": inst.name,
            "peak": peak.as_ref().map(|p| p.value),
            "peak_ms": peak.as_ref().and_then(|p| p.at),
            "growth": nums.iter().filter_map(|n| n.growth).max(),
            "released_on_exit": exit_release,
        }));
    }
    let exit_sum = sum_known(exit_parts.into_iter().flatten());
    let (simultaneous, basis) = match &tree {
        Some(peak) => (json!(peak.value), "aligned_tree_peak"),
        None => (Value::Null, "unaligned_not_summed"),
    };
    CycleMetric {
        highest: highest.as_ref().map(|p| PeakAt { value: p.value, at: p.at, instance_id: p.instance_id }),
        json: json!({
            "name": metric,
            "unit": if metric == "cpu" { "percent_times_100" } else { unit_of(metric) },
            "per_instance": per_instance,
            "highest_single_process_peak": highest.as_ref().map(|p| json!({
                "value": p.value,
                "peak_ms": p.at,
                "instance_id": p.instance_id,
            })).unwrap_or(Value::Null),
            "simultaneous_peak": simultaneous,
            "simultaneous_peak_ms": tree.as_ref().and_then(|p| p.at),
            "simultaneous_peak_basis": basis,
            "exit_release": exit_sum,
            "exit_release_basis": "每个实例取自己的最大退出释放量，再跨实例相加。这是释放量合计，不是同时峰值",
        }),
    }
}

fn best_peak(instance_id: i64, peaks: impl Iterator<Item = (Option<i64>, Option<i64>)>) -> Option<PeakAt> {
    let mut best: Option<PeakAt> = None;
    for (value, at) in peaks {
        let Some(value) = value else { continue };
        let replace = match &best {
            None => true,
            Some(cur) => value > cur.value,
        };
        if replace {
            best = Some(PeakAt { value, at, instance_id });
        }
    }
    best
}

fn residual_json(root: &Instance, members: &[&Instance], actors: &[ActorFact]) -> Vec<Value> {
    let root_marked_exited = actors.iter().any(|actor| actor.instance_id == root.id && actor.exited);
    let mut out = Vec::new();
    for inst in members {
        if inst.id == root.id {
            continue;
        }
        let child_flags: Vec<bool> = actors.iter().filter(|actor| actor.instance_id == inst.id).map(|actor| actor.exited).collect();
        let seen_after_root = inst.last_seen > root.last_seen;
        let child_not_exited = root_marked_exited && child_flags.iter().any(|exited| !exited);
        if seen_after_root || child_not_exited {
            out.push(json!({
                "instance_id": inst.id,
                "pid": inst.pid,
                "created_at": inst.created_at,
                "generation": inst.generation,
                "name": inst.name,
                "last_seen_ms": inst.last_seen,
                "root_last_seen_ms": root.last_seen,
                "seen_after_root": seen_after_root,
                "root_marked_exited": root_marked_exited,
                "child_marked_still_alive": child_not_exited,
            }));
        }
    }
    out
}

fn similar_pairs(cycles: &[Value]) -> Vec<Value> {
    let mut pairs = Vec::new();
    for i in 0..cycles.len() {
        for j in (i + 1)..cycles.len() {
            let left = cycles[i].get("runtime_ms").and_then(|v| v.as_i64());
            let right = cycles[j].get("runtime_ms").and_then(|v| v.as_i64());
            if !similar_runtime(left, right) {
                continue;
            }
            pairs.push(json!({
                "a_created_at": cycles[i].pointer("/root/created_at"),
                "b_created_at": cycles[j].pointer("/root/created_at"),
                "a_runtime_ms": left,
                "b_runtime_ms": right,
                "a_file_version": cycles[i].get("file_version").cloned().unwrap_or(Value::Null),
                "b_file_version": cycles[j].get("file_version").cloned().unwrap_or(Value::Null),
                "a_peak": cycles[i].pointer("/metric/highest_single_process_peak/value"),
                "b_peak": cycles[j].pointer("/metric/highest_single_process_peak/value"),
                "a_peak_ms": cycles[i].pointer("/metric/highest_single_process_peak/peak_ms"),
                "b_peak_ms": cycles[j].pointer("/metric/highest_single_process_peak/peak_ms"),
            }));
        }
    }
    pairs
}

fn similar_runtime(left: Option<i64>, right: Option<i64>) -> bool {
    let (Some(left), Some(right)) = (left, right) else {
        return false;
    };
    if left < 0 || right < 0 {
        return false;
    }
    let (lo, hi) = if left < right { (left, right) } else { (right, left) };
    if lo == 0 {
        return hi == 0;
    }
    (hi as f64) <= (lo as f64) * SIMILAR_RUNTIME_RATIO
}

fn recurrence(cycles: &[Value]) -> Vec<i64> {
    let mut starts: Vec<i64> = cycles
        .iter()
        .filter_map(|cycle| cycle.pointer("/root/first_seen_ms").and_then(|v| v.as_i64()))
        .collect();
    starts.sort_unstable();
    starts.windows(2).map(|pair| pair[1] - pair[0]).collect()
}

fn median_i64(values: &[i64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Some(sorted[mid] as f64)
    } else {
        Some((sorted[mid - 1] as f64 + sorted[mid] as f64) / 2.0)
    }
}

fn lifecycle_and_trend(
    conn: &Connection,
    q: &InvestigateQuery,
    focus: Option<&Instance>,
    metric: &str,
    metric_error: Option<&str>,
    event_id: Option<i64>,
    chain: Option<&Value>,
    anomaly: Option<(i64, i64)>,
    request: Option<(i64, i64)>,
    events: &[EventFact],
    actors: &[ActorFact],
    members: &[i64],
) -> anyhow::Result<(Value, Value, Vec<Value>)> {
    let mut notes = Vec::new();
    let chain_value = chain.cloned().unwrap_or(Value::Null);
    let found = chain_value.get("found").and_then(|v| v.as_bool()).unwrap_or(false);
    let summary = if found {
        chain_summary(&chain_value, metric, focus.map(|inst| inst.id), members)
    } else {
        json!({
            "available": false,
            "reason": if event_id.is_none() { "没有定位到资源异常事件" } else { "这次异常没有拼出分段链" },
        })
    };
    let event_trend = if let (Some(id), Some(inst)) = (event_id, focus) {
        if metric_error.is_none() && !metric.is_empty() {
            Some(call_trend(conn, Some(id), None, q, inst, metric))
        } else {
            None
        }
    } else {
        None
    };
    let range_window = request.or(anomaly);
    let range_trend = if let (Some((from, to)), Some(inst)) = (range_window, focus) {
        if metric_error.is_none() && !metric.is_empty() {
            Some(call_trend(conn, None, Some((from, to)), q, inst, metric))
        } else {
            None
        }
    } else {
        None
    };
    let (minute_json, minute_points) = minute_coverage(conn, anomaly.or(request), focus.map(|inst| inst.id), events, actors, members)?;
    let event_points = event_trend.as_ref().and_then(|v| v.get("sample_count")).and_then(|v| v.as_u64()).unwrap_or(0);
    let range_points = range_trend.as_ref().and_then(|v| v.get("sample_count")).and_then(|v| v.as_u64()).unwrap_or(0);
    // C2: 精度只反映已经采到的曲线，没有点就是 none。
    let precision = if event_points > 0 {
        "second"
    } else if range_points > 0 || minute_points > 0 {
        "minute"
    } else {
        "none"
    };
    if let Some(err) = metric_error {
        notes.push(conclude(
            Level::InsufficientEvidence,
            err.to_string(),
            &focus.map(|inst| inst.id).into_iter().collect::<Vec<_>>(),
            &event_id.into_iter().collect::<Vec<_>>(),
            &[],
            anomaly,
            "none",
            &[],
        ));
    }
    if let Some(trend) = event_trend.as_ref().filter(|_| event_points > 0).or(range_trend.as_ref().filter(|_| range_points > 0)) {
        if let Some(summary_text) = trend.get("summary").and_then(|v| v.as_str()) {
            let level = match trend.get("evidence_level").and_then(|v| v.as_str()) {
                Some("suspected_anomaly") => Level::SuspectedAnomaly,
                Some("insufficient_evidence") => Level::InsufficientEvidence,
                Some("observed") => Level::ConfirmedFact,
                _ => Level::InsufficientEvidence,
            };
            notes.push(conclude(
                level,
                summary_text.to_string(),
                &focus.map(|inst| inst.id).into_iter().collect::<Vec<_>>(),
                &event_id.into_iter().collect::<Vec<_>>(),
                &[],
                anomaly.or(request),
                precision,
                &["resource_anomaly_series", "resource_minute_blocks"],
            ));
        }
    } else if metric_error.is_none() && focus.is_some() {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "没有秒级曲线，也没有这个进程的分钟采样，看不出涨落".to_string(),
            &focus.map(|inst| inst.id).into_iter().collect::<Vec<_>>(),
            &event_id.into_iter().collect::<Vec<_>>(),
            &[],
            anomaly.or(request),
            "none",
            &["resource_anomaly_series", "resource_minute_blocks"],
        ));
    }
    let event_ids = chain_value
        .get("segment_ids")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_i64()).collect::<Vec<_>>())
        .unwrap_or_else(|| event_id.into_iter().collect());
    if found {
        let growth = summary.pointer("/focus/growth").cloned().unwrap_or(Value::Null);
        let peak = summary.pointer("/focus/peak").cloned().unwrap_or(Value::Null);
        notes.push(conclude(
            Level::ConfirmedFact,
            format!("这次异常链的起点、峰值和增长来自已保存的分段汇总。关注实例的峰值是 {peak}，增长是 {growth}"),
            &focus.map(|inst| inst.id).into_iter().collect::<Vec<_>>(),
            &event_ids,
            &[],
            anomaly,
            "none",
            &["resource_anomaly_events", "resource_anomaly_actors"],
        ));
    }
    let lifecycle = json!({
        "available": found || event_id.is_some(),
        "event_id": event_id,
        "numbers_from": "resource_anomaly_actors",
        "curve_precision": precision,
        "summary": summary,
        "chain": chain_value,
    });
    let trend = json!({
        "precision": precision,
        "event": event_trend.unwrap_or(Value::Null),
        "range": range_trend.unwrap_or(Value::Null),
        "minute_coverage": minute_json,
    });
    Ok((lifecycle, trend, notes))
}

fn call_trend(
    conn: &Connection,
    event_id: Option<i64>,
    range: Option<(i64, i64)>,
    q: &InvestigateQuery,
    focus: &Instance,
    metric: &str,
) -> Value {
    let (from_ms, to_ms) = match range {
        Some((from, to)) => (Some(from), Some(to)),
        None => (None, None),
    };
    let req = TrendRequest {
        event_id,
        from_ms,
        to_ms,
        name: name_needle(q).or(Some(focus.name.as_str())),
        pid: u32::try_from(focus.pid).ok(),
        instance_id: Some(focus.id),
        metric,
    };
    match resource_store::resource_trend_json(conn, &req) {
        Ok(value) => value,
        Err(err) => json!({
            "ok": false,
            "query": "resource_trend",
            "evidence_level": "insufficient_evidence",
            "error": err.to_string(),
        }),
    }
}

fn chain_summary(chain: &Value, metric: &str, focus_id: Option<i64>, members: &[i64]) -> Value {
    let actors = chain.get("actors").and_then(|v| v.as_array());
    let member_set: HashSet<i64> = members.iter().copied().collect();
    let mut contributors = Vec::new();
    let mut focus_view = Value::Null;
    if let Some(actors) = actors {
        for actor in actors {
            let id = actor.pointer("/identity/instance_id").and_then(|v| v.as_i64());
            let view = metric_from_chain_actor(actor, metric);
            let row = json!({
                "instance_id": id,
                "name": actor.pointer("/identity/name"),
                "pid": actor.pointer("/identity/pid"),
                "created_at": actor.pointer("/identity/created_at_100ns"),
                "generation": actor.pointer("/identity/generation"),
                "start": view.start,
                "peak": view.peak,
                "peak_ms": view.peak_ms,
                "end": view.end,
                "growth": view.growth,
                "released": view.released,
                "released_on_exit": view.released_on_exit,
                "exited": actor.get("exited"),
                "recovered": actor.get("recovered"),
                "in_focus_app": id.is_some_and(|id| member_set.contains(&id)),
            });
            if focus_id.is_some() && id == focus_id {
                focus_view = row.clone();
            }
            contributors.push(row);
        }
    }
    contributors.sort_by(|a, b| {
        let ag = a.get("growth").and_then(|v| v.as_i64());
        let bg = b.get("growth").and_then(|v| v.as_i64());
        match (bg, ag) {
            (Some(b), Some(a)) => b.cmp(&a),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        }
    });
    json!({
        "available": true,
        "started_ms": chain.get("started_ms").cloned().unwrap_or(Value::Null),
        "peak_ms": chain.get("peak_ms").cloned().unwrap_or(Value::Null),
        "ended_ms": chain.get("ended_ms").cloned().unwrap_or(Value::Null),
        "duration_ms": chain.get("duration_ms").cloned().unwrap_or(Value::Null),
        "final_status": chain.get("final_status").cloned().unwrap_or(Value::Null),
        "segment_ids": chain.get("segment_ids").cloned().unwrap_or(json!([])),
        "segment_count": chain.get("segment_count").cloned().unwrap_or(json!(0)),
        "focus": focus_view,
        "contributors": contributors,
        "contributor_order": "按该指标的增长量从高到低。没有增长量的排在后面。峰值没有相加",
        "recovered": chain
            .get("actors")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| arr.iter().any(|actor| actor.get("recovered").and_then(|v| v.as_bool()).unwrap_or(false))),
        "exit_release": {
            "sum": sum_known(chain.get("actors").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|actor| {
                let id = actor.pointer("/identity/instance_id").and_then(|v| v.as_i64());
                if focus_id.is_some() && !id.is_some_and(|id| member_set.is_empty() || member_set.contains(&id)) && !member_set.is_empty() {
                    return None;
                }
                metric_from_chain_actor(actor, metric).released_on_exit
            })),
            "basis": "链上各实例退出释放量相加，不是同时峰值",
        },
    })
}

fn metric_from_chain_actor(actor: &Value, metric: &str) -> MetricNums {
    if metric == "cpu" {
        return MetricNums {
            peak: actor.get("cpu_peak_x100").and_then(|v| v.as_i64()),
            ..MetricNums::default()
        };
    }
    let key = match metric {
        "commit" => "commit_bytes",
        "handles" => "handles",
        "threads" => "threads",
        "ws" => "working_set_bytes",
        "private_ws" => "private_working_set_bytes",
        _ => return MetricNums::default(),
    };
    let body = actor.get(key);
    let start = body.and_then(|v| v.get("start")).and_then(|v| v.as_i64());
    let peak = body.and_then(|v| v.get("peak")).and_then(|v| v.as_i64());
    let growth = body.and_then(|v| v.get("growth")).and_then(|v| v.as_i64()).or_else(|| match (start, peak) {
        (Some(start), Some(peak)) if metric == "ws" || metric == "private_ws" => Some(peak - start),
        _ => None,
    });
    let tree_key = match metric {
        "commit" => Some("tree_commit_bytes"),
        "handles" => Some("tree_handles"),
        _ => None,
    };
    MetricNums {
        start,
        peak,
        end: body.and_then(|v| v.get("end")).and_then(|v| v.as_i64()),
        peak_ms: body.and_then(|v| v.get("peak_ms")).and_then(|v| v.as_i64()),
        growth,
        released: body.and_then(|v| v.get("released")).and_then(|v| v.as_i64()),
        released_on_exit: body.and_then(|v| v.get("released_on_exit")).and_then(|v| v.as_i64()),
        tree_peak: tree_key.and_then(|key| actor.pointer(&format!("/{key}/peak"))).and_then(|v| v.as_i64()),
        tree_peak_ms: tree_key.and_then(|key| actor.pointer(&format!("/{key}/peak_ms"))).and_then(|v| v.as_i64()),
    }
}

fn chain_span(chain: &Value) -> Option<(i64, i64)> {
    let start = chain.get("started_ms").and_then(|v| v.as_i64())?;
    let end = chain.get("ended_ms").and_then(|v| v.as_i64())?;
    (end >= start).then_some((start, end))
}

fn chain_instance_ids(chain: &Value) -> HashSet<i64> {
    chain
        .get("actors")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|actor| actor.pointer("/identity/instance_id").and_then(|v| v.as_i64()))
                .collect()
        })
        .unwrap_or_default()
}

fn load_chain(conn: &Connection, event_id: i64) -> Value {
    match resource_store::event_chain_json(conn, event_id) {
        Ok(value) => value,
        Err(err) => json!({
            "ok": false,
            "found": false,
            "id": event_id,
            "evidence_level": "insufficient_evidence",
            "error": err.to_string(),
        }),
    }
}

fn minute_coverage(
    conn: &Connection,
    window: Option<(i64, i64)>,
    focus_id: Option<i64>,
    events: &[EventFact],
    actors: &[ActorFact],
    members: &[i64],
) -> anyhow::Result<(Value, usize)> {
    if !table_exists(conn, "resource_minute_blocks")? {
        return Ok((
            json!({
                "available": false,
                "evidence_level": "insufficient_evidence",
                "reason": "表 resource_minute_blocks 不存在",
            }),
            0,
        ));
    }
    let Some((from_ms, to_ms)) = window else {
        return Ok((
            json!({
                "available": false,
                "evidence_level": "insufficient_evidence",
                "reason": "没有时间窗口，分钟块没有展开",
            }),
            0,
        ));
    };
    let (low, high) = resource_store::minute_query_bounds(from_ms, to_ms);
    let rows = query_values(
        conn,
        "SELECT minute_ms, codec, blob FROM resource_minute_blocks WHERE minute_ms > ?1 AND minute_ms < ?2 ORDER BY minute_ms",
        &[SqlValue::Integer(low), SqlValue::Integer(high)],
    )?;
    let want = focus_id.and_then(|id| u32::try_from(id).ok());
    let member_set: HashSet<u32> = members.iter().filter_map(|id| u32::try_from(*id).ok()).collect();
    let mut decoded = 0usize;
    let mut failures = 0usize;
    let mut with_target = 0usize;
    let mut without_target = 0usize;
    let mut outside_alert = 0usize;
    let mut blob_missing = 0usize;
    for row in &rows {
        let Some(blob) = row.get("_blob").and_then(|v| v.as_array()) else {
            blob_missing += 1;
            continue;
        };
        let bytes: Vec<u8> = blob.iter().filter_map(|v| v.as_u64().map(|n| n as u8)).collect();
        let Some(minute) = decode_minute(&bytes) else {
            failures += 1;
            continue;
        };
        if minute.start_ms >= to_ms || minute.start_ms.saturating_add(60_000) <= from_ms {
            continue;
        }
        decoded += 1;
        let hit = minute.procs.iter().any(|proc| {
            want.is_some_and(|id| proc.instance_id == id) || member_set.contains(&proc.instance_id)
        });
        if hit {
            with_target += 1;
            let inside = events.iter().any(|event| {
                event_has_member(event.id, actors, members)
                    && ranges_overlap(event.started_ms, event.ended_ms, minute.start_ms, minute.start_ms.saturating_add(60_000))
            });
            if !inside {
                outside_alert += 1;
            }
        } else {
            without_target += 1;
        }
    }
    Ok((
        json!({
            "available": true,
            "decoded_minutes": decoded,
            "decode_failures": failures,
            "blob_unreadable": blob_missing,
            "minutes_with_target": with_target,
            "minutes_without_target": without_target,
            "minutes_with_target_outside_alert": outside_alert,
            "evidence_level": if decoded == 0 { "insufficient_evidence" } else { "confirmed_fact" },
        }),
        with_target,
    ))
}

fn event_has_member(event_id: i64, actors: &[ActorFact], members: &[i64]) -> bool {
    actors.iter().any(|actor| actor.event_id == event_id && members.contains(&actor.instance_id))
}

fn usage_context(
    conn: &Connection,
    window: Option<(i64, i64)>,
    instances: &[Instance],
    members: &[i64],
) -> anyhow::Result<(Value, Vec<Value>)> {
    let mut notes = Vec::new();
    let tables = ["usage_context_events"];
    if !table_exists(conn, "usage_context_events")? {
        let body = json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "表 usage_context_events 不存在",
            "counts": Value::Null,
            "window_titles": [],
        });
        notes.push(conclude(
            Level::InsufficientEvidence,
            "没有 usage_context_events 表，前台、后台、最小化和窗口标题都未知".to_string(),
            members,
            &[],
            &[],
            window,
            "none",
            &tables,
        ));
        return Ok((body, notes));
    }
    let Some((from_ms, to_ms)) = window else {
        let body = json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "没有异常时间窗口，使用场景没有汇总",
            "counts": Value::Null,
            "window_titles": [],
        });
        notes.push(conclude(
            Level::InsufficientEvidence,
            "没有时间窗口，使用场景无法汇总".to_string(),
            members,
            &[],
            &[],
            None,
            "none",
            &tables,
        ));
        return Ok((body, notes));
    };
    let cols = column_set(conn, "usage_context_events")?;
    let Some(time_col) = first_present(&cols, &["ts_ms", "timestamp_ms", "time_ms", "at_ms", "sampled_ms", "timestamp", "ts"]) else {
        let body = json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "表 usage_context_events 没有可识别的时间列",
            "columns": cols.iter().cloned().collect::<Vec<_>>(),
            "counts": Value::Null,
            "window_titles": [],
        });
        notes.push(conclude(
            Level::InsufficientEvidence,
            "usage_context_events 有表，但没有可识别的时间列".to_string(),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &tables,
        ));
        return Ok((body, notes));
    };
    let unit = time_unit(time_col);
    let rows = read_window_rows(conn, "usage_context_events", time_col, &unit, from_ms, to_ms)?;
    if rows.is_empty() {
        let body = json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "窗口内没有使用场景记录",
            "time_column": time_col,
            "time_unit": unit,
            "counts": Value::Null,
            "window_titles": [],
        });
        notes.push(conclude(
            Level::InsufficientEvidence,
            "异常窗口内没有使用场景记录".to_string(),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &tables,
        ));
        return Ok((body, notes));
    }
    let state_col = first_present(&cols, &["state", "visibility", "window_state", "usage_state"]);
    let title_col = first_present(&cols, &["window_title", "title", "caption"]);
    // C2: 入库列是前台进程、空闲档、可见窗口和刚关闭 pid，不能把 active 直接当成前台。
    let stored_usage = cols.contains("interaction_state") && state_col.is_none();
    let mut counts = BTreeMap::from([
        ("foreground", 0i64),
        ("background", 0),
        ("minimized", 0),
        ("just_closed", 0),
        ("idle", 0),
    ]);
    let mut titles = BTreeSet::new();
    let mut unmapped = BTreeSet::new();
    let mut mapped = 0i64;
    let pids: HashSet<i64> = instances.iter().filter(|inst| members.contains(&inst.id)).map(|inst| inst.pid).collect();
    let mut target_rows = 0i64;
    for row in &rows {
        if stored_usage {
            if tally_stored_usage(row, &pids, &mut counts, &mut titles, &mut mapped) {
                target_rows += 1;
            }
            continue;
        }
        if row_targets(row, &cols, members, &pids) {
            target_rows += 1;
        }
        if let Some(col) = title_col {
            if let Some(title) = row.get(col).and_then(|v| v.as_str()) {
                if !title.is_empty() {
                    titles.insert(title.to_string());
                }
            }
        }
        let mut hit = false;
        if let Some(col) = state_col {
            if let Some(raw) = row.get(col).and_then(|v| v.as_str()) {
                if let Some(bucket) = state_bucket(raw) {
                    *counts.get_mut(bucket).expect("bucket") += 1;
                    mapped += 1;
                    hit = true;
                } else if !raw.is_empty() {
                    unmapped.insert(raw.to_string());
                }
            }
        }
        if !hit {
            for (column, bucket) in [
                ("foreground", "foreground"),
                ("background", "background"),
                ("minimized", "minimized"),
                ("just_closed", "just_closed"),
                ("idle", "idle"),
                ("system_idle", "idle"),
            ] {
                if cols.contains(column) && row.get(column).and_then(|v| v.as_i64()).is_some_and(|n| n != 0) {
                    *counts.get_mut(bucket).expect("bucket") += 1;
                    mapped += 1;
                }
            }
        }
    }
    let evidence = if mapped > 0 || !titles.is_empty() {
        Level::ConfirmedFact
    } else {
        Level::InsufficientEvidence
    };
    if evidence == Level::InsufficientEvidence {
        notes.push(conclude(
            Level::InsufficientEvidence,
            format!("使用场景有 {} 行，但没有识别出前台、后台、最小化、刚关闭或空闲", rows.len()),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &tables,
        ));
    } else {
        notes.push(conclude(
            Level::ConfirmedFact,
            format!(
                "窗口内使用场景 {} 行：前台 {}，后台 {}，最小化 {}，刚关闭 {}，空闲 {}",
                rows.len(),
                counts["foreground"],
                counts["background"],
                counts["minimized"],
                counts["just_closed"],
                counts["idle"]
            ),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &tables,
        ));
    }
    let body = json!({
        "available": true,
        "evidence_level": evidence.as_str(),
        "time_column": time_col,
        "time_unit": unit,
        "row_count": rows.len(),
        "rows_matching_target": if cols.contains("instance_id") || cols.contains("pid") || stored_usage { json!(target_rows) } else { Value::Null },
        "count_basis": if stored_usage {
            "系统空闲来自 interaction_state 的 idle_short 与 idle_away，可与窗口状态同时计入。刚关闭、最小化、前台、后台按目标进程的窗口判断，一条记录只计入其中一个窗口状态"
        } else {
            "state 列的每个值只计入一个状态"
        },
        "counts": counts,
        "window_titles": titles.into_iter().collect::<Vec<_>>(),
        "unmapped_states": unmapped.into_iter().collect::<Vec<_>>(),
    });
    Ok((body, notes))
}

fn tally_stored_usage(row: &Record, pids: &HashSet<i64>, counts: &mut BTreeMap<&str, i64>, titles: &mut BTreeSet<String>, mapped: &mut i64) -> bool {
    if pids.is_empty() {
        return false;
    }
    let fg_pid = row.get("fg_pid").and_then(num_i64);
    let fg_minimized = row.get("fg_minimized").and_then(num_i64).unwrap_or(0) != 0;
    let interaction = row.get("interaction_state").and_then(|v| v.as_str()).unwrap_or("");
    let closed = json_i64_list(row.get("closed_pids_json"));
    let visible = json_visible(row.get("visible_pids_json"));
    let target_closed = closed.iter().any(|pid| pids.contains(pid));
    let target_fg = fg_pid.is_some_and(|pid| pids.contains(&pid));
    let target_windows: Vec<_> = visible.iter().filter(|item| pids.contains(&item.0)).collect();
    let mentioned = target_closed || target_fg || !target_windows.is_empty();
    if target_fg {
        if let Some(title) = row.get("fg_title").and_then(|v| v.as_str()) {
            if !title.is_empty() {
                titles.insert(title.to_string());
            }
        }
    }
    for (_, _, title) in &target_windows {
        if !title.is_empty() {
            titles.insert(title.clone());
        }
    }
    if matches!(interaction, "idle_short" | "idle_away") {
        *counts.get_mut("idle").expect("idle") += 1;
        *mapped += 1;
    }
    let window = if target_closed {
        "just_closed"
    } else if target_fg && fg_minimized {
        "minimized"
    } else if !target_fg && !target_windows.is_empty() && target_windows.iter().all(|item| item.1) {
        "minimized"
    } else if target_fg {
        "foreground"
    } else if target_windows.iter().any(|item| !item.1) {
        "background"
    } else {
        ""
    };
    if !window.is_empty() {
        *counts.get_mut(window).expect("window") += 1;
        *mapped += 1;
    }
    mentioned
}

fn json_text_value(value: Option<&Value>) -> Option<Value> {
    let value = value?;
    if value.is_null() {
        return None;
    }
    if let Some(text) = value.as_str() {
        return serde_json::from_str(text).ok();
    }
    Some(value.clone())
}

fn json_i64_list(value: Option<&Value>) -> Vec<i64> {
    json_text_value(value).and_then(|parsed| parsed.as_array().cloned()).unwrap_or_default().iter().filter_map(num_i64).collect()
}

fn json_visible(value: Option<&Value>) -> Vec<(i64, bool, String)> {
    let Some(Value::Array(rows)) = json_text_value(value) else {
        return Vec::new();
    };
    rows.into_iter()
        .filter_map(|row| {
            let pid = row.get("pid").and_then(num_i64)?;
            let minimized = row.get("minimized").and_then(|v| v.as_bool()).unwrap_or(false);
            let title = row.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
            Some((pid, minimized, title))
        })
        .collect()
}

fn state_bucket(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "foreground" | "fg" | "active" | "前台" => Some("foreground"),
        "background" | "bg" | "后台" => Some("background"),
        "minimized" | "minimize" | "minimised" | "最小化" => Some("minimized"),
        "just_closed" | "just-closed" | "recently_closed" | "刚关闭" => Some("just_closed"),
        "idle" | "system_idle" | "系统空闲" | "空闲" => Some("idle"),
        _ => None,
    }
}

fn system_and_stutter(
    conn: &Connection,
    anomaly: Option<(i64, i64)>,
    window_basis: &str,
    metric: &str,
    focus: Option<&Instance>,
    members: &[i64],
    instances: &[Instance],
    actors: &[ActorFact],
    events: &[EventFact],
    event_id: Option<i64>,
) -> anyhow::Result<(Value, Vec<Value>)> {
    let mut notes = Vec::new();
    let samples = match anomaly {
        Some((from, to)) => sample_phases(conn, from, to)?,
        None => json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "没有异常区间，系统采样没有按前后展开",
        }),
    };
    if samples.get("available").and_then(|v| v.as_bool()) == Some(false) {
        notes.push(conclude(
            Level::InsufficientEvidence,
            samples.get("reason").and_then(|v| v.as_str()).unwrap_or("系统采样不可用").to_string(),
            members,
            &event_id.into_iter().collect::<Vec<_>>(),
            &[],
            anomaly,
            "none",
            &["samples"],
        ));
    } else if anomaly.is_some() {
        notes.push(conclude(
            Level::ConfirmedFact,
            "系统采样的每个极值都带自己的采样时刻。不同指标的极值没有合成一个同时峰值".to_string(),
            members,
            &event_id.into_iter().collect::<Vec<_>>(),
            &[],
            anomaly,
            "second",
            &["samples"],
        ));
    }
    let others = other_actors(metric, focus, members, instances, actors, events, anomaly);
    if others.get("aligned_pairs").and_then(|v| v.as_array()).is_some_and(|arr| !arr.is_empty()) {
        notes.push(conclude(
            Level::ConfirmedFact,
            "只有峰值时刻相同的进程才给出对齐后的和，其余峰值没有相加".to_string(),
            members,
            &event_id.into_iter().collect::<Vec<_>>(),
            &[],
            anomaly,
            "none",
            &["resource_anomaly_actors"],
        ));
    } else if others.get("actors").and_then(|v| v.as_array()).is_some_and(|arr| arr.len() > 1) {
        notes.push(conclude(
            Level::ConfirmedFact,
            "同一窗口里其他进程的峰值时刻对不齐，没有把它们相加成同时总峰值".to_string(),
            members,
            &event_id.into_iter().collect::<Vec<_>>(),
            &[],
            anomaly,
            "none",
            &["resource_anomaly_actors"],
        ));
    }
    let (stutter, stutter_notes) = stutter_section(conn, anomaly, members, instances)?;
    notes.extend(stutter_notes);
    let body = json!({
        "window_basis": window_basis,
        "pad_ms": AROUND_MS,
        "system_samples": samples,
        "other_actors": others,
        "simultaneous_peak_policy": "不同时刻的峰值不相加。只有峰值时刻相同，才给出这两个进程在该时刻的和",
        "stutter": stutter,
    });
    Ok((body, notes))
}

fn sample_phases(conn: &Connection, from_ms: i64, to_ms: i64) -> anyhow::Result<Value> {
    if !table_exists(conn, "samples")? {
        return Ok(json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "表 samples 不存在",
        }));
    }
    let cols = column_set(conn, "samples")?;
    if !cols.contains("timestamp") {
        return Ok(json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "samples 没有 timestamp 列，无法按采样时刻对齐",
        }));
    }
    let wanted = [
        "timestamp",
        "mem_available_mb",
        "commit_bytes",
        "cpu_usage",
        "disk_read_bps",
        "disk_write_bps",
        "page_reads_per_sec",
        "context_switches_per_sec",
        "kernel_paged_bytes",
        "kernel_nonpaged_bytes",
    ];
    let present: Vec<&str> = wanted.iter().copied().filter(|name| cols.contains(*name)).collect();
    let missing: Vec<&str> = wanted.iter().copied().filter(|name| !cols.contains(*name) && *name != "timestamp").collect();
    let start = from_ms.saturating_sub(AROUND_MS);
    let end = to_ms.saturating_add(AROUND_MS);
    let (Some(start_text), Some(end_text)) = (ms_text(start), ms_text(end)) else {
        return Ok(json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "异常时间无法转成采样时间戳",
        }));
    };
    let sql = format!(
        "SELECT {} FROM samples WHERE timestamp >= ?1 AND timestamp <= ?2 ORDER BY timestamp",
        present.join(", ")
    );
    let rows = query_values(conn, &sql, &[SqlValue::Text(start_text), SqlValue::Text(end_text)])?;
    let mut before = Vec::new();
    let mut during = Vec::new();
    let mut after = Vec::new();
    let mut unparsed = 0i64;
    for row in rows {
        let Some(text) = row.get("timestamp").and_then(|v| v.as_str()) else {
            unparsed += 1;
            continue;
        };
        let Some(ts) = parse_ms(text) else {
            unparsed += 1;
            continue;
        };
        let mut point = Map::new();
        point.insert("timestamp_ms".into(), json!(ts));
        point.insert("timestamp".into(), json!(text));
        for name in &present {
            if *name == "timestamp" {
                continue;
            }
            point.insert((*name).to_string(), row.get(*name).cloned().unwrap_or(Value::Null));
        }
        let value = Value::Object(point);
        if ts < from_ms {
            before.push(value);
        } else if ts <= to_ms {
            during.push(value);
        } else {
            after.push(value);
        }
    }
    Ok(json!({
        "available": true,
        "evidence_level": "confirmed_fact",
        "missing_columns": missing,
        "unparsed_timestamps": unparsed,
        "note": "每个极值带自己的采样时刻。不同指标的极值不是同一时刻",
        "before": phase_json(from_ms.saturating_sub(AROUND_MS), from_ms, &before),
        "during": phase_json(from_ms, to_ms, &during),
        "after": phase_json(to_ms, to_ms.saturating_add(AROUND_MS), &after),
    }))
}

fn phase_json(from_ms: i64, to_ms: i64, rows: &[Value]) -> Value {
    let fields = [
        "mem_available_mb",
        "commit_bytes",
        "cpu_usage",
        "disk_read_bps",
        "disk_write_bps",
        "page_reads_per_sec",
        "context_switches_per_sec",
        "kernel_paged_bytes",
        "kernel_nonpaged_bytes",
    ];
    let mut extrema = Map::new();
    for field in fields {
        extrema.insert(field.to_string(), extrema_of(rows, field));
    }
    json!({
        "from_ms": from_ms,
        "to_ms": to_ms,
        "sample_count": rows.len(),
        "extrema": extrema,
        "samples": rows,
    })
}

fn extrema_of(rows: &[Value], field: &str) -> Value {
    let mut min: Option<(f64, i64)> = None;
    let mut max: Option<(f64, i64)> = None;
    for row in rows {
        let Some(value) = row.get(field).and_then(|v| v.as_f64()).filter(|v| v.is_finite()) else {
            continue;
        };
        let Some(ts) = row.get("timestamp_ms").and_then(|v| v.as_i64()) else {
            continue;
        };
        if min.as_ref().is_none_or(|(cur, _)| value < *cur) {
            min = Some((value, ts));
        }
        if max.as_ref().is_none_or(|(cur, _)| value > *cur) {
            max = Some((value, ts));
        }
    }
    json!({
        "min": min.map(|(value, timestamp_ms)| json!({"value": value, "timestamp_ms": timestamp_ms})).unwrap_or(Value::Null),
        "max": max.map(|(value, timestamp_ms)| json!({"value": value, "timestamp_ms": timestamp_ms})).unwrap_or(Value::Null),
    })
}

fn other_actors(
    metric: &str,
    focus: Option<&Instance>,
    members: &[i64],
    instances: &[Instance],
    actors: &[ActorFact],
    events: &[EventFact],
    anomaly: Option<(i64, i64)>,
) -> Value {
    let Some((from_ms, to_ms)) = anomaly else {
        return json!({
            "actors": [],
            "aligned_pairs": [],
            "unattributed": [],
            "reason": "没有异常窗口",
        });
    };
    let member_set: HashSet<i64> = members.iter().copied().collect();
    let by_id: HashMap<i64, &Instance> = instances.iter().map(|inst| (inst.id, inst)).collect();
    let event_ids: HashSet<i64> = events
        .iter()
        .filter(|event| ranges_overlap(event.started_ms, event.ended_ms, from_ms, to_ms))
        .map(|event| event.id)
        .collect();
    let target_peak_ms = focus.and_then(|inst| {
        actors
            .iter()
            .filter(|actor| actor.instance_id == inst.id && event_ids.contains(&actor.event_id))
            .filter_map(|actor| actor.metric(metric).peak_ms)
            .max()
    });
    let mut rows = Vec::new();
    let mut aligned = Vec::new();
    for actor in actors {
        if !event_ids.contains(&actor.event_id) || member_set.contains(&actor.instance_id) {
            continue;
        }
        let nums = actor.metric(metric);
        let inst = by_id.get(&actor.instance_id);
        let same_moment = target_peak_ms.is_some() && nums.peak_ms == target_peak_ms && nums.peak.is_some();
        if same_moment {
            if let (Some(target), Some(other)) = (
                focus.and_then(|inst| {
                    actors.iter().filter(|row| row.instance_id == inst.id && row.event_id == actor.event_id).filter_map(|row| row.metric(metric).peak).max()
                }),
                nums.peak,
            ) {
                aligned.push(json!({
                    "event_id": actor.event_id,
                    "peak_ms": nums.peak_ms,
                    "target_peak": target,
                    "other_instance_id": actor.instance_id,
                    "other_peak": other,
                    "aligned_sum": target.saturating_add(other),
                    "basis": "sum_at_shared_peak_ms",
                }));
            }
        }
        rows.push(json!({
            "event_id": actor.event_id,
            "instance_id": actor.instance_id,
            "pid": inst.map(|inst| inst.pid),
            "created_at": inst.map(|inst| inst.created_at),
            "generation": inst.map(|inst| inst.generation),
            "name": inst.map(|inst| inst.name.clone()),
            "growth": nums.growth,
            "peak": nums.peak,
            "peak_ms": nums.peak_ms,
            "aligned_with_target": same_moment,
        }));
    }
    let unattributed: Vec<Value> = events
        .iter()
        .filter(|event| event_ids.contains(&event.id))
        .map(|event| json!({"event_id": event.id, "unattributed_handles": event.unattributed_handles}))
        .collect();
    json!({
        "actors": rows,
        "aligned_pairs": aligned,
        "unattributed": unattributed,
        "target_peak_ms": target_peak_ms,
        "note": "这里的增长是每条异常自己记下的增长。峰值时刻不同的行没有相加",
    })
}

fn stutter_section(
    conn: &Connection,
    anomaly: Option<(i64, i64)>,
    members: &[i64],
    instances: &[Instance],
) -> anyhow::Result<(Value, Vec<Value>)> {
    let mut notes = Vec::new();
    if !table_exists(conn, "stutter_events")? {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "没有 stutter_events 表，不能判断异常期间有没有卡顿".to_string(),
            members,
            &[],
            &[],
            anomaly,
            "none",
            &["stutter_events"],
        ));
        return Ok((
            json!({
                "relation": Value::Null,
                "evidence_level": "insufficient_evidence",
                "reason": "表 stutter_events 不存在",
                "events": [],
            }),
            notes,
        ));
    }
    let Some((from_ms, to_ms)) = anomaly else {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "没有异常区间，卡顿没有对齐".to_string(),
            members,
            &[],
            &[],
            None,
            "none",
            &["stutter_events"],
        ));
        return Ok((
            json!({
                "relation": Value::Null,
                "evidence_level": "insufficient_evidence",
                "reason": "没有异常区间",
                "events": [],
            }),
            notes,
        ));
    };
    let cols = column_set(conn, "stutter_events")?;
    let mut wanted = vec!["id", "timestamp", "duration_ms"];
    if cols.contains("severity") {
        wanted.push("severity");
    }
    if cols.contains("culprits") {
        wanted.push("culprits");
    }
    if !cols.contains("id") || !cols.contains("timestamp") || !cols.contains("duration_ms") {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "stutter_events 缺少 id、timestamp 或 duration_ms，卡顿无法对齐".to_string(),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &["stutter_events"],
        ));
        return Ok((
            json!({
                "relation": Value::Null,
                "evidence_level": "insufficient_evidence",
                "reason": "stutter_events 缺少对齐所需的列",
                "events": [],
            }),
            notes,
        ));
    }
    let rows = query_all(conn, &format!("SELECT {} FROM stutter_events", wanted.join(", ")))?;
    let tree: Vec<&Instance> = instances.iter().filter(|inst| members.contains(&inst.id)).collect();
    let mut events_json = Vec::new();
    let mut relations = Vec::new();
    let mut stutter_ids = Vec::new();
    for row in rows {
        let Some(id) = row.get("id").and_then(|v| v.as_i64()) else { continue };
        let Some(text) = row.get("timestamp").and_then(|v| v.as_str()) else { continue };
        let Some(start) = parse_ms(text) else { continue };
        let duration = row.get("duration_ms").and_then(|v| v.as_i64()).unwrap_or(0).max(0);
        let end = start.saturating_add(duration);
        if start >= to_ms || end <= from_ms {
            continue;
        }
        stutter_ids.push(id);
        let culprits_raw = row.get("culprits").cloned().unwrap_or(Value::Null);
        let parsed = parse_culprit_list(&culprits_raw);
        let (relation, detail) = match parsed {
            None if cols.contains("culprits") => (
                None,
                json!({"parse": "culprits 不是可解析的数组"}),
            ),
            None => (None, json!({"parse": "没有 culprits 列"})),
            Some(culprits) => {
                let class = classify_stutter(&culprits, &tree, start, end);
                (Some(class.relation), class.detail)
            }
        };
        if let Some(relation) = relation {
            relations.push(relation);
        }
        let stacks = stack_for_event(conn, id, &tree)?;
        let modules = modules_for_event(conn, id, &tree)?;
        events_json.push(json!({
            "id": id,
            "timestamp": text,
            "timestamp_ms": start,
            "duration_ms": duration,
            "severity": row.get("severity").cloned().unwrap_or(Value::Null),
            "relation": relation,
            "detail": detail,
            "top_stack": stacks,
            "modules": modules,
        }));
    }
    // C2: 排名只来自 culprits 的存放顺序和进程树合计，时间重合本身不等于主因。
    let relation = overall_relation(&relations, events_json.is_empty());
    let (conclusion_level, claim) = match relation {
        Some("no_stutter_observed") => (Level::ConfirmedFact, "异常期间没有卡顿记录".to_string()),
        Some("primary_contributor") => (
            Level::ReasonableInference,
            "目标进程在卡顿嫌疑列表中排第 1，或进程树合计最高，记为主要贡献者".to_string(),
        ),
        Some("secondary_contributor") => (
            Level::ReasonableInference,
            "目标进程在卡顿嫌疑列表中排第 2 到第 6，记为共同贡献者".to_string(),
        ),
        Some("time_correlated") => (
            Level::ReasonableInference,
            "异常期间有卡顿，目标进程只是时间重合，不是列表里的主要或共同贡献者".to_string(),
        ),
        _ => (Level::InsufficientEvidence, "卡顿嫌疑列表无法解析，贡献关系未知".to_string()),
    };
    notes.push(conclude(
        conclusion_level,
        claim,
        members,
        &[],
        &stutter_ids,
        Some((from_ms, to_ms)),
        "none",
        &["stutter_events", "stack_samples", "process_modules"],
    ));
    Ok((
        json!({
            "relation": match relation {
                Some(rel) => json!(rel),
                None => Value::Null,
            },
            "evidence_level": conclusion_level.as_str(),
            "window": "与异常区间相交的卡顿。前后两分钟的系统采样不改变这个判定",
            "events": events_json,
        }),
        notes,
    ))
}

struct StutterClass {
    relation: &'static str,
    detail: Value,
}

fn classify_stutter(culprits: &[Culprit], tree: &[&Instance], start: i64, end: i64) -> StutterClass {
    let mut matches: Vec<usize> = Vec::new();
    let mut tree_cpu = 0.0;
    let mut rest_cpu = 0.0;
    let mut tree_mem = 0.0;
    let mut rest_mem = 0.0;
    let mut cpu_complete = true;
    let mut mem_complete = true;
    let mut target_cpu = None;
    let mut target_mem = None;
    for (index, culprit) in culprits.iter().enumerate() {
        let hit = tree.iter().any(|inst| {
            inst.pid == i64::from(culprit.pid) && ranges_overlap(inst.first_seen, Some(inst.last_seen), start, end)
        });
        match culprit.cpu {
            Some(cpu) if hit => tree_cpu += cpu,
            Some(cpu) => rest_cpu += cpu,
            None => cpu_complete = false,
        }
        match culprit.mem {
            Some(mem) if hit => tree_mem += mem,
            Some(mem) => rest_mem += mem,
            None => mem_complete = false,
        }
        if hit {
            matches.push(index + 1);
            if target_cpu.is_none() {
                target_cpu = culprit.cpu;
                target_mem = culprit.mem;
            }
        }
    }
    let rank = matches.iter().copied().min();
    let tree_cpu_leads = cpu_complete && tree_cpu > rest_cpu && tree_cpu > 0.0;
    let tree_mem_leads = mem_complete && tree_mem > rest_mem && tree_mem > 0.0;
    let relation = if rank == Some(1) || tree_cpu_leads || tree_mem_leads {
        "primary_contributor"
    } else if rank.is_some_and(|rank| (2..=6).contains(&rank)) {
        "secondary_contributor"
    } else {
        "time_correlated"
    };
    let cpu_share = match (target_cpu, cpu_complete) {
        (Some(cpu), true) if tree_cpu + rest_cpu > 0.0 => Some(cpu / (tree_cpu + rest_cpu)),
        _ => None,
    };
    let mem_share = match (target_mem, mem_complete) {
        (Some(mem), true) if tree_mem + rest_mem > 0.0 => Some(mem / (tree_mem + rest_mem)),
        _ => None,
    };
    StutterClass {
        relation,
        detail: json!({
            "target_rank": rank,
            "matched_ranks": matches,
            "tree_cpu": if cpu_complete { json!(tree_cpu) } else { Value::Null },
            "rest_cpu": if cpu_complete { json!(rest_cpu) } else { Value::Null },
            "tree_mem": if mem_complete { json!(tree_mem) } else { Value::Null },
            "rest_mem": if mem_complete { json!(rest_mem) } else { Value::Null },
            "cpu_share_of_matched": cpu_share,
            "mem_share_of_matched": mem_share,
            "cpu_share_complete": cpu_complete,
            "mem_share_complete": mem_complete,
            "tree_cpu_leads": tree_cpu_leads,
            "tree_mem_leads": tree_mem_leads,
        }),
    }
}

fn overall_relation(relations: &[&str], no_events: bool) -> Option<&'static str> {
    if no_events {
        return Some("no_stutter_observed");
    }
    if relations.iter().any(|rel| *rel == "primary_contributor") {
        Some("primary_contributor")
    } else if relations.iter().any(|rel| *rel == "secondary_contributor") {
        Some("secondary_contributor")
    } else if relations.iter().any(|rel| *rel == "time_correlated") {
        Some("time_correlated")
    } else {
        None
    }
}

struct Culprit {
    pid: u32,
    name: String,
    cpu: Option<f64>,
    mem: Option<f64>,
}

fn parse_culprit_list(value: &Value) -> Option<Vec<Culprit>> {
    let arr = match value {
        Value::Array(arr) => arr.clone(),
        Value::String(text) => serde_json::from_str::<Value>(text).ok()?.as_array()?.clone(),
        Value::Null => return None,
        _ => return None,
    };
    let mut out = Vec::new();
    for item in arr {
        let pid = item.get("pid").and_then(num_i64).filter(|pid| *pid >= 0 && *pid <= u32::MAX as i64)? as u32;
        let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let cpu = item.get("cpu_usage").and_then(num_f64).or_else(|| item.get("cpu_usage_percent").and_then(num_f64));
        let mem = item.get("mem_used_mb").and_then(num_f64);
        out.push(Culprit { pid, name, cpu, mem });
    }
    Some(out)
}

fn stack_for_event(conn: &Connection, event_id: i64, tree: &[&Instance]) -> anyhow::Result<Vec<Value>> {
    if !table_exists(conn, "stack_samples")? {
        return Ok(Vec::new());
    }
    let cols = column_set(conn, "stack_samples")?;
    for need in ["event_id", "module", "rva", "sample_count"] {
        if !cols.contains(need) {
            return Ok(Vec::new());
        }
    }
    let rows = query_values(
        conn,
        "SELECT * FROM stack_samples WHERE event_id = ?1 ORDER BY sample_count DESC",
        &[SqlValue::Integer(event_id)],
    )?;
    let pids: HashSet<i64> = tree.iter().map(|inst| inst.pid).collect();
    let mut picked: Vec<Value> = rows
        .iter()
        .filter(|row| row.get("pid").and_then(|v| v.as_i64()).is_some_and(|pid| pids.contains(&pid)))
        .take(5)
        .map(|row| json!({
            "pid": row.get("pid").cloned().unwrap_or(Value::Null),
            "process_name": row.get("process_name").cloned().unwrap_or(Value::Null),
            "module": row.get("module").cloned().unwrap_or(Value::Null),
            "rva": row.get("rva").cloned().unwrap_or(Value::Null),
            "sample_count": row.get("sample_count").cloned().unwrap_or(Value::Null),
            "scope": "target",
        }))
        .collect();
    if picked.is_empty() {
        picked = rows
            .iter()
            .take(5)
            .map(|row| json!({
                "pid": row.get("pid").cloned().unwrap_or(Value::Null),
                "process_name": row.get("process_name").cloned().unwrap_or(Value::Null),
                "module": row.get("module").cloned().unwrap_or(Value::Null),
                "rva": row.get("rva").cloned().unwrap_or(Value::Null),
                "sample_count": row.get("sample_count").cloned().unwrap_or(Value::Null),
                "scope": "window",
            }))
            .collect();
    }
    Ok(picked)
}

fn modules_for_event(conn: &Connection, event_id: i64, tree: &[&Instance]) -> anyhow::Result<Vec<Value>> {
    if !table_exists(conn, "process_modules")? {
        return Ok(Vec::new());
    }
    let cols = column_set(conn, "process_modules")?;
    if !cols.contains("event_id") || !cols.contains("module_path") {
        return Ok(Vec::new());
    }
    let rows = query_values(
        conn,
        "SELECT * FROM process_modules WHERE event_id = ?1",
        &[SqlValue::Integer(event_id)],
    )?;
    let pids: HashSet<i64> = tree.iter().map(|inst| inst.pid).collect();
    Ok(rows
        .iter()
        .filter(|row| row.get("pid").and_then(|v| v.as_i64()).is_some_and(|pid| pids.is_empty() || pids.contains(&pid)))
        .take(20)
        .map(|row| json!({
            "pid": row.get("pid").cloned().unwrap_or(Value::Null),
            "process_name": row.get("process_name").cloned().unwrap_or(Value::Null),
            "module_path": row.get("module_path").cloned().unwrap_or(Value::Null),
            "module_size": row.get("module_size").cloned().unwrap_or(Value::Null),
        }))
        .collect())
}

fn deep_attribution(
    conn: &Connection,
    window: Option<(i64, i64)>,
    focus: Option<&Instance>,
    instances: &[Instance],
    members: &[i64],
) -> anyhow::Result<(Value, Vec<Value>)> {
    let mut notes = Vec::new();
    let network = network_section(conn, window, focus, instances, members)?;
    notes.extend(network.1);
    if !table_exists(conn, "resource_deep_snapshots")? {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "没有 resource_deep_snapshots 表，内存分解、句柄类型、GDI/USER 和热点线程都未知".to_string(),
            members,
            &[],
            &[],
            window,
            "none",
            &["resource_deep_snapshots"],
        ));
        return Ok((
            json!({
                "available": false,
                "evidence_level": "insufficient_evidence",
                "reason": "表 resource_deep_snapshots 不存在",
                "unknown": ["memory_breakdown", "handle_types", "gdi_user", "hot_threads"],
                "snapshot": Value::Null,
                "network": network.0,
            }),
            notes,
        ));
    }
    let Some((from_ms, to_ms)) = window else {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "没有时间窗口，深层快照没有读取".to_string(),
            members,
            &[],
            &[],
            None,
            "none",
            &["resource_deep_snapshots"],
        ));
        return Ok((
            json!({
                "available": false,
                "evidence_level": "insufficient_evidence",
                "reason": "没有时间窗口",
                "unknown": ["memory_breakdown", "handle_types", "gdi_user", "hot_threads"],
                "snapshot": Value::Null,
                "network": network.0,
            }),
            notes,
        ));
    };
    let cols = column_set(conn, "resource_deep_snapshots")?;
    let Some(time_col) = first_present(&cols, &["ts_ms", "timestamp_ms", "time_ms", "at_ms", "sampled_ms", "timestamp", "ts"]) else {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "resource_deep_snapshots 有表，但没有可识别的时间列".to_string(),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &["resource_deep_snapshots"],
        ));
        return Ok((
            json!({
                "available": false,
                "evidence_level": "insufficient_evidence",
                "reason": "表 resource_deep_snapshots 没有可识别的时间列",
                "columns": cols.iter().cloned().collect::<Vec<_>>(),
                "unknown": ["memory_breakdown", "handle_types", "gdi_user", "hot_threads"],
                "snapshot": Value::Null,
                "network": network.0,
            }),
            notes,
        ));
    };
    let unit = time_unit(time_col);
    let mut rows = read_window_rows(conn, "resource_deep_snapshots", time_col, &unit, from_ms, to_ms)?;
    let tied = cols.contains("instance_id") || cols.contains("pid");
    if tied {
        rows.retain(|row| snapshot_matches(row, &cols, members, instances));
    }
    if !tied {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "深层快照没有实例或 pid 列，不能归到目标进程".to_string(),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &["resource_deep_snapshots"],
        ));
        return Ok((
            json!({
                "available": false,
                "evidence_level": "insufficient_evidence",
                "reason": "深层快照无法对应到目标实例",
                "unknown": ["memory_breakdown", "handle_types", "gdi_user", "hot_threads"],
                "snapshot": Value::Null,
                "row_count_in_window": rows.len(),
                "network": network.0,
            }),
            notes,
        ));
    }
    if rows.is_empty() {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "窗口内没有目标实例的深层快照".to_string(),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &["resource_deep_snapshots"],
        ));
        return Ok((
            json!({
                "available": false,
                "evidence_level": "insufficient_evidence",
                "reason": "窗口内没有目标实例的深层快照",
                "unknown": ["memory_breakdown", "handle_types", "gdi_user", "hot_threads"],
                "snapshot": Value::Null,
                "network": network.0,
            }),
            notes,
        ));
    }
    rows.sort_by_key(|row| row_time_ms(row, time_col, &unit).unwrap_or(i64::MIN));
    let latest = rows.last().cloned().unwrap_or_default();
    let memory = json_field(&latest, &["memory_breakdown", "mem_breakdown_json", "memory_types", "mem_breakdown"]);
    let handles = json_field(&latest, &["handle_types", "handle_types_json", "handle_breakdown"]);
    let hot = json_field(&latest, &["hot_threads", "hot_threads_json", "threads_json", "top_threads"]);
    let gdi_cols = ["gdi_objects", "gdi_count", "gdi"];
    let user_cols = ["user_objects", "user_count"];
    let gui_json = ["gui_objects_json", "gui", "gui_objects"];
    // C2: GDI 与 USER 取同一条快照里的数，不把另一时刻的峰值加进来。
    let gdi = snapshot_count(&latest, &gdi_cols, &gui_json, "gdi");
    let user = snapshot_count(&latest, &user_cols, &gui_json, "user");
    let mut unknown = Vec::new();
    if memory.is_null() {
        unknown.push("memory_breakdown");
    }
    if handles.is_null() {
        unknown.push("handle_types");
    }
    if gdi.is_none() && user.is_none() {
        unknown.push("gdi_user");
    }
    if hot.is_null() {
        unknown.push("hot_threads");
    }
    let evidence = if unknown.len() == 4 { Level::InsufficientEvidence } else { Level::ConfirmedFact };
    if evidence == Level::InsufficientEvidence {
        notes.push(conclude(
            Level::InsufficientEvidence,
            "深层快照有行，但没有内存分解、句柄类型、GDI/USER 或热点线程这些列".to_string(),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &["resource_deep_snapshots"],
        ));
    } else if !unknown.is_empty() {
        notes.push(conclude(
            Level::InsufficientEvidence,
            format!("深层快照仍缺少 {}", unknown.join("、")),
            members,
            &[],
            &[],
            Some((from_ms, to_ms)),
            "none",
            &["resource_deep_snapshots"],
        ));
    }
    let peak_gdi = peak_snapshot(&rows, time_col, &unit, &gdi_cols, &gui_json, "gdi");
    let peak_user = peak_snapshot(&rows, time_col, &unit, &user_cols, &gui_json, "user");
    Ok((
        json!({
            "available": true,
            "evidence_level": evidence.as_str(),
            "time_column": time_col,
            "time_unit": unit,
            "row_count": rows.len(),
            "snapshot_basis": "窗口内最晚一条快照。这一条上的分解来自同一时刻",
            "snapshot": {
                "time_ms": row_time_ms(&latest, time_col, &unit),
                "instance_id": latest.get("instance_id").cloned().unwrap_or(Value::Null),
                "pid": latest.get("pid").cloned().unwrap_or(Value::Null),
                "memory_breakdown": memory,
                "handle_types": handles,
                "gdi_objects": gdi,
                "user_objects": user,
                "hot_threads": hot,
            },
            "peak_gdi_objects": peak_gdi,
            "peak_user_objects": peak_user,
            "unknown": unknown,
            "network": network.0,
        }),
        notes,
    ))
}

fn network_section(
    conn: &Connection,
    window: Option<(i64, i64)>,
    focus: Option<&Instance>,
    instances: &[Instance],
    members: &[i64],
) -> anyhow::Result<(Value, Vec<Value>)> {
    let mut notes = Vec::new();
    let names: BTreeSet<String> = instances
        .iter()
        .filter(|inst| members.contains(&inst.id))
        .map(|inst| inst.name.to_ascii_lowercase())
        .collect();
    let daily = if !table_exists(conn, "daily_process_net")? {
        json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "表 daily_process_net 不存在",
        })
    } else if let Some((from_ms, to_ms)) = window {
        let from_day = ms_text_day(from_ms);
        let to_day = ms_text_day(to_ms);
        match (from_day, to_day) {
            (Some(from_day), Some(to_day)) => {
                let rows = query_values(
                    conn,
                    "SELECT day, process_name, sent, recv FROM daily_process_net WHERE day >= ?1 AND day <= ?2",
                    &[SqlValue::Text(from_day), SqlValue::Text(to_day)],
                )?;
                let kept: Vec<Value> = rows
                    .iter()
                    .filter(|row| {
                        row.get("process_name")
                            .and_then(|v| v.as_str())
                            .is_some_and(|name| names.contains(&name.to_ascii_lowercase()))
                    })
                    .map(|row| json!({
                        "day": row.get("day").cloned().unwrap_or(Value::Null),
                        "process_name": row.get("process_name").cloned().unwrap_or(Value::Null),
                        "sent": row.get("sent").cloned().unwrap_or(Value::Null),
                        "recv": row.get("recv").cloned().unwrap_or(Value::Null),
                    }))
                    .collect();
                json!({
                    "available": true,
                    "scope": "calendar_day",
                    "note": "这是日历日上的进程流量，不是异常窗口内的切片",
                    "rows": kept,
                })
            }
            _ => json!({
                "available": false,
                "evidence_level": "insufficient_evidence",
                "reason": "窗口时间无法换成日期",
            }),
        }
    } else {
        json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "没有时间窗口",
        })
    };
    let process_net = if !table_exists(conn, "process_net")? {
        json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "表 process_net 不存在。窗口内是否还有秒级流量未知",
        })
    } else if let Some((from_ms, to_ms)) = window {
        let cols = column_set(conn, "process_net")?;
        let from_s = from_ms.div_euclid(1000);
        let to_s = to_ms.div_euclid(1000);
        let rows = query_values(
            conn,
            "SELECT * FROM process_net WHERE ts >= ?1 AND ts <= ?2",
            &[SqlValue::Integer(from_s), SqlValue::Integer(to_s)],
        )?;
        let created: HashSet<i64> = instances.iter().filter(|inst| members.contains(&inst.id) && inst.created_at != 0).map(|inst| inst.created_at).collect();
        let pids: HashSet<i64> = instances.iter().filter(|inst| members.contains(&inst.id)).map(|inst| inst.pid).collect();
        let mut matched = Vec::new();
        let mut unknown_identity = Vec::new();
        let mut reused = 0i64;
        for row in &rows {
            let Some(pid) = row.get("pid").and_then(|v| v.as_i64()) else { continue };
            if !pids.contains(&pid) {
                continue;
            }
            let pid_start = row.get("pid_start").and_then(|v| v.as_i64());
            if cols.contains("pid_start") {
                match pid_start {
                    Some(0) | None => unknown_identity.push(row.clone()),
                    Some(start) if created.contains(&start) => matched.push(row.clone()),
                    Some(_) => reused += 1,
                }
            } else if created.len() <= 1 {
                matched.push(row.clone());
            } else {
                unknown_identity.push(row.clone());
            }
        }
        let sent_sum = sum_known(matched.iter().filter_map(|row| row.get("sent_bps").and_then(|v| v.as_i64())));
        let recv_sum = sum_known(matched.iter().filter_map(|row| row.get("recv_bps").and_then(|v| v.as_i64())));
        let peak_sent = matched.iter().filter_map(|row| {
            Some((row.get("sent_bps").and_then(|v| v.as_i64())?, row.get("ts").and_then(|v| v.as_i64())))
        }).max_by_key(|(value, _)| *value);
        let _ = focus;
        if matched.is_empty() && unknown_identity.is_empty() && reused == 0 {
            notes.push(conclude(
                Level::InsufficientEvidence,
                "窗口内没有尚存的 process_net 记录。这张表只保留最近一段时间的秒级流量，不能据此判断当时没有流量".to_string(),
                members,
                &[],
                &[],
                window,
                "second",
                &["process_net"],
            ));
        }
        json!({
            "available": true,
            "time_unit": "unix_seconds",
            "matched_rows": matched.len(),
            "identity_unknown_rows": unknown_identity.len(),
            "pid_reuse_rows_excluded": reused,
            "sent_bytes_sum": sent_sum,
            "recv_bytes_sum": recv_sum,
            "sent_sum_basis": "匹配到本实例的各秒 sent_bps 相加，是这段窗口的字节合计，不是峰值",
            "peak_sent_bps": peak_sent.map(|(value, ts)| json!({"value": value, "ts": ts})).unwrap_or(Value::Null),
        })
    } else {
        json!({
            "available": false,
            "evidence_level": "insufficient_evidence",
            "reason": "没有时间窗口",
        })
    };
    Ok((json!({"daily_process_net": daily, "process_net": process_net}), notes))
}

fn snapshot_matches(row: &Record, cols: &HashSet<String>, members: &[i64], instances: &[Instance]) -> bool {
    if let Some(id) = row.get("instance_id").and_then(num_i64) {
        return members.contains(&id);
    }
    if !cols.contains("pid") {
        return false;
    }
    let Some(pid) = row.get("pid").and_then(num_i64) else {
        return false;
    };
    let same_pid: Vec<&Instance> = instances.iter().filter(|inst| members.contains(&inst.id) && inst.pid == pid).collect();
    if same_pid.is_empty() {
        return false;
    }
    if let Some(created_col) = first_present(cols, &["created_at", "pid_start"]) {
        if let Some(value) = row.get(created_col).and_then(num_i64) {
            if value != 0 {
                return same_pid.iter().any(|inst| inst.created_at == value);
            }
        }
    }
    true
}

fn snapshot_count(row: &Record, columns: &[&str], json_cols: &[&str], key: &str) -> Option<i64> {
    if let Some(value) = first_num(row, columns) {
        return Some(value);
    }
    json_field(row, json_cols).get(key).and_then(num_i64)
}

fn peak_snapshot(rows: &[Record], time_col: &str, unit: &str, columns: &[&str], json_cols: &[&str], key: &str) -> Value {
    let mut best: Option<(i64, Option<i64>)> = None;
    for row in rows {
        let Some(value) = snapshot_count(row, columns, json_cols, key) else { continue };
        if best.as_ref().is_none_or(|(cur, _)| value > *cur) {
            best = Some((value, row_time_ms(row, time_col, unit)));
        }
    }
    best.map(|(value, time_ms)| json!({"value": value, "time_ms": time_ms})).unwrap_or(Value::Null)
}

fn json_field(row: &Record, names: &[&str]) -> Value {
    for name in names {
        if let Some(value) = row.get(*name) {
            if value.is_null() {
                continue;
            }
            if let Some(text) = value.as_str() {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    return parsed;
                }
                return json!(text);
            }
            return value.clone();
        }
    }
    Value::Null
}

fn first_num(row: &Record, names: &[&str]) -> Option<i64> {
    names.iter().find_map(|name| row.get(*name).and_then(num_i64))
}

fn row_targets(row: &Record, cols: &HashSet<String>, members: &[i64], pids: &HashSet<i64>) -> bool {
    if cols.contains("instance_id") {
        return row.get("instance_id").and_then(|v| v.as_i64()).is_some_and(|id| members.contains(&id));
    }
    if cols.contains("pid") {
        return row.get("pid").and_then(|v| v.as_i64()).is_some_and(|pid| pids.contains(&pid));
    }
    false
}

fn time_unit(time_col: &str) -> String {
    if time_col.ends_with("_ms") {
        "unix_ms".to_string()
    } else if time_col == "timestamp" {
        "rfc3339_or_unix".to_string()
    } else {
        "unix_seconds_or_ms".to_string()
    }
}

fn read_window_rows(
    conn: &Connection,
    table: &str,
    time_col: &str,
    unit: &str,
    from_ms: i64,
    to_ms: i64,
) -> anyhow::Result<Vec<Record>> {
    let rows = query_all(conn, &format!("SELECT * FROM {table}"))?;
    Ok(rows
        .into_iter()
        .filter(|row| match row_time_ms(row, time_col, unit) {
            Some(ts) => ts >= from_ms && ts <= to_ms,
            None => false,
        })
        .collect())
}

fn row_time_ms(row: &Record, time_col: &str, unit: &str) -> Option<i64> {
    let value = row.get(time_col)?;
    if let Some(text) = value.as_str() {
        return parse_ms(text);
    }
    let n = num_i64(value)?;
    if unit == "unix_ms" || time_col.ends_with("_ms") {
        return Some(n);
    }
    if n.abs() >= 1_000_000_000_000 {
        Some(n)
    } else {
        n.checked_mul(1000)
    }
}

fn load_instances(conn: &Connection) -> anyhow::Result<Vec<Instance>> {
    if !table_exists(conn, "process_instances")? {
        return Ok(Vec::new());
    }
    let cols = column_set(conn, "process_instances")?;
    let meta = ["exe_path", "file_version", "role", "framework"].iter().all(|name| cols.contains(*name));
    let rows = query_all(conn, "SELECT * FROM process_instances")?;
    let mut out = Vec::new();
    for row in rows {
        let Some(id) = row.get("id").and_then(num_i64) else { continue };
        let Some(pid) = row.get("pid").and_then(num_i64) else { continue };
        let Some(created_at) = row.get("created_at").and_then(num_i64) else { continue };
        let Some(generation) = row.get("generation").and_then(num_i64) else { continue };
        out.push(Instance {
            id,
            pid,
            created_at,
            generation,
            creation_known: row.get("creation_known").and_then(num_i64).unwrap_or(0) != 0,
            name: row.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            parent_pid: row.get("parent_pid").and_then(num_i64),
            parent_created_at: row.get("parent_created_at").and_then(num_i64),
            parent_known: row.get("parent_known").and_then(num_i64).unwrap_or(0) != 0,
            first_seen: row.get("first_seen_ms").and_then(num_i64).unwrap_or(0),
            last_seen: row.get("last_seen_ms").and_then(num_i64).unwrap_or(0),
            exe_path: optional_text(&row, "exe_path"),
            file_version: optional_text(&row, "file_version"),
            role: optional_text(&row, "role"),
            framework: optional_text(&row, "framework"),
            meta_present: meta,
        });
    }
    Ok(out)
}

fn load_actors(conn: &Connection) -> anyhow::Result<Vec<ActorFact>> {
    if !table_exists(conn, "resource_anomaly_actors")? {
        return Ok(Vec::new());
    }
    let rows = query_all(conn, "SELECT * FROM resource_anomaly_actors")?;
    let mut out = Vec::new();
    for row in rows {
        let Some(event_id) = row.get("event_id").and_then(num_i64) else { continue };
        let Some(instance_id) = row.get("instance_id").and_then(num_i64) else { continue };
        out.push(ActorFact {
            event_id,
            instance_id,
            subject: row.get("subject").and_then(num_i64).unwrap_or(0) != 0,
            exited: row.get("exited").and_then(num_i64).unwrap_or(0) != 0,
            recovered: row.get("recovered").and_then(num_i64).unwrap_or(0) != 0,
            commit: metric_from_row(&row, "commit"),
            handles: metric_from_row(&row, "handles"),
            threads: metric_from_row(&row, "threads"),
            ws: metric_from_row(&row, "ws"),
            private_ws: metric_from_row(&row, "private_ws"),
            cpu_peak_x100: row.get("cpu_peak_x100").and_then(num_i64),
        });
    }
    Ok(out)
}

fn metric_from_row(row: &Record, metric: &str) -> MetricNums {
    let (prefix, tree) = match metric {
        "commit" => ("commit", Some("tree_commit")),
        "handles" => ("handles", Some("tree_handles")),
        "threads" => ("threads", None),
        "ws" => ("ws", None),
        "private_ws" => ("private_ws", None),
        _ => return MetricNums::default(),
    };
    let start = row.get(&format!("{prefix}_start")).and_then(num_i64);
    let peak = row.get(&format!("{prefix}_peak")).and_then(num_i64);
    let stored_growth = row.get(&format!("{prefix}_growth")).and_then(num_i64);
    MetricNums {
        start,
        peak,
        end: row.get(&format!("{prefix}_end")).and_then(num_i64),
        peak_ms: row.get(&format!("{prefix}_peak_ms")).and_then(num_i64),
        growth: stored_growth.or_else(|| match (start, peak) {
            (Some(start), Some(peak)) if metric == "ws" || metric == "private_ws" => Some(peak - start),
            _ => None,
        }),
        released: row.get(&format!("{prefix}_released")).and_then(num_i64),
        released_on_exit: row.get(&format!("{prefix}_released_on_exit")).and_then(num_i64),
        tree_peak: tree.and_then(|prefix| row.get(&format!("{prefix}_peak")).and_then(num_i64)),
        tree_peak_ms: tree.and_then(|prefix| row.get(&format!("{prefix}_peak_ms")).and_then(num_i64)),
    }
}

fn load_events(conn: &Connection) -> anyhow::Result<Vec<EventFact>> {
    if !table_exists(conn, "resource_anomaly_events")? {
        return Ok(Vec::new());
    }
    let rows = query_all(conn, "SELECT * FROM resource_anomaly_events")?;
    let mut out = Vec::new();
    for row in rows {
        let Some(id) = row.get("id").and_then(num_i64) else { continue };
        let Some(started_ms) = row.get("started_ms").and_then(num_i64) else { continue };
        out.push(EventFact {
            id,
            started_ms,
            triggered_ms: row.get("triggered_ms").and_then(num_i64).unwrap_or(started_ms),
            ended_ms: row.get("ended_ms").and_then(num_i64),
            status: row.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string(),
            unattributed_handles: row.get("unattributed_handles").and_then(num_i64),
        });
    }
    Ok(out)
}

impl ActorFact {
    fn metric(&self, metric: &str) -> MetricNums {
        match metric {
            "commit" => self.commit.clone(),
            "handles" => self.handles.clone(),
            "threads" => self.threads.clone(),
            "ws" => self.ws.clone(),
            "private_ws" => self.private_ws.clone(),
            "cpu" => MetricNums {
                peak: self.cpu_peak_x100,
                ..MetricNums::default()
            },
            _ => MetricNums::default(),
        }
    }
}

fn parent_links(instances: &[Instance]) -> HashMap<i64, ParentLink> {
    let mut by_key: HashMap<(i64, i64), Vec<i64>> = HashMap::new();
    for inst in instances {
        by_key.entry((inst.pid, inst.created_at)).or_default().push(inst.id);
    }
    let mut out = HashMap::new();
    for inst in instances {
        let link = if !inst.parent_known {
            ParentLink::Unknown
        } else {
            match (inst.parent_pid, inst.parent_created_at) {
                (Some(pid), Some(created)) => match by_key.get(&(pid, created)).map(Vec::as_slice) {
                    Some([id]) => ParentLink::Resolved(*id),
                    Some(many) if many.len() > 1 => ParentLink::Ambiguous,
                    _ => ParentLink::NotInDb,
                },
                _ => ParentLink::NotInDb,
            }
        };
        out.insert(inst.id, link);
    }
    out
}

fn index_instances(instances: &[Instance]) -> HashMap<i64, &Instance> {
    instances.iter().map(|inst| (inst.id, inst)).collect()
}

fn table_exists(conn: &Connection, name: &str) -> anyhow::Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
        [name],
        |row| row.get(0),
    )?;
    Ok(n > 0)
}

fn column_set(conn: &Connection, table: &str) -> anyhow::Result<HashSet<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
    let mut out = HashSet::new();
    for name in rows {
        out.insert(name?);
    }
    Ok(out)
}

fn first_present<'a>(cols: &HashSet<String>, names: &[&'a str]) -> Option<&'a str> {
    names.iter().copied().find(|name| cols.contains(*name))
}

fn query_all(conn: &Connection, sql: &str) -> anyhow::Result<Vec<Record>> {
    query_values(conn, sql, &[])
}

fn query_values(conn: &Connection, sql: &str, params: &[SqlValue]) -> anyhow::Result<Vec<Record>> {
    let mut stmt = conn.prepare(sql)?;
    let mapped = stmt.query_map(rusqlite::params_from_iter(params.iter()), row_json)?;
    let mut out = Vec::new();
    for row in mapped {
        out.push(row?);
    }
    Ok(out)
}

fn row_json(row: &rusqlite::Row<'_>) -> rusqlite::Result<Record> {
    let mut out = Map::new();
    let count = row.as_ref().column_count();
    for index in 0..count {
        let name = row.as_ref().column_name(index)?.to_string();
        let value = match row.get_ref(index)? {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(n) => json!(n),
            ValueRef::Real(n) => json!(n),
            ValueRef::Text(bytes) => json!(String::from_utf8_lossy(bytes)),
            ValueRef::Blob(bytes) => Value::Array(bytes.iter().map(|b| json!(b)).collect()),
        };
        if matches!(row.get_ref(index)?, ValueRef::Blob(_)) {
            out.insert("_blob".into(), value);
        } else {
            out.insert(name, value);
        }
    }
    Ok(out)
}

fn optional_text(row: &Record, key: &str) -> Option<String> {
    match row.get(key)? {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        _ => None,
    }
}

fn num_i64(value: &Value) -> Option<i64> {
    if let Some(n) = value.as_i64() {
        return Some(n);
    }
    if let Some(n) = value.as_u64() {
        return i64::try_from(n).ok();
    }
    let n = value.as_f64()?;
    if n.is_finite() && n.fract() == 0.0 && n >= i64::MIN as f64 && n <= i64::MAX as f64 {
        Some(n as i64)
    } else {
        None
    }
}

fn num_f64(value: &Value) -> Option<f64> {
    value.as_f64().filter(|n| n.is_finite())
}

fn sum_known(values: impl Iterator<Item = i64>) -> Option<i64> {
    let mut acc: Option<i64> = None;
    for value in values {
        acc = Some(match acc {
            None => value,
            Some(prev) => prev.saturating_add(value),
        });
    }
    acc
}

fn contains_ignore(hay: &str, needle: &str) -> bool {
    !needle.is_empty() && hay.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn unit_of(metric: &str) -> &'static str {
    match metric {
        "cpu" => "percent",
        "commit" | "ws" | "private_ws" => "bytes",
        "handles" | "threads" => "count",
        _ => "unknown",
    }
}

fn ms_text(ms: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp_millis(ms).map(|dt| dt.to_rfc3339())
}

fn ms_text_day(ms: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp_millis(ms).map(|dt| dt.format("%Y-%m-%d").to_string())
}

fn parse_ms(text: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(text).ok().map(|dt| dt.timestamp_millis())
}

fn filetime_text(created_at: i64, known: bool) -> Value {
    if !known || created_at <= 0 {
        return Value::Null;
    }
    let unix = (created_at as u64 / 10_000_000).checked_sub(11_644_473_600);
    match unix.and_then(|secs| DateTime::<Utc>::from_timestamp(secs as i64, 0)) {
        Some(dt) => json!(dt.to_rfc3339()),
        None => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        crate::resource_store::ensure_schema(&conn).unwrap();
        conn
    }

    fn insert_instance(
        conn: &Connection,
        pid: i64,
        created_at: i64,
        generation: i64,
        name: &str,
        parent_pid: Option<i64>,
        parent_created_at: Option<i64>,
        parent_known: bool,
        first_seen: i64,
        last_seen: i64,
        exe: Option<&str>,
        version: Option<&str>,
        role: Option<&str>,
    ) -> i64 {
        conn.execute(
            "INSERT INTO process_instances (
                pid, created_at, generation, creation_known, name, parent_pid, parent_created_at,
                parent_known, first_seen_ms, last_seen_ms, exe_path, file_version, role, framework
            ) VALUES (?1,?2,?3,0,?4,?5,?6,?7,?8,?9,?10,?11,?12,NULL)",
            rusqlite::params![
                pid,
                created_at,
                generation,
                name,
                parent_pid,
                parent_created_at,
                i64::from(parent_known),
                first_seen,
                last_seen,
                exe,
                version,
                role,
            ],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    fn insert_event(conn: &Connection, key: &str, started: i64, ended: i64) -> i64 {
        conn.execute(
            "INSERT INTO resource_anomaly_events (
                track_key, started_ms, triggered_ms, ended_ms, kind, status, patterns, metrics,
                trigger_json, complete, truncated, segment_index, updated_ms
            ) VALUES (?1,?2,?2,?3,'commit','recovered','[]','[]','{}',1,0,0,?3)",
            rusqlite::params![key, started, ended],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    fn insert_actor(conn: &Connection, event_id: i64, instance_id: i64, peak: i64, peak_ms: i64) {
        conn.execute(
            "INSERT INTO resource_anomaly_actors (
                event_id, instance_id, role, subject, parent_link, exited, recovered,
                born_in_window, data_complete, attribution,
                commit_start, commit_peak, commit_end, commit_peak_ms, commit_growth,
                commit_released, commit_released_on_exit
            ) VALUES (?1,?2,'root',1,'root',1,1,0,1,'test',200,?3,200,?4,?5,?6,?6)",
            rusqlite::params![event_id, instance_id, peak, peak_ms, peak - 200, peak - 200],
        )
        .unwrap();
    }

    #[test]
    // C2: 同一 pid 的多次启动按 (pid, created_at, generation) 分开，峰值不跨时刻相加。
    fn cross_launch_cycles_stay_separate_and_do_not_sum_peaks() {
        let conn = mem();
        let t0 = 1_700_000_000_000i64;
        let root1 = insert_instance(&conn, 4242, 100, 1, "app.exe", None, None, false, t0, t0 + 600_000, Some(r"C:\App\app.exe"), Some("1.0"), None);
        insert_instance(&conn, 4243, 101, 0, "helper.exe", Some(4242), Some(100), true, t0, t0 + 660_000, Some(r"C:\App\helper.exe"), None, None);
        let root2 = insert_instance(&conn, 4242, 200, 2, "app.exe", None, None, false, t0 + 3_600_000, t0 + 4_200_000, Some(r"C:\App\app.exe"), Some("1.0"), Some("browser"));
        let root3 = insert_instance(&conn, 4242, 300, 3, "app.exe", None, None, false, t0 + 7_200_000, t0 + 7_800_000, Some(r"C:\App\app.exe"), Some("2.0"), Some("browser"));
        let e1 = insert_event(&conn, "c1", t0, t0 + 10_000);
        let e2 = insert_event(&conn, "c2", t0 + 3_600_000, t0 + 3_610_000);
        let e3 = insert_event(&conn, "c3", t0 + 7_200_000, t0 + 7_210_000);
        insert_actor(&conn, e1, root1, 1000, t0 + 2_000);
        insert_actor(&conn, e2, root2, 1500, t0 + 3_602_000);
        insert_actor(&conn, e3, root3, 900, t0 + 7_202_000);

        let value = investigate_json(
            &conn,
            &InvestigateQuery {
                name: Some("APP.EXE".into()),
                ..InvestigateQuery::default()
            },
        )
        .unwrap();
        assert_eq!(value["found"], true);
        assert_eq!(value["launch_cycles"]["cycle_count"], 3_i64);
        assert_eq!(value["launch_cycles"]["baseline_status"], "observed");
        assert!(value["launch_cycles"].get("normal_baseline").is_none());
        assert_eq!(value["launch_cycles"]["observed_median_peak"], 1000.0);
        let cycles = value["launch_cycles"]["cycles"].as_array().unwrap();
        let mut created: Vec<i64> = cycles.iter().map(|cycle| cycle["root"]["created_at"].as_i64().unwrap()).collect();
        created.sort_unstable();
        assert_eq!(created, vec![100, 200, 300]);
        let mut generations: Vec<i64> = cycles.iter().map(|cycle| cycle["root"]["generation"].as_i64().unwrap()).collect();
        generations.sort_unstable();
        assert_eq!(generations, vec![1, 2, 3]);
        let text = value["launch_cycles"].to_string();
        assert!(!text.contains("2500"), "不同时刻的峰值被加在一起了");
        assert!(!text.contains("3400"));
        assert!(text.contains("inferred_by_structure"));
        assert!(text.contains("\"stored\""));
        assert!(cycles.iter().any(|cycle| cycle["metric"]["simultaneous_peak"].is_null()));
        assert!(cycles.iter().any(|cycle| !cycle["residuals"].as_array().unwrap().is_empty()));
        assert!(value["launch_cycles"]["same_version"].as_array().unwrap().iter().any(|group| group["file_version"] == "1.0"));
        let versions = value["launch_cycles"]["different_version"].as_array().unwrap();
        assert!(versions.iter().any(|group| group["file_version"] == "1.0" && group["highest_peak"].as_i64() == Some(1500)));
        assert!(versions.iter().any(|group| group["file_version"] == "2.0" && group["highest_peak"].as_i64() == Some(900)));
        assert_eq!(value["launch_cycles"]["recurrence_intervals_ms"], json!([3_600_000, 3_600_000]));
        assert!(value["process_identity"]["pid_reuse"].as_array().unwrap().iter().any(|row| row["pid"].as_i64() == Some(4242) && row["instances"].as_array().unwrap().len() == 3));
        assert_eq!(value["trend"]["precision"], "none");
        assert_eq!(value["system_impact_and_stutter"]["stutter"]["relation"], Value::Null);
    }

    #[test]
    // C2: 启动次数不够时明确样本不足，不写正常基线。
    fn fewer_than_three_cycles_do_not_invent_a_baseline() {
        let conn = mem();
        let t0 = 1_700_000_000_000i64;
        let a = insert_instance(&conn, 7, 1, 1, "solo.exe", None, None, false, t0, t0 + 1000, None, Some("1.0"), None);
        let b = insert_instance(&conn, 7, 2, 2, "solo.exe", None, None, false, t0 + 5_000, t0 + 6_000, None, Some("1.0"), None);
        let e1 = insert_event(&conn, "s1", t0, t0 + 500);
        let e2 = insert_event(&conn, "s2", t0 + 5_000, t0 + 5_500);
        insert_actor(&conn, e1, a, 100, t0 + 100);
        insert_actor(&conn, e2, b, 400, t0 + 5_100);
        let value = investigate_json(
            &conn,
            &InvestigateQuery {
                name: Some("solo.exe".into()),
                ..InvestigateQuery::default()
            },
        )
        .unwrap();
        assert_eq!(value["launch_cycles"]["cycle_count"], 2_i64);
        assert_eq!(value["launch_cycles"]["baseline_status"], "insufficient_samples");
        assert!(value["launch_cycles"]["observed_median_peak"].is_null());
        assert!(value["launch_cycles"].get("normal_baseline").is_none());
        let text = serde_json::to_string(&value).unwrap();
        assert!(!text.contains("正常基线"));
        assert!(value["conclusions"].as_array().unwrap().iter().any(|item| {
            item["level"] == "insufficient_evidence" && item["claim"].as_str().unwrap().contains("少于 3 次")
        }));
        let mut peaks: Vec<i64> = value["launch_cycles"]["cycles"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|cycle| cycle.pointer("/metric/highest_single_process_peak/value").and_then(|v| v.as_i64()))
            .collect();
        peaks.sort_unstable();
        assert_eq!(peaks, vec![100, 400]);
        assert!(value["launch_cycles"]["cycles"].as_array().unwrap().iter().all(|cycle| cycle["metric"]["simultaneous_peak"].is_null()));
    }

    fn stutter_db(pid: i64, name: &str, from_ms: i64, to_ms: i64) -> (Connection, i64) {
        let conn = mem();
        let id = insert_instance(&conn, pid, 555, 0, name, None, None, false, from_ms, to_ms, Some(r"C:\App\app.exe"), Some("1.0"), Some("app"));
        conn.execute_batch(
            "CREATE TABLE stutter_events (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                severity TEXT NOT NULL,
                culprits TEXT
            );
            CREATE TABLE stack_samples (
                id INTEGER PRIMARY KEY,
                event_id INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                process_name TEXT NOT NULL,
                module TEXT NOT NULL,
                rva INTEGER NOT NULL,
                sample_count INTEGER NOT NULL
            );
            CREATE TABLE process_modules (
                id INTEGER PRIMARY KEY,
                event_id INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                process_name TEXT NOT NULL,
                module_path TEXT NOT NULL,
                module_size INTEGER NOT NULL
            );",
        )
        .unwrap();
        (conn, id)
    }

    fn ask(conn: &Connection, from_ms: i64, to_ms: i64) -> Value {
        investigate_json(
            conn,
            &InvestigateQuery {
                name: Some("app.exe".into()),
                from_ms: Some(from_ms),
                to_ms: Some(to_ms),
                ..InvestigateQuery::default()
            },
        )
        .unwrap()
    }

    fn insert_stutter(conn: &Connection, from_ms: i64, culprits: &str) -> i64 {
        let stamp = DateTime::<Utc>::from_timestamp_millis(from_ms).unwrap().to_rfc3339();
        conn.execute(
            "INSERT INTO stutter_events (timestamp, duration_ms, severity, culprits) VALUES (?1, 1000, 'major', ?2)",
            rusqlite::params![stamp, culprits],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    #[test]
    // C2: 卡顿列表第 1 名是主因；第 3–6 名是共同贡献；只重合时间和没有卡顿要分开。
    fn stutter_relation_separates_primary_secondary_time_and_none() {
        let from_ms = 1_700_000_000_000i64;
        let to_ms = from_ms + 5_000;
        let (conn, _id) = stutter_db(10, "app.exe", from_ms, to_ms);
        let sid = insert_stutter(
            &conn,
            from_ms + 100,
            r#"[{"pid":10,"name":"app.exe","cpu_usage":80.0,"mem_used_mb":400},{"pid":99,"name":"other.exe","cpu_usage":20.0,"mem_used_mb":100}]"#,
        );
        conn.execute(
            "INSERT INTO stack_samples (event_id, pid, process_name, module, rva, sample_count) VALUES (?1, 10, 'app.exe', 'app.dll', ?2, 8)",
            rusqlite::params![sid, 0x1234i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO process_modules (event_id, pid, process_name, module_path, module_size) VALUES (?1, 10, 'app.exe', 'C:\\App\\app.dll', 4096)",
            [sid],
        )
        .unwrap();
        let primary = ask(&conn, from_ms, to_ms);
        assert_eq!(primary["system_impact_and_stutter"]["stutter"]["relation"], "primary_contributor");
        assert_eq!(primary["system_impact_and_stutter"]["stutter"]["events"][0]["top_stack"][0]["rva"], 0x1234_i64);
        assert_eq!(primary["system_impact_and_stutter"]["stutter"]["events"][0]["top_stack"][0]["module"], "app.dll");
        assert_eq!(primary["system_impact_and_stutter"]["stutter"]["events"][0]["modules"][0]["module_path"], "C:\\App\\app.dll");
        let share = primary["system_impact_and_stutter"]["stutter"]["events"][0]["detail"]["cpu_share_of_matched"].as_f64().unwrap();
        assert!((share - 0.8).abs() < 0.001);

        let (conn, _) = stutter_db(10, "app.exe", from_ms, to_ms);
        insert_stutter(
            &conn,
            from_ms + 100,
            r#"[{"pid":1,"name":"a.exe","cpu_usage":40,"mem_used_mb":40},{"pid":2,"name":"b.exe","cpu_usage":30,"mem_used_mb":30},{"pid":3,"name":"c.exe","cpu_usage":20,"mem_used_mb":20},{"pid":10,"name":"app.exe","cpu_usage":5,"mem_used_mb":5},{"pid":4,"name":"d.exe","cpu_usage":4,"mem_used_mb":4},{"pid":5,"name":"e.exe","cpu_usage":3,"mem_used_mb":3}]"#,
        );
        let secondary = ask(&conn, from_ms, to_ms);
        assert_eq!(secondary["system_impact_and_stutter"]["stutter"]["relation"], "secondary_contributor");

        let (conn, _) = stutter_db(10, "app.exe", from_ms, to_ms);
        insert_stutter(
            &conn,
            from_ms + 100,
            r#"[{"pid":99,"name":"other.exe","cpu_usage":50,"mem_used_mb":50}]"#,
        );
        let overlap = ask(&conn, from_ms, to_ms);
        assert_eq!(overlap["system_impact_and_stutter"]["stutter"]["relation"], "time_correlated");

        let (conn, _) = stutter_db(10, "app.exe", from_ms, to_ms);
        let none = ask(&conn, from_ms, to_ms);
        assert_eq!(none["system_impact_and_stutter"]["stutter"]["relation"], "no_stutter_observed");
    }

    #[test]
    // C2: 进程树合计高于其余嫌疑进程时，即使单进程排名靠后也记为主要贡献者。
    fn stutter_tree_sum_is_primary_when_rank_is_lower() {
        let from_ms = 1_700_000_000_000i64;
        let to_ms = from_ms + 5_000;
        let (conn, root) = stutter_db(10, "app.exe", from_ms, to_ms);
        insert_instance(&conn, 11, 556, 0, "helper.exe", Some(10), Some(555), true, from_ms, to_ms, Some(r"C:\App\helper.exe"), None, None);
        let _ = root;
        insert_stutter(
            &conn,
            from_ms + 100,
            r#"[{"pid":99,"name":"other.exe","cpu_usage":30,"mem_used_mb":10},{"pid":98,"name":"pad.exe","cpu_usage":1,"mem_used_mb":1},{"pid":10,"name":"app.exe","cpu_usage":10,"mem_used_mb":10},{"pid":11,"name":"helper.exe","cpu_usage":40,"mem_used_mb":10}]"#,
        );
        let value = ask(&conn, from_ms, to_ms);
        assert_eq!(value["system_impact_and_stutter"]["stutter"]["relation"], "primary_contributor");
        assert_eq!(value["system_impact_and_stutter"]["stutter"]["events"][0]["detail"]["target_rank"], 3_i64);
        assert_eq!(value["system_impact_and_stutter"]["stutter"]["events"][0]["detail"]["tree_cpu_leads"], true);
    }

    #[test]
    // C2: 用法表和深层快照表不在时，诊断仍然返回，并写明证据不足。
    fn missing_tables_degrade_without_error() {
        let conn = Connection::open_in_memory().unwrap();
        let value = investigate_json(
            &conn,
            &InvestigateQuery {
                name: Some("app.exe".into()),
                from_ms: Some(1),
                to_ms: Some(2),
                ..InvestigateQuery::default()
            },
        )
        .unwrap();
        assert_eq!(value["ok"], true);
        assert_eq!(value["usage_context"]["available"], false);
        assert_eq!(value["usage_context"]["evidence_level"], "insufficient_evidence");
        assert!(value["usage_context"]["reason"].as_str().unwrap().contains("usage_context_events"));
        assert_eq!(value["deep_attribution"]["available"], false);
        assert_eq!(value["deep_attribution"]["evidence_level"], "insufficient_evidence");
        assert!(value["deep_attribution"]["reason"].as_str().unwrap().contains("resource_deep_snapshots"));
        assert!(value["deep_attribution"]["unknown"].as_array().unwrap().contains(&json!("memory_breakdown")));
        assert!(value["system_impact_and_stutter"]["stutter"]["relation"].is_null());
        assert_ne!(value["system_impact_and_stutter"]["stutter"]["relation"], "no_stutter_observed");
        assert_eq!(value["launch_cycles"]["baseline_status"], "insufficient_samples");
        assert!(!serde_json::to_string(&value).unwrap().contains("正常基线"));

        let conn = mem();
        insert_instance(&conn, 10, 1, 0, "app.exe", None, None, false, 1_000, 2_000, None, None, None);
        let value = investigate_json(
            &conn,
            &InvestigateQuery {
                name: Some("app.exe".into()),
                from_ms: Some(1_000),
                to_ms: Some(2_000),
                ..InvestigateQuery::default()
            },
        )
        .unwrap();
        assert_eq!(value["found"], true);
        assert_eq!(value["process_identity"]["focus"]["name"], "app.exe");
        assert_eq!(value["usage_context"]["available"], false);
        assert_eq!(value["deep_attribution"]["available"], false);
        assert!(value["deep_attribution"]["network"]["process_net"]["reason"].as_str().unwrap().contains("process_net"));
    }

    #[test]
    // C2: 使用场景表在窗口内时按状态汇总，窗口外的记录不计入。
    fn usage_context_summarizes_states_in_the_window() {
        let conn = mem();
        let from_ms = 1_700_000_000_000i64;
        let to_ms = from_ms + 10_000;
        insert_instance(&conn, 10, 1, 0, "app.exe", None, None, false, from_ms, to_ms, None, None, None);
        conn.execute_batch(
            "DROP TABLE IF EXISTS usage_context_events;
            CREATE TABLE usage_context_events (
                id INTEGER PRIMARY KEY,
                ts_ms INTEGER NOT NULL,
                state TEXT NOT NULL,
                window_title TEXT
            );",
        )
        .unwrap();
        conn.execute("INSERT INTO usage_context_events (ts_ms, state, window_title) VALUES (?1, 'foreground', 'Doc')", [from_ms + 1]).unwrap();
        conn.execute("INSERT INTO usage_context_events (ts_ms, state, window_title) VALUES (?1, 'minimized', 'Doc')", [from_ms + 2]).unwrap();
        conn.execute("INSERT INTO usage_context_events (ts_ms, state, window_title) VALUES (?1, 'just_closed', 'Doc')", [from_ms + 3]).unwrap();
        conn.execute("INSERT INTO usage_context_events (ts_ms, state, window_title) VALUES (?1, 'foreground', 'Later')", [to_ms + 50_000]).unwrap();
        let value = investigate_json(
            &conn,
            &InvestigateQuery {
                name: Some("app.exe".into()),
                from_ms: Some(from_ms),
                to_ms: Some(to_ms),
                ..InvestigateQuery::default()
            },
        )
        .unwrap();
        assert_eq!(value["usage_context"]["available"], true);
        assert_eq!(value["usage_context"]["counts"]["foreground"], 1_i64);
        assert_eq!(value["usage_context"]["counts"]["minimized"], 1_i64);
        assert_eq!(value["usage_context"]["counts"]["just_closed"], 1_i64);
        assert_eq!(value["usage_context"]["counts"]["background"], 0_i64);
        assert_eq!(value["usage_context"]["window_titles"], json!(["Doc"]));
    }

    #[test]
    // C2: 深层快照取同一时刻的一条；流量按实例对上，pid 复用的行不混进合计。
    fn deep_snapshot_and_network_keep_one_moment_and_pid_identity() {
        let conn = mem();
        let from_ms = 1_700_000_000_000i64;
        let to_ms = from_ms + 10_000;
        insert_instance(&conn, 10, 555, 0, "app.exe", None, None, false, from_ms, to_ms, None, None, Some("app"));
        conn.execute_batch(
            "DROP TABLE IF EXISTS resource_deep_snapshots;
            CREATE TABLE resource_deep_snapshots (
                id INTEGER PRIMARY KEY,
                instance_id INTEGER NOT NULL,
                ts_ms INTEGER NOT NULL,
                memory_breakdown TEXT,
                handle_types TEXT,
                gdi_objects INTEGER,
                user_objects INTEGER,
                hot_threads TEXT
            );
            CREATE TABLE daily_process_net (
                day TEXT NOT NULL,
                process_name TEXT NOT NULL,
                sent INTEGER NOT NULL,
                recv INTEGER NOT NULL
            );
            CREATE TABLE process_net (
                ts INTEGER NOT NULL,
                pid INTEGER NOT NULL,
                pid_start INTEGER NOT NULL,
                sent_bps INTEGER NOT NULL,
                recv_bps INTEGER NOT NULL
            );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resource_deep_snapshots (instance_id, ts_ms, memory_breakdown, handle_types, gdi_objects, user_objects, hot_threads)
             VALUES (1, ?1, '{\"private\":10}', '{\"Event\":2}', 99, 3, '[{\"tid\":1}]')",
            [from_ms + 100],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resource_deep_snapshots (instance_id, ts_ms, memory_breakdown, handle_types, gdi_objects, user_objects, hot_threads)
             VALUES (1, ?1, '{\"private\":12}', '{\"Event\":4}', 12, 5, '[{\"tid\":2}]')",
            [from_ms + 200],
        )
        .unwrap();
        let day = DateTime::<Utc>::from_timestamp_millis(from_ms).unwrap().format("%Y-%m-%d").to_string();
        conn.execute(
            "INSERT INTO daily_process_net (day, process_name, sent, recv) VALUES (?1, 'app.exe', 80, 20)",
            [&day],
        )
        .unwrap();
        let ts = from_ms / 1000;
        conn.execute("INSERT INTO process_net (ts, pid, pid_start, sent_bps, recv_bps) VALUES (?1, 10, 555, 100, 1)", [ts]).unwrap();
        conn.execute("INSERT INTO process_net (ts, pid, pid_start, sent_bps, recv_bps) VALUES (?1, 10, 555, 40, 2)", [ts + 1]).unwrap();
        conn.execute("INSERT INTO process_net (ts, pid, pid_start, sent_bps, recv_bps) VALUES (?1, 10, 999, 999, 9)", [ts + 2]).unwrap();
        let value = investigate_json(
            &conn,
            &InvestigateQuery {
                name: Some("app.exe".into()),
                from_ms: Some(from_ms),
                to_ms: Some(to_ms),
                ..InvestigateQuery::default()
            },
        )
        .unwrap();
        assert_eq!(value["deep_attribution"]["available"], true);
        assert_eq!(value["deep_attribution"]["snapshot"]["gdi_objects"], 12_i64);
        assert_eq!(value["deep_attribution"]["snapshot"]["user_objects"], 5_i64);
        assert_eq!(value["deep_attribution"]["peak_gdi_objects"]["value"], 99_i64);
        assert_eq!(value["deep_attribution"]["snapshot"]["memory_breakdown"]["private"], 12_i64);
        assert!(!value["deep_attribution"].to_string().contains("111"));
        assert_eq!(value["deep_attribution"]["network"]["daily_process_net"]["rows"][0]["sent"], 80_i64);
        assert_eq!(value["deep_attribution"]["network"]["process_net"]["sent_bytes_sum"], 140_i64);
        assert_eq!(value["deep_attribution"]["network"]["process_net"]["peak_sent_bps"]["value"], 100_i64);
        assert_eq!(value["deep_attribution"]["network"]["process_net"]["pid_reuse_rows_excluded"], 1_i64);
    }

    #[test]
    // C2: 已入库的使用场景和深层快照按各自的列读取，同一条快照里的 GDI 与 USER 不和另一时刻相加。
    fn stored_usage_and_deep_columns_keep_each_moment() {
        let conn = mem();
        let from_ms = 1_700_000_000_000i64;
        let to_ms = from_ms + 10_000;
        let id = insert_instance(&conn, 10, 555, 0, "app.exe", None, None, false, from_ms, to_ms, None, None, Some("app"));
        let insert_usage = |ts: i64, fg: i64, minimized: i64, state: &str, closed: &str| {
            conn.execute(
                "INSERT INTO usage_context_events (
                    ts_ms, fg_pid, fg_exe, fg_title, fg_minimized, user_idle_ms,
                    interaction_state, visible_pids_json, closed_pids_json
                ) VALUES (?1, ?2, 'app.exe', 'Doc', ?3, 0, ?4, '[]', ?5)",
                rusqlite::params![ts, fg, minimized, state, closed],
            )
            .unwrap();
        };
        insert_usage(from_ms + 1, 10, 0, "active", "[]");
        insert_usage(from_ms + 2, 10, 1, "active", "[]");
        insert_usage(from_ms + 3, 99, 0, "active", "[10]");
        insert_usage(from_ms + 4, 99, 0, "idle_away", "[]");
        insert_usage(to_ms + 50_000, 10, 0, "active", "[]");
        conn.execute(
            "INSERT INTO resource_deep_snapshots (
                instance_id, pid, ts_ms, phase,
                mem_breakdown_json, handle_types_json, gui_objects_json, hot_threads_json
            ) VALUES (?1, 10, ?2, 'peak', '{\"private\":10}', '{\"types\":[]}', '{\"gdi\":99,\"user\":3}', '[]')",
            rusqlite::params![id, from_ms + 100],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resource_deep_snapshots (
                instance_id, pid, ts_ms, phase,
                mem_breakdown_json, handle_types_json, gui_objects_json, hot_threads_json
            ) VALUES (?1, 10, ?2, 'later', '{\"private\":12}', '{\"types\":[]}', '{\"gdi\":12,\"user\":5}', '[]')",
            rusqlite::params![id, from_ms + 200],
        )
        .unwrap();
        let value = investigate_json(
            &conn,
            &InvestigateQuery {
                name: Some("app.exe".into()),
                from_ms: Some(from_ms),
                to_ms: Some(to_ms),
                ..InvestigateQuery::default()
            },
        )
        .unwrap();
        assert_eq!(value["usage_context"]["available"], true);
        assert_eq!(value["usage_context"]["counts"]["foreground"], 1_i64);
        assert_eq!(value["usage_context"]["counts"]["minimized"], 1_i64);
        assert_eq!(value["usage_context"]["counts"]["just_closed"], 1_i64);
        assert_eq!(value["usage_context"]["counts"]["idle"], 1_i64);
        assert_eq!(value["usage_context"]["counts"]["background"], 0_i64);
        assert_eq!(value["usage_context"]["window_titles"], json!(["Doc"]));
        assert_eq!(value["deep_attribution"]["snapshot"]["gdi_objects"], 12_i64);
        assert_eq!(value["deep_attribution"]["snapshot"]["user_objects"], 5_i64);
        assert_eq!(value["deep_attribution"]["snapshot"]["memory_breakdown"]["private"], 12_i64);
        assert_eq!(value["deep_attribution"]["peak_gdi_objects"]["value"], 99_i64);
        assert!(!value["deep_attribution"].to_string().contains("111"));
    }
}
