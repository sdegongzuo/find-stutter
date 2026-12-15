use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Local};
use find_stutter_core::resource_history::decode_minute;
use find_stutter_core::resource_store::{self, EventFilter};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};

#[derive(Clone)]
enum Focus {
    Overview,
    Alert { name: String },
    Detail(i64),
    Minute(i64),
    Process(i64),
    App { pid: u32, created: i64, generation: u32, name: String },
}

struct Loaded {
    epoch: u64,
    view: i32,
    banner: String,
    coverage: String,
    rows: Vec<crate::HistEvent>,
    subrows: Vec<crate::HistEvent>,
    title: String,
    note: String,
    chart: Option<slint::SharedPixelBuffer<slint::Rgb8Pixel>>,
    selected: i32,
    replace_rows: bool,
    remember_overview: Option<(Option<slint::SharedPixelBuffer<slint::Rgb8Pixel>>, String)>,
}

#[derive(Clone)]
struct OverviewMem {
    chart: Option<slint::SharedPixelBuffer<slint::Rgb8Pixel>>,
    banner: String,
}

pub struct ResourcePage {
    db: PathBuf,
    epoch: Arc<AtomicU64>,
    range: i32,
    filter: i32,
    search: String,
    keep: Arc<Mutex<OverviewMem>>,
}

impl ResourcePage {
    pub fn attach(ui: &crate::Analysis, db: PathBuf) -> Rc<RefCell<Self>> {
        let page = Rc::new(RefCell::new(Self {
            db,
            epoch: Arc::new(AtomicU64::new(0)),
            range: 3,
            filter: 0,
            search: String::new(),
            keep: Arc::new(Mutex::new(OverviewMem { chart: None, banner: String::new() })),
        }));
        let weak = ui.as_weak();
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_resource_mode_changed(move |on| {
                let Some(ui) = weak.upgrade() else { return };
                if on {
                    page.borrow_mut().reload(&ui, Focus::Overview);
                }
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_range_picked(move |index| {
                let Some(ui) = weak.upgrade() else { return };
                page.borrow_mut().range = index;
                ui.set_rh_range(index);
                ui.set_rh_view(0);
                page.borrow_mut().reload(&ui, Focus::Overview);
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_filter_picked(move |index| {
                let Some(ui) = weak.upgrade() else { return };
                page.borrow_mut().filter = index;
                ui.set_rh_filter(index);
                ui.set_rh_view(0);
                page.borrow_mut().reload(&ui, Focus::Overview);
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_search_changed(move |text| {
                let Some(ui) = weak.upgrade() else { return };
                page.borrow_mut().search = text.to_string();
                ui.set_rh_view(0);
                page.borrow_mut().reload(&ui, Focus::Overview);
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_row_picked(move |id| {
                let Some(ui) = weak.upgrade() else { return };
                ui.set_rh_selected(id);
                page.borrow_mut().reload(&ui, Focus::Detail(id as i64));
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_back(move || {
                let Some(ui) = weak.upgrade() else { return };
                let keep = page.borrow().keep.lock().unwrap().clone();
                ui.set_rh_view(0);
                ui.set_rh_banner(SharedString::from(keep.banner));
                ui.set_rh_detail_title(SharedString::from(""));
                ui.set_rh_detail_note(SharedString::from(""));
                if let Some(buf) = keep.chart {
                    ui.set_rh_chart(slint::Image::from_rgb8(buf));
                    ui.set_rh_has_chart(true);
                } else {
                    ui.set_rh_has_chart(false);
                }
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_open_minute(move |id| {
                let Some(ui) = weak.upgrade() else { return };
                page.borrow_mut().reload(&ui, Focus::Minute(id as i64));
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_open_process(move |id| {
                let Some(ui) = weak.upgrade() else { return };
                page.borrow_mut().reload(&ui, Focus::Process(id as i64));
            });
        }
        page
    }

    pub fn show_overview(&mut self, ui: &crate::Analysis) {
        ui.set_resource_mode(true);
        self.search.clear();
        ui.set_rh_query(SharedString::from(""));
        self.reload(ui, Focus::Overview);
    }

    pub fn open_target(&mut self, ui: &crate::Analysis, name: &str, pid: u32, created: i64, prefer_event: bool) {
        ui.set_resource_mode(true);
        ui.set_rh_query(SharedString::from(name));
        self.search = name.to_string();
        if prefer_event {
            self.reload(ui, Focus::Alert { name: name.to_string() });
            return;
        }
        self.reload(ui, Focus::App { pid, created, generation: 0, name: name.to_string() });
    }

    fn reload(&mut self, ui: &crate::Analysis, focus: Focus) {
        let view = match &focus {
            Focus::Overview | Focus::Alert { .. } => 0,
            Focus::Detail(_) => 1,
            Focus::Minute(_) => 2,
            Focus::Process(_) | Focus::App { .. } => 3,
        };
        ui.set_rh_view(view);
        ui.set_rh_banner(SharedString::from("正在读取…"));
        let epoch = self.epoch.fetch_add(1, Ordering::Relaxed) + 1;
        let db = self.db.clone();
        let range = self.range;
        let filter = self.filter;
        let search = self.search.clone();
        let token = self.epoch.clone();
        let keep = self.keep.clone();
        let weak = ui.as_weak();
        std::thread::Builder::new()
            .name("resource-history".into())
            .spawn(move || {
                let loaded = load(&db, epoch, range, filter, &search, focus);
                let _ = slint::invoke_from_event_loop(move || apply(weak, token, keep, loaded));
            })
            .ok();
    }
}

fn apply(weak: Weak<crate::Analysis>, token: Arc<AtomicU64>, keep: Arc<Mutex<OverviewMem>>, loaded: Loaded) {
    let Some(ui) = weak.upgrade() else { return };
    if token.load(Ordering::Relaxed) != loaded.epoch {
        return;
    }
    if let Some((chart, banner)) = loaded.remember_overview.clone() {
        *keep.lock().unwrap() = OverviewMem { chart, banner };
    }
    ui.set_rh_view(loaded.view);
    ui.set_rh_banner(SharedString::from(loaded.banner.clone()));
    ui.set_rh_coverage(SharedString::from(loaded.coverage));
    ui.set_rh_detail_title(SharedString::from(loaded.title));
    ui.set_rh_detail_note(SharedString::from(loaded.note));
    ui.set_rh_selected(loaded.selected);
    if loaded.replace_rows {
        ui.set_rh_rows(ModelRc::from(Rc::new(VecModel::from(loaded.rows))));
    }
    ui.set_rh_subrows(ModelRc::from(Rc::new(VecModel::from(loaded.subrows))));
    if let Some(buf) = loaded.chart.clone() {
        ui.set_rh_chart(slint::Image::from_rgb8(buf));
        ui.set_rh_has_chart(true);
    } else if loaded.view != 0 {
        ui.set_rh_has_chart(false);
    }
}

fn load(db: &Path, epoch: u64, range: i32, filter: i32, search: &str, focus: Focus) -> Loaded {
    let (from_ms, to_ms) = bounds(range);
    let conn = match open_read(db) {
        Ok(conn) => conn,
        Err(err) => {
            return blank(epoch, view_of(&focus), format!("读不到记录：{err}"), String::new());
        }
    };
    let coverage_value = resource_store::history_coverage_json(&conn).unwrap_or_else(|err| {
        serde_json::json!({ "note": format!("分钟范围读失败：{err}") })
    });
    let coverage = coverage_text(&coverage_value, range);
    match focus {
        Focus::Overview => load_overview(&conn, epoch, from_ms, to_ms, range, filter, search, coverage),
        Focus::Alert { name } => {
            let mut overview = load_overview(&conn, epoch, from_ms, to_ms, range, 0, &name, coverage.clone());
            if let Some(first) = overview.rows.first() {
                let id = first.id as i64;
                let rows = std::mem::take(&mut overview.rows);
                let remembered = overview.remember_overview.clone();
                let mut detail = load_detail(&conn, epoch, id, coverage);
                detail.rows = rows;
                detail.replace_rows = true;
                detail.remember_overview = remembered;
                detail
            } else {
                overview
            }
        }
        Focus::Detail(id) => load_detail(&conn, epoch, id, coverage),
        Focus::Minute(id) => load_minute(&conn, epoch, id, coverage),
        Focus::Process(id) => load_process_from_event(&conn, epoch, id, from_ms, to_ms, coverage),
        Focus::App { pid, created, generation, name } => {
            load_app(&conn, epoch, pid, created, generation, &name, from_ms, to_ms, coverage)
        }
    }
}

fn load_overview(
    conn: &Connection,
    epoch: u64,
    from_ms: i64,
    to_ms: i64,
    range: i32,
    filter: i32,
    search: &str,
    coverage: String,
) -> Loaded {
    let events = resource_store::events_json(
        conn,
        &EventFilter {
            from_ms,
            to_ms,
            name: None,
            kind: None,
            limit: 200,
        },
    );
    let mut banner = if range == 6 {
        "这 7 天列出异常事件。进程曲线只画库里真实有的分钟，缺的地方断开，不会补成 0。".into()
    } else {
        String::new()
    };
    let mut rows = Vec::new();
    match events {
        Ok(value) if value.get("ok").and_then(|v| v.as_bool()) == Some(false) => {
            banner = value.get("error").and_then(|v| v.as_str()).unwrap_or("还没有异常记录").into();
        }
        Ok(value) => {
            let needle = search.trim().to_ascii_lowercase();
            for event in value.get("events").and_then(|v| v.as_array()).into_iter().flatten() {
                let status = event.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if !filter_allows(filter, status) {
                    continue;
                }
                let name = event.get("subject").and_then(|v| v.as_str()).unwrap_or("未归因");
                let kind = event.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let pid_text = String::new();
                if !needle.is_empty()
                    && !name.to_ascii_lowercase().contains(&needle)
                    && !kind.to_ascii_lowercase().contains(&needle)
                    && !pid_text.contains(&needle)
                {
                    continue;
                }
                let id = event.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                rows.push(line(
                    id as i32,
                    local_text(event.get("triggered_ms").and_then(|v| v.as_i64()).unwrap_or(0)),
                    name,
                    kind_label(kind),
                    event_delta(event),
                    status_label(status),
                    "",
                ));
            }
            if rows.is_empty() && banner.is_empty() {
                banner = "这个范围里没有资源异常。没有发生的异常不会被补出来。".into();
            }
        }
        Err(err) => banner = format!("异常列表读失败：{err}"),
    }
    let chart = system_chart(conn, from_ms, to_ms);
    if chart.is_none() && banner.is_empty() {
        banner = "这段没有系统句柄的分钟点，所以不画曲线。".into();
    }
    let remembered = Some((chart.clone(), banner.clone()));
    Loaded {
        epoch,
        view: 0,
        banner,
        coverage,
        rows,
        subrows: Vec::new(),
        title: String::new(),
        note: String::new(),
        chart,
        selected: -1,
        replace_rows: true,
        remember_overview: remembered,
    }
}

fn load_detail(conn: &Connection, epoch: u64, id: i64, coverage: String) -> Loaded {
    let detail = resource_store::event_detail_json(conn, id).ok();
    let rank = resource_store::rank_json(conn, id, "handles").ok();
    let series = resource_store::series_json(conn, id, None, None, None).ok();
    let found = detail.as_ref().and_then(|v| v.get("found")).and_then(|v| v.as_bool()).unwrap_or(false);
    if !found {
        return blank(epoch, 1, "没有找到这次异常。".into(), coverage);
    }
    let event = &detail.unwrap()["event"];
    let name = rank
        .as_ref()
        .and_then(|v| v.get("actors"))
        .and_then(|v| v.as_array())
        .and_then(|rows| rows.iter().find(|row| row.get("role").and_then(|v| v.as_str()) == Some("subject")))
        .and_then(|row| row.pointer("/identity/name"))
        .and_then(|v| v.as_str())
        .unwrap_or("这次异常");
    let mut subrows = Vec::new();
    if let Some(actors) = rank.as_ref().and_then(|v| v.get("actors")).and_then(|v| v.as_array()) {
        for actor in actors {
            let growth = actor.pointer("/handles/growth").and_then(|v| v.as_i64());
            let peak = actor.pointer("/handles/peak").and_then(|v| v.as_i64());
            let delta = match (growth, peak) {
                (Some(g), Some(p)) => format!("句柄 {g:+} / 峰值 {p}"),
                (Some(g), None) => format!("句柄 {g:+}"),
                (None, Some(p)) => format!("峰值 {p}"),
                (None, None) => "句柄没有读数".into(),
            };
            let exited = actor.get("exited").and_then(|v| v.as_bool()).unwrap_or(false);
            subrows.push(line(
                actor.pointer("/identity/instance_id").and_then(|v| v.as_i64()).unwrap_or(0) as i32,
                role_label(actor.get("role").and_then(|v| v.as_str()).unwrap_or("")),
                actor.pointer("/identity/name").and_then(|v| v.as_str()).unwrap_or(""),
                format!("PID {}", actor.pointer("/identity/pid").and_then(|v| v.as_i64()).unwrap_or(0)),
                delta,
                if exited { "已退出" } else { "仍在" },
                "",
            ));
        }
    }
    let mut values = Vec::new();
    if let Some(points) = series.as_ref().and_then(|v| v.get("points")).and_then(|v| v.as_array()) {
        for point in points {
            if point.get("gap_before").and_then(|v| v.as_bool()).unwrap_or(false) {
                values.push(None);
            }
            values.push(point.get("handles").and_then(|v| v.as_i64()).map(|v| v as f64));
        }
    }
    let chart = if values.iter().any(|v| v.is_some()) {
        Some(crate::chart::render_history_line(&values, 960, 140, [0x16, 0x68, 0xdc]))
    } else {
        None
    };
    let note = format!(
        "秒级实测，{}。分钟摘要不会接到这条曲线上。{}",
        status_label(event.get("status").and_then(|v| v.as_str()).unwrap_or("")),
        if event.get("complete").and_then(|v| v.as_bool()) == Some(false) {
            "这次记录不完整。"
        } else {
            ""
        }
    );
    Loaded {
        epoch,
        view: 1,
        banner: if chart.is_none() { "这次异常没有秒级句柄曲线。".into() } else { String::new() },
        coverage,
        rows: Vec::new(),
        subrows,
        title: format!("{name} · {}", kind_label(event.get("kind").and_then(|v| v.as_str()).unwrap_or(""))),
        note,
        chart,
        selected: id as i32,
        replace_rows: false,
        remember_overview: None,
    }
}

fn load_minute(conn: &Connection, epoch: u64, id: i64, coverage: String) -> Loaded {
    let triggered = resource_store::event_detail_json(conn, id)
        .ok()
        .and_then(|v| v.pointer("/event/triggered_ms").and_then(|v| v.as_i64()));
    let Some(ts) = triggered else {
        return blank(epoch, 2, "没有这次异常的时间，不能回放那一分钟。".into(), coverage);
    };
    let at = resource_store::history_at_json(conn, ts, 80).unwrap_or_else(|err| serde_json::json!({ "available": false, "note": err.to_string() }));
    if at.get("available").and_then(|v| v.as_bool()) == Some(false) {
        return Loaded {
            epoch,
            view: 2,
            banner: at.get("note").and_then(|v| v.as_str()).unwrap_or("这一分钟没有记录").into(),
            coverage,
            rows: Vec::new(),
            subrows: Vec::new(),
            title: local_text(ts),
            note: "这是分钟统计。没有这一分钟时不会用前后的数补一条曲线。".into(),
            chart: None,
            selected: id as i32,
            replace_rows: false,
            remember_overview: None,
        };
    }
    let mut subrows = Vec::new();
    for (i, row) in at.get("rows").and_then(|v| v.as_array()).into_iter().flatten().enumerate() {
        let last = row.pointer("/handles/last").and_then(|v| v.as_i64());
        subrows.push(line(
            i as i32,
            if row.get("exited").and_then(|v| v.as_bool()).unwrap_or(false) { "已退出" } else { "这一分钟" },
            row.get("name").and_then(|v| v.as_str()).unwrap_or(""),
            format!("PID {}", row.get("pid").and_then(|v| v.as_i64()).unwrap_or(0)),
            last.map(|v| format!("句柄 {v}")).unwrap_or_else(|| "句柄没有读数".into()),
            if at.get("complete").and_then(|v| v.as_bool()) == Some(false) { "未完成" } else { "分钟" },
            "",
        ));
    }
    Loaded {
        epoch,
        view: 2,
        banner: String::new(),
        coverage,
        rows: Vec::new(),
        subrows,
        title: local_text(at.get("minute_ms").and_then(|v| v.as_i64()).unwrap_or(ts)),
        note: "这是这一分钟里各进程的统计，不是某一秒的快照。".into(),
        chart: None,
        selected: id as i32,
        replace_rows: false,
        remember_overview: None,
    }
}

fn load_process_from_event(conn: &Connection, epoch: u64, id: i64, from_ms: i64, to_ms: i64, coverage: String) -> Loaded {
    let actors = resource_store::rank_json(conn, id, "handles").ok();
    let subject = actors
        .as_ref()
        .and_then(|v| v.get("actors"))
        .and_then(|v| v.as_array())
        .and_then(|rows| {
            rows.iter()
                .find(|row| row.get("role").and_then(|v| v.as_str()) == Some("subject"))
                .or_else(|| rows.first())
        });
    let Some(subject) = subject else {
        return blank(epoch, 3, "这次异常没有可以回看的进程。".into(), coverage);
    };
    let pid = subject.pointer("/identity/pid").and_then(|v| v.as_i64()).unwrap_or(0) as u32;
    let created = subject.pointer("/identity/created_at_100ns").and_then(|v| v.as_i64()).unwrap_or(0);
    let generation = subject.pointer("/identity/generation").and_then(|v| v.as_i64()).unwrap_or(0) as u32;
    let name = subject.pointer("/identity/name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    load_app(conn, epoch, pid, created, generation, &name, from_ms, to_ms, coverage)
}

fn load_app(
    conn: &Connection,
    epoch: u64,
    pid: u32,
    created: i64,
    generation: u32,
    name: &str,
    from_ms: i64,
    to_ms: i64,
    coverage: String,
) -> Loaded {
    let series = resource_store::history_series_json(conn, pid, created, generation, from_ms, to_ms, "handles")
        .unwrap_or_else(|err| serde_json::json!({ "available": false, "note": err.to_string() }));
    let mut values = Vec::new();
    let mut prev_minute: Option<i64> = None;
    let mut subrows = Vec::new();
    if series.get("available") != Some(&Value::Bool(false)) {
        for point in series.get("points").and_then(|v| v.as_array()).into_iter().flatten() {
            let minute = point.get("minute_ms").and_then(|v| v.as_i64()).unwrap_or(0);
            if let Some(prev) = prev_minute {
                if minute - prev > 60_000 {
                    values.push(None);
                }
            }
            prev_minute = Some(minute);
            let last = point.pointer("/metric/last").and_then(|v| v.as_i64());
            values.push(last.map(|v| v as f64));
            subrows.push(line(
                subrows.len() as i32,
                local_text(minute),
                name,
                "句柄",
                last.map(|v| v.to_string()).unwrap_or_else(|| "没有读数".into()),
                if point.get("exited").and_then(|v| v.as_bool()).unwrap_or(false) { "已退出" } else { "分钟" },
                "",
            ));
        }
    }
    let chart = if values.iter().any(|v| v.is_some()) {
        Some(crate::chart::render_history_line(&values, 960, 140, [0x02, 0x7a, 0x48]))
    } else {
        None
    };
    let banner = if series.get("available") == Some(&Value::Bool(false)) || values.iter().all(|v| v.is_none()) {
        "还没有这个进程实例的分钟记录。不会用同名的另一个进程来补。".into()
    } else {
        String::new()
    };
    Loaded {
        epoch,
        view: 3,
        banner,
        coverage,
        rows: Vec::new(),
        subrows,
        title: format!("{name} · PID {pid}"),
        note: "这是这一个进程实例的分钟曲线。创建时间不同的同名进程不会并进来。这里按采样时的父子关系，不是进程详情里的应用拆分。".into(),
        chart,
        selected: -1,
        replace_rows: false,
        remember_overview: None,
    }
}

fn system_chart(conn: &Connection, from_ms: i64, to_ms: i64) -> Option<slint::SharedPixelBuffer<slint::Rgb8Pixel>> {
    let mut stmt = conn
        .prepare("SELECT minute_ms, blob FROM resource_minute_blocks WHERE minute_ms>=?1 AND minute_ms<=?2 ORDER BY minute_ms")
        .ok()?;
    let rows = stmt.query_map([from_ms, to_ms], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))).ok()?;
    let mut values = Vec::new();
    let mut prev: Option<i64> = None;
    for row in rows.flatten() {
        let (minute, blob) = row;
        if let Some(prev) = prev {
            if minute - prev > 60_000 {
                values.push(None);
            }
        }
        prev = Some(minute);
        let decoded = decode_minute(&blob);
        values.push(decoded.and_then(|m| m.sys.handles.last).map(|v| v as f64));
    }
    if values.iter().any(|v| v.is_some()) {
        Some(crate::chart::render_history_line(&values, 960, 140, [0x16, 0x68, 0xdc]))
    } else {
        None
    }
}

fn blank(epoch: u64, view: i32, banner: String, coverage: String) -> Loaded {
    Loaded {
        epoch,
        view,
        banner,
        coverage,
        rows: Vec::new(),
        subrows: Vec::new(),
        title: String::new(),
        note: String::new(),
        chart: None,
        selected: -1,
        replace_rows: view == 0,
        remember_overview: None,
    }
}

fn view_of(focus: &Focus) -> i32 {
    match focus {
        Focus::Overview | Focus::Alert { .. } => 0,
        Focus::Detail(_) => 1,
        Focus::Minute(_) => 2,
        Focus::Process(_) | Focus::App { .. } => 3,
    }
}

fn line(id: i32, time: impl Into<String>, name: impl Into<String>, kind: impl Into<String>, delta: impl Into<String>, status: impl Into<String>, note: impl Into<String>) -> crate::HistEvent {
    crate::HistEvent {
        id,
        time: SharedString::from(time.into()),
        name: SharedString::from(name.into()),
        kind: SharedString::from(kind.into()),
        delta: SharedString::from(delta.into()),
        status: SharedString::from(status.into()),
        note: SharedString::from(note.into()),
    }
}

fn bounds(index: i32) -> (i64, i64) {
    let now = Local::now();
    let from = match index {
        0 => now - Duration::minutes(15),
        1 => now - Duration::hours(1),
        2 => now - Duration::hours(6),
        4 => start_of_day(now),
        5 => start_of_day(now - Duration::days(1)),
        6 => now - Duration::days(7),
        _ => now - Duration::hours(24),
    };
    let to = if index == 5 { start_of_day(now) } else { now };
    (from.timestamp_millis(), to.timestamp_millis())
}

fn start_of_day(now: DateTime<Local>) -> DateTime<Local> {
    now.date_naive()
        .and_hms_opt(0, 0, 0)
        .and_then(|naive| naive.and_local_timezone(Local).single())
        .unwrap_or(now)
}

fn local_text(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms)
        .map(|t| t.with_timezone(&Local).format("%m-%d %H:%M").to_string())
        .unwrap_or_else(|| "—".into())
}

fn coverage_text(value: &Value, range: i32) -> String {
    let oldest = value.get("oldest_ms").and_then(|v| v.as_i64());
    let newest = value.get("newest_ms").and_then(|v| v.as_i64());
    let span = match (oldest, newest) {
        (Some(a), Some(b)) => format!("进程分钟：{} 至 {}。", local_text(a), local_text(b)),
        _ => value.get("note").and_then(|v| v.as_str()).unwrap_or("还没有进程分钟记录。").to_string(),
    };
    let tail = if range == 6 {
        "异常事件按保留的摘要列出。没有分钟的时段不连线。"
    } else {
        "点进一次异常看秒级曲线。分钟和秒不会被连成同一条线。"
    };
    format!("{span}{tail}")
}

fn filter_allows(filter: i32, status: &str) -> bool {
    match filter {
        1 => status == "recovered",
        2 => status == "ongoing",
        3 => status == "exited",
        4 => status == "insufficient" || status == "interrupted",
        _ => true,
    }
}

fn status_label(status: &str) -> String {
    match status {
        "recovered" => "已恢复".into(),
        "ongoing" => "尚未恢复".into(),
        "exited" => "已退出".into(),
        "insufficient" => "数据不足".into(),
        "interrupted" => "已中断".into(),
        other => other.to_string(),
    }
}

fn kind_label(kind: &str) -> String {
    match kind {
        "spike" => "尖峰".into(),
        "growth" => "持续增长".into(),
        "high" => "高句柄".into(),
        "release" => "回落".into(),
        other => other.to_string(),
    }
}

fn role_label(role: &str) -> String {
    match role {
        "subject" => "主体".into(),
        "parent" => "父进程".into(),
        "child" => "子进程".into(),
        other => other.to_string(),
    }
}

fn event_delta(event: &Value) -> String {
    let metric = event.get("peak_metric").and_then(|v| v.as_str()).unwrap_or("");
    if metric == "handles" {
        let start = event.pointer("/system_handles/start").and_then(|v| v.as_i64());
        let peak = event.pointer("/system_handles/peak").and_then(|v| v.as_i64());
        if let (Some(start), Some(peak)) = (start, peak) {
            return format!("系统句柄 {:+}", peak - start);
        }
    }
    if metric.is_empty() { "—".into() } else { "见详情".into() }
}

fn open_read(path: &Path) -> anyhow::Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}
