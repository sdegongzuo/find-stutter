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
    Alert { name: String, pid: u32, created: i64 },
    Detail { event: i64, instance: Option<i64> },
    Minute(i64),
    MinuteAt(i64),
    Instance(i64),
    App { pid: u32, created: i64, generation: u32, name: String },
}

#[derive(Clone)]
struct ShownProc {
    pid: u32,
    created: i64,
    generation: u32,
    name: String,
}

#[derive(Clone, Default)]
struct Cursor {
    minute_ms: Option<i64>,
    event_id: Option<i64>,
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
    diag_trend: String,
    diag_context: String,
    diag_deep: String,
    can_inspect: bool,
    chart: Option<slint::SharedPixelBuffer<slint::Rgb8Pixel>>,
    selected: i32,
    replace_rows: bool,
    remember_overview: Option<(Option<slint::SharedPixelBuffer<slint::Rgb8Pixel>>, String)>,
    shown: Option<ShownProc>,
    minute_ms: Option<i64>,
    event_id: Option<i64>,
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
    lens: i32,
    sort: i32,
    view: i32,
    search: String,
    keep: Arc<Mutex<OverviewMem>>,
    cursor: Arc<Mutex<Cursor>>,
    shown: Arc<Mutex<Option<ShownProc>>>,
    detail_instance: Option<i64>,
}

struct OpenResourcePage {
    id: u64,
    page: std::rc::Weak<RefCell<ResourcePage>>,
}

thread_local! {
    static OPEN_RESOURCE_PAGE: RefCell<Option<OpenResourcePage>> = RefCell::new(None);
}

fn remember_resource_page(page: &Rc<RefCell<ResourcePage>>) -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    OPEN_RESOURCE_PAGE.with(|slot| {
        *slot.borrow_mut() = Some(OpenResourcePage { id, page: Rc::downgrade(page) });
    });
    id
}

fn upgrade_resource_page(id: u64) -> Option<Rc<RefCell<ResourcePage>>> {
    OPEN_RESOURCE_PAGE.with(|slot| {
        let slot = slot.borrow();
        let open = slot.as_ref()?;
        if open.id != id {
            return None;
        }
        open.page.upgrade()
    })
}

impl ResourcePage {
    pub fn attach(ui: &crate::Analysis, db: PathBuf) -> Rc<RefCell<Self>> {
        let page = Rc::new(RefCell::new(Self {
            db,
            epoch: Arc::new(AtomicU64::new(0)),
            range: 3,
            filter: 0,
            lens: 0,
            sort: 0,
            view: 0,
            search: String::new(),
            keep: Arc::new(Mutex::new(OverviewMem { chart: None, banner: String::new() })),
            cursor: Arc::new(Mutex::new(Cursor::default())),
            shown: Arc::new(Mutex::new(None)),
            detail_instance: None,
        }));
        let page_id = remember_resource_page(&page);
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
                let view = page.borrow().view;
                if view == 2 {
                    if let Some(ms) = page.borrow().cursor.lock().unwrap().minute_ms {
                        page.borrow_mut().reload(&ui, Focus::MinuteAt(ms));
                    }
                } else if view == 0 {
                    page.borrow_mut().reload(&ui, Focus::Overview);
                }
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_lens_picked(move |index| {
                let Some(ui) = weak.upgrade() else { return };
                page.borrow_mut().lens = index;
                ui.set_rh_lens(index);
                ui.set_rh_view(0);
                page.borrow_mut().reload(&ui, Focus::Overview);
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_sort_picked(move |index| {
                let Some(ui) = weak.upgrade() else { return };
                page.borrow_mut().sort = index;
                ui.set_rh_sort(index);
                if let Some(ms) = page.borrow().cursor.lock().unwrap().minute_ms {
                    page.borrow_mut().reload(&ui, Focus::MinuteAt(ms));
                }
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_row_picked(move |id| {
                let Some(ui) = weak.upgrade() else { return };
                ui.set_rh_selected(id);
                if page.borrow().view == 0 && page.borrow().lens == 1 {
                    page.borrow_mut().reload(&ui, Focus::MinuteAt(id as i64 * 60_000));
                } else {
                    page.borrow_mut().reload(&ui, Focus::Detail { event: id as i64, instance: None });
                }
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_back(move || {
                let Some(ui) = weak.upgrade() else { return };
                let keep = page.borrow().keep.lock().unwrap().clone();
                page.borrow_mut().view = 0;
                ui.set_rh_view(0);
                ui.set_rh_banner(SharedString::from(keep.banner));
                ui.set_rh_detail_title(SharedString::from(""));
                ui.set_rh_detail_note(SharedString::from(""));
                ui.set_rh_diag_trend(SharedString::from(""));
                ui.set_rh_diag_context(SharedString::from(""));
                ui.set_rh_diag_deep(SharedString::from(""));
                ui.set_rh_can_inspect(false);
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
            ui.on_rh_open_process(move |_id| {
                let Some(ui) = weak.upgrade() else { return };
                let shown = page.borrow().shown.lock().unwrap().clone();
                match shown {
                    Some(proc) => page.borrow_mut().reload(
                        &ui,
                        Focus::App {
                            pid: proc.pid,
                            created: proc.created,
                            generation: proc.generation,
                            name: proc.name,
                        },
                    ),
                    None => ui.set_rh_banner(SharedString::from(
                        "这次异常没有记下主体进程。点下面某一行选定后再看，不会改开别的进程。",
                    )),
                }
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_subrow_picked(move |id| {
                let Some(ui) = weak.upgrade() else { return };
                if id < 0 {
                    return;
                }
                let view = page.borrow().view;
                if view == 1 {
                    let Some(event) = page.borrow().cursor.lock().unwrap().event_id else { return };
                    page.borrow_mut().reload(&ui, Focus::Detail { event, instance: Some(id as i64) });
                } else if view == 2 {
                    page.borrow_mut().reload(&ui, Focus::Instance(id as i64));
                } else if view == 3 {
                    page.borrow_mut().reload(&ui, Focus::MinuteAt(id as i64 * 60_000));
                }
            });
        }
        {
            let page = page.clone();
            let weak = weak.clone();
            ui.on_rh_inspect_live(move |id| {
                let Some(ui) = weak.upgrade() else { return };
                if id < 0 {
                    return;
                }
                let event_id = id as i64;
                let db = page.borrow().db.clone();
                let instance = page.borrow().detail_instance;
                ui.set_rh_banner(SharedString::from("正在现场深查…"));
                let weak = weak.clone();
                std::thread::Builder::new()
                    .name("resource-inspect".into())
                    .spawn(move || {
                        let outcome = inspect_live(&db, event_id, instance);
                        let _ = slint::invoke_from_event_loop(move || {
                            let Some(ui) = weak.upgrade() else { return };
                            let Some(page) = upgrade_resource_page(page_id) else { return };
                            let still = {
                                let page = page.borrow();
                                page.view == 1 && page.cursor.lock().unwrap().event_id == Some(event_id)
                            };
                            if !still {
                                return;
                            }
                            match outcome {
                                Ok(()) => {
                                    let instance = page.borrow().detail_instance;
                                    page.borrow_mut().reload(&ui, Focus::Detail { event: event_id, instance });
                                }
                                Err(msg) => ui.set_rh_banner(SharedString::from(msg)),
                            }
                        });
                    })
                    .ok();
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
            self.reload(ui, Focus::Alert { name: name.to_string(), pid, created });
            return;
        }
        self.reload(ui, Focus::App { pid, created, generation: 0, name: name.to_string() });
    }

    fn reload(&mut self, ui: &crate::Analysis, focus: Focus) {
        let view = view_of(&focus);
        self.view = view;
        match &focus {
            Focus::MinuteAt(ms) => self.cursor.lock().unwrap().minute_ms = Some(*ms),
            Focus::Detail { event, instance } => {
                self.cursor.lock().unwrap().event_id = Some(*event);
                self.detail_instance = *instance;
            }
            _ => {}
        }
        ui.set_rh_view(view);
        ui.set_rh_banner(SharedString::from("正在读取…"));
        ui.set_rh_diag_trend(SharedString::from(""));
        ui.set_rh_diag_context(SharedString::from(""));
        ui.set_rh_diag_deep(SharedString::from(""));
        ui.set_rh_can_inspect(false);
        let epoch = self.epoch.fetch_add(1, Ordering::Relaxed) + 1;
        let db = self.db.clone();
        let range = self.range;
        let filter = self.filter;
        let lens = self.lens;
        let sort = self.sort;
        let search = self.search.clone();
        let token = self.epoch.clone();
        let keep = self.keep.clone();
        let cursor = self.cursor.clone();
        let shown = self.shown.clone();
        let weak = ui.as_weak();
        std::thread::Builder::new()
            .name("resource-history".into())
            .spawn(move || {
                let loaded = load(&db, epoch, range, filter, lens, sort, &search, focus);
                let _ = slint::invoke_from_event_loop(move || apply(weak, token, keep, cursor, shown, loaded));
            })
            .ok();
    }
}

fn apply(
    weak: Weak<crate::Analysis>,
    token: Arc<AtomicU64>,
    keep: Arc<Mutex<OverviewMem>>,
    cursor: Arc<Mutex<Cursor>>,
    shown: Arc<Mutex<Option<ShownProc>>>,
    loaded: Loaded,
) {
    let Some(ui) = weak.upgrade() else { return };
    if token.load(Ordering::Relaxed) != loaded.epoch {
        return;
    }
    if let Some((chart, banner)) = loaded.remember_overview.clone() {
        *keep.lock().unwrap() = OverviewMem { chart, banner };
    }
    {
        let mut cursor = cursor.lock().unwrap();
        if loaded.minute_ms.is_some() {
            cursor.minute_ms = loaded.minute_ms;
        }
        if loaded.event_id.is_some() {
            cursor.event_id = loaded.event_id;
        }
    }
    *shown.lock().unwrap() = loaded.shown.clone();
    ui.set_rh_view(loaded.view);
    ui.set_rh_banner(SharedString::from(loaded.banner.clone()));
    ui.set_rh_coverage(SharedString::from(loaded.coverage));
    ui.set_rh_detail_title(SharedString::from(loaded.title));
    ui.set_rh_detail_note(SharedString::from(loaded.note));
    ui.set_rh_diag_trend(SharedString::from(loaded.diag_trend));
    ui.set_rh_diag_context(SharedString::from(loaded.diag_context));
    ui.set_rh_diag_deep(SharedString::from(loaded.diag_deep));
    ui.set_rh_can_inspect(loaded.can_inspect);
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

fn load(db: &Path, epoch: u64, range: i32, filter: i32, lens: i32, sort: i32, search: &str, focus: Focus) -> Loaded {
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
        Focus::Overview => load_overview(&conn, epoch, from_ms, to_ms, range, filter, lens, search, coverage),
        Focus::Alert { name, pid, created } => load_alert(&conn, epoch, from_ms, to_ms, pid, created, &name, coverage),
        Focus::Detail { event, instance } => load_detail(&conn, epoch, event, instance, coverage),
        Focus::Minute(id) => load_minute(&conn, epoch, id, sort, search, coverage),
        Focus::MinuteAt(ms) => present_minute(&conn, epoch, ms, sort, search, coverage, -1),
        Focus::Instance(id) => load_instance(&conn, epoch, id, from_ms, to_ms, coverage),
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
    lens: i32,
    search: &str,
    coverage: String,
) -> Loaded {
    if lens == 1 {
        return load_minute_index(conn, epoch, from_ms, to_ms, search, coverage);
    }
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
                let name = event.get("subject").and_then(|v| v.as_str()).unwrap_or("未记下主体");
                let kind = event.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let metric = event.get("peak_metric").and_then(|v| v.as_str()).unwrap_or("");
                let role = event.get("role").and_then(|v| v.as_str()).unwrap_or("");
                let label = kind_label(kind, metric);
                let pid_text = event.get("subject_pid").and_then(|v| v.as_i64()).map(|v| v.to_string()).unwrap_or_default();
                if !overview_hit(&needle, name, role, kind, &label, metric, &pid_text) {
                    continue;
                }
                let id = event.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                let nums = subject_nums(conn, id);
                rows.push(line(
                    id as i32,
                    local_text(event.get("triggered_ms").and_then(|v| v.as_i64()).unwrap_or(0)),
                    name_role(name, role),
                    label,
                    event_delta(event, nums.as_ref()),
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
        diag_trend: String::new(),
        diag_context: String::new(),
        diag_deep: String::new(),
        can_inspect: false,
        chart,
        selected: -1,
        replace_rows: true,
        remember_overview: remembered,
        shown: None,
        minute_ms: None,
        event_id: None,
    }
}

fn load_alert(
    conn: &Connection,
    epoch: u64,
    from_ms: i64,
    to_ms: i64,
    pid: u32,
    created: i64,
    name: &str,
    coverage: String,
) -> Loaded {
    match resource_store::event_id_for_instance(conn, from_ms, to_ms, pid, created) {
        Ok(Some(id)) => {
            // C2: 告警点进来的就是这个 pid 和创建时间。不能改成事件里句柄更高或排在前面的另一个进程。
            load_detail(conn, epoch, id, instance_id_of(conn, pid, created), coverage)
        }
        _ => {
            let mut page = load_app(conn, epoch, pid, created, 0, name, from_ms, to_ms, coverage);
            page.banner = format!("没有「{name}」这个进程实例的异常。下面是它自己的分钟记录，没有拿同名的另一个进程来代替。");
            page
        }
    }
}

fn load_instance(conn: &Connection, epoch: u64, id: i64, from_ms: i64, to_ms: i64, coverage: String) -> Loaded {
    let Some(identity) = resource_store::instance_identity(conn, id).ok().flatten() else {
        return blank(epoch, 3, "没有找到这个进程实例。".into(), coverage);
    };
    load_app(
        conn,
        epoch,
        identity.get("pid").and_then(|v| v.as_i64()).unwrap_or(0) as u32,
        identity.get("created_at").and_then(|v| v.as_i64()).unwrap_or(0),
        identity.get("generation").and_then(|v| v.as_i64()).unwrap_or(0) as u32,
        identity.get("name").and_then(|v| v.as_str()).unwrap_or(""),
        from_ms,
        to_ms,
        coverage,
    )
}

fn load_detail(conn: &Connection, epoch: u64, id: i64, instance: Option<i64>, coverage: String) -> Loaded {
    let detail = resource_store::event_detail_json(conn, id).ok();
    let found = detail.as_ref().and_then(|v| v.get("found")).and_then(|v| v.as_bool()).unwrap_or(false);
    if !found {
        return blank(epoch, 1, "没有找到这次异常。".into(), coverage);
    }
    let detail = detail.unwrap();
    let event = &detail["event"];
    let peak = event.get("peak_metric").and_then(|v| v.as_str()).unwrap_or("");
    let key = metric_key(peak);
    let rank = resource_store::rank_json(conn, id, rank_metric(key)).ok();
    let series = resource_store::series_json_inner(conn, id, instance, None, None, true).ok();
    let chain = resource_store::event_chain_json(conn, id).unwrap_or_else(|err| {
        serde_json::json!({ "ok": false, "found": false, "error": err.to_string() })
    });
    let trend = match trend_metric_name(key) {
        Some(metric) => resource_store::resource_trend_json(
            conn,
            &resource_store::TrendRequest {
                event_id: Some(id),
                from_ms: None,
                to_ms: None,
                name: None,
                pid: None,
                instance_id: instance,
                metric,
            },
        )
        .unwrap_or_else(|err| serde_json::json!({ "ok": false, "pattern": "insufficient", "summary": err.to_string() })),
        None => serde_json::json!({
            "ok": true,
            "pattern": "insufficient",
            "evidence_level": "insufficient_evidence",
            "summary": "这次记下的指标没有对应的进程曲线分类。",
        }),
    };
    let actors = detail.get("actors").and_then(|v| v.as_array());
    let subject = actors.and_then(|rows| rows.iter().find(|actor| flag(actor, "subject")));
    let shown = series.as_ref().and_then(shown_from_series);
    let (name, role, version) = identity_bits(series.as_ref(), subject);
    let plot = series.as_ref().map(|value| plot_series(value, key)).unwrap_or_else(|| Plot::empty(key));
    let chart = if plot.values.iter().any(|v| v.is_some()) {
        Some(crate::chart::render_history_line(&plot.values, 960, 140, [0x16, 0x68, 0xdc], plot.title))
    } else {
        None
    };
    let ranked = rank.as_ref().and_then(|v| v.get("actors")).and_then(|v| v.as_array()).or(actors);
    let mut subrows = Vec::new();
    if let Some(rows) = ranked {
        for actor in rows {
            let exited = flag(actor, "exited");
            subrows.push(line(
                fit_id(actor.pointer("/identity/instance_id").and_then(|v| v.as_i64()).unwrap_or(-1)),
                actor_marker(actor),
                name_version(actor),
                format!("PID {}", actor.pointer("/identity/pid").and_then(|v| v.as_i64()).unwrap_or(0)),
                actor_delta(actor, key),
                if exited { "已退出" } else { "仍在" },
                "",
            ));
        }
    }
    let reason = series.as_ref().and_then(|v| v.get("reason")).and_then(|v| v.as_str());
    let ambiguous = series.as_ref().and_then(|v| v.get("ambiguous")).and_then(|v| v.as_bool()) == Some(true);
    let banner = if ambiguous {
        format!("这次异常有多个主体。点下面某一行再看它的{}曲线，不会自动挑增长最高的进程。", plot.noun)
    } else if reason == Some("no_subject") && instance.is_none() {
        format!("这次异常没有记下主体进程。点下面某一行看那一个进程的秒级{}曲线，不会改开别的进程。", plot.noun)
    } else if chart.is_none() {
        format!("这次异常没有秒级{}曲线。", plot.noun)
    } else if plot.values.iter().any(|v| v.is_none()) {
        "曲线中间有采样中断，断开处没有读数，不会补成 0。".into()
    } else {
        String::new()
    };
    let segments = series.as_ref().and_then(|v| v.get("segment_count")).and_then(|v| v.as_i64()).unwrap_or(1);
    let chain_note = if segments > 1 { format!("，已串联 {segments} 段") } else { String::new() };
    let incomplete = if event.get("complete").and_then(|v| v.as_bool()) == Some(false) {
        "这次记录不完整。"
    } else {
        ""
    };
    let note = format!(
        "曲线是{}的秒级实测{chain_note}，{}。分钟摘要不会接到这条曲线上。{incomplete}",
        plot.noun,
        status_label(event.get("status").and_then(|v| v.as_str()).unwrap_or("")),
    );
    let (start_ms, end_ms) = context_bounds(&chain, event);
    let target_pid = subject.and_then(|actor| actor.pointer("/identity/pid")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let root_pid = subject
        .filter(|actor| actor.pointer("/parent/known").and_then(|v| v.as_bool()) == Some(true))
        .and_then(|actor| actor.pointer("/parent/pid").and_then(|v| v.as_u64()))
        .map(|v| v as u32)
        .filter(|pid| *pid > 0)
        .unwrap_or(target_pid);
    let context = if target_pid == 0 {
        serde_json::json!({ "available": false, "reason": "no_subject" })
    } else {
        resource_store::usage_context_summary_for_range(conn, start_ms, end_ms, target_pid, root_pid)
            .unwrap_or_else(|_| serde_json::json!({ "available": false, "reason": "read_failed" }))
    };
    let snaps = collect_snapshots(conn, id, &chain, (target_pid > 0).then_some(target_pid), start_ms, end_ms);
    let exited = subject.is_some_and(|actor| flag(actor, "exited"));
    Loaded {
        epoch,
        view: 1,
        banner,
        coverage,
        rows: Vec::new(),
        subrows,
        title: compose_title(&name, role.as_deref(), version.as_deref(), event.get("kind").and_then(|v| v.as_str()).unwrap_or(""), peak),
        note,
        diag_trend: diag_trend_text(&chain, &trend, key),
        diag_context: diag_context_text(&context),
        diag_deep: diag_deep_text(snaps.as_ref(), subject.is_some(), exited),
        can_inspect: can_inspect_subject(actors, instance),
        chart,
        selected: id as i32,
        replace_rows: false,
        remember_overview: None,
        shown,
        minute_ms: None,
        event_id: Some(id),
    }
}

fn load_minute(conn: &Connection, epoch: u64, id: i64, sort: i32, search: &str, coverage: String) -> Loaded {
    let triggered = resource_store::event_detail_json(conn, id)
        .ok()
        .and_then(|v| v.pointer("/event/triggered_ms").and_then(|v| v.as_i64()));
    let Some(ts) = triggered else {
        return blank(epoch, 2, "没有这次异常的时间，不能回放那一分钟。".into(), coverage);
    };
    let mut page = present_minute(conn, epoch, ts, sort, search, coverage, id as i32);
    page.event_id = Some(id);
    page
}

fn present_minute(conn: &Connection, epoch: u64, ts: i64, sort: i32, search: &str, coverage: String, selected: i32) -> Loaded {
    let needle = search.trim();
    let at = resource_store::history_at_json(conn, ts, 0, sort_key(sort), None)
        .unwrap_or_else(|err| serde_json::json!({ "available": false, "note": err.to_string() }));
    let minute_ms = at.get("minute_ms").and_then(|v| v.as_i64()).unwrap_or_else(|| ts.div_euclid(60_000) * 60_000);
    if at.get("available").and_then(|v| v.as_bool()) == Some(false) {
        return Loaded {
            epoch,
            view: 2,
            banner: at.get("note").and_then(|v| v.as_str()).unwrap_or("这一分钟没有记录").into(),
            coverage,
            rows: Vec::new(),
            subrows: Vec::new(),
            title: local_text(minute_ms),
            note: "这是分钟统计。没有这一分钟时不会用前后的数补一条曲线。".into(),
            diag_trend: String::new(),
            diag_context: String::new(),
            diag_deep: String::new(),
            can_inspect: false,
            chart: None,
            selected,
            replace_rows: false,
            remember_overview: None,
            shown: None,
            minute_ms: Some(minute_ms),
            event_id: None,
        };
    }
    let mut subrows = Vec::new();
    let needle_l = needle.to_ascii_lowercase();
    for row in at.get("rows").and_then(|v| v.as_array()).into_iter().flatten() {
        let name = row.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let role = row.get("role").and_then(|v| v.as_str()).unwrap_or("");
        let version = row.get("file_version").and_then(|v| v.as_str()).unwrap_or("");
        let pid = row.get("pid").and_then(|v| v.as_i64()).unwrap_or(0);
        if !needle_l.is_empty()
            && !name.to_ascii_lowercase().contains(&needle_l)
            && !role.to_ascii_lowercase().contains(&needle_l)
            && pid.to_string() != needle_l
        {
            continue;
        }
        let parent = row.pointer("/parent/pid").and_then(|v| v.as_i64()).filter(|_| {
            row.pointer("/parent/known").and_then(|v| v.as_bool()) == Some(true)
        });
        let kind = match parent {
            Some(ppid) => format!("PID {pid} · 父 {ppid}"),
            None => format!("PID {pid}"),
        };
        let tree = row.pointer("/tree_handles/peak").and_then(|v| v.as_i64());
        let children = row.get("children_in_minute").and_then(|v| v.as_i64()).unwrap_or(0);
        let status = if let Some(peak) = tree {
            format!("树 {peak}")
        } else if children > 0 {
            "树未记".into()
        } else {
            "单进程".into()
        };
        subrows.push(line(
            fit_id(row.get("instance_id").and_then(|v| v.as_i64()).unwrap_or(-1)),
            if row.get("exited").and_then(|v| v.as_bool()).unwrap_or(false) { "已退出" } else { "这一分钟" },
            name_role_version(name, role, version),
            kind,
            minute_delta(sort, row),
            status,
            "",
        ));
    }
    let total = at.get("process_count").and_then(|v| v.as_i64()).unwrap_or(subrows.len() as i64);
    let banner = if needle.is_empty() {
        format!("这一分钟共 {total} 个进程。点一行看这个进程实例的分钟曲线。")
    } else {
        format!("这一分钟共 {total} 个进程，当前列出 {} 个。", subrows.len())
    };
    Loaded {
        epoch,
        view: 2,
        banner,
        coverage,
        rows: Vec::new(),
        subrows,
        title: local_text(minute_ms),
        note: "这是这一分钟里各进程的统计，不是某一秒的快照。树是以该进程为根、同一时刻相加的句柄峰值。".into(),
        diag_trend: String::new(),
        diag_context: String::new(),
        diag_deep: String::new(),
        can_inspect: false,
        chart: None,
        selected,
        replace_rows: false,
        remember_overview: None,
        shown: None,
        minute_ms: Some(minute_ms),
        event_id: None,
    }
}

fn load_minute_index(conn: &Connection, epoch: u64, from_ms: i64, to_ms: i64, search: &str, coverage: String) -> Loaded {
    let (low, high) = resource_store::minute_query_bounds(from_ms, to_ms);
    let mut rows = Vec::new();
    let mut banner = String::new();
    match conn.prepare(
        "SELECT minute_ms, process_count, flags FROM resource_minute_blocks WHERE minute_ms > ?1 AND minute_ms < ?2 ORDER BY minute_ms DESC",
    ) {
        Ok(mut stmt) => {
            let needle = search.trim().to_ascii_lowercase();
            if let Ok(mapped) = stmt.query_map([low, high], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))) {
                for row in mapped.flatten() {
                    let (minute, count, flags) = row;
                    let time = local_text(minute);
                    if !needle.is_empty() && !time.to_ascii_lowercase().contains(&needle) && !count.to_string().contains(&needle) {
                        continue;
                    }
                    let state = if flags & 2 != 0 {
                        "有中断"
                    } else if flags & 1 == 0 {
                        "未完成"
                    } else {
                        "分钟"
                    };
                    rows.push(line(fit_id(minute / 60_000), time, format!("{count} 个进程"), state, "", "可回看", ""));
                }
            }
            if rows.is_empty() {
                banner = "这个范围里没有分钟记录。没有采到的时间不会被补出来。".into();
            }
        }
        Err(err) => banner = format!("分钟列表读失败：{err}"),
    }
    let chart = system_chart(conn, from_ms, to_ms);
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
        diag_trend: String::new(),
        diag_context: String::new(),
        diag_deep: String::new(),
        can_inspect: false,
        chart,
        selected: -1,
        replace_rows: true,
        remember_overview: remembered,
        shown: None,
        minute_ms: None,
        event_id: None,
    }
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
    let identity = instance_by_key(conn, pid, created, generation);
    let role = json_text(identity.as_ref().unwrap_or(&series), "role");
    let version = json_text(identity.as_ref().unwrap_or(&series), "file_version");
    let framework = json_text(identity.as_ref().unwrap_or(&series), "framework");
    let instance_id = identity
        .as_ref()
        .and_then(|v| v.get("instance_id").and_then(|v| v.as_i64()))
        .or_else(|| series.get("instance_id").and_then(|v| v.as_i64()));
    let trend = resource_store::resource_trend_json(
        conn,
        &resource_store::TrendRequest {
            event_id: None,
            from_ms: Some(from_ms),
            to_ms: Some(to_ms),
            name: None,
            pid: Some(pid),
            instance_id,
            metric: "handles",
        },
    )
    .unwrap_or_else(|err| serde_json::json!({ "ok": false, "pattern": "insufficient", "summary": err.to_string() }));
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
                fit_id(minute / 60_000),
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
        Some(crate::chart::render_history_line(&values, 960, 140, [0x02, 0x7a, 0x48], "句柄"))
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
        title: process_title(name, role, version, framework, pid),
        note: "这是这一个进程实例的句柄分钟曲线。缺的分钟断开，不会补成 0。创建时间不同的同名进程不会并进来。点某一分钟可以回看当时全部进程。".into(),
        diag_trend: range_trend_text(&trend),
        diag_context: String::new(),
        diag_deep: String::new(),
        can_inspect: false,
        chart,
        selected: -1,
        replace_rows: false,
        remember_overview: None,
        shown: Some(ShownProc { pid, created, generation, name: name.to_string() }),
        minute_ms: None,
        event_id: None,
    }
}

fn system_chart(conn: &Connection, from_ms: i64, to_ms: i64) -> Option<slint::SharedPixelBuffer<slint::Rgb8Pixel>> {
    let (low, high) = resource_store::minute_query_bounds(from_ms, to_ms);
    let mut stmt = conn
        .prepare("SELECT minute_ms, blob FROM resource_minute_blocks WHERE minute_ms>?1 AND minute_ms<?2 ORDER BY minute_ms")
        .ok()?;
    let rows = stmt.query_map([low, high], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))).ok()?;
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
        Some(crate::chart::render_history_line(&values, 960, 140, [0x16, 0x68, 0xdc], "系统句柄"))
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
        diag_trend: String::new(),
        diag_context: String::new(),
        diag_deep: String::new(),
        can_inspect: false,
        chart: None,
        selected: -1,
        replace_rows: view == 0,
        remember_overview: None,
        shown: None,
        minute_ms: None,
        event_id: None,
    }
}

fn view_of(focus: &Focus) -> i32 {
    match focus {
        Focus::Overview | Focus::Alert { .. } => 0,
        Focus::Detail { .. } => 1,
        Focus::Minute(_) | Focus::MinuteAt(_) => 2,
        Focus::Instance(_) | Focus::App { .. } => 3,
    }
}

fn fit_id(value: i64) -> i32 {
    i32::try_from(value).unwrap_or(-1)
}

fn sort_key(index: i32) -> &'static str {
    match index {
        1 => "memory",
        2 => "growth",
        3 => "name",
        _ => "handles",
    }
}

fn minute_delta(sort: i32, row: &Value) -> String {
    let text = |pointer: &str, prefix: &str, signed: bool| -> Option<String> {
        let value = row.pointer(pointer)?.as_i64()?;
        if pointer.contains("private_ws") {
            return Some(format!("{prefix} {}", crate::chart::fmt_bytes(value as f64)));
        }
        if signed {
            Some(format!("{prefix} {value:+}"))
        } else {
            Some(format!("{prefix} {value}"))
        }
    };
    match sort {
        1 => text("/private_ws/last", "内存", false),
        2 => text("/handles/max_growth", "句柄", true),
        _ => text("/handles/last", "句柄", false),
    }
    .unwrap_or_else(|| "没有读数".into())
}

fn shown_from_series(series: &Value) -> Option<ShownProc> {
    if series.get("found").and_then(|v| v.as_bool()) != Some(true) || series.get("ambiguous").and_then(|v| v.as_bool()) == Some(true) {
        return None;
    }
    let identity = series.get("identity")?;
    Some(ShownProc {
        pid: identity.get("pid").and_then(|v| v.as_i64()).unwrap_or(0) as u32,
        created: identity.get("created_at_100ns").and_then(|v| v.as_i64()).unwrap_or(0),
        generation: identity.get("generation").and_then(|v| v.as_i64()).unwrap_or(0) as u32,
        name: identity.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    })
}

fn instance_id_of(conn: &Connection, pid: u32, created: i64) -> Option<i64> {
    conn.query_row(
        "SELECT id FROM process_instances WHERE pid=?1 AND created_at=?2 ORDER BY generation LIMIT 1",
        rusqlite::params![pid, created],
        |r| r.get(0),
    )
    .ok()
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
        "点进一次异常看秒级实测曲线。没有异常的时段可以切到「分钟」回看。"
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
        "stabilized" => "稳态结案".into(),
        other => other.to_string(),
    }
}

fn kind_label(kind: &str, peak_metric: &str) -> String {
    match kind.trim().to_ascii_lowercase().as_str() {
        "commit_growth" => return "提交内存持续增长".into(),
        "commit_spike" => return "提交内存尖峰".into(),
        "memory" => return "内存".into(),
        "cpu" => return "CPU".into(),
        "threads" => return "线程".into(),
        "handles" => return "句柄".into(),
        _ => {}
    }
    let pattern = match kind.trim().to_ascii_lowercase().as_str() {
        "spike" => "尖峰",
        "growth" | "sustained_growth" => "持续增长",
        "high" | "sustained_high" => {
            if peak_metric.is_empty() || metric_key(peak_metric) == "handles" {
                "高句柄"
            } else {
                "高占用"
            }
        }
        "release" => "回落",
        "suspected_leak" => "疑似泄漏",
        _ => "",
    };
    if pattern == "高句柄" {
        return "高句柄".into();
    }
    let noun = metric_noun(metric_key(peak_metric));
    if pattern.is_empty() {
        if kind.is_empty() {
            if noun.is_empty() { "—".into() } else { noun.into() }
        } else {
            kind.to_string()
        }
    } else if noun.is_empty() {
        pattern.into()
    } else {
        format!("{noun}{pattern}")
    }
}

fn role_label(role: &str) -> String {
    match role {
        "subject" => "主体".into(),
        "root" => "根".into(),
        "parent" => "父进程".into(),
        "child" => "子进程".into(),
        other => other.to_string(),
    }
}

fn event_delta(event: &Value, nums: Option<&SubjectNums>) -> String {
    let metric = event.get("peak_metric").and_then(|v| v.as_str()).unwrap_or("");
    let key = metric_key(metric);
    if key.is_empty() {
        return system_handle_delta(event).unwrap_or_else(|| "—".into());
    }
    let text = match key {
        "commit" => bytes_delta("提交内存", nums.and_then(|n| n.commit_growth), None),
        "private" => bytes_delta("专用工作集", nums.and_then(|row| row.private_growth()), nums.and_then(|row| row.private_peak)),
        "ws" => bytes_delta("工作集", nums.and_then(|row| row.ws_growth()), nums.and_then(|row| row.ws_peak)),
        "threads" => count_delta("线程", nums.and_then(|row| row.threads_growth), nums.and_then(|row| row.threads_peak)),
        "cpu" => match nums.and_then(|row| row.cpu_peak_x100) {
            Some(x100) => format!("CPU 峰值 {}%", fmt_pct_from_x100(x100)),
            None => "CPU 没有读数".into(),
        },
        "available" => "可用内存没有进程读数".into(),
        _ => count_delta("句柄", nums.and_then(|row| row.handles_growth), nums.and_then(|row| row.handles_peak)),
    };
    if key == "handles" && text.ends_with("没有读数") {
        system_handle_delta(event).unwrap_or(text)
    } else {
        text
    }
}

struct SubjectNums {
    handles_growth: Option<i64>,
    handles_peak: Option<i64>,
    commit_growth: Option<i64>,
    threads_growth: Option<i64>,
    threads_peak: Option<i64>,
    private_start: Option<i64>,
    private_peak: Option<i64>,
    ws_start: Option<i64>,
    ws_peak: Option<i64>,
    cpu_peak_x100: Option<i64>,
}

impl SubjectNums {
    fn private_growth(&self) -> Option<i64> {
        self.private_start.zip(self.private_peak).map(|(start, peak)| peak - start)
    }

    fn ws_growth(&self) -> Option<i64> {
        self.ws_start.zip(self.ws_peak).map(|(start, peak)| peak - start)
    }
}

fn subject_nums(conn: &Connection, event_id: i64) -> Option<SubjectNums> {
    conn.query_row(
        "SELECT handles_growth, handles_peak, commit_growth, threads_growth, threads_peak,
                private_ws_start, private_ws_peak, ws_start, ws_peak, cpu_peak_x100
         FROM resource_anomaly_actors
         WHERE event_id=?1 AND subject=1
         ORDER BY instance_id
         LIMIT 1",
        [event_id],
        |row| {
            Ok(SubjectNums {
                handles_growth: row.get(0)?,
                handles_peak: row.get(1)?,
                commit_growth: row.get(2)?,
                threads_growth: row.get(3)?,
                threads_peak: row.get(4)?,
                private_start: row.get(5)?,
                private_peak: row.get(6)?,
                ws_start: row.get(7)?,
                ws_peak: row.get(8)?,
                cpu_peak_x100: row.get(9)?,
            })
        },
    )
    .ok()
}

fn system_handle_delta(event: &Value) -> Option<String> {
    let start = event.pointer("/system_handles/start").and_then(|v| v.as_i64())?;
    let peak = event.pointer("/system_handles/peak").and_then(|v| v.as_i64())?;
    Some(format!("系统句柄 {:+}", peak - start))
}

fn metric_key(metric: &str) -> &'static str {
    match metric.trim().to_ascii_lowercase().as_str() {
        "commit" | "commit_bytes" | "commit_growth" | "commit_spike" => "commit",
        "private" | "private_ws" | "private_working_set" | "private_working_set_bytes" => "private",
        "ws" | "ws_bytes" | "working_set" | "working_set_bytes" => "ws",
        "handles" | "handle" | "system_handles" => "handles",
        "threads" | "thread" => "threads",
        "cpu" | "cpu_pct" | "cpu_percent" | "cpu_x100" => "cpu",
        "available_memory" | "available" => "available",
        _ => "",
    }
}

fn metric_noun(key: &str) -> &'static str {
    match key {
        "commit" => "提交内存",
        "private" => "专用工作集",
        "ws" => "工作集",
        "handles" => "句柄",
        "threads" => "线程",
        "cpu" => "CPU",
        "available" => "可用内存",
        _ => "",
    }
}

fn rank_metric(key: &str) -> &'static str {
    match key {
        "commit" => "commit",
        "threads" => "threads",
        "private" => "private_ws",
        _ => "handles",
    }
}

fn trend_metric_name(key: &str) -> Option<&'static str> {
    match key {
        "commit" => Some("commit"),
        "private" => Some("private_ws"),
        "ws" => Some("ws"),
        "handles" | "" => Some("handles"),
        "threads" => Some("threads"),
        "cpu" => Some("cpu"),
        _ => None,
    }
}

fn overview_hit(needle: &str, name: &str, role: &str, kind: &str, label: &str, metric: &str, pid: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    name.to_ascii_lowercase().contains(needle)
        || role.to_ascii_lowercase().contains(needle)
        || kind.to_ascii_lowercase().contains(needle)
        || label.to_ascii_lowercase().contains(needle)
        || metric.to_ascii_lowercase().contains(needle)
        || pid.contains(needle)
}

fn name_role(name: &str, role: &str) -> String {
    if role.is_empty() { name.to_string() } else { format!("{name} [{role}]") }
}

fn name_role_version(name: &str, role: &str, version: &str) -> String {
    let mut text = name_role(name, role);
    if !version.is_empty() {
        text.push(' ');
        text.push_str(version);
    }
    text
}

fn process_title(name: &str, role: &str, version: &str, framework: &str, pid: u32) -> String {
    let mut text = name_role_version(name, role, version);
    if !framework.is_empty() {
        text.push_str(" · ");
        text.push_str(framework);
    }
    format!("{text} · PID {pid}")
}

fn compose_title(name: &str, role: Option<&str>, version: Option<&str>, kind: &str, peak: &str) -> String {
    format!("{} · {}", name_role_version(name, role.unwrap_or(""), version.unwrap_or("")), kind_label(kind, peak))
}

fn json_text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(|item| item.as_str()).unwrap_or("")
}

fn flag(value: &Value, key: &str) -> bool {
    value.get(key).and_then(|item| item.as_bool()).unwrap_or(false)
}

fn json_i64(value: &Value, path: &str) -> Option<i64> {
    value.pointer(path).and_then(|item| item.as_i64())
}

fn instance_by_key(conn: &Connection, pid: u32, created: i64, generation: u32) -> Option<Value> {
    let id: i64 = conn
        .query_row(
            "SELECT id FROM process_instances WHERE pid=?1 AND created_at=?2 AND generation=?3",
            rusqlite::params![pid, created, generation],
            |row| row.get(0),
        )
        .ok()?;
    resource_store::instance_identity(conn, id).ok().flatten()
}

struct Plot {
    title: &'static str,
    noun: &'static str,
    values: Vec<Option<f64>>,
}

impl Plot {
    fn empty(key: &str) -> Self {
        let (title, noun) = plot_labels(key);
        Self { title, noun, values: Vec::new() }
    }
}

fn plot_labels(key: &str) -> (&'static str, &'static str) {
    match key {
        "commit" => ("提交内存 (MiB)", "提交内存"),
        "private" => ("专用工作集 (MiB)", "专用工作集"),
        "ws" => ("工作集 (MiB)", "工作集"),
        "threads" => ("线程", "线程"),
        "cpu" => ("CPU (%)", "CPU"),
        "available" => ("可用内存 (MiB)", "可用内存"),
        _ => ("句柄", "句柄"),
    }
}

fn plot_series(series: &Value, key: &str) -> Plot {
    let (field, bytes, system) = match key {
        "commit" => ("commit_bytes", true, false),
        "private" => ("private_working_set_bytes", true, false),
        "ws" => ("working_set_bytes", true, false),
        "threads" => ("threads", false, false),
        "cpu" => ("cpu_percent", false, false),
        "available" => ("available_bytes", true, true),
        _ => ("handles", false, false),
    };
    let (title, noun) = plot_labels(key);
    let points = if system { series.get("system_points") } else { series.get("points") };
    let mut values = Vec::new();
    for point in points.and_then(|item| item.as_array()).into_iter().flatten() {
        if point.get("gap_before").and_then(|item| item.as_bool()).unwrap_or(false) {
            values.push(None);
        }
        let raw = point.get(field).and_then(|item| item.as_f64());
        values.push(raw.map(|value| if bytes { value / 1_048_576.0 } else { value }));
    }
    Plot { title, noun, values }
}

fn identity_bits(series: Option<&Value>, subject: Option<&Value>) -> (String, Option<String>, Option<String>) {
    let series_ok = series.is_some_and(|value| {
        value.get("found").and_then(|item| item.as_bool()) == Some(true)
            && value.get("ambiguous").and_then(|item| item.as_bool()) != Some(true)
    });
    let ident = series
        .filter(|_| series_ok)
        .and_then(|value| value.get("identity"))
        .or_else(|| subject.and_then(|actor| actor.get("identity")));
    let name = ident.and_then(|item| item.get("name")).and_then(|item| item.as_str()).unwrap_or("这次异常").to_string();
    let role = ident.and_then(|item| item.get("role")).and_then(|item| item.as_str()).filter(|text| !text.is_empty()).map(str::to_string);
    let version = ident
        .and_then(|item| item.get("file_version"))
        .and_then(|item| item.as_str())
        .filter(|text| !text.is_empty())
        .map(str::to_string);
    (name, role, version)
}

fn actor_marker(actor: &Value) -> String {
    let rel = if flag(actor, "subject") {
        "主体".to_string()
    } else {
        role_label(actor.get("role").and_then(|item| item.as_str()).unwrap_or(""))
    };
    match actor.pointer("/identity/role").and_then(|item| item.as_str()).filter(|text| !text.is_empty()) {
        Some(role) => format!("{rel} · {role}"),
        None => rel,
    }
}

fn name_version(actor: &Value) -> String {
    let name = actor.pointer("/identity/name").and_then(|item| item.as_str()).unwrap_or("");
    match actor.pointer("/identity/file_version").and_then(|item| item.as_str()).filter(|text| !text.is_empty()) {
        Some(version) => format!("{name} {version}"),
        None => name.to_string(),
    }
}

fn actor_delta(actor: &Value, key: &str) -> String {
    match key {
        "commit" => bytes_delta("提交内存", json_i64(actor, "/commit_bytes/growth"), json_i64(actor, "/commit_bytes/peak")),
        "private" => {
            let start = json_i64(actor, "/private_working_set_bytes/start");
            let peak = json_i64(actor, "/private_working_set_bytes/peak");
            bytes_delta("专用工作集", start.zip(peak).map(|(from, top)| top - from), peak)
        }
        "ws" => {
            let start = json_i64(actor, "/working_set_bytes/start");
            let peak = json_i64(actor, "/working_set_bytes/peak");
            bytes_delta("工作集", start.zip(peak).map(|(from, top)| top - from), peak)
        }
        "threads" => count_delta("线程", json_i64(actor, "/threads/growth"), json_i64(actor, "/threads/peak")),
        "cpu" => match json_i64(actor, "/cpu_peak_x100") {
            Some(x100) => format!("CPU 峰值 {}%", fmt_pct_from_x100(x100)),
            None => "CPU 没有读数".into(),
        },
        "available" => "可用内存没有进程读数".into(),
        _ => count_delta("句柄", json_i64(actor, "/handles/growth"), json_i64(actor, "/handles/peak")),
    }
}

fn count_delta(label: &str, growth: Option<i64>, peak: Option<i64>) -> String {
    match growth {
        Some(value) => format!("{label} {value:+}"),
        None => match peak {
            Some(value) => format!("{label}峰值 {value}"),
            None => format!("{label}没有读数"),
        },
    }
}

fn bytes_delta(label: &str, growth: Option<i64>, peak: Option<i64>) -> String {
    match growth {
        Some(value) => format!("{label} {}", fmt_mib_signed(value as f64)),
        None => match peak {
            Some(value) => format!("{label}峰值 {}", fmt_mib_abs(value as f64)),
            None => format!("{label}没有读数"),
        },
    }
}

fn fmt_mib_signed(bytes: f64) -> String {
    let mib = bytes / 1_048_576.0;
    if mib.abs() < 0.05 && bytes.abs() >= 1.0 {
        format!("{:+.0} KiB", bytes / 1024.0)
    } else if mib.abs() >= 10.0 || (mib.abs() - mib.abs().round()).abs() < 0.05 {
        format!("{mib:+.0} MiB")
    } else {
        format!("{mib:+.1} MiB")
    }
}

fn fmt_mib_abs(bytes: f64) -> String {
    let mib = bytes / 1_048_576.0;
    if mib < 0.05 && bytes >= 1.0 {
        format!("{:.0} KiB", bytes / 1024.0)
    } else if mib >= 10.0 || (mib - mib.round()).abs() < 0.05 {
        format!("{mib:.0} MiB")
    } else {
        format!("{mib:.1} MiB")
    }
}

fn fmt_pct_from_x100(x100: i64) -> String {
    if x100 % 100 == 0 {
        format!("{}", x100 / 100)
    } else {
        format!("{:.1}", x100 as f64 / 100.0)
    }
}

fn fmt_span(ms: i64) -> String {
    if ms < 0 {
        return "时长未知".into();
    }
    let mins = ms / 60_000;
    let secs = (ms % 60_000) / 1000;
    if mins >= 1 && secs == 0 {
        format!("{mins} 分")
    } else if mins >= 1 {
        format!("{mins} 分 {secs} 秒")
    } else {
        format!("{secs} 秒")
    }
}

fn fmt_signed_count(value: f64) -> String {
    format!("{value:+.0}")
}

fn fmt_metric_signed(key: &str, value: f64) -> String {
    match key {
        "commit" | "private" | "ws" | "available" => fmt_mib_signed(value),
        "cpu" => format!("{value:+.0}%"),
        _ => fmt_signed_count(value),
    }
}

fn trend_pattern_zh(pattern: &str) -> String {
    match pattern {
        "periodic_gc_stable" => "周期性回收".into(),
        "gc_rising_baseline_suspected_leak" => "回收后基线持续上涨".into(),
        "sustained_growth" => "持续增长".into(),
        "steady_plateau" => "稳定平台".into(),
        "transient_spike_recovered" => "短时暴涨".into(),
        "exited_release" => "回落".into(),
        "sustained_high_cpu" => "高占用稳态".into(),
        "insufficient" => "数据不足".into(),
        "startup_ramp" => "启动爬升".into(),
        "normal" => "正常波动".into(),
        other => other.to_string(),
    }
}

fn context_bounds(chain: &Value, event: &Value) -> (i64, i64) {
    let start = chain
        .get("started_ms")
        .and_then(|item| item.as_i64())
        .or_else(|| event.get("started_ms").and_then(|item| item.as_i64()))
        .unwrap_or(0);
    let end = chain
        .get("ended_ms")
        .and_then(|item| item.as_i64())
        .or_else(|| event.get("ended_ms").and_then(|item| item.as_i64()))
        .or_else(|| event.pointer("/coverage/end_ms").and_then(|item| item.as_i64()))
        .or_else(|| event.get("peak_ms").and_then(|item| item.as_i64()))
        .unwrap_or(start);
    if end < start { (end, start) } else { (start, end) }
}

fn diag_trend_text(chain: &Value, trend: &Value, key: &str) -> String {
    let mut parts = Vec::new();
    let segments = chain.get("segment_count").and_then(|item| item.as_i64()).unwrap_or(0);
    if segments > 1 {
        parts.push(format!("共 {segments} 段串联"));
    }
    if let Some(ms) = chain.get("duration_ms").and_then(|item| item.as_i64()) {
        parts.push(format!("持续 {}", fmt_span(ms)));
    } else if chain.get("found").and_then(|item| item.as_bool()) == Some(true) {
        let ended = chain.get("ended_ms");
        if ended.is_none() || ended.is_some_and(|item| item.is_null()) {
            parts.push("尚未结束".into());
        }
    }
    let pattern = trend.get("pattern").and_then(|item| item.as_str()).unwrap_or("insufficient");
    let insufficient = pattern == "insufficient"
        || trend.get("evidence_level").and_then(|item| item.as_str()) == Some("insufficient_evidence")
        || trend.get("ok") != Some(&Value::Bool(true));
    let samples = trend.get("sample_count").and_then(|item| item.as_u64()).unwrap_or(0);
    if samples > 0 {
        if let Some(net) = trend.get("net_growth").and_then(|item| item.as_f64()) {
            parts.push(format!("净增 {}", fmt_metric_signed(key, net)));
        }
    }
    parts.push(trend_pattern_zh(pattern));
    if insufficient {
        if let Some(summary) = trend.get("summary").and_then(|item| item.as_str()).filter(|text| !text.is_empty()) {
            parts.push(summary.to_string());
        }
    } else {
        if let Some(rate) = trend.get("growth_rate_per_min").and_then(|item| item.as_f64()) {
            if rate.is_finite() && rate.abs() > f64::EPSILON {
                parts.push(format!("约每分钟 {}", fmt_metric_signed(key, rate)));
            }
        }
        if let Some(ratio) = trend.get("reclaim_ratio").and_then(|item| item.as_f64()) {
            if ratio >= 0.01 {
                parts.push(format!("回收 {:.0}%", ratio * 100.0));
            }
        }
        if key == "cpu" {
            if let Some(ms) = trend.get("high_duration_ms").and_then(|item| item.as_i64()) {
                if ms > 0 {
                    parts.push(format!("高占用 {}", fmt_span(ms)));
                }
            }
        }
    }
    if parts.is_empty() { "数据不足".into() } else { parts.join(" · ") }
}

fn diag_context_text(value: &Value) -> String {
    if value.get("available").and_then(|item| item.as_bool()) != Some(true) {
        return match value.get("reason").and_then(|item| item.as_str()) {
            Some("no_subject") => "使用场景：未采集（没有记下主体进程）".into(),
            Some("read_failed") => "使用场景：未采集（读取失败）".into(),
            _ => "使用场景：未采集（历史记录或悬浮窗未运行）".into(),
        };
    }
    let window = match value.get("window_state").and_then(|item| item.as_str()).unwrap_or("") {
        "foreground" => "前台",
        "minimized" => "最小化",
        "window_just_closed" => "窗口刚关闭",
        "visible_background" => "后台",
        "no_visible_window" => "无可见窗口",
        "" => "窗口状态未记下",
        other => other,
    };
    let idle = match value.get("interaction_state").and_then(|item| item.as_str()).unwrap_or("") {
        "idle_short" | "idle_away" => "系统空闲",
        "active" => "系统未空闲",
        "" => "系统空闲未知",
        other => other,
    };
    let mut line = format!("使用场景：{window} · {idle}");
    let fg_pid = value.get("fg_pid").and_then(|item| item.as_i64());
    let target = value.get("target_pid").and_then(|item| item.as_i64());
    let root = value.get("root_pid").and_then(|item| item.as_i64());
    if let Some(title) = value.get("fg_title").and_then(|item| item.as_str()).filter(|text| !text.is_empty()) {
        let title = clip_chars(title, 40);
        if fg_pid.is_some() && (fg_pid == target || fg_pid == root) {
            line.push_str(&format!(" · 窗口「{title}」"));
        } else {
            line.push_str(&format!(" · 前台窗口「{title}」"));
        }
    }
    if let Some(samples) = value.get("samples").and_then(|item| item.as_i64()) {
        if samples > 1 {
            if let Some(counts) = value.get("counts") {
                let mut bits = Vec::new();
                for (key, label) in [("foreground", "前台"), ("background", "后台"), ("idle_short", "短时空闲"), ("idle_away", "离开")] {
                    let count = counts.get(key).and_then(|item| item.as_i64()).unwrap_or(0);
                    if count > 0 {
                        bits.push(format!("{label} {count}"));
                    }
                }
                if !bits.is_empty() {
                    line.push_str(" · ");
                    line.push_str(&bits.join(" / "));
                }
            }
        }
    }
    line
}

fn clip_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        text.to_string()
    } else {
        let head: String = text.chars().take(max_chars).collect();
        format!("{head}…")
    }
}

fn collect_snapshots(conn: &Connection, event_id: i64, chain: &Value, pid: Option<u32>, start_ms: i64, end_ms: i64) -> Option<Value> {
    let mut ids = Vec::new();
    if let Some(rows) = chain.get("segment_ids").and_then(|item| item.as_array()) {
        for id in rows {
            if let Some(id) = id.as_i64() {
                ids.push(id);
            }
        }
    }
    if !ids.contains(&event_id) {
        ids.insert(0, event_id);
    }
    let mut snaps = Vec::new();
    for id in ids {
        push_snapshots(conn, Some(id), None, &mut snaps);
    }
    if snaps.is_empty() {
        if let Some(pid) = pid {
            let mut matched = Vec::new();
            push_snapshots(conn, None, Some(pid), &mut matched);
            for snap in matched {
                let ts = snap.get("ts_ms").and_then(|item| item.as_i64()).unwrap_or(i64::MIN);
                if ts >= start_ms && ts <= end_ms {
                    snaps.push(snap);
                }
            }
        }
    }
    if let Some(pid) = pid {
        let owned: Vec<Value> = snaps
            .iter()
            .filter(|snap| snap.get("pid").and_then(|item| item.as_i64()) == Some(i64::from(pid)))
            .cloned()
            .collect();
        if !owned.is_empty() {
            snaps = owned;
        }
    }
    snaps.into_iter().max_by_key(|snap| snap.get("ts_ms").and_then(|item| item.as_i64()).unwrap_or(0))
}

fn push_snapshots(conn: &Connection, event_id: Option<i64>, pid: Option<u32>, out: &mut Vec<Value>) {
    let Ok(value) = resource_store::deep_snapshots_json(conn, event_id, pid) else {
        return;
    };
    if let Some(rows) = value.get("snapshots").and_then(|item| item.as_array()) {
        out.extend(rows.iter().cloned());
    }
}

fn diag_deep_text(snap: Option<&Value>, has_subject: bool, exited: bool) -> String {
    let Some(snap) = snap else {
        return if !has_subject {
            "深层归因：暂无快照（没有记下主体进程，无法补采）".into()
        } else if exited {
            "深层归因：暂无快照（进程已退出，无法补采）".into()
        } else {
            "深层归因：暂无快照（可点上方「现场深查」即时采样，历史已退出进程无法补采）".into()
        };
    };
    let mut lines = Vec::new();
    if let Some(memory) = snap.get("memory").filter(|item| !item.is_null()) {
        if let Some(err) = json_error(memory) {
            lines.push(format!("内存分解未读到（{err}）"));
        } else {
            let mut bits = Vec::new();
            for (key, label) in [
                ("private_commit", "Private"),
                ("mapped_commit", "Mapped"),
                ("image_commit", "Image"),
                ("private_exec", "JIT"),
            ] {
                if let Some(bytes) = memory.get(key).and_then(|item| item.as_f64()) {
                    bits.push(format!("{label} {}", fmt_mib_abs(bytes)));
                }
            }
            if !bits.is_empty() {
                lines.push(bits.join(" · "));
            }
        }
    }
    let mut handle_bits = Vec::new();
    if let Some(gui) = snap.get("gui").filter(|item| !item.is_null()) {
        if let Some(err) = json_error(gui) {
            handle_bits.push(format!("GDI/USER 未读到（{err}）"));
        } else if gui.get("gdi").is_some() || gui.get("user").is_some() {
            let gdi = gui.get("gdi").and_then(|item| item.as_i64()).unwrap_or(0);
            let user = gui.get("user").and_then(|item| item.as_i64()).unwrap_or(0);
            handle_bits.push(format!("GDI {gdi} · USER {user}"));
        }
    }
    if let Some(handles) = snap.get("handles").filter(|item| !item.is_null()) {
        if let Some(err) = json_error(handles) {
            handle_bits.push(format!("句柄类型未读到（{err}）"));
        } else if let Some(types) = handles.get("types").and_then(|item| item.as_array()) {
            let mut rows: Vec<(String, i64)> = types
                .iter()
                .filter_map(|row| {
                    let name = row.get("type_name").and_then(|item| item.as_str()).filter(|text| !text.is_empty())?;
                    let count = row.get("count").and_then(|item| item.as_i64())?;
                    Some((name.to_string(), count))
                })
                .collect();
            rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            rows.truncate(3);
            if !rows.is_empty() {
                let text = rows.iter().map(|(name, count)| format!("{name} {count}")).collect::<Vec<_>>().join(" / ");
                handle_bits.push(text);
            }
        }
    }
    if !handle_bits.is_empty() {
        lines.push(handle_bits.join(" · "));
    }
    if let Some(threads) = snap.get("hot_threads").and_then(|item| item.as_array()) {
        let mut rows: Vec<(i64, i64, i64)> = threads
            .iter()
            .filter_map(|row| {
                let tid = row.get("tid").and_then(|item| item.as_i64())?;
                let cpu = row.get("cpu_ms").and_then(|item| item.as_i64()).unwrap_or(0);
                let delta = row.get("delta_cpu_ms").and_then(|item| item.as_i64()).unwrap_or(0);
                Some((tid, delta, cpu))
            })
            .collect();
        rows.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)).then(a.0.cmp(&b.0)));
        rows.truncate(2);
        if !rows.is_empty() {
            let text = rows
                .iter()
                .map(|(tid, delta, cpu)| {
                    if *delta > 0 {
                        format!("TID {tid} +{delta} ms / {}", fmt_thread_span(*cpu))
                    } else {
                        format!("TID {tid} 累计 {}", fmt_thread_span(*cpu))
                    }
                })
                .collect::<Vec<_>>()
                .join(" · ");
            lines.push(format!("热点线程 {text}"));
        }
    }
    if lines.is_empty() {
        "深层归因：快照没有可读的内存、句柄或线程。".into()
    } else {
        format!("深层归因：{}", lines.join("\n"))
    }
}

fn json_error(value: &Value) -> Option<&str> {
    value.get("error").and_then(|item| item.as_str()).filter(|text| !text.is_empty())
}

fn fmt_thread_span(ms: i64) -> String {
    if ms >= 10_000 {
        format!("{:.1} 秒", ms as f64 / 1000.0)
    } else {
        format!("{ms} ms")
    }
}

fn range_trend_text(trend: &Value) -> String {
    let pattern = trend.get("pattern").and_then(|item| item.as_str()).unwrap_or("insufficient");
    let summary = trend.get("summary").and_then(|item| item.as_str()).unwrap_or("");
    let name = trend_pattern_zh(pattern);
    let insufficient = pattern == "insufficient"
        || trend.get("found").and_then(|item| item.as_bool()) == Some(false)
        || trend.get("ok") != Some(&Value::Bool(true));
    if insufficient {
        if summary.is_empty() {
            format!("趋势：{name}")
        } else {
            format!("趋势：数据不足 · {summary}")
        }
    } else if summary.is_empty() {
        format!("趋势：{name}")
    } else {
        format!("趋势：{name} · {summary}")
    }
}

fn can_inspect_subject(actors: Option<&Vec<Value>>, instance: Option<i64>) -> bool {
    let Some(actors) = actors else { return false };
    let subjects: Vec<&Value> = actors.iter().filter(|actor| flag(actor, "subject")).collect();
    let chosen = if let Some(id) = instance {
        actors.iter().find(|actor| actor.pointer("/identity/instance_id").and_then(|item| item.as_i64()) == Some(id))
    } else if subjects.len() == 1 {
        subjects.first().copied()
    } else {
        None
    };
    let Some(actor) = chosen else { return false };
    flag(actor, "subject")
        && !flag(actor, "exited")
        && actor.pointer("/identity/pid").and_then(|item| item.as_i64()).unwrap_or(0) > 0
}

fn inspect_live(db: &Path, event_id: i64, instance: Option<i64>) -> Result<(), String> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .map_err(|err| format!("打不开记录：{err}"))?;
    let _ = conn.busy_timeout(std::time::Duration::from_millis(800));
    let _ = conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=0;");
    let detail = resource_store::event_detail_json(&conn, event_id).map_err(|err| format!("读异常失败：{err}"))?;
    let actors = detail.get("actors").and_then(|item| item.as_array()).cloned().unwrap_or_default();
    let actor = pick_subject(&actors, instance)?;
    if flag(actor, "exited") {
        return Err("主体进程已经退出，无法补采深层快照。".into());
    }
    let pid = actor.pointer("/identity/pid").and_then(|item| item.as_i64()).unwrap_or(0);
    if pid <= 0 || pid > u32::MAX as i64 {
        return Err("主体进程没有记下 PID，无法现场深查。".into());
    }
    let pid = pid as u32;
    match process_state(pid) {
        ProcState::Gone => return Err("主体进程已经退出，无法补采深层快照。".into()),
        ProcState::Denied => return Err("没有权限读取这个进程，现场深查没有写入。".into()),
        ProcState::Alive => {}
    }
    let snap = find_stutter_core::win32::collect_deep_snapshot(pid, true);
    if let Some(err) = snapshot_failure(&snap) {
        return Err(format!("现场深查没有采到可用数据：{err}"));
    }
    let instance_id = actor.pointer("/identity/instance_id").and_then(|item| item.as_i64());
    let created = actor.pointer("/identity/created_at_100ns").and_then(|item| item.as_i64()).filter(|value| *value >= 0);
    let generation = actor.pointer("/identity/generation").and_then(|item| item.as_i64()).filter(|value| *value >= 0);
    let write = resource_store::DeepSnapshotWrite {
        track_key: None,
        event_id: Some(event_id),
        instance_id,
        pid,
        created_at: created.map(|value| value as u64),
        generation: generation.map(|value| value as u32),
        ts_ms: chrono::Utc::now().timestamp_millis(),
        phase: "inspect".into(),
        mem_breakdown_json: snap.memory.to_json_string(),
        handle_types_json: snap.handles.as_ref().map(|row| row.to_json_string()),
        gui_objects_json: snap.gui.to_json_string(),
        hot_threads_json: find_stutter_core::win32::hot_threads_json_string(&snap.hot_threads),
    };
    match resource_store::apply_deep_snapshot(&conn, &write).map_err(|err| format!("深层快照没有写入：{err}"))? {
        resource_store::DeepApply::Stored(_) => Ok(()),
        resource_store::DeepApply::WaitingForEvent => Err("异常记录还没落库，深层快照没有写入。".into()),
    }
}

fn pick_subject(actors: &[Value], instance: Option<i64>) -> Result<&Value, String> {
    if let Some(id) = instance {
        let Some(actor) = actors.iter().find(|actor| actor.pointer("/identity/instance_id").and_then(|item| item.as_i64()) == Some(id)) else {
            return Err("没有找到选中的进程。".into());
        };
        if !flag(actor, "subject") {
            return Err("现场深查只采样这次异常的主体进程。".into());
        }
        return Ok(actor);
    }
    let mut subjects = actors.iter().filter(|actor| flag(actor, "subject"));
    let Some(first) = subjects.next() else {
        return Err("这次异常没有记下主体进程，无法现场深查。".into());
    };
    if subjects.next().is_some() {
        return Err("这次异常有多个主体。点下面某一行后再现场深查。".into());
    }
    Ok(first)
}

enum ProcState {
    Alive,
    Gone,
    Denied,
}

fn process_state(pid: u32) -> ProcState {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    const STILL_ACTIVE: u32 = 259;
    match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => {
            let mut code = 0u32;
            let ok = unsafe { GetExitCodeProcess(handle, &mut code) }.is_ok();
            let _ = unsafe { CloseHandle(handle) };
            if !ok {
                ProcState::Denied
            } else if code == STILL_ACTIVE {
                ProcState::Alive
            } else {
                ProcState::Gone
            }
        }
        Err(err) => {
            let code = err.code().0 & 0xFFFF;
            if code == 5 { ProcState::Denied } else { ProcState::Gone }
        }
    }
}

fn snapshot_failure(snap: &find_stutter_core::win32::DeepSnapshot) -> Option<String> {
    let memory_ok = snap.memory.error.is_none();
    let handles_ok = snap.handles.as_ref().is_some_and(|row| row.error.is_none() && !row.types.is_empty());
    let gui_ok = snap.gui.error.is_none();
    let threads_ok = !snap.hot_threads.is_empty();
    if memory_ok || handles_ok || gui_ok || threads_ok {
        return None;
    }
    snap.memory
        .error
        .clone()
        .or_else(|| snap.handles.as_ref().and_then(|row| row.error.clone()))
        .or_else(|| snap.gui.error.clone())
        .or_else(|| Some("empty".into()))
}

fn open_read(path: &Path) -> anyhow::Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?)
}

#[cfg(test)]
mod tests {
    // C2: 详情页只展示库里真实采到的角色、场景和深层快照；没采到时必须写明未采集，不能补造。
    use super::*;
    use find_stutter_core::resource_track::{encode_process_series, SeriesPoint};

    const MIB: u64 = 1024 * 1024;

    fn empty_nums() -> SubjectNums {
        SubjectNums {
            handles_growth: None,
            handles_peak: None,
            commit_growth: None,
            threads_growth: None,
            threads_peak: None,
            private_start: None,
            private_peak: None,
            ws_start: None,
            ws_peak: None,
            cpu_peak_x100: None,
        }
    }

    fn point(ts: i64, commit: u64) -> SeriesPoint {
        SeriesPoint {
            ts_ms: ts,
            cpu_x100: None,
            handles: Some(100),
            threads: Some(10),
            commit: Some(commit),
            working_set: None,
            private_working_set: None,
            read_delta: None,
            write_delta: None,
            gap_before: false,
        }
    }

    fn insert_instance(conn: &Connection, id: i64, pid: i64, created: i64, name: &str, version: Option<&str>, role: Option<&str>, framework: Option<&str>) {
        conn.execute(
            "INSERT INTO process_instances (
                id, pid, created_at, generation, creation_known, name,
                parent_pid, parent_created_at, parent_known, first_seen_ms, last_seen_ms,
                exe_path, file_version, role, framework
            ) VALUES (?1,?2,?3,0,1,?4,NULL,NULL,0,?5,?5,NULL,?6,?7,?8)",
            rusqlite::params![id, pid, created, name, 1_700_000_000_000_i64, version, role, framework],
        )
        .unwrap();
    }

    fn insert_event(
        conn: &Connection,
        id: i64,
        key: &str,
        prev: Option<&str>,
        started: i64,
        triggered: i64,
        ended: Option<i64>,
        kind: &str,
        status: &str,
        peak_metric: &str,
        segment: i64,
    ) {
        conn.execute(
            "INSERT INTO resource_anomaly_events (
                id, track_key, prev_track_key, started_ms, triggered_ms, last_triggered_ms,
                peak_ms, peak_metric, ended_ms, recovered_ms, coverage_start_ms, coverage_end_ms,
                kind, status, patterns, metrics, trigger_json, complete, truncated, segment_index,
                sys_handles_start, sys_handles_peak, sys_handles_end,
                sys_avail_start, sys_avail_low, sys_avail_end,
                sys_commit_start, sys_commit_peak, sys_commit_end, unattributed_handles, updated_ms
            ) VALUES (?1,?2,?3,?4,?5,?5,?6,?7,?8,NULL,?4,?8,?9,?10,'[]','[]','{}',1,0,?11,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,?4)",
            rusqlite::params![id, key, prev, started, triggered, ended, peak_metric, ended, kind, status, segment],
        )
        .unwrap();
    }

    fn insert_actor(conn: &Connection, event: i64, instance: i64, commit_growth: Option<i64>, handles_growth: Option<i64>) {
        conn.execute(
            "INSERT INTO resource_anomaly_actors (
                event_id, instance_id, role, subject, parent_instance_id, parent_link,
                exited, recovered, born_in_window, data_complete, attribution,
                handles_start, handles_peak, handles_end, handles_peak_ms, handles_growth, handles_released, handles_released_on_exit,
                commit_start, commit_peak, commit_end, commit_peak_ms, commit_growth, commit_released, commit_released_on_exit,
                threads_start, threads_peak, threads_end, threads_peak_ms, threads_growth, threads_released,
                ws_start, ws_peak, ws_end, private_ws_start, private_ws_peak, private_ws_end,
                cpu_peak_x100, tree_handles_peak, tree_handles_peak_ms, tree_handles_growth,
                tree_commit_peak, tree_commit_peak_ms, tree_commit_growth, rank_handles
            ) VALUES (
                ?1,?2,'root',1,NULL,'none',
                0,0,0,1,'subject',
                NULL,NULL,NULL,NULL,?3,NULL,NULL,
                NULL,NULL,NULL,NULL,?4,NULL,NULL,
                NULL,NULL,NULL,NULL,NULL,NULL,
                NULL,NULL,NULL,NULL,NULL,NULL,
                NULL,NULL,NULL,NULL,
                NULL,NULL,NULL,1
            )",
            rusqlite::params![event, instance, handles_growth, commit_growth],
        )
        .unwrap();
    }

    #[test]
    fn detail_shows_real_diagnosis_and_marks_missing_capture() {
        assert_eq!(status_label("stabilized"), "稳态结案");
        assert_eq!(kind_label("commit_spike", "commit"), "提交内存尖峰");
        assert_eq!(kind_label("spike", "commit_bytes"), "提交内存尖峰");
        assert_eq!(kind_label("high", ""), "高句柄");
        assert_eq!(kind_label("handles", ""), "句柄");
        let mut cpu = empty_nums();
        cpu.cpu_peak_x100 = Some(8500);
        assert_eq!(event_delta(&serde_json::json!({"peak_metric": "cpu_pct"}), Some(&cpu)), "CPU 峰值 85%");
        let mut threads = empty_nums();
        threads.threads_growth = Some(120);
        assert_eq!(event_delta(&serde_json::json!({"peak_metric": "threads"}), Some(&threads)), "线程 +120");
        let mut handles = empty_nums();
        handles.handles_growth = Some(3200);
        assert_eq!(event_delta(&serde_json::json!({"peak_metric": "handles"}), Some(&handles)), "句柄 +3200");

        let conn = Connection::open_in_memory().unwrap();
        resource_store::ensure_schema(&conn).unwrap();
        let t0 = 1_700_000_000_000_i64;
        let start_commit = 100 * MIB;
        let end_commit = 1107 * MIB;
        insert_instance(&conn, 1, 4100, 410_000, "DoubaoWork.exe", Some("1.2.3"), Some("renderer"), Some("electron"));
        insert_instance(&conn, 2, 77, 77_000, "OldApp.exe", None, None, None);
        insert_event(&conn, 1, "seg-a", None, t0, t0 + 1_000, Some(t0 + 8_000), "commit_spike", "ongoing", "commit", 0);
        insert_event(&conn, 2, "seg-b", Some("seg-a"), t0 + 8_000, t0 + 9_000, Some(t0 + 18_000), "growth", "stabilized", "commit", 1);
        insert_event(&conn, 3, "old", None, 10_000, 15_000, Some(20_000), "spike", "recovered", "handles", 0);
        let growth = (end_commit - start_commit) as i64;
        insert_actor(&conn, 1, 1, Some(100 * MIB as i64), None);
        insert_actor(&conn, 2, 1, Some(growth), None);
        insert_actor(&conn, 3, 2, None, Some(12));
        let mut points = Vec::new();
        for i in 0..10 {
            let commit = start_commit + (end_commit - start_commit) * i / 9;
            points.push(point(t0 + i as i64 * 2_000, commit));
        }
        let blob_a = encode_process_series(&points[..5]);
        let blob_b = encode_process_series(&points[5..]);
        conn.execute(
            "INSERT INTO resource_anomaly_series (event_id, instance_id, codec, blob) VALUES (1,1,0,?1)",
            rusqlite::params![blob_a],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resource_anomaly_series (event_id, instance_id, codec, blob) VALUES (2,1,0,?1)",
            rusqlite::params![blob_b],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO usage_context_events (
                ts_ms, fg_pid, fg_exe, fg_title, fg_minimized, user_idle_ms,
                interaction_state, visible_pids_json, closed_pids_json
            ) VALUES (?1,4100,'DoubaoWork.exe','豆包对话',0,0,'active','[]','[]')",
            [t0 + 4_000],
        )
        .unwrap();
        let memory = serde_json::json!({
            "private_commit": 800 * MIB,
            "mapped_commit": 120 * MIB,
            "image_commit": 90 * MIB,
            "private_exec": 40 * MIB,
            "region_count": 12,
            "error": null,
        });
        let handles = serde_json::json!({
            "types": [
                {"type_name": "Event", "count": 420},
                {"type_name": "Section", "count": 180},
                {"type_name": "Mutant", "count": 95},
                {"type_name": "File", "count": 10}
            ],
            "error": null,
        });
        let gui = serde_json::json!({"gdi": 48, "user": 22, "error": null});
        let hot = serde_json::json!([{
            "tid": 4321,
            "cpu_ms": 12400,
            "delta_cpu_ms": 820,
            "state": "Running",
            "wait_reason": "Executive",
            "start_addr": "0x1000"
        }]);
        conn.execute(
            "INSERT INTO resource_deep_snapshots (
                event_id, instance_id, pid, ts_ms, phase,
                mem_breakdown_json, handle_types_json, gui_objects_json, hot_threads_json
            ) VALUES (1,1,4100,?1,'peak',?2,?3,?4,?5)",
            rusqlite::params![t0 + 8_000, memory.to_string(), handles.to_string(), gui.to_string(), hot.to_string()],
        )
        .unwrap();

        let page = load_detail(&conn, 1, 2, None, String::new());
        assert!(page.title.contains("DoubaoWork.exe"), "{}", page.title);
        assert!(page.title.contains("[renderer]"), "{}", page.title);
        assert!(page.title.contains("1.2.3"), "{}", page.title);
        assert!(page.title.contains("提交内存持续增长"), "{}", page.title);
        assert!(page.diag_trend.contains("共 2 段串联"), "{}", page.diag_trend);
        assert!(page.diag_trend.contains("+1007 MiB"), "{}", page.diag_trend);
        assert!(page.diag_context.contains("使用场景："), "{}", page.diag_context);
        assert!(page.diag_context.contains("前台"), "{}", page.diag_context);
        assert!(page.diag_context.contains("系统未空闲"), "{}", page.diag_context);
        assert!(page.diag_context.contains("豆包对话"), "{}", page.diag_context);
        assert!(!page.diag_context.contains("未采集"), "{}", page.diag_context);
        for bit in ["Private 800 MiB", "Mapped 120 MiB", "Image 90 MiB", "JIT 40 MiB", "GDI 48", "USER 22", "Event 420", "Section 180", "Mutant 95", "TID 4321"] {
            assert!(page.diag_deep.contains(bit), "{bit} missing in {}", page.diag_deep);
        }
        assert!(!page.subrows.is_empty());
        let row = &page.subrows[0];
        assert!(row.time.contains("主体"), "{}", row.time);
        assert!(row.time.contains("renderer"), "{}", row.time);
        assert!(row.name.contains("DoubaoWork.exe"), "{}", row.name);
        assert!(row.name.contains("1.2.3"), "{}", row.name);
        assert!(row.kind.contains("PID 4100"), "{}", row.kind);
        assert!(row.delta.contains("提交内存"), "{}", row.delta);
        assert!(row.delta.contains("+1007 MiB"), "{}", row.delta);
        assert!(row.status.contains("仍在"), "{}", row.status);
        assert!(page.can_inspect);

        let old = load_detail(&conn, 1, 3, None, String::new());
        assert!(old.title.contains("OldApp.exe"), "{}", old.title);
        assert!(!old.title.contains('['), "{}", old.title);
        assert!(!old.title.contains("renderer"), "{}", old.title);
        assert_eq!(old.diag_context, "使用场景：未采集（历史记录或悬浮窗未运行）");
        assert!(old.diag_deep.contains("暂无快照"), "{}", old.diag_deep);
        assert!(!old.diag_deep.contains("Private"), "{}", old.diag_deep);
        assert!(!old.diag_deep.contains("豆包"), "{}", old.diag_deep);
        assert!(!old.diag_trend.contains("1007"), "{}", old.diag_trend);

        let listed = load_overview(&conn, 1, 0, t0 + 1_000_000, 3, 0, 0, "renderer", String::new());
        assert!(listed.rows.iter().any(|row| row.status.contains("稳态结案") && row.delta.contains("+1007 MiB") && row.name.contains("[renderer]")));
        assert!(listed.rows.iter().all(|row| !row.name.contains("OldApp")));
        let old_rows = load_overview(&conn, 1, 0, t0 + 1_000_000, 3, 0, 0, "OldApp", String::new());
        assert!(old_rows.rows.iter().any(|row| row.name.contains("OldApp.exe") && row.delta.contains("句柄 +12")));

        let proc = load_app(&conn, 1, 4100, 410_000, 0, "DoubaoWork.exe", t0, t0 + 60_000, String::new());
        assert!(proc.title.contains("[renderer]"), "{}", proc.title);
        assert!(proc.title.contains("1.2.3"), "{}", proc.title);
        assert!(proc.title.contains("electron"), "{}", proc.title);
        assert!(proc.diag_trend.contains("数据不足"), "{}", proc.diag_trend);
        assert!(proc.diag_trend.contains("没有分钟采样"), "{}", proc.diag_trend);
    }
}
