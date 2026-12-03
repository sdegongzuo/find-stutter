use super::{format_traffic_bytes, CacheState, TrafficHistory, EST_MARK};
use chrono::{Local, NaiveDate};
use find_stutter_core::logger::{daily_process_traffic, DailyProcessTraffic};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::{rc::Rc, sync::Arc};

const SORT_TOTAL: i32 = 3;

#[derive(Default)]
pub(super) struct DetailState {
    date: Option<NaiveDate>,
    // 日期切换或关闭后，迟到的结果不能覆盖当前页面。
    request: u64,
    pending: bool,
    rows: Option<Vec<DailyProcessTraffic>>,
    error: bool,
    sort: i32,
    descending: bool,
}

impl TrafficHistory {
    pub(super) fn connect_detail(self: &Arc<Self>, ui: &crate::TrafficStats) {
        let history = Arc::clone(self);
        let weak = ui.as_weak();
        ui.on_open_date(move |date| {
            if let (Some(ui), Ok(date)) = (weak.upgrade(), date.parse::<NaiveDate>()) {
                history.open_detail(&ui, date);
            }
        });

        let history = Arc::clone(self);
        let weak = ui.as_weak();
        ui.on_detail_back(move || {
            if let Some(ui) = weak.upgrade() {
                history.close_detail(&ui);
            }
        });

        let history = Arc::clone(self);
        let weak = ui.as_weak();
        ui.on_detail_step(move |direction| {
            let current = history.detail.lock().unwrap().date;
            if let (Some(ui), Some(date)) = (weak.upgrade(), current) {
                let next = neighbor(&history.daily.lock().unwrap(), date, direction);
                if let Some(next) = next {
                    history.open_detail(&ui, next);
                }
            }
        });

        let history = Arc::clone(self);
        let weak = ui.as_weak();
        ui.on_detail_search_changed(move || {
            if let Some(ui) = weak.upgrade() {
                history.render_detail(&ui);
            }
        });

        let history = Arc::clone(self);
        let weak = ui.as_weak();
        ui.on_detail_sort_changed(move |sort| {
            {
                let mut detail = history.detail.lock().unwrap();
                detail.descending = if detail.sort == sort {
                    !detail.descending
                } else {
                    sort != 0
                };
                detail.sort = sort;
            }
            if let Some(ui) = weak.upgrade() {
                history.render_detail(&ui);
            }
        });
    }

    fn open_detail(self: &Arc<Self>, ui: &crate::TrafficStats, date: NaiveDate) {
        if !has_date(&self.daily.lock().unwrap(), date) {
            return;
        }
        {
            let mut state = self.detail.lock().unwrap();
            *state = DetailState {
                date: Some(date),
                request: state.request.wrapping_add(1),
                pending: state.pending,
                sort: SORT_TOTAL,
                descending: true,
                ..DetailState::default()
            };
        }
        ui.set_detail_search(SharedString::new());
        self.render_detail(ui);
        self.load_detail();
    }

    pub(super) fn close_detail(&self, ui: &crate::TrafficStats) {
        let mut state = self.detail.lock().unwrap();
        *state = DetailState {
            request: state.request.wrapping_add(1),
            pending: state.pending,
            ..DetailState::default()
        };
        ui.set_detail_date(SharedString::new());
    }

    pub(super) fn refresh_detail(self: &Arc<Self>) {
        let date = self.detail.lock().unwrap().date;
        if date == Some(Local::now().date_naive()) {
            self.load_detail();
        }
    }

    fn load_detail(self: &Arc<Self>) {
        let (date, request) = {
            let mut state = self.detail.lock().unwrap();
            let Some(date) = state.date.filter(|_| !state.pending) else {
                return;
            };
            state.pending = true;
            (date, state.request)
        };
        let history = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("traffic-process-day".into())
            .spawn(move || {
                let result = crate::analytics::open_readonly(&history.db_path)
                    .and_then(|conn| daily_process_traffic(&conn, date));
                let _ =
                    slint::invoke_from_event_loop(move || history.finish_detail(request, result));
            });
        if let Err(error) = spawned {
            self.finish_detail(request, Err(error.into()));
        }
    }

    fn finish_detail(
        self: &Arc<Self>,
        request: u64,
        result: anyhow::Result<Vec<DailyProcessTraffic>>,
    ) {
        let obsolete = {
            let mut state = self.detail.lock().unwrap();
            state.pending = false;
            if request == state.request {
                state.error = result.is_err();
                match result {
                    Ok(rows) => state.rows = Some(rows),
                    Err(error) => log::warn!("进程流量明细读取失败：{error:#}"),
                }
            }
            request != state.request
        };
        if obsolete {
            self.load_detail();
        } else if let Some(ui) = self
            .view
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|view| view.ui.upgrade())
        {
            self.render_detail(&ui);
        }
    }

    pub(super) fn render_detail(&self, ui: &crate::TrafficStats) {
        let state = self.detail.lock().unwrap();
        let Some(date) = state.date else {
            return;
        };
        let daily = self.daily.lock().unwrap();
        let summary = daily.rows.iter().find(|row| row.traffic.date == date);
        let total = summary.map_or(0, |row| row.traffic.sent.saturating_add(row.traffic.recv));
        let estimated = summary.is_some_and(|row| row.estimated);
        let format_summary = |bytes| -> SharedString {
            if summary.is_none() {
                return "—".into();
            }
            let mark = if estimated { EST_MARK } else { "" };
            format!("{mark}{}", format_traffic_bytes(bytes)).into()
        };
        ui.set_detail_date(date.to_string().into());
        ui.set_detail_total(format_summary(total));
        ui.set_detail_up(format_summary(summary.map_or(0, |row| row.traffic.sent)));
        ui.set_detail_down(format_summary(summary.map_or(0, |row| row.traffic.recv)));
        ui.set_detail_has_prev(neighbor(&daily, date, -1).is_some());
        ui.set_detail_has_next(neighbor(&daily, date, 1).is_some());
        ui.set_detail_sort(state.sort);
        ui.set_detail_descending(state.descending);

        let has_records = state.rows.as_ref().is_some_and(|rows| !rows.is_empty());
        let mut notes = Vec::new();
        if date == Local::now().date_naive() {
            notes.push("今天的数据仍在累计");
        }
        if estimated {
            notes.push("整机汇总含估算值");
        }
        if state.error && has_records {
            notes.push("刷新失败，已保留上次记录");
        }
        ui.set_detail_note(notes.join(" · ").into());
        let rows = display_rows(&state, ui.get_detail_search().as_str(), total, estimated);
        let status = match (
            rows.is_empty(),
            has_records,
            state.error,
            state.rows.is_some(),
        ) {
            (false, _, _, _) => "",
            (true, true, _, _) => "没有匹配的进程",
            (true, false, true, _) => "暂时无法读取当日进程记录",
            (true, false, false, false) => "正在加载当日进程流量…",
            _ => "当日没有进程级记录",
        };
        ui.set_detail_status(status.into());
        ui.set_detail_count(if has_records {
            format!("{} 项", rows.len()).into()
        } else {
            "".into()
        });
        ui.set_detail_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    }
}

fn has_date(daily: &CacheState, date: NaiveDate) -> bool {
    daily.rows.iter().any(|row| row.traffic.date == date)
}

fn neighbor(daily: &CacheState, date: NaiveDate, direction: i32) -> Option<NaiveDate> {
    let next = if direction < 0 {
        date.pred_opt()?
    } else {
        date.succ_opt()?
    };
    has_date(daily, next).then_some(next)
}

fn display_rows(
    state: &DetailState,
    query: &str,
    daily_total: u64,
    estimated: bool,
) -> Vec<crate::TrafficProcessRow> {
    fn name(row: &DailyProcessTraffic) -> &str {
        if row.name.is_empty() {
            "未知进程"
        } else {
            &row.name
        }
    }
    let query = query.trim().to_lowercase();
    let total = |row: &DailyProcessTraffic| row.sent.saturating_add(row.recv);
    let mut rows: Vec<_> = state
        .rows
        .iter()
        .flatten()
        .filter_map(|row| {
            let key = name(row).to_lowercase();
            key.contains(&query).then_some((key, row))
        })
        .collect();
    rows.sort_by(|(name_a, a), (name_b, b)| {
        let by_name = name_a.cmp(name_b);
        let primary = match state.sort {
            0 => by_name,
            1 => a.sent.cmp(&b.sent),
            2 => a.recv.cmp(&b.recv),
            _ => total(a).cmp(&total(b)),
        };
        (if state.descending {
            primary.reverse()
        } else {
            primary
        })
        .then(by_name)
    });
    rows.into_iter()
        .map(|(_, row)| {
            let ratio = if daily_total == 0 {
                0.0
            } else {
                total(row) as f64 / daily_total as f64
            };
            let share = if daily_total == 0 {
                "—".to_string()
            } else {
                let mark = if estimated { EST_MARK } else { "" };
                format!("{mark}{:.1}%", ratio * 100.0)
            };
            crate::TrafficProcessRow {
                name: name(row).into(),
                up: format_traffic_bytes(row.sent).into(),
                down: format_traffic_bytes(row.recv).into(),
                total: format_traffic_bytes(total(row)).into(),
                share: share.into(),
                ratio: ratio.min(1.0) as f32,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detail_filters_case_insensitively_and_uses_whole_day_as_denominator() {
        let mut state = DetailState {
            rows: Some(vec![
                DailyProcessTraffic {
                    name: "Chrome.exe".into(),
                    sent: 10,
                    recv: 40,
                },
                DailyProcessTraffic {
                    name: "Backup.exe".into(),
                    sent: 30,
                    recv: 5,
                },
                DailyProcessTraffic {
                    name: String::new(),
                    sent: 2,
                    recv: 1,
                },
            ]),
            sort: SORT_TOTAL,
            descending: true,
            ..Default::default()
        };
        let all = display_rows(&state, "", 100, false);
        assert_eq!(all[0].name.as_str(), "Chrome.exe");
        assert_eq!(all[2].name.as_str(), "未知进程");
        let found = display_rows(&state, " CHROME ", 100, true);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].share.as_str(), "≈50.0%");
        state.sort = 1;
        assert_eq!(
            display_rows(&state, "", 0, false)[0].name.as_str(),
            "Backup.exe"
        );
        assert_eq!(display_rows(&state, "", 0, false)[0].share.as_str(), "—");
    }
}
