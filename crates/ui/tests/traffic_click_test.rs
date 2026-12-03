//! 悬浮窗「今日 ↑x ↓y」流量入口的点击热区回归测试。
//!
//! 写法照抄 `resource_click_test.rs`：`MinimalSoftwareWindow` + `RepaintBufferType::ReusedBuffer`
//! + 自建 `TestPlatform` + `dispatch_event` 模拟按下/抬起。之所以用离屏窗口而不是真实截图，
//! 是因为本机安全策略拦截屏幕抓取，而 Slint 的 software renderer 走的是同一条命中/布局管线。
//!
//! ## 坐标怎么来的
//!
//! slint 的 `Window` 没有 `absolute-position` 读取接口，`Overlay` 也没把四个热区的位置
//! 暴露成属性，所以在测试里**穷举扫描**：在候选矩形内按 3px 步长逐点点击，记录「这一次点击
//! 让某个计数器自增」的点，再取这些点的包围盒。扫描范围写在下面每个 `scan_points` 调用处。
//!
//! 这样断言不是「点空白也算通过」的软断言：一旦热区为空（入口不可点）或热区跑出自己那一列
//! （串台），断言会直接失败并打印实测包围盒。
//!
//! ## 覆盖的四个入口（互不串台）
//!
//! 三列三行布局：左列显示资源与服务，中列显示今日累计流量与今日卡顿，
//! 右列显示实时网速与最近卡顿。分别验证卡片和气泡的实际尺寸。

use std::cell::RefCell;
use std::rc::Rc;

use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PlatformError, WindowAdapter};
use slint::{ComponentHandle, SharedString};

thread_local! {
    static WINDOW: Rc<MinimalSoftwareWindow> =
        MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
}

struct TestPlatform;

impl Platform for TestPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(WINDOW.with(|x| x.clone()))
    }
}

fn setup() -> Rc<MinimalSoftwareWindow> {
    slint::platform::set_platform(Box::new(TestPlatform)).ok();
    WINDOW.with(|x| x.clone())
}

/// 模拟一次完整的左键点击（按下 → 重绘 → 抬起 → 重绘）。
fn click(win: &Rc<MinimalSoftwareWindow>, x: f32, y: f32) {
    let pos = slint::LogicalPosition::new(x, y);
    let _ = win.dispatch_event(slint::platform::WindowEvent::PointerMoved { position: pos });
    let _ = win.dispatch_event(slint::platform::WindowEvent::PointerPressed {
        position: pos,
        button: slint::platform::PointerEventButton::Left,
    });
    win.draw_if_needed(|_| {});
    let _ = win.dispatch_event(slint::platform::WindowEvent::PointerReleased {
        position: pos,
        button: slint::platform::PointerEventButton::Left,
    });
    win.draw_if_needed(|_| {});
}

#[test]
fn historical_daily_list_and_calendar_emit_the_selected_date() {
    let window = setup();
    let ui = find_stutter_ui::TrafficStats::new().unwrap();
    window.set_size(slint::PhysicalSize::new(880, 620));
    ui.set_has_data(true);
    ui.set_rows(slint::ModelRc::from(Rc::new(slint::VecModel::from(vec![
        find_stutter_ui::TrafficRow {
            label: "2026-12-02".into(),
            ..Default::default()
        },
    ]))));
    let mut cells = vec![find_stutter_ui::CalCell::default(); 42];
    cells[0] = find_stutter_ui::CalCell {
        day: 29,
        in_month: true,
        drill_date: "2026-11-29".into(),
        ..Default::default()
    };
    ui.set_cells(slint::ModelRc::from(Rc::new(slint::VecModel::from(cells))));
    let selected = Rc::new(RefCell::new(SharedString::new()));
    let captured = selected.clone();
    ui.on_open_date(move |date| *captured.borrow_mut() = date);
    ui.show().unwrap();
    window.draw_if_needed(|_| {});

    let select = || {
        for y in (162..241).step_by(6) {
            click(&window, 78.0, y as f32);
            if !selected.borrow().is_empty() {
                return;
            }
        }
    };
    select();
    assert_eq!(selected.borrow().as_str(), "2026-12-02");
    *selected.borrow_mut() = SharedString::new();
    ui.set_stats_mode(1);
    select();
    assert!(selected.borrow().is_empty(), "周视图不能打开一天的详情");
    ui.set_view_index(1);
    select();
    assert_eq!(selected.borrow().as_str(), "2026-11-29");
}

/// 各入口的触发计数（由测试注册的回调填充）。
struct Counters {
    traffic: Rc<RefCell<u32>>,
    events: Rc<RefCell<u32>>,
    resources: Rc<RefCell<Vec<String>>>,
}

/// 造一个按真实文案撑开的悬浮窗（文案量级会影响列宽与 ClickableValue 宽度）。
fn make_overlay(w: f32, h: f32) -> (find_stutter_ui::Overlay, Counters) {
    let ui = find_stutter_ui::Overlay::new().unwrap();
    ui.set_skin_width(w);
    ui.set_skin_height(h);
    ui.set_cpu_value(SharedString::from("23%"));
    ui.set_mem_value(SharedString::from("68%"));
    ui.set_gpu_value(SharedString::from("41%"));
    ui.set_net_send_value(SharedString::from("1.2 MB/s"));
    ui.set_net_recv_value(SharedString::from("386 KB/s"));
    ui.set_net_today_up(SharedString::from("↑439.2M"));
    ui.set_net_today_down(SharedString::from("↓2.7G"));
    ui.set_service_status(SharedString::from("● 运行中"));
    ui.set_last_heartbeat(SharedString::from("12:49"));
    ui.set_last_event(SharedString::from("卡顿 3分钟前"));
    ui.set_event_count(SharedString::from("今日卡顿 1"));
    ui.show().unwrap();

    let traffic = Rc::new(RefCell::new(0u32));
    let t = traffic.clone();
    ui.on_traffic_clicked(move || *t.borrow_mut() += 1);

    let events = Rc::new(RefCell::new(0u32));
    let e = events.clone();
    ui.on_event_count_clicked(move || *e.borrow_mut() += 1);

    let resources = Rc::new(RefCell::new(Vec::<String>::new()));
    let r = resources.clone();
    ui.on_resource_clicked(move |kind: SharedString| r.borrow_mut().push(kind.to_string()));

    (
        ui,
        Counters {
            traffic,
            events,
            resources,
        },
    )
}

/// 在 `[x0, x1) × [y0, y1)` 内按 `step` 逐点点击，返回「本次点击让 `count` 自增」的点。
fn scan_points(
    win: &Rc<MinimalSoftwareWindow>,
    (x0, x1, y0, y1): (f32, f32, f32, f32),
    step: f32,
    count: &Rc<RefCell<u32>>,
) -> Vec<(f32, f32)> {
    let mut pts = Vec::new();
    let mut y = y0;
    while y < y1 {
        let mut x = x0;
        while x < x1 {
            let before = *count.borrow();
            click(win, x, y);
            if *count.borrow() > before {
                pts.push((x, y));
            }
            x += step;
        }
        y += step;
    }
    pts
}

/// 在矩形内扫描资源区命中的点，返回 (x, y, 资源维度)。
fn scan_resources(
    win: &Rc<MinimalSoftwareWindow>,
    (x0, x1, y0, y1): (f32, f32, f32, f32),
    step: f32,
    kinds: &Rc<RefCell<Vec<String>>>,
) -> Vec<(f32, f32, String)> {
    let mut pts = Vec::new();
    let mut y = y0;
    while y < y1 {
        let mut x = x0;
        while x < x1 {
            let before = kinds.borrow().len();
            click(win, x, y);
            let after = kinds.borrow().len();
            if after > before {
                let kind = kinds.borrow()[after - 1].clone();
                pts.push((x, y, kind));
            }
            x += step;
        }
        y += step;
    }
    pts
}

/// 命中点包围盒 (min_x, max_x, min_y, max_y)；空集合返回 None。
fn bbox(pts: &[(f32, f32)]) -> Option<(f32, f32, f32, f32)> {
    let first = *pts.first()?;
    let mut b = (first.0, first.0, first.1, first.1);
    for (x, y) in pts {
        b.0 = b.0.min(*x);
        b.1 = b.1.max(*x);
        b.2 = b.2.min(*y);
        b.3 = b.3.max(*y);
    }
    Some(b)
}

/// 包围盒中心（取整到 0.5，避免落在亚像素边界上）。
fn center(b: (f32, f32, f32, f32)) -> (f32, f32) {
    (((b.0 + b.1) / 2.0 * 2.0).round() / 2.0, ((b.2 + b.3) / 2.0 * 2.0).round() / 2.0)
}

/// 两个包围盒是否相交（用于「互不串台」断言）。
fn overlaps(a: (f32, f32, f32, f32), b: (f32, f32, f32, f32)) -> bool {
    a.0 <= b.1 && b.0 <= a.1 && a.2 <= b.3 && b.2 <= a.3
}

/// 两组尺寸共用的四条断言。
fn assert_all(w: f32, h: f32, tag: &str) {
    let win = setup();
    let (ui, c) = make_overlay(w, h);

    // 扫描整行，检查今日累计上下行的热区都落在中列。
    let pts = scan_points(&win, (0.0, w, 0.0, 46.0), 3.0, &c.traffic);
    let tb = bbox(&pts).unwrap_or_else(|| {
        panic!("[{tag}] 中列第 1 行+行2 未扫到任何 traffic 命中点：入口热区缺失或不可点")
    });
    eprintln!(
        "[{tag}] traffic 命中 {} 点，bbox x=[{:.1},{:.1}] y=[{:.1},{:.1}]（中列第 1 行[4,22] / 行2[26,44]）",
        pts.len(),
        tb.0,
        tb.1,
        tb.2,
        tb.3
    );
    assert!(
        tb.2 >= 2.0 && tb.3 <= 46.0,
        "[{tag}] traffic 热区应落在中列第 1 行+行2：实测 y=[{:.1},{:.1}]，期望 ⊆ [4,44]",
        tb.2,
        tb.3
    );
    assert!(
        tb.0 >= w / 3.0 && tb.1 <= w * 2.0 / 3.0,
        "[{tag}] 今日流量热区应落在中列：{tb:?}"
    );
    // 行1（今日累计上行）与行2（今日累计下行）必须是两个都能点的热区：
    // 只有一行有命中点，说明另一个入口漏掉了。
    assert!(
        pts.iter().any(|(_, y)| *y < 22.0) && pts.iter().any(|(_, y)| *y > 26.0),
        "[{tag}] 中列第 1 行 与行2 都应命中 traffic，实测点集：{pts:?}"
    );

    // 两行之间隔着 4px 行距，包围盒中心正好落在行1/行2 的空隙里，
    // 所以这里点扫描记录到的第一个命中点，确保落在真实热区内部。
    let (tx, ty) = pts[0];
    let before = *c.traffic.borrow();
    click(&win, tx, ty);
    assert_eq!(
        *c.traffic.borrow(),
        before + 1,
        "[{tag}] 点击 ({tx}, {ty})（中列第 1 行 命中点）应触发一次 traffic-clicked"
    );

    // 今日卡顿热区应以窗口中心为轴。
    let ev_pts = scan_points(&win, (0.0, w, 44.0, h), 3.0, &c.events);
    let eb = bbox(&ev_pts)
        .unwrap_or_else(|| panic!("[{tag}] 未扫到今日卡顿热区"));
    assert!(
        (center(eb).0 - w / 2.0).abs() <= 3.0,
        "[{tag}] 今日卡顿热区应居中：{eb:?}"
    );
    assert!(
        !overlaps(tb, eb),
        "[{tag}] traffic 与 event-count 热区重叠：traffic={tb:?} event={eb:?}"
    );
    let (ex, ey) = center(eb);
    let (ev_before, tr_before) = (*c.events.borrow(), *c.traffic.borrow());
    click(&win, ex, ey);
    assert_eq!(
        *c.events.borrow(),
        ev_before + 1,
        "[{tag}] 点击 ({ex}, {ey})（今日卡顿热区中心）应触发一次 event-count-clicked"
    );
    assert_eq!(
        *c.traffic.borrow(),
        tr_before,
        "[{tag}] 点「今日卡顿」不应触发 traffic-clicked"
    );

    // 右列第三行只展示最近卡顿，无点击热区。
    let right_row = (w * 0.67, w, 48.0, 68.0);
    let last_event_traffic = scan_points(&win, right_row, 3.0, &c.traffic);
    let last_event_events = scan_points(&win, right_row, 3.0, &c.events);
    assert!(
        last_event_traffic.is_empty(),
        "[{tag}] 右列第 3 行（最近卡顿）不应触发 traffic-clicked，实测命中：{last_event_traffic:?}"
    );
    assert!(
        last_event_events.is_empty(),
        "[{tag}] 右列第 3 行（最近卡顿）不应触发 event-count-clicked，实测命中：{last_event_events:?}"
    );

    // ==== 断言 4：列1 行1 CPU 数值 → resource-clicked("cpu")，不触发 traffic ====
    // 扫描范围：列1 x ∈ [0, 30%) × 行1 y ∈ [0, 22)，步长 3px。
    let res_pts = scan_resources(&win, (0.0, w * 0.3, 0.0, 22.0), 3.0, &c.resources);
    let cpu_pts: Vec<(f32, f32)> = res_pts
        .iter()
        .filter(|(_, _, k)| k == "cpu")
        .map(|(x, y, _)| (*x, *y))
        .collect();
    let cb = bbox(&cpu_pts)
        .unwrap_or_else(|| panic!("[{tag}] 列1 行1 未扫到任何 cpu 命中点：{res_pts:?}"));
    eprintln!(
        "[{tag}] cpu 命中 {} 点，bbox x=[{:.1},{:.1}] y=[{:.1},{:.1}]",
        cpu_pts.len(),
        cb.0,
        cb.1,
        cb.2,
        cb.3
    );
    assert!(
        !overlaps(tb, cb),
        "[{tag}] CPU 热区与 traffic 热区重叠：cpu={cb:?} traffic={tb:?}"
    );
    let (cx, cy) = center(cb);
    let res_before = c.resources.borrow().len();
    let tr_before = *c.traffic.borrow();
    click(&win, cx, cy);
    assert_eq!(
        c.resources.borrow().len(),
        res_before + 1,
        "[{tag}] 点击 ({cx}, {cy})（CPU 数值中心）应触发一次 resource-clicked"
    );
    assert_eq!(
        c.resources.borrow().last().map(|s| s.as_str()),
        Some("cpu"),
        "[{tag}] 列1 行1 应命中 cpu 而非其它维度"
    );
    assert_eq!(
        *c.traffic.borrow(),
        tr_before,
        "[{tag}] 点 CPU 数值不应触发 traffic-clicked"
    );

    // 上下行使用同一个点击入口，但悬停必须分别给出各自的文案。
    ui.set_net_up_tip("今日上行提示".into());
    ui.set_net_down_tip("今日下行提示".into());
    let hover_events = Rc::new(RefCell::new(Vec::new()));
    let recorded = hover_events.clone();
    ui.on_tooltip_hover(move |hit| recorded.borrow_mut().push(hit));
    let (dx, dy) = pts.iter().copied().find(|&(_, y)| y > 26.0).unwrap();
    win.dispatch_event(slint::platform::WindowEvent::PointerExited);
    slint::platform::update_timers_and_animations();
    hover_events.borrow_mut().clear();
    for (x, y, expected, row_top) in [
        (tx, ty, "今日上行提示", 4.0),
        (dx, dy, "今日下行提示", 26.0),
    ] {
        win.dispatch_event(slint::platform::WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(x, y),
        });
        slint::platform::update_timers_and_animations();
        assert_eq!(ui.get_tooltip_text().as_str(), expected);
        assert_eq!(ui.get_tooltip_anchor_y(), row_top);
    }
    win.dispatch_event(slint::platform::WindowEvent::PointerExited);
    slint::platform::update_timers_and_animations();
    assert!(ui.get_tooltip_text().is_empty());
    assert_eq!(&*hover_events.borrow(), &[true, true, false]);

    drop(ui);
}

/// 默认卡片尺寸（skin.toml default：314×70）。
#[test]
fn traffic_entry_hit_default_card() {
    assert_all(314.0, 70.0, "card 314x70");
}

/// 使用 bubble 皮肤配置中的实际尺寸。
#[test]
fn traffic_entry_hit_bubble() {
    let skin = find_stutter_ui::skin::SkinConfig::load("bubble");
    assert_all(skin.width, skin.height, "bubble");
}
