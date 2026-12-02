//! Overlay 资源区左键点击（真实组件）：card / bubble 两种布局下，
//! 只有「数字」（ClickableValue）区域命中并触发 resource-clicked("cpu"/"mem"/"net")；
//! 点标签、右列第 3 行（最近卡顿）都不触发——暂停已收敛到右键菜单/托盘，窗口内无热区。
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PlatformError, WindowAdapter};
use slint::ComponentHandle;
use std::cell::RefCell;
use std::rc::Rc;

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

fn click(win: &Rc<MinimalSoftwareWindow>, x: f32, y: f32) {
    let pos = slint::LogicalPosition::new(x, y);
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

/// 点一下，返回本次命中的资源类型（未命中返回 None）。
fn click_kind(
    win: &Rc<MinimalSoftwareWindow>,
    x: f32,
    y: f32,
    hits: &Rc<RefCell<Vec<String>>>,
) -> Option<String> {
    let before = hits.borrow().len();
    click(win, x, y);
    let b = hits.borrow();
    if b.len() > before {
        Some(b[b.len() - 1].clone())
    } else {
        None
    }
}

type Hit = Rc<RefCell<Vec<String>>>;

fn make_overlay(w: f32, h: f32) -> (find_stutter_ui::Overlay, Hit) {
    let ui = find_stutter_ui::Overlay::new().unwrap();
    ui.set_skin_width(w);
    ui.set_skin_height(h);
    // 用**最宽的取值**扫描：默认占位符 "--" 永远放得下，测不出列2 溢出
    // （P1-2 就是这么漏过既有用例的）。1000 KB/s 级别的速率是日常真实值。
    ui.set_cpu_value(slint::SharedString::from("100%"));
    ui.set_mem_value(slint::SharedString::from("100%"));
    ui.set_gpu_value(slint::SharedString::from("100.0%"));
    ui.set_net_send_value(slint::SharedString::from("1023.9 KB/s"));
    ui.set_net_recv_value(slint::SharedString::from("1023.9 MB/s"));
    // 列3 行1/行2 的今日累计流量：默认占位符 "↑ --" 太窄，热区只有 18px 宽，
    // 点不到列3 中部。与上面速率同理，这里也取较宽的真实取值。
    ui.set_net_today_up(slint::SharedString::from("↑439.2M"));
    ui.set_net_today_down(slint::SharedString::from("↓2.7G"));
    ui.set_service_status(slint::SharedString::from("● 运行中"));
    ui.set_event_count(slint::SharedString::from("今日卡顿 12"));
    ui.set_last_heartbeat(slint::SharedString::from("12:49"));
    ui.set_last_event(slint::SharedString::from("卡顿 3分钟前"));
    ui.show().unwrap();

    let hits: Hit = Rc::new(RefCell::new(Vec::new()));
    let h2 = hits.clone();
    ui.on_resource_clicked(move |kind: slint::SharedString| {
        h2.borrow_mut().push(kind.to_string());
    });
    (ui, hits)
}

/// 某一类命中区的包围盒（物理像素）。
#[derive(Debug, Clone, Copy)]
struct Bounds {
    min_x: f32,
    max_x: f32,
    min_y: f32,
    max_y: f32,
}

impl Bounds {
    fn new(x: f32, y: f32) -> Self {
        Self {
            min_x: x,
            max_x: x,
            min_y: y,
            max_y: y,
        }
    }
    fn add(&mut self, x: f32, y: f32) {
        self.min_x = self.min_x.min(x);
        self.max_x = self.max_x.max(x);
        self.min_y = self.min_y.min(y);
        self.max_y = self.max_y.max(y);
    }
}

// 三列等宽，左右各留 12px。
const SIDE_PADDING: f32 = 12.0;

/// 全窗扫描（步进 3px），返回每类命中的包围盒。
///
/// 只断言「出现过哪些类型」是抓不住命中区膨胀的——把整行都做成可点，
/// 集合依然是 {cpu,mem,net}。所以这里连矩形一起记录，交给调用方断言不越列。
fn sweep(
    win: &Rc<MinimalSoftwareWindow>,
    w: i32,
    h: i32,
    hits: &Hit,
) -> std::collections::BTreeMap<String, Bounds> {
    let mut map: std::collections::BTreeMap<String, Bounds> = std::collections::BTreeMap::new();
    let mut x = 0;
    while x < w {
        let mut y = 0;
        while y < h {
            if let Some(k) = click_kind(win, x as f32, y as f32, hits) {
                match map.get_mut(&k) {
                    Some(b) => b.add(x as f32, y as f32),
                    None => {
                        map.insert(k, Bounds::new(x as f32, y as f32));
                    }
                }
            }
            y += 3;
        }
        x += 3;
    }
    map
}

/// 断言命中区没有跑出自己那一列（P1-2 的回归锁）。
fn assert_hits_stay_in_columns(map: &std::collections::BTreeMap<String, Bounds>, w: f32) {
    let kinds: Vec<&String> = map.keys().collect();
    assert_eq!(
        kinds,
        vec!["cpu", "mem", "net"],
        "命中类型集合不符：{:?}",
        map
    );
    let column_width = (w - 2.0 * SIDE_PADDING) / 3.0;
    let left_end = SIDE_PADDING + column_width;
    let right_start = SIDE_PADDING + 2.0 * column_width;
    for kind in ["cpu", "mem"] {
        let b = map[kind];
        assert!(
            b.max_x <= left_end + 1.0,
            "{} 命中区越出列1：max_x={} 列1 止于 {}",
            kind,
            b.max_x,
            left_end
        );
    }
    let net = map["net"];
    assert!(
        net.min_x >= right_start && net.max_x <= w - SIDE_PADDING,
        "实时网速命中区应落在右列：{net:?}"
    );
}

#[test]
fn overlay_card_only_number_clickable() {
    let window = setup();
    let (ui, hits) = make_overlay(314.0, 70.0);

    // 点标签（列1 行首，CPU / 内存 文字）不应命中
    let n0 = hits.borrow().len();
    click(&window, 10.0, 18.0);
    click(&window, 10.0, 39.0);
    assert_eq!(hits.borrow().len(), n0, "标签区不应触发 resource-clicked");

    // 全窗扫描：三个数字区都能命中，且命中矩形不越出自己的列
    let got = sweep(&window, 314, 70, &hits);
    eprintln!("card 命中包围盒: {:?}", got);
    assert_hits_stay_in_columns(&got, 314.0);

    // 右列第 3 行（最近卡顿）是纯展示行：既不是暂停热区，也不是任何资源入口。
    // 点击这里不应触发 resource-clicked，也不应翻转 paused（防止“整行命中”的回归）。
    let before_hits = hits.borrow().len();
    let before_paused = ui.get_paused();
    click(&window, 280.0, 57.0);
    assert_eq!(
        hits.borrow().len(),
        before_hits,
        "右列第 3 行（最近卡顿）点击不应触发 resource-clicked"
    );
    assert_eq!(
        ui.get_paused(),
        before_paused,
        "窗口内不再有暂停热区；paused 只应由右键菜单/托盘改变"
    );

    drop(ui);
}

#[test]
fn overlay_bubble_only_number_clickable() {
    let window = setup();
    let skin = find_stutter_ui::skin::SkinConfig::load("bubble");
    let (ui, hits) = make_overlay(skin.width, skin.height);
    let event_clicks = Rc::new(RefCell::new(0u32));
    let event_clicks_cb = event_clicks.clone();
    ui.on_event_count_clicked(move || {
        *event_clicks_cb.borrow_mut() += 1;
    });
    let traffic_clicks = Rc::new(RefCell::new(0u32));
    let traffic_clicks_cb = traffic_clicks.clone();
    ui.on_traffic_clicked(move || {
        *traffic_clicks_cb.borrow_mut() += 1;
    });

    // 点标签（列1 行首，CPU / 内存）不应命中
    let n0 = hits.borrow().len();
    click(&window, 16.0, 18.0);
    click(&window, 16.0, 39.0);
    assert_eq!(hits.borrow().len(), n0, "标签区不应触发 resource-clicked");

    let got = sweep(&window, skin.width as i32, skin.height as i32, &hits);
    eprintln!("bubble 命中包围盒: {:?}", got);
    assert_hits_stay_in_columns(&got, skin.width);

    // bubble 下右列第 3 行（最近卡顿）同样无热区：点击不触发资源弹窗、不改变 paused。
    let before_hits = hits.borrow().len();
    let before_paused = ui.get_paused();
    click(&window, skin.width - 30.0, 57.0);
    assert_eq!(
        hits.borrow().len(),
        before_hits,
        "bubble 右列第 3 行（最近卡顿）点击不应触发 resource-clicked"
    );
    assert_eq!(
        ui.get_paused(),
        before_paused,
        "bubble 右列第 3 行（最近卡顿）点击不应改变暂停状态"
    );

    // 新布局：中列 行1/行2 是今日累计流量入口，中列 行3 是今日卡顿入口。
    // 今日累计上行（中列 行1）→ traffic-clicked，不误触资源弹窗 / 卡顿分析。
    let before_traffic = *traffic_clicks.borrow();
    let before_events = *event_clicks.borrow();
    let before_hits = hits.borrow().len();
    click(&window, skin.width / 2.0, 13.0);
    assert_eq!(
        *traffic_clicks.borrow(),
        before_traffic + 1,
        "中列 行1 今日累计上行应触发一次 traffic-clicked"
    );
    assert_eq!(
        *event_clicks.borrow(),
        before_events,
        "中列 行1 不应触发 event-count-clicked"
    );
    assert_eq!(
        hits.borrow().len(),
        before_hits,
        "中列 行1 点击不应触发 resource-clicked"
    );

    // 今日卡顿（中列 行3）→ event-count-clicked，不误触资源弹窗 / 流量统计。
    let before_traffic = *traffic_clicks.borrow();
    let before_events = *event_clicks.borrow();
    let before_hits = hits.borrow().len();
    click(&window, skin.width / 2.0, 57.0);
    assert_eq!(
        *event_clicks.borrow(),
        before_events + 1,
        "中列 行3 今日卡顿应触发一次 event-count-clicked"
    );
    assert_eq!(
        *traffic_clicks.borrow(),
        before_traffic,
        "中列 行3 今日卡顿不应触发 traffic-clicked"
    );
    assert_eq!(
        hits.borrow().len(),
        before_hits,
        "中列 行3 今日卡顿点击不应触发 resource-clicked"
    );

    drop(ui);
}
