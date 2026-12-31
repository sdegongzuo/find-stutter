// C35, C36: 双屏防误触贴边自动隐藏状态机与平滑滑动动画（现代待机与纯净暂停期间零定时唤醒）

use std::time::{Duration, Instant};

use crate::skin::{AutoHidePeekLayout, AutoHidePrefs, AutoHideStyle};

pub const COLLAPSE_DELAY: Duration = Duration::from_millis(450);
pub const ANIM_DURATION: Duration = Duration::from_millis(130);
pub const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(80);
pub const ANIM_TICK_INTERVAL: Duration = Duration::from_millis(16);

const EDGE_SEAM_PROBE_PX: i32 = 4;
const KEEP_MARGIN_LOGICAL: f32 = 8.0;

// C36: 收起态实际可见 UI 胶囊/细边的圆角矩形（物理像素）
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RoundedRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
    pub r: f32,
}

impl RoundedRect {
    pub fn offset(self, dx: f32, dy: f32) -> Self {
        Self {
            x: self.x + dx,
            y: self.y + dy,
            ..self
        }
    }

    pub fn is_valid(self) -> bool {
        self.w > 0.0 && self.h > 0.0
    }
}

// C35: 显示器完整矩形与工作区物理矩形 (left, top, right, bottom)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorRect {
    pub id: u64,
    pub monitor: (i32, i32, i32, i32),
    pub work: (i32, i32, i32, i32),
}

// C36: 区分不同异常来源，避免单一异常持续存在时掩盖新触发的告警或卡顿
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AlertFlags(u8);

impl AlertFlags {
    pub const EMPTY: Self = Self(0);
    pub const STUTTER: Self = Self(1 << 0);
    pub const HIGH_CPU: Self = Self(1 << 1);
    pub const HIGH_MEM: Self = Self(1 << 2);
    pub const SERVICE: Self = Self(1 << 3);

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn any(self) -> bool {
        self.0 != 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockEdge {
    Top = 1,
    Left = 2,
    Right = 3,
}

impl DockEdge {
    pub const fn as_slint_code(self) -> i32 {
        self as i32
    }
}

// C35, C36: 停靠判定上下文（屏幕布局、DPI、阈值与当前告警位图）
#[derive(Debug, Clone, Copy)]
pub struct DockContext<'a> {
    pub scale: f32,
    pub monitors: &'a [MonitorRect],
    pub threshold: i32,
    pub now: Instant,
    pub initial_alerts: AlertFlags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoHidePhase {
    Expanded,
    SlidingIn,
    Collapsed,
    SlidingOut,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HomeDock {
    monitor_id: u64,
    work: (i32, i32, i32, i32),
    expanded_pos: (i32, i32),
}

#[derive(Debug, Clone)]
pub struct DockSession {
    pub edge: DockEdge,
    pub work: (i32, i32, i32, i32),
    pub expanded_pos: (i32, i32),
    home: HomeDock,
    pub slide_in_target: (i32, i32),
    pub collapsed_pos: (i32, i32),
    pub size: (i32, i32),
    pub collapsed_size: (i32, i32),
    pub scale: f32,
    pub phase: AutoHidePhase,
    pub current_pos: (i32, i32),
    pub anim_start: Instant,
    pub anim_from: (i32, i32),
    pub anim_to: (i32, i32),
    pub leave_since: Option<Instant>,
    pub last_alerts: AlertFlags,
    pub peeking_alerts: AlertFlags,
    collapsed_local_ui_rect: Option<RoundedRect>,
}

// C31, C35, C36: 单步状态机输出（坐标/尺寸更新、收起态视觉、吸附边及定时器开关）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepOutput {
    pub move_to: Option<(i32, i32)>,
    pub resize_to: Option<(i32, i32)>,
    pub collapsed_visual: bool,
    pub dock_edge: Option<DockEdge>,
    pub animating: bool,
    pub keep_timer: bool,
}

impl StepOutput {
    pub const fn dock_edge_code(self) -> i32 {
        match self.dock_edge {
            Some(edge) => edge.as_slint_code(),
            None => 0,
        }
    }
}

// C36: 细长条形态下顶边单行胶囊的最大逻辑宽度（含 CPU/内存三位数按需撑开余量，高度恒定 18px）
pub fn slim_top_logical_width(prefs: AutoHidePrefs) -> f32 {
    let p = prefs.normalized();
    let groups = p.peek_group_count();
    let mut w = 16.0;
    if p.peek_show_cpu {
        w += 44.0;
    }
    if p.peek_show_mem {
        w += 46.0;
    }
    if p.peek_show_cpu && p.peek_show_mem {
        w += 4.0;
    }
    if p.peek_show_traffic {
        w += if groups > 1 { 92.0 } else { 86.0 };
    }
    if p.peek_show_net {
        w += 86.0;
    }
    if groups > 1 {
        w += 8.0 * (groups - 1) as f32;
    }
    w.max(60.0)
}

// C36: 细长条形态下左右侧边竖条的露出逻辑宽度（仅 CPU/内存 32px，含流量/网速 36px）
pub fn slim_side_logical_width(prefs: AutoHidePrefs) -> f32 {
    let p = prefs.normalized();
    if p.peek_show_net || p.peek_show_traffic {
        36.0
    } else {
        32.0
    }
}

// C36: 细长条形态下左右侧边竖条的逻辑高度（仅 CPU/内存沿用原窗高，多组纵向延展）
pub fn slim_side_logical_height(prefs: AutoHidePrefs) -> f32 {
    let p = prefs.normalized();
    let groups = p.peek_group_count();
    if groups >= 3 {
        136.0
    } else if groups == 2 {
        92.0
    } else if p.peek_has_cpu_or_mem() {
        0.0
    } else {
        48.0
    }
}

// C36: 紧凑块形态下左/右外侧边露出的逻辑像素宽度（多组横向分列，仅 CPU/内存时保持 34px）
pub fn compact_side_logical_width(prefs: AutoHidePrefs) -> f32 {
    let p = prefs.normalized();
    let has_cm = p.peek_has_cpu_or_mem();
    let cols = p.peek_group_count();
    if cols == 1 && has_cm {
        return 34.0;
    }
    let mut w = 6.0;
    if has_cm {
        w += 30.0;
    }
    if p.peek_show_traffic {
        w += 44.0;
    }
    if p.peek_show_net {
        w += 52.0;
    }
    if cols > 1 {
        w += 5.0 * (cols - 1) as f32;
    }
    w
}

// C36: 紧凑块形态下顶边露出的逻辑像素高度（1-2 组单行 18px，三组全选排两行 28px）
pub fn compact_top_logical_height(prefs: AutoHidePrefs) -> f32 {
    let p = prefs.normalized();
    if p.peek_group_count() >= 3 {
        28.0
    } else {
        18.0
    }
}

// C36: 不同收起样式与排布形态在不同边缘露出的逻辑像素厚度（与 overlay.slint 视觉条尺寸严格一致）
pub fn exposed_logical_px(edge: DockEdge, prefs: AutoHidePrefs) -> f32 {
    match prefs.style {
        AutoHideStyle::ThinEdge => 6.0,
        AutoHideStyle::PeekMetrics => match prefs.peek_layout {
            AutoHidePeekLayout::SlimStrip => match edge {
                DockEdge::Top => 18.0,
                DockEdge::Left | DockEdge::Right => slim_side_logical_width(prefs),
            },
            AutoHidePeekLayout::CompactBlock => match edge {
                DockEdge::Top => compact_top_logical_height(prefs),
                DockEdge::Left | DockEdge::Right => compact_side_logical_width(prefs),
            },
        },
    }
}

// C36: 吸附会话的展开位置、滑入终点（正常尺寸）及收起态最终位置/尺寸
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CollapsedGeometry {
    expanded_pos: (i32, i32),
    slide_in_target: (i32, i32),
    collapsed_pos: (i32, i32),
    collapsed_size: (i32, i32),
}

// C35, C36: 窗口位置更新与可选的原子尺寸调整
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowPlacement {
    pub pos: (i32, i32),
    pub size: Option<(i32, i32)>,
}

// C36: 计算吸附后的展开位置、滑入终点（正常尺寸）及收起态最终位置/尺寸（细长条沿贴边方向居中延展）
fn compute_collapsed_geometry(
    edge: DockEdge,
    anchor: (i32, i32),
    normal_size: (i32, i32),
    work: (i32, i32, i32, i32),
    prefs: AutoHidePrefs,
    scale: f32,
) -> CollapsedGeometry {
    let s = scale.max(0.5);
    let exposed = (exposed_logical_px(edge, prefs) * s).round() as i32;
    let (w, h) = (normal_size.0.max(1), normal_size.1.max(1));
    let (exp, slide_in) = compute_dock_positions(edge, (anchor.0, anchor.1, w, h), work, exposed);

    if prefs.style == AutoHideStyle::PeekMetrics
        && prefs.peek_layout == AutoHidePeekLayout::SlimStrip
    {
        let (wl, wt, wr, wb) = work;
        let work_w = (wr - wl).max(1);
        let work_h = (wb - wt).max(1);
        match edge {
            DockEdge::Top => {
                let target_w = (slim_top_logical_width(prefs) * s).round() as i32;
                let cw = w.max(target_w).min(work_w);
                let cx = (exp.0 + (w - cw) / 2).clamp(wl, (wr - cw).max(wl));
                return CollapsedGeometry {
                    expanded_pos: exp,
                    slide_in_target: slide_in,
                    collapsed_pos: (cx, slide_in.1),
                    collapsed_size: (cw, h),
                };
            }
            DockEdge::Left | DockEdge::Right => {
                let target_h = (slim_side_logical_height(prefs) * s).round() as i32;
                let ch = h.max(target_h).min(work_h);
                let cy = (exp.1 + (h - ch) / 2).clamp(wt, (wb - ch).max(wt));
                return CollapsedGeometry {
                    expanded_pos: exp,
                    slide_in_target: slide_in,
                    collapsed_pos: (slide_in.0, cy),
                    collapsed_size: (w, ch),
                };
            }
        }
    }

    CollapsedGeometry {
        expanded_pos: exp,
        slide_in_target: slide_in,
        collapsed_pos: slide_in,
        collapsed_size: (w, h),
    }
}

fn contains_point(rect: (i32, i32, i32, i32), x: i32, y: i32) -> bool {
    x >= rect.0 && x < rect.2 && y >= rect.1 && y < rect.3
}

fn spans_overlap(a0: i32, a1: i32, b0: i32, b1: i32) -> bool {
    a0 < b1 && a1 > b0
}

// C35: 轴对齐矩形相交（半开区间，边缘刚好相接不算重叠）
fn rects_overlap(a: (i32, i32, i32, i32), b: (i32, i32, i32, i32)) -> bool {
    spans_overlap(a.0, a.2, b.0, b.2) && spans_overlap(a.1, a.3, b.1, b.3)
}

fn find_host_monitor(win: (i32, i32, i32, i32), monitors: &[MonitorRect]) -> Option<usize> {
    if monitors.is_empty() {
        return None;
    }
    let cx = win.0 + win.2 / 2;
    let cy = win.1 + win.3 / 2;
    if let Some(idx) = monitors.iter().position(|m| contains_point(m.monitor, cx, cy)) {
        return Some(idx);
    }
    monitors
        .iter()
        .enumerate()
        .min_by_key(|(_, m)| {
            let nx = cx.clamp(m.monitor.0, m.monitor.2);
            let ny = cy.clamp(m.monitor.1, m.monitor.3);
            let dx = (cx - nx) as i64;
            let dy = (cy - ny) as i64;
            dx * dx + dy * dy
        })
        .map(|(i, _)| i)
}

// C35: 判断该显示器的某条边在窗口覆盖段上是否属于桌面最外侧边（无另一块屏幕紧贴接缝）
fn is_outer_edge(
    host_idx: usize,
    edge: DockEdge,
    win: (i32, i32, i32, i32),
    monitors: &[MonitorRect],
) -> bool {
    let host = monitors[host_idx].monitor;
    let (wx, wy, ww, wh) = win;
    for (idx, other) in monitors.iter().enumerate() {
        if idx == host_idx {
            continue;
        }
        let om = other.monitor;
        match edge {
            DockEdge::Top => {
                let probe_y = host.1 - EDGE_SEAM_PROBE_PX;
                if probe_y >= om.1
                    && probe_y < om.3
                    && spans_overlap(wx, wx + ww.max(1), om.0, om.2)
                {
                    return false;
                }
            }
            DockEdge::Left => {
                let probe_x = host.0 - EDGE_SEAM_PROBE_PX;
                if probe_x >= om.0
                    && probe_x < om.2
                    && spans_overlap(wy, wy + wh.max(1), om.1, om.3)
                {
                    return false;
                }
            }
            DockEdge::Right => {
                let probe_x = host.2 + EDGE_SEAM_PROBE_PX;
                if probe_x >= om.0
                    && probe_x < om.2
                    && spans_overlap(wy, wy + wh.max(1), om.1, om.3)
                {
                    return false;
                }
            }
        }
    }
    true
}

// C35: 收起细长条窗口包围盒（含向屏幕外侧延伸的部分）也不得跨到接缝或相邻显示器区域
fn is_collapsed_strip_outer_topology(
    host_idx: usize,
    edge: DockEdge,
    geom: &CollapsedGeometry,
    monitors: &[MonitorRect],
) -> bool {
    let col_win = (
        geom.collapsed_pos.0,
        geom.collapsed_pos.1,
        geom.collapsed_size.0,
        geom.collapsed_size.1,
    );
    if !is_outer_edge(host_idx, edge, col_win, monitors) {
        return false;
    }
    let col_bounds = (
        col_win.0,
        col_win.1,
        col_win.0 + col_win.2,
        col_win.1 + col_win.3,
    );
    !monitors
        .iter()
        .enumerate()
        .any(|(idx, m)| idx != host_idx && rects_overlap(col_bounds, m.monitor))
}

// C35: 检测悬浮窗当前是否贴近或越出可隐藏的屏幕外侧边（顶边或最外侧左/右边；双屏接缝边返回 None）
pub fn detect_outer_dock_edge(
    win: (i32, i32, i32, i32),
    monitors: &[MonitorRect],
    threshold: i32,
) -> Option<(DockEdge, MonitorRect)> {
    let host_idx = find_host_monitor(win, monitors)?;
    let host = monitors[host_idx];
    let thr = threshold.max(1);
    let (wx, wy, ww, _wh) = win;

    // C35: 使用向内有符号距离（<= 0 表示已贴齐或推过外侧边，<= thr 表示在吸附阈值内），避免拖过屏幕外缘时漏检
    let mut best: Option<(DockEdge, i32, u8)> = None;
    let candidates = [
        (DockEdge::Top, wy - host.work.1, 0u8),
        (DockEdge::Left, wx - host.work.0, 1u8),
        (DockEdge::Right, host.work.2 - (wx + ww), 1u8),
    ];

    for (edge, signed_gap, priority) in candidates {
        if signed_gap <= thr && is_outer_edge(host_idx, edge, win, monitors) {
            let replace = match best {
                None => true,
                Some((_, best_gap, best_pri)) => {
                    signed_gap < best_gap || (signed_gap == best_gap && priority < best_pri)
                }
            };
            if replace {
                best = Some((edge, signed_gap, priority));
            }
        }
    }

    best.map(|(edge, _, _)| (edge, host))
}

fn map_docked_pos_to_work(
    edge: DockEdge,
    old_work: (i32, i32, i32, i32),
    old_pos: (i32, i32),
    size: (i32, i32),
    new_work: (i32, i32, i32, i32),
) -> (i32, i32) {
    let (ol, ot, or, ob) = old_work;
    let (nl, nt, nr, nb) = new_work;
    let (w, h) = (size.0.max(1), size.1.max(1));
    let old_w = (or - ol).max(1) as f64;
    let old_h = (ob - ot).max(1) as f64;
    let new_w = (nr - nl).max(1) as f64;
    let new_h = (nb - nt).max(1) as f64;
    let ratio_x = ((old_pos.0 as f64 + w as f64 * 0.5 - ol as f64) / old_w).clamp(0.0, 1.0);
    let ratio_y = ((old_pos.1 as f64 + h as f64 * 0.5 - ot as f64) / old_h).clamp(0.0, 1.0);
    let mapped_x = || {
        (nl as f64 + ratio_x * new_w - w as f64 * 0.5)
            .round()
            .clamp(nl as f64, (nr - w).max(nl) as f64) as i32
    };
    let mapped_y = || {
        (nt as f64 + ratio_y * new_h - h as f64 * 0.5)
            .round()
            .clamp(nt as f64, (nb - h).max(nt) as f64) as i32
    };
    match edge {
        DockEdge::Top => (mapped_x(), nt),
        DockEdge::Left => (nl, mapped_y()),
        DockEdge::Right => ((nr - w).max(nl), mapped_y()),
    }
}

// C35, C36: 计算某条吸附边对应的展开坐标与收起坐标（保持垂直于边缘方向留在工作区内）
pub fn compute_dock_positions(
    edge: DockEdge,
    win: (i32, i32, i32, i32),
    work: (i32, i32, i32, i32),
    exposed_px: i32,
) -> ((i32, i32), (i32, i32)) {
    let (wx, wy, ww, wh) = win;
    let (wl, wt, wr, wb) = work;
    let w = ww.max(1);
    let h = wh.max(1);
    let max_x = (wr - w).max(wl);
    let max_y = (wb - h).max(wt);
    let cx = wx.clamp(wl, max_x);
    let cy = wy.clamp(wt, max_y);

    match edge {
        DockEdge::Top => {
            let exp = exposed_px.clamp(2, h);
            ((cx, wt), (cx, wt - h + exp))
        }
        DockEdge::Left => {
            let exp = exposed_px.clamp(2, w);
            ((wl, cy), (wl - w + exp, cy))
        }
        DockEdge::Right => {
            let exp = exposed_px.clamp(2, w);
            ((wr - w, cy), (wr - exp, cy))
        }
    }
}

pub fn cursor_hits_trigger(
    cursor: (i32, i32),
    edge: DockEdge,
    expanded: (i32, i32),
    size: (i32, i32),
    work: (i32, i32, i32, i32),
    exposed_px: i32,
    margin_px: i32,
) -> bool {
    let (mx, my) = cursor;
    let (ex, ey) = expanded;
    let (w, h) = size;
    let m = margin_px.max(0);
    match edge {
        DockEdge::Top => {
            mx >= ex - m
                && mx <= ex + w + m
                && my >= work.1 - m
                && my <= work.1 + exposed_px + m
        }
        DockEdge::Left => {
            my >= ey - m
                && my <= ey + h + m
                && mx >= work.0 - m
                && mx <= work.0 + exposed_px + m
        }
        DockEdge::Right => {
            my >= ey - m
                && my <= ey + h + m
                && mx >= work.2 - exposed_px - m
                && mx <= work.2 + m
        }
    }
}

// C36: 判断光标物理像素中心是否严格落在可见圆角矩形 UI 内（零外扩缓冲）
pub fn point_in_rounded_rect(cursor: (i32, i32), rect: RoundedRect) -> bool {
    if !rect.is_valid() {
        return false;
    }
    let px = cursor.0 as f32 + 0.5;
    let py = cursor.1 as f32 + 0.5;
    if px < rect.x || px >= rect.x + rect.w || py < rect.y || py >= rect.y + rect.h {
        return false;
    }
    let r = rect.r.max(0.0).min(rect.w * 0.5).min(rect.h * 0.5);
    if r <= 0.0 {
        return true;
    }
    let rx = rect.x + r;
    let ry = rect.y + r;
    let rr = rect.x + rect.w - r;
    let rb = rect.y + rect.h - r;
    let cx = if px < rx {
        rx
    } else if px > rr {
        rr
    } else {
        return true;
    };
    let cy = if py < ry {
        ry
    } else if py > rb {
        rb
    } else {
        return true;
    };
    let dx = px - cx;
    let dy = py - cy;
    dx * dx + dy * dy <= r * r
}

// C36: 计算与 overlay.slint 1:1 对应的收起态可见 UI 胶囊/细边（相对窗口左上角，物理像素）
pub fn collapsed_local_ui_rect(
    edge: DockEdge,
    normal_size: (i32, i32),
    collapsed_size: (i32, i32),
    prefs: AutoHidePrefs,
    scale: f32,
    top_cap_height_logical: f32,
) -> RoundedRect {
    let p = prefs.normalized();
    let s = scale.max(0.5);
    let win_w = collapsed_size.0.max(1) as f32 / s;
    let win_h = collapsed_size.1.max(1) as f32 / s;
    let normal_h = normal_size.1.max(1) as f32 / s;
    let top_cap = top_cap_height_logical.max(0.0);

    let (lx, ly, lw, lh, lr) = match (edge, p.style) {
        (DockEdge::Top, AutoHideStyle::ThinEdge) => {
            let x = (win_w * 0.14).max(12.0);
            let w = (win_w * 0.72).max(48.0).min((win_w - x).max(1.0));
            (x, win_h - 6.0, w, 5.0, 2.5)
        }
        (DockEdge::Top, AutoHideStyle::PeekMetrics) => {
            let groups = p.peek_group_count();
            let is_slim = p.peek_layout == AutoHidePeekLayout::SlimStrip;
            let two_row = !is_slim && groups >= 3;
            let h = normal_h.min(if two_row { 28.0 } else { 18.0 });
            let (x, w) = if is_slim {
                let w = win_w.min(slim_top_logical_width(p));
                (((win_w - w) * 0.5).max(0.0), w)
            } else {
                let target_w = if two_row {
                    (win_w - 4.0).min(198.0)
                } else if !p.peek_show_traffic && !p.peek_show_net {
                    if p.peek_show_cpu && p.peek_show_mem {
                        (win_w - 16.0).min(118.0)
                    } else {
                        (win_w - 16.0).min(76.0)
                    }
                } else if groups == 1 {
                    (win_w - 12.0).min(132.0)
                } else {
                    (win_w - 4.0).min(226.0)
                };
                let w = target_w.max(48.0).min(win_w);
                (((win_w - w) * 0.5).max(2.0), w)
            };
            let r = if two_row { 9.0 } else { 8.0 };
            (x, win_h - h, w, h, r)
        }
        (side @ (DockEdge::Left | DockEdge::Right), AutoHideStyle::ThinEdge) => {
            let x = if side == DockEdge::Left {
                win_w - 6.0
            } else {
                1.0
            };
            let h = (win_h - top_cap - 8.0).max(16.0);
            (x, top_cap + 4.0, 5.0, h, 2.5)
        }
        (side @ (DockEdge::Left | DockEdge::Right), AutoHideStyle::PeekMetrics) => {
            let groups = p.peek_group_count();
            let has_cm = p.peek_has_cpu_or_mem();
            let is_slim = p.peek_layout == AutoHidePeekLayout::SlimStrip;
            let slim_use_normal_h = is_slim && groups == 1 && has_cm;
            let w = win_w.min(if is_slim {
                slim_side_logical_width(p)
            } else {
                compact_side_logical_width(p)
            });
            let h = if is_slim {
                if slim_use_normal_h {
                    (normal_h - top_cap).max(22.0)
                } else {
                    win_h.min(slim_side_logical_height(p))
                }
            } else {
                (normal_h - top_cap).max(22.0)
            };
            let x = if side == DockEdge::Left {
                win_w - w
            } else {
                0.0
            };
            let y = if is_slim && !slim_use_normal_h {
                ((win_h - h) * 0.5).max(0.0)
            } else {
                top_cap
            };
            (x, y, w, h, 8.0)
        }
    };

    RoundedRect {
        x: lx * s,
        y: ly * s,
        w: lw * s,
        h: lh * s,
        r: lr * s,
    }
}

pub fn cursor_in_expanded_keep_zone(
    cursor: (i32, i32),
    expanded: (i32, i32),
    size: (i32, i32),
    margin_px: i32,
) -> bool {
    let (mx, my) = cursor;
    let (ex, ey) = expanded;
    let (w, h) = size;
    let m = margin_px.max(0);
    mx >= ex - m && mx <= ex + w + m && my >= ey - m && my <= ey + h + m
}

fn ease_out_cubic(t: f32) -> f32 {
    let inv = 1.0 - t.clamp(0.0, 1.0);
    1.0 - inv * inv * inv
}

fn lerp_pos(from: (i32, i32), to: (i32, i32), t: f32) -> (i32, i32) {
    let e = ease_out_cubic(t);
    let x = from.0 as f32 + (to.0 - from.0) as f32 * e;
    let y = from.1 as f32 + (to.1 - from.1) as f32 * e;
    (x.round() as i32, y.round() as i32)
}

fn advance_slide(
    dock: &mut DockSession,
    now: Instant,
    target_pos: (i32, i32),
    done_phase: AutoHidePhase,
) -> Option<(i32, i32)> {
    let elapsed = now.saturating_duration_since(dock.anim_start);
    let t = elapsed.as_secs_f32() / ANIM_DURATION.as_secs_f32();
    if t >= 1.0 {
        dock.phase = done_phase;
        if dock.current_pos != target_pos {
            dock.current_pos = target_pos;
            return Some(target_pos);
        }
        return None;
    }
    let next = lerp_pos(dock.anim_from, target_pos, t);
    if next != dock.current_pos {
        dock.current_pos = next;
        Some(next)
    } else {
        None
    }
}

pub struct AutoHideEngine {
    prefs: AutoHidePrefs,
    dock: Option<DockSession>,
    dragging: bool,
    menu_open: bool,
    suspended: bool,
    top_cap_height_logical: f32,
}

impl AutoHideEngine {
    pub fn new(prefs: AutoHidePrefs) -> Self {
        Self {
            prefs: prefs.normalized(),
            dock: None,
            dragging: false,
            menu_open: false,
            suspended: false,
            top_cap_height_logical: 0.0,
        }
    }

    pub fn set_top_cap_height(&mut self, logical_px: f32) {
        let clamped = logical_px.max(0.0);
        if (self.top_cap_height_logical - clamped).abs() > f32::EPSILON {
            self.top_cap_height_logical = clamped;
            if let Some(dock) = &mut self.dock {
                dock.collapsed_local_ui_rect = None;
            }
        }
    }

    pub fn prefs(&self) -> AutoHidePrefs {
        self.prefs
    }

    pub fn is_docked(&self) -> bool {
        self.dock.is_some()
    }

    pub fn dock_edge(&self) -> Option<DockEdge> {
        self.dock.as_ref().map(|d| d.edge)
    }

    pub fn is_collapsed_visual(&self) -> bool {
        self.dock
            .as_ref()
            .is_some_and(|d| d.phase == AutoHidePhase::Collapsed)
    }

    fn hover_expands_collapsed(&self) -> bool {
        self.prefs.style == AutoHideStyle::ThinEdge
    }

    pub fn is_active_timer_needed(&self) -> bool {
        let Some(dock) = &self.dock else {
            return false;
        };
        if !self.prefs.enabled || self.suspended {
            return false;
        }
        // C36: 半露精简数值收起态不再悬停展开，稳定收起时彻底停表零唤醒
        !(dock.phase == AutoHidePhase::Collapsed && !self.hover_expands_collapsed())
    }

    pub fn set_suspended(&mut self, suspended: bool) {
        self.suspended = suspended;
    }

    // C35, C36: 开始拖拽悬浮窗；若当前正处于收起态（如直接拖离半露条），立即恢复完整尺寸并锚定到光标所在工作区内
    pub fn begin_drag(&mut self, cursor: Option<(i32, i32)>) -> Option<WindowPlacement> {
        self.dragging = true;
        let dock = self.dock.as_mut()?;
        let was_collapsed = dock.phase == AutoHidePhase::Collapsed;
        dock.phase = AutoHidePhase::Expanded;
        dock.leave_since = None;
        if !was_collapsed {
            return None;
        }
        let (w, h) = dock.size;
        let (wl, wt, wr, wb) = dock.work;
        let pos = if let Some((cx, cy)) = cursor {
            let nx = (cx - w / 2).clamp(wl, (wr - w).max(wl));
            let ny = (cy - h / 2).clamp(wt, (wb - h).max(wt));
            (nx, ny)
        } else {
            dock.expanded_pos
        };
        dock.current_pos = pos;
        Some(WindowPlacement {
            pos,
            size: (dock.collapsed_size != dock.size).then_some(dock.size),
        })
    }

    pub fn set_dragging(&mut self, dragging: bool) {
        if dragging {
            let _ = self.begin_drag(None);
        } else {
            self.dragging = false;
        }
    }

    pub fn set_menu_open(&mut self, open: bool, now: Instant) -> Option<WindowPlacement> {
        self.menu_open = open;
        let hover_expands = self.hover_expands_collapsed();
        if open && let Some(dock) = &mut self.dock {
            dock.leave_since = None;
            // C36: 半露精简数值处于收起态时，右键直接原位弹出菜单，不强行展开为完整悬浮窗
            if dock.phase == AutoHidePhase::Collapsed && !hover_expands {
                return None;
            }
            if dock.phase != AutoHidePhase::Expanded {
                let was_collapsed = dock.phase == AutoHidePhase::Collapsed;
                dock.phase = AutoHidePhase::Expanded;
                dock.current_pos = dock.expanded_pos;
                dock.anim_start = now;
                let size =
                    (was_collapsed && dock.collapsed_size != dock.size).then_some(dock.size);
                return Some(WindowPlacement {
                    pos: dock.expanded_pos,
                    size,
                });
            }
        }
        None
    }

    // C35, C36: 更新偏好（关闭时立即展开并解除吸附；切换样式或形态时同步更新收起位置与尺寸）
    pub fn set_prefs(
        &mut self,
        prefs: AutoHidePrefs,
        current_win: Option<(i32, i32, i32, i32)>,
        ctx: &DockContext<'_>,
    ) -> StepOutput {
        let prefs = prefs.normalized();
        self.prefs = prefs;
        if !prefs.enabled {
            let taken = self.dock.take();
            let move_to = taken.as_ref().map(|d| d.expanded_pos);
            let resize_to = taken
                .as_ref()
                .filter(|d| d.phase == AutoHidePhase::Collapsed && d.collapsed_size != d.size)
                .map(|d| d.size);
            return StepOutput {
                move_to,
                resize_to,
                collapsed_visual: false,
                dock_edge: None,
                animating: false,
                keep_timer: false,
            };
        }

        if let Some(dock) = &mut self.dock {
            let prev_col_size = dock.collapsed_size;
            let geom = compute_collapsed_geometry(
                dock.edge,
                dock.expanded_pos,
                dock.size,
                dock.work,
                prefs,
                dock.scale,
            );
            dock.expanded_pos = geom.expanded_pos;
            dock.slide_in_target = geom.slide_in_target;
            dock.collapsed_pos = geom.collapsed_pos;
            dock.collapsed_size = geom.collapsed_size;
            dock.collapsed_local_ui_rect = None;
            if dock.phase == AutoHidePhase::SlidingIn {
                dock.anim_to = geom.slide_in_target;
            } else if dock.phase == AutoHidePhase::SlidingOut {
                dock.anim_to = geom.expanded_pos;
            }
            if dock.phase == AutoHidePhase::Collapsed {
                dock.current_pos = geom.collapsed_pos;
                let dock_edge = Some(dock.edge);
                let resize_to = (geom.collapsed_size != prev_col_size).then_some(geom.collapsed_size);
                return StepOutput {
                    move_to: Some(geom.collapsed_pos),
                    resize_to,
                    collapsed_visual: true,
                    dock_edge,
                    animating: false,
                    keep_timer: self.is_active_timer_needed(),
                };
            }
            let dock_edge = Some(dock.edge);
            let animating = matches!(
                dock.phase,
                AutoHidePhase::SlidingIn | AutoHidePhase::SlidingOut
            );
            return StepOutput {
                move_to: None,
                resize_to: None,
                collapsed_visual: false,
                dock_edge,
                animating,
                keep_timer: self.is_active_timer_needed(),
            };
        }

        if let Some(win) = current_win {
            return self.evaluate_dock_from_rect(win, ctx);
        }

        StepOutput {
            move_to: None,
            resize_to: None,
            collapsed_visual: false,
            dock_edge: None,
            animating: false,
            keep_timer: false,
        }
    }

    // C35: 拖拽结束或初始检测窗口是否停靠在外侧边；拖离外侧边则解除吸附
    pub fn evaluate_dock_from_rect(
        &mut self,
        win: (i32, i32, i32, i32),
        ctx: &DockContext<'_>,
    ) -> StepOutput {
        self.dragging = false;
        if !self.prefs.enabled {
            self.dock = None;
            return StepOutput {
                move_to: None,
                resize_to: None,
                collapsed_visual: false,
                dock_edge: None,
                animating: false,
                keep_timer: false,
            };
        }

        let Some((edge, mon)) = detect_outer_dock_edge(win, ctx.monitors, ctx.threshold) else {
            self.dock = None;
            return StepOutput {
                move_to: None,
                resize_to: None,
                collapsed_visual: false,
                dock_edge: None,
                animating: false,
                keep_timer: false,
            };
        };

        let s = ctx.scale.max(0.5);
        let normal_size = (win.2.max(1), win.3.max(1));
        let geom = compute_collapsed_geometry(
            edge,
            (win.0, win.1),
            normal_size,
            mon.work,
            self.prefs,
            s,
        );
        let moved = if geom.expanded_pos != (win.0, win.1) {
            Some(geom.expanded_pos)
        } else {
            None
        };

        // C35: 正常窗在外侧边不代表收起细长条也在外侧——错位相邻屏可能只覆盖延长后的细长条
        if let Some(host_idx) = find_host_monitor((win.0, win.1, normal_size.0, normal_size.1), ctx.monitors)
            && !is_collapsed_strip_outer_topology(host_idx, edge, &geom, ctx.monitors)
        {
            self.dock = None;
            return StepOutput {
                move_to: moved.or(Some(geom.expanded_pos)),
                resize_to: None,
                collapsed_visual: false,
                dock_edge: None,
                animating: false,
                keep_timer: false,
            };
        }

        self.dock = Some(DockSession {
            edge,
            work: mon.work,
            expanded_pos: geom.expanded_pos,
            home: HomeDock {
                monitor_id: mon.id,
                work: mon.work,
                expanded_pos: geom.expanded_pos,
            },
            slide_in_target: geom.slide_in_target,
            collapsed_pos: geom.collapsed_pos,
            size: normal_size,
            collapsed_size: geom.collapsed_size,
            scale: s,
            phase: AutoHidePhase::Expanded,
            current_pos: geom.expanded_pos,
            anim_start: ctx.now,
            anim_from: geom.expanded_pos,
            anim_to: geom.expanded_pos,
            leave_since: None,
            // C36: 停靠瞬间已存在的旧告警不阻挡首次收起，仅对停靠后新触发的来源自动探头
            last_alerts: ctx.initial_alerts,
            peeking_alerts: AlertFlags::EMPTY,
            collapsed_local_ui_rect: None,
        });

        StepOutput {
            move_to: moved,
            resize_to: None,
            collapsed_visual: false,
            dock_edge: Some(edge),
            animating: false,
            keep_timer: !self.suspended,
        }
    }

    // C35: 显示器工作区/分辨率变化但原外侧边仍有效时保留并更新吸附几何；原边失效（拔屏或变成接缝）时安全解除吸附拉回可见区
    pub fn reconcile_monitors(&mut self, monitors: &[MonitorRect]) -> Option<StepOutput> {
        let dock_ref = self.dock.as_ref()?;
        if monitors.is_empty() {
            return None;
        }
        let scale = dock_ref.scale.max(0.5);
        let (host_idx, host_work, mapped_anchor, on_home) =
            if let Some(idx) = monitors.iter().position(|m| m.id == dock_ref.home.monitor_id) {
                let work = monitors[idx].work;
                let anchor = map_docked_pos_to_work(
                    dock_ref.edge,
                    dock_ref.home.work,
                    dock_ref.home.expanded_pos,
                    dock_ref.size,
                    work,
                );
                (idx, work, anchor, true)
            } else {
                let old_win = (
                    dock_ref.expanded_pos.0,
                    dock_ref.expanded_pos.1,
                    dock_ref.size.0,
                    dock_ref.size.1,
                );
                let host_idx = find_host_monitor(old_win, monitors)?;
                let work = monitors[host_idx].work;
                let anchor = map_docked_pos_to_work(
                    dock_ref.edge,
                    dock_ref.work,
                    dock_ref.expanded_pos,
                    dock_ref.size,
                    work,
                );
                (host_idx, work, anchor, false)
            };
        let geom = compute_collapsed_geometry(
            dock_ref.edge,
            mapped_anchor,
            dock_ref.size,
            host_work,
            self.prefs,
            scale,
        );
        let mapped_win = (
            geom.expanded_pos.0,
            geom.expanded_pos.1,
            dock_ref.size.0,
            dock_ref.size.1,
        );
        let new_home = if on_home {
            HomeDock {
                monitor_id: monitors[host_idx].id,
                work: host_work,
                expanded_pos: geom.expanded_pos,
            }
        } else {
            dock_ref.home
        };
        let dock_geometry_unchanged = new_home == dock_ref.home
            && host_work == dock_ref.work
            && geom.expanded_pos == dock_ref.expanded_pos
            && geom.collapsed_pos == dock_ref.collapsed_pos
            && geom.collapsed_size == dock_ref.collapsed_size;
        let col_topology_ok =
            is_collapsed_strip_outer_topology(host_idx, dock_ref.edge, &geom, monitors);
        if col_topology_ok
            && is_outer_edge(host_idx, dock_ref.edge, mapped_win, monitors)
        {
            if dock_geometry_unchanged {
                return None;
            }
            let dock = self.dock.as_mut()?;
            let prev_col_size = dock.collapsed_size;
            dock.work = host_work;
            dock.expanded_pos = geom.expanded_pos;
            dock.home = new_home;
            dock.slide_in_target = geom.slide_in_target;
            dock.collapsed_pos = geom.collapsed_pos;
            dock.collapsed_size = geom.collapsed_size;
            dock.collapsed_local_ui_rect = None;
            let mut move_to = None;
            let mut resize_to = None;
            match dock.phase {
                AutoHidePhase::Collapsed => {
                    move_to = (dock.current_pos != geom.collapsed_pos).then_some(geom.collapsed_pos);
                    dock.current_pos = geom.collapsed_pos;
                    resize_to =
                        (geom.collapsed_size != prev_col_size).then_some(geom.collapsed_size);
                }
                AutoHidePhase::Expanded => {
                    move_to = (dock.current_pos != geom.expanded_pos).then_some(geom.expanded_pos);
                    dock.current_pos = geom.expanded_pos;
                }
                AutoHidePhase::SlidingIn => {
                    dock.anim_from = dock.current_pos;
                    dock.anim_to = geom.slide_in_target;
                }
                AutoHidePhase::SlidingOut => {
                    dock.anim_from = dock.current_pos;
                    dock.anim_to = geom.expanded_pos;
                    resize_to = (prev_col_size != dock.size).then_some(dock.size);
                }
            }
            let collapsed_visual = dock.phase == AutoHidePhase::Collapsed;
            let dock_edge = Some(dock.edge);
            let animating = matches!(
                dock.phase,
                AutoHidePhase::SlidingIn | AutoHidePhase::SlidingOut
            );
            return Some(StepOutput {
                move_to,
                resize_to,
                collapsed_visual,
                dock_edge,
                animating,
                keep_timer: self.is_active_timer_needed(),
            });
        }

        let old = self.dock.take()?;
        let resize_to =
            (old.phase == AutoHidePhase::Collapsed && old.collapsed_size != old.size)
                .then_some(old.size);
        Some(StepOutput {
            move_to: Some(geom.expanded_pos),
            resize_to,
            collapsed_visual: false,
            dock_edge: None,
            animating: false,
            keep_timer: false,
        })
    }

    // C34 + C35: 布局模式或告警条引起正常尺寸变化时，同步更新已吸附会话的展开/收起目标坐标与收起尺寸
    pub fn on_size_changed(
        &mut self,
        new_w: i32,
        new_h: i32,
        scale: f32,
    ) -> Option<WindowPlacement> {
        let dock = self.dock.as_mut()?;
        let s = scale.max(0.5);
        let incoming = (new_w.max(1), new_h.max(1));
        dock.scale = s;
        let prev_col_size = dock.collapsed_size;
        dock.size = incoming;
        let geom = compute_collapsed_geometry(
            dock.edge,
            dock.expanded_pos,
            dock.size,
            dock.work,
            self.prefs,
            s,
        );
        dock.expanded_pos = geom.expanded_pos;
        dock.slide_in_target = geom.slide_in_target;
        dock.collapsed_pos = geom.collapsed_pos;
        dock.collapsed_size = geom.collapsed_size;
        dock.collapsed_local_ui_rect = None;
        match dock.phase {
            AutoHidePhase::SlidingOut => {
                // C36: 动画中正常尺寸变化立即更新缓存与当前滑出目标，后续动画帧与完成态均采用最新几何
                dock.anim_to = geom.expanded_pos;
                None
            }
            AutoHidePhase::SlidingIn => {
                dock.anim_to = geom.slide_in_target;
                None
            }
            AutoHidePhase::Collapsed => {
                let size = (geom.collapsed_size != prev_col_size).then_some(geom.collapsed_size);
                dock.current_pos = geom.collapsed_pos;
                Some(WindowPlacement {
                    pos: geom.collapsed_pos,
                    size,
                })
            }
            AutoHidePhase::Expanded => {
                dock.current_pos = geom.expanded_pos;
                Some(WindowPlacement {
                    pos: geom.expanded_pos,
                    size: None,
                })
            }
        }
    }

    // C36: 按来源追踪告警（新卡顿、高 CPU/内存、服务异常）：新触发来源立即滑出展示，待对应异常恢复后自动缩回
    pub fn on_alert_status(
        &mut self,
        now: Instant,
        alerts: AlertFlags,
        force_stutter_peek: bool,
    ) -> Option<StepOutput> {
        let dock = self.dock.as_mut()?;
        if !self.prefs.enabled || !self.prefs.peek_on_alert || self.suspended {
            dock.last_alerts = alerts;
            dock.peeking_alerts = AlertFlags::EMPTY;
            return None;
        }
        let mut newly_raised = alerts.difference(dock.last_alerts);
        if force_stutter_peek && alerts.contains(AlertFlags::STUTTER) {
            newly_raised = newly_raised.union(AlertFlags::STUTTER);
        }
        dock.last_alerts = alerts;
        dock.peeking_alerts = dock.peeking_alerts.intersection(alerts).union(newly_raised);

        if newly_raised.any() {
            dock.leave_since = None;
            let mut move_to = None;
            let mut resize_to = None;
            if matches!(dock.phase, AutoHidePhase::Collapsed | AutoHidePhase::SlidingIn) {
                let was_collapsed = dock.phase == AutoHidePhase::Collapsed;
                dock.phase = AutoHidePhase::SlidingOut;
                dock.anim_start = now;
                if was_collapsed {
                    dock.anim_from = dock.slide_in_target;
                    dock.current_pos = dock.slide_in_target;
                    if dock.collapsed_size != dock.size || dock.collapsed_pos != dock.slide_in_target
                    {
                        move_to = Some(dock.slide_in_target);
                        resize_to = (dock.collapsed_size != dock.size).then_some(dock.size);
                    }
                } else {
                    dock.anim_from = dock.current_pos;
                }
                dock.anim_to = dock.expanded_pos;
            }
            return Some(StepOutput {
                move_to,
                resize_to,
                collapsed_visual: false,
                dock_edge: Some(dock.edge),
                animating: dock.phase == AutoHidePhase::SlidingOut,
                keep_timer: true,
            });
        }
        None
    }

    // C36: 单步推进悬停检测与平滑滑动动画（收起态严格按可见 UI 胶囊/细边命中，不含隐形展开区与外扩缓冲）
    pub fn step(&mut self, now: Instant, cursor: Option<(i32, i32)>) -> StepOutput {
        self.step_with_ui_rect(now, cursor, None)
    }

    pub fn step_with_ui_rect(
        &mut self,
        now: Instant,
        cursor: Option<(i32, i32)>,
        collapsed_local_ui_rect_override: Option<RoundedRect>,
    ) -> StepOutput {
        if !self.prefs.enabled || self.suspended {
            return StepOutput {
                move_to: None,
                resize_to: None,
                collapsed_visual: self.is_collapsed_visual(),
                dock_edge: self.dock_edge(),
                animating: false,
                keep_timer: false,
            };
        }

        let Some(dock) = &mut self.dock else {
            return StepOutput {
                move_to: None,
                resize_to: None,
                collapsed_visual: false,
                dock_edge: None,
                animating: false,
                keep_timer: false,
            };
        };

        if dock.phase == AutoHidePhase::Collapsed
            && let Some(r) = collapsed_local_ui_rect_override.filter(|r| r.is_valid())
        {
            dock.collapsed_local_ui_rect = Some(r);
        }

        let keep_margin = (KEEP_MARGIN_LOGICAL * dock.scale).round() as i32;
        let peek_holding = self.prefs.peek_on_alert && dock.peeking_alerts.any();
        let hover_expands = self.prefs.style == AutoHideStyle::ThinEdge;

        let hold_expanded = self.dragging
            || (self.menu_open && (dock.phase != AutoHidePhase::Collapsed || hover_expands))
            || peek_holding;
        let local_ui_rect = dock.collapsed_local_ui_rect.unwrap_or_else(|| {
            collapsed_local_ui_rect(
                dock.edge,
                dock.size,
                dock.collapsed_size,
                self.prefs,
                dock.scale,
                self.top_cap_height_logical,
            )
        });
        let screen_ui_rect =
            local_ui_rect.offset(dock.collapsed_pos.0 as f32, dock.collapsed_pos.1 as f32);
        let in_collapsed_ui = cursor.is_some_and(|c| point_in_rounded_rect(c, screen_ui_rect));
        let in_keep = cursor.is_some_and(|c| {
            cursor_in_expanded_keep_zone(c, dock.expanded_pos, dock.size, keep_margin)
        });
        // C36: 细触发边在展开/滑入态沿用「可见 UI ∪ 展开保持区」防振荡；半露数值不悬停展开，仅以展开窗保持区为准
        let in_hold_zone = if hover_expands {
            in_collapsed_ui || in_keep
        } else {
            in_keep
        };

        let mut move_to = None;
        let mut resize_to = None;

        match dock.phase {
            AutoHidePhase::Collapsed => {
                // C36: 细触发边悬停可见细边立即滑出展开；半露精简数值保持收起以支持直接点击，仅在异常探头或拖拽时展开
                if hold_expanded || (hover_expands && in_collapsed_ui) {
                    dock.phase = AutoHidePhase::SlidingOut;
                    dock.anim_start = now;
                    // C36: 从收起条当前坐标平滑滑出，先原地恢复窗口尺寸，不横向跳回 slide_in_target
                    dock.current_pos = dock.collapsed_pos;
                    dock.anim_from = dock.collapsed_pos;
                    dock.anim_to = dock.expanded_pos;
                    dock.leave_since = None;
                    resize_to = (dock.collapsed_size != dock.size).then_some(dock.size);
                }
            }
            AutoHidePhase::Expanded => {
                if hold_expanded || in_hold_zone {
                    dock.leave_since = None;
                } else {
                    let since = *dock.leave_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= COLLAPSE_DELAY {
                        dock.phase = AutoHidePhase::SlidingIn;
                        dock.anim_start = now;
                        dock.anim_from = dock.current_pos;
                        dock.anim_to = dock.slide_in_target;
                        dock.leave_since = None;
                    }
                }
            }
            AutoHidePhase::SlidingIn => {
                if hold_expanded || in_hold_zone {
                    dock.phase = AutoHidePhase::SlidingOut;
                    dock.anim_start = now;
                    dock.anim_from = dock.current_pos;
                    dock.anim_to = dock.expanded_pos;
                    dock.leave_since = None;
                } else {
                    let target = dock.anim_to;
                    move_to = advance_slide(dock, now, target, AutoHidePhase::Collapsed);
                    if dock.phase == AutoHidePhase::Collapsed {
                        dock.current_pos = dock.collapsed_pos;
                        move_to = Some(dock.collapsed_pos);
                        if dock.collapsed_size != dock.size {
                            resize_to = Some(dock.collapsed_size);
                        }
                    }
                }
            }
            AutoHidePhase::SlidingOut => {
                let target = dock.anim_to;
                move_to = advance_slide(dock, now, target, AutoHidePhase::Expanded);
            }
        }

        let collapsed_visual = dock.phase == AutoHidePhase::Collapsed;
        let dock_edge = Some(dock.edge);
        let animating = matches!(
            dock.phase,
            AutoHidePhase::SlidingIn | AutoHidePhase::SlidingOut
        );
        StepOutput {
            move_to,
            resize_to,
            collapsed_visual,
            dock_edge,
            animating,
            keep_timer: self.is_active_timer_needed(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dual_monitors_horizontal() -> Vec<MonitorRect> {
        vec![
            MonitorRect {
                id: 0,
                monitor: (0, 0, 1920, 1080),
                work: (0, 0, 1920, 1040),
            },
            MonitorRect {
                id: 1,
                monitor: (1920, 0, 3840, 1080),
                work: (1920, 0, 3840, 1040),
            },
        ]
    }

    fn ctx<'a>(
        monitors: &'a [MonitorRect],
        threshold: i32,
        now: Instant,
        initial_alerts: AlertFlags,
    ) -> DockContext<'a> {
        DockContext {
            scale: 1.0,
            monitors,
            threshold,
            now,
            initial_alerts,
        }
    }

    // C35: 双屏水平拼接时，中间接缝边不得触发贴边隐藏，外侧左/右边与顶边正常吸附
    #[test]
    fn c35_dual_monitor_seam_never_docks_while_outer_edges_do() {
        let mons = dual_monitors_horizontal();
        assert_eq!(detect_outer_dock_edge((1720, 300, 200, 48), &mons, 14), None);
        assert_eq!(detect_outer_dock_edge((1920, 300, 200, 48), &mons, 14), None);

        let (edge, _) = detect_outer_dock_edge((4, 300, 200, 48), &mons, 14).expect("left outer");
        assert_eq!(edge, DockEdge::Left);

        let (edge, _) =
            detect_outer_dock_edge((3638, 300, 200, 48), &mons, 14).expect("right outer");
        assert_eq!(edge, DockEdge::Right);

        let (edge, _) = detect_outer_dock_edge((600, 2, 200, 48), &mons, 14).expect("top mon1");
        assert_eq!(edge, DockEdge::Top);
        let (edge, _) = detect_outer_dock_edge((2400, 3, 200, 48), &mons, 14).expect("top mon2");
        assert_eq!(edge, DockEdge::Top);

        assert_eq!(detect_outer_dock_edge((600, 992, 200, 48), &mons, 14), None);
    }

    // C35: 上下双屏拼接时，下屏顶边与上屏接缝处同样不得误触发顶边隐藏
    #[test]
    fn c35_vertical_dual_monitor_top_seam_ignored() {
        let mons = vec![
            MonitorRect {
                id: 1,
                monitor: (0, -1080, 1920, 0),
                work: (0, -1080, 1920, 0),
            },
            MonitorRect {
                id: 0,
                monitor: (0, 0, 1920, 1080),
                work: (0, 0, 1920, 1040),
            },
        ];
        assert_eq!(detect_outer_dock_edge((500, 0, 200, 48), &mons, 14), None);
        let (edge, _) = detect_outer_dock_edge((500, -1078, 200, 48), &mons, 14).expect("upper top");
        assert_eq!(edge, DockEdge::Top);
    }

    // C36: 鼠标移开防抖后收起、移入边缘立刻滑出、菜单打开不收起、异常自动探头后恢复自动缩回、待机零唤醒
    #[test]
    fn c36_autohide_lifecycle_peek_and_standby() {
        let mons = dual_monitors_horizontal();
        let mut engine = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            ..Default::default()
        });
        let t0 = Instant::now();

        let out = engine.evaluate_dock_from_rect(
            (500, 3, 184, 45),
            &ctx(&mons, 14, t0, AlertFlags::EMPTY),
        );
        assert_eq!(out.dock_edge, Some(DockEdge::Top));
        assert_eq!(out.move_to, Some((500, 0)));
        assert!(!out.collapsed_visual);
        assert!(out.keep_timer);

        let out = engine.step(t0 + Duration::from_millis(100), Some((900, 500)));
        assert!(!out.animating);
        assert!(!out.collapsed_visual);

        let out = engine.step(t0 + Duration::from_millis(600), Some((900, 500)));
        assert!(out.animating);
        let out = engine.step(t0 + Duration::from_millis(800), Some((900, 500)));
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, -39)));

        // C36: 高 CPU 告警触发滑出并持续保持至恢复，恢复后自动缩回
        let peek = engine.on_alert_status(
            t0 + Duration::from_millis(900),
            AlertFlags::HIGH_CPU,
            false,
        );
        assert!(peek.is_some());
        let out = engine.step(t0 + Duration::from_millis(1100), Some((900, 500)));
        assert!(!out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, 0)));

        let out = engine.step(t0 + Duration::from_secs(10), Some((900, 500)));
        assert!(!out.collapsed_visual);

        let _ = engine.on_alert_status(t0 + Duration::from_secs(11), AlertFlags::EMPTY, false);
        let _ = engine.step(t0 + Duration::from_secs(11), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_secs(12), Some((900, 500)));
        let out = engine.step(t0 + Duration::from_secs(13), Some((900, 500)));
        assert!(out.collapsed_visual);

        let out = engine.step(t0 + Duration::from_secs(14), Some((540, 2)));
        assert!(out.animating);
        let out = engine.step(t0 + Duration::from_secs(14) + Duration::from_millis(200), Some((540, 2)));
        assert!(!out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, 0)));

        engine.set_menu_open(true, t0 + Duration::from_secs(15));
        let out = engine.step(t0 + Duration::from_secs(17), Some((900, 500)));
        assert!(!out.collapsed_visual);
        assert!(!out.animating);
        engine.set_menu_open(false, t0 + Duration::from_secs(18));

        let _ = engine.set_prefs(
            AutoHidePrefs {
                enabled: true,
                style: AutoHideStyle::PeekMetrics,
                ..Default::default()
            },
            None,
            &ctx(&mons, 14, t0 + Duration::from_secs(18), AlertFlags::EMPTY),
        );
        let _ = engine.step(t0 + Duration::from_secs(19), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_secs(20), Some((900, 500)));
        let out = engine.step(t0 + Duration::from_secs(21), Some((900, 500)));
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, -27)));

        // C36: 顶边三组全选（细长条保持 18px 高度并横向延展至 304px 上限；切到紧凑块变为 28px 高、恢复 184px 宽）
        let out = engine.set_prefs(
            AutoHidePrefs {
                enabled: true,
                style: AutoHideStyle::PeekMetrics,
                peek_layout: AutoHidePeekLayout::SlimStrip,
                peek_show_net: true,
                peek_show_traffic: true,
                ..Default::default()
            },
            None,
            &ctx(&mons, 14, t0 + Duration::from_secs(21), AlertFlags::EMPTY),
        );
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((440, -27)));
        assert_eq!(out.resize_to, Some((304, 45)));

        let out = engine.set_prefs(
            AutoHidePrefs {
                enabled: true,
                style: AutoHideStyle::PeekMetrics,
                peek_layout: AutoHidePeekLayout::CompactBlock,
                peek_show_net: true,
                peek_show_traffic: true,
                ..Default::default()
            },
            None,
            &ctx(&mons, 14, t0 + Duration::from_secs(21), AlertFlags::EMPTY),
        );
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, -17)));
        assert_eq!(out.resize_to, Some((184, 45)));

        // C31 + C36: 现代待机挂起时必须停止定时器
        engine.set_suspended(true);
        let out = engine.step(t0 + Duration::from_secs(22), Some((540, 2)));
        assert!(!out.keep_timer);
        assert!(!engine.is_active_timer_needed());

        engine.set_suspended(false);
        let out = engine.set_prefs(
            AutoHidePrefs {
                enabled: false,
                style: AutoHideStyle::PeekMetrics,
                ..Default::default()
            },
            None,
            &ctx(&mons, 14, t0 + Duration::from_secs(23), AlertFlags::EMPTY),
        );
        assert_eq!(out.move_to, Some((500, 0)));
        assert!(!out.collapsed_visual);
        assert!(!out.keep_timer);
        assert!(!engine.is_docked());
    }

    // C35: 拖拽超过屏幕最外侧边缘仍须吸附，跨过双屏中间接缝不得误吸附；拔掉外接屏时自动拉回剩余屏
    #[test]
    fn c35_overshoot_docks_seam_ignored_and_unplug_reconciles() {
        let mons = dual_monitors_horizontal();
        let (edge, _) =
            detect_outer_dock_edge((3760, 400, 200, 48), &mons, 16).expect("right overshoot");
        assert_eq!(edge, DockEdge::Right);

        let (edge, _) =
            detect_outer_dock_edge((-90, 400, 200, 48), &mons, 16).expect("left overshoot");
        assert_eq!(edge, DockEdge::Left);

        let (edge, _) =
            detect_outer_dock_edge((600, -30, 200, 48), &mons, 16).expect("top overshoot");
        assert_eq!(edge, DockEdge::Top);

        assert_eq!(detect_outer_dock_edge((1820, 400, 200, 48), &mons, 16), None);
        assert_eq!(detect_outer_dock_edge((1910, 400, 200, 48), &mons, 16), None);

        let mut engine = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            ..Default::default()
        });
        let t0 = Instant::now();
        let _ = engine.evaluate_dock_from_rect(
            (3740, 400, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::EMPTY),
        );
        assert!(engine.is_docked());

        let single = vec![mons[0]];
        let rec = engine.reconcile_monitors(&single).expect("reconcile on unplug");
        assert!(engine.is_docked());
        assert_eq!(rec.dock_edge, Some(DockEdge::Right));
        assert!(rec.keep_timer);
        assert_eq!(rec.move_to, Some((1720, 400)));
    }

    #[test]
    fn c35_closed_secondary_relocates_dock_proportionally_to_primary() {
        let primary = MonitorRect {
            id: 0,
            monitor: (0, 0, 1920, 1080),
            work: (0, 0, 1920, 1040),
        };
        let left_secondary = MonitorRect {
            id: 1,
            monitor: (-1920, 0, 0, 1080),
            work: (-1920, 0, 0, 1040),
        };
        let mons = [primary, left_secondary];
        let t0 = Instant::now();
        let mut engine = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            ..Default::default()
        });
        let old_x = left_secondary.work.0 + (1920 - 200) / 2;
        let eval = engine.evaluate_dock_from_rect(
            (old_x, 2, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::EMPTY),
        );
        assert!(
            engine.is_docked(),
            "eval={:?}, detect={:?}",
            eval,
            detect_outer_dock_edge((old_x, 2, 200, 48), &mons, 16)
        );
        assert_eq!(engine.dock.as_ref().unwrap().expanded_pos, (old_x, 0));
        let _ = engine.step(t0 + Duration::from_millis(100), Some((500, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((500, 500)));
        assert!(engine.step(t0 + Duration::from_millis(800), Some((500, 500))).collapsed_visual);

        let rec = engine.reconcile_monitors(&[primary]).expect("reconcile on monitor off");
        assert!(engine.is_docked());
        assert_eq!(rec.dock_edge, Some(DockEdge::Top));
        assert!(rec.collapsed_visual);
        assert_eq!(engine.dock.as_ref().unwrap().expanded_pos, (860, 0));
        assert_eq!(engine.dock.as_ref().unwrap().collapsed_pos, (860, -42));
        assert_eq!(rec.move_to, Some((860, -42)));

        let wide_secondary = MonitorRect {
            id: 1,
            monitor: (1920, 0, 4480, 1440),
            work: (1920, 0, 4480, 1400),
        };
        let mut right_engine = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            ..Default::default()
        });
        let old_right_x = 1920 + (2560 - 200) / 2;
        let _ = right_engine.evaluate_dock_from_rect(
            (old_right_x, 2, 200, 48),
            &ctx(&[primary, wide_secondary], 16, t0, AlertFlags::EMPTY),
        );
        let rec = right_engine
            .reconcile_monitors(&[primary])
            .expect("reconcile on wide monitor off");
        assert!(right_engine.is_docked());
        assert_eq!(rec.dock_edge, Some(DockEdge::Top));
        assert_eq!(rec.move_to, Some((860, 0)));
    }

    #[test]
    fn c35_reopened_secondary_returns_dock_to_home_monitor() {
        let mons = dual_monitors_horizontal();
        let primary = mons[0];
        let secondary = mons[1];
        let prefs = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            ..Default::default()
        };
        let t0 = Instant::now();
        let old_x = secondary.work.0 + (1920 - 200) / 2;
        let mut engine = AutoHideEngine::new(prefs);
        let _ = engine.evaluate_dock_from_rect(
            (old_x, 2, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::EMPTY),
        );
        let _ = engine.step(t0 + Duration::from_millis(100), Some((500, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((500, 500)));
        assert_eq!(
            engine.step(t0 + Duration::from_millis(800), Some((500, 500))).move_to,
            Some((old_x, -42))
        );

        let away = engine.reconcile_monitors(&[primary]).expect("migrate to primary");
        assert_eq!(away.move_to, Some((860, -42)));
        assert!(away.collapsed_visual);

        let reopened = [secondary, primary];
        let back = engine
            .reconcile_monitors(&reopened)
            .expect("return to reopened secondary");
        assert_eq!(back.dock_edge, Some(DockEdge::Top));
        assert!(back.collapsed_visual);
        assert_eq!(back.move_to, Some((old_x, -42)));
        assert_eq!(back.dock_edge, Some(DockEdge::Top));
        assert_eq!(engine.dock.as_ref().unwrap().expanded_pos, (old_x, 0));
        assert_eq!(engine.dock.as_ref().unwrap().work, secondary.work);
        assert!(engine.reconcile_monitors(&reopened).is_none());

        let wider_secondary = MonitorRect {
            id: secondary.id,
            monitor: (1920, 0, 4480, 1440),
            work: (1920, 0, 4480, 1400),
        };
        let resized = engine
            .reconcile_monitors(&[wider_secondary, primary])
            .expect("return to resized secondary");
        assert!(resized.collapsed_visual);
        assert_eq!(resized.move_to, Some((3100, -42)));

        let mut moved = AutoHideEngine::new(prefs);
        let _ = moved.evaluate_dock_from_rect(
            (old_x, 2, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::EMPTY),
        );
        let _ = moved.reconcile_monitors(&[primary]);
        let _ = moved.evaluate_dock_from_rect(
            (2, 300, 200, 48),
            &ctx(&[primary], 16, t0 + Duration::from_secs(1), AlertFlags::EMPTY),
        );
        assert_eq!(moved.dock_edge(), Some(DockEdge::Left));
        assert!(moved.reconcile_monitors(&reopened).is_none());
        assert_eq!(moved.dock_edge(), Some(DockEdge::Left));
        assert_eq!(moved.dock.as_ref().unwrap().work, primary.work);
    }

    // C36: 停靠时已有告警不阻挡首次收起；旧告警存在期间新出现的不同告警来源不被掩盖，正常探头
    #[test]
    fn c36_preexisting_alert_no_masking_and_independent_sources_peek() {
        let mons = dual_monitors_horizontal();
        let mut engine = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            ..Default::default()
        });
        let t0 = Instant::now();

        let out = engine.evaluate_dock_from_rect(
            (3740, 400, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::HIGH_MEM),
        );
        assert_eq!(out.dock_edge, Some(DockEdge::Right));
        assert_eq!(out.move_to, Some((3640, 400)));

        assert!(engine
            .on_alert_status(t0 + Duration::from_millis(200), AlertFlags::HIGH_MEM, false)
            .is_none());

        let _ = engine.step(t0 + Duration::from_millis(100), Some((2500, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((2500, 500)));
        let out = engine.step(t0 + Duration::from_millis(800), Some((2500, 500)));
        assert!(out.collapsed_visual);

        let peek = engine.on_alert_status(
            t0 + Duration::from_secs(2),
            AlertFlags::HIGH_MEM.union(AlertFlags::SERVICE),
            false,
        );
        assert!(peek.is_some());
        let out = engine.step(t0 + Duration::from_secs(2) + Duration::from_millis(200), Some((2500, 500)));
        assert!(!out.collapsed_visual);
        assert_eq!(out.move_to, Some((3640, 400)));
    }

    // C36: 左右边与顶边半露数值在「细长条」与「紧凑块」两种形态下均精确适配，切换形态/勾选即时更新收起坐标与尺寸
    #[test]
    fn c36_side_peek_exposed_width_adapts_to_selected_items() {
        let mons = dual_monitors_horizontal();
        let t0 = Instant::now();
        let slim_base = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::PeekMetrics,
            peek_layout: AutoHidePeekLayout::SlimStrip,
            ..Default::default()
        };
        let compact_base = AutoHidePrefs {
            peek_layout: AutoHidePeekLayout::CompactBlock,
            ..slim_base
        };

        assert_eq!(exposed_logical_px(DockEdge::Right, slim_base), 32.0);
        assert_eq!(exposed_logical_px(DockEdge::Top, slim_base), 18.0);
        let slim_with_net = AutoHidePrefs { peek_show_net: true, ..slim_base };
        assert_eq!(exposed_logical_px(DockEdge::Right, slim_with_net), 36.0);
        assert_eq!(slim_side_logical_height(slim_with_net), 92.0);
        let slim_with_traffic = AutoHidePrefs { peek_show_traffic: true, ..slim_base };
        assert_eq!(exposed_logical_px(DockEdge::Right, slim_with_traffic), 36.0);
        assert_eq!(slim_side_logical_height(slim_with_traffic), 92.0);
        let slim_all = AutoHidePrefs { peek_show_net: true, peek_show_traffic: true, ..slim_base };
        assert_eq!(exposed_logical_px(DockEdge::Right, slim_all), 36.0);
        assert_eq!(exposed_logical_px(DockEdge::Top, slim_all), 18.0);
        assert_eq!(slim_side_logical_height(slim_all), 136.0);
        assert_eq!(slim_top_logical_width(slim_all), 304.0);

        let compact_with_net = AutoHidePrefs { peek_show_net: true, ..compact_base };
        assert_eq!(exposed_logical_px(DockEdge::Right, compact_with_net), 93.0);
        let compact_with_traffic = AutoHidePrefs { peek_show_traffic: true, ..compact_base };
        assert_eq!(exposed_logical_px(DockEdge::Right, compact_with_traffic), 85.0);
        let compact_all = AutoHidePrefs { peek_show_net: true, peek_show_traffic: true, ..compact_base };
        assert_eq!(exposed_logical_px(DockEdge::Right, compact_all), 142.0);
        assert_eq!(exposed_logical_px(DockEdge::Top, compact_all), 28.0);

        let mut engine = AutoHideEngine::new(slim_base);
        let _ = engine.evaluate_dock_from_rect(
            (3740, 400, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::EMPTY),
        );
        let _ = engine.step(t0 + Duration::from_millis(100), Some((2500, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((2500, 500)));
        let out = engine.step(t0 + Duration::from_millis(800), Some((2500, 500)));
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((3840 - 32, 400)));
        assert_eq!(out.resize_to, None);

        let out = engine.set_prefs(
            slim_all,
            None,
            &ctx(&mons, 16, t0 + Duration::from_secs(1), AlertFlags::EMPTY),
        );
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((3840 - 36, 356)));
        assert_eq!(out.resize_to, Some((200, 136)));

        let out = engine.step(t0 + Duration::from_secs(2), Some((3815, 488)));
        assert!(out.collapsed_visual);
        assert!(!out.animating);
        assert!(!out.keep_timer);

        assert!(engine.set_menu_open(true, t0 + Duration::from_secs(2)).is_none());
        assert!(engine.is_collapsed_visual());
        engine.set_menu_open(false, t0 + Duration::from_secs(2));

        let peek = engine
            .on_alert_status(t0 + Duration::from_secs(2), AlertFlags::HIGH_CPU, false)
            .expect("alert peek slides out");
        assert!(!peek.collapsed_visual);
        assert!(peek.animating);
        assert!(peek.keep_timer);
        assert_eq!(peek.resize_to, Some((200, 48)));

        let _ = engine.step(t0 + Duration::from_secs(3), Some((2500, 500)));
        let _ = engine.set_prefs(
            compact_all,
            None,
            &ctx(&mons, 16, t0 + Duration::from_secs(3), AlertFlags::HIGH_CPU),
        );
        let _ = engine.on_alert_status(t0 + Duration::from_secs(4), AlertFlags::EMPTY, false);
        let _ = engine.step(t0 + Duration::from_secs(4), Some((2500, 500)));
        let _ = engine.step(t0 + Duration::from_secs(5), Some((2500, 500)));
        let out = engine.step(t0 + Duration::from_secs(6), Some((2500, 500)));
        assert!(out.collapsed_visual);
        assert!(!out.keep_timer);
        assert_eq!(out.move_to, Some((3840 - 142, 400)));
        assert_eq!(out.resize_to, None);

        let drag_p = engine
            .begin_drag(Some((3820, 420)))
            .expect("drag from collapsed restores full window");
        assert!(!engine.is_collapsed_visual());
        assert_eq!(drag_p.pos, (3640, 396));
        assert_eq!(drag_p.size, None);
    }

    // C36: 顶边细长条横向拉长后，收起态尺寸回调不污染正常尺寸；半露条悬停不展开，异常探头仍平滑展开并保持
    #[test]
    fn c36_slim_top_strip_hover_does_not_oscillate_on_size_callbacks() {
        let mons = vec![MonitorRect {
            id: 0,
            monitor: (0, 0, 1920, 1080),
            work: (0, 0, 1920, 1040),
        }];
        let t0 = Instant::now();
        let prefs = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::PeekMetrics,
            peek_layout: AutoHidePeekLayout::SlimStrip,
            peek_show_cpu: true,
            peek_show_mem: true,
            peek_show_traffic: true,
            peek_show_net: true,
            ..Default::default()
        };
        let mut engine = AutoHideEngine::new(prefs);
        let _ = engine.evaluate_dock_from_rect(
            (100, -20, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::EMPTY),
        );
        let expanded_pos = engine.dock.as_ref().unwrap().expanded_pos;
        let normal_size = (200, 48);

        let _ = engine.step(t0 + Duration::from_millis(100), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((900, 500)));
        let col = engine.step(t0 + Duration::from_millis(800), Some((900, 500)));
        assert!(col.collapsed_visual);
        assert!(!col.keep_timer);
        let col_pos = col.move_to.unwrap();
        let col_size = col.resize_to.unwrap_or(normal_size);
        assert!(col_size.0 > normal_size.0);

        // C36: 正常布局尺寸即使恰好等于收起尺寸也必须更新。
        let same = engine.dock.clone();
        engine.on_size_changed(col_size.0, col_size.1, 1.0);
        assert_eq!(engine.dock.as_ref().unwrap().size, col_size);
        engine.dock = same;
        assert_eq!(engine.dock.as_ref().unwrap().expanded_pos, expanded_pos);

        let cursor_far = (col_pos.0 + 4, 2);
        assert!(cursor_far.0 < expanded_pos.0);
        let out1 = engine.step(t0 + Duration::from_millis(900), Some(cursor_far));
        assert!(out1.collapsed_visual);
        assert!(!out1.animating);
        assert!(!out1.keep_timer);

        let drag_p = engine
            .begin_drag(Some((col_pos.0 + 20, 10)))
            .expect("drag restores normal size");
        assert_eq!(drag_p.size, Some(normal_size));
        assert!(drag_p.pos.0 >= 0 && drag_p.pos.1 >= 0);

        let mut engine2 = AutoHideEngine::new(prefs);
        let _ = engine2.evaluate_dock_from_rect(
            (100, -20, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::EMPTY),
        );
        let _ = engine2.step(t0 + Duration::from_millis(100), Some((900, 500)));
        let _ = engine2.step(t0 + Duration::from_millis(600), Some((900, 500)));
        assert!(engine2.step(t0 + Duration::from_millis(800), Some((900, 500))).collapsed_visual);
        assert!(engine2
            .on_alert_status(t0 + Duration::from_millis(900), AlertFlags::HIGH_CPU, false)
            .is_some());
        let _ = engine2.step(t0 + Duration::from_millis(1100), Some((900, 500)));
        assert_eq!(engine2.dock.as_ref().unwrap().phase, AutoHidePhase::Expanded);
        let _ = engine2.on_alert_status(t0 + Duration::from_millis(1150), AlertFlags::EMPTY, false);

        let inside = (expanded_pos.0 + 80, expanded_pos.1 + 24);
        for step_ms in [1200, 1500, 2000, 2600] {
            let s = engine2.step(t0 + Duration::from_millis(step_ms), Some(inside));
            assert!(!s.collapsed_visual, "光标在展开窗口内不得误收起");
        }
    }

    // C35: 工作区变化但外侧边仍有效时保留吸附并更新几何；该边变成接缝时解除吸附
    #[test]
    fn c35_work_area_change_keeps_dock_but_new_seam_releases() {
        let mons = dual_monitors_horizontal();
        let t0 = Instant::now();
        let mut engine = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::PeekMetrics,
            peek_layout: AutoHidePeekLayout::SlimStrip,
            ..Default::default()
        });
        let _ = engine.evaluate_dock_from_rect(
            (3740, 400, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::EMPTY),
        );
        let _ = engine.step(t0 + Duration::from_millis(100), Some((500, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((500, 500)));
        assert!(engine.step(t0 + Duration::from_millis(800), Some((500, 500))).collapsed_visual);

        let resized = vec![
            mons[0],
            MonitorRect {
                id: 1,
                monitor: (1920, 0, 3800, 1040),
                work: (1920, 0, 3800, 1000),
            },
        ];
        let rec = engine.reconcile_monitors(&resized).expect("work area reconcile");
        assert!(engine.is_docked());
        assert_eq!(rec.dock_edge, Some(DockEdge::Right));
        assert!(rec.collapsed_visual);
        assert_eq!(engine.dock.as_ref().unwrap().work, (1920, 0, 3800, 1000));
        assert_eq!(rec.move_to, Some((3800 - 32, 384)));

        let triple = vec![
            resized[0],
            MonitorRect {
                id: 1,
                monitor: (1920, 0, 3800, 1040),
                work: (1920, 0, 3800, 1000),
            },
            MonitorRect {
                id: 2,
                monitor: (3800, 0, 5720, 1040),
                work: (3800, 0, 5720, 1000),
            },
        ];
        let rec2 = engine.reconcile_monitors(&triple).expect("seam release");
        assert!(!engine.is_docked());
        assert_eq!(rec2.dock_edge, None);
        assert!(!rec2.collapsed_visual);
        assert!(!rec2.keep_timer);
    }

    // C36: 半露精简数值悬停顶边细长条全段均保持收起不展开（0 次振荡、停表零唤醒）；细触发边悬停触发条稳定保持展开无振荡
    #[test]
    fn c36_slim_top_edge_cursor_stays_expanded_no_oscillation() {
        let mons = vec![MonitorRect {
            id: 0,
            monitor: (0, 0, 1920, 1080),
            work: (0, 0, 1920, 1040),
        }];
        let t0 = Instant::now();
        let prefs = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::PeekMetrics,
            peek_layout: AutoHidePeekLayout::SlimStrip,
            peek_show_cpu: true,
            peek_show_mem: true,
            peek_show_traffic: true,
            peek_show_net: true,
            ..Default::default()
        };
        let mut engine = AutoHideEngine::new(prefs);
        let _ = engine.evaluate_dock_from_rect((100, -20, 200, 48), &ctx(&mons, 16, t0, AlertFlags::EMPTY));
        {
            let d = engine.dock.as_ref().unwrap();
            assert_eq!(d.expanded_pos, (100, 0));
            assert_eq!(d.size, (200, 48));
            assert_eq!(d.collapsed_pos, (48, -30));
            assert_eq!(d.collapsed_size, (304, 48));
        }

        let _ = engine.step(t0 + Duration::from_millis(100), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((900, 500)));
        let col = engine.step(t0 + Duration::from_millis(800), Some((900, 500)));
        assert!(col.collapsed_visual);
        assert!(!col.keep_timer);

        // C36: 半露精简数值下光标悬停在细长条任意位置（左端/中段/右端）2 秒均保持收起，直接支持点击
        for cursor in [(54, 2), (200, 9), (340, 12)] {
            for ms in (1000..=3000).step_by(200) {
                let out = engine.step(t0 + Duration::from_millis(ms), Some(cursor));
                assert!(out.collapsed_visual);
                assert!(!out.animating);
                assert!(!out.keep_timer);
            }
        }

        let mut thin = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            ..Default::default()
        });
        let _ = thin.evaluate_dock_from_rect((100, -20, 200, 48), &ctx(&mons, 16, t0, AlertFlags::EMPTY));
        let _ = thin.step(t0 + Duration::from_millis(100), Some((900, 500)));
        let _ = thin.step(t0 + Duration::from_millis(600), Some((900, 500)));
        let thin_col = thin.step(t0 + Duration::from_millis(800), Some((900, 500)));
        assert!(thin_col.collapsed_visual);
        assert!(thin_col.keep_timer);

        let cursor = (200, 2);
        let mut prev_phase = thin.dock.as_ref().unwrap().phase;
        let mut transitions = 0u32;
        let mut entered_expanded_at = None;
        let mut transitions_after_expanded = 0u32;
        for ms in (1000..=4000).step_by(16) {
            thin.step(t0 + Duration::from_millis(ms), Some(cursor));
            let phase = thin.dock.as_ref().unwrap().phase;
            if phase != prev_phase {
                transitions += 1;
                if entered_expanded_at.is_some() {
                    transitions_after_expanded += 1;
                }
                prev_phase = phase;
            }
            if phase == AutoHidePhase::Expanded && entered_expanded_at.is_none() {
                entered_expanded_at = Some(ms);
            }
        }
        assert!(entered_expanded_at.is_some(), "细触发边悬停必须首次展开");
        assert_eq!(prev_phase, AutoHidePhase::Expanded, "2 秒后仍保持展开");
        assert_eq!(transitions_after_expanded, 0, "进入 Expanded 后不得再收起/展开振荡");
        assert_eq!(transitions, 2, "全过程仅 Collapsed->SlidingOut->Expanded 两次转换，实际 {}", transitions);

        let leave_t = 4100u64;
        thin.step(t0 + Duration::from_millis(leave_t), Some((900, 500)));
        thin.step(t0 + Duration::from_millis(leave_t + 200), Some((900, 500)));
        assert_eq!(thin.dock.as_ref().unwrap().phase, AutoHidePhase::Expanded);
        thin.step(
            t0 + Duration::from_millis(leave_t) + COLLAPSE_DELAY + Duration::from_millis(16),
            Some((900, 500)),
        );
        assert_eq!(thin.dock.as_ref().unwrap().phase, AutoHidePhase::SlidingIn);
        let col = thin.step(
            t0 + Duration::from_millis(leave_t) + COLLAPSE_DELAY + Duration::from_millis(300),
            Some((900, 500)),
        );
        assert!(col.collapsed_visual);
        assert_eq!(col.move_to, Some((100, -42)));
    }

    // C36: SlidingOut/SlidingIn 动画期间正常尺寸变化立即更新缓存、目标与最终收起几何；DPI 变化同步重算收起跨度
    #[test]
    fn c36_normal_size_change_during_animation_updates_geometry() {
        let mons = vec![MonitorRect {
            id: 0,
            monitor: (0, 0, 1920, 1080),
            work: (0, 0, 1920, 1040),
        }];
        let t0 = Instant::now();
        let prefs = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::PeekMetrics,
            peek_layout: AutoHidePeekLayout::SlimStrip,
            peek_show_cpu: true,
            peek_show_mem: true,
            peek_show_traffic: true,
            peek_show_net: true,
            ..Default::default()
        };
        let mut engine = AutoHideEngine::new(prefs);
        let _ = engine.evaluate_dock_from_rect((100, -20, 200, 48), &ctx(&mons, 16, t0, AlertFlags::EMPTY));
        let _ = engine.step(t0 + Duration::from_millis(100), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((900, 500)));
        assert!(engine.step(t0 + Duration::from_millis(800), Some((900, 500))).collapsed_visual);

        let out = engine
            .on_alert_status(t0 + Duration::from_millis(900), AlertFlags::HIGH_CPU, false)
            .expect("alert starts SlidingOut");
        assert!(out.animating);
        assert_eq!(engine.dock.as_ref().unwrap().phase, AutoHidePhase::SlidingOut);
        let _ = engine.step(t0 + Duration::from_millis(932), Some((150, 5)));
        assert_eq!(engine.dock.as_ref().unwrap().phase, AutoHidePhase::SlidingOut);
        assert!(engine.on_size_changed(200, 66, 1.0).is_none());
        {
            let d = engine.dock.as_ref().unwrap();
            assert_eq!(d.size, (200, 66));
            assert_eq!(d.slide_in_target, (100, -48));
            assert_eq!(d.collapsed_pos, (48, -48));
            assert_eq!(d.collapsed_size, (304, 66));
            assert_eq!(d.anim_to, d.expanded_pos);
        }
        engine.step(t0 + Duration::from_millis(1120), Some((150, 5)));
        {
            let d = engine.dock.as_ref().unwrap();
            assert_eq!(d.phase, AutoHidePhase::Expanded);
            assert_eq!(d.current_pos, d.expanded_pos);
        }

        let _ = engine.on_alert_status(t0 + Duration::from_millis(1150), AlertFlags::EMPTY, false);
        let _ = engine.step(t0 + Duration::from_millis(1200), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_millis(1700), Some((900, 500)));
        assert!(engine.step(t0 + Duration::from_millis(1900), Some((900, 500))).collapsed_visual);
        assert_eq!(engine.dock.as_ref().unwrap().size, (200, 66));
        assert_eq!(engine.dock.as_ref().unwrap().phase, AutoHidePhase::Collapsed);
        let d = engine.dock.as_ref().unwrap();
        assert_eq!(d.collapsed_pos.1, 0 - 66 + 18);

        let mut engine2 = AutoHideEngine::new(prefs);
        let _ = engine2.evaluate_dock_from_rect((100, -20, 200, 48), &ctx(&mons, 16, t0, AlertFlags::EMPTY));
        let _ = engine2.step(t0 + Duration::from_millis(100), Some((900, 500)));
        let _ = engine2.step(t0 + Duration::from_millis(600), Some((900, 500)));
        assert!(engine2.step(t0 + Duration::from_millis(800), Some((900, 500))).collapsed_visual);
        assert!(engine2
            .on_alert_status(t0 + Duration::from_millis(900), AlertFlags::HIGH_CPU, false)
            .is_some());
        assert_eq!(engine2.dock.as_ref().unwrap().phase, AutoHidePhase::SlidingOut);
        let _ = engine2.step(t0 + Duration::from_millis(1120), Some((150, 5)));
        assert_eq!(engine2.dock.as_ref().unwrap().phase, AutoHidePhase::Expanded);
        let _ = engine2.on_alert_status(t0 + Duration::from_millis(1900), AlertFlags::EMPTY, false);
        let _ = engine2.step(t0 + Duration::from_millis(2000), Some((900, 500)));
        let _ = engine2.step(t0 + Duration::from_millis(2460), Some((900, 500)));
        assert_eq!(engine2.dock.as_ref().unwrap().phase, AutoHidePhase::SlidingIn);
        assert!(engine2.on_size_changed(200, 70, 1.0).is_none());
        {
            let d = engine2.dock.as_ref().unwrap();
            assert_eq!(d.size, (200, 70));
            assert_eq!(d.slide_in_target, (100, -52));
            assert_eq!(d.anim_to, d.slide_in_target);
            assert_eq!(d.collapsed_size, (304, 70));
        }
        let fin = engine2.step(t0 + Duration::from_millis(2700), Some((900, 500)));
        assert!(fin.collapsed_visual);
        assert_eq!(fin.move_to, Some((48, -52)));
        assert_eq!(engine2.dock.as_ref().unwrap().current_pos, (48, -52));

        let p = engine2.on_size_changed(300, 105, 1.5).expect("collapsed resize placement");
        let d = engine2.dock.as_ref().unwrap();
        assert_eq!(d.scale, 1.5);
        assert_eq!(d.collapsed_size, (456, 105));
        assert_eq!(d.collapsed_pos, (22, -78));
        assert_eq!(p.pos, d.collapsed_pos);
        assert_eq!(p.size, Some((456, 105)));
    }

    // C35: 错位相邻屏只与延长后的细长条重叠时（正常窗跨度仍在外侧边），初始不吸附、拓扑变化后解除吸附并拉回可见区
    #[test]
    fn c35_offset_monitor_overlapping_only_slim_strip_topology() {
        let mon_a = MonitorRect {
            id: 0,
            monitor: (0, 200, 1920, 1280),
            work: (0, 200, 1920, 1240),
        };
        let mon_b = MonitorRect {
            id: 1,
            monitor: (1485, -880, 3405, 200),
            work: (1485, -880, 3405, 200),
        };
        let mons = vec![mon_a, mon_b];
        let det = detect_outer_dock_edge((1250, 195, 200, 48), &mons, 16);
        assert!(matches!(det, Some((DockEdge::Top, m)) if m == mon_a));

        let wide_slim = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::PeekMetrics,
            peek_layout: AutoHidePeekLayout::SlimStrip,
            peek_show_cpu: true,
            peek_show_mem: true,
            peek_show_traffic: true,
            peek_show_net: true,
            ..Default::default()
        };

        let t0 = Instant::now();
        let mut thin = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            ..Default::default()
        });
        let _ = thin.evaluate_dock_from_rect((1250, 195, 200, 48), &ctx(&[mon_a], 16, t0, AlertFlags::EMPTY));
        assert!(thin.is_docked());
        let thin_rec = thin.reconcile_monitors(&mons);
        assert!(thin_rec.is_none(), "thin_rec={:?} dock={:?}", thin_rec, thin.dock);
        assert!(thin.is_docked());

        let mut wide = AutoHideEngine::new(wide_slim);
        let _ = wide.evaluate_dock_from_rect((1250, 195, 200, 48), &ctx(&[mon_a], 16, t0, AlertFlags::EMPTY));
        assert!(wide.is_docked());
        let _ = wide.step(t0 + Duration::from_millis(100), Some((600, 600)));
        let _ = wide.step(t0 + Duration::from_millis(600), Some((600, 600)));
        assert!(wide.step(t0 + Duration::from_millis(800), Some((600, 600))).collapsed_visual);
        assert_eq!(wide.dock.as_ref().unwrap().collapsed_pos, (1198, 170));
        assert_eq!(wide.dock.as_ref().unwrap().collapsed_size, (304, 48));

        let rec = wide.reconcile_monitors(&mons).expect("strip cross-monitor topology release");
        assert!(!wide.is_docked());
        assert_eq!(rec.dock_edge, None);
        assert!(!rec.collapsed_visual);
        assert!(!rec.keep_timer);
        assert_eq!(rec.resize_to, Some((200, 48)));
        let (nx, ny) = rec.move_to.expect("pull back to visible pos");
        assert!(nx >= 0 && nx + 200 <= 1920 && ny >= 200, "拉回位置在工作区内: {:?}", (nx, ny));

        let mut fresh = AutoHideEngine::new(wide_slim);
        let out = fresh.evaluate_dock_from_rect((1250, 195, 200, 48), &ctx(&mons, 16, t0, AlertFlags::EMPTY));
        assert!(!fresh.is_docked());
        assert_eq!(out.dock_edge, None);
        assert!(!out.keep_timer);
    }

    // C36: 细触发边仅在光标真正碰到可见细边时弹出；半露精简数值无论悬停胶囊内外均不自动展开（停表零唤醒，直接支持点击）
    #[test]
    fn c36_collapsed_only_triggers_when_cursor_touches_visible_ui() {
        let mons = vec![MonitorRect {
            id: 0,
            monitor: (0, 0, 1920, 1080),
            work: (0, 0, 1920, 1040),
        }];
        let t0 = Instant::now();

        let slim_all = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::PeekMetrics,
            peek_layout: AutoHidePeekLayout::SlimStrip,
            peek_show_cpu: true,
            peek_show_mem: true,
            peek_show_traffic: true,
            peek_show_net: true,
            ..Default::default()
        };
        let mut engine = AutoHideEngine::new(slim_all);
        let _ = engine.evaluate_dock_from_rect((100, -20, 200, 48), &ctx(&mons, 16, t0, AlertFlags::EMPTY));
        let _ = engine.step(t0 + Duration::from_millis(100), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((900, 500)));
        assert!(engine.step(t0 + Duration::from_millis(800), Some((900, 500))).collapsed_visual);

        for (idx, pos) in [
            (200, 18),
            (200, 24),
            (200, 40),
            (49, 9),
            (350, 9),
            (200, 0),
            (200, 9),
            (100, 9),
        ]
        .into_iter()
        .enumerate()
        {
            let out = engine.step(t0 + Duration::from_millis(900 + idx as u64 * 16), Some(pos));
            assert!(out.collapsed_visual, "半露精简数值悬停 {:?} 不得自动展开", pos);
            assert!(!out.animating, "半露精简数值悬停 {:?} 不得启动展开动画", pos);
            assert!(!out.keep_timer, "半露精简数值收起态不得保持轮询定时器");
        }

        let slim_cm = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::PeekMetrics,
            peek_layout: AutoHidePeekLayout::SlimStrip,
            peek_show_cpu: true,
            peek_show_mem: true,
            peek_show_traffic: false,
            peek_show_net: false,
            ..Default::default()
        };
        let mut narrow = AutoHideEngine::new(slim_cm);
        let _ = narrow.evaluate_dock_from_rect((100, -10, 240, 48), &ctx(&mons, 16, t0, AlertFlags::EMPTY));
        let _ = narrow.step(t0 + Duration::from_millis(100), Some((900, 500)));
        let _ = narrow.step(t0 + Duration::from_millis(600), Some((900, 500)));
        assert!(narrow.step(t0 + Duration::from_millis(800), Some((900, 500))).collapsed_visual);
        assert!(narrow.step(t0 + Duration::from_millis(900), Some((120, 9))).collapsed_visual);
        assert!(narrow.step(t0 + Duration::from_millis(940), Some((200, 9))).collapsed_visual);

        let thin = AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            ..Default::default()
        };
        let mut thin_eng = AutoHideEngine::new(thin);
        let _ = thin_eng.evaluate_dock_from_rect((500, 0, 184, 45), &ctx(&mons, 16, t0, AlertFlags::EMPTY));
        let _ = thin_eng.step(t0 + Duration::from_millis(100), Some((900, 500)));
        let _ = thin_eng.step(t0 + Duration::from_millis(600), Some((900, 500)));
        let thin_col = thin_eng.step(t0 + Duration::from_millis(800), Some((900, 500)));
        assert!(thin_col.collapsed_visual);
        assert!(thin_col.keep_timer);
        assert!(thin_eng.step(t0 + Duration::from_millis(900), Some((540, 5))).collapsed_visual);
        assert!(thin_eng.step(t0 + Duration::from_millis(920), Some((540, 20))).collapsed_visual);
        assert!(thin_eng.step(t0 + Duration::from_millis(940), Some((505, 2))).collapsed_visual);
        let custom = RoundedRect { x: 20.0, y: 39.0, w: 40.0, h: 5.0, r: 2.0 };
        assert!(thin_eng.step_with_ui_rect(t0 + Duration::from_millis(960), Some((590, 41)), Some(custom)).collapsed_visual);
        assert!(thin_eng.step_with_ui_rect(t0 + Duration::from_millis(980), Some((540, 2)), Some(custom)).animating);
    }
}
