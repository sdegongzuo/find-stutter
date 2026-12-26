// C35, C36: 双屏防误触贴边自动隐藏状态机与平滑滑动动画（现代待机与纯净暂停期间零定时唤醒）

use std::time::{Duration, Instant};

use crate::skin::{AutoHidePrefs, AutoHideStyle};

pub const COLLAPSE_DELAY: Duration = Duration::from_millis(450);
pub const ANIM_DURATION: Duration = Duration::from_millis(130);
pub const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(80);
pub const ANIM_TICK_INTERVAL: Duration = Duration::from_millis(16);

const EDGE_SEAM_PROBE_PX: i32 = 4;
const KEEP_MARGIN_LOGICAL: f32 = 8.0;
const TRIGGER_MARGIN_LOGICAL: f32 = 3.0;

// C35: 显示器完整矩形与工作区物理矩形 (left, top, right, bottom)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorRect {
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

#[derive(Debug, Clone)]
pub struct DockSession {
    pub edge: DockEdge,
    pub work: (i32, i32, i32, i32),
    pub expanded_pos: (i32, i32),
    pub collapsed_pos: (i32, i32),
    pub size: (i32, i32),
    pub scale: f32,
    pub phase: AutoHidePhase,
    pub current_pos: (i32, i32),
    pub anim_start: Instant,
    pub anim_from: (i32, i32),
    pub anim_to: (i32, i32),
    pub leave_since: Option<Instant>,
    pub last_alerts: AlertFlags,
    pub peeking_alerts: AlertFlags,
}

// C31, C35, C36: 单步状态机输出（坐标更新、收起态视觉、吸附边及定时器开关）
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepOutput {
    pub move_to: Option<(i32, i32)>,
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

// C36: 不同收起样式在不同边缘露出的逻辑像素厚度（与 overlay.slint 视觉条宽度一致，左右半露 34px 以完整容纳 100%）
pub fn exposed_logical_px(edge: DockEdge, style: AutoHideStyle) -> f32 {
    match style {
        AutoHideStyle::ThinEdge => 6.0,
        AutoHideStyle::PeekMetrics => match edge {
            DockEdge::Top => 18.0,
            DockEdge::Left | DockEdge::Right => 34.0,
        },
    }
}

fn contains_point(rect: (i32, i32, i32, i32), x: i32, y: i32) -> bool {
    x >= rect.0 && x < rect.2 && y >= rect.1 && y < rect.3
}

fn spans_overlap(a0: i32, a1: i32, b0: i32, b1: i32) -> bool {
    a0 < b1 && a1 > b0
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
}

impl AutoHideEngine {
    pub fn new(prefs: AutoHidePrefs) -> Self {
        Self {
            prefs,
            dock: None,
            dragging: false,
            menu_open: false,
            suspended: false,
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

    pub fn is_active_timer_needed(&self) -> bool {
        self.prefs.enabled && self.dock.is_some() && !self.suspended
    }

    pub fn set_suspended(&mut self, suspended: bool) {
        self.suspended = suspended;
    }

    pub fn set_dragging(&mut self, dragging: bool) {
        self.dragging = dragging;
        if dragging && let Some(dock) = &mut self.dock {
            dock.phase = AutoHidePhase::Expanded;
            dock.leave_since = None;
        }
    }

    pub fn set_menu_open(&mut self, open: bool, now: Instant) -> Option<(i32, i32)> {
        self.menu_open = open;
        if open && let Some(dock) = &mut self.dock {
            dock.leave_since = None;
            if dock.phase != AutoHidePhase::Expanded {
                dock.phase = AutoHidePhase::Expanded;
                dock.current_pos = dock.expanded_pos;
                dock.anim_start = now;
                return Some(dock.expanded_pos);
            }
        }
        None
    }

    // C35, C36: 更新偏好（关闭时立即展开并解除吸附；切换样式时同步更新收起与滑动目标坐标）
    pub fn set_prefs(
        &mut self,
        prefs: AutoHidePrefs,
        current_win: Option<(i32, i32, i32, i32)>,
        ctx: &DockContext<'_>,
    ) -> StepOutput {
        self.prefs = prefs;
        if !prefs.enabled {
            let move_to = self.dock.take().map(|d| d.expanded_pos);
            return StepOutput {
                move_to,
                collapsed_visual: false,
                dock_edge: None,
                animating: false,
                keep_timer: false,
            };
        }

        if let Some(dock) = &mut self.dock {
            let exposed = (exposed_logical_px(dock.edge, prefs.style) * dock.scale).round() as i32;
            let (exp, col) = compute_dock_positions(
                dock.edge,
                (dock.expanded_pos.0, dock.expanded_pos.1, dock.size.0, dock.size.1),
                dock.work,
                exposed,
            );
            dock.expanded_pos = exp;
            dock.collapsed_pos = col;
            if dock.phase == AutoHidePhase::SlidingIn {
                dock.anim_to = col;
            } else if dock.phase == AutoHidePhase::SlidingOut {
                dock.anim_to = exp;
            }
            if dock.phase == AutoHidePhase::Collapsed {
                dock.current_pos = col;
                return StepOutput {
                    move_to: Some(col),
                    collapsed_visual: true,
                    dock_edge: Some(dock.edge),
                    animating: false,
                    keep_timer: !self.suspended,
                };
            }
            return StepOutput {
                move_to: None,
                collapsed_visual: false,
                dock_edge: Some(dock.edge),
                animating: matches!(
                    dock.phase,
                    AutoHidePhase::SlidingIn | AutoHidePhase::SlidingOut
                ),
                keep_timer: !self.suspended,
            };
        }

        if let Some(win) = current_win {
            return self.evaluate_dock_from_rect(win, ctx);
        }

        StepOutput {
            move_to: None,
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
                collapsed_visual: false,
                dock_edge: None,
                animating: false,
                keep_timer: false,
            };
        };

        let s = ctx.scale.max(0.5);
        let exposed = (exposed_logical_px(edge, self.prefs.style) * s).round() as i32;
        let (expanded_pos, collapsed_pos) = compute_dock_positions(edge, win, mon.work, exposed);
        let moved = if expanded_pos != (win.0, win.1) {
            Some(expanded_pos)
        } else {
            None
        };

        self.dock = Some(DockSession {
            edge,
            work: mon.work,
            expanded_pos,
            collapsed_pos,
            size: (win.2.max(1), win.3.max(1)),
            scale: s,
            phase: AutoHidePhase::Expanded,
            current_pos: expanded_pos,
            anim_start: ctx.now,
            anim_from: expanded_pos,
            anim_to: expanded_pos,
            leave_since: None,
            // C36: 停靠瞬间已存在的旧告警不阻挡首次收起，仅对停靠后新触发的来源自动探头
            last_alerts: ctx.initial_alerts,
            peeking_alerts: AlertFlags::EMPTY,
        });

        StepOutput {
            move_to: moved,
            collapsed_visual: false,
            dock_edge: Some(edge),
            animating: false,
            keep_timer: !self.suspended,
        }
    }

    // C35: 外接显示器热拔插或分辨率变更导致原工作区失效时，安全解除吸附并拉回剩余屏幕可见区
    pub fn reconcile_monitors(&mut self, monitors: &[MonitorRect]) -> Option<StepOutput> {
        let dock = self.dock.as_ref()?;
        if monitors.is_empty() || monitors.iter().any(|m| m.work == dock.work) {
            return None;
        }
        let old = self.dock.take()?;
        let win = (old.expanded_pos.0, old.expanded_pos.1, old.size.0, old.size.1);
        let target_idx = find_host_monitor(win, monitors)?;
        let (wl, wt, wr, wb) = monitors[target_idx].work;
        let nx = old.expanded_pos.0.clamp(wl, (wr - old.size.0).max(wl));
        let ny = old.expanded_pos.1.clamp(wt, (wb - old.size.1).max(wt));
        Some(StepOutput {
            move_to: Some((nx, ny)),
            collapsed_visual: false,
            dock_edge: None,
            animating: false,
            keep_timer: false,
        })
    }

    // C34 + C35: 布局模式或告警条引起尺寸变化时，同步更新已吸附会话的展开/收起目标坐标
    pub fn on_size_changed(&mut self, new_w: i32, new_h: i32, scale: f32) -> Option<(i32, i32)> {
        let dock = self.dock.as_mut()?;
        let s = scale.max(0.5);
        dock.scale = s;
        dock.size = (new_w.max(1), new_h.max(1));
        let exposed = (exposed_logical_px(dock.edge, self.prefs.style) * s).round() as i32;
        let (exp, col) = compute_dock_positions(
            dock.edge,
            (dock.expanded_pos.0, dock.expanded_pos.1, dock.size.0, dock.size.1),
            dock.work,
            exposed,
        );
        dock.expanded_pos = exp;
        dock.collapsed_pos = col;
        let target = match dock.phase {
            AutoHidePhase::Collapsed => col,
            AutoHidePhase::SlidingIn => {
                dock.anim_to = col;
                return None;
            }
            AutoHidePhase::SlidingOut => {
                dock.anim_to = exp;
                return None;
            }
            AutoHidePhase::Expanded => exp,
        };
        dock.current_pos = target;
        Some(target)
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
            if matches!(dock.phase, AutoHidePhase::Collapsed | AutoHidePhase::SlidingIn) {
                dock.phase = AutoHidePhase::SlidingOut;
                dock.anim_start = now;
                dock.anim_from = dock.current_pos;
                dock.anim_to = dock.expanded_pos;
            }
            return Some(StepOutput {
                move_to: None,
                collapsed_visual: false,
                dock_edge: Some(dock.edge),
                animating: dock.phase == AutoHidePhase::SlidingOut,
                keep_timer: true,
            });
        }
        None
    }

    // C36: 单步推进悬停检测与平滑滑动动画
    pub fn step(&mut self, now: Instant, cursor: Option<(i32, i32)>) -> StepOutput {
        if !self.prefs.enabled || self.suspended {
            return StepOutput {
                move_to: None,
                collapsed_visual: self.is_collapsed_visual(),
                dock_edge: self.dock_edge(),
                animating: false,
                keep_timer: false,
            };
        }

        let Some(dock) = &mut self.dock else {
            return StepOutput {
                move_to: None,
                collapsed_visual: false,
                dock_edge: None,
                animating: false,
                keep_timer: false,
            };
        };

        let exposed = (exposed_logical_px(dock.edge, self.prefs.style) * dock.scale).round() as i32;
        let keep_margin = (KEEP_MARGIN_LOGICAL * dock.scale).round() as i32;
        let trigger_margin = (TRIGGER_MARGIN_LOGICAL * dock.scale).round() as i32;
        let peek_holding = self.prefs.peek_on_alert && dock.peeking_alerts.any();

        let hold_expanded = self.dragging || self.menu_open || peek_holding;
        let in_trigger = cursor.is_some_and(|c| {
            cursor_hits_trigger(
                c,
                dock.edge,
                dock.expanded_pos,
                dock.size,
                dock.work,
                exposed,
                trigger_margin,
            )
        });
        let in_keep = cursor.is_some_and(|c| {
            cursor_in_expanded_keep_zone(c, dock.expanded_pos, dock.size, keep_margin)
        });

        let mut move_to = None;

        match dock.phase {
            AutoHidePhase::Collapsed => {
                if hold_expanded || in_trigger {
                    dock.phase = AutoHidePhase::SlidingOut;
                    dock.anim_start = now;
                    dock.anim_from = dock.current_pos;
                    dock.anim_to = dock.expanded_pos;
                    dock.leave_since = None;
                }
            }
            AutoHidePhase::Expanded => {
                if hold_expanded || in_keep {
                    dock.leave_since = None;
                } else {
                    let since = *dock.leave_since.get_or_insert(now);
                    if now.saturating_duration_since(since) >= COLLAPSE_DELAY {
                        dock.phase = AutoHidePhase::SlidingIn;
                        dock.anim_start = now;
                        dock.anim_from = dock.current_pos;
                        dock.anim_to = dock.collapsed_pos;
                        dock.leave_since = None;
                    }
                }
            }
            AutoHidePhase::SlidingIn => {
                if hold_expanded || in_keep || in_trigger {
                    dock.phase = AutoHidePhase::SlidingOut;
                    dock.anim_start = now;
                    dock.anim_from = dock.current_pos;
                    dock.anim_to = dock.expanded_pos;
                    dock.leave_since = None;
                } else {
                    let target = dock.anim_to;
                    move_to = advance_slide(dock, now, target, AutoHidePhase::Collapsed);
                }
            }
            AutoHidePhase::SlidingOut => {
                let target = dock.anim_to;
                move_to = advance_slide(dock, now, target, AutoHidePhase::Expanded);
            }
        }

        StepOutput {
            move_to,
            collapsed_visual: dock.phase == AutoHidePhase::Collapsed,
            dock_edge: Some(dock.edge),
            animating: matches!(
                dock.phase,
                AutoHidePhase::SlidingIn | AutoHidePhase::SlidingOut
            ),
            keep_timer: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dual_monitors_horizontal() -> Vec<MonitorRect> {
        vec![
            MonitorRect {
                monitor: (0, 0, 1920, 1080),
                work: (0, 0, 1920, 1040),
            },
            MonitorRect {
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
                monitor: (0, -1080, 1920, 0),
                work: (0, -1080, 1920, 0),
            },
            MonitorRect {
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
            peek_on_alert: true,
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

        // 持续高负载期间保持展开，不提前缩回
        let out = engine.step(t0 + Duration::from_secs(10), Some((900, 500)));
        assert!(!out.collapsed_visual);

        // 恢复正常后经过防抖自动缩回
        let _ = engine.on_alert_status(t0 + Duration::from_secs(11), AlertFlags::EMPTY, false);
        let _ = engine.step(t0 + Duration::from_secs(11), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_secs(12), Some((900, 500)));
        let out = engine.step(t0 + Duration::from_secs(13), Some((900, 500)));
        assert!(out.collapsed_visual);

        // 鼠标移至顶边触发区立刻展开
        let out = engine.step(t0 + Duration::from_secs(14), Some((540, 2)));
        assert!(out.animating);
        let out = engine.step(t0 + Duration::from_secs(14) + Duration::from_millis(200), Some((540, 2)));
        assert!(!out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, 0)));

        // 右键菜单打开期间鼠标离开也不缩回
        engine.set_menu_open(true, t0 + Duration::from_secs(15));
        let out = engine.step(t0 + Duration::from_secs(17), Some((900, 500)));
        assert!(!out.collapsed_visual);
        assert!(!out.animating);
        engine.set_menu_open(false, t0 + Duration::from_secs(18));

        // 切换到半露精简数值样式时更新收起偏移量
        let _ = engine.set_prefs(
            AutoHidePrefs {
                enabled: true,
                style: AutoHideStyle::PeekMetrics,
                peek_on_alert: true,
            },
            None,
            &ctx(&mons, 14, t0 + Duration::from_secs(18), AlertFlags::EMPTY),
        );
        let _ = engine.step(t0 + Duration::from_secs(19), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_secs(20), Some((900, 500)));
        let out = engine.step(t0 + Duration::from_secs(21), Some((900, 500)));
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, -27)));

        // C31 + C36: 现代待机挂起时必须停止定时器
        engine.set_suspended(true);
        let out = engine.step(t0 + Duration::from_secs(22), Some((540, 2)));
        assert!(!out.keep_timer);
        assert!(!engine.is_active_timer_needed());

        // 关闭自动隐藏立即展开到完整位置并停止定时器
        engine.set_suspended(false);
        let out = engine.set_prefs(
            AutoHidePrefs {
                enabled: false,
                style: AutoHideStyle::PeekMetrics,
                peek_on_alert: true,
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
            peek_on_alert: true,
        });
        let t0 = Instant::now();
        let _ = engine.evaluate_dock_from_rect(
            (3740, 400, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::EMPTY),
        );
        assert!(engine.is_docked());

        // 拔掉第二块屏，仅剩主屏 (0..1920) 时解除吸附并拉回主屏可见区域
        let single = vec![mons[0]];
        let rec = engine.reconcile_monitors(&single).expect("reconcile on unplug");
        assert!(!engine.is_docked());
        assert!(!rec.keep_timer);
        assert_eq!(rec.move_to, Some((1720, 400)));
    }

    // C36: 停靠时已有告警不阻挡首次收起；旧告警存在期间新出现的不同告警来源不被掩盖，正常探头
    #[test]
    fn c36_preexisting_alert_no_masking_and_independent_sources_peek() {
        let mons = dual_monitors_horizontal();
        let mut engine = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            peek_on_alert: true,
        });
        let t0 = Instant::now();

        let out = engine.evaluate_dock_from_rect(
            (3740, 400, 200, 48),
            &ctx(&mons, 16, t0, AlertFlags::HIGH_MEM),
        );
        assert_eq!(out.dock_edge, Some(DockEdge::Right));
        assert_eq!(out.move_to, Some((3640, 400)));

        // 持续上报同一个旧告警不阻挡收起
        assert!(engine
            .on_alert_status(t0 + Duration::from_millis(200), AlertFlags::HIGH_MEM, false)
            .is_none());

        let _ = engine.step(t0 + Duration::from_millis(100), Some((2500, 500)));
        let _ = engine.step(t0 + Duration::from_millis(600), Some((2500, 500)));
        let out = engine.step(t0 + Duration::from_millis(800), Some((2500, 500)));
        assert!(out.collapsed_visual);

        // 即使 HIGH_MEM 仍处于告警中，新出现 SERVICE 故障也不得被掩盖，必须立即探头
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
}
