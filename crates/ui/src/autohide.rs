// C35, C36: 双屏防误触贴边自动隐藏状态机与平滑滑动动画（现代待机与纯净暂停期间零定时唤醒）

use std::time::{Duration, Instant};

use crate::skin::{AutoHidePrefs, AutoHideStyle};

pub const COLLAPSE_DELAY: Duration = Duration::from_millis(450);
pub const ANIM_DURATION: Duration = Duration::from_millis(130);
pub const ALERT_PEEK_HOLD: Duration = Duration::from_secs(6);
pub const IDLE_POLL_INTERVAL: Duration = Duration::from_millis(80);
pub const ANIM_TICK_INTERVAL: Duration = Duration::from_millis(16);

const EDGE_SEAM_PROBE_PX: i32 = 4;
const KEEP_MARGIN_LOGICAL: f32 = 8.0;
const TRIGGER_MARGIN_LOGICAL: f32 = 3.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorRect {
    /// 显示器完整物理矩形 `(left, top, right, bottom)`
    pub monitor: (i32, i32, i32, i32),
    /// 显示器可见工作区物理矩形 `(left, top, right, bottom)`（排除任务栏）
    pub work: (i32, i32, i32, i32),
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
    pub alert_peek_until: Option<Instant>,
    pub alert_was_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepOutput {
    /// 若窗口坐标变化，返回新的物理坐标 `(x, y)`
    pub move_to: Option<(i32, i32)>,
    /// 当前是否显示贴边收起态专属触发条/半露数值条
    pub collapsed_visual: bool,
    /// 当前吸附边缘编号（0=无, 1=顶, 2=左, 3=右）
    pub dock_edge_code: i32,
    /// 是否正在平滑滑动（需要 16ms 帧率定时器）
    pub animating: bool,
    /// 是否需要保持空闲悬停检测定时器（未吸附/已禁用/待机挂起时必须为 false，C31/C36）
    pub keep_timer: bool,
}

// C36: 不同收起样式在不同边缘露出的逻辑像素厚度（与 overlay.slint 视觉条一致）
pub fn exposed_logical_px(edge: DockEdge, style: AutoHideStyle) -> f32 {
    match style {
        AutoHideStyle::ThinEdge => 6.0,
        AutoHideStyle::PeekMetrics => match edge {
            DockEdge::Top => 18.0,
            DockEdge::Left | DockEdge::Right => 28.0,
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

    pub fn dock_edge_code(&self) -> i32 {
        self.dock.as_ref().map_or(0, |d| d.edge.as_slint_code())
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

    // C35, C36: 更新偏好（关闭时立即展开并解除吸附；切换样式时立即更新收起坐标）
    #[expect(clippy::too_many_arguments)]
    pub fn set_prefs(
        &mut self,
        prefs: AutoHidePrefs,
        current_win: Option<(i32, i32, i32, i32)>,
        scale: f32,
        monitors: &[MonitorRect],
        threshold: i32,
        now: Instant,
        initial_alert_active: bool,
    ) -> StepOutput {
        self.prefs = prefs;
        if !prefs.enabled {
            let move_to = self.dock.take().map(|d| d.expanded_pos);
            return StepOutput {
                move_to,
                collapsed_visual: false,
                dock_edge_code: 0,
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
            if dock.phase == AutoHidePhase::Collapsed {
                dock.current_pos = col;
                return StepOutput {
                    move_to: Some(col),
                    collapsed_visual: true,
                    dock_edge_code: dock.edge.as_slint_code(),
                    animating: false,
                    keep_timer: !self.suspended,
                };
            }
            return StepOutput {
                move_to: None,
                collapsed_visual: false,
                dock_edge_code: dock.edge.as_slint_code(),
                animating: matches!(
                    dock.phase,
                    AutoHidePhase::SlidingIn | AutoHidePhase::SlidingOut
                ),
                keep_timer: !self.suspended,
            };
        }

        if let Some(win) = current_win {
            return self.evaluate_dock_from_rect(
                win,
                scale,
                monitors,
                threshold,
                now,
                initial_alert_active,
            );
        }

        StepOutput {
            move_to: None,
            collapsed_visual: false,
            dock_edge_code: 0,
            animating: false,
            keep_timer: false,
        }
    }

    // C35: 拖拽结束或初始检测窗口是否停靠在外侧边；拖离外侧边则解除吸附
    pub fn evaluate_dock_from_rect(
        &mut self,
        win: (i32, i32, i32, i32),
        scale: f32,
        monitors: &[MonitorRect],
        threshold: i32,
        now: Instant,
        initial_alert_active: bool,
    ) -> StepOutput {
        self.dragging = false;
        if !self.prefs.enabled {
            self.dock = None;
            return StepOutput {
                move_to: None,
                collapsed_visual: false,
                dock_edge_code: 0,
                animating: false,
                keep_timer: false,
            };
        }

        let Some((edge, mon)) = detect_outer_dock_edge(win, monitors, threshold) else {
            self.dock = None;
            return StepOutput {
                move_to: None,
                collapsed_visual: false,
                dock_edge_code: 0,
                animating: false,
                keep_timer: false,
            };
        };

        let s = scale.max(0.5);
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
            anim_start: now,
            anim_from: expanded_pos,
            anim_to: expanded_pos,
            leave_since: None,
            alert_peek_until: None,
            // C36: 停靠瞬间已存在的旧告警不阻挡首次收起，只有停靠后新触发的告警或新卡顿才主动探头
            alert_was_active: initial_alert_active,
        });

        StepOutput {
            move_to: moved,
            collapsed_visual: false,
            dock_edge_code: edge.as_slint_code(),
            animating: false,
            keep_timer: !self.suspended,
        }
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

    // C36: 收到卡顿/高负载/服务异常状态更新；开启异常探头时在新异常触发时主动滑出展示
    pub fn on_alert_status(
        &mut self,
        now: Instant,
        alert_active: bool,
        force_refresh_peek: bool,
    ) -> Option<StepOutput> {
        let dock = self.dock.as_mut()?;
        if !self.prefs.enabled || !self.prefs.peek_on_alert || self.suspended {
            dock.alert_was_active = alert_active;
            return None;
        }
        let rising = alert_active && (!dock.alert_was_active || force_refresh_peek);
        dock.alert_was_active = alert_active;
        if rising {
            dock.alert_peek_until = Some(now + ALERT_PEEK_HOLD);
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
                dock_edge_code: dock.edge.as_slint_code(),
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
                dock_edge_code: self.dock_edge_code(),
                animating: false,
                keep_timer: false,
            };
        }

        let Some(dock) = &mut self.dock else {
            return StepOutput {
                move_to: None,
                collapsed_visual: false,
                dock_edge_code: 0,
                animating: false,
                keep_timer: false,
            };
        };

        let exposed = (exposed_logical_px(dock.edge, self.prefs.style) * dock.scale).round() as i32;
        let keep_margin = (KEEP_MARGIN_LOGICAL * dock.scale).round() as i32;
        let trigger_margin = (TRIGGER_MARGIN_LOGICAL * dock.scale).round() as i32;
        let peek_holding = self.prefs.peek_on_alert
            && dock.alert_peek_until.is_some_and(|until| now < until);
        if dock.alert_peek_until.is_some_and(|until| now >= until) {
            dock.alert_peek_until = None;
        }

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
                    let elapsed = now.saturating_duration_since(dock.anim_start);
                    let t = elapsed.as_secs_f32() / ANIM_DURATION.as_secs_f32();
                    if t >= 1.0 {
                        dock.phase = AutoHidePhase::Collapsed;
                        if dock.current_pos != dock.collapsed_pos {
                            dock.current_pos = dock.collapsed_pos;
                            move_to = Some(dock.collapsed_pos);
                        }
                    } else {
                        let next = lerp_pos(dock.anim_from, dock.anim_to, t);
                        if next != dock.current_pos {
                            dock.current_pos = next;
                            move_to = Some(next);
                        }
                    }
                }
            }
            AutoHidePhase::SlidingOut => {
                let elapsed = now.saturating_duration_since(dock.anim_start);
                let t = elapsed.as_secs_f32() / ANIM_DURATION.as_secs_f32();
                if t >= 1.0 {
                    dock.phase = AutoHidePhase::Expanded;
                    if dock.current_pos != dock.expanded_pos {
                        dock.current_pos = dock.expanded_pos;
                        move_to = Some(dock.expanded_pos);
                    }
                } else {
                    let next = lerp_pos(dock.anim_from, dock.anim_to, t);
                    if next != dock.current_pos {
                        dock.current_pos = next;
                        move_to = Some(next);
                    }
                }
            }
        }

        StepOutput {
            move_to,
            collapsed_visual: dock.phase == AutoHidePhase::Collapsed,
            dock_edge_code: dock.edge.as_slint_code(),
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

    // C35: 双屏水平拼接时，中间接缝边不得触发贴边隐藏，外侧左/右边与顶边正常吸附
    #[test]
    fn c35_dual_monitor_seam_never_docks_while_outer_edges_do() {
        let mons = dual_monitors_horizontal();
        // 左屏右边缘（接缝处）
        assert_eq!(detect_outer_dock_edge((1720, 300, 200, 48), &mons, 14), None);
        // 右屏左边缘（接缝处）
        assert_eq!(detect_outer_dock_edge((1920, 300, 200, 48), &mons, 14), None);

        // 左屏最外侧左边 -> Left
        let (edge, _) = detect_outer_dock_edge((4, 300, 200, 48), &mons, 14).expect("left outer");
        assert_eq!(edge, DockEdge::Left);

        // 右屏最外侧右边 -> Right
        let (edge, _) =
            detect_outer_dock_edge((3638, 300, 200, 48), &mons, 14).expect("right outer");
        assert_eq!(edge, DockEdge::Right);

        // 两块屏的顶边 -> Top
        let (edge, _) = detect_outer_dock_edge((600, 2, 200, 48), &mons, 14).expect("top mon1");
        assert_eq!(edge, DockEdge::Top);
        let (edge, _) = detect_outer_dock_edge((2400, 3, 200, 48), &mons, 14).expect("top mon2");
        assert_eq!(edge, DockEdge::Top);

        // 底部任务栏边缘不触发自动隐藏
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

        // 停靠到顶边
        let out = engine.evaluate_dock_from_rect((500, 3, 184, 45), 1.0, &mons, 14, t0, false);
        assert_eq!(out.dock_edge_code, DockEdge::Top.as_slint_code());
        assert_eq!(out.move_to, Some((500, 0)));
        assert!(!out.collapsed_visual);
        assert!(out.keep_timer);

        // 鼠标在远处，未满防抖时长不立即缩回
        let out = engine.step(t0 + Duration::from_millis(100), Some((900, 500)));
        assert!(!out.animating);
        assert!(!out.collapsed_visual);

        // 超过防抖时长开始缩回并最终进入 Collapsed
        let out = engine.step(t0 + Duration::from_millis(600), Some((900, 500)));
        assert!(out.animating);
        let out = engine.step(t0 + Duration::from_millis(800), Some((900, 500)));
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, -39)));

        // 异常自动探头：高负载或新卡顿触发滑出
        let peek = engine.on_alert_status(t0 + Duration::from_millis(900), true, false);
        assert!(peek.is_some());
        let out = engine.step(t0 + Duration::from_millis(1100), Some((900, 500)));
        assert!(!out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, 0)));

        // 探头保持期间不缩回；超时后自动缩回
        let out = engine.step(t0 + Duration::from_secs(3), Some((900, 500)));
        assert!(!out.collapsed_visual);
        let _ = engine.step(t0 + Duration::from_secs(7), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_secs(8), Some((900, 500)));
        let out = engine.step(t0 + Duration::from_secs(9), Some((900, 500)));
        assert!(out.collapsed_visual);

        // 鼠标移至顶边触发区立刻展开
        let out = engine.step(t0 + Duration::from_secs(10), Some((540, 2)));
        assert!(out.animating);
        let out = engine.step(t0 + Duration::from_secs(10) + Duration::from_millis(200), Some((540, 2)));
        assert!(!out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, 0)));

        // 右键菜单打开期间鼠标离开也不缩回
        engine.set_menu_open(true, t0 + Duration::from_secs(11));
        let out = engine.step(t0 + Duration::from_secs(13), Some((900, 500)));
        assert!(!out.collapsed_visual);
        assert!(!out.animating);
        engine.set_menu_open(false, t0 + Duration::from_secs(14));

        // 切换到半露精简数值样式时更新收起偏移量
        let _ = engine.set_prefs(
            AutoHidePrefs {
                enabled: true,
                style: AutoHideStyle::PeekMetrics,
                peek_on_alert: true,
            },
            None,
            1.0,
            &mons,
            14,
            t0 + Duration::from_secs(14),
            false,
        );
        let _ = engine.step(t0 + Duration::from_secs(15), Some((900, 500)));
        let _ = engine.step(t0 + Duration::from_secs(16), Some((900, 500)));
        let out = engine.step(t0 + Duration::from_secs(17), Some((900, 500)));
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((500, -27))); // 45 - 18 = 27

        // C31 + C36: 现代待机挂起时必须停止定时器
        engine.set_suspended(true);
        let out = engine.step(t0 + Duration::from_secs(18), Some((540, 2)));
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
            1.0,
            &mons,
            14,
            t0 + Duration::from_secs(19),
            false,
        );
        assert_eq!(out.move_to, Some((500, 0)));
        assert!(!out.collapsed_visual);
        assert!(!out.keep_timer);
        assert!(!engine.is_docked());
    }

    // C35: 拖拽超过屏幕最外侧边缘（顶/左/右外缘露出屏外）仍须识别并吸附，但跨过双屏中间接缝不得误吸附
    #[test]
    fn c35_overshoot_past_outer_edges_still_docks_but_seam_crossing_never_docks() {
        let mons = dual_monitors_horizontal();
        // 推过右屏最外侧右边 120px（类似抓着窗口左侧拖到屏边）
        let (edge, _) =
            detect_outer_dock_edge((3760, 400, 200, 48), &mons, 16).expect("right overshoot");
        assert_eq!(edge, DockEdge::Right);

        // 推过左屏最外侧左边 90px
        let (edge, _) =
            detect_outer_dock_edge((-90, 400, 200, 48), &mons, 16).expect("left overshoot");
        assert_eq!(edge, DockEdge::Left);

        // 推过顶边 30px
        let (edge, _) =
            detect_outer_dock_edge((600, -30, 200, 48), &mons, 16).expect("top overshoot");
        assert_eq!(edge, DockEdge::Top);

        // 横跨双屏中间接缝（x=1820..2020）不得触发任何吸附
        assert_eq!(detect_outer_dock_edge((1820, 400, 200, 48), &mons, 16), None);
        assert_eq!(detect_outer_dock_edge((1910, 400, 200, 48), &mons, 16), None);
    }

    // C36: 停靠瞬间已处于告警态（如服务已停止）时不得阻挡首次收起；新卡顿或告警新触发时仍正常自动探头
    #[test]
    fn c36_preexisting_alert_does_not_block_initial_collapse_while_new_alert_peeks() {
        let mons = dual_monitors_horizontal();
        let mut engine = AutoHideEngine::new(AutoHidePrefs {
            enabled: true,
            style: AutoHideStyle::ThinEdge,
            peek_on_alert: true,
        });
        let t0 = Instant::now();

        // 停靠到右外侧边（推过边缘 100px），此时已有持续告警
        let out = engine.evaluate_dock_from_rect((3740, 400, 200, 48), 1.0, &mons, 16, t0, true);
        assert_eq!(out.dock_edge_code, DockEdge::Right.as_slint_code());
        assert_eq!(out.move_to, Some((3640, 400)));

        // 1Hz 刷新继续上报同一个旧告警，不得重新触发 6 秒探头阻塞收起
        assert!(engine.on_alert_status(t0 + Duration::from_millis(200), true, false).is_none());

        // 鼠标离开 450ms 后正常滑入收起
        let _ = engine.step(t0 + Duration::from_millis(100), Some((2500, 500)));
        let out = engine.step(t0 + Duration::from_millis(600), Some((2500, 500)));
        assert!(out.animating);
        let out = engine.step(t0 + Duration::from_millis(800), Some((2500, 500)));
        assert!(out.collapsed_visual);
        assert_eq!(out.move_to, Some((3834, 400)));

        // 若新发生卡顿（force_refresh_peek=true），立刻探头展开
        let peek = engine.on_alert_status(t0 + Duration::from_secs(2), true, true);
        assert!(peek.is_some());
        let out = engine.step(t0 + Duration::from_secs(2) + Duration::from_millis(200), Some((2500, 500)));
        assert!(!out.collapsed_visual);
        assert_eq!(out.move_to, Some((3640, 400)));
    }
}
