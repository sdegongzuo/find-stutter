use std::time::{Duration, Instant};

use find_stutter_core::{logger::LatestSampleSummary, StutterEvent};
use slint::{Brush, Color, SharedString};

use crate::reader::ServiceHealth;
use crate::skin::SkinConfig;

// C14: 检测到新卡顿后悬浮窗保持短暂高亮提示的时长
const STUTTER_FLASH_DURATION: Duration = Duration::from_secs(6);

// C14: 仅对最近 60 秒内发生的事件触发「刚刚发生卡顿」闪动，避免历史记录误闪
const RECENT_STUTTER_WINDOW_SECS: i64 = 60;

#[derive(Debug, Clone)]
pub struct OverlayState {
    skin: SkinConfig,
    pub last_summary: Option<LatestSampleSummary>,
    pub last_event_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_event_summary: Option<String>,
    pub last_notified_at: Option<chrono::DateTime<chrono::Utc>>,
    pub today_event_count: u32,
    pub service_health: ServiceHealth,
    pub last_heartbeat: Option<String>,
    pub today_net_bytes: (u64, u64),
    pub week_net_bytes: (u64, u64),
    pub paused: bool,
    pub show_event_badge: bool,
    pub click_through: bool,
    // C14, C32, C33: 高频探针暂停/关闭时的悬停简短说明；正常运行时为 None 保持静默
    pub probe_pause_hint: Option<String>,
    skin_dirty: bool,
    initialized: bool,
    stutter_flash_until: Option<Instant>,
}

impl OverlayState {
    pub fn new(skin: SkinConfig) -> Self {
        Self {
            skin,
            last_summary: None,
            last_event_at: None,
            last_event_summary: None,
            last_notified_at: None,
            today_event_count: 0,
            service_health: ServiceHealth::NoDatabase,
            last_heartbeat: None,
            today_net_bytes: (0, 0),
            week_net_bytes: (0, 0),
            paused: false,
            show_event_badge: false,
            click_through: false,
            probe_pause_hint: None,
            skin_dirty: true,
            initialized: false,
            stutter_flash_until: None,
        }
    }

    pub fn skin(&self) -> &SkinConfig {
        &self.skin
    }

    pub fn set_skin(&mut self, skin: SkinConfig) {
        self.skin = skin;
        self.skin_dirty = true;
    }

    pub fn update_from_poll(&mut self, poll: &crate::reader::PollResult) {
        self.update_from_poll_at(poll, Instant::now(), chrono::Utc::now());
    }

    // C14: 首次轮询仅建立基线不误闪，后续出现新增卡顿事件时触发短暂视觉提示
    pub fn update_from_poll_at(
        &mut self,
        poll: &crate::reader::PollResult,
        now: Instant,
        utc_now: chrono::DateTime<chrono::Utc>,
    ) {
        let prev_count = self.today_event_count;
        let prev_event_at = self.last_event_at;
        let incoming_event_at = poll.event.as_ref().map(|e| e.timestamp);

        if self.initialized {
            let count_increased = poll.today_event_count > prev_count;
            let newer_recent_event = match (prev_event_at, incoming_event_at) {
                (Some(prev), Some(curr)) => {
                    curr > prev
                        && utc_now.signed_duration_since(curr).num_seconds()
                            <= RECENT_STUTTER_WINDOW_SECS
                }
                (None, Some(curr)) => {
                    utc_now.signed_duration_since(curr).num_seconds() <= RECENT_STUTTER_WINDOW_SECS
                }
                _ => false,
            };
            if count_increased || newer_recent_event {
                self.stutter_flash_until = Some(now + STUTTER_FLASH_DURATION);
            }
        } else {
            self.initialized = true;
        }

        self.last_summary = poll.summary.clone();
        self.last_event_at = incoming_event_at;
        self.last_event_summary = poll.event.as_ref().map(summarize_stutter_event);
        self.today_event_count = poll.today_event_count;
        self.service_health = poll.health;
        self.last_heartbeat = poll.last_heartbeat.clone();
        self.today_net_bytes = poll.today_net_bytes;
        self.week_net_bytes = poll.week_net_bytes;
    }

    pub fn is_stutter_alert_active(&self, now: Instant) -> bool {
        self.stutter_flash_until.is_some_and(|until| now < until)
    }

    pub fn clear_stutter_flash(&mut self) {
        self.stutter_flash_until = None;
    }

    // C14: 正常运行态保持静默，仅服务异常、数据延迟或暂停刷新时显示底部告警条
    pub fn should_show_alert_bar(&self) -> bool {
        self.paused || (self.initialized && !self.service_health.is_responsive())
    }
}

fn summarize_stutter_event(ev: &StutterEvent) -> String {
    let cause = ev.causes.first().map(|s| s.as_str()).unwrap_or("系统卡顿");
    if let Some(top) = ev.culprits.first() {
        format!("{} · {}", cause, top.name)
    } else {
        cause.to_string()
    }
}

pub fn format_service_status(health: ServiceHealth) -> (SharedString, Brush) {
    let color = Brush::SolidColor(match health {
        ServiceHealth::Running => Color::from_rgb_u8(0x15, 0x80, 0x3d),
        ServiceHealth::Stale => Color::from_rgb_u8(0xb4, 0x53, 0x09),
        ServiceHealth::Stopped | ServiceHealth::NoDatabase => Color::from_rgb_u8(0xb9, 0x1c, 0x1c),
    });
    let text = match health {
        ServiceHealth::Running => SharedString::from("● 运行中"),
        ServiceHealth::Stale => SharedString::from("● 数据延迟"),
        ServiceHealth::Stopped => SharedString::from("● 服务已停止"),
        ServiceHealth::NoDatabase => {
            SharedString::from("● 服务未注册（请以管理员运行 find-stutter service-install）")
        }
    };
    (text, color)
}

pub fn format_alert_bar(state: &OverlayState) -> (String, Color, Color) {
    if state.paused {
        return (
            "已暂停刷新 · 右键恢复".to_string(),
            Color::from_rgb_u8(0xe2, 0xec, 0xe9),
            Color::from_rgb_u8(0x33, 0x41, 0x55),
        );
    }
    match state.service_health {
        ServiceHealth::Running => (
            String::new(),
            Color::from_rgb_u8(0xc4, 0xf2, 0xdf),
            Color::from_rgb_u8(0x34, 0x66, 0x56),
        ),
        ServiceHealth::Stale => (
            format!(
                "● 数据延迟（心跳 {}）",
                format_heartbeat_short(state.last_heartbeat.as_deref())
            ),
            Color::from_rgb_u8(0xfe, 0xf3, 0xc7),
            Color::from_rgb_u8(0x92, 0x40, 0x0e),
        ),
        ServiceHealth::Stopped => (
            "● 监控服务已停止".to_string(),
            Color::from_rgb_u8(0xfe, 0xe2, 0xe2),
            Color::from_rgb_u8(0xb9, 0x1c, 0x1c),
        ),
        ServiceHealth::NoDatabase => (
            "● 监控服务未注册".to_string(),
            Color::from_rgb_u8(0xfe, 0xe2, 0xe2),
            Color::from_rgb_u8(0xb9, 0x1c, 0x1c),
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceLevel {
    Normal,
    Warning,
    Critical,
}

pub const CPU_WARNING_PERCENT: f32 = 80.0;
pub const CPU_CRITICAL_PERCENT: f32 = 95.0;

pub const MEM_WARNING_PERCENT: f32 = 80.0;
pub const MEM_CRITICAL_PERCENT: f32 = 90.0;

pub fn resource_level(value: f32, warning: f32, critical: f32) -> ResourceLevel {
    if value >= critical {
        ResourceLevel::Critical
    } else if value >= warning {
        ResourceLevel::Warning
    } else {
        ResourceLevel::Normal
    }
}

pub fn resource_level_color(level: ResourceLevel, normal: Color) -> Color {
    match level {
        ResourceLevel::Normal => normal,
        ResourceLevel::Warning => Color::from_rgb_u8(0xb4, 0x5f, 0x06),
        ResourceLevel::Critical => Color::from_rgb_u8(0xc9, 0x3b, 0x3b),
    }
}

pub fn cpu_usage_color(value: f32, normal: Color) -> Color {
    resource_level_color(
        resource_level(value, CPU_WARNING_PERCENT, CPU_CRITICAL_PERCENT),
        normal,
    )
}

pub fn memory_usage_color(value: f32, normal: Color) -> Color {
    resource_level_color(
        resource_level(value, MEM_WARNING_PERCENT, MEM_CRITICAL_PERCENT),
        normal,
    )
}

pub fn event_count_color(count: u32, neutral: Color) -> Color {
    if count == 0 {
        neutral
    } else {
        Color::from_rgb_u8(0xb4, 0x53, 0x09)
    }
}

pub fn format_percent(value: f32) -> String {
    if value.is_finite() {
        format!("{value:.0}%")
    } else {
        "--".to_string()
    }
}

pub fn format_percent_parts(value: f32) -> (String, String) {
    if value.is_finite() {
        (format!("{value:.0}"), "%".to_string())
    } else {
        ("--".to_string(), String::new())
    }
}

pub fn format_gpu_value(usage: Option<f32>) -> String {
    match usage {
        Some(v) if v.is_finite() => format!("{v:.1}%"),
        _ => "--".to_string(),
    }
}

pub fn format_event_count(count: u32) -> String {
    format!("今日卡顿 {count}")
}

pub fn format_event_badge_text(count: u32) -> String {
    if count > 99 {
        "99+".to_string()
    } else {
        count.to_string()
    }
}

pub fn format_heartbeat_time(raw: Option<&str>) -> String {
    format_local_time(raw, "%H:%M:%S")
}

pub fn format_heartbeat_short(raw: Option<&str>) -> String {
    format_local_time(raw, "%H:%M")
}

fn format_heartbeat_datetime(raw: Option<&str>) -> String {
    format_local_time(raw, "%Y-%m-%d %H:%M:%S")
}

fn format_local_time(raw: Option<&str>, pattern: &str) -> String {
    let Some(raw) = raw else {
        return "--".to_string();
    };
    match chrono::DateTime::parse_from_rfc3339(raw) {
        Ok(ts) => ts.with_timezone(&chrono::Local).format(pattern).to_string(),
        Err(_) => "--".to_string(),
    }
}

pub fn format_heartbeat_text(raw: Option<&str>) -> String {
    format!("最近心跳 {}", format_heartbeat_time(raw))
}

pub fn format_last_event_elapsed(seconds: i64) -> String {
    let s = seconds.max(0);
    if s < 60 {
        "刚刚".to_string()
    } else if s < 3600 {
        format!("{}分钟前", s / 60)
    } else if s < 86_400 {
        format!("{}小时前", s / 3600)
    } else {
        format!("{}天前", s / 86_400)
    }
}

pub fn format_event_badge_tip(state: &OverlayState, flash_active: bool) -> String {
    let mut lines = Vec::new();
    if flash_active {
        lines.push("刚刚检测到新卡顿！".to_string());
    }
    if state.today_event_count == 0 {
        lines.push("今日暂无卡顿记录".to_string());
    } else {
        lines.push(format!(
            "今日卡顿 {} 次（不含构建自伤）",
            state.today_event_count
        ));
    }
    if let Some(ts) = state.last_event_at {
        let seconds = chrono::Utc::now().signed_duration_since(ts).num_seconds();
        lines.push(format!(
            "最近一次：{}（{}）",
            ts.with_timezone(&chrono::Local).format("%H:%M:%S"),
            format_last_event_elapsed(seconds)
        ));
        if let Some(summary) = &state.last_event_summary {
            lines.push(format!("原因：{}", summary));
        }
    }
    if let Some(hint) = &state.probe_pause_hint {
        lines.push(format!("高频探针：{}", hint));
    }
    lines.push("点击打开卡顿分析".to_string());
    lines.join("\n")
}

pub fn format_today_up_traffic(sent: u64) -> String {
    format!("↑{}", crate::process_list::format_bytes(sent))
}

pub fn format_today_down_traffic(recv: u64) -> String {
    format!("↓{}", crate::process_list::format_bytes(recv))
}

// C26: 固定宽度下优先减少显示位数/精度，今日流量数字最多 5 个字符，实时网速最多 4 个字符
const MAX_BYTES_DIGIT_CHARS: usize = 5;
const MAX_BPS_DIGIT_CHARS: usize = 4;
const BYTE_UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
const BPS_UNITS: [&str; 5] = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"];

fn format_scaled_parts(
    mut value: f64,
    mut unit: usize,
    units: &[&str],
    max_digit_chars: usize,
) -> (String, String) {
    while value >= 1024.0 && unit + 1 < units.len() {
        value /= 1024.0;
        unit += 1;
    }
    loop {
        // C26: 带小数的写法放不下就退到整数，四舍五入到 1000 以上则进位到下一个单位，继续保持位数上限
        let mut text = if unit > 0 {
            let one_decimal = format!("{value:.1}");
            if one_decimal.len() <= max_digit_chars {
                one_decimal
            } else {
                format!("{value:.0}")
            }
        } else {
            format!("{value:.0}")
        };
        let rounded = text.parse::<f64>().unwrap_or(value);
        if rounded >= 1000.0 && unit + 1 < units.len() {
            value = rounded / 1024.0;
            unit += 1;
            continue;
        }
        text = text.trim_end_matches('.').to_string();
        return (text, units[unit].to_string());
    }
}

pub fn format_bytes_parts(bytes: u64) -> (String, String) {
    format_scaled_parts(
        bytes as f64,
        0,
        &BYTE_UNITS,
        MAX_BYTES_DIGIT_CHARS,
    )
}

pub fn format_bps_parts(bps: u64) -> (String, String) {
    format_scaled_parts(bps as f64, 0, &BPS_UNITS, MAX_BPS_DIGIT_CHARS)
}

pub fn format_week_traffic_tip(sent: u64, recv: u64) -> String {
    format!(
        "本周累计流量（周一起）：{}\n上传 {} · 下载 {}",
        crate::process_list::format_bytes(sent.saturating_add(recv)),
        crate::process_list::format_bytes(sent),
        crate::process_list::format_bytes(recv)
    )
}

fn format_traffic_tip(
    today_label: &str,
    today_bytes: u64,
    week_sent: u64,
    week_recv: u64,
) -> String {
    format!(
        "今日累计{}（本地零点起）{}\n{}\n点击查看历史流量统计",
        today_label,
        crate::process_list::format_bytes(today_bytes),
        format_week_traffic_tip(week_sent, week_recv)
    )
}

pub fn format_traffic_tips(state: &OverlayState) -> (String, String) {
    let (sent, recv) = state.today_net_bytes;
    let (week_sent, week_recv) = state.week_net_bytes;
    (
        format_traffic_tip("上行流量", sent, week_sent, week_recv),
        format_traffic_tip("下行流量", recv, week_sent, week_recv),
    )
}

pub fn format_service_line_tip(state: &OverlayState) -> String {
    if state.paused {
        return "界面已暂停刷新；后台服务仍持续采集，可在右键菜单恢复".to_string();
    }
    let (status, _) = format_service_status(state.service_health);
    let status_text = status.as_str().trim_start_matches('●').trim();
    let status_text = status_text.strip_prefix("服务").unwrap_or(status_text);
    format!(
        "服务{}\n最近心跳 {}",
        status_text,
        format_heartbeat_datetime(state.last_heartbeat.as_deref())
    )
}

pub fn format_bps(bps: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let v = bps as f64;
    if v >= GB {
        format!("{:>5.1} GB/s", v / GB)
    } else if v >= MB {
        format!("{:>5.1} MB/s", v / MB)
    } else if v >= KB {
        format!("{:>5.1} KB/s", v / KB)
    } else {
        format!("{:>5} B/s", bps)
    }
}

pub fn parse_color(s: &str) -> Option<Color> {
    let hex = s.trim().trim_start_matches('#');
    if hex.len() != 6 && hex.len() != 8 {
        return None;
    }
    let v = u32::from_str_radix(hex, 16).ok()?;
    let r = ((v >> 16) & 0xFF) as u8;
    let g = ((v >> 8) & 0xFF) as u8;
    let b = (v & 0xFF) as u8;
    if hex.len() == 8 {
        let a = ((v >> 24) & 0xFF) as u8;
        Some(Color::from_argb_u8(a, r, g, b))
    } else {
        Some(Color::from_rgb_u8(r, g, b))
    }
}

const fn color_u8(r: u8, g: u8, b: u8) -> Color {
    Color::from_rgb_u8(r, g, b)
}

const fn color_rgba_u8(r: u8, g: u8, b: u8, a: u8) -> Color {
    Color::from_argb_u8(a, r, g, b)
}

fn color_of(raw: &str, fallback: Color) -> Color {
    parse_color(raw).unwrap_or(fallback)
}

pub fn format_bubble_tip(state: &OverlayState) -> String {
    if state.paused {
        return "界面已暂停刷新；后台服务仍持续采集，可在右键菜单恢复".to_string();
    }
    let (status, _) = format_service_status(state.service_health);
    format!(
        "{} · {}\n{}\n今日流量 {} / {}",
        status,
        format_heartbeat_text(state.last_heartbeat.as_deref()),
        format_event_count(state.today_event_count),
        format_today_up_traffic(state.today_net_bytes.0),
        format_today_down_traffic(state.today_net_bytes.1)
    )
}

pub fn apply_metrics(ui: &crate::Overlay, state: &mut OverlayState) {
    let skin = &state.skin;
    // C16: 皮肤决定底色渐变、描边、文字与告警配色，换主题只换色不动布局
    let text_color = color_of(&skin.text_color, color_u8(0x26, 0x35, 0x24));
    let muted_color = color_of(&skin.muted_color, color_u8(0x7c, 0x91, 0x79));
    let label_color = color_of(&skin.label_color, color_u8(0x64, 0x7a, 0x61));
    let up_arrow_active = color_of(&skin.uplink_arrow_color, color_u8(0x2e, 0x85, 0x40));
    let down_arrow_active = color_of(&skin.downlink_arrow_color, color_u8(0x3b, 0x78, 0xb5));

    if std::mem::take(&mut state.skin_dirty) {
        apply_skin(ui, skin, text_color, label_color, up_arrow_active, down_arrow_active);
    }
    ui.set_event_color(event_count_color(state.today_event_count, muted_color));

    apply_live_metrics(ui, state, text_color, muted_color, up_arrow_active, down_arrow_active);
}

fn apply_skin(
    ui: &crate::Overlay,
    skin: &SkinConfig,
    text_color: Color,
    label_color: Color,
    up_arrow_active: Color,
    down_arrow_active: Color,
) {
    ui.set_skin_width(skin.width);
    ui.set_skin_height(skin.height);
    ui.set_outer_border_width(skin.outer_border_width.max(0.0));
    ui.set_outer_border_color(color_of(&skin.outer_border_color, Color::from_argb_u8(0, 0, 0, 0)));
    ui.set_outer_halo_color(color_of(&skin.outer_halo_color, color_u8(0xf7, 0xfb, 0xff)));
    ui.set_edge_pad(skin.edge_pad.max(4.0));
    ui.set_text_size(skin.font_size);
    ui.set_skin_bg(Brush::SolidColor(color_of(&skin.background_color, color_u8(0xea, 0xf6, 0xe8))));
    ui.set_skin_border_color(color_of(&skin.border_color, color_u8(0xb5, 0xdc, 0xb0)));
    ui.set_skin_border_radius(skin.border_radius);

    ui.set_card_top(color_of(&skin.card_top, color_u8(0xf3, 0xfb, 0xf1)));
    ui.set_card_mid(color_of(&skin.card_mid, color_u8(0xe7, 0xf5, 0xe4)));
    ui.set_card_bottom(color_of(&skin.card_bottom, color_u8(0xdf, 0xf1, 0xdc)));
    ui.set_inner_border_color(color_of(&skin.inner_border_color, color_rgba_u8(0xff, 0xff, 0xff, 0xb8)));
    ui.set_divider_color(color_of(&skin.divider_color, color_u8(0xc9, 0xe4, 0xc4)));
    ui.set_flash_top(color_of(&skin.flash_top, color_u8(0xfe, 0xf6, 0xdf)));
    ui.set_flash_bottom(color_of(&skin.flash_bottom, color_u8(0xfb, 0xe7, 0xb5)));
    ui.set_flash_border(color_of(&skin.flash_border, color_u8(0xe0, 0xa3, 0x3a)));
    ui.set_divider_flash_color(color_of(&skin.divider_flash_color, color_rgba_u8(0xe0, 0xa3, 0x3a, 0x66)));
    ui.set_badge_bg(color_of(&skin.badge_bg, color_rgba_u8(0xd9, 0x77, 0x06, 0x18)));
    ui.set_badge_fg(color_of(&skin.badge_fg, color_u8(0xa8, 0x5d, 0x0a)));
    ui.set_badge_idle_fg(color_of(&skin.badge_idle_fg, color_u8(0x6c, 0x82, 0x69)));
    ui.set_badge_active_bg(color_of(&skin.badge_active_bg, color_u8(0xc9, 0x6a, 0x0a)));
    ui.set_badge_active_border(color_of(&skin.badge_active_border, color_u8(0xb4, 0x53, 0x09)));
    ui.set_badge_active_fg(color_of(&skin.badge_active_fg, color_u8(0xff, 0xff, 0xff)));
    ui.set_badge_active_dot(color_of(&skin.badge_active_dot, color_u8(0xfe, 0xf0, 0x8a)));
    ui.set_badge_radius(skin.badge_radius.max(0.0));
    ui.set_badge_sparkle(skin.badge_sparkle);
    ui.set_hover_bg(color_of(&skin.hover_bg, color_rgba_u8(0xff, 0xff, 0xff, 0x8c)));
    ui.set_badge_hover_bg(color_of(&skin.badge_hover_bg, color_rgba_u8(0xff, 0xff, 0xff, 0x88)));
    ui.set_badge_hover_active_bg(color_of(&skin.badge_hover_active_bg, color_rgba_u8(0xd9, 0x77, 0x06, 0x33)));
    ui.set_uplink_arrow_color(up_arrow_active);
    ui.set_downlink_arrow_color(down_arrow_active);

    ui.set_label_color(label_color);
    ui.set_net_color(text_color);
    ui.set_hb_color(label_color);
    let mascot = skin
        .mascot_file
        .as_ref()
        .and_then(crate::skin::load_skin_image);
    ui.set_mascot_visible(mascot.is_some());
    ui.set_mascot_image(mascot.unwrap_or_default());
    let top_cap = skin
        .top_cap_file
        .as_ref()
        .and_then(crate::skin::load_skin_image);
    let top_cap_h = if top_cap.is_some() {
        skin.top_cap_height.max(0.0)
    } else {
        0.0
    };
    ui.set_top_cap_visible(top_cap.is_some() && top_cap_h > 0.0);
    ui.set_top_cap_height(top_cap_h);
    ui.set_top_cap_image(top_cap.unwrap_or_default());
    let corner_left = skin
        .corner_left_file
        .as_ref()
        .and_then(crate::skin::load_skin_image);
    let corner_right = skin
        .corner_right_file
        .as_ref()
        .and_then(crate::skin::load_skin_image);
    ui.set_corner_left_visible(corner_left.is_some());
    ui.set_corner_left_image(corner_left.unwrap_or_default());
    ui.set_corner_right_visible(corner_right.is_some());
    ui.set_corner_right_image(corner_right.unwrap_or_default());
    ui.set_corner_width(skin.corner_width.max(0.0));
    ui.set_show_gpu(false);
}

fn apply_live_metrics(
    ui: &crate::Overlay,
    state: &OverlayState,
    text_color: Color,
    muted_color: Color,
    up_arrow_active: Color,
    down_arrow_active: Color,
) {
    let (status_text, status_color) = format_service_status(state.service_health);
    ui.set_service_status(status_text);
    ui.set_service_status_color(status_color);
    ui.set_service_line_tip(SharedString::from(format_service_line_tip(state)));

    let show_alert = state.should_show_alert_bar();
    let (alert_text, alert_bg, alert_fg) = format_alert_bar(state);
    ui.set_show_alert_bar(show_alert);
    ui.set_alert_bar_text(SharedString::from(alert_text));
    ui.set_alert_bar_bg(alert_bg);
    ui.set_alert_bar_fg(alert_fg);

    match &state.last_summary {
        Some(s) => {
            let (cpu_num, cpu_unit) = format_percent_parts(s.cpu_usage_percent);
            let (mem_num, mem_unit) = format_percent_parts(s.mem_usage_percent);
            ui.set_cpu_value(SharedString::from(cpu_num));
            ui.set_cpu_unit(SharedString::from(cpu_unit));
            ui.set_mem_value(SharedString::from(mem_num));
            ui.set_mem_unit(SharedString::from(mem_unit));
            ui.set_cpu_color(cpu_usage_color(s.cpu_usage_percent, text_color));
            ui.set_mem_color(memory_usage_color(s.mem_usage_percent, text_color));

            let (send_num, send_unit) = format_bps_parts(s.net_sent_bps);
            let (recv_num, recv_unit) = format_bps_parts(s.net_recv_bps);
            ui.set_net_send_value(SharedString::from(send_num));
            ui.set_net_send_unit(SharedString::from(send_unit));
            ui.set_net_recv_value(SharedString::from(recv_num));
            ui.set_net_recv_unit(SharedString::from(recv_unit));
            ui.set_net_send_color(if s.net_sent_bps > 0 { text_color } else { muted_color });
            ui.set_net_recv_color(if s.net_recv_bps > 0 { text_color } else { muted_color });
            ui.set_net_send_arrow_color(if s.net_sent_bps > 0 {
                up_arrow_active
            } else {
                muted_color
            });
            ui.set_net_recv_arrow_color(if s.net_recv_bps > 0 {
                down_arrow_active
            } else {
                muted_color
            });

            ui.set_gpu_value(SharedString::from(format_gpu_value(s.gpu_usage_percent)));
            ui.set_gpu_color(if s.gpu_usage_percent.is_some_and(f32::is_finite) {
                text_color
            } else {
                muted_color
            });
        }
        None => {
            ui.set_cpu_value(SharedString::from("--"));
            ui.set_cpu_unit(SharedString::from(""));
            ui.set_mem_value(SharedString::from("--"));
            ui.set_mem_unit(SharedString::from(""));
            ui.set_net_send_value(SharedString::from("--"));
            ui.set_net_send_unit(SharedString::from(""));
            ui.set_net_recv_value(SharedString::from("--"));
            ui.set_net_recv_unit(SharedString::from(""));
            ui.set_net_send_color(muted_color);
            ui.set_net_recv_color(muted_color);
            ui.set_net_send_arrow_color(muted_color);
            ui.set_net_recv_arrow_color(muted_color);
            ui.set_gpu_value(SharedString::from("--"));
            ui.set_cpu_color(text_color);
            ui.set_mem_color(text_color);
            ui.set_gpu_color(muted_color);
        }
    }

    let (up_num, up_unit) = format_bytes_parts(state.today_net_bytes.0);
    let (down_num, down_unit) = format_bytes_parts(state.today_net_bytes.1);
    ui.set_net_today_up_value(SharedString::from(up_num));
    ui.set_net_today_up_unit(SharedString::from(up_unit));
    ui.set_net_today_down_value(SharedString::from(down_num));
    ui.set_net_today_down_unit(SharedString::from(down_unit));

    let (net_up_tip, net_down_tip) = format_traffic_tips(state);
    ui.set_net_up_tip(SharedString::from(net_up_tip));
    ui.set_net_down_tip(SharedString::from(net_down_tip));

    let flash_active = state.is_stutter_alert_active(Instant::now());
    ui.set_show_event_badge(state.show_event_badge);
    ui.set_event_count_num(state.today_event_count as i32);
    ui.set_event_badge_text(SharedString::from(format_event_badge_text(
        state.today_event_count,
    )));
    ui.set_stutter_alert_active(flash_active);
    ui.set_event_badge_tip(SharedString::from(format_event_badge_tip(
        state,
        flash_active,
    )));

    ui.set_bubble_tip(SharedString::from(format_bubble_tip(state)));
    ui.set_paused(state.paused);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reader::PollResult;
    use find_stutter_core::Severity;

    fn sample_poll(
        health: ServiceHealth,
        today_event_count: u32,
        event_ts: Option<chrono::DateTime<chrono::Utc>>,
    ) -> PollResult {
        PollResult {
            summary: None,
            event: event_ts.map(|ts| StutterEvent {
                timestamp: ts,
                duration_ms: 1200,
                severity: Severity::Major,
                causes: vec!["CPU 飙高".to_string()],
                culprits: vec![],
                ..Default::default()
            }),
            health,
            today_event_count,
            last_heartbeat: None,
            today_net_bytes: (0, 0),
            week_net_bytes: (0, 0),
        }
    }

    // C13: 默认皮肤缩小整体占屏面积同时放大核心字号
    #[test]
    fn c13_default_skin_smaller_area_and_larger_font() {
        let skin = SkinConfig::default();
        let old_area = 276.0 * 70.0;
        let new_area = skin.width * skin.height;
        assert!(new_area < old_area * 0.75, "new area {new_area} should be well under {old_area}");
        assert!(skin.font_size >= 15.0, "core font size should be enlarged, got {}", skin.font_size);
    }

    // C14: 服务正常时不显示状态条，异常或暂停时明确显示告警条
    #[test]
    fn c14_alert_bar_silent_when_running_and_visible_when_abnormal_or_paused() {
        let mut state = OverlayState::new(SkinConfig::default());
        assert!(!state.should_show_alert_bar());
        let t0 = Instant::now();
        let utc0 = chrono::Utc::now();
        state.update_from_poll_at(&sample_poll(ServiceHealth::Running, 0, None), t0, utc0);
        assert!(!state.should_show_alert_bar());

        state.paused = true;
        assert!(state.should_show_alert_bar());
        state.paused = false;

        for abnormal in [ServiceHealth::Stale, ServiceHealth::Stopped, ServiceHealth::NoDatabase] {
            state.service_health = abnormal;
            assert!(state.should_show_alert_bar());
        }
    }

    // C14: 首次轮询建立基线不误闪，后续新增卡顿时短暂提示并在超时或点击后恢复克制态
    #[test]
    fn c14_new_stutter_flashes_temporarily_and_clears() {
        let mut state = OverlayState::new(SkinConfig::default());
        let t0 = Instant::now();
        let utc0 = chrono::Utc::now();

        state.update_from_poll_at(&sample_poll(ServiceHealth::Running, 5, Some(utc0)), t0, utc0);
        assert!(!state.is_stutter_alert_active(t0));

        let t1 = t0 + Duration::from_secs(2);
        let utc1 = utc0 + chrono::Duration::seconds(2);
        state.update_from_poll_at(&sample_poll(ServiceHealth::Running, 6, Some(utc1)), t1, utc1);
        assert!(state.is_stutter_alert_active(t1));
        assert!(state.is_stutter_alert_active(t1 + Duration::from_secs(5)));
        assert!(!state.is_stutter_alert_active(t1 + Duration::from_secs(7)));

        state.update_from_poll_at(&sample_poll(ServiceHealth::Running, 7, Some(utc1)), t1, utc1);
        assert!(state.is_stutter_alert_active(t1));
        state.clear_stutter_flash();
        assert!(!state.is_stutter_alert_active(t1));
    }

    // C26: 数字格式化优先限制显示位数，放不下时降精度或进位单位
    #[test]
    fn c26_formatters_cap_displayed_digits() {
        for bytes in [
            0u64,
            1023,
            1024,
            999 * 1024,
            999 * 1024 * 1024,
            (1023.9 * 1024.0 * 1024.0) as u64,
            (1023.9 * 1024.0 * 1024.0 * 1024.0) as u64,
        ] {
            let (num, unit) = format_bytes_parts(bytes);
            assert!(
                num.len() <= MAX_BYTES_DIGIT_CHARS,
                "bytes {bytes} rendered as {num} {unit}, exceeding the digit cap"
            );
        }
        let (num, unit) = format_bytes_parts((802.7 * 1024.0 * 1024.0) as u64);
        assert_eq!((num.as_str(), unit.as_str()), ("802.7", "M"));
        let (num, unit) = format_bytes_parts((1023.9 * 1024.0 * 1024.0) as u64);
        assert_eq!((num.as_str(), unit.as_str()), ("1.0", "G"));

        for bps in [
            0u64,
            999,
            1023 * 1024,
            999 * 1024 * 1024,
            (1023.9 * 1024.0 * 1024.0) as u64,
            (1023.9 * 1024.0 * 1024.0 * 1024.0) as u64,
        ] {
            let (num, unit) = format_bps_parts(bps);
            assert!(
                num.len() <= MAX_BPS_DIGIT_CHARS,
                "bps {bps} rendered as {num} {unit}, exceeding the digit cap"
            );
        }
        let (num, unit) = format_bps_parts((37.8 * 1024.0) as u64);
        assert_eq!((num.as_str(), unit.as_str()), ("37.8", "KB/s"));
        let (num, unit) = format_bps_parts((1023.9 * 1024.0 * 1024.0) as u64);
        assert_eq!((num.as_str(), unit.as_str()), ("1.0", "GB/s"));
    }

    // C19 + C26 + C27: 悬浮窗宽度固定为皮肤宽度，优先用限位数适配；仅 100% 这种无法再减位数的情况才缩字号；隐藏卡顿数字只收起它的占位
    #[test]
    fn c19_c26_c27_overlay_width_and_badge_layout() {
        let ui = crate::Overlay::new().expect("overlay");
        ui.set_skin_width(233.0);
        ui.set_edge_pad(7.0);
        ui.set_text_size(15.0);
        ui.set_outer_border_width(1.5);
        // C27: 默认隐藏今日卡顿数字，宽度收起徽标与间距
        assert!(!ui.get_show_event_badge());
        assert_eq!(ui.get_card_width(), 233.0 - 24.0 - 4.0);
        ui.set_show_event_badge(true);
        ui.set_cpu_value("2".into());
        ui.set_cpu_unit("%".into());
        ui.set_mem_label("内存".into());
        ui.set_mem_value("62".into());
        ui.set_mem_unit("%".into());
        ui.set_net_send_value("37.8".into());
        ui.set_net_send_unit("KB/s".into());
        ui.set_net_recv_value("4.5".into());
        ui.set_net_recv_unit("KB/s".into());
        ui.set_net_today_up_value("802.7".into());
        ui.set_net_today_up_unit("M".into());
        ui.set_net_today_down_value("1.5".into());
        ui.set_net_today_down_unit("G".into());
        ui.set_event_badge_text("8".into());
        ui.set_event_count_num(8);

        let fixed_card = ui.get_card_width();
        let fixed_cols = (ui.get_col1_w(), ui.get_col2_w(), ui.get_col3_w());
        assert_eq!(fixed_card, 233.0);
        assert!(
            ui.get_min_fit() > 0.99,
            "normal figures should render at full size, fit={}",
            ui.get_min_fit()
        );

        ui.set_cpu_value("99".into());
        ui.set_mem_value("99".into());
        let (up_num, up_unit) = format_bytes_parts(999 * 1024 * 1024);
        let (down_num, down_unit) = format_bytes_parts(999 * 1024 * 1024);
        ui.set_net_today_up_value(up_num.into());
        ui.set_net_today_up_unit(up_unit.into());
        ui.set_net_today_down_value(down_num.into());
        ui.set_net_today_down_unit(down_unit.into());
        let (send_num, send_unit) = format_bps_parts(999 * 1024 * 1024);
        let (recv_num, recv_unit) = format_bps_parts(999 * 1024 * 1024);
        ui.set_net_send_value(send_num.into());
        ui.set_net_send_unit(send_unit.into());
        ui.set_net_recv_value(recv_num.into());
        ui.set_net_recv_unit(recv_unit.into());
        ui.set_event_badge_text("99+".into());
        ui.set_event_count_num(120);
        ui.set_show_alert_bar(true);
        ui.set_alert_bar_text("● 数据延迟（心跳 23:59）".into());

        assert_eq!(
            ui.get_card_width(),
            fixed_card,
            "longer figures and alert bar must not widen the overlay"
        );
        assert_eq!(
            (ui.get_col1_w(), ui.get_col2_w(), ui.get_col3_w()),
            fixed_cols,
            "columns must stay in place when figures change"
        );
        assert!(
            ui.get_min_fit() > 0.99,
            "digit-capped longest figures should keep full font size, fit={}",
            ui.get_min_fit()
        );
        assert!(
            ui.get_badge_fit() > 0.9,
            "99+ badge should fit the fixed badge width, fit={}",
            ui.get_badge_fit()
        );

        // 100% 已无法再减少位数，此时才允许最后兜底缩小字号
        ui.set_cpu_value("100".into());
        ui.set_mem_value("100".into());
        assert_eq!(ui.get_card_width(), fixed_card);
        assert_eq!(
            (ui.get_col1_w(), ui.get_col2_w(), ui.get_col3_w()),
            fixed_cols
        );
        assert!(
            ui.get_min_fit() < 1.0 && ui.get_min_fit() > 0.85,
            "100% should slightly shrink as the last resort, fit={}",
            ui.get_min_fit()
        );

        // C27: 隐藏今日卡顿数字时收起徽标与间距，三列宽度位置不变；重新显示恢复原宽度
        ui.set_show_event_badge(false);
        assert_eq!(ui.get_card_width(), fixed_card - 24.0 - 4.0);
        assert_eq!(
            (ui.get_col1_w(), ui.get_col2_w(), ui.get_col3_w()),
            fixed_cols
        );
        ui.set_show_event_badge(true);
        assert_eq!(ui.get_card_width(), fixed_card);
        assert_eq!(
            (ui.get_col1_w(), ui.get_col2_w(), ui.get_col3_w()),
            fixed_cols
        );
    }

    // C16: 悬浮窗底色与边框相对纯白界面具备明显色差区分，避免与浅色页面融为一体
    #[test]
    fn c16_overlay_surface_has_clear_contrast_against_white_background() {
        let skin = SkinConfig::default();
        let dist_from_white = |c: Color| {
            let dr = 255.0 - c.red() as f32;
            let dg = 255.0 - c.green() as f32;
            let db = 255.0 - c.blue() as f32;
            (dr * dr + dg * dg + db * db).sqrt()
        };
        let bg = parse_color(&skin.background_color).expect("valid default bg color");
        let border = parse_color(&skin.border_color).expect("valid default border color");
        assert!(
            dist_from_white(bg) >= 25.0,
            "overlay background {:?} is too close to pure white",
            skin.background_color
        );
        assert!(
            dist_from_white(border) >= 100.0,
            "overlay border {:?} is too faint against pure white",
            skin.border_color
        );
    }

    // C14, C32: 高频探针正常运行时悬停提示保持静默，电池自动暂停或手动关闭时追加一行简短说明
    #[test]
    fn c14_c32_event_badge_tip_stays_quiet_when_running_and_hints_when_paused() {
        let mut state = OverlayState::new(SkinConfig::default());
        let quiet = format_event_badge_tip(&state, false);
        assert!(!quiet.contains("高频探针"));

        state.probe_pause_hint = Some("电池供电已自动暂停".to_string());
        let hinted = format_event_badge_tip(&state, false);
        assert!(hinted.contains("高频探针：电池供电已自动暂停"));
        assert!(hinted.ends_with("点击打开卡顿分析"));
    }

}
