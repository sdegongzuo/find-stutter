use find_stutter_core::logger::LatestSampleSummary;
use slint::{Brush, Color, SharedString};

use crate::reader::ServiceHealth;
use crate::skin::SkinConfig;

#[derive(Debug, Clone)]
pub struct OverlayState {
    pub skin: SkinConfig,
    pub last_summary: Option<LatestSampleSummary>,
    pub last_event_at: Option<chrono::DateTime<chrono::Utc>>,

    pub last_notified_at: Option<chrono::DateTime<chrono::Utc>>,
    pub today_event_count: u32,
    pub service_health: ServiceHealth,
    pub last_heartbeat: Option<String>,


    pub today_net_bytes: (u64, u64),

    pub week_net_bytes: (u64, u64),
    pub paused: bool,

    pub click_through: bool,

    pub mascot_image: Option<slint::Image>,

    pub mascot_key: String,
}

impl OverlayState {
    pub fn new(skin: SkinConfig) -> Self {
        Self {
            skin,
            last_summary: None,
            last_event_at: None,
            last_notified_at: None,
            today_event_count: 0,
            service_health: ServiceHealth::NoDatabase,
            last_heartbeat: None,
            today_net_bytes: (0, 0),
            week_net_bytes: (0, 0),
            paused: false,
            click_through: false,
            mascot_image: None,
            mascot_key: String::new(),
        }
    }


    pub fn update_from_poll(&mut self, poll: &crate::reader::PollResult) {
        self.last_summary = poll.summary.clone();
        self.last_event_at = poll.event.as_ref().map(|e| e.timestamp);
        self.today_event_count = poll.today_event_count;
        self.service_health = poll.health;
        self.last_heartbeat = poll.last_heartbeat.clone();
        self.today_net_bytes = poll.today_net_bytes;
        self.week_net_bytes = poll.week_net_bytes;
    }
}


pub fn format_service_status(health: ServiceHealth) -> (SharedString, Brush) {
    let color = Brush::SolidColor(match health {
        ServiceHealth::Running => Color::from_rgb_u8(0x3f, 0xa0, 0x55),
        ServiceHealth::Stale => Color::from_rgb_u8(0xc4, 0xa8, 0x2e),
        ServiceHealth::Stopped | ServiceHealth::NoDatabase => Color::from_rgb_u8(0xc4, 0x4c, 0x4c),
    });
    let text = match health {
        ServiceHealth::Running => SharedString::from("● 运行中"),
        ServiceHealth::Stale => SharedString::from("● 数据延迟"),
        ServiceHealth::Stopped => SharedString::from("● 服务已停止"),
        ServiceHealth::NoDatabase => {
            SharedString::from("● 服务未注册（请运行 find-stutter-service install）")
        }
    };
    (text, color)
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
        ResourceLevel::Warning => Color::from_rgb_u8(0xb2, 0x6a, 0x00),
        ResourceLevel::Critical => Color::from_rgb_u8(0xc4, 0x3c, 0x3c),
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
        Color::from_rgb_u8(0xb2, 0x6a, 0x00)
    }
}


pub fn format_percent(value: f32) -> String {
    if value.is_finite() {
        format!("{value:.0}%")
    } else {
        "--".to_string()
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


pub fn format_last_event_text(raw: Option<chrono::DateTime<chrono::Utc>>) -> String {
    let Some(ts) = raw else {
        return "卡顿 --".to_string();
    };
    let seconds = (chrono::Utc::now().signed_duration_since(ts)).num_seconds();
    format!("卡顿 {}", format_last_event_elapsed(seconds))
}


pub fn format_last_event_tip(state: &OverlayState) -> String {
    match state.last_event_at {
        Some(ts) => {
            let seconds = (chrono::Utc::now().signed_duration_since(ts)).num_seconds();
            format!(
                "最近一次卡顿：{}（{}）\n点击「今日卡顿」查看明细",
                format_last_event_elapsed(seconds),
                ts.with_timezone(&chrono::Local).format("%H:%M:%S")
            )
        }
        None => "暂无卡顿记录\n点击「今日卡顿」查看明细".to_string(),
    }
}


pub fn format_today_up_traffic(sent: u64) -> String {
    format!("↑{}", crate::process_list::format_bytes(sent))
}


pub fn format_today_down_traffic(recv: u64) -> String {
    format!("↓{}", crate::process_list::format_bytes(recv))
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


pub fn format_bubble_tip(state: &OverlayState) -> String {
    if state.paused {
        return "界面已暂停刷新；后台服务仍持续采集，可在右键菜单恢复".to_string();
    }
    let (status, _) = format_service_status(state.service_health);
    format!(
        "{}\n{}\n{}\n今日流量 {} / {}",
        status,
        format_event_count(state.today_event_count),
        format_heartbeat_text(state.last_heartbeat.as_deref()),
        format_today_up_traffic(state.today_net_bytes.0),
        format_today_down_traffic(state.today_net_bytes.1)
    )
}


pub fn apply_metrics(ui: &crate::Overlay, state: &mut OverlayState) {


    let skin = &state.skin;
    let is_bubble = skin.layout == "bubble";
    let skin_label = parse_color(&skin.label_color).unwrap_or(Color::from_rgb_u8(0x3a, 0x4a, 0x36));
    let text_color = if is_bubble {
        skin_label
    } else {
        Color::from_rgb_u8(0x1e, 0x1e, 0x2e)
    };
    let label_color = if is_bubble {
        skin_label.with_alpha(0.72)
    } else {
        Color::from_rgb_u8(0x6e, 0x6e, 0x78)
    };
    let hb_gray = if is_bubble {
        skin_label.with_alpha(0.62)
    } else {
        Color::from_rgb_u8(0x8a, 0x8a, 0x92)
    };
    let event_neutral = hb_gray;

    ui.set_skin_width(skin.width as f32);
    ui.set_skin_height(skin.height as f32);
    ui.set_text_size(skin.font_size as f32);
    ui.set_skin_bg(Brush::SolidColor(
        parse_color(&skin.background_color).unwrap_or(Color::from_rgb_u8(0xff, 0xff, 0xff)),
    ));
    ui.set_skin_border_color(
        parse_color(&skin.border_color).unwrap_or(Color::from_rgb_u8(0xc0, 0xc0, 0xc0)),
    );
    ui.set_skin_border_radius(skin.border_radius as f32);
    ui.set_label_color(label_color);
    ui.set_cpu_color(text_color);
    ui.set_mem_color(text_color);
    ui.set_event_color(event_count_color(state.today_event_count, event_neutral));
    ui.set_gpu_color(text_color);
    ui.set_net_color(text_color);
    ui.set_hb_color(hb_gray);


    let mascot_key = skin
        .mascot_file
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    if state.mascot_key != mascot_key {
        state.mascot_key = mascot_key.clone();
        state.mascot_image = if mascot_key.is_empty() {
            None
        } else {
            slint::Image::load_from_path(std::path::Path::new(&mascot_key)).ok()
        };
    }
    match &state.mascot_image {
        Some(img) => {
            ui.set_mascot_visible(true);
            ui.set_mascot_image(img.clone());
        }
        None => ui.set_mascot_visible(false),
    }


    let (text, color) = format_service_status(state.service_health);
    ui.set_service_status(text);
    ui.set_service_status_color(color);
    ui.set_service_line_tip(SharedString::from(format_service_line_tip(state)));


    match &state.last_summary {
        Some(s) => {
            ui.set_cpu_value(SharedString::from(format_percent(s.cpu_usage_percent)));
            ui.set_mem_value(SharedString::from(format_percent(s.mem_usage_percent)));
            ui.set_cpu_color(cpu_usage_color(s.cpu_usage_percent, text_color));
            ui.set_mem_color(memory_usage_color(s.mem_usage_percent, text_color));
            ui.set_net_send_value(SharedString::from(
                format_bps(s.net_sent_bps).trim().to_string(),
            ));
            ui.set_net_recv_value(SharedString::from(
                format_bps(s.net_recv_bps).trim().to_string(),
            ));
            ui.set_gpu_value(SharedString::from(format_gpu_value(s.gpu_usage_percent)));
            ui.set_gpu_color(if s.gpu_usage_percent.is_some_and(f32::is_finite) {
                text_color
            } else {
                hb_gray
            });

        }
        None => {
            ui.set_cpu_value(SharedString::from("--"));
            ui.set_mem_value(SharedString::from("--"));
            ui.set_net_send_value(SharedString::from("--"));
            ui.set_net_recv_value(SharedString::from("--"));
            ui.set_gpu_value(SharedString::from("--"));
            ui.set_cpu_color(text_color);
            ui.set_mem_color(text_color);
            ui.set_gpu_color(hb_gray);
        }
    }


    ui.set_net_today_up(SharedString::from(format_today_up_traffic(
        state.today_net_bytes.0,
    )));
    ui.set_net_today_down(SharedString::from(format_today_down_traffic(
        state.today_net_bytes.1,
    )));

    let (net_up_tip, net_down_tip) = format_traffic_tips(state);
    ui.set_net_up_tip(SharedString::from(net_up_tip));
    ui.set_net_down_tip(SharedString::from(net_down_tip));


    ui.set_event_count(SharedString::from(format_event_count(state.today_event_count)));
    ui.set_event_color(event_count_color(state.today_event_count, event_neutral));
    ui.set_bubble_tip(SharedString::from(format_bubble_tip(state)));


    ui.set_last_heartbeat(SharedString::from(format_heartbeat_short(
        state.last_heartbeat.as_deref(),
    )));


    ui.set_last_event(SharedString::from(format_last_event_text(
        state.last_event_at,
    )));
    ui.set_last_event_tip(SharedString::from(format_last_event_tip(state)));


    ui.set_show_gpu(false);


    ui.set_paused(state.paused);
}
