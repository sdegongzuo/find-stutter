use crate::types::{CauseKind, ProcessBrief, StutterEvent, WindowsEventRecord};


pub const WIN_EVENT_WHITELIST: &[(&str, &str, u32, CauseKind)] = &[

    ("System", "Display", 4101, CauseKind::DriverTimeout),

    ("System", "disk", 7, CauseKind::DiskIoError),
    ("System", "disk", 51, CauseKind::DiskIoError),
    ("System", "disk", 153, CauseKind::DiskIoError),

    ("System", "Microsoft-Windows-Kernel-Power", 41, CauseKind::HardwareError),

    ("System", "Service Control Manager", 7031, CauseKind::ServiceCrash),
    ("System", "Service Control Manager", 7034, CauseKind::ServiceCrash),

    ("System", "Microsoft-Windows-WHEA-Logger", 0, CauseKind::HardwareError),
];


pub fn map_win_event(ev: &WindowsEventRecord) -> Option<CauseKind> {
    for (channel, provider_kw, id, kind) in WIN_EVENT_WHITELIST {
        if ev.channel == *channel
            && ev.provider.contains(provider_kw)
            && (*id == 0 || ev.win_event_id == *id)
        {
            return Some(*kind);
        }
    }
    None
}


pub fn is_whitelisted_win_event(ev: &WindowsEventRecord) -> bool {
    map_win_event(ev).is_some()
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandleTrend {
    None,
    High,
    Leak,
}


fn handle_trend(
    history: &[u32],
    current: u32,
    abs_threshold: u32,
    growth_threshold: u32,
) -> HandleTrend {
    let values = if history.is_empty() {
        std::slice::from_ref(&current)
    } else {
        history
    };
    let max = values.iter().copied().max().unwrap_or(0);
    if max <= abs_threshold {
        return HandleTrend::None;
    }
    let n = values.len();
    if n < 2 {

        return HandleTrend::High;
    }
    let half = n / 2;
    let first: f64 = values[..half].iter().map(|&v| v as f64).sum::<f64>() / half as f64;
    let second: f64 = values[half..].iter().map(|&v| v as f64).sum::<f64>() / (n - half) as f64;
    if second - first >= growth_threshold as f64 {
        HandleTrend::Leak
    } else {
        HandleTrend::High
    }
}
pub fn enrich_software_causes(
    culprits: &[ProcessBrief],
    win_events: &[WindowsEventRecord],
    handle_history: &std::collections::HashMap<u32, Vec<u32>>,
    handle_leak_threshold: u32,
    handle_growth_threshold: u32,
    gdi_leak_threshold: u32,
) -> Vec<CauseKind> {
    let mut out: Vec<CauseKind> = Vec::new();
    let mut push_once = |k: CauseKind| {
        if !out.contains(&k) {
            out.push(k);
        }
    };
    for c in culprits {

        let history = handle_history.get(&c.pid).map(|v| v.as_slice()).unwrap_or(&[]);
        match handle_trend(
            history,
            c.handle_count.unwrap_or(0),
            handle_leak_threshold,
            handle_growth_threshold,
        ) {
            HandleTrend::Leak => push_once(CauseKind::ProcessHandleLeak),
            HandleTrend::High => push_once(CauseKind::HandleHigh),
            HandleTrend::None => {}
        }
        let gdi_user = c.gdi_objects.unwrap_or(0) as u64 + c.user_objects.unwrap_or(0) as u64;
        if gdi_user > gdi_leak_threshold as u64 {
            push_once(CauseKind::GdiObjectLeak);
        }
    }
    for ev in win_events {
        if let Some(kind) = map_win_event(ev) {
            push_once(kind);
        }
    }
    out.sort_by_key(|k| k.software_priority().unwrap_or(99));
    out
}


pub fn software_cause_text(kind: CauseKind, culprits: &[ProcessBrief]) -> String {
    match kind {
        CauseKind::HandleHigh => {
            let p = culprits
                .iter()
                .filter(|c| c.handle_count.unwrap_or(0) > 0)
                .max_by_key(|c| c.handle_count.unwrap_or(0));
            match p {
                Some(c) => format!("句柄数偏高: {} {} 句柄（无增长趋势）", c.name, c.handle_count.unwrap_or(0)),
                None => "句柄数偏高 (进程句柄数高但无增长)".to_string(),
            }
        }
        CauseKind::ProcessHandleLeak => {
            let p = culprits
                .iter()
                .filter(|c| c.handle_count.unwrap_or(0) > 0)
                .max_by_key(|c| c.handle_count.unwrap_or(0));
            match p {
                Some(c) => format!("句柄泄漏: {} {} 句柄", c.name, c.handle_count.unwrap_or(0)),
                None => "句柄泄漏 (进程句柄数超阈值)".to_string(),
            }
        }
        CauseKind::GdiObjectLeak => {
            let p = culprits
                .iter()
                .filter(|c| c.gdi_objects.unwrap_or(0) + c.user_objects.unwrap_or(0) > 0)
                .max_by_key(|c| c.gdi_objects.unwrap_or(0) as u64 + c.user_objects.unwrap_or(0) as u64);
            match p {
                Some(c) => format!("GDI 对象泄漏: {} GDI{}+USER{}", c.name, c.gdi_objects.unwrap_or(0), c.user_objects.unwrap_or(0)),
                None => "GDI 对象泄漏 (GDI/USER 对象超阈值)".to_string(),
            }
        }
        CauseKind::DriverTimeout => "显卡驱动 TDR 超时 (Display 4101)".to_string(),
        CauseKind::ServiceCrash => "服务崩溃 (SCM 7031/7034)".to_string(),
        CauseKind::DiskIoError => "磁盘 IO 错误 (disk 7/51/153)".to_string(),
        CauseKind::HardwareError => "硬件错误 (Kernel-Power/WHEA)".to_string(),
        _ => format!("{:?}", kind),
    }
}


pub fn merge_software_causes(mut ev: StutterEvent, sw: Vec<CauseKind>) -> StutterEvent {
    if sw.is_empty() {
        return ev;
    }

    let mut fresh: Vec<CauseKind> = Vec::new();
    for k in sw {
        if k == CauseKind::HandleHigh {
            continue;
        }
        if !ev.cause_kinds.contains(&k) && !fresh.contains(&k) {
            fresh.push(k);
        }
    }
    if fresh.is_empty() {
        return ev;
    }
    for k in &fresh {
        ev.causes.push(software_cause_text(*k, &ev.culprits));
    }
    // C29, C2: 合并时必须保留原事件中已有的软件/驱动主因（如 DriverTimeout/DiskIoError），不得被其他并发软件告警抹除
    let mut software: Vec<CauseKind> = ev
        .cause_kinds
        .iter()
        .copied()
        .filter(|k| k.is_software() && *k != CauseKind::HandleHigh)
        .collect();
    for k in fresh {
        if !software.contains(&k) {
            software.push(k);
        }
    }
    software.sort_by_key(|k| k.software_priority().unwrap_or(99));
    let mut resource: Vec<CauseKind> = ev
        .cause_kinds
        .iter()
        .copied()
        .filter(|k| !k.is_software())
        .collect();
    resource.retain(|k| !software.contains(k));
    ev.cause_kinds = software.into_iter().chain(resource).collect();

    if let Some(top) = ev.cause_kinds.iter().find(|k| **k != CauseKind::HandleHigh) {
        ev.primary_cause = Some(*top);
    }
    ev
}

#[cfg(test)]
mod tests {
    use super::*;

    // C29, C2: 直接捕获的显卡驱动 TDR 与其他软件告警并发时，合并逻辑不得抹除原 DriverTimeout 主因
    #[test]
    fn c29_c2_merge_software_causes_preserves_existing_driver_timeout() {
        let ev = StutterEvent {
            causes: vec!["显卡驱动 TDR 超时 (Display 4101)".into()],
            cause_kinds: vec![CauseKind::DriverTimeout],
            primary_cause: Some(CauseKind::DriverTimeout),
            ..Default::default()
        };
        let merged = merge_software_causes(ev, vec![CauseKind::ServiceCrash]);
        assert_eq!(merged.primary_cause, Some(CauseKind::DriverTimeout));
        assert!(merged.cause_kinds.contains(&CauseKind::DriverTimeout));
        assert!(merged.cause_kinds.contains(&CauseKind::ServiceCrash));
        assert_eq!(
            CauseKind::from_cause("显卡驱动 TDR 超时 (Display 4101)"),
            Some(CauseKind::DriverTimeout)
        );
    }
}
