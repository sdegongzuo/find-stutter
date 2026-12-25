// C7: 无头系统资源诊断 —— 与进程详情弹窗共用 find_stutter_core::resource_diag 同一套归因逻辑，
// 不拉起 GUI，供 Agent 与命令行直接读取系统内核池/System 句柄的归因与处置建议。
use find_stutter_core::resource_diag::{
    ActionCategory, DiagFinding, DiagProcess, PoolSnapshot, SystemDiagReport, SystemHandleTrend,
    collect_live_diagnosis, is_system_kernel_process,
};
use serde_json::{json, Value};

pub fn snapshot_pool() -> Option<PoolSnapshot> {
    let stats = find_stutter_core::win32::system_memory_stats()?;
    let pool = find_stutter_core::win32::kernel_pool_sample()?;
    Some(PoolSnapshot {
        total: stats.total_bytes,
        available: stats.available_bytes,
        paged: pool.paged_bytes,
        nonpaged: pool.nonpaged_bytes,
        handles: pool.handle_count,
    })
}

// C7: 进程表直接取自系统进程快照，拿到 System 的句柄/线程数与普通进程高句柄项
pub fn snapshot_processes() -> Vec<DiagProcess> {
    let mut buf = Vec::new();
    find_stutter_core::win32::process_table_snapshot(&mut buf)
        .into_iter()
        .map(|p| DiagProcess {
            pid: p.pid,
            name: p.name,
            handle_count: Some(p.handle_count),
            thread_count: Some(p.thread_count),
        })
        .collect()
}

fn finding_json(f: &DiagFinding) -> Value {
    json!({
        "title": f.title,
        "metric": f.metric,
        "category": f.category.badge(),
        "category_code": f.category.code(),
        "action_text": f.action_text,
        // C7: 明确告知这一项是否能在弹窗内直接处理，以及走哪个动作
        "can_handle_inline": f.category != ActionCategory::RebootOnly && f.category != ActionCategory::SystemCache,
        "reload_driver": f.reload_driver,
        "restart_services": f.restart_services,
        "restart_label": f.restart_label,
        "locate_filter": f.locate_filter,
    })
}

pub fn report_json(report: &SystemDiagReport) -> Value {
    json!({
        "summary_line": report.summary_line,
        "verdict": {
            "level": report.verdict.level,
            "headline": report.verdict.headline,
            "detail": report.verdict.detail,
        },
        "findings": report.findings.iter().map(finding_json).collect::<Vec<_>>(),
        "hidden_findings": report.hidden_findings,
        "handle_breakdown": report.handle_breakdown,
        "plain_text": report.plain_text,
    })
}

// C7: 当前这一刻的诊断（无历史趋势，只按当前值判定）
pub fn live_report() -> SystemDiagReport {
    let summary = snapshot_pool();
    let rows = snapshot_processes();
    let base_threshold = find_stutter_core::Config::load_or_default("config.toml").detection.handle_leak_threshold;
    let sys_handles = rows
        .iter()
        .find(|r| is_system_kernel_process(r.pid, &r.name))
        .and_then(|r| r.handle_count);
    let status = sys_handles.map(|h| {
        let trend = SystemHandleTrend::default();
        trend.assess(h, rows.len(), base_threshold)
    });
    collect_live_diagnosis(summary, &rows, status.as_ref(), base_threshold)
}

pub fn diagnose_json() -> (Value, i32) {
    let report = live_report();
    let mut v = report_json(&report);
    let now = chrono::Utc::now().to_rfc3339();
    if let Some(obj) = v.as_object_mut() {
        obj.insert("timestamp".into(), json!(now));
        obj.insert("source".into(), json!("find-stutter diagnose"));
        // C2: 稳定自描述字段，Agent 直接读取分析
        obj.insert("schema".into(), json!("find-stutter.diagnose.v1"));
    }
    (v, exit_code(&report))
}

pub fn exit_code(report: &SystemDiagReport) -> i32 {
    // 0 正常；2 已定位到需处理的内核池/句柄压力（Agent 可据此分支）
    if report.verdict.level > 0 { 2 } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use find_stutter_core::resource_diag::{build_diagnosis_report_with_owners, PoolTagEntry};
    use std::collections::HashMap;

    // C7: 无头诊断必须能在没有界面时生成完整归因与处置建议，且在空载洁净系统上也不崩溃
    #[cfg(windows)]
    #[test]
    fn c7_headless_diagnose_produces_attribution_and_actions() {
        let live = live_report();
        assert!(!live.summary_line.is_empty());
        assert!(!live.handle_breakdown.is_empty());
        let live_json = report_json(&live);
        assert!(live_json["findings"].is_array());
        assert!(live_json["verdict"]["headline"].is_string());

        let gib = 1u64 << 30;
        let synthetic = build_diagnosis_report_with_owners(
            Some(PoolSnapshot {
                total: 32 * gib,
                available: 12 * gib,
                paged: 3 * gib,
                nonpaged: gib,
                handles: 180_000,
            }),
            &[PoolTagEntry {
                tag: "Vi54".into(),
                paged_bytes: 2 * gib,
                nonpaged_bytes: 0,
                paged_live_allocs: 20_000,
                nonpaged_live_allocs: 0,
                driver_file: Some("dxgmms2.sys".into()),
            }],
            &[("File".into(), 6000), ("Event".into(), 4000)],
            &[
                DiagProcess {
                    pid: 4,
                    name: "System".into(),
                    handle_count: Some(12_000),
                    thread_count: Some(200),
                },
                DiagProcess {
                    pid: 4242,
                    name: "leaky.exe".into(),
                    handle_count: Some(15_000),
                    thread_count: Some(40),
                },
            ],
            &HashMap::new(),
            None,
            10_000,
            &HashMap::new(),
        );
        assert!(!synthetic.findings.is_empty(), "高内核池/高句柄场景应生成至少一条归因条目");
        assert_eq!(exit_code(&synthetic), 2);
        let json = report_json(&synthetic);
        assert!(json["findings"].as_array().is_some_and(|a| !a.is_empty()));
        assert!(json["verdict"]["headline"].is_string());
    }
}
