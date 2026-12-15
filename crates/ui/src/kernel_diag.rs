// C7: 诊断引擎已下沉到 find_stutter_core::resource_diag，供 GUI 弹窗与 CLI 共用同一套归因逻辑。
// 本模块只做「UI 侧类型 → 引擎类型」的转换，不再持有第二份判定规则。

pub use find_stutter_core::resource_diag::{
    ActionCategory, DiagFinding, DriverOwner, OverallVerdict, PoolSnapshot, PoolTagEntry,
    SystemDiagReport, SystemHandleStatus, SystemHandleTrend, format_count_short,
    is_process_handle_high, is_system_kernel_process, query_driver_owners,
};

use crate::process_list::{ProcessRow, SystemMemSummary};

// C7: 把进程列表行裁剪成诊断引擎需要的字段，避免引擎依赖 UI 结构
fn to_diag_process(row: &ProcessRow) -> find_stutter_core::resource_diag::DiagProcess {
    find_stutter_core::resource_diag::DiagProcess {
        pid: row.pid,
        name: row.name.clone(),
        handle_count: row.handle_count,
        thread_count: row.thread_count,
    }
}

fn to_pool_snapshot(summary: SystemMemSummary) -> PoolSnapshot {
    PoolSnapshot {
        total: summary.total,
        available: summary.available,
        paged: summary.paged,
        nonpaged: summary.nonpaged,
        handles: summary.handles,
    }
}

// C7: GUI 弹窗入口 —— 采集真实内核池/句柄/服务数据并生成归因报告
pub fn collect_live_diagnosis(
    summary: Option<SystemMemSummary>,
    rows: &[ProcessRow],
    sys_status: Option<&SystemHandleStatus>,
    base_handle_threshold: u32,
) -> SystemDiagReport {
    let processes: Vec<_> = rows.iter().map(to_diag_process).collect();
    find_stutter_core::resource_diag::collect_live_diagnosis(
        summary.map(to_pool_snapshot),
        &processes,
        sys_status,
        base_handle_threshold,
    )
}
