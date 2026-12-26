#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]


#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> anyhow::Result<()> {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // 单 exe 发行:SCM 以 service-scm 拉起本 exe 的服务副本 → 进 SCM dispatcher（固定库，不带 --db）;
    // 服务子命令(install/start/stop/status/...) → 服务管理模式
    if let Some(first) = raw_args.first() {
        let f = first.to_string_lossy();
        if f == "service-scm" {
            // SCM dispatcher 入口(SCM launch_arguments 固定为 service-scm，服务内部强制 default_db_path())
            let rest: Vec<std::ffi::OsString> = raw_args[1..].to_vec();
            return find_stutter_service::service_scm_dispatch(rest);
        }
        let fs: &str = &f;
        if matches!(
            fs,
            "service-install"
                | "service-uninstall"
                | "service-start"
                | "service-stop"
                | "service-status"
                | "service-install-start"
                | "service-restart"
        ) {
            return find_stutter_service::service_cmd_dispatch(&f, &raw_args[1..]);
        }
    }
    // C3: 静默运行会话级常驻提权进程终止助手，退出时随宿主 GUI 自动销毁
    if find_stutter_core::process_control::run_elevated_helper_from_args(&raw_args) {
        return Ok(());
    }

    if let Some(first) = raw_args.first()
        && first != "run" {
            find_stutter_ui::window::attach_parent_console_for_cli();
        }


    let cli = find_stutter::parse_args();

    match find_stutter::dispatch(&cli)? {
        find_stutter::DispatchOutcome::LaunchGui => {


            find_stutter_ui::window::hide_console_for_gui();
            find_stutter_ui::run()
        }
        find_stutter::DispatchOutcome::Done => Ok(()),
    }
}
