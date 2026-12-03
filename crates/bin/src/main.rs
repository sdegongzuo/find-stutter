#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]


#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> anyhow::Result<()> {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // C3: 静默运行会话级常驻提权进程终止助手，退出时随宿主 GUI 自动销毁
    if find_stutter_core::process_control::run_elevated_helper_from_args(&raw_args) {
        return Ok(());
    }

    if let Some(first) = raw_args.first() {
        if first != "run" {
            find_stutter_ui::window::attach_parent_console_for_cli();
        }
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
