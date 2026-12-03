#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use find_stutter_ui::run;

fn main() -> anyhow::Result<()> {


    run()
}
