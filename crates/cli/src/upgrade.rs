use std::path::PathBuf;
use std::time::Duration;

use crate::elevate::{self, ElevateOutcome};

const ELEVATE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeStep {
    BuildRelease,

    InstallStart,

    VerifyStatus,
}

impl UpgradeStep {
    pub fn describe(&self) -> &'static str {
        match self {
            UpgradeStep::BuildRelease => "构建（cargo build --release）",
            UpgradeStep::InstallStart => {
                "停服、替换副本并重启服务（单次 UAC 提权：find-stutter service-install-start）"
            }
            UpgradeStep::VerifyStatus => "校验（find-stutter service-status 退出码 0 = Running）",
        }
    }
}

#[derive(Debug, Clone)]
pub struct UpgradePlan {
    pub service_exe: PathBuf,
    pub repo_root: PathBuf,
    pub steps: Vec<UpgradeStep>,
}

pub fn find_repo_root() -> PathBuf {
    if let Ok(me) = std::env::current_exe() {
        for dir in me.ancestors() {
            let manifest = dir.join("Cargo.toml");
            if manifest.is_file()
                && let Ok(content) = std::fs::read_to_string(&manifest)
                && content.contains("[workspace]")
            {
                return dir.to_path_buf();
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn find_service_exe() -> Option<PathBuf> {
    // 单 exe 发行:服务操作都通过主 exe 自调用的 service-* 子命令完成
    std::env::current_exe().ok().filter(|p| p.is_file())
}

pub fn plan_upgrade(
    no_build: bool,
    service_exe_override: Option<PathBuf>,
    repo_root_override: Option<PathBuf>,
) -> anyhow::Result<UpgradePlan> {
    let service_exe = service_exe_override
        .or_else(find_service_exe)
        .ok_or_else(|| anyhow::anyhow!("无法定位主程序自身（current_exe 失败）"))?;
    let repo_root = repo_root_override.unwrap_or_else(find_repo_root);

    let mut steps = Vec::new();
    if !no_build {
        steps.push(UpgradeStep::BuildRelease);
    }
    steps.push(UpgradeStep::InstallStart);
    steps.push(UpgradeStep::VerifyStatus);

    Ok(UpgradePlan {
        service_exe,
        repo_root,
        steps,
    })
}

pub fn run_upgrade(plan: &UpgradePlan) -> anyhow::Result<bool> {
    let mut exe = plan.service_exe.clone();
    let db = crate::query::db_path_from_config();
    for step in &plan.steps {
        eprintln!("[upgrade] {}", step.describe());
    }
    for step in &plan.steps {
        match step {
            UpgradeStep::BuildRelease => {
                let build = std::process::Command::new("cargo")
                    .args([
                        "build",
                        "--release",
                        "--bin",
                        "find-stutter",
                        "--message-format=json-render-diagnostics",
                    ])
                    .current_dir(&plan.repo_root)
                    .stderr(std::process::Stdio::inherit())
                    .output()?;
                anyhow::ensure!(build.status.success(), "构建失败 {}", build.status);
                exe = build
                    .stdout
                    .split(|b| *b == b'\n')
                    .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
                    .find_map(|v| {
                        if v["reason"] == "compiler-artifact"
                            && v["target"]["name"] == "find-stutter"
                        {
                            v["executable"].as_str().map(PathBuf::from)
                        } else {
                            None
                        }
                    })
                    .ok_or_else(|| anyhow::anyhow!("未找到本次构建产物"))?;
            }
            UpgradeStep::InstallStart => {
                let mut args: Vec<String> = vec![
                    "service-install-start".to_string(),
                    "--db".to_string(),
                    db.clone(),
                ];
                if let Some(sid) = find_stutter_core::security::current_user_sid_string() {
                    args.push("--owner-sid".to_string());
                    args.push(sid);
                }
                let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                let out = elevate::spawn_elevated_and_wait(
                    &exe,
                    &refs,
                    ELEVATE_TIMEOUT,
                );
                eprintln!("[upgrade] install-start 提权结果: {}", out.message());
                match out {
                    ElevateOutcome::Ok(0) => {}
                    ElevateOutcome::UacDenied => {
                        anyhow::bail!("UAC 被拒绝，升级中止");
                    }
                    other => {
                        anyhow::bail!("重装启动失败：{}", other.message());
                    }
                }
            }
            UpgradeStep::VerifyStatus => {
                let code = std::process::Command::new(&exe)
                    .arg("service-status")
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .output()
                    .map(|o| o.status.code().unwrap_or(-1));
                match code {
                    Ok(0) => {
                        anyhow::ensure!(
                            elevate::service_copy_matches(&exe),
                            "服务副本与构建产物不一致"
                        );
                        let expected = elevate::service_copy_path();
                        find_stutter_core::service_check::verify_service_running(
                            &expected,
                            std::path::Path::new(&db),
                        )?;
                        find_stutter_core::migration::verify_service_database(
                            std::path::Path::new(&db),
                            None,
                        )?;
                        eprintln!("[upgrade] 校验通过：服务 Running");
                        return Ok(true);
                    }
                    Ok(c) => anyhow::bail!("校验失败：status 退出码 {}（非 Running）", c),
                    Err(e) => anyhow::bail!("校验失败：status 调用失败 {}", e),
                }
            }
        }
    }
    Ok(true)
}
