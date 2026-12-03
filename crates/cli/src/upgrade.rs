use std::path::PathBuf;
use std::time::Duration;

use crate::elevate::{self, ElevateOutcome};


const ELEVATE_TIMEOUT: Duration = Duration::from_secs(30);


#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeStep {

    StopService,

    BuildRelease,

    InstallStart,

    VerifyStatus,
}

impl UpgradeStep {

    pub fn describe(&self) -> &'static str {
        match self {
            UpgradeStep::StopService => "停服（UAC 提权：find-stutter-service stop）",
            UpgradeStep::BuildRelease => "构建（rtk cargo build --release）",
            UpgradeStep::InstallStart => "重装启动（UAC 提权：find-stutter-service install-start）",
            UpgradeStep::VerifyStatus => "校验（find-stutter-service status 退出码 0 = Running）",
        }
    }
}


#[derive(Debug, Clone)]
pub struct UpgradePlan {
    pub service_exe: PathBuf,
    pub rtk: PathBuf,
    pub repo_root: PathBuf,
    pub steps: Vec<UpgradeStep>,
}


pub fn find_rtk() -> Option<PathBuf> {

    let which = if cfg!(windows) { "where" } else { "which" };
    if let Ok(out) = std::process::Command::new(which).arg("rtk").output() {
        if out.status.success() {
            if let Some(line) = String::from_utf8_lossy(&out.stdout).lines().next() {
                let p = PathBuf::from(line.trim());
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }

    let fallback = PathBuf::from(r"D:\app\cargo\bin\rtk.exe");
    if fallback.is_file() {
        Some(fallback)
    } else {
        None
    }
}


pub fn find_repo_root() -> PathBuf {
    if let Ok(me) = std::env::current_exe() {
        for dir in me.ancestors() {
            let manifest = dir.join("Cargo.toml");
            if manifest.is_file() {
                if let Ok(content) = std::fs::read_to_string(&manifest) {
                    if content.contains("[workspace]") {
                        return dir.to_path_buf();
                    }
                }
            }
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}


pub fn find_service_exe() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(me) = std::env::current_exe() {
        if let Some(dir) = me.parent() {
            candidates.push(dir.join("find-stutter-service.exe"));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("find-stutter-service.exe"));
    }
    let which = if cfg!(windows) { "where" } else { "which" };
    if let Ok(out) = std::process::Command::new(which).arg("find-stutter-service").output() {
        if out.status.success() {
            if let Some(line) = String::from_utf8_lossy(&out.stdout).lines().next() {
                candidates.push(PathBuf::from(line.trim()));
            }
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}


pub fn plan_upgrade(
    no_build: bool,
    rtk_override: Option<PathBuf>,
    service_exe_override: Option<PathBuf>,
    repo_root_override: Option<PathBuf>,
) -> anyhow::Result<UpgradePlan> {
    let rtk = rtk_override
        .or_else(find_rtk)
        .ok_or_else(|| anyhow::anyhow!(
            "找不到 rtk：PATH 中无 rtk，回退位置 D:\\app\\cargo\\bin\\rtk.exe 也不存在。\
             请检查 PATH 或 rtk 安装位置后重试（本项目要求所有 cargo 命令必须经 rtk 执行，见 AGENTS.md）"
        ))?;
    let service_exe = service_exe_override
        .or_else(find_service_exe)
        .ok_or_else(|| anyhow::anyhow!("找不到 find-stutter-service.exe（exe 同目录 / CWD / PATH 均无；请先构建）"))?;
    let repo_root = repo_root_override.unwrap_or_else(find_repo_root);

    let mut steps = vec![UpgradeStep::StopService];
    if !no_build {
        steps.push(UpgradeStep::BuildRelease);
    }
    steps.push(UpgradeStep::InstallStart);
    steps.push(UpgradeStep::VerifyStatus);

    Ok(UpgradePlan {
        service_exe,
        rtk,
        repo_root,
        steps,
    })
}


pub fn run_upgrade(plan: &UpgradePlan) -> anyhow::Result<bool> {
    for step in &plan.steps {
        eprintln!("[upgrade] {}", step.describe());
    }
    for step in &plan.steps {
        match step {
            UpgradeStep::StopService => {
                let out = elevate::spawn_elevated_and_wait(
                    &plan.service_exe,
                    &["stop"],
                    ELEVATE_TIMEOUT,
                );
                eprintln!("[upgrade] stop 提权结果: {}", out.message());
                match out {
                    ElevateOutcome::Ok(_) => {}
                    ElevateOutcome::UacDenied => {
                        anyhow::bail!("UAC 被拒绝，升级中止（服务未停止）");
                    }
                    other => {


                        eprintln!("[upgrade] 停服未确认成功（{}），继续尝试构建", other.message());
                    }
                }
            }
            UpgradeStep::BuildRelease => {


                let status = std::process::Command::new(&plan.rtk)
                    .args(["cargo", "build", "--release"])
                    .current_dir(&plan.repo_root)
                    .status();
                match status {
                    Ok(s) if s.success() => {
                        eprintln!("[upgrade] 构建完成");
                    }
                    Ok(s) => {
                        anyhow::bail!("构建失败（exit={:?}，报错见上方构建输出）", s.code());
                    }
                    Err(e) => {
                        anyhow::bail!("启动 rtk 失败（{}）：{}", plan.rtk.display(), e);
                    }
                }
            }
            UpgradeStep::InstallStart => {
                let out = elevate::spawn_elevated_and_wait(
                    &plan.service_exe,
                    &["install-start"],
                    ELEVATE_TIMEOUT,
                );
                eprintln!("[upgrade] install-start 提权结果: {}", out.message());
                if !out.is_ok() {
                    anyhow::bail!("重装启动失败：{}", out.message());
                }
            }
            UpgradeStep::VerifyStatus => {

                let code = std::process::Command::new(&plan.service_exe)
                    .arg("status")
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .output()
                    .map(|o| o.status.code().unwrap_or(-1));
                match code {
                    Ok(0) => {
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
