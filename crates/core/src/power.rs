// C31, C32: Windows 现代待机（S0）/ 休眠挂起恢复与插电/电池供电状态监听及零唤醒阻塞门控。

use std::ffi::c_void;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
use windows::Win32::System::Power::{
    DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, GetSystemPowerStatus, HPOWERNOTIFY, POWERBROADCAST_SETTING,
    PowerRegisterSuspendResumeNotification, PowerSettingRegisterNotification,
    PowerSettingUnregisterNotification, PowerUnregisterSuspendResumeNotification,
    SYSTEM_POWER_STATUS,
};
use windows::Win32::System::SystemServices::GUID_ACDC_POWER_SOURCE;
use windows::Win32::UI::WindowsAndMessaging::{
    DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
    PBT_POWERSETTINGCHANGE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Elapsed,
    ResumedFromBlock,
    Stopped,
}

// C32: 持久化的卡顿高频探针偏好（默认开启且仅插电启用）
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProbePrefs {
    #[serde(default = "default_true", rename = "stutter_probe_enabled")]
    pub enabled: bool,
    #[serde(default = "default_true", rename = "stutter_probe_ac_only")]
    pub ac_only: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ProbePrefs {
    fn default() -> Self {
        Self {
            enabled: true,
            ac_only: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbePolicy {
    pub enabled: bool,
    pub ac_only: bool,
    pub clean_paused: bool,
}

impl Default for ProbePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            ac_only: true,
            clean_paused: false,
        }
    }
}

// C32: 服务侧持久化探针开关偏好到受保护数据目录的 service_prefs.json，缺省为「开启且仅插电启用」
pub fn read_persisted_probe_prefs(db_path: &Path) -> ProbePrefs {
    let pref_path = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("service_prefs.json");
    read_persisted_probe_prefs_file(&pref_path)
}

pub fn write_persisted_probe_prefs(db_path: &Path, prefs: &ProbePrefs) -> anyhow::Result<()> {
    let dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    let path = dir.join("service_prefs.json");
    let tmp = dir.join("service_prefs.json.tmp");
    let json = serde_json::to_string_pretty(prefs)?;
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

pub fn read_persisted_probe_prefs_file(pref_path: &Path) -> ProbePrefs {
    std::fs::read_to_string(pref_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<ProbePrefs>(&raw).ok())
        .unwrap_or_default()
}

pub struct PowerGate {
    suspended: AtomicBool,
    on_battery: AtomicBool,
    stopped: AtomicBool,
    gate: (Mutex<u64>, Condvar),
    on_change: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl PowerGate {
    pub fn new(initial_on_battery: bool) -> Arc<Self> {
        Arc::new(Self {
            suspended: AtomicBool::new(false),
            on_battery: AtomicBool::new(initial_on_battery),
            stopped: AtomicBool::new(false),
            gate: (Mutex::new(0), Condvar::new()),
            on_change: Mutex::new(None),
        })
    }

    // C31, C32: 启动 Windows 电源与现代待机回调监听，返回共享门控与自动反注册守卫
    pub fn start_monitor() -> (Arc<Self>, PowerMonitorGuard) {
        let gate = Self::new(query_on_battery());
        let guard = PowerMonitorGuard::register(Arc::clone(&gate));
        (gate, guard)
    }

    pub fn set_on_change(&self, cb: impl Fn() + Send + Sync + 'static) {
        *self.on_change.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(cb));
    }

    pub fn in_standby(&self) -> bool {
        self.suspended.load(Ordering::Acquire)
    }

    pub fn on_battery(&self) -> bool {
        self.on_battery.load(Ordering::Acquire)
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.notify();
    }

    pub fn notify(&self) {
        let (lock, cvar) = &self.gate;
        let mut epoch = lock.lock().unwrap_or_else(|e| e.into_inner());
        *epoch = epoch.wrapping_add(1);
        cvar.notify_all();
    }

    fn fire_on_change(&self) {
        let guard = self.on_change.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cb) = guard.as_ref() {
            cb();
        }
    }

    // C31: 收到现代待机/休眠挂起或唤醒恢复通知时更新待机态并立刻唤醒等待线程
    pub fn set_suspended(&self, suspended: bool) {
        let prev = self.suspended.swap(suspended, Ordering::AcqRel);
        if prev != suspended {
            self.notify();
            self.fire_on_change();
        }
    }

    // C32: 插电与电池切换时实时更新并通知探针启停
    pub fn set_on_battery(&self, on_battery: bool) {
        let prev = self.on_battery.swap(on_battery, Ordering::AcqRel);
        if prev != on_battery {
            self.notify();
            self.fire_on_change();
        }
    }

    // C31, C32, C33: 统一判定高频探针当前是否应当运行
    pub fn should_run_probe(&self, policy: ProbePolicy) -> bool {
        if self.is_stopped() || self.in_standby() || policy.clean_paused || !policy.enabled {
            return false;
        }
        if policy.ac_only && self.on_battery() {
            return false;
        }
        true
    }

    // C31, C32, C33: 当条件被阻塞（现代待机/电池暂停/纯净暂停/手动关闭）时无限期挂起零唤醒；正常态按 step 等待并可被中断
    pub fn wait_or_block<F>(&self, step: Duration, mut is_blocked: F) -> WaitOutcome
    where
        F: FnMut() -> bool,
    {
        let (lock, cvar) = &self.gate;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_stopped() {
            return WaitOutcome::Stopped;
        }

        let mut was_blocked = false;
        while is_blocked() {
            was_blocked = true;
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            if self.is_stopped() {
                return WaitOutcome::Stopped;
            }
        }
        if was_blocked {
            return WaitOutcome::ResumedFromBlock;
        }

        let (mut guard, _) = cvar
            .wait_timeout(guard, step)
            .unwrap_or_else(|e| e.into_inner());
        if self.is_stopped() {
            return WaitOutcome::Stopped;
        }

        while is_blocked() {
            was_blocked = true;
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
            if self.is_stopped() {
                return WaitOutcome::Stopped;
            }
        }
        if was_blocked {
            WaitOutcome::ResumedFromBlock
        } else {
            WaitOutcome::Elapsed
        }
    }
}

// C32: 读取当前是否处于电池供电（ACLineStatus == 0 为电池，1 为插电，255 未知视作插电以兼容台式机）
pub fn query_on_battery() -> bool {
    let mut status = SYSTEM_POWER_STATUS::default();
    let ok = unsafe { GetSystemPowerStatus(&mut status).is_ok() };
    ok && status.ACLineStatus == 0
}

unsafe extern "system" fn suspend_resume_cb(
    context: *const c_void,
    event_type: u32,
    _setting: *const c_void,
) -> u32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if context.is_null() {
            return 0;
        }
        let gate = unsafe { &*(context as *const PowerGate) };
        match event_type {
            PBT_APMSUSPEND => gate.set_suspended(true),
            PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => gate.set_suspended(false),
            _ => {}
        }
        0
    }))
    .unwrap_or(0)
}

unsafe extern "system" fn power_setting_cb(
    context: *const c_void,
    event_type: u32,
    setting: *const c_void,
) -> u32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if context.is_null() || setting.is_null() || event_type != PBT_POWERSETTINGCHANGE {
            return 0;
        }
        let gate = unsafe { &*(context as *const PowerGate) };
        let pbs = unsafe { &*(setting as *const POWERBROADCAST_SETTING) };
        if pbs.DataLength < 4 {
            return 0;
        }
        let val = unsafe { std::ptr::read_unaligned(pbs.Data.as_ptr() as *const u32) };
        if pbs.PowerSetting == GUID_ACDC_POWER_SOURCE {
            gate.set_on_battery(val != 0);
        }
        0
    }))
    .unwrap_or(0)
}

pub struct PowerMonitorGuard {
    suspend_handle: Option<HPOWERNOTIFY>,
    acdc_handle: Option<HPOWERNOTIFY>,
    context_ptr: *const PowerGate,
}

unsafe impl Send for PowerMonitorGuard {}

impl PowerMonitorGuard {
    fn register(gate: Arc<PowerGate>) -> Self {
        let context_ptr = Arc::into_raw(gate);
        let suspend_params = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(suspend_resume_cb),
            Context: context_ptr as *mut c_void,
        };
        let setting_params = DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(power_setting_cb),
            Context: context_ptr as *mut c_void,
        };

        // C31: PowerRegisterSuspendResumeNotification 是 Windows 10/11 官方现代待机（S0ix）与传统休眠挂起/恢复通知接口
        let mut suspend_raw: *mut c_void = std::ptr::null_mut();
        let suspend_ok = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                HANDLE(
                    (&suspend_params as *const DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS) as *mut c_void,
                ),
                &mut suspend_raw,
            ) == ERROR_SUCCESS
        } && !suspend_raw.is_null();

        // C32: 监听 AC/DC 供电来源切换（插电/电池）
        let mut acdc_raw: *mut c_void = std::ptr::null_mut();
        let acdc_ok = unsafe {
            PowerSettingRegisterNotification(
                &GUID_ACDC_POWER_SOURCE,
                DEVICE_NOTIFY_CALLBACK,
                HANDLE(
                    (&setting_params as *const DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS) as *mut c_void,
                ),
                &mut acdc_raw,
            ) == ERROR_SUCCESS
        } && !acdc_raw.is_null();

        log::info!(
            "Windows 电源监听已注册: suspend_resume={} acdc={}",
            suspend_ok,
            acdc_ok
        );

        Self {
            suspend_handle: suspend_ok.then_some(HPOWERNOTIFY(suspend_raw as isize)),
            acdc_handle: acdc_ok.then_some(HPOWERNOTIFY(acdc_raw as isize)),
            context_ptr,
        }
    }
}

impl Drop for PowerMonitorGuard {
    fn drop(&mut self) {
        unsafe {
            if let Some(h) = self.acdc_handle.take() {
                let _ = PowerSettingUnregisterNotification(h);
            }
            if let Some(h) = self.suspend_handle.take() {
                let _ = PowerUnregisterSuspendResumeNotification(h);
            }
            if !self.context_ptr.is_null() {
                drop(Arc::from_raw(self.context_ptr));
                self.context_ptr = std::ptr::null();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    // C31: 进入 S0 现代待机/挂起后 wait_or_block 真正阻塞不定时醒来，退出待机立即返回 ResumedFromBlock
    #[test]
    fn c31_power_gate_blocks_during_s0_standby_and_resumes_immediately() {
        let gate = PowerGate::new(false);
        gate.set_suspended(true);
        assert!(gate.in_standby());

        let wakes = Arc::new(AtomicUsize::new(0));
        let gate_bg = Arc::clone(&gate);
        let wakes_bg = Arc::clone(&wakes);
        let handle = std::thread::spawn(move || {
            let out = gate_bg.wait_or_block(Duration::from_millis(20), || gate_bg.in_standby());
            wakes_bg.fetch_add(1, Ordering::SeqCst);
            out
        });

        std::thread::sleep(Duration::from_millis(80));
        assert_eq!(
            wakes.load(Ordering::SeqCst),
            0,
            "S0 待机期间不得在 20ms 步长到期时唤醒"
        );

        gate.set_suspended(false);
        assert!(!gate.in_standby());
        let outcome = handle.join().unwrap();
        assert_eq!(outcome, WaitOutcome::ResumedFromBlock);
    }

    // C32, C33: 仅插电模式在电池供电时停探针、插电恢复；手动关闭或纯净模式时同样停探针
    #[test]
    fn c32_c33_probe_policy_respects_battery_manual_toggle_and_clean_mode() {
        let gate = PowerGate::new(false);
        let default_policy = ProbePolicy::default();
        assert!(gate.should_run_probe(default_policy));

        gate.set_on_battery(true);
        assert!(!gate.should_run_probe(default_policy));
        assert!(gate.should_run_probe(ProbePolicy {
            enabled: true,
            ac_only: false,
            clean_paused: false,
        }));

        gate.set_on_battery(false);
        assert!(gate.should_run_probe(default_policy));
        assert!(!gate.should_run_probe(ProbePolicy {
            enabled: false,
            ac_only: false,
            clean_paused: false,
        }));
        assert!(!gate.should_run_probe(ProbePolicy {
            enabled: true,
            ac_only: false,
            clean_paused: true,
        }));
    }

    // C31, C32: 实机验证 Windows 电源回调注册后（含初始异步回调）不得误判活跃桌面为待机状态
    #[test]
    fn c31_c32_windows_power_monitor_registers_and_drops_cleanly() {
        let (gate, guard) = PowerGate::start_monitor();
        assert!(guard.suspend_handle.is_some(), "suspend/resume 注册失败");
        assert!(guard.acdc_handle.is_some(), "AC/DC 供电变更注册失败");
        std::thread::sleep(Duration::from_millis(250));
        assert!(
            !gate.in_standby(),
            "活跃桌面注册电源监听后不得被初始回调误判为现代待机"
        );
        drop(guard);
    }

    // C32: 偏好文件缺失字段时默认「开启 + 仅插电」，显式写入后可正确读回
    #[test]
    fn c32_read_persisted_probe_prefs_defaults_and_reads_saved_values() {
        let dir =
            std::env::temp_dir().join(format!("find_stutter_power_c32_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let pref = dir.join("ui_preferences.json");

        let _ = std::fs::remove_file(&pref);
        assert_eq!(
            read_persisted_probe_prefs_file(&pref),
            ProbePrefs::default()
        );

        std::fs::write(&pref, r#"{"skin":"frost"}"#).unwrap();
        assert_eq!(
            read_persisted_probe_prefs_file(&pref),
            ProbePrefs::default()
        );

        std::fs::write(
            &pref,
            r#"{"skin":"frost","stutter_probe_enabled":false,"stutter_probe_ac_only":false}"#,
        )
        .unwrap();
        assert_eq!(
            read_persisted_probe_prefs_file(&pref),
            ProbePrefs {
                enabled: false,
                ac_only: false,
            }
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
