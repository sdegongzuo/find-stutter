// C29, C30, C31, C32, C33: Session 1 桌面交互卡顿探针（现代待机零唤醒、电池自动暂停、手动开关与纯净暂停模式受控）。

use find_stutter_core::DetectionConfig;
use find_stutter_core::desktop_probe_shm::{
    DESKTOP_INCIDENT_RING, DesktopActiveState, DesktopClient, DesktopControlFlags, DesktopIncident,
    DesktopIncidentKind,
};
use find_stutter_core::power::{PowerGate, ProbePolicy, ProbePrefs, WaitOutcome};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct DesktopProbeController {
    power_gate: Arc<PowerGate>,
    probe_enabled: AtomicBool,
    probe_ac_only: AtomicBool,
    clean_paused: AtomicBool,
}

impl DesktopProbeController {
    pub fn new(power_gate: Arc<PowerGate>, prefs: ProbePrefs) -> Arc<Self> {
        Arc::new(Self {
            power_gate,
            probe_enabled: AtomicBool::new(prefs.enabled),
            probe_ac_only: AtomicBool::new(prefs.ac_only),
            clean_paused: AtomicBool::new(false),
        })
    }

    pub fn prefs(&self) -> ProbePrefs {
        ProbePrefs {
            enabled: self.probe_enabled(),
            ac_only: self.probe_ac_only(),
        }
    }

    pub fn power_gate(&self) -> &Arc<PowerGate> {
        &self.power_gate
    }

    pub fn probe_enabled(&self) -> bool {
        self.probe_enabled.load(Ordering::Acquire)
    }

    pub fn probe_ac_only(&self) -> bool {
        self.probe_ac_only.load(Ordering::Acquire)
    }

    pub fn is_clean_paused(&self) -> bool {
        self.clean_paused.load(Ordering::Acquire)
    }

    pub fn on_battery(&self) -> bool {
        self.power_gate.on_battery()
    }

    pub fn in_standby(&self) -> bool {
        self.power_gate.in_standby()
    }

    pub fn policy(&self) -> ProbePolicy {
        ProbePolicy {
            enabled: self.probe_enabled(),
            ac_only: self.probe_ac_only(),
            clean_paused: self.is_clean_paused(),
        }
    }

    pub fn control_flags(&self) -> DesktopControlFlags {
        DesktopControlFlags {
            has_prefs: true,
            probe_enabled: self.probe_enabled(),
            probe_ac_only: self.probe_ac_only(),
            clean_paused: self.is_clean_paused(),
        }
    }

    pub fn set_probe_enabled(&self, enabled: bool) {
        if self.probe_enabled.swap(enabled, Ordering::AcqRel) != enabled {
            self.power_gate.notify();
        }
    }

    pub fn set_probe_ac_only(&self, ac_only: bool) {
        if self.probe_ac_only.swap(ac_only, Ordering::AcqRel) != ac_only {
            self.power_gate.notify();
        }
    }

    pub fn set_clean_paused(&self, paused: bool) {
        if self.clean_paused.swap(paused, Ordering::AcqRel) != paused {
            self.power_gate.notify();
        }
    }

    pub fn stop(&self) {
        self.clean_paused.store(false, Ordering::Release);
        self.power_gate.stop();
    }

    // C32, C33: 供设置页实时展示探针当前真实运行状态
    pub fn status_summary(&self) -> String {
        if self.in_standby() {
            return "现代待机挂起中（零唤醒）".into();
        }
        if self.is_clean_paused() {
            return "纯净模式暂停中".into();
        }
        if !self.probe_enabled() {
            return "已手动关闭".into();
        }
        if self.probe_ac_only() && self.on_battery() {
            return "已自动暂停（电池供电 · 仅插电启用）".into();
        }
        if self.on_battery() {
            "运行中（电池供电）".into()
        } else {
            "运行中（已插电）".into()
        }
    }

    // C32, C33: 设置页探针状态胶囊语义色等级（0=运行中/绿，1=电池自动暂停/琥珀，2=关闭或挂起/灰）
    pub fn status_level(&self) -> i32 {
        if self.in_standby() || self.is_clean_paused() || !self.probe_enabled() {
            2
        } else if self.probe_ac_only() && self.on_battery() {
            1
        } else {
            0
        }
    }

    // C14, C32, C33: 探针正常运行时返回 None 保持悬浮窗悬停提示静默，仅在暂停或关闭时返回简短说明
    pub fn paused_hint(&self) -> Option<String> {
        if self.in_standby() {
            Some("现代待机挂起中".into())
        } else if self.is_clean_paused() {
            Some("纯净模式暂停中".into())
        } else if !self.probe_enabled() {
            Some("已手动关闭".into())
        } else if self.probe_ac_only() && self.on_battery() {
            Some("电池供电已自动暂停".into())
        } else {
            None
        }
    }
}

pub fn start(db_path: String, detection: DetectionConfig, controller: Arc<DesktopProbeController>) {
    let spawned = std::thread::Builder::new()
        .name("desktop-freeze-probe".into())
        .stack_size(128 * 1024)
        .spawn(move || win::run_probe_loop(db_path, detection, controller));
    if let Err(err) = spawned {
        log::warn!("桌面卡顿探针线程启动失败: {err}");
    }
}

mod win {
    use super::*;
    use chrono::Utc;
    use find_stutter_core::win32::query_unbiased_interrupt_time_ms;
    use std::path::Path;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_SUCCESS, ERROR_TIMEOUT, GetLastError, HINSTANCE,
        HWND, LPARAM, LRESULT, SetLastError, WPARAM,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GUI_INMENUMODE, GUI_INMOVESIZE,
        GUITHREADINFO, GetClassNameW, GetForegroundWindow, GetGUIThreadInfo, GetMessageW,
        GetWindowTextW, GetWindowThreadProcessId, HWND_MESSAGE, IsHungAppWindow, IsIconic,
        IsWindow, IsWindowVisible, MSG, PostMessageW, RegisterClassW, SMTO_ABORTIFHUNG, SMTO_BLOCK,
        SendMessageTimeoutW, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_NULL, WM_QUIT,
        WNDCLASSW,
    };
    use windows::core::PCWSTR;

    const LOOP_INTERVAL_MS: u64 = 200;
    const FG_PROBE_MAX_STEP_MS: u32 = 400;
    const IGNORED_CLASSES: &[&str] = &[
        "Progman",
        "WorkerW",
        "Shell_TrayWnd",
        "Shell_SecondaryTrayWnd",
        "Windows.UI.Core.CoreWindow",
    ];
    const IGNORED_PROCS: &[&str] = &["lockapp.exe", "logonui.exe"];

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn probe_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    fn spawn_message_pump_target() -> Option<isize> {
        let (tx, rx) = mpsc::sync_channel::<Option<isize>>(1);
        let spawned = std::thread::Builder::new()
            .name("desktop-msg-pump".into())
            .stack_size(128 * 1024)
            .spawn(move || unsafe {
                let hinst = GetModuleHandleW(None)
                    .map(|h| HINSTANCE(h.0))
                    .unwrap_or_default();
                let class_name = wide("FindStutterDesktopProbeMsgClass");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(probe_wnd_proc),
                    hInstance: hinst,
                    lpszClassName: PCWSTR(class_name.as_ptr()),
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);
                let hwnd = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    PCWSTR(class_name.as_ptr()),
                    PCWSTR::null(),
                    WINDOW_STYLE(0),
                    0,
                    0,
                    0,
                    0,
                    Some(HWND_MESSAGE),
                    None,
                    Some(hinst),
                    None,
                );
                let Ok(hwnd) = hwnd else {
                    let _ = tx.send(None);
                    return;
                };
                if tx.send(Some(hwnd.0 as isize)).is_err() {
                    return;
                }
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            });
        if spawned.is_err() {
            return None;
        }
        rx.recv_timeout(Duration::from_secs(2)).ok().flatten()
    }

    fn window_class(hwnd: HWND) -> String {
        let mut buf = [0u16; 128];
        let n = unsafe { GetClassNameW(hwnd, &mut buf) };
        if n <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..n as usize])
    }

    fn window_title(hwnd: HWND) -> String {
        let mut buf = [0u16; 128];
        let n = unsafe { GetWindowTextW(hwnd, &mut buf) };
        if n <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..n as usize])
    }

    fn proc_name_for_pid(pid: u32) -> String {
        let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
            return String::new();
        };
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(
                h,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .is_ok()
        };
        unsafe {
            let _ = CloseHandle(h);
        }
        if !ok || len == 0 {
            return String::new();
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        full.rsplit(['\\', '/']).next().unwrap_or(&full).to_string()
    }

    #[derive(Debug, Clone)]
    struct HangTrack {
        hwnd: isize,
        pid: u32,
        proc_name: String,
        window_title: String,
        start_unbiased_ms: u64,
        onset_unix_ms: i64,
        confirmed: bool,
        via_hung_api: bool,
    }

    #[derive(Debug, Clone)]
    struct DesktopFreezeTrack {
        start_unbiased_ms: u64,
        onset_unix_ms: i64,
    }

    enum FgProbeOutcome {
        Ignore,
        Responsive,
        TimedOut {
            hwnd: isize,
            pid: u32,
            proc_name: String,
            window_title: String,
            via_hung_api: bool,
        },
    }

    fn build_fg_timeout(hwnd: HWND, pid: u32, via_hung_api: bool, include_titles: bool) -> FgProbeOutcome {
        let proc_name = proc_name_for_pid(pid);
        if IGNORED_PROCS
            .iter()
            .any(|p| proc_name.eq_ignore_ascii_case(p))
        {
            return FgProbeOutcome::Ignore;
        }
        FgProbeOutcome::TimedOut {
            hwnd: hwnd.0 as isize,
            pid,
            proc_name,
            window_title: if include_titles { window_title(hwnd) } else { String::new() },
            via_hung_api,
        }
    }

    fn probe_foreground(self_pid: u32, timeout_ms: u32, include_titles: bool) -> FgProbeOutcome {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.0.is_null()
                || !IsWindow(Some(hwnd)).as_bool()
                || !IsWindowVisible(hwnd).as_bool()
                || IsIconic(hwnd).as_bool()
            {
                return FgProbeOutcome::Ignore;
            }
            let mut pid = 0u32;
            let tid = GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid == 0 || pid == self_pid || tid == 0 {
                return FgProbeOutcome::Ignore;
            }
            let name = proc_name_for_pid(pid);
            if IGNORED_PROCS.iter().any(|p| name.eq_ignore_ascii_case(p)) {
                return FgProbeOutcome::Ignore;
            }
            let cls = window_class(hwnd);
            if IGNORED_CLASSES.iter().any(|c| cls.eq_ignore_ascii_case(c)) {
                return FgProbeOutcome::Ignore;
            }

            // C29: 用户正在拖拽窗口边框或按住传统菜单时，不把模态循环误报成软件卡死（除非系统明确标记 IsHungAppWindow）
            let mut gti = GUITHREADINFO {
                cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
                ..Default::default()
            };
            let in_modal_ui = GetGUIThreadInfo(tid, &mut gti).is_ok()
                && (gti.flags.contains(GUI_INMOVESIZE) || gti.flags.contains(GUI_INMENUMODE));

            if in_modal_ui {
                return if IsHungAppWindow(hwnd).as_bool() {
                    build_fg_timeout(hwnd, pid, true, include_titles)
                } else {
                    FgProbeOutcome::Responsive
                };
            }

            SetLastError(ERROR_SUCCESS);
            let mut res: usize = 0;
            let ret = SendMessageTimeoutW(
                hwnd,
                WM_NULL,
                WPARAM(0),
                LPARAM(0),
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                timeout_ms,
                Some(&mut res),
            );
            if ret.0 != 0 {
                return FgProbeOutcome::Responsive;
            }
            let err = GetLastError();
            let (hung, via_hung_api) = if err == ERROR_TIMEOUT {
                // C29: 确认探针返回后仍是同一个有效前台窗口，防止窗口刚关闭或切换造成误报
                let still_same = IsWindow(Some(hwnd)).as_bool() && GetForegroundWindow() == hwnd;
                (still_same, false)
            } else if err == ERROR_ACCESS_DENIED {
                // C29: 管理员提权窗口受 UIPI 限制无法投递 WM_NULL，回退到内核维护的 IsHungAppWindow
                (IsHungAppWindow(hwnd).as_bool(), true)
            } else {
                (false, false)
            };

            if !hung {
                return FgProbeOutcome::Responsive;
            }
            build_fg_timeout(hwnd, pid, via_hung_api, include_titles)
        }
    }

    // C30: 必须以去休眠中断时间确认真实阻塞，避免休眠打断 SendMessageTimeoutW 触发 ERROR_TIMEOUT 造成假冻结
    fn msg_pump_stalled(timed_out: bool, elapsed_unbiased_ms: u64, timeout_ms: u32) -> bool {
        let min_unbiased = (timeout_ms as u64).saturating_sub(30);
        elapsed_unbiased_ms >= timeout_ms as u64
            || (timed_out && elapsed_unbiased_ms >= min_unbiased)
    }

    fn probe_msg_pump(target_hwnd: isize, timeout_ms: u32) -> (bool, u64) {
        let t0 = query_unbiased_interrupt_time_ms();
        let mut res: usize = 0;
        let ret = unsafe {
            SetLastError(ERROR_SUCCESS);
            SendMessageTimeoutW(
                HWND(target_hwnd as *mut core::ffi::c_void),
                WM_NULL,
                WPARAM(0),
                LPARAM(0),
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                timeout_ms,
                Some(&mut res),
            )
        };
        let t1 = query_unbiased_interrupt_time_ms();
        let elapsed = match (t0, t1) {
            (Some(a), Some(b)) => b.saturating_sub(a),
            _ => 0,
        };
        let timed_out = ret.0 == 0 && unsafe { GetLastError() } == ERROR_TIMEOUT;
        (msg_pump_stalled(timed_out, elapsed, timeout_ms), elapsed)
    }

    fn push_incident(
        incidents: &mut Vec<DesktopIncident>,
        next_seq: &mut u64,
        inc: DesktopIncident,
    ) {
        *next_seq = next_seq.wrapping_add(1).max(1);
        let mut item = inc;
        item.seq = *next_seq;
        incidents.push(item);
        if incidents.len() > DESKTOP_INCIDENT_RING {
            let drain = incidents.len() - DESKTOP_INCIDENT_RING;
            incidents.drain(0..drain);
        }
    }

    fn finalize_fg_hang(
        track: Option<HangTrack>,
        end_unbiased_ms: u64,
        ui_confirm_ms: u64,
        incidents: &mut Vec<DesktopIncident>,
        next_seq: &mut u64,
    ) -> bool {
        let Some(prev) = track.filter(|t| t.confirmed) else {
            return false;
        };
        let dur =
            end_unbiased_ms
                .saturating_sub(prev.start_unbiased_ms)
                .max(if prev.via_hung_api {
                    5_000
                } else {
                    ui_confirm_ms
                });
        push_incident(
            incidents,
            next_seq,
            DesktopIncident {
                seq: 0,
                kind: DesktopIncidentKind::UiFrozen,
                onset_unix_ms: prev.onset_unix_ms,
                duration_ms: dur,
                pid: prev.pid,
                proc_name: prev.proc_name,
                window_title: prev.window_title,
            },
        );
        true
    }

    pub(super) fn run_probe_loop(
        db_path: String,
        detection: DetectionConfig,
        controller: Arc<DesktopProbeController>,
    ) {
        let msg_target = spawn_message_pump_target();
        let self_pid = std::process::id();
        let desktop_threshold_ms = detection.desktop_freeze_threshold_ms.max(300) as u64;
        let sched_threshold_ms = desktop_threshold_ms + 150;
        let ui_confirm_ms = detection.ui_freeze_confirm_ms.max(400) as u64;
        let fg_step_ms = detection
            .ui_freeze_timeout_ms
            .clamp(250, FG_PROBE_MAX_STEP_MS);

        let client = DesktopClient::open(Path::new(&db_path), controller.power_gate().clone());
        let mut last_publish = Instant::now() - Duration::from_secs(10);

        let mut next_seq: u64 = 0;
        let mut incidents: Vec<DesktopIncident> = Vec::new();
        let mut desktop_track: Option<DesktopFreezeTrack> = None;
        let mut fg_track: Option<HangTrack> = None;
        let mut prev_loop_end = query_unbiased_interrupt_time_ms();
        let init_ctrl = controller.control_flags();
        client.publish(init_ctrl, &DesktopActiveState::default(), &incidents, None);
        let mut last_published_ctrl = Some(init_ctrl);
        let gate = Arc::clone(controller.power_gate());
        let mut generation = None;
        let mut last_title_pref_check = Instant::now() - Duration::from_secs(3);

        loop {
            let cur_ctrl = controller.control_flags();
            let should_run = gate.should_run_probe(controller.policy());
            if should_run && last_title_pref_check.elapsed() >= Duration::from_secs(2) {
                let p = crate::skin::saved_privacy_prefs();
                let next = (p.record_window_titles && !p.privacy_mode)
                    .then(crate::usage_context::title_generation).flatten();
                if generation != next {
                    if let Some(track) = &mut fg_track { track.window_title.clear(); }
                    for incident in &mut incidents { incident.window_title.clear(); }
                    generation = next;
                }
                last_title_pref_check = Instant::now();
            }

            if !should_run {
                desktop_track = None;
                fg_track = None;
                if last_published_ctrl != Some(cur_ctrl) {
                    client.publish(cur_ctrl, &DesktopActiveState::default(), &incidents, generation.clone());
                    last_published_ctrl = Some(cur_ctrl);
                }
            }

            let sleep_ms = if desktop_track.is_some() || fg_track.is_some() {
                80
            } else {
                LOOP_INTERVAL_MS
            };
            let attempted_ctrl = last_published_ctrl;
            match gate.wait_or_block(Duration::from_millis(sleep_ms), || {
                !gate.should_run_probe(controller.policy())
                    && Some(controller.control_flags()) == attempted_ctrl
            }) {
                WaitOutcome::Stopped => {
                    if let Some(target) = msg_target {
                        unsafe {
                            let _ = PostMessageW(
                                Some(HWND(target as *mut _)),
                                WM_QUIT,
                                WPARAM(0),
                                LPARAM(0),
                            );
                        }
                    }
                    break;
                }
                WaitOutcome::ResumedFromBlock => {
                    // C31, C32, C33: 退出待机/电池暂停/纯净暂停后重置所有时间基线，不产生恢复误报
                    desktop_track = None;
                    fg_track = None;
                    prev_loop_end = query_unbiased_interrupt_time_ms();
                    continue;
                }
                WaitOutcome::Elapsed => {
                    if !gate.should_run_probe(controller.policy()) {
                        continue;
                    }
                }
            }

            let now_unbiased = match query_unbiased_interrupt_time_ms() {
                Some(t) => t,
                None => continue,
            };
            let now_unix = Utc::now().timestamp_millis();
            let mut dirty = false;

            if let Some(prev) = prev_loop_end {
                let actual = now_unbiased.saturating_sub(prev);
                let stall = actual.saturating_sub(sleep_ms);
                if stall >= sched_threshold_ms && desktop_track.is_none() {
                    push_incident(
                        &mut incidents,
                        &mut next_seq,
                        DesktopIncident {
                            seq: 0,
                            kind: DesktopIncidentKind::DesktopFreeze,
                            onset_unix_ms: now_unix.saturating_sub(stall as i64),
                            duration_ms: stall,
                            pid: 0,
                            proc_name: String::new(),
                            window_title: String::new(),
                        },
                    );
                    dirty = true;
                }
            }

            if let Some(target) = msg_target {
                let (stalled, pump_ms) = probe_msg_pump(target, desktop_threshold_ms as u32);
                if !gate.should_run_probe(controller.policy()) {
                    desktop_track = None;
                    fg_track = None;
                    prev_loop_end = query_unbiased_interrupt_time_ms();
                    continue;
                }
                let after_pump =
                    query_unbiased_interrupt_time_ms().unwrap_or(now_unbiased + pump_ms);
                if stalled {
                    if desktop_track.is_none() {
                        desktop_track = Some(DesktopFreezeTrack {
                            start_unbiased_ms: now_unbiased,
                            onset_unix_ms: now_unix,
                        });
                    }
                    fg_track = None;
                    dirty = true;
                } else if let Some(track) = desktop_track.take() {
                    let dur = after_pump
                        .saturating_sub(track.start_unbiased_ms)
                        .max(desktop_threshold_ms);
                    push_incident(
                        &mut incidents,
                        &mut next_seq,
                        DesktopIncident {
                            seq: 0,
                            kind: DesktopIncidentKind::DesktopFreeze,
                            onset_unix_ms: track.onset_unix_ms,
                            duration_ms: dur,
                            pid: 0,
                            proc_name: String::new(),
                            window_title: String::new(),
                        },
                    );
                    dirty = true;
                }
            }

            if desktop_track.is_none() {
                let t_before_fg = query_unbiased_interrupt_time_ms().unwrap_or(now_unbiased);
                let outcome = probe_foreground(self_pid, fg_step_ms, generation.is_some());
                if !gate.should_run_probe(controller.policy()) {
                    desktop_track = None;
                    fg_track = None;
                    prev_loop_end = query_unbiased_interrupt_time_ms();
                    continue;
                }
                match outcome {
                    FgProbeOutcome::TimedOut {
                        hwnd,
                        pid,
                        proc_name,
                        window_title,
                        via_hung_api,
                    } => {
                        let t_after_fg = query_unbiased_interrupt_time_ms().unwrap_or(t_before_fg);
                        let same_target = fg_track
                            .as_ref()
                            .is_some_and(|t| t.hwnd == hwnd && t.pid == pid);
                        if !same_target {
                            if finalize_fg_hang(
                                fg_track.take(),
                                t_before_fg,
                                ui_confirm_ms,
                                &mut incidents,
                                &mut next_seq,
                            ) {
                                dirty = true;
                            }
                            let elapsed = t_after_fg.saturating_sub(t_before_fg);
                            let confirmed = via_hung_api || elapsed >= ui_confirm_ms;
                            fg_track = Some(HangTrack {
                                hwnd,
                                pid,
                                proc_name,
                                window_title,
                                start_unbiased_ms: t_before_fg,
                                onset_unix_ms: Utc::now()
                                    .timestamp_millis()
                                    .saturating_sub(elapsed as i64),
                                confirmed,
                                via_hung_api,
                            });
                            if confirmed {
                                dirty = true;
                            }
                        } else if let Some(track) = fg_track.as_mut() {
                            if !proc_name.is_empty() {
                                track.proc_name = proc_name;
                            }
                            if !window_title.is_empty() {
                                track.window_title = window_title;
                            }
                            let elapsed = t_after_fg.saturating_sub(track.start_unbiased_ms);
                            if !track.confirmed && (via_hung_api || elapsed >= ui_confirm_ms) {
                                track.confirmed = true;
                                dirty = true;
                            } else if track.confirmed {
                                dirty = true;
                            }
                        }
                    }
                    FgProbeOutcome::Responsive | FgProbeOutcome::Ignore => {
                        let t_now = query_unbiased_interrupt_time_ms().unwrap_or(t_before_fg);
                        if finalize_fg_hang(
                            fg_track.take(),
                            t_now,
                            ui_confirm_ms,
                            &mut incidents,
                            &mut next_seq,
                        ) {
                            dirty = true;
                        }
                    }
                }
            }

            prev_loop_end = query_unbiased_interrupt_time_ms();

            let cur_ctrl = controller.control_flags();
            if dirty
                || last_published_ctrl != Some(cur_ctrl)
                || last_publish.elapsed() >= Duration::from_secs(1)
            {
                let cur_unbiased = prev_loop_end.unwrap_or(now_unbiased);
                let active = if let Some(dt) = &desktop_track {
                    DesktopActiveState {
                        kind: Some(DesktopIncidentKind::DesktopFreeze),
                        onset_unix_ms: dt.onset_unix_ms,
                        duration_ms: cur_unbiased
                            .saturating_sub(dt.start_unbiased_ms)
                            .max(desktop_threshold_ms),
                        pid: 0,
                        proc_name: String::new(),
                        window_title: String::new(),
                    }
                } else if let Some(ft) = fg_track.as_ref().filter(|t| t.confirmed) {
                    DesktopActiveState {
                        kind: Some(DesktopIncidentKind::UiFrozen),
                        onset_unix_ms: ft.onset_unix_ms,
                        duration_ms: cur_unbiased
                            .saturating_sub(ft.start_unbiased_ms)
                            .max(ui_confirm_ms),
                        pid: ft.pid,
                        proc_name: ft.proc_name.clone(),
                        window_title: ft.window_title.clone(),
                    }
                } else {
                    DesktopActiveState::default()
                };
                client.publish(cur_ctrl, &active, &incidents, generation.clone());
                last_published_ctrl = Some(cur_ctrl);
                last_publish = Instant::now();
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        // C30: 休眠打断 SendMessageTimeoutW 造成 ERROR_TIMEOUT 但去休眠时间极短时，不得误报桌面冻结
        #[test]
        fn c30_msg_pump_sleep_interrupted_timeout_is_not_freeze() {
            assert!(!msg_pump_stalled(true, 15, 500));
            assert!(msg_pump_stalled(true, 490, 500));
            assert!(msg_pump_stalled(false, 520, 500));
        }

        // C14, C31, C32, C33: 探针控制器状态文案、语义色等级与悬停静默提示准确反映各运行态
        #[test]
        fn c31_c32_c33_probe_controller_status_summary() {
            let gate = PowerGate::new(false);
            let ctrl = DesktopProbeController::new(Arc::clone(&gate), ProbePrefs::default());
            assert!(ctrl.status_summary().contains("已插电"));
            assert_eq!(ctrl.status_level(), 0);
            assert_eq!(ctrl.paused_hint(), None);

            gate.set_on_battery(true);
            assert!(ctrl.status_summary().contains("自动暂停"));
            assert_eq!(ctrl.status_level(), 1);
            assert_eq!(ctrl.paused_hint().as_deref(), Some("电池供电已自动暂停"));

            ctrl.set_probe_ac_only(false);
            assert!(ctrl.status_summary().contains("运行中"));
            assert_eq!(ctrl.status_level(), 0);
            assert_eq!(ctrl.paused_hint(), None);

            ctrl.set_probe_enabled(false);
            assert!(ctrl.status_summary().contains("手动关闭"));
            assert_eq!(ctrl.status_level(), 2);
            assert_eq!(ctrl.paused_hint().as_deref(), Some("已手动关闭"));

            ctrl.set_clean_paused(true);
            assert!(ctrl.status_summary().contains("纯净模式"));
            assert_eq!(ctrl.status_level(), 2);
            assert_eq!(ctrl.paused_hint().as_deref(), Some("纯净模式暂停中"));

            gate.set_suspended(true);
            assert!(ctrl.status_summary().contains("现代待机"));
            assert_eq!(ctrl.status_level(), 2);
            assert_eq!(ctrl.paused_hint().as_deref(), Some("现代待机挂起中"));
        }
    }
}
