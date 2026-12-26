use crate::live_shm::db_path_hash;
use crate::power::{PowerGate, WaitOutcome};
use chrono::Utc;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions},
    sync::watch,
};
use windows::Win32::{
    Foundation::*,
    Security::Authorization::*,
    Security::*,
    System::{Pipes::*, Threading::*},
};
use windows::core::PWSTR;

pub const DESKTOP_INCIDENT_RING: usize = 8;
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesktopControlFlags {
    pub has_prefs: bool,
    pub probe_enabled: bool,
    pub probe_ac_only: bool,
    pub clean_paused: bool,
}

impl Default for DesktopControlFlags {
    fn default() -> Self {
        Self {
            has_prefs: false,
            probe_enabled: true,
            probe_ac_only: true,
            clean_paused: false,
        }
    }
}

#[repr(u8)]
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopIncidentKind {
    UiFrozen = 1,
    DesktopFreeze = 2,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DesktopIncident {
    pub seq: u64,
    pub kind: DesktopIncidentKind,
    pub onset_unix_ms: i64,
    pub duration_ms: u64,
    pub pid: u32,
    pub proc_name: String,
    pub window_title: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct DesktopActiveState {
    pub kind: Option<DesktopIncidentKind>,
    pub onset_unix_ms: i64,
    pub duration_ms: u64,
    pub pid: u32,
    pub proc_name: String,
    pub window_title: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct DesktopProbeSnapshot {
    pub heartbeat_ms: i64,
    pub probe_pid: u32,
    pub control: DesktopControlFlags,
    pub active: DesktopActiveState,
    pub incidents: Vec<DesktopIncident>,
}

fn name(db: &Path) -> String {
    format!(r"\\.\pipe\FindStutterDesktopV1-{:016x}", db_path_hash(db))
}

fn server(name: &str, sid: &str) -> anyhow::Result<NamedPipeServer> {
    unsafe {
        let sddl = crate::security::wide(&format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})S:(ML;;NW;;;ME)"
        ));
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows::core::PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            ..Default::default()
        };
        let result = ServerOptions::new()
            .first_pipe_instance(true)
            .max_instances(1)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(name, std::ptr::addr_of_mut!(sa).cast());
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        Ok(result?)
    }
}

fn paths_eq_ci(a: &Path, b: &Path) -> bool {
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}

fn peer_process(pipe: &impl AsRawHandle, client: bool) -> anyhow::Result<(u32, std::path::PathBuf)> {
    use std::os::windows::ffi::OsStringExt;
    let mut pid = 0;
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    unsafe {
        let h = HANDLE(pipe.as_raw_handle());
        if client {
            GetNamedPipeClientProcessId(h, &mut pid)?;
        } else {
            GetNamedPipeServerProcessId(h, &mut pid)?;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)?;
        let result = (|| -> anyhow::Result<()> {
            QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )?;
            if client {
                let mut token = HANDLE::default();
                OpenProcessToken(process, TOKEN_QUERY, &mut token)?;
                let mut info = [0usize; 64];
                let mut size = 0;
                let result = GetTokenInformation(
                    token,
                    TokenIntegrityLevel,
                    Some(info.as_mut_ptr().cast()),
                    std::mem::size_of_val(&info) as u32,
                    &mut size,
                );
                let _ = CloseHandle(token);
                result?;
                let sid = (*info.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
                let count = *GetSidSubAuthorityCount(sid);
                anyhow::ensure!(
                    count > 0 && *GetSidSubAuthority(sid, u32::from(count) - 1) >= 0x2000,
                    "完整性不足"
                );
                anyhow::ensure!(
                    crate::security::process_user_sid_string(pid)
                        == crate::security::interactive_user_sid_string(),
                    "用户身份不匹配"
                );
                anyhow::ensure!(
                    crate::security::process_session_id(pid)
                        == crate::security::interactive_session_id(),
                    "会话不匹配"
                );
            }
            Ok(())
        })();
        let _ = CloseHandle(process);
        result?;
    }
    let path = std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]));
    anyhow::ensure!(!path.to_string_lossy().starts_with(r"\\"), "非本地进程");
    if !client {
        anyhow::ensure!(
            paths_eq_ci(&path, &crate::elevate::service_copy_path())
                || paths_eq_ci(&path, &std::env::current_exe()?),
            "未知服务路径"
        );
        let self_pid = std::process::id();
        anyhow::ensure!(
            pid == self_pid || crate::security::process_is_elevated(pid),
            "服务端未提权"
        );
    }
    Ok((pid, path))
}

fn peer(pipe: &impl AsRawHandle, own: &ExeFingerprint) -> anyhow::Result<u32> {
    let (pid, path) = peer_process(pipe, false)?;
    let peer_fp = file_fingerprint(&path)?;
    anyhow::ensure!(peer_fp == *own, "服务端程序内容不匹配");
    Ok(pid)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct ExeFingerprint {
    len: u64,
    sha256: [u8; 32],
}

fn file_fingerprint(path: &Path) -> anyhow::Result<ExeFingerprint> {
    let len = std::fs::metadata(path)?.len();
    Ok(ExeFingerprint {
        len,
        sha256: crate::security::sha256_file(path)?,
    })
}

async fn verify_client_peer(pipe: &NamedPipeServer, own: &ExeFingerprint) -> anyhow::Result<u32> {
    let (pid, path) = peer_process(pipe, true)?;
    let own = *own;
    let matched = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
        let peer = file_fingerprint(&path)?;
        Ok(peer == own)
    })
    .await
    .map_err(|e| anyhow::anyhow!("校验线程失败: {e}"))??;
    anyhow::ensure!(matched, "探针版本不匹配");
    Ok(pid)
}

fn warn_peer_rejected(role: &str, e: &anyhow::Error) {
    use std::sync::atomic::{AtomicI64, Ordering};
    static LAST_WARN_MS: AtomicI64 = AtomicI64::new(0);
    let now = Utc::now().timestamp_millis();
    let last = LAST_WARN_MS.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 30_000
        && LAST_WARN_MS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        log::warn!("desktop pipe peer rejected ({role}): {e}");
    }
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
}

pub struct DesktopHost {
    latest: Arc<Mutex<Option<DesktopProbeSnapshot>>>,
    stop: Option<watch::Sender<()>>,
    worker: Option<std::thread::JoinHandle<()>>,
}
impl Drop for DesktopHost {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl DesktopHost {
    pub fn create(
        db: &Path,
        on_control: impl Fn(DesktopControlFlags, bool) + Send + 'static,
    ) -> anyhow::Result<Self> {
        let rt = runtime()?;
        let status = pause_event(db)?;
        let pipe_name = name(db);
        let own_fp = file_fingerprint(&std::env::current_exe()?)?;
        let (stop, stop_rx) = watch::channel(());
        let state = Arc::new(Mutex::new(None));
        let latest = state.clone();
        let worker = std::thread::Builder::new()
            .name("desktop-host".into())
            .spawn(move || {
                let mut stop_outer = stop_rx.clone();
                rt.block_on(async move {
                    let serve = async {
                        let mut stop_inner = stop_rx;
                        loop {
                            // 服务可能在用户登录前启动：等交互用户可用后按其 SID 建管道
                            let Some(sid) = crate::security::interactive_user_sid_string() else {
                                tokio::select! {
                                    _ = stop_inner.changed() => break,
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => continue,
                                }
                            };
                            let mut pipe = match server(&pipe_name, &sid) {
                                Ok(p) => p,
                                Err(e) => {
                                    log::warn!("desktop pipe create failed: {e}");
                                    tokio::select! {
                                        _ = stop_inner.changed() => break,
                                        _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => continue,
                                    }
                                }
                            };
                            let connected = tokio::select! {
                                _ = stop_inner.changed() => break,
                                res = pipe.connect() => res.is_ok(),
                            };
                            if !connected {
                                continue;
                            }
                            let verified = tokio::select! {
                                _ = stop_inner.changed() => None,
                                res = verify_client_peer(&pipe, &own_fp) => Some(res),
                            };
                            let Some(res) = verified else { break };
                            let pid = match res {
                                Ok(pid) => pid,
                                Err(e) => {
                                    warn_peer_rejected("server", &e);
                                    let _ = pipe.disconnect();
                                    continue;
                                }
                            };
                            let mut last = None;
                            loop {
                                let read = tokio::time::timeout(
                                    std::time::Duration::from_secs(10),
                                    async {
                                        let n = pipe.read_u32().await?;
                                        anyhow::ensure!(n <= 65536, "frame too large");
                                        let mut data = vec![0; n as usize];
                                        pipe.read_exact(&mut data).await?;
                                        Ok::<_, anyhow::Error>(data)
                                    },
                                )
                                .await;
                                let data = match read {
                                    Ok(Ok(data)) => data,
                                    _ => break,
                                };
                                let Ok(mut snap) = serde_json::from_slice::<DesktopProbeSnapshot>(&data)
                                else {
                                    break;
                                };
                                snap.probe_pid = pid;
                                let ctrl = snap.control;
                                *latest.lock().unwrap_or_else(|e| e.into_inner()) = Some(snap);
                                if last != Some(ctrl) {
                                    on_control(ctrl, true);
                                    unsafe {
                                        let handle = HANDLE(status.as_raw_handle());
                                        let _ = if ctrl.clean_paused {
                                            SetEvent(handle)
                                        } else {
                                            ResetEvent(handle)
                                        };
                                    }
                                    last = Some(ctrl);
                                }
                            }
                            *latest.lock().unwrap_or_else(|e| e.into_inner()) = None;
                            if let Some(ctrl) = last {
                                on_control(ctrl, false);
                                unsafe {
                                    let _ = ResetEvent(HANDLE(status.as_raw_handle()));
                                }
                            }
                            let _ = pipe.disconnect();
                        }
                    };
                    tokio::select! { _ = stop_outer.changed() => (), _ = serve => () }
                })
            })?;
        Ok(Self {
            latest: state,
            stop: Some(stop),
            worker: Some(worker),
        })
    }

    pub fn read(&self) -> Option<DesktopProbeSnapshot> {
        self.latest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

pub struct DesktopClient(watch::Sender<Option<DesktopProbeSnapshot>>);
impl DesktopClient {
    pub fn open(db: &Path, gate: Arc<PowerGate>) -> Self {
        let (tx, mut rx) = watch::channel::<Option<DesktopProbeSnapshot>>(None);
        let addr = name(db);
        std::thread::spawn(move || {
            let Ok(rt) = runtime() else { return };
            let own_fp = match std::env::current_exe()
                .and_then(|p| file_fingerprint(&p).map_err(std::io::Error::other))
            {
                Ok(fp) => fp,
                Err(e) => {
                    log::warn!("desktop client fingerprint failed: {e}");
                    return;
                }
            };
            let mut backoff = 1;
            while !gate.is_stopped() && rx.has_changed().is_ok() {
                if !gate.in_standby() {
                    rt.block_on(async {
                        let Ok(mut pipe) = ClientOptions::new().open(&addr) else {
                            return;
                        };
                        if let Err(e) = peer(&pipe, &own_fp) {
                            warn_peer_rejected("client", &e);
                            return;
                        }
                        backoff = 1;
                        let mut buf = [0u8; 1];
                        loop {
                            let snapshot = rx.borrow_and_update().clone();
                            if let Some(s) = snapshot {
                                let Ok(data) = serde_json::to_vec(&s) else {
                                    return;
                                };
                                if data.len() > 65536 {
                                    log::warn!(
                                        "desktop snapshot exceeds pipe limit: {} bytes",
                                        data.len()
                                    );
                                    continue;
                                }
                                if pipe.write_u32(data.len() as u32).await.is_err()
                                    || pipe.write_all(&data).await.is_err()
                                {
                                    return;
                                }
                            }
                            tokio::select! {
                                _=pipe.read(&mut buf)=>return,
                                changed=rx.changed()=>if changed.is_err(){return},
                            }
                        }
                    });
                }
                if gate.wait_or_block(std::time::Duration::from_secs(backoff), || {
                    gate.in_standby()
                }) == WaitOutcome::Stopped
                {
                    break;
                }
                backoff = (backoff * 2).min(5);
            }
        });
        Self(tx)
    }
    pub fn publish(
        &self,
        control: DesktopControlFlags,
        active: &DesktopActiveState,
        incidents: &[DesktopIncident],
    ) {
        self.0.send_replace(Some(DesktopProbeSnapshot {
            heartbeat_ms: Utc::now().timestamp_millis(),
            probe_pid: std::process::id(),
            control,
            active: active.clone(),
            incidents: incidents[incidents.len().saturating_sub(DESKTOP_INCIDENT_RING)..].to_vec(),
        }));
    }
}

fn pause_name(db: &Path) -> windows::core::HSTRING {
    format!(r"Global\FindStutterPause-{:016x}", db_path_hash(db)).into()
}

fn pause_event(db: &Path) -> anyhow::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::FromRawHandle;
    unsafe {
        let sddl_text = match crate::security::interactive_user_sid_string() {
            Some(sid) => format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;{sid})"),
            // 登录前创建时暂无交互用户 SID，只给已认证用户查询权限（不可修改）
            None => "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;IU)".to_string(),
        };
        let sddl = crate::security::wide(&sddl_text);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            windows::core::PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            ..Default::default()
        };
        let result = CreateEventW(Some(&sa), true, false, &pause_name(db));
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        Ok(std::os::windows::io::OwnedHandle::from_raw_handle(
            result?.0,
        ))
    }
}

pub fn clean_paused(db: &Path) -> Option<bool> {
    unsafe {
        let h = OpenEventW(
            SYNCHRONIZATION_ACCESS_RIGHTS(0x00100000),
            false,
            &pause_name(db),
        )
        .ok()?;
        let state = WaitForSingleObject(h, 0);
        let _ = CloseHandle(h);
        match state {
            WAIT_OBJECT_0 => Some(true),
            WAIT_TIMEOUT => Some(false),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c28_paths_eq_ci_ignores_ascii_case() {
        assert!(paths_eq_ci(
            Path::new(r"C:\Program Files\FindStutter\bin\app.exe"),
            Path::new(r"c:\program files\findstutter\BIN\APP.EXE")
        ));
        assert!(!paths_eq_ci(
            Path::new(r"C:\a\app.exe"),
            Path::new(r"C:\b\app.exe")
        ));
    }

    #[test]
    fn c28_sha256_matches_known_vectors() {
        let hex = |data: &[u8]| {
            let mut hasher = crate::security::Sha256::new();
            hasher.update(data);
            hasher
                .finish()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };
        assert_eq!(
            hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn c29_c33_pipe_early_client() {
        let db = std::env::temp_dir().join(format!("desktop-{}.db", std::process::id()));
        let gate = PowerGate::new(false);
        let client = DesktopClient::open(&db, gate.clone());
        let active = DesktopActiveState {
            kind: Some(DesktopIncidentKind::UiFrozen),
            onset_unix_ms: 1_700_000_000_000,
            duration_ms: 1400,
            pid: 4242,
            proc_name: "chrome.exe".into(),
            window_title: "测试标签页 - Google Chrome".into(),
        };
        let incidents: Vec<DesktopIncident> = (1..=10)
            .map(|seq| DesktopIncident {
                seq,
                kind: if seq % 2 == 0 {
                    DesktopIncidentKind::DesktopFreeze
                } else {
                    DesktopIncidentKind::UiFrozen
                },
                onset_unix_ms: 1_700_000_000_000 + seq as i64 * 1000,
                duration_ms: 850 + seq * 10,
                pid: 1000 + seq as u32,
                proc_name: format!("app{seq}.exe"),
                window_title: format!("窗口{seq}"),
            })
            .collect();

        let ctrl = DesktopControlFlags {
            has_prefs: true,
            probe_enabled: true,
            probe_ac_only: false,
            clean_paused: true,
        };
        client.publish(ctrl, &active, &incidents);
        let (tx, rx) = std::sync::mpsc::channel();
        let host = DesktopHost::create(&db, move |ctrl, alive| {
            let _ = tx.send((ctrl, alive));
        })
        .unwrap();
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap(),
            (ctrl, true)
        );
        let snap = host.read().unwrap();
        drop(host);
        let (tx, rx) = std::sync::mpsc::channel();
        let _replacement = DesktopHost::create(&db, move |ctrl, alive| {
            let _ = tx.send((ctrl, alive));
        })
        .unwrap();
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap(),
            (ctrl, true)
        );
        drop(client);
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
            (ctrl, false)
        );
        gate.stop();
        assert_eq!(snap.control, ctrl);
        assert_eq!(snap.active, active);
        assert_eq!(snap.incidents.len(), DESKTOP_INCIDENT_RING);
        assert_eq!(snap.incidents.first().unwrap().seq, 3);
        assert_eq!(snap.incidents.last().unwrap().seq, 10);
    }
}
