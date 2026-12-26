use crate::live_shm::db_path_hash;
use crate::power::{PowerGate, WaitOutcome};
use chrono::Utc;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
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

// owner 仅可同步等待读取暂停状态，绝不可 SetEvent/ResetEvent 修改暂停控制。C1 C33
const EVENT_OWNER_FORBIDDEN_MASK: u32 = 0x100D_0002; // GENERIC_ALL|WRITE_DAC|WRITE_OWNER|DELETE|EVENT_MODIFY_STATE
// owner 对管道有 GRGW 读写数据权，但不能改 DACL/owner/删除或完全控制。
const PIPE_OWNER_FORBIDDEN_MASK: u32 = 0x100D_0000;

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

fn server(pipe_name: &str, owner_sid: &str) -> anyhow::Result<NamedPipeServer> {
    unsafe {
        let sddl = crate::security::wide(&format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})S:(ML;;NW;;;ME)"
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
            .create_with_security_attributes_raw(pipe_name, std::ptr::addr_of_mut!(sa).cast());
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        let pipe = result?;
        // 创建后核对实际安全描述符：只允许 SY/BA 与持久化 owner，owner 无 WRITE_DAC/DELETE 等权限。
        if !crate::security::verify_kernel_object_security(
            HANDLE(pipe.as_raw_handle()),
            owner_sid,
            PIPE_OWNER_FORBIDDEN_MASK,
        ) {
            anyhow::bail!("桌面探针管道安全属性校验失败");
        }
        Ok(pipe)
    }
}

fn paths_eq_ci(a: &Path, b: &Path) -> bool {
    a.as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
}

/// 校验管道对端进程身份：client=true 表示校验连入的客户端必须是持久化 owner。
/// 返回 (pid, session_id, 镜像路径)。
fn peer_process(
    pipe: &impl AsRawHandle,
    client: bool,
    expected_owner_sid: Option<&str>,
) -> anyhow::Result<(u32, u32, PathBuf)> {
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
        let result = (|| -> anyhow::Result<(u32, PathBuf)> {
            QueryFullProcessImageNameW(
                process,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )?;
            let session_id = if client {
                let expected = expected_owner_sid
                    .ok_or_else(|| anyhow::anyhow!("缺少持久化 owner，拒绝探针客户端"))?;
                let (sid, session_id, integrity_rid, app_container, _elevated) =
                    crate::security::process_handle_token_info(process)
                        .ok_or_else(|| anyhow::anyhow!("无法读取客户端 token 信息"))?;
                anyhow::ensure!(sid == expected, "客户端用户身份不是持久化 owner");
                anyhow::ensure!(
                    integrity_rid >= 0x2000 && !app_container,
                    "客户端完整性不足或为 AppContainer"
                );
                session_id
            } else {
                crate::security::process_handle_token_info(process)
                    .map(|t| t.1)
                    .unwrap_or(0)
            };
            Ok((session_id, PathBuf::from(
                std::ffi::OsString::from_wide(&buf[..len as usize]),
            )))
        })();
        let _ = CloseHandle(process);
        let (session_id, path) = result?;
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
        Ok((pid, session_id, path))
    }
}

fn peer(pipe: &impl AsRawHandle, own: &ExeFingerprint) -> anyhow::Result<u32> {
    let (pid, _session, path) = peer_process(pipe, false, None)?;
    let peer_fp = file_fingerprint(&path)?;
    anyhow::ensure!(peer_fp == *own, "服务端程序内容不匹配");
    Ok(pid)
}

/// 会话内复查对端仍是同一 owner 会话且 owner 未发生转移，防止把旧会话句柄留给新用户。
fn peer_session_still_valid(pid: u32, expected_session: u32, expected_sid: &str) -> bool {
    unsafe {
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let info = crate::security::process_handle_token_info(process);
        let _ = CloseHandle(process);
        info.is_some_and(|(sid, session, _, _, _)| sid == expected_sid && session == expected_session)
    }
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

async fn verify_client_peer(
    pipe: &NamedPipeServer,
    own: &ExeFingerprint,
    owner_sid: &str,
) -> anyhow::Result<(u32, u32)> {
    let (pid, session_id, path) = peer_process(pipe, true, Some(owner_sid))?;
    let own = *own;
    let matched = tokio::task::spawn_blocking(move || -> anyhow::Result<bool> {
        let peer = file_fingerprint(&path)?;
        Ok(peer == own)
    })
    .await
    .map_err(|e| anyhow::anyhow!("校验线程失败: {e}"))??;
    anyhow::ensure!(matched, "探针版本不匹配");
    Ok((pid, session_id))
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
        Self::create_inner(db, None, on_control)
    }

    #[cfg(test)]
    fn create_for_test(
        db: &Path,
        owner_sid: String,
        on_control: impl Fn(DesktopControlFlags, bool) + Send + 'static,
    ) -> anyhow::Result<Self> {
        Self::create_inner(db, Some(owner_sid), on_control)
    }

    fn create_inner(
        db: &Path,
        owner_override: Option<String>,
        on_control: impl Fn(DesktopControlFlags, bool) + Send + 'static,
    ) -> anyhow::Result<Self> {
        let rt = runtime()?;
        let db_path = db.to_path_buf();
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
                            // C1：只按持久化 owner 建管道；无持久化 owner 时不提供任何探针服务。
                            let resolved_owner = match &owner_override {
                                Some(sid) => Some(sid.clone()),
                                None => crate::security::ipc_owner_sid(&db_path),
                            };
                            let Some(owner_sid) = resolved_owner else {
                                tokio::select! {
                                    _ = stop_inner.changed() => break,
                                    _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => continue,
                                }
                            };
                            let status = match pause_event_for_owner(&db_path, &owner_sid) {
                                Ok(ev) => ev,
                                Err(e) => {
                                    log::warn!("desktop pause event create failed: {e}");
                                    tokio::select! {
                                        _ = stop_inner.changed() => break,
                                        _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => continue,
                                    }
                                }
                            };
                            let mut pipe = match server(&pipe_name, &owner_sid) {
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
                                res = verify_client_peer(&pipe, &own_fp, &owner_sid) => Some(res),
                            };
                            let Some(res) = verified else { break };
                            let (pid, peer_session) = match res {
                                Ok(info) => info,
                                Err(e) => {
                                    warn_peer_rejected("server", &e);
                                    let _ = pipe.disconnect();
                                    continue;
                                }
                            };
                            let mut last: Option<DesktopControlFlags> = None;
                            loop {
                                let read = tokio::time::timeout(
                                    std::time::Duration::from_secs(5),
                                    async {
                                        let n = pipe.read_u32().await?;
                                        anyhow::ensure!(n <= 65536, "frame too large");
                                        let mut data = vec![0; n as usize];
                                        pipe.read_exact(&mut data).await?;
                                        Ok::<_, anyhow::Error>(data)
                                    },
                                )
                                .await;
                                // 每次收到数据或超时醒来都复核 owner 与对端会话，变化时立即断开旧句柄。
                                let owner_now = match &owner_override {
                                    Some(s) => Some(s.clone()),
                                    None => crate::security::ipc_owner_sid(&db_path),
                                };
                                if owner_now.as_deref() != Some(owner_sid.as_str())
                                    || !peer_session_still_valid(pid, peer_session, &owner_sid)
                                {
                                    break;
                                }
                                match read {
                                    Ok(Ok(data)) => {
                                        let Ok(mut snap) =
                                            serde_json::from_slice::<DesktopProbeSnapshot>(&data)
                                        else {
                                            break;
                                        };
                                        snap.probe_pid = pid;
                                        let ctrl = snap.control;
                                        *latest.lock().unwrap_or_else(|e| e.into_inner()) =
                                            Some(snap);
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
                                    Ok(Err(_)) => break,
                                    Err(_) => continue, // 超时醒来进行上面的身份复查
                                }
                            }
                            *latest.lock().unwrap_or_else(|e| e.into_inner()) = None;
                            if let Some(ctrl) = last {
                                on_control(ctrl, false);
                            }
                            unsafe {
                                let _ = ResetEvent(HANDLE(status.as_raw_handle()));
                            }
                            let _ = pipe.disconnect();
                            // status 与 pipe 在本轮结束时随作用域关闭，绝不留给下一位 owner/会话复用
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
        Self::open_inner(db, None, gate)
    }

    #[cfg(test)]
    fn open_for_test(db: &Path, owner_sid: String, gate: Arc<PowerGate>) -> Self {
        Self::open_inner(db, Some(owner_sid), gate)
    }

    fn open_inner(
        db: &Path,
        owner_override: Option<String>,
        gate: Arc<PowerGate>,
    ) -> Self {
        let (tx, mut rx) = watch::channel::<Option<DesktopProbeSnapshot>>(None);
        let addr = name(db);
        let db_path = db.to_path_buf();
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
                        // C1：非持久化 owner 账户的进程不连接探针管道；无 owner 也不连。
                        let allowed = match &owner_override {
                            Some(sid) => {
                                crate::security::current_user_sid_string().as_deref()
                                    == Some(sid.as_str())
                            }
                            None => {
                                match crate::security::ipc_owner_sid(&db_path) {
                                    Some(owner) => {
                                        crate::security::current_user_sid_string().as_deref()
                                            == Some(owner.as_str())
                                    }
                                    None => false,
                                }
                            }
                        };
                        if !allowed {
                            return;
                        }
                        let Ok(mut pipe) = ClientOptions::new().open(&addr) else {
                            return;
                        };
                        if let Err(e) = peer(&pipe, &own_fp) {
                            warn_peer_rejected("client", &e);
                            return;
                        }
                        backoff = 1;
                        let mut buf = [0u8; 1];
                        let mut last_owner_check = std::time::Instant::now();
                        loop {
                            if last_owner_check.elapsed() >= std::time::Duration::from_secs(5) {
                                last_owner_check = std::time::Instant::now();
                                let owner_now = match &owner_override {
                                    Some(sid) => Some(sid.clone()),
                                    None => crate::security::ipc_owner_sid(&db_path),
                                };
                                if owner_now.as_deref()
                                    != crate::security::current_user_sid_string().as_deref()
                                {
                                    return;
                                }
                            }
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
                                _=tokio::time::sleep(std::time::Duration::from_secs(5))=>{},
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

fn pause_event_for_owner(
    db: &Path,
    owner_sid: &str,
) -> anyhow::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::FromRawHandle;
    unsafe {
        // owner 只有 SYNCHRONIZE (0x00100000) 可读状态，不可改暂停状态；无 IU 宽松回退。
        let sddl_text = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;{owner_sid})");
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
        let raw = CreateEventW(Some(&sa), true, false, &pause_name(db));
        let last_err = GetLastError();
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        let h = raw?;
        let owned = std::os::windows::io::OwnedHandle::from_raw_handle(h.0);
        // 新建或已存在（ERROR_ALREADY_EXISTS）都核对 DACL 与对象所有者，绝不盲信任接管。
        if !crate::security::verify_kernel_object_security(
            HANDLE(h.0),
            owner_sid,
            EVENT_OWNER_FORBIDDEN_MASK,
        ) {
            drop(owned);
            anyhow::bail!("暂停事件已存在但安全属性不可信 (err={})", last_err.0);
        }
        Ok(owned)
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

    // C1：没有可信持久化 owner 时，生产入口不创建探针管道、不接收快照，也不回退交互用户。
    #[test]
    fn c1_desktop_host_serves_nothing_without_persisted_owner() {
        let db = std::env::temp_dir().join(format!("desktop-noowner-{}.db", std::process::id()));
        let gate = PowerGate::new(false);
        let client = DesktopClient::open(&db, gate.clone());
        let ctrl = DesktopControlFlags {
            has_prefs: true,
            probe_enabled: true,
            probe_ac_only: false,
            clean_paused: true,
        };
        client.publish(ctrl, &DesktopActiveState::default(), &[]);
        let host = DesktopHost::create(&db, |_, _| {}).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1500));
        assert!(host.read().is_none());
        assert!(clean_paused(&db).is_none());
        gate.stop();
    }

    // C29 C33：owner 匹配时完整探针数据流（早期客户端、服务端重建、客户端断开通知）正常。
    #[test]
    fn c29_c33_pipe_early_client_owner_scoped() {
        let owner = crate::security::current_user_sid_string().expect("current user sid");
        let db = std::env::temp_dir().join(format!("desktop-owner-{}.db", std::process::id()));
        let gate = PowerGate::new(false);
        let client = DesktopClient::open_for_test(&db, owner.clone(), gate.clone());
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
        let host = DesktopHost::create_for_test(&db, owner.clone(), move |ctrl, alive| {
            let _ = tx.send((ctrl, alive));
        })
        .unwrap();
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap(),
            (ctrl, true)
        );
        let snap = host.read().unwrap();
        assert_eq!(clean_paused(&db), Some(true));
        drop(host);
        let (tx, rx) = std::sync::mpsc::channel();
        let _replacement = DesktopHost::create_for_test(&db, owner.clone(), move |ctrl, alive| {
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