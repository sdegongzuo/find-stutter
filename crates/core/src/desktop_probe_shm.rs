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
use windows::core::{PWSTR, w};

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

fn server(name: &str) -> anyhow::Result<NamedPipeServer> {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)S:(ML;;NW;;;ME)"),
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
    }
    Ok((pid, path))
}

fn peer(pipe: &impl AsRawHandle) -> anyhow::Result<u32> {
    Ok(peer_process(pipe, false)?.0)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct ExeFingerprint {
    len: u64,
    sha256: [u8; 32],
}

fn file_fingerprint(path: &Path) -> anyhow::Result<ExeFingerprint> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(ExeFingerprint {
        len,
        sha256: hasher.finish(),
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
        let mut pipe = {
            let _enter = rt.enter();
            server(&name(db))?
        };
        let status = pause_event(db)?;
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
                        while pipe.connect().await.is_ok() {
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
                            while let Ok(n) = pipe.read_u32().await {
                                if n > 65536 {
                                    break;
                                }
                                let mut data = vec![0; n as usize];
                                if pipe.read_exact(&mut data).await.is_err() {
                                    break;
                                }
                                let Ok(mut snap) =
                                    serde_json::from_slice::<DesktopProbeSnapshot>(&data)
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
            let mut backoff = 1;
            while !gate.is_stopped() && rx.has_changed().is_ok() {
                if !gate.in_standby() {
                    rt.block_on(async {
                        let Ok(mut pipe) = ClientOptions::new().open(&addr) else {
                            return;
                        };
                        if let Err(e) = peer(&pipe) {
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
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;IU)"),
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

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finish(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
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
            let mut hasher = Sha256::new();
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
