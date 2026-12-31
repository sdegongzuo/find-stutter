use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use slint::{ComponentHandle, SharedString};

use crate::app_split::SplitSettings;
use crate::compare::{CompareSelection, CompareTarget};


#[derive(Debug, Clone, PartialEq)]
pub struct ProcessRow {
    pub pid: u32,

    pub created_at: Option<u64>,
    pub handle_count: Option<u32>,
    pub thread_count: Option<u32>,

    pub parent_pid: u32,

    pub name: String,


    pub display_name: String,

    pub exe_path: Option<String>,
    /// 路径来自真实进程查询（而不是按 EXE 名猜的 System32 兜底）。
    pub exe_path_verified: bool,

    pub cpu_usage: f32,


    pub memory_bytes: u64,


    pub physical_mem_bytes: u64,

    pub memory_pct: f32,


    pub physical_mem_pct: f32,

    pub disk_read_bps: u64,

    pub disk_write_bps: u64,


    pub net_bps: u64,

    pub net_total_bytes: u64,


    pub net_known: bool,


    pub ports: Vec<u16>,

    pub status: String,
}


pub struct ProcessSampler {
    cpu_table: find_stutter_core::win32::CpuUsageTable,

    prev_io: HashMap<(u32, u64), IoSnapshot>,

    prev_time: Option<Instant>,

    last_refresh_at: Option<Instant>,

    total_mem: u64,

    port_cache: HashMap<u32, Vec<u16>>,

    #[expect(clippy::type_complexity)]
    name_cache: HashMap<u32, (String, Option<u64>, String, Option<String>, bool)>,

    role_cache: HashMap<(u32, u64), Option<ChromiumRole>>,

    net: ProcessNetReader,
}

#[derive(Debug, Clone, Copy)]
struct IoSnapshot {
    read: u64,
    write: u64,
}


const MIN_CPU_UPDATE: Duration = Duration::from_millis(220);


const CPU_REFRESH_MS: u64 = 1_000;


const MIN_MANUAL_SAMPLE_GAP: Duration = Duration::from_millis(500);


const NET_WINDOW_SECS: i64 = 5;


const TOTAL_WINDOW_SECS: i64 = 180;


const NET_STALE_SECS: i64 = 15;


const NET_HEARTBEAT_STALE_SECS: i64 = 10;


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ProcessNetStat {

    bps: u64,

    total: u64,
}


struct ProcessNetReader {
    conn: Option<rusqlite::Connection>,

    shm: Option<find_stutter_core::live_shm::LiveShmReader>,

    db_path: Option<std::path::PathBuf>,
}


fn open_read_only(path: Option<&std::path::Path>) -> Option<rusqlite::Connection> {
    let path = path?;
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    find_stutter_core::logger::tune_sqlite_memory(&conn);
    Some(conn)
}

impl ProcessNetReader {

    fn new(db_path: Option<&std::path::Path>) -> Self {
        let db_path = db_path.map(|p| p.to_path_buf());
        Self {
            conn: None,
            shm: None,
            db_path,
        }
    }


    fn read(&mut self) -> (HashMap<u32, ProcessNetStat>, bool) {
        if self.shm.is_none()
            && let Some(path) = self.db_path.as_deref() {
                self.shm = find_stutter_core::live_shm::LiveShmReader::open(path);
            }
        if let Some(snap) = self.shm.as_ref().and_then(|r| r.read()) {
            let now = chrono::Utc::now();
            let fresh = snap.heartbeat_utc().is_some_and(|hb| {
                now.signed_duration_since(hb) < chrono::Duration::seconds(NET_HEARTBEAT_STALE_SECS)
            });
            if fresh {
                if !snap.net_enabled {
                    return (HashMap::new(), false);
                }
                let mut out = HashMap::with_capacity(snap.proc_net.len());
                for row in &snap.proc_net {
                    out.insert(
                        row.pid,
                        ProcessNetStat {
                            bps: row.sent_bps.saturating_add(row.recv_bps),
                            total: row.sent_total.saturating_add(row.recv_total),
                        },
                    );
                }
                return (out, true);
            }
        }


        self.shm = None;
        if self.conn.is_none() {
            self.conn = open_read_only(self.db_path.as_deref());
        }
        let Some(conn) = self.conn.as_ref() else {
            return (HashMap::new(), false);
        };
        let now = chrono::Utc::now();
        let status = conn
            .query_row(


                "SELECT enabled, session_id FROM net_tracer_status \
                 WHERE id = 1 AND substr(updated_at, 1, 19) >= ?1",
                rusqlite::params![(now - chrono::Duration::minutes(5))
                    .format("%Y-%m-%dT%H:%M:%S")
                    .to_string()],
                |r| Ok((r.get::<_, i64>(0)? == 1, r.get::<_, i64>(1)?.max(0) as u64)),
            )
            .ok();
        let Some((status_ok, current_session)) = status else {
            return (HashMap::new(), false);
        };

        let since = now.timestamp() - TOTAL_WINDOW_SECS;
        let rate_since = now.timestamp() - NET_WINDOW_SECS;
        let (all_rows, max_session) = {
            let mut stmt = match conn.prepare(
                "SELECT pid, sent_bps, recv_bps, sent_total, recv_total, ts, session_id, pid_start \
                 FROM process_net WHERE ts >= ?1 ORDER BY ts",
            ) {
                Ok(s) => s,
                Err(e) => {
                    log::warn!("process_net 查询准备失败，网络列降级显示「—」: {e}");
                    return (HashMap::new(), false);
                }
            };
            let rows = stmt.query_map(rusqlite::params![since], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u32,
                    r.get::<_, i64>(1)?.max(0) as u64,
                    r.get::<_, i64>(2)?.max(0) as u64,
                    r.get::<_, i64>(3)?.max(0) as u64,
                    r.get::<_, i64>(4)?.max(0) as u64,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?.max(0) as u64,
                    r.get::<_, i64>(7)?.max(0) as u64,
                ))
            });
            let Ok(rows) = rows else {
                return (HashMap::new(), false);
            };
            #[expect(clippy::type_complexity)]
            let mut all_rows: Vec<(u32, u64, u64, u64, u64, i64, u64, u64)> = Vec::new();
            let mut max_session: u64 = 0;
            for row in rows.flatten() {
                max_session = max_session.max(row.6);
                all_rows.push(row);
            }
            (all_rows, max_session)
        };

        let mut acc: HashMap<u32, (u64, u32, u64, u64, i64, u64)> = HashMap::new();
        let mut legacy_total: HashMap<u32, (i64, u64)> = HashMap::new();
        let mut max_ts: Option<i64> = None;
        for (pid, sent, recv, sent_total, recv_total, ts, session_id, pid_start) in all_rows {
            let bps = sent.saturating_add(recv);
            let total = sent_total.saturating_add(recv_total);
            max_ts = Some(max_ts.map_or(ts, |m: i64| m.max(ts)));


            let legacy = session_id == 0 && pid_start == 0;
            if legacy {
                let e = legacy_total.entry(pid).or_insert((i64::MIN, 0));
                if ts >= e.0 {
                    e.0 = ts;
                    e.1 = total;
                }
                continue;
            }


            let accepted_session = if current_session == 0 { max_session } else { current_session };
            if session_id != accepted_session {
                continue;
            }
            let e = acc.entry(pid).or_insert((0, 0, 0, 0, i64::MIN, 0));


            if e.5 != 0 && pid_start != 0 && pid_start != e.5 {
                *e = (0, 0, 0, 0, i64::MIN, pid_start);
            }
            if e.5 == 0 {
                e.5 = pid_start;
            }
            if ts >= rate_since {
                e.0 = e.0.saturating_add(bps);
                e.1 += 1;
            }
            if ts >= e.4 {
                e.4 = ts;
                e.2 = bps;
                e.3 = total;
            }
        }


        let fresh = max_ts.is_some_and(|m| now.timestamp() - m <= NET_STALE_SECS);

        if !status_ok {
            return (HashMap::new(), false);
        }


        if !fresh {
            let heartbeat_ok = conn
                .query_row(
                    "SELECT timestamp FROM service_heartbeat WHERE id = 1",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .ok()
                .and_then(|ts| chrono::DateTime::parse_from_rfc3339(&ts).ok())
                .is_some_and(|ts| {
                    now.signed_duration_since(ts.with_timezone(&chrono::Utc))
                        < chrono::Duration::seconds(NET_HEARTBEAT_STALE_SECS)
                });
            if !heartbeat_ok {
                return (HashMap::new(), false);
            }
        }

        let mut out: HashMap<u32, ProcessNetStat> = acc
            .into_iter()
            .map(|(pid, (sum, n, _latest_bps, total, _, _))| {

                let bps = if n > 0 { sum / u64::from(n) } else { 0 };
                (pid, ProcessNetStat { bps, total })
            })
            .collect();


        for (pid, (_, total)) in legacy_total {
            out.entry(pid)
                .or_insert(ProcessNetStat { bps: 0, total });
        }
        find_stutter_core::logger::shrink_sqlite_memory(conn);

        (out, true)
    }
}


#[derive(Debug, Clone, PartialEq, Eq)]
enum ChromiumRole {

    Browser,

    Renderer,

    Gpu,


    Utility(String),

    Crashpad,

    Other(String),
}


fn chromium_family_prefix(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "msedgewebview2.exe" => Some("WebView2"),
        "msedge.exe" => Some("Edge"),
        "chrome.exe" => Some("Chrome"),
        _ => None,
    }
}


fn is_chromium_family(name: &str) -> bool {
    chromium_family_prefix(name).is_some()
}


fn chromium_role_from_cmdline(cmdline: &str) -> ChromiumRole {
    let mut type_val: Option<String> = None;
    let mut sub: Option<String> = None;
    for raw_tok in cmdline.split_whitespace() {
        let s = raw_tok.trim_matches('"');
        if let Some(v) = s.strip_prefix("--type=") {
            type_val = Some(v.to_string());
        } else if let Some(v) = s.strip_prefix("--utility-sub-type=") {
            sub = Some(v.to_string());
        }
    }
    match type_val.as_deref() {
        None | Some("browser") => ChromiumRole::Browser,
        Some("renderer") => ChromiumRole::Renderer,
        Some("gpu-process") => ChromiumRole::Gpu,
        Some("crashpad-handler") => ChromiumRole::Crashpad,
        Some("utility") => ChromiumRole::Utility(
            sub.as_deref().map(utility_subtype_label).unwrap_or_default(),
        ),
        Some(other) => ChromiumRole::Other(other.to_string()),
    }
}


fn utility_subtype_label(raw: &str) -> String {
    if raw.contains("NetworkService") {
        "Network Service".into()
    } else if raw.contains("StorageService") {
        "Storage Service".into()
    } else if raw.contains("AudioService") {
        "Audio Service".into()
    } else if raw.contains("VideoCapture") {
        "Video Capture".into()
    } else if raw.contains("PdfService") {
        "PDF Service".into()
    } else if raw.contains("ScreenCapture") {
        "Screen Capture".into()
    } else {

        raw.rsplit('.').next().unwrap_or(raw).to_string()
    }
}


fn host_display_name(pid: u32, rows: &[ProcessRow], idx: &HashMap<u32, usize>) -> Option<String> {
    let mut cur = pid;
    for _ in 0..16 {
        let row = idx.get(&cur).map(|&i| &rows[i])?;
        if !is_chromium_family(&row.name) {
            let d = row.display_name.trim();
            return Some(if d.is_empty() { row.name.clone() } else { d.to_string() });
        }
        let parent = row.parent_pid;
        if parent == 0 || parent == cur {
            return None;
        }
        cur = parent;
    }
    None
}


fn annotate_chromium_rows(rows: &mut [ProcessRow], roles: &HashMap<u32, ChromiumRole>) {
    let idx: HashMap<u32, usize> = rows
        .iter()
        .enumerate()
        .map(|(i, r)| (r.pid, i))
        .collect();
    for i in 0..rows.len() {
        let role = roles.get(&rows[i].pid);
        if role.is_none() { continue; }
        let role = role.unwrap();
        let prefix = chromium_family_prefix(&rows[i].name);
        if prefix.is_none() { continue; }
        let prefix = prefix.unwrap();
        rows[i].display_name = match role {


            ChromiumRole::Browser if prefix == "WebView2" => match host_display_name(rows[i].pid, rows, &idx) {
                Some(host) => format!("{}: {}", prefix, host),
                None => prefix.to_string(),
            },
            ChromiumRole::Browser => rows[i].display_name.clone(),
            ChromiumRole::Renderer => format!("{} 渲染进程", prefix),
            ChromiumRole::Gpu => format!("{} GPU 进程", prefix),
            ChromiumRole::Utility(sub) if !sub.is_empty() => format!("{} 实用工具: {}", prefix, sub),
            ChromiumRole::Utility(_) => format!("{} 实用工具", prefix),
            ChromiumRole::Crashpad => format!("{} 崩溃处理", prefix),
            ChromiumRole::Other(t) => format!("{} {}", prefix, t),
        };
    }
}


impl ProcessSampler {
    pub fn new(db_path: Option<&std::path::Path>) -> Self {
        let total_mem = find_stutter_core::win32::system_memory_stats()
            .map(|m| m.total_bytes)
            .unwrap_or(1)
            .max(1);
        let mut cpu_table = find_stutter_core::win32::CpuUsageTable::default();
        cpu_table.refresh();
        Self {
            total_mem,
            cpu_table,
            prev_io: HashMap::new(),
            prev_time: None,
            last_refresh_at: Some(Instant::now()),
            port_cache: HashMap::new(),
            name_cache: HashMap::new(),
            role_cache: HashMap::new(),
            net: ProcessNetReader::new(db_path),
        }
    }

    fn initial_rows(&mut self) -> Vec<ProcessRow> {
        self.prev_time = Some(Instant::now());
        if self.cpu_table.rows.is_empty() {
            self.cpu_table.refresh();
            self.last_refresh_at = Some(Instant::now());
        }
        let total_mem = self.total_mem;
        let mut out = Vec::with_capacity(self.cpu_table.rows.len());
        for row in &self.cpu_table.rows {
            let io = IoSnapshot {
                read: row.read_bytes,
                write: row.write_bytes,
            };
            self.prev_io.insert((row.pid, row.created_at), io);
            let name = if row.name.is_empty() {
                format!("PID {}", row.pid)
            } else {
                row.name.clone()
            };
            let memory_bytes = row.commit_bytes;
            let physical_mem_bytes = row.private_working_set;
            out.push(ProcessRow {
                pid: row.pid,
                created_at: (row.created_at != 0).then_some(row.created_at),
                handle_count: Some(row.handle_count),
                thread_count: Some(row.thread_count),
                parent_pid: row.parent_pid,
                display_name: name.clone(),
                exe_path: None,
                exe_path_verified: false,
                name,
                cpu_usage: 0.0,
                memory_bytes,
                physical_mem_bytes,
                memory_pct: mem_pct(memory_bytes, total_mem),
                physical_mem_pct: mem_pct(physical_mem_bytes, total_mem),
                disk_read_bps: 0,
                disk_write_bps: 0,
                net_bps: 0,
                net_total_bytes: 0,
                net_known: false,
                ports: Vec::new(),
                status: "运行中".into(),
            });
        }
        for r in &mut out {
            let (display, exe_path, verified) =
                self.cached_display_info(r.pid, &r.name, r.created_at);
            r.display_name = display;
            r.exe_path = exe_path;
            r.exe_path_verified = verified;
        }
        prune_exe_path_cache(&out);
        out
    }

    pub fn refresh_cpu_only(&mut self) -> Option<&find_stutter_core::win32::CpuUsageTable> {
        self.cpu_table.refresh_cpu()?;
        self.last_refresh_at = Some(Instant::now());
        Some(&self.cpu_table)
    }

    pub fn sample(&mut self) -> Vec<ProcessRow> {
        if let Some(t) = self.last_refresh_at {
            let elapsed = t.elapsed();
            if elapsed < MIN_CPU_UPDATE {
                std::thread::sleep(MIN_CPU_UPDATE - elapsed);
            }
        }

        self.cpu_table.refresh();
        self.last_refresh_at = Some(Instant::now());

        let now = Instant::now();
        let dt = self.prev_time.map(|t| now.duration_since(t).as_secs_f64());

        if let Some(ms) = find_stutter_core::win32::system_memory_stats() {
            self.total_mem = ms.total_bytes.max(1);
        }
        let total_mem = self.total_mem;

        self.port_cache = port_map();

        let (net_map, net_known) = self.net.read();

        let mut rows: Vec<ProcessRow> = Vec::with_capacity(self.cpu_table.rows.len());
        let mut next_io = HashMap::with_capacity(self.cpu_table.rows.len());
        let mut roles: HashMap<u32, ChromiumRole> = HashMap::new();

        for p in &self.cpu_table.rows {
            let pid_u32 = p.pid;
            let cur = IoSnapshot {
                read: p.read_bytes,
                write: p.write_bytes,
            };
            let (mem, pws) = (p.commit_bytes, p.private_working_set);
            let instance = (pid_u32, p.created_at);

            let (read_bps, write_bps) = match (self.prev_io.get(&instance), dt) {
                (Some(prev), Some(dt)) if dt > 0.0 => (
                    rate(prev.read, cur.read, dt),
                    rate(prev.write, cur.write, dt),
                ),
                _ => (0, 0),
            };
            next_io.insert(instance, cur);

            let name = if p.name.is_empty() {
                format!("PID {pid_u32}")
            } else {
                p.name.clone()
            };
            if is_chromium_family(&name) {
                let role_opt = self
                    .role_cache
                    .entry(instance)
                    .or_insert_with(|| {
                        process_cmdline(pid_u32).map(|cmd| chromium_role_from_cmdline(&cmd))
                    });
                if let Some(role) = role_opt {
                    roles.insert(pid_u32, role.clone());
                }
            }

            let ports = self.port_cache.get(&pid_u32).cloned().unwrap_or_default();
            let net_stat = net_map.get(&pid_u32).copied().unwrap_or_default();
            rows.push(ProcessRow {
                pid: pid_u32,
                created_at: (p.created_at != 0).then_some(p.created_at),
                handle_count: Some(p.handle_count),
                thread_count: Some(p.thread_count),
                parent_pid: p.parent_pid,
                name,
                display_name: String::new(),
                exe_path: None,
                exe_path_verified: false,
                cpu_usage: self.cpu_table.cpu.get(&pid_u32).copied().unwrap_or_default(),
                memory_bytes: mem,
                physical_mem_bytes: pws,
                memory_pct: mem_pct(mem, total_mem),
                physical_mem_pct: mem_pct(pws, total_mem),
                disk_read_bps: read_bps,
                disk_write_bps: write_bps,
                net_bps: net_stat.bps,
                net_total_bytes: net_stat.total,
                net_known,
                ports,
                status: "运行中".into(),
            });
        }

        self.prev_io = next_io;
        self.prev_time = Some(now);
        self.role_cache.retain(|k, _| self.prev_io.contains_key(k));

        for r in &mut rows {
            let (display, exe_path, verified) =
                self.cached_display_info(r.pid, &r.name, r.created_at);
            r.display_name = display;
            r.exe_path = exe_path;
            r.exe_path_verified = verified;
        }

        if !roles.is_empty() {
            annotate_chromium_rows(&mut rows, &roles);
        }

        let live_identities: std::collections::HashSet<(u32, Option<u64>)> =
            rows.iter().map(|r| (r.pid, r.created_at)).collect();
        self.name_cache.retain(|pid, entry| {
            live_identities.contains(&(*pid, entry.1))
        });
        prune_exe_path_cache(&rows);

        rows
    }

    fn cached_display_info(
        &mut self,
        pid: u32,
        exe_name: &str,
        created_at: Option<u64>,
    ) -> (String, Option<String>, bool) {
        if let Some((cached_exe, cached_created, cached_display, cached_path, cached_verified)) =
            self.name_cache.get(&pid)
            && cached_exe == exe_name && *cached_created == created_at {
                return (cached_display.clone(), cached_path.clone(), *cached_verified);
            }
        let verified_path = cached_process_exe_path(pid, created_at);
        let verified = verified_path.is_some();
        let exe_path = verified_path.or_else(|| system32_fallback_path(exe_name));
        if let Some(path) = exe_path.as_deref() {
            let _ = crate::process_icons::icon_for_exe_path(path);
        }
        let display = exe_path
            .as_deref()
            .and_then(file_description)
            .unwrap_or_else(|| exe_name.to_string());
        self.name_cache.insert(
            pid,
            (
                exe_name.to_string(),
                created_at,
                display.clone(),
                exe_path.clone(),
                verified,
            ),
        );
        (display, exe_path, verified)
    }

    pub fn ports_of(&self, pid: u32) -> Vec<u16> {
        self.port_cache.get(&pid).cloned().unwrap_or_default()
    }

    pub fn cpu_count(&self) -> usize {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    }

    pub fn total_memory(&self) -> u64 {
        self.total_mem
    }
}


fn rate(prev: u64, cur: u64, dt: f64) -> u64 {
    (cur.saturating_sub(prev) as f64 / dt) as u64
}


fn mem_pct(bytes: u64, total_bytes: u64) -> f32 {
    (bytes as f64 / total_bytes.max(1) as f64 * 100.0) as f32
}


#[derive(Debug, Clone, PartialEq)]
pub struct GroupedProcess {

    pub name: String,

    pub root: ProcessRow,

    pub children: Vec<ProcessRow>,

    pub services: Vec<String>,

    pub windows: Vec<crate::window::AppWindowInfo>,

    /// 被拆出的独立应用的启动来源（启动者仍在运行时可定位）。
    pub origin: Option<crate::app_split::OriginInfo>,
}

impl GroupedProcess {
    pub fn total_count(&self) -> usize {
        1 + self.children.len()
    }
}


fn group_key(g: &GroupedProcess) -> String {
    match g.root.created_at {
        Some(created) => format!("{}:{}:{}", g.name.to_ascii_lowercase(), g.root.pid, created),
        None => format!("{}:{}", g.name.to_ascii_lowercase(), g.root.pid),
    }
}

fn parse_pid_key(key: &str) -> Option<(u32, Option<u64>)> {
    let rest = key.strip_prefix("p:")?;
    let mut parts = rest.split(':');
    let pid = parts.next()?.parse::<u32>().ok()?;
    let created = match parts.next() {
        Some(value) => Some(value.parse::<u64>().ok()?),
        None => None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((pid, created))
}

fn process_row_key(r: &ProcessRow) -> String {
    match r.created_at {
        Some(created) => format!("p:{}:{}", r.pid, created),
        None => format!("p:{}", r.pid),
    }
}

/// 旧标识没有创建时间时不匹配任何真实实例（真实进程都有创建时间），避免 PID 复用串用。
fn find_pid_row(
    rows: &[ProcessRow],
    pid: u32,
    created: Option<u64>,
) -> Option<&ProcessRow> {
    rows.iter().find(|r| r.pid == pid && r.created_at == created)
}

fn normalize_exe_path(path: &str) -> Option<String> {
    let trimmed = path.trim().trim_matches('"').replace('/', "\\");
    let mut parts: Vec<&str> = Vec::new();
    for part in trimmed.split('\\') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            parts.pop();
            continue;
        }
        parts.push(part);
    }
    (!parts.is_empty()).then(|| parts.join("\\").to_ascii_lowercase())
}

fn group_verified_exe_path(g: &GroupedProcess) -> Option<&str> {
    if g.root.exe_path_verified {
        g.root.exe_path.as_deref().filter(|p| !p.trim().is_empty())
    } else {
        g.children
            .iter()
            .find(|c| c.exe_path_verified)
            .and_then(|c| c.exe_path.as_deref())
            .filter(|p| !p.trim().is_empty())
    }
}

fn group_path_key(g: &GroupedProcess) -> Option<String> {
    group_verified_exe_path(g).and_then(normalize_exe_path)
}

fn group_has_window(
    g: &GroupedProcess,
    windows: &std::collections::HashMap<u32, Vec<crate::window::AppWindowInfo>>,
) -> bool {
    std::iter::once(&g.root)
        .chain(g.children.iter())
        .any(|r| windows.get(&r.pid).is_some_and(|ws| !ws.is_empty()))
}

fn root_order_key(r: &ProcessRow) -> (u64, u32) {
    (r.created_at.unwrap_or(0), r.pid)
}

fn merge_group_into(target: &mut GroupedProcess, incoming: GroupedProcess) {
    if target.origin.is_none() {
        target.origin = incoming.origin;
    }
    target.children.push(incoming.root);
    target.children.extend(incoming.children);
}

struct PreGroup {
    group: GroupedProcess,
    has_window: bool,
    path_key: Option<String>,
    independent: bool,
}

fn merge_path_bucket(bucket: Vec<PreGroup>) -> Vec<GroupedProcess> {
    let windowed = bucket.iter().filter(|p| p.has_window).count();
    let mut items: Vec<GroupedProcess> = bucket.into_iter().map(|p| p.group).collect();
    if windowed >= 2 {
        // 同一路径下多个各自拥有可见窗口的根：是同时运行的独立实例，不按路径/名称强行合并。
        return items;
    }
    items.sort_by_key(|g| root_order_key(&g.root));
    let mut base = items.remove(0);
    for incoming in items {
        merge_group_into(&mut base, incoming);
    }
    base.children.sort_by_key(|r| r.pid);
    vec![base]
}

/// 同名分组二次归并：先按真实 EXE 路径区分安装/实例；同一路径仅合并碎片，
/// 多个带窗口的根各自保留；手动规则/同 EXE 拆出的独立根不参与（C8/C10）。
fn merge_same_name_groups(pre_groups: Vec<PreGroup>) -> Vec<GroupedProcess> {
    let mut out: Vec<GroupedProcess> = Vec::new();
    let mut name_order: Vec<String> = Vec::new();
    let mut buckets: HashMap<String, Vec<PreGroup>> = HashMap::new();
    for pre in pre_groups {
        let lower = pre.group.name.to_ascii_lowercase();
        let unmerged = is_unmerged_exe(&lower) || !pre.group.services.is_empty();
        let independent = pre.independent;
        if unmerged || independent {
            out.push(pre.group);
            continue;
        }
        if !buckets.contains_key(&lower) {
            name_order.push(lower.clone());
        }
        buckets.entry(lower).or_default().push(pre);
    }
    for name in name_order {
        let Some(candidates) = buckets.remove(&name) else {
            continue;
        };
        let mut known_order: Vec<String> = Vec::new();
        let mut known: HashMap<String, Vec<PreGroup>> = HashMap::new();
        let mut unknown: Vec<PreGroup> = Vec::new();
        for pre in candidates {
            match pre.path_key.clone() {
                Some(key) => {
                    if !known.contains_key(&key) {
                        known_order.push(key.clone());
                    }
                    known.entry(key).or_default().push(pre);
                }
                None => unknown.push(pre),
            }
        }
        for key in known_order {
            if let Some(bucket) = known.remove(&key) {
                out.extend(merge_path_bucket(bucket));
            }
        }
        if !unknown.is_empty() {
            out.extend(merge_path_bucket(unknown));
        }
    }
    out.sort_by_key(|g| g.root.pid);
    out
}


fn system32_fallback_path(exe_name: &str) -> Option<String> {
    if !exe_name.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let p = root.join("System32").join(exe_name);
    p.is_file().then(|| p.to_string_lossy().into_owned())
}

/// 真实 exe 路径缓存：按 (PID, 创建时间) 定位实例，PID 复用不会命中旧路径。
fn exe_path_cache() -> &'static Mutex<HashMap<(u32, u64), Option<String>>> {
    #[expect(clippy::type_complexity)]
    static CACHE: OnceLock<Mutex<HashMap<(u32, u64), Option<String>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached_process_exe_path(pid: u32, created_at: Option<u64>) -> Option<String> {
    let Some(created) = created_at else {
        return process_exe_path(pid);
    };
    let key = (pid, created);
    if let Some(hit) = exe_path_cache().lock().unwrap().get(&key) {
        return hit.clone();
    }
    let path = process_exe_path(pid);
    let mut cache = exe_path_cache().lock().unwrap();
    if cache.len() > 4096 {
        cache.clear();
    }
    cache.insert(key, path.clone());
    path
}

fn prune_exe_path_cache(rows: &[ProcessRow]) {
    let live: std::collections::HashSet<(u32, u64)> = rows
        .iter()
        .filter_map(|r| r.created_at.map(|created| (r.pid, created)))
        .collect();
    let mut cache = exe_path_cache().lock().unwrap();
    cache.retain(|key, _| live.contains(key));
}

fn is_launcher_boundary(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "explorer.exe"
            | "services.exe"
            | "svchost.exe"
            | "wininit.exe"
            | "winlogon.exe"
            | "smss.exe"
            | "csrss.exe"
            | "sihost.exe"
            | "userinit.exe"
            | "taskhostw.exe"
            | "runtimebroker.exe"
            | "dllhost.exe"
            | "dwm.exe"
            | "applicationframehost.exe"
            | "startmenuexperiencehost.exe"
            | "searchhost.exe"
            | "searchapp.exe"
            | "shellexperiencehost.exe"
            | "powertoys.runner.exe"
            | "powertoys.run.exe"
            | "wt.exe"
            | "windowsterminal.exe"
            | "conhost.exe"
            | "system"
            | "[system process]"
            | "registry"
            | "memory compression"
    )
}

fn is_unmerged_exe(name_lower: &str) -> bool {
    is_launcher_boundary(name_lower)
        || matches!(
            name_lower,
            "conhost.exe"
                | "cmd.exe"
                | "powershell.exe"
                | "pwsh.exe"
                | "backgroundtaskhost.exe"
                | "wmiprvse.exe"
                | "fontdrvhost.exe"
                | "msedgewebview2.exe"
        )
}

pub fn group_processes(
    rows: &[ProcessRow],
    services: &std::collections::HashMap<u32, Vec<String>>,
    windows: &std::collections::HashMap<u32, Vec<crate::window::AppWindowInfo>>,
) -> Vec<GroupedProcess> {
    build_groups(
        rows,
        services,
        windows,
        legacy_owner_map(rows),
        &HashMap::new(),
        &std::collections::HashSet::new(),
    )
}

/// C8/C9: 按独立应用边界分组（视觉归属 = 资源统计范围 = 结束任务范围）。
pub fn group_processes_with(
    rows: &[ProcessRow],
    services: &std::collections::HashMap<u32, Vec<String>>,
    windows: &std::collections::HashMap<u32, Vec<crate::window::AppWindowInfo>>,
    settings: &SplitSettings,
) -> Vec<GroupedProcess> {
    let outcome = crate::app_split::resolve_ownership(rows, windows, settings);
    let owner_of = if outcome.owner_of.is_empty() {
        legacy_owner_map(rows)
    } else {
        outcome.owner_of
    };
    build_groups(
        rows,
        services,
        windows,
        owner_of,
        &outcome.origins,
        &outcome.independent_roots,
    )
}

fn build_groups(
    rows: &[ProcessRow],
    services: &std::collections::HashMap<u32, Vec<String>>,
    windows: &std::collections::HashMap<u32, Vec<crate::window::AppWindowInfo>>,
    owner_of: HashMap<u32, u32>,
    origins: &HashMap<u32, crate::app_split::OriginInfo>,
    independent_roots: &std::collections::HashSet<u32>,
) -> Vec<GroupedProcess> {

    let mut trees: std::collections::BTreeMap<u32, Vec<ProcessRow>> = Default::default();
    for r in rows {
        let root_pid = owner_of.get(&r.pid).copied().unwrap_or(r.pid);
        trees.entry(root_pid).or_default().push(r.clone());
    }

    let mut pre_groups: Vec<PreGroup> = Vec::with_capacity(trees.len());
    for (root_pid, mut members) in trees {
        let root_pos = members.iter().position(|r| r.pid == root_pid).unwrap_or(0);
        let root = members.swap_remove(root_pos);
        members.sort_by_key(|r| r.pid);
        let svc = services.get(&root.pid).cloned().unwrap_or_default();
        let group = GroupedProcess {
            name: root.name.clone(),
            root,
            children: members,
            services: svc,
            windows: Vec::new(),
            origin: origins.get(&root_pid).cloned(),
        };
        let has_window = group_has_window(&group, windows);
        let path_key = group_path_key(&group);
        let independent = independent_roots.contains(&root_pid);
        pre_groups.push(PreGroup {
            group,
            has_window,
            path_key,
            independent,
        });
    }

    let mut out = merge_same_name_groups(pre_groups);

    for g in &mut out {
        g.windows.clear();
        let mut seen_hwnd = std::collections::HashSet::new();
        for pid in std::iter::once(g.root.pid).chain(g.children.iter().map(|c| c.pid)) {
            if let Some(ws) = windows.get(&pid) {
                for w in ws {
                    if seen_hwnd.insert(w.hwnd) {
                        g.windows.push(w.clone());
                    }
                }
            }
        }
    }
    out
}


pub fn group_aggregate(g: &GroupedProcess) -> ProcessRow {
    let mut acc = g.root.clone();
    for r in &g.children {
        accumulate_group_row(&mut acc, r);
    }
    acc
}

fn accumulate_group_row(acc: &mut ProcessRow, row: &ProcessRow) {
    acc.cpu_usage += row.cpu_usage;
    acc.memory_bytes += row.memory_bytes;
    acc.physical_mem_bytes += row.physical_mem_bytes;
    acc.disk_read_bps = acc.disk_read_bps.saturating_add(row.disk_read_bps);
    acc.disk_write_bps = acc.disk_write_bps.saturating_add(row.disk_write_bps);
    acc.net_bps = acc.net_bps.saturating_add(row.net_bps);
    acc.net_total_bytes = acc.net_total_bytes.saturating_add(row.net_total_bytes);
    acc.net_known |= row.net_known;
}


fn legacy_owner_map(rows: &[ProcessRow]) -> HashMap<u32, u32> {
    let by_pid: HashMap<u32, &ProcessRow> = rows.iter().map(|r| (r.pid, r)).collect();

    let mut owner_of: HashMap<u32, u32> = HashMap::with_capacity(rows.len());
    for r in rows {
        let self_lower = r.name.to_ascii_lowercase();
        if is_launcher_boundary(&self_lower) {
            let mut cur = r.pid;
            let mut visited = std::collections::HashSet::new();
            visited.insert(cur);
            while let Some(cur_row) = by_pid.get(&cur) {
                let p = cur_row.parent_pid;
                if p == 0 || !visited.insert(p) {
                    break;
                }
                match by_pid.get(&p) {
                    Some(pr) if pr.name.eq_ignore_ascii_case(&r.name) && self_lower != "svchost.exe" => {
                        cur = p;
                    }
                    _ => break,
                }
            }
            owner_of.insert(r.pid, cur);
            continue;
        }

        let mut cur = r.pid;
        let mut visited = std::collections::HashSet::new();
        visited.insert(cur);
        while let Some(cur_row) = by_pid.get(&cur) {
            let p = cur_row.parent_pid;
            if p == 0 || !visited.insert(p) {
                break;
            }
            let Some(pr) = by_pid.get(&p) else {
                break;
            };
            if is_launcher_boundary(&pr.name.to_ascii_lowercase()) {
                break;
            }
            cur = p;
        }
        owner_of.insert(r.pid, cur);
    }
    owner_of
}


pub fn sort_groups(groups: &mut [GroupedProcess], column: &str, ascending: bool) {
    let by_name = matches!(column, "name" | "status");


    let keys: Vec<(f64, String)> = groups
        .iter()
        .map(|g| {
            let agg = group_aggregate(g);
            let num = match column {
            "pid" => agg.pid as f64,
            "cpu" => agg.cpu_usage as f64,
            "mem" => agg.memory_bytes as f64,
            "pmem" => agg.physical_mem_bytes as f64,
                "disk" => (agg.disk_read_bps + agg.disk_write_bps) as f64,
                "net" => agg.net_bps as f64,
                "nettotal" => agg.net_total_bytes as f64,


                "port" => {
                    let mut all: Vec<u16> = g.root.ports.clone();
                    for c in &g.children {
                        all.extend_from_slice(&c.ports);
                    }
                    all.sort();
                    all.dedup();
                    let count = all.len() as f64;
                    let min_port = all.first().copied().unwrap_or(u16::MAX) as f64;

                    count * 100_000.0 + min_port
                }
                _ => 0.0,
            };
            (num, g.name.to_ascii_lowercase())
        })
        .collect();


    let mut order: Vec<usize> = (0..groups.len()).collect();
    order.sort_by(|&a, &b| {
        let o = if by_name {
            keys[a].1.cmp(&keys[b].1)
        } else {
            keys[a].0.partial_cmp(&keys[b].0).unwrap_or(std::cmp::Ordering::Equal)
        };
        if ascending { o } else { o.reverse() }
    });


    let n = groups.len();
    let mut visited = vec![false; n];
    for i in 0..n {
        if visited[i] {
            continue;
        }
        visited[i] = true;
        let mut cur = i;
        while order[cur] != i {
            let next = order[cur];
            groups.swap(cur, next);
            visited[next] = true;
            cur = next;
        }
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceSort {

    pub key: &'static str,

    pub full_columns: bool,
}


pub fn resource_sort(kind: &str) -> Option<ResourceSort> {
    match kind {
        "cpu" => Some(ResourceSort {
            key: "cpu",
            full_columns: false,
        }),
        "net" => Some(ResourceSort {
            key: "net",
            full_columns: false,
        }),
        "mem" => Some(ResourceSort {
            key: "pmem",
            full_columns: true,
        }),
        _ => None,
    }
}





#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillError {

    NotFound,

    Permission,

    Other(u32),
}


fn hresult_to_win32(hr: i32) -> u32 {
    let u = hr as u32;
    if u >> 16 == 0x8007 {
        u & 0xFFFF
    } else {
        u
    }
}


#[cfg(windows)]
pub fn kill_process(pid: u32) -> Result<(), KillError> {
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND,
    };
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        let handle = match OpenProcess(PROCESS_TERMINATE, false, pid) {
            Ok(h) => h,
            Err(e) => {
                let code = hresult_to_win32(e.code().0);
                return if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_NOT_FOUND.0 {
                    Err(KillError::NotFound)
                } else if code == ERROR_ACCESS_DENIED.0 {
                    Err(KillError::Permission)
                } else {
                    Err(KillError::Other(code))
                };
            }
        };
        let ok = TerminateProcess(handle, 1);
        if ok.is_ok() {
            let _ = CloseHandle(handle);
            return Ok(());
        }


        let code = ok.err().map(|e| hresult_to_win32(e.code().0)).unwrap_or(0);
        let _ = CloseHandle(handle);
        if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_NOT_FOUND.0 {
            Err(KillError::NotFound)
        } else if code == ERROR_ACCESS_DENIED.0 {
            Err(KillError::Permission)
        } else {
            Err(KillError::Other(code))
        }
    }
}

#[cfg(not(windows))]
pub fn kill_process(pid: u32) -> Result<(), KillError> {
    let mut sys = sysinfo::System::new_all();
    sys.refresh_processes(
        sysinfo::ProcessesToUpdate::Some(&[sysinfo::Pid::from_u32(pid)]),
        true,
    );
    match sys.process(sysinfo::Pid::from_u32(pid)) {
        Some(p) if p.kill() => Ok(()),
        Some(_) => Err(KillError::Permission),
        None => Err(KillError::NotFound),
    }
}


#[cfg(windows)]
pub fn collect_process_tree(root: u32, rows: &[ProcessRow]) -> Vec<u32> {
    use std::collections::HashMap;

    let mut children_of: HashMap<u32, Vec<u32>> = HashMap::new();
    for r in rows {
        children_of.entry(r.parent_pid).or_default().push(r.pid);
    }


    let mut order: Vec<(u32, u32)> = Vec::new();
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut queue: Vec<(u32, u32)> = vec![(root, 0)];
    while let Some((pid, depth)) = queue.pop() {
        if let Some(kids) = children_of.get(&pid) {
            for k in kids {

                if *k != root && seen.insert(*k) {
                    order.push((*k, depth + 1));
                    queue.push((*k, depth + 1));
                }
            }
        }
    }

    order.sort_by_key(|a| std::cmp::Reverse(a.1));
    order.into_iter().map(|(pid, _)| pid).collect()
}

#[cfg(not(windows))]
pub fn collect_process_tree(_root: u32, _rows: &[ProcessRow]) -> Vec<u32> {
    Vec::new()
}


#[cfg(windows)]
pub fn kill_process_tree(root: u32, rows: &[ProcessRow]) -> (usize, Option<KillError>) {
    let to_kill = collect_process_tree(root, rows);
    let mut killed = 0usize;


    let mut first_err: Option<KillError> = None;
    let mut record_err = |e: KillError| {
        match e {
            KillError::Permission => first_err = Some(e),
            _ => {
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    };
    for pid in &to_kill {
        match kill_process(*pid) {
            Ok(()) => killed += 1,
            Err(e) => {
                log::warn!("结束进程树：终止子进程 {} 失败: {:?}", pid, e);
                record_err(e);
            }
        }
    }

    match kill_process(root) {
        Ok(()) => killed += 1,
        Err(e) => {
            log::warn!("结束进程树：终止根进程 {} 失败: {:?}", root, e);
            record_err(e);
        }
    }
    (killed, first_err)
}

#[cfg(not(windows))]
pub fn kill_process_tree(_root: u32, _rows: &[ProcessRow]) -> (usize, Option<KillError>) {

    (0, None)
}


#[cfg(windows)]
fn set_clipboard_text(text: &str) {
    use windows::Win32::Foundation::{HANDLE, HWND};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };


    const CF_UNICODETEXT: u32 = 13;
    unsafe {
        if !OpenClipboard(Some(HWND::default())).is_ok() {
            return;
        }
        if EmptyClipboard().is_ok() {

            let mut wide: Vec<u16> = text.encode_utf16().collect();
            wide.push(0);
            if let Ok(h) = GlobalAlloc(GMEM_MOVEABLE, wide.len() * std::mem::size_of::<u16>()) {
                let ptr = GlobalLock(h);
                if !ptr.is_null() {
                    std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr as *mut u16, wide.len());
                    let _ = GlobalUnlock(h);

                    if SetClipboardData(CF_UNICODETEXT, Some(HANDLE(h.0))).is_err() {
                        let _ = windows::Win32::Foundation::GlobalFree(Some(h));
                    }
                } else {
                    let _ = windows::Win32::Foundation::GlobalFree(Some(h));
                }
            }
        }
        let _ = CloseClipboard();
    }
}

#[cfg(not(windows))]
fn set_clipboard_text(_text: &str) {}


pub fn process_detail(pid: u32, name: &str, row: Option<&ProcessRow>, nb_cpus: usize) -> String {
    process_detail_with_readiness(pid, name, row, nb_cpus, true,
        find_stutter_core::types::DetectionConfig::default().handle_leak_threshold)
}

#[cfg(windows)]
fn process_detail_with_readiness(
    pid: u32,
    name: &str,
    row: Option<&ProcessRow>,
    nb_cpus: usize,
    rates_ready: bool,
    handle_threshold: u32,
) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("名称: {}", name));
    lines.push(format!("PID: {}", pid));
    if let Some(r) = row {
        let cpu_pct = (r.cpu_usage / nb_cpus.max(1) as f32).clamp(0.0, 100.0);
        let cpu = if rates_ready { format!("{cpu_pct:.1}%") } else { "—".into() };
        let disk = if rates_ready { format_disk_short(r) } else { "—".into() };
        lines.push(format!(
            "CPU: {}    专用工作集: {}    提交内存: {}",
            cpu,
            format_mem(r.physical_mem_bytes),
            format_mem(r.memory_bytes)
        ));
        lines.push(format!(
            "磁盘: {}    网络: {}    累计网络: {}",
            disk,
            format_net_short(r),
            format_net_total(r)
        ));
        if !r.ports.is_empty() {
            lines.push(format!("监听端口: {}", format_ports_full(&r.ports)));
        }
    }
    if let Some(p) = process_exe_path(pid) {
        lines.push(format!("路径: {}", p));
    }
    let user = process_user(pid);
    if !user.is_empty() {
        lines.push(format!("用户: {}", user));
    }
    if let Some(cmdline) = process_cmdline(pid) {
        lines.push(format!("命令行: {}", cmdline));
    }
    lines.push(format!("线程数: {}", process_thread_count(pid)));
    let handles = row.and_then(|r| r.handle_count).or_else(|| process_handle_count(pid));
    lines.push(detail_handle_text(pid, name, handles, handle_threshold, 0, None));
    if let Some(t) = process_start_time(pid) {
        lines.push(format!("启动时间: {}", t));
    }
    if let Some((commit, pws, _)) = process_memory_detail(pid) {
        lines.push(format!(
            "内存明细: 提交大小 {} / 专用工作集 {}",
            format_mem(commit),
            format_mem(pws)
        ));
    }
    lines.join("\n")
}

#[cfg(not(windows))]
fn process_detail_with_readiness(
    pid: u32,
    name: &str,
    row: Option<&ProcessRow>,
    nb_cpus: usize,
    rates_ready: bool,
    handle_threshold: u32,
) -> String {
    let mut lines = vec![format!("名称: {}\nPID: {}", name, pid)];
    lines.push(detail_handle_text(pid, name, row.and_then(|r| r.handle_count), handle_threshold, 0, None));
    if let Some(r) = row {
        let cpu_pct = r.cpu_usage / nb_cpus.max(1) as f32;
        let cpu = if rates_ready { format!("{cpu_pct:.1}%") } else { "—".into() };
        lines.push(format!("CPU: {} 内存: {}", cpu, format_mem(r.memory_bytes)));
    }
    lines.join("\n")
}


fn open_process_detail(
    ui: &crate::ProcessList,
    pid: u32,
    cache: &ProcessSnapshotCache,
    detail_text: &Mutex<String>,
    handle_threshold: u32,
    split: &Mutex<SplitSettings>,
) {
    let snapshot = cache.lock().unwrap().clone();
    let row = snapshot.rows.iter().find(|r| r.pid == pid);
    let name = row
        .map(|r| {
            if r.display_name != r.name {
                format!("{}（{}）", r.display_name, r.name)
            } else {
                r.name.clone()
            }
        })
        .unwrap_or_else(|| format!("PID {}", pid));
    let exe_path = row
        .and_then(|r| r.exe_path.clone())
        .or_else(|| process_exe_path(pid));
    let icon_img = crate::process_icons::ui_icon(exe_path.as_deref());
    let is_sys = crate::kernel_diag::is_system_kernel_process(pid, &name);
    let mut detail = process_detail_with_readiness(
        pid, &name, row, snapshot.nb_cpus, snapshot.full_at.is_some(),
        handle_threshold,
    );
    if is_sys {
        detail.push_str("\n\n说明: System (PID 4) 是 Windows 内核宿主进程，不能直接结束任务；多进程日常运行时常驻上万句柄属于正常基线。点击上方「系统诊断」可查看内核池与驱动占用归因及处理建议。");
    }
    // 被拆出的独立应用保留启动来源线索，启动者仍在运行时可直接定位
    let (origin_text, origin_pid) = {
        let groups = snapshot.groups(&split.lock().unwrap());
        groups
            .iter()
            .find(|g| g.root.pid == pid || g.children.iter().any(|c| c.pid == pid))
            .and_then(|g| g.origin.as_ref())
            .map(|o| {
                let alive = snapshot.rows.iter().any(|r| r.pid == o.launcher_pid);
                let text = if alive {
                    format!("启动来源：{}", o.launcher_name)
                } else {
                    format!("启动来源：{}（已退出）", o.launcher_name)
                };
                (text, if alive { o.launcher_pid as i32 } else { 0 })
            })
            .unwrap_or_default()
    };
    ui.set_detail_origin_text(SharedString::from(origin_text));
    ui.set_detail_origin_pid(origin_pid);
    *detail_text.lock().unwrap() = detail.clone();
    ui.set_detail_pid(pid as i32);
    ui.set_detail_is_system(is_sys);
    ui.set_detail_title(SharedString::from(format!("{}  ·  PID {}", name, pid)));
    ui.set_detail_text(SharedString::from(detail));
    if let Some(img) = icon_img {
        ui.set_detail_icon(img);
        ui.set_detail_has_icon(true);
    } else {
        ui.set_detail_has_icon(false);
    }
    ui.set_detail_visible(true);
}


#[cfg(windows)]
fn process_cmdline(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process_handle: *mut core::ffi::c_void,
            process_information_class: u32,
            process_information: *mut core::ffi::c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
    const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u8; 1024];
        let mut ret_len: u32 = 0;
        let mut st = NtQueryInformationProcess(
            handle.0,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast(),
            buf.len() as u32,
            &mut ret_len,
        );
        if (st == STATUS_INFO_LENGTH_MISMATCH
            || st == STATUS_BUFFER_TOO_SMALL
            || st == STATUS_BUFFER_OVERFLOW)
            && (ret_len as usize) > buf.len()
            && (ret_len as usize) <= 256 * 1024
        {
            buf.resize(ret_len as usize, 0);
            st = NtQueryInformationProcess(
                handle.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut ret_len,
            );
        }
        let _ = CloseHandle(handle);
        if st < 0 || buf.len() < std::mem::size_of::<UnicodeString>() {
            return None;
        }
        let us = buf.as_ptr().cast::<UnicodeString>().read_unaligned();
        let byte_len = us.length as usize;
        if byte_len == 0 {
            return None;
        }
        let start = buf.as_ptr().addr();
        let end = start + buf.len();
        let ptr_addr = us.buffer.addr();
        if !(start..end).contains(&ptr_addr)
            || ptr_addr + byte_len > end
            || ptr_addr % 2 != 0
        {
            return None;
        }
        let slice = std::slice::from_raw_parts(us.buffer, byte_len / 2);
        let text = String::from_utf16_lossy(slice).trim().to_string();
        (!text.is_empty()).then_some(text)
    }
}

#[cfg(not(windows))]
fn process_cmdline(_pid: u32) -> Option<String> {
    None
}


#[cfg(windows)]
fn process_thread_count(pid: u32) -> u64 {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    unsafe {
        let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) {
            Ok(h) => h,
            Err(_) => return 0,
        };
        let mut entry: THREADENTRY32 = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut count = 0u64;
        if Thread32First(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32OwnerProcessID == pid {
                    count += 1;
                }
                if Thread32Next(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        count
    }
}


#[cfg(windows)]
fn process_handle_count(pid: u32) -> Option<u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        GetProcessHandleCount, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut count: u32 = 0;
        let ok = GetProcessHandleCount(handle, &mut count);
        let _ = CloseHandle(handle);
        ok.ok()?;
        Some(count)
    }
}


#[cfg(windows)]
fn process_creation_time(pid: u32) -> Option<windows::Win32::Foundation::FILETIME> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut creation: windows::Win32::Foundation::FILETIME = std::mem::zeroed();
        let mut exit: windows::Win32::Foundation::FILETIME = std::mem::zeroed();
        let mut kernel: windows::Win32::Foundation::FILETIME = std::mem::zeroed();
        let mut user: windows::Win32::Foundation::FILETIME = std::mem::zeroed();
        let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        let _ = CloseHandle(handle);
        ok.ok()?;
        (exit.dwHighDateTime == 0 && exit.dwLowDateTime == 0).then_some(creation)
    }
}

#[cfg(windows)]
fn process_creation_ticks(pid: u32) -> Option<u64> {
    let t = process_creation_time(pid)?;
    Some((u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime))
}

#[cfg(not(windows))]
fn process_creation_ticks(_pid: u32) -> Option<u64> {
    None
}

#[cfg(windows)]
fn process_start_time(pid: u32) -> Option<String> {
    use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let creation = process_creation_time(pid)?;
    unsafe {
        let mut utc: windows::Win32::Foundation::SYSTEMTIME = std::mem::zeroed();
        FileTimeToSystemTime(&creation, &mut utc).ok()?;
        let mut local: windows::Win32::Foundation::SYSTEMTIME = std::mem::zeroed();
        SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).ok()?;
        Some(format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond
        ))
    }
}


#[cfg(windows)]
fn process_memory_detail(pid: u32) -> Option<(u64, u64, u64)> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut mc: PROCESS_MEMORY_COUNTERS_EX2 = std::mem::zeroed();
        mc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;


        let p = &mut mc as *mut PROCESS_MEMORY_COUNTERS_EX2 as *mut PROCESS_MEMORY_COUNTERS;
        let ok = GetProcessMemoryInfo(handle, p, mc.cb);
        let _ = CloseHandle(handle);
        ok.ok()?;
        Some((
            mc.PagefileUsage as u64,
            mc.PrivateWorkingSetSize as u64,
            mc.WorkingSetSize as u64,
        ))
    }
}


#[cfg(not(windows))]
fn process_memory_detail(_pid: u32) -> Option<(u64, u64, u64)> {
    None
}


#[cfg(windows)]
fn wide_static(s: &str) -> Vec<u16> {
    use std::sync::OnceLock;
    static CACHE: OnceLock<std::sync::Mutex<Vec<u16>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(Vec::new()));
    let mut buf = cache.lock().unwrap();
    buf.clear();
    buf.extend(s.encode_utf16());
    buf.push(0);
    buf.clone()
}


fn hit_test_row(ui: &crate::ProcessList, sx: i32, sy: i32) -> Option<(String, i32, String, bool, i32)> {
    use slint::Model;
    use windows::Win32::Foundation::POINT;
    use windows::Win32::Graphics::Gdi::ScreenToClient;
    use windows::Win32::UI::WindowsAndMessaging::WindowFromPoint;

    let hwnd = crate::window::extract_hwnd_from(ui.window())?;

    let screen_pt = POINT { x: sx, y: sy };
    if unsafe { WindowFromPoint(screen_pt) } != hwnd {
        return None;
    }

    let mut client_pt = screen_pt;
    let _ = unsafe { ScreenToClient(hwnd, &mut client_pt) };
    let scale = ui.window().scale_factor();
    let y_logical = client_pt.y as f32 / scale;

    let x = client_pt.x as f32 / scale - ui.get_list_left();
    let y = y_logical - ui.get_list_top();
    if !(0.0..ui.get_list_visible_width()).contains(&x)
        || !(0.0..ui.get_list_visible_height()).contains(&y)
    {
        return None;
    }
    let idx = ((y - ui.get_list_scroll_y()) / ui.get_list_row_height()) as usize;
    let model = ui.get_process_model();
    if idx >= model.row_count() {
        return None;
    }
    let row = model.row_data(idx)?;
    (row.pid > 0).then(|| {
        (
            row.row_key.to_string(),
            row.pid,
            row.name.to_string(),
            row.is_group,
            row.child_count,
        )
    })
}


#[cfg(windows)]
pub fn open_process_location(pid: u32) -> anyhow::Result<()> {
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let path = process_exe_path(pid).ok_or_else(|| {
        anyhow::anyhow!("无法获取进程 {} 的可执行文件路径（权限不足或进程已退出）", pid)
    })?;
    log::info!("打开文件所在的位置: {} (PID {})", path, pid);


    let params = format!("/select,\"{}\"", path);
    let result = unsafe {
        ShellExecuteW(
            None,
            windows::core::w!("open"),
            windows::core::w!("explorer.exe"),
            windows::core::PCWSTR(wide_static(&params).as_ptr()),
            None,
            SW_SHOWNORMAL,
        )
    };

    if result.0 as usize <= 32 {
        Err(anyhow::anyhow!(
            "ShellExecuteW 启动资源管理器失败 (code={})",
            result.0 as usize
        ))
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn open_process_location(_pid: u32) -> anyhow::Result<()> {
    Err(anyhow::anyhow!("当前平台不支持打开文件所在位置"))
}


#[cfg(windows)]
fn process_exe_path(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 32 * 1024];
        let mut len = buf.len() as u32;
        let result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        result.ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

#[cfg(not(windows))]
fn process_exe_path(_pid: u32) -> Option<String> {
    None
}


#[cfg(windows)]
fn file_description(path: &str) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    let path_w: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let size = unsafe { GetFileVersionInfoSizeW(windows::core::PCWSTR(path_w.as_ptr()), None) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            windows::core::PCWSTR(path_w.as_ptr()),
            Some(0),
            size,
            buf.as_mut_ptr() as *mut _,
        )
    };
    if ok.is_err() {
        return None;
    }

    let trans_block: Vec<u16> = "\\VarFileInfo\\Translation"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut trans_len = 0u32;
    let mut trans_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let ok_t = unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const _,
            windows::core::PCWSTR(trans_block.as_ptr()),
            &mut trans_ptr,
            &mut trans_len,
        )
    };
    if !ok_t.as_bool() || trans_len == 0 {
        return None;
    }
    let trans =
        unsafe { std::slice::from_raw_parts(trans_ptr as *const u16, (trans_len as usize) / 2) };
    if trans.is_empty() {
        return None;
    }
    let (lang, codepage) = (trans[0], trans[1]);
    let sub = format!("\\StringFileInfo\\{:04X}{:04X}\\FileDescription", lang, codepage);
    let sub_w: Vec<u16> = sub.encode_utf16().chain(std::iter::once(0)).collect();
    let mut desc_len = 0u32;
    let mut desc_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let ok_d = unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const _,
            windows::core::PCWSTR(sub_w.as_ptr()),
            &mut desc_ptr,
            &mut desc_len,
        )
    };
    if !ok_d.as_bool() || desc_len == 0 {
        return None;
    }

    let desc_slice = unsafe {
        std::slice::from_raw_parts(desc_ptr as *const u16, (desc_len as usize).saturating_sub(1))
    };
    let s = String::from_utf16_lossy(desc_slice).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

#[cfg(not(windows))]
fn file_description(_path: &str) -> Option<String> {
    None
}


#[cfg(windows)]
fn process_user(pid: u32) -> String {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Security::{
        GetTokenInformation, LookupAccountSidW, SID_NAME_USE, TokenUser, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(_) => return String::new(),
        };
        let mut token = windows::Win32::Foundation::HANDLE::default();
        let token_ok = OpenProcessToken(handle, TOKEN_QUERY, &mut token).is_ok();
        let _ = CloseHandle(handle);
        if !token_ok {
            return String::new();
        }


        let mut need: u32 = 0;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut need);
        if need == 0 {
            let _ = CloseHandle(token);
            return String::new();
        }
        let mut buf = vec![0u8; need as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut _),
            need,
            &mut need,
        );
        let _ = CloseHandle(token);
        if !ok.is_ok() {
            return String::new();
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let sid = tu.User.Sid;
        if sid.0.is_null() {
            return String::new();
        }

        let mut name = [0u16; 256];
        let mut name_len = name.len() as u32;
        let mut domain = [0u16; 256];
        let mut domain_len = domain.len() as u32;
        let mut use_kind = SID_NAME_USE::default();
        let ok = LookupAccountSidW(
            None,
            sid,
            Some(windows::core::PWSTR(name.as_mut_ptr())),
            &mut name_len,
            Some(windows::core::PWSTR(domain.as_mut_ptr())),
            &mut domain_len,
            &mut use_kind,
        );
        if !ok.is_ok() {
            return String::new();
        }

        let user = String::from_utf16_lossy(&name[..name_len as usize]);
        if user.is_empty() {
            String::new()
        } else if use_kind == windows::Win32::Security::SidTypeUser
            && domain_len > 0
            && !user.eq_ignore_ascii_case("SYSTEM")
        {
            let dom = String::from_utf16_lossy(&domain[..domain_len as usize]);
            format!("{}\\{}", dom, user)
        } else {
            user
        }
    }
}

#[cfg(not(windows))]
fn process_user(_pid: u32) -> String {
    String::new()
}


#[cfg(windows)]
pub fn port_owners(port: u16) -> Vec<(u32, String, String, String)> {
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    const AF_INET: u32 = 2;
    const NO_ERROR: u32 = 0;

    let mut out: Vec<(u32, String, String, String)> = Vec::new();
    unsafe {

        let mut size: u32 = 0;
        let r = GetExtendedTcpTable(None, &mut size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if r == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
            let mut buf = vec![0u8; size as usize];
            let r2 = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if r2 == NO_ERROR {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {

                    let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                    if lp == port && row.dwOwningPid != 0 {
                        out.push((
                            row.dwOwningPid,
                            "TCP".to_string(),
                            tcp_state_text(row.dwState),
                            ip4_text(row.dwLocalAddr),
                        ));
                    }
                }
            }
        }

        let mut size: u32 = 0;
        let r = GetExtendedUdpTable(None, &mut size, false, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if r == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
            let mut buf = vec![0u8; size as usize];
            let r2 = GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if r2 == NO_ERROR {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                    if lp == port && row.dwOwningPid != 0 {
                        out.push((row.dwOwningPid, "UDP".to_string(), String::new(), ip4_text(row.dwLocalAddr)));
                    }
                }
            }
        }
    }
    out
}

#[cfg(not(windows))]
pub fn port_owners(_port: u16) -> Vec<(u32, String, String, String)> {
    Vec::new()
}


#[cfg(windows)]
pub fn port_map() -> std::collections::HashMap<u32, Vec<u16>> {
    use std::collections::{BTreeSet, HashMap};
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_LISTEN,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    const AF_INET: u32 = 2;
    const NO_ERROR: u32 = 0;

    let mut out: HashMap<u32, BTreeSet<u16>> = HashMap::new();

    unsafe {

        let mut size: u32 = 0;
        let r = GetExtendedTcpTable(None, &mut size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if r == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
            let mut buf = vec![0u8; size as usize];
            let r2 = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if r2 == NO_ERROR {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for row in rows {


                    if row.dwState != MIB_TCP_STATE_LISTEN.0 as u32 {
                        continue;
                    }
                    if row.dwOwningPid == 0 {
                        continue;
                    }
                    let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                    out.entry(row.dwOwningPid).or_default().insert(lp);
                }
            }
        }

        let mut size: u32 = 0;
        let r = GetExtendedUdpTable(None, &mut size, false, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if r == ERROR_INSUFFICIENT_BUFFER.0 && size > 0 {
            let mut buf = vec![0u8; size as usize];
            let r2 = GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if r2 == NO_ERROR {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr(),
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    if row.dwOwningPid == 0 {
                        continue;
                    }
                    let lp = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                    out.entry(row.dwOwningPid).or_default().insert(lp);
                }
            }
        }
    }


    out.into_iter().map(|(k, v)| (k, v.into_iter().collect())).collect()
}

#[cfg(not(windows))]
pub fn port_map() -> std::collections::HashMap<u32, Vec<u16>> {
    Default::default()
}


pub fn format_ports_short(ports: &[u16]) -> String {
    match ports.len() {
        0 => "—".to_string(),
        1 => ports[0].to_string(),
        2 => format!("{}, {}", ports[0], ports[1]),
        _ => format!("{}, {} +{}", ports[0], ports[1], ports.len() - 2),
    }
}


pub fn format_ports_full(ports: &[u16]) -> String {
    if ports.is_empty() {
        "无监听端口".to_string()
    } else {
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }
}


pub fn merge_ports(pids_ports: &[Vec<u16>]) -> Vec<u16> {
    use std::collections::BTreeSet;
    let mut set: BTreeSet<u16> = BTreeSet::new();
    for v in pids_ports {
        for p in v {
            set.insert(*p);
        }
    }
    set.into_iter().collect()
}


#[cfg(windows)]
fn tcp_state_text(state: u32) -> String {
    use windows::Win32::NetworkManagement::IpHelper::{
        MIB_TCP_STATE, MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING,
        MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1, MIB_TCP_STATE_FIN_WAIT2,
        MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD,
        MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
    };
    let s = MIB_TCP_STATE(state as i32);
    match s {
        MIB_TCP_STATE_CLOSED => "已关闭",
        MIB_TCP_STATE_LISTEN => "监听中",
        MIB_TCP_STATE_SYN_SENT => "SYN已发送",
        MIB_TCP_STATE_SYN_RCVD => "SYN已接收",
        MIB_TCP_STATE_ESTAB => "已建立",
        MIB_TCP_STATE_FIN_WAIT1 => "FIN等待1",
        MIB_TCP_STATE_FIN_WAIT2 => "FIN等待2",
        MIB_TCP_STATE_CLOSE_WAIT => "关闭等待",
        MIB_TCP_STATE_CLOSING => "关闭中",
        MIB_TCP_STATE_LAST_ACK => "最后ACK",
        MIB_TCP_STATE_TIME_WAIT => "时间等待",
        _ => "未知",
    }
    .to_string()
}

#[cfg(not(windows))]
fn tcp_state_text(_state: u32) -> String {
    String::new()
}


#[cfg(windows)]
fn ip4_text(addr: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        addr & 0xff,
        (addr >> 8) & 0xff,
        (addr >> 16) & 0xff,
        (addr >> 24) & 0xff
    )
}


#[derive(Debug, Clone, Copy)]
pub struct SystemMemSummary {
    pub total: u64,
    pub available: u64,
    pub paged: u64,
    pub nonpaged: u64,
    pub handles: u32,
}

#[cfg(windows)]
fn collect_system_mem_summary() -> Option<SystemMemSummary> {
    use windows::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
    let size = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
    let mut info = PERFORMANCE_INFORMATION { cb: size, ..Default::default() };
    unsafe { GetPerformanceInfo(&mut info, size) }.ok()?;
    let bytes = |pages: usize| (pages as u64).saturating_mul(info.PageSize as u64);
    (info.PageSize > 0 && info.PhysicalTotal > 0).then(|| SystemMemSummary {
        total: bytes(info.PhysicalTotal),
        available: bytes(info.PhysicalAvailable),
        paged: bytes(info.KernelPaged),
        nonpaged: bytes(info.KernelNonpaged),
        handles: info.HandleCount,
    })
}

#[cfg(not(windows))]
fn collect_system_mem_summary() -> Option<SystemMemSummary> {
    None
}

const GIB: u64 = 1 << 30;

impl SystemMemSummary {
    pub fn pool_level(&self) -> i32 {
        let pool = self.paged.saturating_add(self.nonpaged);
        let relative = |percent: u64| self.total > 0
            && u128::from(pool) * 100 >= u128::from(self.total) * u128::from(percent);
        if pool >= 5 * GIB || self.nonpaged >= 5 * GIB / 2 || relative(18) {
            2
        } else if pool >= 3 * GIB || self.nonpaged >= 3 * GIB / 2 || relative(12) {
            1
        } else {
            0
        }
    }

    fn labels_compact(&self) -> (String, f32, String, String, String) {
        let gib = |bytes: u64| bytes as f64 / GIB as f64;
        let used = self.total.saturating_sub(self.available);
        let ratio = (used as f64 / self.total.max(1) as f64).clamp(0.0, 1.0) as f32;
        let pool_total = self.paged.saturating_add(self.nonpaged);
        (
            format!("内存 {:.1}/{:.1} GiB（{:.0}%）", gib(used), gib(self.total), ratio * 100.0),
            ratio,
            format!("内核池 {:.1} GiB", gib(pool_total)),
            format!(
                "内核池 {:.1} GiB（分页 {:.1} / 非分页 {:.1}）\n\n点击查看具体驱动/服务归因与处理建议（可关软件、一键重启服务或是否需要重启电脑）。",
                gib(pool_total),
                gib(self.paged),
                gib(self.nonpaged)
            ),
            format!("句柄 {}", short_handles(self.handles)),
        )
    }
}

fn short_handles(count: u32) -> String {
    if count < 10_000 { count.to_string() } else { format!("{:.1}万", count as f64 / 10_000.0) }
}

fn detail_handle_text(
    pid: u32,
    name: &str,
    count: Option<u32>,
    threshold: u32,
    process_count: usize,
    sys_status: Option<&crate::kernel_diag::SystemHandleStatus>,
) -> String {
    match count {
        Some(count) if crate::kernel_diag::is_system_kernel_process(pid, name) => {
            if crate::kernel_diag::is_process_handle_high(pid, name, count, threshold, process_count, sys_status) {
                format!("句柄数: {count}（系统内核句柄偏高，建议查看「系统诊断」）")
            } else {
                format!("句柄数: {count}（Windows 内核多进程正常基线）")
            }
        }
        Some(count) if count > threshold => format!("句柄数: {count}（超过提示阈值 {threshold}）"),
        Some(count) => format!("句柄数: {count}"),
        None => "句柄数: —".into(),
    }
}


#[cfg(windows)]
pub fn service_map() -> std::collections::HashMap<u32, Vec<String>> {
    use windows::Win32::System::Services::{
        EnumServicesStatusExW, OpenSCManagerW, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE,
        ENUM_SERVICE_STATUS_PROCESSW, SERVICE_ACTIVE, SERVICE_WIN32,
    };
    let mut out: std::collections::HashMap<u32, Vec<String>> = Default::default();
    unsafe {
        let scm = match OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) {
            Ok(h) => h,
            Err(e) => {
                log::warn!("OpenSCManagerW 失败: {}", e);
                return out;
            }
        };
        let _scm = scm;


        let mut bytes_needed: u32 = 0;
        let mut services_returned: u32 = 0;
        let mut resume: u32 = 0;
        let first = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            None,
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume),
            None,
        );
        if first.is_err() && bytes_needed == 0 {
            return out;
        }
        if bytes_needed == 0 {
            return out;
        }

        let mut buf: Vec<u8> = vec![0u8; bytes_needed as usize];
        let mut returned: u32 = 0;
        let mut resume2: u32 = 0;
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            Some(&mut buf),
            &mut bytes_needed,
            &mut returned,
            Some(&mut resume2),
            None,
        );
        if ok.is_err() {
            return out;
        }


        let base = buf.as_ptr() as usize;
        let item_size = std::mem::size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        for i in 0..returned as usize {
            let item_ptr = (base + i * item_size) as *const ENUM_SERVICE_STATUS_PROCESSW;
            let item = &*item_ptr;
            let pid = item.ServiceStatusProcess.dwProcessId;
            if pid == 0 {
                continue;
            }
            let name = item.lpDisplayName.to_string().unwrap_or_default();
            if !name.is_empty() {
                out.entry(pid).or_default().push(name);
            }
        }
    }
    out
}

#[cfg(not(windows))]
pub fn service_map() -> std::collections::HashMap<u32, Vec<String>> {
    Default::default()
}


pub(crate) fn format_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let v = b as f64;
    if v >= TB {
        format!("{:.2}T", v / TB)
    } else if v >= GB {
        format!("{:.1}G", v / GB)
    } else if v >= MB {
        format!("{:.1}M", v / MB)
    } else if v >= KB {
        format!("{:.1}K", v / KB)
    } else {
        format!("{}B", b)
    }
}


pub fn format_disk_short(row: &ProcessRow) -> String {
    let total = row.disk_read_bps.saturating_add(row.disk_write_bps);
    if total == 0 {
        "—".to_string()
    } else {
        format!("{}/s", format_bytes(total))
    }
}

pub fn format_disk_full(row: &ProcessRow) -> String {
    format!(
        "磁盘读: {}/s ({} B/s)\n磁盘写: {}/s ({} B/s)",
        format_bytes(row.disk_read_bps),
        row.disk_read_bps,
        format_bytes(row.disk_write_bps),
        row.disk_write_bps
    )
}


pub fn format_net_short(row: &ProcessRow) -> String {
    if !row.net_known || row.net_bps == 0 {
        return "—".to_string();
    }
    format!("{}/s", format_bytes(row.net_bps))
}

pub fn format_net_full(row: &ProcessRow) -> String {
    if !row.net_known {
        return "网络: —（服务未运行或网络采集不可用）".to_string();
    }
    format!(
        "网络: {}/s ({} B/s，上下行合计)\n最近 {}s 平均速率",
        format_bytes(row.net_bps),
        row.net_bps,
        NET_WINDOW_SECS
    )
}


pub fn format_net_total(row: &ProcessRow) -> String {
    if !row.net_known || row.net_total_bytes == 0 {
        return "—".to_string();
    }
    format_bytes(row.net_total_bytes)
}

pub fn format_net_total_full(row: &ProcessRow) -> String {
    if !row.net_known {
        return "累计网络: —（服务未运行或网络采集不可用）".to_string();
    }
    format!(
        "累计网络: {} ({} 字节，上下行合计)\n自后台服务启动以来累计",
        format_bytes(row.net_total_bytes),
        row.net_total_bytes
    )
}

pub fn format_mem(mem_bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB_U64: u64 = 1024 * MIB;
    if mem_bytes >= GIB_U64 {
        format!("{:.2} GB", mem_bytes as f64 / GIB_U64 as f64)
    } else if mem_bytes >= MIB {
        format!("{} MB", mem_bytes / MIB)
    } else if mem_bytes > 0 {
        "< 1 MB".to_string()
    } else {
        "—".to_string()
    }
}

fn cpu_heat(cpu_pct: f32, highlight_pct: f32, rates_ready: bool) -> (i32, bool) {
    if !rates_ready || cpu_pct < 0.05 {
        return (0, true);
    }
    let crit = highlight_pct.max(35.0);
    let heat = if cpu_pct >= crit {
        4
    } else if cpu_pct >= 18.0 {
        3
    } else if cpu_pct >= 5.0 {
        2
    } else {
        1
    };
    (heat, false)
}

fn mem_heat(bytes: u64, share_pct: f32, highlight_pct: f32) -> (i32, bool) {
    const MIB: u64 = 1024 * 1024;
    if bytes == 0 {
        return (0, true);
    }
    let heat = if share_pct >= highlight_pct {
        4
    } else if bytes >= 1536 * MIB || share_pct >= 15.0 {
        3
    } else if bytes >= 512 * MIB || share_pct >= 6.0 {
        2
    } else if bytes >= 128 * MIB {
        1
    } else {
        0
    };
    (heat, false)
}

fn disk_heat(total_bps: u64, rates_ready: bool) -> (i32, bool) {
    const MIB: u64 = 1024 * 1024;
    if !rates_ready || total_bps == 0 {
        return (0, true);
    }
    let heat = if total_bps >= 100 * MIB {
        4
    } else if total_bps >= 20 * MIB {
        3
    } else if total_bps >= MIB {
        2
    } else {
        1
    };
    (heat, false)
}

fn net_heat(bps: u64, known: bool) -> (i32, bool) {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    if !known || bps == 0 {
        return (0, true);
    }
    let heat = if bps >= 10 * MIB {
        4
    } else if bps >= MIB {
        3
    } else if bps >= 100 * KIB {
        2
    } else {
        1
    };
    (heat, false)
}

fn net_total_heat(bytes: u64, known: bool) -> (i32, bool) {
    const MIB: u64 = 1024 * 1024;
    const GIB_U64: u64 = 1024 * MIB;
    if !known || bytes == 0 {
        return (0, true);
    }
    let heat = if bytes >= GIB_U64 {
        3
    } else if bytes >= 100 * MIB {
        2
    } else if bytes >= 10 * MIB {
        1
    } else {
        0
    };
    (heat, false)
}

#[derive(Clone, Default)]
pub struct RowSpec {
    pub row_key: String,
    pub pid: u32,
    pub name: String,
    pub name_full: String,
    pub variant: String,
    pub group_key: String,
    pub icon: Option<slint::Image>,
    pub cpu: String,
    pub cpu_heat: i32,
    pub cpu_idle: bool,
    pub mem: String,
    pub mem_heat: i32,
    pub mem_idle: bool,
    pub physical_mem: String,
    pub physical_mem_heat: i32,
    pub physical_mem_idle: bool,
    pub disk: String,
    pub disk_full: String,
    pub disk_heat: i32,
    pub disk_idle: bool,
    pub net: String,
    pub net_full: String,
    pub net_heat: i32,
    pub net_idle: bool,
    pub net_total: String,
    pub net_total_full: String,
    pub net_total_heat: i32,
    pub net_total_idle: bool,
    pub port: String,
    pub port_full: String,
    pub port_idle: bool,
    pub is_group: bool,
    pub is_expanded: bool,
    pub is_child: bool,
    pub is_service: bool,
    pub is_window: bool,
    pub child_count: i32,
    pub window_count: i32,
    pub compare_on: bool,
    pub compare_order: i32,
}


pub fn row_to_slint(spec: RowSpec) -> crate::ProcessRowData {
    let has_icon = spec.icon.is_some();
    crate::ProcessRowData {
        row_key: SharedString::from(spec.row_key),
        pid: spec.pid as i32,
        name: SharedString::from(spec.name),
        name_full: SharedString::from(spec.name_full),
        variant: SharedString::from(spec.variant),
        group_key: SharedString::from(spec.group_key),
        icon: spec.icon.unwrap_or_default(),
        has_icon,
        cpu: SharedString::from(spec.cpu),
        cpu_heat: spec.cpu_heat,
        cpu_idle: spec.cpu_idle,
        mem: SharedString::from(spec.mem),
        mem_heat: spec.mem_heat,
        mem_idle: spec.mem_idle,
        physical_mem: SharedString::from(spec.physical_mem),
        physical_mem_heat: spec.physical_mem_heat,
        physical_mem_idle: spec.physical_mem_idle,
        disk: SharedString::from(spec.disk),
        disk_full: SharedString::from(spec.disk_full),
        disk_heat: spec.disk_heat,
        disk_idle: spec.disk_idle,
        net: SharedString::from(spec.net),
        net_full: SharedString::from(spec.net_full),
        net_heat: spec.net_heat,
        net_idle: spec.net_idle,
        net_total: SharedString::from(spec.net_total),
        net_total_full: SharedString::from(spec.net_total_full),
        net_total_heat: spec.net_total_heat,
        net_total_idle: spec.net_total_idle,
        port: SharedString::from(spec.port),
        port_full: SharedString::from(spec.port_full),
        port_idle: spec.port_idle,
        is_group: spec.is_group,
        is_expanded: spec.is_expanded,
        is_child: spec.is_child,
        is_service: spec.is_service,
        is_window: spec.is_window,
        child_count: spec.child_count,
        window_count: spec.window_count,
        compare_on: spec.compare_on,
        compare_order: spec.compare_order,
        ..Default::default()
    }
}


fn row_display(
    r: &ProcessRow,
    nb_cpus: usize,
    highlight_pct: f32,
    is_child: bool,
    is_main_child: bool,
    rates_ready: bool,
    variant: &str,
) -> crate::ProcessRowData {
    let display = if is_main_child {
        format!("{}（主进程）", r.display_name)
    } else {
        r.display_name.clone()
    };
    let full_name = if r.display_name != r.name {
        format!("{}（{} · PID {}）", r.display_name, r.name, r.pid)
    } else {
        format!("{} · PID {}", r.name, r.pid)
    };
    let full_name = with_path_line(full_name, r.exe_path.as_deref());
    let cpu_pct = (r.cpu_usage / nb_cpus as f32).clamp(0.0, 100.0);
    let (c_heat, c_idle) = cpu_heat(cpu_pct, highlight_pct, rates_ready);
    let cpu_text = if !rates_ready {
        "—".into()
    } else if c_idle {
        "0%".into()
    } else {
        format!("{cpu_pct:.1}%")
    };
    let (m_heat, m_idle) = mem_heat(r.memory_bytes, r.memory_pct, highlight_pct);
    let (pm_heat, pm_idle) = mem_heat(r.physical_mem_bytes, r.physical_mem_pct, highlight_pct);
    let disk_bps = r.disk_read_bps.saturating_add(r.disk_write_bps);
    let (d_heat, d_idle) = disk_heat(disk_bps, rates_ready);
    let (n_heat, n_idle) = net_heat(r.net_bps, r.net_known);
    let (nt_heat, nt_idle) = net_total_heat(r.net_total_bytes, r.net_known);
    let icon = crate::process_icons::ui_icon(r.exe_path.as_deref());

    row_to_slint(RowSpec {
        row_key: process_row_key(r),
        pid: r.pid,
        name: display,
        name_full: full_name,
        variant: variant.to_string(),
        group_key: String::new(),
        icon,
        cpu: cpu_text,
        cpu_heat: c_heat,
        cpu_idle: c_idle,
        mem: format_mem(r.memory_bytes),
        mem_heat: m_heat,
        mem_idle: m_idle,
        physical_mem: format_mem(r.physical_mem_bytes),
        physical_mem_heat: pm_heat,
        physical_mem_idle: pm_idle,
        disk: if rates_ready { format_disk_short(r) } else { "—".into() },
        disk_full: if rates_ready { format_disk_full(r) } else { "—".into() },
        disk_heat: d_heat,
        disk_idle: d_idle,
        net: format_net_short(r),
        net_full: format_net_full(r),
        net_heat: n_heat,
        net_idle: n_idle,
        net_total: format_net_total(r),
        net_total_full: format_net_total_full(r),
        net_total_heat: nt_heat,
        net_total_idle: nt_idle,
        port: format_ports_short(&r.ports),
        port_full: format_ports_full(&r.ports),
        port_idle: r.ports.is_empty(),
        is_group: false,
        is_expanded: false,
        is_child,
        is_service: false,
        is_window: false,
        child_count: 0,
        window_count: 0,
        compare_on: false,
        compare_order: 0,
    })
}


fn with_path_line(mut text: String, exe_path: Option<&str>) -> String {
    if let Some(path) = exe_path.filter(|p| !p.trim().is_empty()) {
        text.push_str(&format!("\n路径: {path}"));
    }
    text
}

fn group_title(g: &GroupedProcess) -> String {
    if g.name.eq_ignore_ascii_case("svchost.exe") {
        if g.services.is_empty() {
            "服务宿主: svchost".to_string()
        } else {
            let shown: Vec<String> = g.services.iter().take(2).cloned().collect();
            let more = if g.services.len() > 2 {
                format!(" 等 {} 项", g.services.len())
            } else {
                String::new()
            };
            format!("服务宿主: {}{}", shown.join(", "), more)
        }
    } else if !g.root.display_name.is_empty() && g.root.display_name != g.name {
        g.root.display_name.clone()
    } else {
        g.name.clone()
    }
}

fn group_exe_path_for_display(g: &GroupedProcess) -> Option<&str> {
    g.root
        .exe_path
        .as_deref()
        .or_else(|| g.children.iter().find_map(|c| c.exe_path.as_deref()))
}

fn group_full_name(g: &GroupedProcess, count: i32) -> String {
    let pid = g.root.pid;
    let base = if g.name.eq_ignore_ascii_case("svchost.exe") {
        if g.services.is_empty() {
            format!("服务宿主: svchost.exe（{} 个进程 · PID {}）", count, pid)
        } else {
            format!(
                "服务宿主: {}（PID {}，{} 个进程）\n托管服务: {}",
                g.services.join(", "),
                pid,
                count,
                g.services.join(", ")
            )
        }
    } else if !g.root.display_name.is_empty() && g.root.display_name != g.name {
        format!(
            "{}（{}，{} 个进程 · 主 PID {}）",
            g.root.display_name, g.name, count, pid
        )
    } else {
        format!("{}（{} 个进程 · 主 PID {}）", g.name, count, pid)
    };
    with_path_line(base, group_exe_path_for_display(g))
}

fn group_variant_eligible(g: &GroupedProcess) -> bool {
    !is_unmerged_exe(&g.name.to_ascii_lowercase())
}

fn variant_dir_parts(path: &str) -> Vec<String> {
    let normalized = path.trim().trim_matches('"').replace('/', "\\");
    let mut parts: Vec<String> = normalized
        .split('\\')
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect();
    if parts.len() <= 1 {
        return Vec::new();
    }
    parts.pop(); // exe 文件名
    if parts.first().is_some_and(|part| part.ends_with(':')) {
        parts.remove(0);
    }
    parts
}

fn variant_start_index(parts: &[String], path: &str) -> Option<usize> {
    if parts.is_empty() {
        return None;
    }
    if let Some(root) = crate::app_split::install_root_of(path) {
        let lower = root.to_ascii_lowercase();
        if let Some(label) = lower.rsplit('\\').next()
            && let Some(index) = parts
                .iter()
                .rposition(|part| part.to_ascii_lowercase() == label)
            {
                return Some(index);
            }
    }
    const SKIP: &[&str] = &[
        "bin",
        "native",
        "x64",
        "win-x64",
        "win32",
        "x86",
        "resources",
        "app",
        "node_modules",
        "temp",
        "tmp",
        "windows",
        "system32",
        "syswow64",
        "winsxs",
        "windowsapps",
    ];
    for index in (0..parts.len()).rev() {
        let lower = parts[index].to_ascii_lowercase();
        if lower.starts_with('@') || SKIP.contains(&lower.as_str()) {
            continue;
        }
        return Some(index);
    }
    None
}

/// 同名应用分组 → 低对比度短目录标识；同一路径/无路径冲突时回退 PID。
fn compute_group_variants(groups: &[GroupedProcess]) -> HashMap<String, String> {
    let mut by_title: HashMap<String, Vec<usize>> = HashMap::new();
    for (index, g) in groups.iter().enumerate() {
        if !group_variant_eligible(g) {
            continue;
        }
        by_title
            .entry(group_title(g).to_ascii_lowercase())
            .or_default()
            .push(index);
    }
    let mut out = HashMap::new();
    for indices in by_title.values() {
        if indices.len() < 2 {
            continue;
        }
        struct Info {
            key: String,
            parts: Vec<String>,
            start: Option<usize>,
        }
        let mut infos: Vec<Info> = indices
            .iter()
            .map(|&index| {
                let g = &groups[index];
                let path = group_verified_exe_path(g).map(str::to_string);
                let parts = path.as_deref().map(variant_dir_parts).unwrap_or_default();
                let start = path.as_deref().and_then(|p| variant_start_index(&parts, p));
                Info {
                    key: group_key(g),
                    parts,
                    start,
                }
            })
            .collect();
        let mut labels: Vec<Option<String>> = infos
            .iter()
            .map(|info| info.start.map(|start| info.parts[start].clone()))
            .collect();
        loop {
            let mut counts: HashMap<String, usize> = HashMap::new();
            for label in labels.iter().flatten() {
                *counts.entry(label.to_ascii_lowercase()).or_default() += 1;
            }
            let mut changed = false;
            for (index, info) in infos.iter_mut().enumerate() {
                let Some(label) = &labels[index] else {
                    continue;
                };
                if counts.get(&label.to_ascii_lowercase()).copied().unwrap_or(0) <= 1 {
                    continue;
                }
                match info.start {
                    Some(start) if start > 0 => {
                        info.start = Some(start - 1);
                        labels[index] = Some(info.parts[start - 1].clone());
                    }
                    _ => labels[index] = None,
                }
                changed = true;
            }
            if !changed || labels.iter().all(Option::is_none) {
                break;
            }
        }
        for (index, info) in infos.iter().enumerate() {
            let g = &groups[indices[index]];
            let label = labels[index]
                .clone()
                .unwrap_or_else(|| format!("PID {}", g.root.pid));
            out.insert(info.key.clone(), label);
        }
    }
    out
}

#[expect(clippy::too_many_arguments)]
fn group_display(
    g: &GroupedProcess,
    agg: &ProcessRow,
    nb_cpus: usize,
    highlight_pct: f32,
    total_mem: u64,
    rates_ready: bool,
    is_expanded: bool,
    variant: &str,
) -> crate::ProcessRowData {
    let cpu_pct = (agg.cpu_usage / nb_cpus as f32).clamp(0.0, 100.0);
    let mem_share = mem_pct(agg.memory_bytes, total_mem);
    let physical_mem_share = mem_pct(agg.physical_mem_bytes, total_mem);
    let (c_heat, c_idle) = cpu_heat(cpu_pct, highlight_pct, rates_ready);
    let cpu_text = if !rates_ready {
        "—".into()
    } else if c_idle {
        "0%".into()
    } else {
        format!("{cpu_pct:.1}%")
    };
    let (m_heat, m_idle) = mem_heat(agg.memory_bytes, mem_share, highlight_pct);
    let (pm_heat, pm_idle) = mem_heat(agg.physical_mem_bytes, physical_mem_share, highlight_pct);
    let disk_bps = agg.disk_read_bps.saturating_add(agg.disk_write_bps);
    let (d_heat, d_idle) = disk_heat(disk_bps, rates_ready);
    let (n_heat, n_idle) = net_heat(agg.net_bps, agg.net_known);
    let (nt_heat, nt_idle) = net_total_heat(agg.net_total_bytes, agg.net_known);
    let count = g.total_count() as i32;

    let gkey = group_key(g);
    let title = group_title(g);
    let full_name = group_full_name(g, count);
    let group_key_str = gkey;

    let mut all_ports: Vec<Vec<u16>> = Vec::with_capacity(1 + g.children.len());
    all_ports.push(g.root.ports.clone());
    for c in &g.children {
        all_ports.push(c.ports.clone());
    }
    let merged_ports = merge_ports(&all_ports);
    let exe_path = g
        .root
        .exe_path
        .as_deref()
        .or_else(|| g.children.iter().find_map(|c| c.exe_path.as_deref()));
    let icon = crate::process_icons::ui_icon(exe_path);

    row_to_slint(RowSpec {
        row_key: format!("g:{}", group_key_str),
        pid: agg.pid,
        name: title,
        name_full: full_name,
        variant: variant.to_string(),
        group_key: group_key_str,
        icon,
        cpu: cpu_text,
        cpu_heat: c_heat,
        cpu_idle: c_idle,
        mem: format_mem(agg.memory_bytes),
        mem_heat: m_heat,
        mem_idle: m_idle,
        physical_mem: format_mem(agg.physical_mem_bytes),
        physical_mem_heat: pm_heat,
        physical_mem_idle: pm_idle,
        disk: if rates_ready { format_disk_short(agg) } else { "—".into() },
        disk_full: if rates_ready { format_disk_full(agg) } else { "—".into() },
        disk_heat: d_heat,
        disk_idle: d_idle,
        net: format_net_short(agg),
        net_full: format_net_full(agg),
        net_heat: n_heat,
        net_idle: n_idle,
        net_total: format_net_total(agg),
        net_total_full: format_net_total_full(agg),
        net_total_heat: nt_heat,
        net_total_idle: nt_idle,
        port: format_ports_short(&merged_ports),
        port_full: format_ports_full(&merged_ports),
        port_idle: merged_ports.is_empty(),
        is_group: true,
        is_expanded,
        is_child: false,
        is_service: false,
        is_window: false,
        child_count: count,
        window_count: g.windows.len() as i32,
        compare_on: false,
        compare_order: 0,
    })
}


static NEXT_WINDOW_ID: AtomicUsize = AtomicUsize::new(1);


#[derive(Clone, Default)]
struct ProcessSnapshot {
    rows: Vec<ProcessRow>,
    summary: Option<SystemMemSummary>,

    sample_started: Option<Instant>,
    nb_cpus: usize,
    total_mem: u64,
    services: Arc<HashMap<u32, Vec<String>>>,
    windows: Arc<HashMap<u32, Vec<crate::window::AppWindowInfo>>>,

    full_at: Option<Instant>,
    grouping: Arc<Mutex<Option<SnapshotGrouping>>>,
}

struct SnapshotGrouping {
    settings: SplitSettings,
    groups: Arc<[GroupMembership]>,
}

struct GroupMembership {
    key: String,
    name: String,
    root: usize,
    children: Vec<usize>,
    services: Vec<String>,
    windows: Vec<crate::window::AppWindowInfo>,
    origin: Option<crate::app_split::OriginInfo>,
}

impl ProcessSnapshot {
    fn memberships(&self, settings: &SplitSettings) -> Arc<[GroupMembership]> {
        let mut cache = self.grouping.lock().unwrap();
        if let Some(cached) = cache.as_ref().filter(|cached| cached.settings == *settings) {
            return Arc::clone(&cached.groups);
        }

        let indices: HashMap<_, _> = self.rows.iter().enumerate()
            .map(|(index, row)| (row.pid, index))
            .collect();
        let groups: Arc<[_]> = group_processes_with(&self.rows, &self.services, &self.windows, settings)
            .into_iter()
            .map(|group| GroupMembership {
                key: group_key(&group),
                name: group.name,
                root: indices[&group.root.pid],
                children: group.children.iter().map(|row| indices[&row.pid]).collect(),
                services: group.services,
                windows: group.windows,
                origin: group.origin,
            })
            .collect();
        *cache = Some(SnapshotGrouping { settings: settings.clone(), groups: Arc::clone(&groups) });
        groups
    }

    fn groups(&self, settings: &SplitSettings) -> Vec<GroupedProcess> {
        self.memberships(settings)
            .iter()
            .map(|group| GroupedProcess {
                name: group.name.clone(),
                root: self.rows[group.root].clone(),
                children: group.children.iter().map(|&index| self.rows[index].clone()).collect(),
                services: group.services.clone(),
                windows: group.windows.clone(),
                origin: group.origin.clone(),
            })
            .collect()
    }
}

type ProcessSnapshotCache = Mutex<Arc<ProcessSnapshot>>;


const SNAPSHOT_REUSE_AGE: Duration = Duration::from_secs(5);
static RECENT_PROCESS_SNAPSHOT: OnceLock<Mutex<HashMap<Option<PathBuf>, Arc<ProcessSnapshot>>>> =
    OnceLock::new();

fn recent_snapshot_store() -> &'static Mutex<HashMap<Option<PathBuf>, Arc<ProcessSnapshot>>> {
    RECENT_PROCESS_SNAPSHOT.get_or_init(|| Mutex::new(HashMap::new()))
}

fn can_reuse_snapshot(
    source: Option<&std::path::Path>,
    requested_source: Option<&std::path::Path>,
    full_at: Option<Instant>,
    now: Instant,
) -> bool {
    source == requested_source
        && full_at.is_some_and(|at| now.saturating_duration_since(at) <= SNAPSHOT_REUSE_AGE)
}

fn recent_process_snapshot(db_path: Option<&std::path::Path>) -> Arc<ProcessSnapshot> {
    let key = db_path.map(std::path::Path::to_path_buf);
    let recent = recent_snapshot_store().lock().unwrap();
    recent
        .get(&key)
        .filter(|snapshot| can_reuse_snapshot(db_path, db_path, snapshot.full_at, Instant::now()))
        .cloned()
        .unwrap_or_default()
}

fn remember_process_snapshot(
    db_path: Option<&std::path::Path>,
    snapshot: Arc<ProcessSnapshot>,
) {
    if snapshot.rows.is_empty() {
        return;
    }
    let key = db_path.map(std::path::Path::to_path_buf);
    let now = Instant::now();
    let mut recent = recent_snapshot_store().lock().unwrap();

    recent.retain(|k, prior| {
        k == &key
            || prior
                .full_at
                .is_some_and(|at| now.saturating_duration_since(at) <= SNAPSHOT_REUSE_AGE)
    });

    if recent
        .get(&key)
        .is_some_and(|prior| prior.full_at >= snapshot.full_at)
    {
        return;
    }
    recent.insert(key, snapshot);
}


trait ProcessSnapshotSource: Send {
    fn initial_rows(&mut self) -> Vec<ProcessRow>;
    fn sample(&mut self) -> Vec<ProcessRow>;
    fn refresh_cpu_only(&mut self) -> Option<&find_stutter_core::win32::CpuUsageTable>;
    fn cpu_count(&self) -> usize;
    fn total_memory(&self) -> u64;
    fn system_mem_summary(&mut self) -> Option<SystemMemSummary>;
    fn service_map(&mut self) -> HashMap<u32, Vec<String>>;
    fn window_map(&mut self) -> HashMap<u32, Vec<crate::window::AppWindowInfo>>;
}

struct RealProcessSnapshotSource {
    sampler: ProcessSampler,
}

impl RealProcessSnapshotSource {
    fn new(db_path: Option<&std::path::Path>) -> Self {
        Self {
            sampler: ProcessSampler::new(db_path),
        }
    }
}

impl ProcessSnapshotSource for RealProcessSnapshotSource {
    fn initial_rows(&mut self) -> Vec<ProcessRow> {
        self.sampler.initial_rows()
    }

    fn sample(&mut self) -> Vec<ProcessRow> {
        self.sampler.sample()
    }

    fn refresh_cpu_only(&mut self) -> Option<&find_stutter_core::win32::CpuUsageTable> {
        self.sampler.refresh_cpu_only()
    }

    fn cpu_count(&self) -> usize {
        self.sampler.cpu_count()
    }

    fn total_memory(&self) -> u64 {
        self.sampler.total_memory()
    }

    fn system_mem_summary(&mut self) -> Option<SystemMemSummary> {
        collect_system_mem_summary()
    }

    fn service_map(&mut self) -> HashMap<u32, Vec<String>> {
        service_map()
    }

    fn window_map(&mut self) -> HashMap<u32, Vec<crate::window::AppWindowInfo>> {
        crate::window::visible_windows_by_pid()
    }
}

type SnapshotSourceFactory =
    Arc<dyn Fn(Option<&std::path::Path>) -> Box<dyn ProcessSnapshotSource> + Send + Sync>;

type SubscriberNotify = Arc<dyn Fn() + Send + Sync>;


#[derive(Clone, Copy, Debug)]
struct SamplerTiming {
    min_refresh_ms: u64,
    max_refresh_ms: u64,
    cpu_refresh: Duration,
    manual_gap: Duration,
    service_refresh: Duration,
}

impl Default for SamplerTiming {
    fn default() -> Self {
        Self {
            min_refresh_ms: 200,
            max_refresh_ms: 60_000,
            cpu_refresh: Duration::from_millis(CPU_REFRESH_MS),
            manual_gap: MIN_MANUAL_SAMPLE_GAP,
            service_refresh: Duration::from_secs(30),
        }
    }
}


struct SharedSamplerRegistry {
    hubs: Mutex<HashMap<Option<PathBuf>, Weak<SharedProcessSampler>>>,
    factory: SnapshotSourceFactory,
    timing: SamplerTiming,
    split: Arc<Mutex<SplitSettings>>,
}

impl SharedSamplerRegistry {
    fn new(factory: SnapshotSourceFactory, timing: SamplerTiming) -> Self {
        Self {
            hubs: Mutex::new(HashMap::new()),
            factory,
            timing,
            split: Arc::new(Mutex::new(SplitSettings::load())),
        }
    }

    fn get_or_create(&self, db_path: Option<PathBuf>) -> Arc<SharedProcessSampler> {
        let mut hubs = self.hubs.lock().unwrap();
        hubs.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = hubs.get(&db_path).and_then(Weak::upgrade) {
            return existing;
        }
        let hub = SharedProcessSampler::new_with_split(
            db_path.clone(),
            Arc::clone(&self.factory),
            self.timing,
            Arc::clone(&self.split),
        );
        hubs.insert(db_path, Arc::downgrade(&hub));
        hub
    }
}

static SHARED_SAMPLER_REGISTRY: OnceLock<SharedSamplerRegistry> = OnceLock::new();

fn shared_process_sampler(db_path: Option<PathBuf>) -> Arc<SharedProcessSampler> {
    let registry = SHARED_SAMPLER_REGISTRY.get_or_init(|| {
        SharedSamplerRegistry::new(
            Arc::new(|path| Box::new(RealProcessSnapshotSource::new(path))),
            SamplerTiming::default(),
        )
    });
    registry.get_or_create(db_path)
}

struct SubscriberEntry {
    active: bool,
    refresh_ms: u64,
    fallback_interval: bool,
    notify: SubscriberNotify,
}

struct SharedSamplerState {
    next_sub_id: u64,
    subscribers: HashMap<u64, SubscriberEntry>,
    sample_now: bool,
    worker_running: bool,
    worker_spawn_count: u64,
}

impl SharedSamplerState {
    fn new() -> Self {
        Self {
            next_sub_id: 1,
            subscribers: HashMap::new(),
            sample_now: false,
            worker_running: false,
            worker_spawn_count: 0,
        }
    }

    fn has_active(&self) -> bool {
        self.subscribers.values().any(|s| s.active)
    }

    fn min_refresh_ms(&self, timing: &SamplerTiming) -> Option<u64> {
        self.subscribers
            .values()
            .filter(|s| s.active)
            .min_by_key(|s| (s.fallback_interval, s.refresh_ms))
            .map(|s| s.refresh_ms.clamp(timing.min_refresh_ms, timing.max_refresh_ms))
    }

    fn active_notifiers(&self) -> Vec<SubscriberNotify> {
        self.subscribers
            .values()
            .filter(|s| s.active)
            .map(|s| Arc::clone(&s.notify))
            .collect()
    }
}


struct SharedProcessSampler {
    db_path: Option<PathBuf>,
    cache: Arc<ProcessSnapshotCache>,
    state: Mutex<SharedSamplerState>,
    wake: Condvar,
    factory: SnapshotSourceFactory,
    timing: SamplerTiming,
    split: Arc<Mutex<SplitSettings>>,
}

enum WorkerAction {
    InitSource,
    FullSample,
    CpuOnly,
}

impl SharedProcessSampler {
    #[cfg(test)]
    fn new(
        db_path: Option<PathBuf>,
        factory: SnapshotSourceFactory,
        timing: SamplerTiming,
    ) -> Arc<Self> {
        Self::new_with_split(
            db_path,
            factory,
            timing,
            Arc::new(Mutex::new(SplitSettings::load())),
        )
    }

    fn new_with_split(
        db_path: Option<PathBuf>,
        factory: SnapshotSourceFactory,
        timing: SamplerTiming,
        split: Arc<Mutex<SplitSettings>>,
    ) -> Arc<Self> {
        let initial = recent_process_snapshot(db_path.as_deref());
        Arc::new(Self {
            db_path,
            cache: Arc::new(Mutex::new(initial)),
            state: Mutex::new(SharedSamplerState::new()),
            wake: Condvar::new(),
            factory,
            timing,
            split,
        })
    }

    fn cache(&self) -> Arc<ProcessSnapshotCache> {
        Arc::clone(&self.cache)
    }


    fn prepare_snapshot_if_idle(&self) {
        let st = self.state.lock().unwrap();
        if !st.has_active() {
            self.refresh_stale_cache_locked();
        }
    }


    fn refresh_stale_cache_locked(&self) {
        let now = Instant::now();
        let mut current = self.cache.lock().unwrap();
        if !can_reuse_snapshot(
            self.db_path.as_deref(),
            self.db_path.as_deref(),
            current.full_at,
            now,
        ) {
            *current = recent_process_snapshot(self.db_path.as_deref());
        }
    }


    fn register_inactive(
        self: &Arc<Self>,
        refresh_ms: u64,
        notify: SubscriberNotify,
    ) -> SamplerSubscription {
        self.register(refresh_ms, false, notify)
    }

    #[cfg(test)]
    fn subscribe_compare(self: &Arc<Self>, refresh_ms: u64) -> std::io::Result<SamplerSubscription> {
        let subscription = self.register(refresh_ms, true, Arc::new(|| {}));
        subscription.set_active(true)?;
        Ok(subscription)
    }

    fn register(
        self: &Arc<Self>,
        refresh_ms: u64,
        fallback_interval: bool,
        notify: SubscriberNotify,
    ) -> SamplerSubscription {
        let clamped = refresh_ms.clamp(self.timing.min_refresh_ms, self.timing.max_refresh_ms);
        let mut st = self.state.lock().unwrap();
        let id = st.next_sub_id;
        st.next_sub_id += 1;
        st.subscribers.insert(
            id,
            SubscriberEntry {
                active: false,
                refresh_ms: clamped,
                fallback_interval,
                notify,
            },
        );
        SamplerSubscription {
            hub: Arc::clone(self),
            id,
        }
    }


    fn set_active(self: &Arc<Self>, id: u64, active: bool) -> std::io::Result<()> {
        let mut st = self.state.lock().unwrap();
        let was_idle = !st.has_active();
        let Some(entry) = st.subscribers.get_mut(&id) else {
            return Ok(());
        };
        if active {
            if was_idle {
                self.refresh_stale_cache_locked();
            }
            entry.active = true;
            self.ensure_worker_started(&mut st)?;
        } else {
            entry.active = false;
            if !st.has_active() {

                st.sample_now = false;
            }
        }
        self.wake.notify_all();
        Ok(())
    }

    fn activate_and_sample_now(self: &Arc<Self>, id: u64) -> std::io::Result<()> {
        let mut st = self.state.lock().unwrap();
        let was_idle = !st.has_active();
        let Some(entry) = st.subscribers.get_mut(&id) else {
            return Ok(());
        };
        if was_idle {
            self.refresh_stale_cache_locked();
        }
        entry.active = true;
        st.sample_now = true;
        self.ensure_worker_started(&mut st)?;
        self.wake.notify_all();
        Ok(())
    }

    fn set_refresh_ms(&self, id: u64, refresh_ms: u64) {
        let clamped = refresh_ms.clamp(self.timing.min_refresh_ms, self.timing.max_refresh_ms);
        let mut st = self.state.lock().unwrap();
        if let Some(entry) = st.subscribers.get_mut(&id) {
            entry.refresh_ms = clamped;
            self.wake.notify_all();
        }
    }

    fn request_sample_now(&self, id: u64) {
        let mut st = self.state.lock().unwrap();
        if st.subscribers.contains_key(&id) {
            st.sample_now = true;
            self.wake.notify_all();
        }
    }

    fn unsubscribe(&self, id: u64) {
        let mut st = self.state.lock().unwrap();
        st.subscribers.remove(&id);
        if !st.has_active() {
            st.sample_now = false;
        }
        self.wake.notify_all();
    }

    fn has_active_subscribers(&self) -> bool {
        self.state.lock().unwrap().has_active()
    }

    fn is_active(&self, id: u64) -> bool {
        self.state
            .lock()
            .unwrap()
            .subscribers
            .get(&id)
            .is_some_and(|e| e.active)
    }

    fn ensure_worker_started(
        self: &Arc<Self>,
        st: &mut SharedSamplerState,
    ) -> std::io::Result<()> {
        if st.worker_running {
            return Ok(());
        }
        st.worker_running = true;
        st.worker_spawn_count += 1;
        let hub = Arc::clone(self);
        match std::thread::Builder::new()
            .name("process-sampler".into())
            .spawn(move || run_worker(hub))
        {
            Ok(_) => Ok(()),
            Err(e) => {
                st.worker_running = false;
                st.worker_spawn_count -= 1;
                Err(e)
            }
        }
    }


}


struct SamplerSubscription {
    hub: Arc<SharedProcessSampler>,
    id: u64,
}

impl SamplerSubscription {
    fn handle(&self) -> SamplerSubscriptionHandle {
        SamplerSubscriptionHandle {
            hub: Arc::clone(&self.hub),
            id: self.id,
        }
    }

    fn prepare_if_idle(&self) {
        self.hub.prepare_snapshot_if_idle();
    }

    fn set_active(&self, active: bool) -> std::io::Result<()> {
        self.hub.set_active(self.id, active)
    }

    fn activate_and_sample_now(&self) -> std::io::Result<()> {
        self.hub.activate_and_sample_now(self.id)
    }


}

impl Drop for SamplerSubscription {
    fn drop(&mut self) {

        self.hub.unsubscribe(self.id);
    }
}


#[derive(Clone)]
struct SamplerSubscriptionHandle {
    hub: Arc<SharedProcessSampler>,
    id: u64,
}

impl SamplerSubscriptionHandle {
    fn set_active(&self, active: bool) {
        if let Err(e) = self.hub.set_active(self.id, active) {
            log::warn!("切换进程共享采样状态失败 (active={active}): {e}");
        }
    }

    fn is_active(&self) -> bool {
        self.hub.is_active(self.id)
    }

    fn prepare_if_idle(&self) {
        self.hub.prepare_snapshot_if_idle();
    }

    fn activate_and_sample_now(&self) {
        if let Err(e) = self.hub.activate_and_sample_now(self.id) {
            log::warn!("恢复进程共享采样线程失败: {e}");
        }
    }

    fn set_refresh_ms(&self, refresh_ms: u64) {
        self.hub.set_refresh_ms(self.id, refresh_ms);
    }

    fn request_sample_now(&self) {
        self.hub.request_sample_now(self.id);
    }
}


fn run_worker(hub: Arc<SharedProcessSampler>) {
    let prof = std::env::var("FIND_STUTTER_PROF").as_deref() == Ok("1");
    let mut source: Option<Box<dyn ProcessSnapshotSource>> = None;
    let mut last_sample_at: Option<Instant> = None;
    let mut svc_deadline = Instant::now();
    let mut cpu_deadline = Instant::now();
    let mut cached_services: Arc<HashMap<u32, Vec<String>>> =
        hub.cache.lock().unwrap().services.clone();

    loop {
        let action = {
            let mut st = hub.state.lock().unwrap();
            loop {
                if st.subscribers.is_empty() {

                    st.worker_running = false;
                    drop(st);
                    drop(source);
                    return;
                }
                let Some(min_refresh_ms) = st.min_refresh_ms(&hub.timing) else {


                    if source.is_some() {
                        drop(st);
                        source = None;
                        last_sample_at = None;
                        st = hub.state.lock().unwrap();
                        continue;
                    }
                    st = hub.wake.wait(st).unwrap();
                    continue;
                };

                if source.is_none() {
                    break WorkerAction::InitSource;
                }

                let now = Instant::now();
                let full_deadline = last_sample_at
                    .map(|t| t + Duration::from_millis(min_refresh_ms))
                    .unwrap_or(now);
                let forced_ready = manual_sample_ready_with_gap(
                    st.sample_now,
                    last_sample_at,
                    now,
                    hub.timing.manual_gap,
                );
                if now >= full_deadline || forced_ready {
                    st.sample_now = false;
                    break WorkerAction::FullSample;
                }
                if now >= cpu_deadline {
                    break WorkerAction::CpuOnly;
                }


                let mut next_wake = full_deadline.min(cpu_deadline);
                if st.sample_now
                    && let Some(last) = last_sample_at {
                        next_wake = next_wake.min(last + hub.timing.manual_gap);
                    }
                let wait_dur = next_wake.saturating_duration_since(now);
                if wait_dur.is_zero() {
                    continue;
                }
                let (guard, _) = hub.wake.wait_timeout(st, wait_dur).unwrap();
                st = guard;
            }
        };

        match action {
            WorkerAction::InitSource => {
                let mut new_source = (hub.factory)(hub.db_path.as_deref());
                let rows = new_source.initial_rows();
                let summary = new_source.system_mem_summary();
                let nb_cpus = new_source.cpu_count();
                let total_mem = new_source.total_memory();
                let notify_list = {
                    let st = hub.state.lock().unwrap();
                    if !st.has_active() {
                        Vec::new()
                    } else {
                        let mut current = hub.cache.lock().unwrap();
                        cached_services = current.services.clone();
                        if current.rows.is_empty() && !rows.is_empty() {
                            *current = Arc::new(ProcessSnapshot {
                                rows,
                                summary,
                                nb_cpus,
                                total_mem,
                                ..ProcessSnapshot::default()
                            });
                            st.active_notifiers()
                        } else {
                            Vec::new()
                        }
                    }
                };
                for cb in notify_list {
                    cb();
                }
                svc_deadline = Instant::now();
                cpu_deadline = Instant::now();
                last_sample_at = None;
                source = Some(new_source);
            }
            WorkerAction::FullSample => {
                let Some(src) = source.as_mut() else {
                    continue;
                };
                let sample_started = Instant::now();
                let rows = src.sample();
                let full_at = Instant::now();
                if !hub.has_active_subscribers() {
                    continue;
                }
                if full_at >= svc_deadline {
                    cached_services = Arc::new(src.service_map());
                    svc_deadline = Instant::now() + hub.timing.service_refresh;
                }
                let summary = src.system_mem_summary();
                let windows = Arc::new(src.window_map());
                let snapshot = Arc::new(ProcessSnapshot {
                    rows,
                    summary,
                    sample_started: Some(sample_started),
                    nb_cpus: src.cpu_count(),
                    total_mem: src.total_memory(),
                    services: cached_services.clone(),
                    windows,
                    full_at: Some(full_at),
                    grouping: Default::default(),
                });
                let notify_list = {
                    let st = hub.state.lock().unwrap();
                    if !st.has_active() {
                        Vec::new()
                    } else {
                        *hub.cache.lock().unwrap() = snapshot.clone();
                        st.active_notifiers()
                    }
                };
                if !notify_list.is_empty() {
                    remember_process_snapshot(hub.db_path.as_deref(), snapshot);
                    for cb in notify_list {
                        cb();
                    }
                }
                let finished = Instant::now();
                cpu_deadline = finished + hub.timing.cpu_refresh;
                last_sample_at = Some(finished);
                if prof && sample_started.elapsed().as_millis() >= 20 {
                    log::info!(
                        "[PROF] 采样线程全量采样 {}ms",
                        sample_started.elapsed().as_millis()
                    );
                }
            }
            WorkerAction::CpuOnly => {
                let Some(src) = source.as_mut() else {
                    continue;
                };
                let started = Instant::now();
                let notify_list = src.refresh_cpu_only().map_or_else(Vec::new, |cpu_table| {
                    let st = hub.state.lock().unwrap();
                    let mut current = hub.cache.lock().unwrap();
                    if !st.has_active() || current.rows.is_empty() {
                        return Vec::new();
                    }
                    let snapshot = Arc::make_mut(&mut current);
                    for row in &mut snapshot.rows {
                        row.cpu_usage = cpu_table.usage_for_instance(row.pid, row.created_at)
                            .unwrap_or_default();
                    }
                    st.active_notifiers()
                });
                for cb in notify_list {
                    cb();
                }
                cpu_deadline = Instant::now() + hub.timing.cpu_refresh;
                if prof && started.elapsed().as_millis() >= 20 {
                    log::info!(
                        "[PROF] CPU 轻量刷新 {}ms",
                        started.elapsed().as_millis()
                    );
                }
            }
        }
    }
}


#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SavedProcessWindowState {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    show_dev_columns: bool,
    refresh_ms: u64,
    sort_col: String,
    sort_asc: bool,
}

fn state_file_path() -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("process_window_state.json")
}

fn load_window_state() -> Option<SavedProcessWindowState> {
    let raw = std::fs::read_to_string(state_file_path()).ok()?;
    let st: SavedProcessWindowState = serde_json::from_str(&raw).ok()?;
    (st.w >= 400 && st.h >= 240).then_some(st)
}

#[derive(Clone, Default)]
struct SelectionState {
    row_key: String,
    pid: u32,
    name: String,
    is_group: bool,
    child_count: i32,
}

fn apply_selection_to_ui(ui: &crate::ProcessList, sel: &SelectionState) {
    ui.set_selected_row_key(SharedString::from(sel.row_key.clone()));
    ui.set_selected_pid(sel.pid as i32);
    ui.set_selected_name(SharedString::from(sel.name.clone()));
    ui.set_selected_is_group(sel.is_group);
    ui.set_selected_child_count(sel.child_count);
}

fn clear_selection(ui: &crate::ProcessList, selection: &Mutex<SelectionState>) {
    let mut g = selection.lock().unwrap();
    *g = SelectionState::default();
    apply_selection_to_ui(ui, &g);
}

fn set_selection(
    ui: &crate::ProcessList,
    selection: &Mutex<SelectionState>,
    row_key: String,
    pid: i32,
    name: String,
    is_group: bool,
    child_count: i32,
) {
    let mut g = selection.lock().unwrap();
    g.row_key = row_key;
    g.pid = pid.max(0) as u32;
    g.name = name;
    g.is_group = is_group;
    g.child_count = child_count;
    apply_selection_to_ui(ui, &g);
}

fn collect_group_pids(
    pid: u32,
    row_key: &str,
    cache: &ProcessSnapshotCache,
    split: &Mutex<SplitSettings>,
) -> Vec<find_stutter_core::process_control::KillTarget> {
    let snapshot = cache.lock().unwrap().clone();
    let Some(gkey) = row_key.strip_prefix("g:") else {
        return Vec::new();
    };
    let groups = snapshot.memberships(&split.lock().unwrap());
    let Some(group) = groups.iter().find(|group| group.key == gkey) else {
        // 旧标识或已退出的实例：不再按 PID 兜底，避免 PID 复用误杀新实例（C8）。
        return Vec::new();
    };
    if pid > 0 && snapshot.rows[group.root].pid != pid {
        return Vec::new();
    }
    std::iter::once(group.root)
        .chain(group.children.iter().copied())
        .map(|index| {
            let row = &snapshot.rows[index];
            find_stutter_core::process_control::KillTarget {
                pid: row.pid,
                created_at: row.created_at.unwrap_or(0),
            }
        })
        .collect()
}

/// C8: 结束进程树时只包含本组内归属该进程的子树，被拆出的独立应用不受影响。
fn collect_tree_pids_in_group(
    pid: u32,
    row_key: &str,
    cache: &ProcessSnapshotCache,
    split: &Mutex<SplitSettings>,
) -> Vec<find_stutter_core::process_control::KillTarget> {
    let snapshot = cache.lock().unwrap().clone();
    let groups = snapshot.groups(&split.lock().unwrap());

    let (target_pid, target_created) = if let Some(gkey) = row_key.strip_prefix("g:") {
        let Some(group) = groups.iter().find(|g| group_key(g) == gkey) else {
            return Vec::new();
        };
        (group.root.pid, group.root.created_at)
    } else if let Some((key_pid, key_created)) = parse_pid_key(row_key) {
        let Some(row) = find_pid_row(&snapshot.rows, key_pid, key_created) else {
            return Vec::new();
        };
        (row.pid, row.created_at)
    } else {
        return Vec::new();
    };
    if pid != 0 && pid != target_pid {
        return Vec::new();
    }
    let Some(root_key) = groups
        .iter()
        .find(|g| {
            (g.root.pid == target_pid && g.root.created_at == target_created)
                || g.children
                    .iter()
                    .any(|c| c.pid == target_pid && c.created_at == target_created)
        })
        .map(group_key)
    else {
        return Vec::new();
    };
    let owner_map: HashMap<u32, String> = groups
        .iter()
        .flat_map(|g| {
            let key = group_key(g);
            std::iter::once((g.root.pid, key.clone()))
                .chain(g.children.iter().map(move |c| (c.pid, key.clone())))
        })
        .collect();

    let mut children_of: HashMap<u32, Vec<u32>> = HashMap::new();
    for r in &snapshot.rows {
        children_of.entry(r.parent_pid).or_default().push(r.pid);
    }
    let created_by_pid: HashMap<u32, u64> = snapshot
        .rows
        .iter()
        .map(|r| (r.pid, r.created_at.unwrap_or(0)))
        .collect();

    let mut out: Vec<find_stutter_core::process_control::KillTarget> = vec![
        find_stutter_core::process_control::KillTarget {
            pid: target_pid,
            created_at: target_created.unwrap_or(0),
        },
    ];
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    seen.insert(target_pid);
    let mut stack = vec![target_pid];
    while let Some(cur) = stack.pop() {
        let Some(kids) = children_of.get(&cur) else {
            continue;
        };
        for kid in kids {
            if !seen.insert(*kid) {
                continue;
            }
            // 被拆出的独立应用整棵子树都不属于本组，直接跳过
            if owner_map.get(kid).map(String::as_str) != Some(root_key.as_str()) {
                continue;
            }
            out.push(find_stutter_core::process_control::KillTarget {
                pid: *kid,
                created_at: created_by_pid.get(kid).copied().unwrap_or(0),
            });
            stack.push(*kid);
        }
    }
    out
}

/// 从行标识构造对比对象；子进程附带所属主应用与 PID 以便区分同名进程。
fn build_compare_target(
    row_key: &str,
    pid: u32,
    _name: &str,
    is_group: bool,
    cache: &ProcessSnapshotCache,
    split: &Mutex<SplitSettings>,
) -> Option<CompareTarget> {
    let snapshot = cache.lock().unwrap().clone();
    let groups = snapshot.groups(&split.lock().unwrap());
    let variants = compute_group_variants(&groups);
    let disambiguated_title = |g: &GroupedProcess| {
        let title = group_title(g);
        match variants.get(&group_key(g)) {
            // C25: 对比条/浮窗标题宽度有限，把短目录放前面，截断时也能分清同名实例
            Some(variant) if !variant.is_empty() => format!("{variant} · {title}"),
            _ => title,
        }
    };
    if is_group {
        let gkey = row_key.strip_prefix("g:")?;
        let group = groups.iter().find(|group| group_key(group) == gkey)?;
        let title = disambiguated_title(group);
        return Some(CompareTarget {
            key: row_key.to_string(),
            pid: group.root.pid,
            is_group: true,
            name: title.clone(),
            app_name: title.clone(),
            label: title,
        });
    }

    let (key_pid, key_created) = parse_pid_key(row_key).unwrap_or((pid, None));
    let row = find_pid_row(&snapshot.rows, key_pid, key_created)?;
    let app_name = groups
        .iter()
        .find(|g| {
            (g.root.pid == row.pid && g.root.created_at == row.created_at)
                || g.children
                    .iter()
                    .any(|c| c.pid == row.pid && c.created_at == row.created_at)
        })
        .map(disambiguated_title)
        .unwrap_or_else(|| row.display_name.clone());
    let own = if row.display_name.is_empty() {
        row.name.clone()
    } else {
        row.display_name.clone()
    };
    Some(CompareTarget {
        key: row_key.to_string(),
        pid: row.pid,
        is_group: false,
        name: own.clone(),
        app_name: app_name.clone(),
        label: format!("{own}（{app_name} · PID {}）", row.pid),
    })
}

/// 右键菜单需要的分组上下文：是否可对比、是否已加入对比、启动器标记、关系纠偏状态。
fn row_menu_context(
    row_key: &str,
    pid: u32,
    is_group: bool,
    cache: &ProcessSnapshotCache,
    shared: &RenderShared,
) -> (bool, bool, Option<bool>, crate::window::RelationChoice) {
    use crate::window::RelationChoice;
    let compare_enabled = !(row_key.starts_with("w:") || row_key.starts_with("s:"));
    let in_compare = shared.compare.lock().unwrap().contains(row_key);

    let snapshot = cache.lock().unwrap().clone();
    let settings = shared.split.lock().unwrap();

    let self_row = snapshot.rows.iter().find(|r| r.pid == pid);
    let launcher_state = if is_group {
        self_row.map(|r| settings.is_launcher(&r.name.to_ascii_lowercase()))
    } else {
        None
    };

    let relation = self_row
        .filter(|_| !is_group)
        .and_then(|r| {
            let parent = snapshot.rows.iter().find(|p| p.pid == r.parent_pid)?;
            if parent.name.eq_ignore_ascii_case(&r.name) {
                return None;
            }
            Some((parent.name.to_ascii_lowercase(), r.name.to_ascii_lowercase()))
        })
        .map(|(p, c)| match settings.relation(&p, &c) {
            Some(crate::app_split::RelationMode::KeepMerged) => RelationChoice::KeepMerged,
            Some(crate::app_split::RelationMode::Independent) => RelationChoice::Independent,
            None => RelationChoice::Auto,
        })
        .unwrap_or(RelationChoice::None);

    (compare_enabled, in_compare, launcher_state, relation)
}

/// C12: 浮窗数据源——按当前分组结果给出整应用或单个子进程的实时指标。
#[cfg(test)]
struct SnapshotCompareSource {
    subscription: SamplerSubscription,
}

#[cfg(test)]
impl crate::compare::CompareSource for SnapshotCompareSource {
    fn sample(&self, keys: &[String]) -> Vec<crate::compare::CompareSample> {
        let hub = &self.subscription.hub;
        let snapshot = hub.cache.lock().unwrap().clone();
        let nb_cpus = snapshot.nb_cpus.max(1) as f32;
        let groups = keys.iter().any(|key| key.starts_with("g:")).then(|| {
            snapshot.memberships(&hub.split.lock().unwrap())
        });

        let to_pid_metric = |r: &ProcessRow| crate::compare::PidMetric {
            pid: r.pid,
            cpu_pct: (r.cpu_usage / nb_cpus).clamp(0.0, 100.0),
            private_working_set: r.physical_mem_bytes,
            commit: r.memory_bytes,
            net_bps: r.net_bps,
            net_total: r.net_total_bytes,
            disk_bps: r.disk_read_bps.saturating_add(r.disk_write_bps),
        };

        keys.iter()
            .map(|key| {
                let agg = if let Some(gkey) = key.strip_prefix("g:") {
                    groups
                        .as_ref()
                        .and_then(|groups| groups.iter().find(|group| group.key == gkey))
                        .map(|group| {
                            let mut result = snapshot.rows[group.root].clone();
                            let mut pids = Vec::with_capacity(1 + group.children.len());
                            let mut pid_metrics = Vec::with_capacity(1 + group.children.len());
                            pids.push(snapshot.rows[group.root].pid);
                            pid_metrics.push(to_pid_metric(&snapshot.rows[group.root]));
                            for &index in &group.children {
                                let child = &snapshot.rows[index];
                                accumulate_group_row(&mut result, child);
                                pids.push(child.pid);
                                pid_metrics.push(to_pid_metric(child));
                            }
                            (result, pids, pid_metrics)
                        })
                } else {
                    parse_pid_key(key).and_then(|(pid, created)| {
                        find_pid_row(&snapshot.rows, pid, created).map(|r| {
                            (r.clone(), vec![r.pid], vec![to_pid_metric(r)])
                        })
                    })
                };
                match agg {
                    Some((r, pids, pid_metrics)) => crate::compare::CompareSample {
                        key: key.clone(),
                        alive: true,
                        cpu_pct: (r.cpu_usage / nb_cpus).clamp(0.0, 100.0),
                        private_working_set: r.physical_mem_bytes,
                        commit: r.memory_bytes,
                        net_bps: r.net_bps,
                        net_total: r.net_total_bytes,
                        disk_bps: r.disk_read_bps.saturating_add(r.disk_write_bps),
                        pids,
                        pid_metrics,
                    },
                    None => crate::compare::CompareSample {
                        key: key.clone(),
                        alive: false,
                        ..Default::default()
                    },
                }
            })
            .collect()
    }
}

struct LightweightCompareState {
    cpu_table: find_stutter_core::win32::CpuUsageTable,
    prev_io: HashMap<(u32, u64), IoSnapshot>,
    prev_time: Option<Instant>,
    last_refresh_at: Option<Instant>,
    net: ProcessNetReader,
    cached_services: HashMap<u32, Vec<String>>,
    services_at: Option<Instant>,
}

/// C8/C12/C20: 独立轻量对比采样源，在进程详情主窗口关闭销毁后无需全量端口/图标采集即可继续运行。
struct LightweightCompareSource {
    state: Mutex<LightweightCompareState>,
    split: Arc<Mutex<SplitSettings>>,
    nb_cpus: f32,
}

impl LightweightCompareSource {
    fn new(db_path: Option<&std::path::Path>, split: Arc<Mutex<SplitSettings>>) -> Self {
        let nb_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1) as f32;
        Self {
            state: Mutex::new(LightweightCompareState {
                cpu_table: Default::default(),
                prev_io: HashMap::new(),
                prev_time: None,
                last_refresh_at: None,
                net: ProcessNetReader::new(db_path),
                cached_services: HashMap::new(),
                services_at: None,
            }),
            split,
            nb_cpus,
        }
    }
}

impl crate::compare::CompareSource for LightweightCompareSource {
    fn sample(&self, keys: &[String]) -> Vec<crate::compare::CompareSample> {
        if keys.is_empty() {
            return Vec::new();
        }
        let mut st = self.state.lock().unwrap();
        let now = Instant::now();
        let do_refresh = st
            .last_refresh_at
            .is_none_or(|t| now.saturating_duration_since(t) >= MIN_CPU_UPDATE);
        let dt = if do_refresh {
            st.cpu_table.refresh();
            st.last_refresh_at = Some(now);
            let prev = st.prev_time.replace(now);
            prev.map(|t| now.saturating_duration_since(t).as_secs_f64())
        } else {
            None
        };

        let (net_map, net_known) = st.net.read();
        let mut disk_bps_by_pid: HashMap<u32, (u64, u64)> =
            HashMap::with_capacity(st.cpu_table.rows.len());
        let mut next_io = if do_refresh {
            Some(HashMap::with_capacity(st.cpu_table.rows.len()))
        } else {
            None
        };
        for p in &st.cpu_table.rows {
            let instance = (p.pid, p.created_at);
            let cur = IoSnapshot {
                read: p.read_bytes,
                write: p.write_bytes,
            };
            let (r_bps, w_bps) = match (st.prev_io.get(&instance), dt) {
                (Some(prev), Some(dt)) if dt > 0.0 => {
                    (rate(prev.read, cur.read, dt), rate(prev.write, cur.write, dt))
                }
                _ => (0, 0),
            };
            disk_bps_by_pid.insert(p.pid, (r_bps, w_bps));
            if let Some(map) = next_io.as_mut() {
                map.insert(instance, cur);
            }
        }
        if let Some(map) = next_io {
            st.prev_io = map;
        }

        let nb_cpus = self.nb_cpus;
        let has_group_keys = keys.iter().any(|k| k.starts_with("g:"));
        if !has_group_keys {
            return keys
                .iter()
                .map(|key| {
                    let Some((pid, created)) = parse_pid_key(key) else {
                        return crate::compare::CompareSample {
                            key: key.clone(),
                            alive: false,
                            ..Default::default()
                        };
                    };
                    let Some(p) = st.cpu_table.rows.iter().find(|p| {
                        p.pid == pid && (p.created_at != 0).then_some(p.created_at) == created
                    }) else {
                        return crate::compare::CompareSample {
                            key: key.clone(),
                            alive: false,
                            ..Default::default()
                        };
                    };
                    let cpu_raw = st.cpu_table.cpu.get(&pid).copied().unwrap_or_default();
                    let cpu_pct = (cpu_raw / nb_cpus).clamp(0.0, 100.0);
                    let net_stat = net_map.get(&pid).copied().unwrap_or_default();
                    let (r_bps, w_bps) = disk_bps_by_pid.get(&pid).copied().unwrap_or((0, 0));
                    let disk_bps = r_bps.saturating_add(w_bps);
                    let pm = crate::compare::PidMetric {
                        pid,
                        cpu_pct,
                        private_working_set: p.private_working_set,
                        commit: p.commit_bytes,
                        net_bps: net_stat.bps,
                        net_total: net_stat.total,
                        disk_bps,
                    };
                    crate::compare::CompareSample {
                        key: key.clone(),
                        alive: true,
                        cpu_pct,
                        private_working_set: p.private_working_set,
                        commit: p.commit_bytes,
                        net_bps: net_stat.bps,
                        net_total: net_stat.total,
                        disk_bps,
                        pids: vec![pid],
                        pid_metrics: vec![pm],
                    }
                })
                .collect();
        }

        if st
            .services_at
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(30))
        {
            st.cached_services = service_map();
            st.services_at = Some(now);
        }
        let rows: Vec<ProcessRow> = st
            .cpu_table
            .rows
            .iter()
            .map(|p| {
                let pid = p.pid;
                let net_stat = net_map.get(&pid).copied().unwrap_or_default();
                let (r_bps, w_bps) = disk_bps_by_pid.get(&pid).copied().unwrap_or((0, 0));
                let name = if p.name.is_empty() {
                    format!("PID {pid}")
                } else {
                    p.name.clone()
                };
                let created_at = (p.created_at != 0).then_some(p.created_at);
                let exe_path = cached_process_exe_path(pid, created_at);
                let verified = exe_path.is_some();
                ProcessRow {
                    pid,
                    created_at,
                    handle_count: Some(p.handle_count),
                    thread_count: Some(p.thread_count),
                    parent_pid: p.parent_pid,
                    display_name: name.clone(),
                    name,
                    exe_path,
                    exe_path_verified: verified,
                    cpu_usage: st.cpu_table.cpu.get(&pid).copied().unwrap_or_default(),
                    memory_bytes: p.commit_bytes,
                    physical_mem_bytes: p.private_working_set,
                    memory_pct: 0.0,
                    physical_mem_pct: 0.0,
                    disk_read_bps: r_bps,
                    disk_write_bps: w_bps,
                    net_bps: net_stat.bps,
                    net_total_bytes: net_stat.total,
                    net_known,
                    ports: Vec::new(),
                    status: String::new(),
                }
            })
            .collect();
        prune_exe_path_cache(&rows);
        let services = st.cached_services.clone();
        drop(st);

        let windows = crate::window::visible_windows_by_pid();
        let groups = {
            let settings = self.split.lock().unwrap().clone();
            group_processes_with(&rows, &services, &windows, &settings)
        };
        let to_pid_metric = |r: &ProcessRow| crate::compare::PidMetric {
            pid: r.pid,
            cpu_pct: (r.cpu_usage / nb_cpus).clamp(0.0, 100.0),
            private_working_set: r.physical_mem_bytes,
            commit: r.memory_bytes,
            net_bps: r.net_bps,
            net_total: r.net_total_bytes,
            disk_bps: r.disk_read_bps.saturating_add(r.disk_write_bps),
        };

        keys.iter()
            .map(|key| {
                let agg = if let Some(gkey) = key.strip_prefix("g:") {
                    groups
                        .iter()
                        .find(|g| group_key(g) == gkey)
                        .map(|g| {
                            let mut result = g.root.clone();
                            let mut pids = Vec::with_capacity(1 + g.children.len());
                            let mut pid_metrics = Vec::with_capacity(1 + g.children.len());
                            pids.push(g.root.pid);
                            pid_metrics.push(to_pid_metric(&g.root));
                            for child in &g.children {
                                accumulate_group_row(&mut result, child);
                                pids.push(child.pid);
                                pid_metrics.push(to_pid_metric(child));
                            }
                            (result, pids, pid_metrics)
                        })
                } else {
                    parse_pid_key(key).and_then(|(pid, created)| {
                        find_pid_row(&rows, pid, created)
                            .map(|r| (r.clone(), vec![r.pid], vec![to_pid_metric(r)]))
                    })
                };
                match agg {
                    Some((r, pids, pid_metrics)) => crate::compare::CompareSample {
                        key: key.clone(),
                        alive: true,
                        cpu_pct: (r.cpu_usage / nb_cpus).clamp(0.0, 100.0),
                        private_working_set: r.physical_mem_bytes,
                        commit: r.memory_bytes,
                        net_bps: r.net_bps,
                        net_total: r.net_total_bytes,
                        disk_bps: r.disk_read_bps.saturating_add(r.disk_write_bps),
                        pids,
                        pid_metrics,
                    },
                    None => crate::compare::CompareSample {
                        key: key.clone(),
                        alive: false,
                        ..Default::default()
                    },
                }
            })
            .collect()
    }
}

/// C5/C11/C20: 窗口关闭销毁后保留检索词、展开项与多组对比会话，下次唤起完整恢复。
#[derive(Clone, Default)]
struct PersistedProcessSession {
    search: String,
    expanded: std::collections::HashSet<String>,
    compare: CompareSelection,
    compare_only: bool,
}

static PERSISTED_PROCESS_SESSION: OnceLock<Mutex<PersistedProcessSession>> = OnceLock::new();

fn persisted_session() -> &'static Mutex<PersistedProcessSession> {
    PERSISTED_PROCESS_SESSION.get_or_init(|| Mutex::new(PersistedProcessSession::default()))
}

pub fn release_closed_process_list_memory() {
    recent_snapshot_store().lock().unwrap().clear();
    crate::process_icons::clear_cache();
}

/// C11/C20: 加入或移出对比（跨搜索保留，多组不设 4 项上限，列表与浮窗同步）。
#[allow(clippy::too_many_arguments)]
fn toggle_compare_item(
    ui: &crate::ProcessList,
    row_key: &str,
    pid: u32,
    name: &str,
    is_group: bool,
    cache: &ProcessSnapshotCache,
    shared: &RenderShared,
    feedback_gen: &Arc<AtomicUsize>,
) {
    let already = shared.compare.lock().unwrap().contains(row_key);
    if !already {
        let Some(target) =
            build_compare_target(row_key, pid, name, is_group, cache, &shared.split)
        else {
            show_transient_feedback(ui, feedback_gen, 3, "该行无法加入对比".into());
            return;
        };
        let _ = shared.compare.lock().unwrap().toggle(target);
    } else {
        shared.compare.lock().unwrap().remove(row_key);
    }
    sync_compare_ui(ui, shared);
}

/// 把对比选择与多组分组同步到控制条、行标记与浮窗。
fn sync_compare_ui(ui: &crate::ProcessList, shared: &RenderShared) {
    let selection = shared.compare.lock().unwrap().clone();
    let mut chips: Vec<crate::CompareChipData> = Vec::with_capacity(selection.len());
    let mut order = 0i32;
    for (g_idx, group) in selection.groups().iter().enumerate() {
        let color = crate::compare::group_color_slint(g_idx);
        for t in &group.members {
            order += 1;
            chips.push(crate::CompareChipData {
                key: t.key.clone().into(),
                label: t.name.clone().into(),
                sub_label: if t.is_group {
                    SharedString::new()
                } else {
                    format!("{} · PID {}", t.app_name, t.pid).into()
                },
                group_id: group.id.clone().into(),
                group_color: color,
                has_icon: false,
                icon: slint::Image::default(),
                order,
            });
        }
    }
    let compare_only = shared.compare_only.load(Ordering::Relaxed);
    {
        let mut ps = persisted_session().lock().unwrap();
        ps.compare = selection.clone();
        ps.compare_only = compare_only;
    }
    let count = chips.len() as i32;
    ui.set_compare_chips(slint::ModelRc::new(slint::VecModel::from(chips)));
    ui.set_compare_count(count);
    ui.set_compare_only(compare_only);
    ui.set_compare_float_open(compare_float_alive());
    COMPARE_FLOAT.with(|slot| {
        if let Some(w) = slot.borrow().as_ref() {
            w.set_selection(selection);
        }
    });
}

// C3: 后台执行终止（普通权限直接结束，权限不足走会话级 UAC 助手）并在页面内即时反馈明确结果
#[allow(clippy::too_many_arguments)]
fn trigger_smart_kill(
    ui: &crate::ProcessList,
    targets: Vec<find_stutter_core::process_control::KillTarget>,
    tree: bool,
    label: String,
    feedback_gen: Arc<AtomicUsize>,
    sub: SamplerSubscriptionHandle,
) {
    if targets.is_empty() {
        return;
    }
    let seq = feedback_gen.fetch_add(1, Ordering::SeqCst) + 1;
    ui.set_kill_busy(true);
    ui.set_feedback_kind(1);
    ui.set_feedback_text(SharedString::from(format!("正在结束 {}…", label)));

    let weak = ui.as_weak();
    let gen_ref = feedback_gen.clone();
    std::thread::spawn(move || {
        let resp = find_stutter_core::process_control::kill_processes_smart(&targets, tree);
        let (kind, text, auto_clear) = match resp.status {
            find_stutter_core::process_control::KillStatus::Killed => (
                2,
                format!("已结束 {}（{}）", label, resp.message),
                true,
            ),
            find_stutter_core::process_control::KillStatus::NotFound => (
                1,
                format!("{}：{}", label, resp.message),
                true,
            ),
            _ => (
                3,
                format!("无法结束 {}：{}", label, resp.message),
                false,
            ),
        };
        sub.request_sample_now();

        let weak_done = weak.clone();
        let gen_done = gen_ref.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak_done.upgrade() {
                ui.set_kill_busy(false);
                if gen_done.load(Ordering::SeqCst) == seq {
                    ui.set_feedback_kind(kind);
                    ui.set_feedback_text(SharedString::from(text));
                    if auto_clear {
                        let weak_clear = ui.as_weak();
                        let gen_clear = gen_done.clone();
                        slint::Timer::single_shot(Duration::from_secs(5), move || {
                            if gen_clear.load(Ordering::SeqCst) == seq
                                && let Some(ui) = weak_clear.upgrade() {
                                    ui.set_feedback_text(SharedString::new());
                                    ui.set_feedback_kind(0);
                                }
                        });
                    }
                }
            }
        });
    });
}

// C3: 一键重启：结束原进程（同应用/子树范围）后按原路径、参数与工作目录拉起并反馈新 PID 或明确失败原因
#[allow(clippy::too_many_arguments)]
fn trigger_smart_restart(
    ui: &crate::ProcessList,
    targets: Vec<find_stutter_core::process_control::KillTarget>,
    label: String,
    feedback_gen: Arc<AtomicUsize>,
    sub: SamplerSubscriptionHandle,
) {
    if targets.is_empty() {
        return;
    }
    let seq = feedback_gen.fetch_add(1, Ordering::SeqCst) + 1;
    ui.set_kill_busy(true);
    ui.set_feedback_kind(1);
    ui.set_feedback_text(SharedString::from(format!("正在重启 {}…", label)));

    let weak = ui.as_weak();
    let gen_ref = feedback_gen.clone();
    std::thread::spawn(move || {
        let resp = find_stutter_core::process_control::restart_processes_smart(&targets, false);
        let (kind, text, auto_clear) = match resp.status {
            find_stutter_core::process_control::KillStatus::Killed => (
                2,
                format!("已重启 {}（{}）", label, resp.message),
                true,
            ),
            _ => (
                3,
                format!("无法重启 {}：{}", label, resp.message),
                false,
            ),
        };
        sub.request_sample_now();

        let weak_done = weak.clone();
        let gen_done = gen_ref.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(ui) = weak_done.upgrade() {
                ui.set_kill_busy(false);
                if gen_done.load(Ordering::SeqCst) == seq {
                    ui.set_feedback_kind(kind);
                    ui.set_feedback_text(SharedString::from(text));
                    if auto_clear {
                        let weak_clear = ui.as_weak();
                        let gen_clear = gen_done.clone();
                        slint::Timer::single_shot(Duration::from_secs(5), move || {
                            if gen_clear.load(Ordering::SeqCst) == seq
                                && let Some(ui) = weak_clear.upgrade() {
                                    ui.set_feedback_text(SharedString::new());
                                    ui.set_feedback_kind(0);
                                }
                        });
                    }
                }
            }
        });
    });
}

fn show_transient_feedback(
    ui: &crate::ProcessList,
    feedback_gen: &Arc<AtomicUsize>,
    kind: i32,
    text: String,
) {
    let seq = feedback_gen.fetch_add(1, Ordering::SeqCst) + 1;
    ui.set_feedback_kind(kind);
    ui.set_feedback_text(SharedString::from(text));
    let weak = ui.as_weak();
    let gen_ref = feedback_gen.clone();
    slint::Timer::single_shot(Duration::from_secs(4), move || {
        if gen_ref.load(Ordering::SeqCst) == seq
            && let Some(ui) = weak.upgrade() {
                ui.set_feedback_text(SharedString::new());
                ui.set_feedback_kind(0);
            }
    });
}

pub struct ProcessListWindow {
    ui: crate::ProcessList,
    cache: Arc<ProcessSnapshotCache>,
    sort: Arc<Mutex<(String, bool)>>,
    search: Arc<Mutex<String>>,
    expanded: Arc<Mutex<std::collections::HashSet<String>>>,
    selection: Arc<Mutex<SelectionState>>,
    shared: Arc<RenderShared>,
    #[allow(dead_code)]
    detail_text: Arc<Mutex<String>>,
    pinned: Arc<AtomicBool>,
    show_dev_columns: Arc<AtomicBool>,
    refresh_ms: Arc<std::sync::atomic::AtomicU64>,
    saved_rect: crate::SavedWindowRect,
    subscription: SamplerSubscription,
    _timer: slint::Timer,
    id: usize,
    on_closed: crate::CloseCallback,
}

impl ProcessListWindow {
    #[allow(clippy::too_many_arguments)]
    pub fn show(
        highlight_pct: f32,
        handle_leak_threshold: u32,
        refresh_ms: u64,
        _compact_columns: bool,
        _is_popup: bool,
        initial_sort: &str,
        db_path: Option<PathBuf>,
        anchor: Option<&slint::Window>,
    ) -> anyhow::Result<Self> {
        let id = NEXT_WINDOW_ID.fetch_add(1, Ordering::SeqCst);
        let ui = crate::ProcessList::new()?;

        let saved = load_window_state();
        // C4: 默认不显示 PID / 磁盘 / 端口，开发排查时可手动切换并记忆
        let initial_dev = saved.as_ref().map(|s| s.show_dev_columns).unwrap_or(false);
        let initial_refresh_ms = saved
            .as_ref()
            .map(|s| s.refresh_ms)
            .unwrap_or(refresh_ms)
            .clamp(200, 60_000);
        let (init_sort_col, init_sort_asc) = if !initial_sort.is_empty() {
            (initial_sort.to_string(), false)
        } else if let Some(s) = saved.as_ref() {
            (s.sort_col.clone(), s.sort_asc)
        } else {
            ("cpu".to_string(), false)
        };

        // C15: 二级页面首次打开时自动避开可见悬浮窗，并保证留在当前屏幕工作区内
        let saved_opt = saved.as_ref().map(|s| (s.x, s.y, s.w, s.h));
        let initial_rect = crate::window::plan_secondary_rect(
            WINDOW_LOGICAL_W,
            WINDOW_LOGICAL_H,
            anchor,
            saved_opt,
        );
        if let Some(rect) = initial_rect {
            ui.window()
                .set_position(slint::PhysicalPosition::new(rect.0, rect.1));
            ui.window()
                .set_size(slint::PhysicalSize::new(rect.2.max(1) as u32, rect.3.max(1) as u32));
        }

        // C5/C11/C20: 恢复上次关闭前的检索词、展开项与多组对比选择
        let prev_session = persisted_session().lock().unwrap().clone();
        let sort: Arc<Mutex<(String, bool)>> =
            Arc::new(Mutex::new((init_sort_col, init_sort_asc)));
        let search: Arc<Mutex<String>> = Arc::new(Mutex::new(prev_session.search.clone()));
        let expanded: Arc<Mutex<std::collections::HashSet<String>>> =
            Arc::new(Mutex::new(prev_session.expanded));
        let selection: Arc<Mutex<SelectionState>> =
            Arc::new(Mutex::new(SelectionState::default()));
        let pinned = Arc::new(AtomicBool::new(false));
        let show_dev_columns = Arc::new(AtomicBool::new(initial_dev));
        let refresh_ms_atomic = Arc::new(std::sync::atomic::AtomicU64::new(initial_refresh_ms));
        let saved_rect: crate::SavedWindowRect =
            Arc::new(Mutex::new(initial_rect));
        let feedback_gen = Arc::new(AtomicUsize::new(0));

        ui.set_show_dev_columns(initial_dev);
        ui.set_pinned(false);
        if !prev_session.search.is_empty() {
            ui.set_search_text(SharedString::from(prev_session.search.as_str()));
        }

        let hub = shared_process_sampler(db_path);
        let cache = hub.cache();
        let cache_tick = cache.clone();
        let shared = Arc::new(RenderShared {
            highlight_pct,
            handle_threshold: handle_leak_threshold,
            navigation: Mutex::default(),
            system_handle_trend: Mutex::default(),
            render_pending: AtomicBool::new(false),
            split: hub.split.clone(),
            last_split_observation: Mutex::default(),
            compare: Mutex::new(prev_session.compare),
            compare_only: AtomicBool::new(prev_session.compare_only),
        });

        let detail_text: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let diag_plain_text: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let on_closed: crate::CloseCallback =
            std::rc::Rc::new(std::cell::RefCell::new(None));

        let weak_render = ui.as_weak();
        let cache_render = cache_tick.clone();
        let sort_render = sort.clone();
        let search_render = search.clone();
        let expanded_render = expanded.clone();
        let selection_render = selection.clone();
        let shared_render = shared.clone();
        let notify: SubscriberNotify = Arc::new(move || {
            if shared_render.render_pending.swap(true, Ordering::AcqRel) {
                return;
            }
            let ui = weak_render.clone();
            let cache = cache_render.clone();
            let sort = sort_render.clone();
            let search = search_render.clone();
            let expanded = expanded_render.clone();
            let selection = selection_render.clone();
            let shared = shared_render.clone();
            if ui
                .upgrade_in_event_loop(move |ui| {
                    render_pending_snapshot(
                        &ui, &cache, &sort, &search, &expanded, &selection, &shared,
                    );
                })
                .is_err()
            {
                shared_render.render_pending.store(false, Ordering::Release);
            }
        });
        let subscription = hub.register_inactive(initial_refresh_ms, notify);
        let sub_handle = subscription.handle();

        let pre_maximize_rect: crate::SavedWindowRect =
            Arc::new(Mutex::new(None));

        let toggle_maximize = {
            let weak_max = ui.as_weak();
            let pre_max = pre_maximize_rect.clone();
            Arc::new(move || {
                let Some(ui) = weak_max.upgrade() else {
                    return;
                };
                if ui.get_is_maximized() {
                    let target = pre_max
                        .lock()
                        .unwrap()
                        .take()
                        .or_else(|| {
                            crate::window::plan_centered_rect(WINDOW_LOGICAL_W, WINDOW_LOGICAL_H)
                        });
                    if let Some(rect) = target {
                        crate::window::restore_window_rect(ui.window(), rect);
                    }
                    ui.set_is_maximized(false);
                } else if let Some(prev) = crate::window::maximize_to_work_area(ui.window()) {
                    *pre_max.lock().unwrap() = Some(prev);
                    ui.set_is_maximized(true);
                }
            })
        };

        let last_title_down: Arc<Mutex<Instant>> =
            Arc::new(Mutex::new(Instant::now() - Duration::from_secs(2)));
        let weak_drag = ui.as_weak();
        let pre_max_drag = pre_maximize_rect.clone();
        let toggle_max_drag = toggle_maximize.clone();
        ui.on_drag_started(move || {
            let Some(ui) = weak_drag.upgrade() else {
                return;
            };
            if !crate::window::cursor_in_title_bar(ui.window(), 52.0) {
                return;
            }
            let now = Instant::now();
            let is_double = {
                let mut prev = last_title_down.lock().unwrap();
                let dbl = now.duration_since(*prev) < Duration::from_millis(350);
                *prev = if dbl {
                    now - Duration::from_secs(2)
                } else {
                    now
                };
                dbl
            };
            if is_double {
                toggle_max_drag();
                return;
            }
            if ui.get_is_maximized() {
                if let Some((_, _, rw, rh)) = pre_max_drag.lock().unwrap().take() {
                    let (nx, ny) = if let Some((cx, cy)) = cursor_screen_px() {
                        ((cx as i32) - rw / 2, (cy as i32) - 20)
                    } else {
                        (100, 100)
                    };
                    crate::window::restore_window_rect(ui.window(), (nx, ny, rw, rh));
                }
                ui.set_is_maximized(false);
            }
            crate::window::start_native_drag(ui.window());
        });

        let persist_now = {
            let dev_flag = show_dev_columns.clone();
            let ref_ms = refresh_ms_atomic.clone();
            let sort_ref = sort.clone();
            let rect_ref = saved_rect.clone();
            let pre_max_persist = pre_maximize_rect.clone();
            let search_persist = search.clone();
            let expanded_persist = expanded.clone();
            let shared_persist = shared.clone();
            Arc::new(move |win: &slint::Window| {
                {
                    let mut ps = persisted_session().lock().unwrap();
                    ps.search = search_persist.lock().unwrap().clone();
                    ps.expanded = expanded_persist.lock().unwrap().clone();
                    ps.compare = shared_persist.compare.lock().unwrap().clone();
                    ps.compare_only = shared_persist.compare_only.load(Ordering::Relaxed);
                }
                let rect = (*pre_max_persist.lock().unwrap())
                    .or_else(|| crate::window::native_rect(win));
                if let Some(r) = rect {
                    *rect_ref.lock().unwrap() = Some(r);
                    let (sc, sa) = {
                        let s = sort_ref.lock().unwrap();
                        (s.0.clone(), s.1)
                    };
                    let st = SavedProcessWindowState {
                        x: r.0,
                        y: r.1,
                        w: r.2,
                        h: r.3,
                        show_dev_columns: dev_flag.load(Ordering::Relaxed),
                        refresh_ms: ref_ms.load(Ordering::Relaxed),
                        sort_col: sc,
                        sort_asc: sa,
                    };
                    if st.w >= 400 && st.h >= 240
                        && let Ok(json) = serde_json::to_string_pretty(&st) {
                            let _ = std::fs::write(state_file_path(), json);
                        }
                }
            })
        };

        let weak_close = ui.as_weak();
        let on_closed_for_close = on_closed.clone();
        let sub_for_close = sub_handle.clone();
        let persist_close = persist_now.clone();
        ui.on_close_requested(move || {
            sub_for_close.set_active(false);
            if let Some(ui) = weak_close.upgrade() {
                persist_close(ui.window());
                let _ = ui.hide();
            }
            if let Some(cb) = on_closed_for_close.borrow().as_ref() {
                cb();
            }
        });

        let weak_native_close = ui.as_weak();
        let sub_for_native_close = sub_handle.clone();
        let on_native_close = on_closed.clone();
        let persist_native_close = persist_now.clone();
        ui.window().on_close_requested(move || {
            sub_for_native_close.set_active(false);
            if let Some(ui) = weak_native_close.upgrade() {
                persist_native_close(ui.window());
            }
            if let Some(callback) = on_native_close.borrow().as_ref() {
                callback();
            }
            slint::CloseRequestResponse::HideWindow
        });

        let weak_min = ui.as_weak();
        ui.on_minimize_requested(move || {
            if let Some(ui) = weak_min.upgrade() {
                crate::window::minimize_window(ui.window());
            }
        });

        let toggle_max_btn = toggle_maximize.clone();
        ui.on_maximize_requested(move || {
            toggle_max_btn();
        });

        // C5: 置顶开关
        let weak_pin = ui.as_weak();
        let pinned_cb = pinned.clone();
        ui.on_toggle_pin(move || {
            let next = !pinned_cb.load(Ordering::Relaxed);
            pinned_cb.store(next, Ordering::Relaxed);
            if let Some(ui) = weak_pin.upgrade() {
                ui.set_pinned(next);
                crate::window::set_always_on_top(ui.window(), next);
            }
        });

        // C4: 开发列开关
        let weak_dev = ui.as_weak();
        let dev_cb = show_dev_columns.clone();
        let persist_dev = persist_now.clone();
        ui.on_toggle_dev_columns(move || {
            let next = !dev_cb.load(Ordering::Relaxed);
            dev_cb.store(next, Ordering::Relaxed);
            if let Some(ui) = weak_dev.upgrade() {
                ui.set_show_dev_columns(next);
                persist_dev(ui.window());
            }
        });

        let sort_for_cb = sort.clone();
        let weak_sort_ui = ui.as_weak();
        let cache_sort = cache_tick.clone();
        let search_sort = search.clone();
        let expanded_sort = expanded.clone();
        let selection_sort = selection.clone();
        let shared_sort = shared.clone();
        let sub_sort = sub_handle.clone();
        ui.on_sort_requested(move |column: slint::SharedString| {
            {
                let mut g = sort_for_cb.lock().unwrap();
                if g.0 == column.as_str() {
                    g.1 = !g.1;
                } else {
                    g.0 = column.to_string();
                    g.1 = column.as_str() == "pid" || column.as_str() == "name";
                }
            }
            if let Some(ui) = weak_sort_ui.upgrade() {
                request_immediate_refresh(
                    &ui,
                    &cache_sort,
                    &sort_for_cb,
                    &search_sort,
                    &expanded_sort,
                    &selection_sort,
                    &shared_sort,
                    &sub_sort,
                );
            }
        });

        let search_for_cb = search.clone();
        let weak_search = ui.as_weak();
        let cache_search = cache_tick.clone();
        let sort_search = sort.clone();
        let expanded_search = expanded.clone();
        let selection_search = selection.clone();
        let shared_search = shared.clone();
        ui.on_search_changed(move |text: slint::SharedString| {
            {
                let mut nav = shared_search.navigation.lock().unwrap();
                nav.filter = None;
                nav.pending = None;
                nav.notice.clear();
                nav.scroll_to_target = false;
            }
            *search_for_cb.lock().unwrap() = text.to_string();
            if let Some(ui) = weak_search.upgrade() {
                render(
                    &ui,
                    &cache_search,
                    &sort_search,
                    &search_for_cb,
                    &expanded_search,
                    &selection_search,
                    &shared_search,
                );
            }
        });

        let search_for_clear = search.clone();
        let weak_clear = ui.as_weak();
        let cache_clear = cache_tick.clone();
        let sort_clear = sort.clone();
        let expanded_clear = expanded.clone();
        let selection_clear = selection.clone();
        let shared_clear = shared.clone();
        ui.on_clear_search(move || {
            {
                let mut nav = shared_clear.navigation.lock().unwrap();
                nav.filter = None;
                nav.pending = None;
                nav.notice.clear();
                nav.scroll_to_target = false;
            }
            search_for_clear.lock().unwrap().clear();
            if let Some(ui) = weak_clear.upgrade() {
                ui.set_search_text(SharedString::new());
                render(
                    &ui,
                    &cache_clear,
                    &sort_clear,
                    &search_for_clear,
                    &expanded_clear,
                    &selection_clear,
                    &shared_clear,
                );
            }
        });

        let search_for_cfilter = search.clone();
        let weak_cfilter = ui.as_weak();
        let cache_cfilter = cache_tick.clone();
        let sort_cfilter = sort.clone();
        let expanded_cfilter = expanded.clone();
        let selection_cfilter = selection.clone();
        let shared_cfilter = shared.clone();
        ui.on_clear_filter(move || {
            {
                let mut nav = shared_cfilter.navigation.lock().unwrap();
                nav.filter = None;
                nav.pending = None;
                nav.notice.clear();
                nav.scroll_to_target = false;
            }
            search_for_cfilter.lock().unwrap().clear();
            if let Some(ui) = weak_cfilter.upgrade() {
                ui.set_search_text(SharedString::new());
                render(
                    &ui,
                    &cache_cfilter,
                    &sort_cfilter,
                    &search_for_cfilter,
                    &expanded_cfilter,
                    &selection_cfilter,
                    &shared_cfilter,
                );
            }
        });

        let weak_dismiss = ui.as_weak();
        let gen_dismiss = feedback_gen.clone();
        ui.on_dismiss_feedback(move || {
            gen_dismiss.fetch_add(1, Ordering::SeqCst);
            if let Some(ui) = weak_dismiss.upgrade() {
                ui.set_feedback_text(SharedString::new());
                ui.set_feedback_kind(0);
            }
        });

        // C11: 行内「加入对比 / 移出对比」
        {
            let weak_cmp = ui.as_weak();
            let cache_cmp = cache_tick.clone();
            let shared_cmp = shared.clone();
            let gen_cmp = feedback_gen.clone();
            let sort_cmp = sort.clone();
            let search_cmp = search.clone();
            let expanded_cmp = expanded.clone();
            let selection_cmp = selection.clone();
            ui.on_compare_toggle(
                move |row_key: slint::SharedString,
                      pid: i32,
                      name: slint::SharedString,
                      is_group: bool,
                      _child_count: i32| {
                    let Some(ui) = weak_cmp.upgrade() else { return };
                    toggle_compare_item(
                        &ui,
                        row_key.as_str(),
                        pid.max(0) as u32,
                        name.as_str(),
                        is_group,
                        &cache_cmp,
                        &shared_cmp,
                        &gen_cmp,
                    );
                    render(
                        &ui,
                        &cache_cmp,
                        &sort_cmp,
                        &search_cmp,
                        &expanded_cmp,
                        &selection_cmp,
                        &shared_cmp,
                    );
                },
            );
        }

        {
            let weak_rm = ui.as_weak();
            let shared_rm = shared.clone();
            let cache_rm = cache_tick.clone();
            let sort_rm = sort.clone();
            let search_rm = search.clone();
            let expanded_rm = expanded.clone();
            let selection_rm = selection.clone();
            ui.on_compare_remove(move |key: slint::SharedString| {
                let Some(ui) = weak_rm.upgrade() else { return };
                shared_rm.compare.lock().unwrap().remove(key.as_str());
                sync_compare_ui(&ui, &shared_rm);
                render(
                    &ui,
                    &cache_rm,
                    &sort_rm,
                    &search_rm,
                    &expanded_rm,
                    &selection_rm,
                    &shared_rm,
                );
            });
        }

        {
            let weak_cl = ui.as_weak();
            let shared_cl = shared.clone();
            let cache_cl = cache_tick.clone();
            let sort_cl = sort.clone();
            let search_cl = search.clone();
            let expanded_cl = expanded.clone();
            let selection_cl = selection.clone();
            ui.on_compare_clear(move || {
                let Some(ui) = weak_cl.upgrade() else { return };
                shared_cl.compare.lock().unwrap().clear();
                shared_cl.compare_only.store(false, Ordering::Relaxed);
                sync_compare_ui(&ui, &shared_cl);
                render(
                    &ui,
                    &cache_cl,
                    &sort_cl,
                    &search_cl,
                    &expanded_cl,
                    &selection_cl,
                    &shared_cl,
                );
            });
        }

        {
            let weak_co = ui.as_weak();
            let shared_co = shared.clone();
            let cache_co = cache_tick.clone();
            let sort_co = sort.clone();
            let search_co = search.clone();
            let expanded_co = expanded.clone();
            let selection_co = selection.clone();
            ui.on_compare_only_toggled(move || {
                let Some(ui) = weak_co.upgrade() else { return };
                let next = !shared_co.compare_only.load(Ordering::Relaxed);
                shared_co.compare_only.store(next, Ordering::Relaxed);
                sync_compare_ui(&ui, &shared_co);
                render(
                    &ui,
                    &cache_co,
                    &sort_co,
                    &search_co,
                    &expanded_co,
                    &selection_co,
                    &shared_co,
                );
            });
        }

        // C20: 点击对比条里的组标签，在 A / B / C… 组间切换或拆新组
        {
            let weak_cg = ui.as_weak();
            let shared_cg = shared.clone();
            let cache_cg = cache_tick.clone();
            let sort_cg = sort.clone();
            let search_cg = search.clone();
            let expanded_cg = expanded.clone();
            let selection_cg = selection.clone();
            ui.on_compare_cycle_group(move |key| {
                let Some(ui) = weak_cg.upgrade() else { return };
                let changed = shared_cg
                    .compare
                    .lock()
                    .unwrap()
                    .cycle_member_group(key.as_str())
                    .is_some();
                if changed {
                    sync_compare_ui(&ui, &shared_cg);
                    render(
                        &ui,
                        &cache_cg,
                        &sort_cg,
                        &search_cg,
                        &expanded_cg,
                        &selection_cg,
                        &shared_cg,
                    );
                }
            });
        }

        // C12/C20: 打开紧凑置顶对比浮窗（主窗口可关闭，浮窗用轻量采样源继续独立运行；浮窗内挪组双向同步）
        {
            let weak_fl = ui.as_weak();
            let shared_fl = shared.clone();
            let hub_fl = hub.clone();
            let cache_fl = cache_tick.clone();
            let sort_fl = sort.clone();
            let search_fl = search.clone();
            let expanded_fl = expanded.clone();
            let selection_fl = selection.clone();
            ui.on_compare_float_requested(move || {
                let Some(ui) = weak_fl.upgrade() else { return };
                let compare_sel = shared_fl.compare.lock().unwrap().clone();
                if compare_sel.is_empty() {
                    return;
                }
                if compare_float_alive() {
                    COMPARE_FLOAT.with(|slot| {
                        if let Some(w) = slot.borrow().as_ref() {
                            w.set_selection(compare_sel);
                        }
                    });
                    sync_compare_ui(&ui, &shared_fl);
                    return;
                }
                let source = Arc::new(LightweightCompareSource::new(
                    hub_fl.db_path.as_deref(),
                    hub_fl.split.clone(),
                ));
                let weak_back = ui.as_weak();
                let back: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                    let weak = weak_back.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if reveal_process_list() {
                            return;
                        }
                        if let Some(ui) = weak.upgrade() {
                            if !ui.window().is_visible() {
                                let _ = ui.show();
                                crate::window::ensure_app_window_for(ui.window());
                                crate::window::fit_window_to_work(ui.window());
                            }
                            crate::window::bring_to_front_ex(ui.window(), false);
                        }
                    });
                });
                let weak_sync = ui.as_weak();
                let shared_sync = shared_fl.clone();
                let cache_sync = cache_fl.clone();
                let sort_sync = sort_fl.clone();
                let search_sync = search_fl.clone();
                let expanded_sync = expanded_fl.clone();
                let selection_sync = selection_fl.clone();
                let on_sel_changed: Arc<dyn Fn(CompareSelection) + Send + Sync> =
                    Arc::new(move |next_sel| {
                        persisted_session().lock().unwrap().compare = next_sel.clone();
                        *shared_sync.compare.lock().unwrap() = next_sel;
                        let weak = weak_sync.clone();
                        let shared_cb = shared_sync.clone();
                        let cache_cb = cache_sync.clone();
                        let sort_cb = sort_sync.clone();
                        let search_cb = search_sync.clone();
                        let expanded_cb = expanded_sync.clone();
                        let selection_cb = selection_sync.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = weak.upgrade() {
                                sync_compare_ui(&ui, &shared_cb);
                                render(
                                    &ui,
                                    &cache_cb,
                                    &sort_cb,
                                    &search_cb,
                                    &expanded_cb,
                                    &selection_cb,
                                    &shared_cb,
                                );
                            }
                        });
                    });
                let weak_close_fl = ui.as_weak();
                let shared_close_fl = shared_fl.clone();
                let on_closed: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                    let weak = weak_close_fl.clone();
                    let shared_cb = shared_close_fl.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        slint::Timer::single_shot(Duration::from_millis(10), move || {
                            COMPARE_FLOAT.with(|slot| *slot.borrow_mut() = None);
                            if let Some(ui) = weak.upgrade() {
                                sync_compare_ui(&ui, &shared_cb);
                            }
                            find_stutter_core::win32::trim_process_memory();
                        });
                    });
                });
                match crate::compare::CompareFloatWindow::show(
                    compare_sel,
                    source,
                    back,
                    on_sel_changed,
                    on_closed,
                ) {
                    Ok(win) => {
                        COMPARE_FLOAT.with(|slot| *slot.borrow_mut() = Some(win));
                        sync_compare_ui(&ui, &shared_fl);
                    }
                    Err(e) => log::warn!("打开对比浮窗失败: {e}"),
                }
            });
        }

        {
            let weak_fc = ui.as_weak();
            let shared_fc = shared.clone();
            ui.on_compare_float_closed(move || {
                let Some(ui) = weak_fc.upgrade() else { return };
                COMPARE_FLOAT.with(|slot| *slot.borrow_mut() = None);
                sync_compare_ui(&ui, &shared_fc);
                find_stutter_core::win32::trim_process_memory();
            });
        }

        // 详情弹窗里「定位启动来源」：把启动者带到列表最前并展开
        {
            let weak_lo = ui.as_weak();
            let cache_lo = cache_tick.clone();
            let sort_lo = sort.clone();
            let search_lo = search.clone();
            let expanded_lo = expanded.clone();
            let selection_lo = selection.clone();
            let shared_lo = shared.clone();
            ui.on_detail_locate_origin(move || {
                let Some(ui) = weak_lo.upgrade() else { return };
                let pid = ui.get_detail_origin_pid();
                if pid <= 0 {
                    return;
                }
                ui.set_detail_visible(false);
                let snapshot = cache_lo.lock().unwrap().clone();
                let Some(row) = snapshot.rows.iter().find(|r| r.pid == pid as u32) else {
                    return;
                };
                let name = row.name.clone();
                {
                    let mut nav = shared_lo.navigation.lock().unwrap();
                    nav.filter = Some(ProcessFilter::CurrentName(name.clone()));
                    nav.pending = None;
                    nav.notice.clear();
                    nav.scroll_to_target = true;
                }
                *search_lo.lock().unwrap() = name.clone();
                ui.set_search_text(name.into());
                render(
                    &ui,
                    &cache_lo,
                    &sort_lo,
                    &search_lo,
                    &expanded_lo,
                    &selection_lo,
                    &shared_lo,
                );
            });
        }

        let weak_refresh = ui.as_weak();
        let cache_refresh = cache_tick.clone();
        let sort_refresh = sort.clone();
        let search_refresh = search.clone();
        let expanded_refresh = expanded.clone();
        let selection_refresh = selection.clone();
        let shared_refresh = shared.clone();
        let sub_refresh = sub_handle.clone();
        ui.on_refresh_requested(move || {
            if let Some(ui) = weak_refresh.upgrade() {
                request_immediate_refresh(
                    &ui,
                    &cache_refresh,
                    &sort_refresh,
                    &search_refresh,
                    &expanded_refresh,
                    &selection_refresh,
                    &shared_refresh,
                    &sub_refresh,
                );
            }
        });

        let weak_end_sel = ui.as_weak();
        let sel_for_end = selection.clone();
        let cache_end_sel = cache_tick.clone();
        let shared_end_sel = shared.clone();
        let gen_end_sel = feedback_gen.clone();
        let sub_end_sel = sub_handle.clone();
        ui.on_end_selected_requested(move || {
            let Some(ui) = weak_end_sel.upgrade() else {
                return;
            };
            let sel = sel_for_end.lock().unwrap().clone();
            if sel.pid == 0 {
                return;
            }
            let (pids, tree) = if sel.is_group {
                (
                    collect_group_pids(sel.pid, &sel.row_key, &cache_end_sel, &shared_end_sel.split),
                    // C8: pids 已是该实例整组快照；不再让底层按树扩展，避免扩到被拆出的独立应用。
                    false,
                )
            } else {
                // C8: 子进程结束只在所属应用分组内展开，不会连带被拆出的独立应用
                (
                    collect_tree_pids_in_group(
                        sel.pid,
                        &sel.row_key,
                        &cache_end_sel,
                        &shared_end_sel.split,
                    ),
                    false,
                )
            };
            trigger_smart_kill(&ui, pids, tree, sel.name, gen_end_sel.clone(), sub_end_sel.clone());
        });

        let weak_det_sel = ui.as_weak();
        let sel_for_det = selection.clone();
        let cache_det_sel = cache_tick.clone();
        let detail_text_sel = detail_text.clone();
        let shared_det_sel = shared.clone();
        ui.on_detail_selected_requested(move || {
            let Some(ui) = weak_det_sel.upgrade() else {
                return;
            };
            let sel = sel_for_det.lock().unwrap().clone();
            if sel.pid == 0 {
                return;
            }
            open_process_detail(
                &ui,
                sel.pid,
                &cache_det_sel,
                &detail_text_sel,
                handle_leak_threshold,
                &shared_det_sel.split,
            );
        });

        let weak_loc_sel = ui.as_weak();
        let sel_for_loc = selection.clone();
        let gen_loc_sel = feedback_gen.clone();
        ui.on_open_location_selected_requested(move || {
            let Some(ui) = weak_loc_sel.upgrade() else {
                return;
            };
            let sel = sel_for_loc.lock().unwrap().clone();
            if sel.pid == 0 {
                return;
            }
            if let Err(e) = open_process_location(sel.pid) {
                show_transient_feedback(&ui, &gen_loc_sel, 3, format!("{}", e));
            }
        });

        let sel_for_hist = selection.clone();
        ui.on_history_selected_requested(move || {
            let sel = sel_for_hist.lock().unwrap().clone();
            if sel.pid == 0 {
                return;
            }
            let created = process_creation_ticks(sel.pid).unwrap_or(0) as i64;
            open_resource(ResourceLaunch {
                name: sel.name,
                pid: sel.pid,
                created_at: created,
                prefer_event: false,
            });
        });

        let weak_rowmenu = ui.as_weak();
        let cache_rowmenu = cache_tick.clone();
        let selection_rowmenu = selection.clone();
        let shared_rowmenu = shared.clone();
        let sort_rowmenu = sort.clone();
        let search_rowmenu = search.clone();
        let expanded_rowmenu = expanded.clone();
        let sub_rowmenu = sub_handle.clone();
        let detail_text_rowmenu = detail_text.clone();
        let gen_rowmenu = feedback_gen.clone();
        ui.on_row_context_menu(
            move |row_key: slint::SharedString,
                  pid: i32,
                  name: slint::SharedString,
                  is_group: bool,
                  child_count: i32| {
                use crate::window::{RowMenuCmd, RowMenuOutcome};
                let Some(ui) = weak_rowmenu.upgrade() else {
                    return;
                };
                let mut cur_rk = row_key.to_string();
                let mut cur_pid = pid;
                let mut cur_name = name.to_string();
                let mut cur_is_group = is_group;
                let mut cur_cc = child_count;
                loop {
                    set_selection(
                        &ui,
                        &selection_rowmenu,
                        cur_rk.clone(),
                        cur_pid,
                        cur_name.clone(),
                        cur_is_group,
                        cur_cc,
                    );
                    let kill_tree_enabled = cur_is_group || {
                        let rows = cache_rowmenu.lock().unwrap();
                        !collect_process_tree(cur_pid as u32, &rows.rows).is_empty()
                    };
                    let (compare_enabled, in_compare, launcher_state, relation) =
                        row_menu_context(
                            &cur_rk,
                            cur_pid.max(0) as u32,
                            cur_is_group,
                            &cache_rowmenu,
                            &shared_rowmenu,
                        );
                    let restart_enabled = cur_pid > 0
                        && !(cur_rk.starts_with("w:") || cur_rk.starts_with("s:"));
                    match crate::window::show_row_menu_once(
                        ui.window(),
                        &crate::window::RowMenuOptions {
                            pid: cur_pid,
                            name: &cur_name,
                            kill_tree_enabled,
                            restart_enabled,
                            compare_enabled,
                            in_compare,
                            launcher_state,
                            relation,
                        },
                    ) {
                        RowMenuOutcome::Command(RowMenuCmd::Kill) => {
                            let (pids, tree) = if cur_is_group {
                                (
                                    collect_group_pids(
                                        cur_pid as u32,
                                        &cur_rk,
                                        &cache_rowmenu,
                                        &shared_rowmenu.split,
                                    ),
                                    false,
                                )
                            } else {
                                (
                                    collect_tree_pids_in_group(
                                        cur_pid as u32,
                                        &cur_rk,
                                        &cache_rowmenu,
                                        &shared_rowmenu.split,
                                    ),
                                    false,
                                )
                            };
                            trigger_smart_kill(
                                &ui,
                                pids,
                                tree,
                                cur_name.clone(),
                                gen_rowmenu.clone(),
                                sub_rowmenu.clone(),
                            );
                            break;
                        }
                        RowMenuOutcome::Command(RowMenuCmd::KillTree) => {
                            let pids = if cur_is_group {
                                collect_group_pids(
                                    cur_pid as u32,
                                    &cur_rk,
                                    &cache_rowmenu,
                                    &shared_rowmenu.split,
                                )
                            } else {
                                collect_tree_pids_in_group(
                                    cur_pid as u32,
                                    &cur_rk,
                                    &cache_rowmenu,
                                    &shared_rowmenu.split,
                                )
                            };
                            trigger_smart_kill(
                                &ui,
                                pids,
                                false,
                                cur_name.clone(),
                                gen_rowmenu.clone(),
                                sub_rowmenu.clone(),
                            );
                            break;
                        }
                        RowMenuOutcome::Command(RowMenuCmd::Restart) => {
                            let pids = if cur_is_group {
                                collect_group_pids(
                                    cur_pid as u32,
                                    &cur_rk,
                                    &cache_rowmenu,
                                    &shared_rowmenu.split,
                                )
                            } else {
                                collect_tree_pids_in_group(
                                    cur_pid as u32,
                                    &cur_rk,
                                    &cache_rowmenu,
                                    &shared_rowmenu.split,
                                )
                            };
                            trigger_smart_restart(
                                &ui,
                                pids,
                                cur_name.clone(),
                                gen_rowmenu.clone(),
                                sub_rowmenu.clone(),
                            );
                            break;
                        }
                        RowMenuOutcome::Command(RowMenuCmd::OpenLocation) => {
                            if let Err(e) = open_process_location(cur_pid as u32) {
                                show_transient_feedback(&ui, &gen_rowmenu, 3, format!("{}", e));
                            }
                            break;
                        }
                        RowMenuOutcome::Command(RowMenuCmd::Detail) => {
                            open_process_detail(
                                &ui,
                                cur_pid as u32,
                                &cache_rowmenu,
                                &detail_text_rowmenu,
                                handle_leak_threshold,
                                &shared_rowmenu.split,
                            );
                            break;
                        }
                        RowMenuOutcome::Command(RowMenuCmd::CopyPid) => {
                            set_clipboard_text(&cur_pid.to_string());
                            show_transient_feedback(
                                &ui,
                                &gen_rowmenu,
                                2,
                                format!("已复制 PID {}", cur_pid),
                            );
                            break;
                        }
                        RowMenuOutcome::Command(RowMenuCmd::CopyName) => {
                            set_clipboard_text(&cur_name);
                            show_transient_feedback(
                                &ui,
                                &gen_rowmenu,
                                2,
                                format!("已复制名称 {}", cur_name),
                            );
                            break;
                        }
                        RowMenuOutcome::Command(RowMenuCmd::ToggleCompare) => {
                            toggle_compare_item(
                                &ui,
                                &cur_rk,
                                cur_pid.max(0) as u32,
                                &cur_name,
                                cur_is_group,
                                &cache_rowmenu,
                                &shared_rowmenu,
                                &gen_rowmenu,
                            );
                            break;
                        }
                        RowMenuOutcome::Command(RowMenuCmd::ToggleLauncher) => {
                            let exe = {
                                let rows = cache_rowmenu.lock().unwrap();
                                rows.rows
                                    .iter()
                                    .find(|r| r.pid == cur_pid.max(0) as u32)
                                    .map(|r| r.name.to_ascii_lowercase())
                            };
                            if let Some(exe) = exe {
                                let now_on = {
                                    let mut settings = shared_rowmenu.split.lock().unwrap();
                                    let next = !settings.is_launcher(&exe);
                                    settings.set_launcher(&exe, next);
                                    if !settings.save() {
                                        log::warn!("保存分组手动规则失败");
                                    }
                                    next
                                };
                                show_transient_feedback(
                                    &ui,
                                    &gen_rowmenu,
                                    2,
                                    if now_on {
                                        format!("已把 {exe} 设为启动器：它启动的应用不再归并")
                                    } else {
                                        format!("已取消 {exe} 的启动器标记")
                                    },
                                );
                                render(
                                    &ui,
                                    &cache_rowmenu,
                                    &sort_rowmenu,
                                    &search_rowmenu,
                                    &expanded_rowmenu,
                                    &selection_rowmenu,
                                    &shared_rowmenu,
                                );
                            }
                            break;
                        }
                        RowMenuOutcome::Command(
                            cmd @ (RowMenuCmd::RelationKeepMerged
                            | RowMenuCmd::RelationIndependent
                            | RowMenuCmd::RelationAuto),
                        ) => {
                            let pair = {
                                let rows = cache_rowmenu.lock().unwrap();
                                rows.rows
                                    .iter()
                                    .find(|r| r.pid == cur_pid.max(0) as u32)
                                    .and_then(|r| {
                                        let parent =
                                            rows.rows.iter().find(|p| p.pid == r.parent_pid)?;
                                        Some((
                                            parent.name.to_ascii_lowercase(),
                                            r.name.to_ascii_lowercase(),
                                        ))
                                    })
                            };
                            if let Some((parent, child)) = pair {
                                let mode = match cmd {
                                    RowMenuCmd::RelationKeepMerged => {
                                        Some(crate::app_split::RelationMode::KeepMerged)
                                    }
                                    RowMenuCmd::RelationIndependent => {
                                        Some(crate::app_split::RelationMode::Independent)
                                    }
                                    _ => None,
                                };
                                let saved = {
                                    let mut settings = shared_rowmenu.split.lock().unwrap();
                                    settings.set_relation(&parent, &child, mode);
                                    settings.save()
                                };
                                if !saved {
                                    log::warn!("保存分组手动规则失败");
                                }
                                show_transient_feedback(
                                    &ui,
                                    &gen_rowmenu,
                                    2,
                                    match mode {
                                        Some(crate::app_split::RelationMode::KeepMerged) => {
                                            format!("{child} 保持归并到 {parent}")
                                        }
                                        Some(crate::app_split::RelationMode::Independent) => {
                                            format!("{child} 独立显示")
                                        }
                                        None => format!("{child} 恢复自动判定"),
                                    },
                                );
                                render(
                                    &ui,
                                    &cache_rowmenu,
                                    &sort_rowmenu,
                                    &search_rowmenu,
                                    &expanded_rowmenu,
                                    &selection_rowmenu,
                                    &shared_rowmenu,
                                );
                            }
                            break;
                        }
                        RowMenuOutcome::Switch => {
                            crate::window::wait_rbutton_release();
                            let mut pt = windows::Win32::Foundation::POINT::default();
                            let _ = unsafe {
                                windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut pt)
                            };
                            match hit_test_row(&ui, pt.x, pt.y) {
                                Some((rk, p, n, ig, cc)) => {
                                    cur_rk = rk;
                                    cur_pid = p;
                                    cur_name = n;
                                    cur_is_group = ig;
                                    cur_cc = cc;
                                    continue;
                                }
                                None => break,
                            }
                        }
                        RowMenuOutcome::Cancelled => break,
                    }
                }
            },
        );

        let weak_alert = ui.as_weak();
        let (alert_cache, alert_sort) = (cache.clone(), sort.clone());
        let (alert_search, alert_expanded) = (search.clone(), expanded.clone());
        let (alert_selection, alert_shared, alert_sub) =
            (selection.clone(), shared.clone(), sub_handle.clone());
        ui.on_handle_alert_clicked(move || {
            let Some(ui) = weak_alert.upgrade() else { return };
            {
                let mut nav = alert_shared.navigation.lock().unwrap();
                let Some(target) = nav.displayed_alert.clone() else { return };
                nav.notice.clear();
                match process_creation_ticks(target.pid) {
                    Some(ticks) if Some(ticks) == target.created_at => {
                        nav.pending = Some((target, None));
                    }
                    Some(_) => nav.notice = "目标进程已退出或变化".into(),
                    None => {
                        nav.pending = Some((target, Some(Instant::now())));
                        alert_sub.request_sample_now();
                        nav.notice = "正在核对目标进程…".into();
                    }
                }
            }
            render(
                &ui,
                &alert_cache,
                &alert_sort,
                &alert_search,
                &alert_expanded,
                &alert_selection,
                &alert_shared,
            );
        });

        let shared_for_hist = shared.clone();
        ui.on_handle_alert_history(move || {
            let target = shared_for_hist.navigation.lock().unwrap().displayed_alert.clone();
            let Some(target) = target else { return };
            open_resource(ResourceLaunch {
                name: target.name,
                pid: target.pid,
                created_at: target.created_at.unwrap_or(0) as i64,
                prefer_event: true,
            });
        });

        let expanded_for_cb = expanded.clone();
        let weak_expand_ui = ui.as_weak();
        let cache_expand = cache_tick.clone();
        let sort_expand = sort.clone();
        let search_expand = search.clone();
        let selection_expand = selection.clone();
        let shared_expand = shared.clone();
        ui.on_group_toggle(move |key: slint::SharedString| {
            {
                let mut set = expanded_for_cb.lock().unwrap();
                let k = key.to_ascii_lowercase();
                if !set.insert(k.clone()) {
                    set.remove(&k);
                }
            }
            if let Some(ui) = weak_expand_ui.upgrade() {
                render(
                    &ui,
                    &cache_expand,
                    &sort_expand,
                    &search_expand,
                    &expanded_for_cb,
                    &selection_expand,
                    &shared_expand,
                );
            }
        });

        let last_click: Arc<Mutex<(String, Instant)>> =
            Arc::new(Mutex::new((String::new(), Instant::now() - Duration::from_secs(1))));
        let last_click_for_cb = last_click.clone();
        let cache_click = cache_tick.clone();
        let sort_click = sort.clone();
        let search_click = search.clone();
        let expanded_click = expanded.clone();
        let selection_click = selection.clone();
        let shared_click = shared.clone();
        let detail_text_click = detail_text.clone();
        let weak_click_ui = ui.as_weak();
        ui.on_row_clicked(
            move |row_key: slint::SharedString,
                  pid: i32,
                  name: slint::SharedString,
                  is_group: bool,
                  child_count: i32| {
                let rk = row_key.to_string();
                let Some(ui) = weak_click_ui.upgrade() else {
                    return;
                };
                set_selection(
                    &ui,
                    &selection_click,
                    rk.clone(),
                    pid,
                    name.to_string(),
                    is_group,
                    child_count,
                );
                let now = Instant::now();
                let is_double = {
                    let mut lc = last_click_for_cb.lock().unwrap();
                    let dbl = lc.0 == rk && now.duration_since(lc.1) < Duration::from_millis(350);
                    lc.0 = rk.clone();
                    lc.1 = now;
                    dbl
                };
                if !is_double {
                    return;
                }
                if let Some(hwnd_str) = rk.strip_prefix("w:") {
                    if let Ok(hwnd) = hwnd_str.parse::<usize>() {
                        crate::window::activate_hwnd(hwnd);
                    }
                    return;
                }
                if is_group {
                    if let Some(gkey) = rk.strip_prefix("g:") {
                        let mut set = expanded_click.lock().unwrap();
                        let k = gkey.to_ascii_lowercase();
                        if !set.insert(k.clone()) {
                            set.remove(&k);
                        }
                    }
                    render(
                        &ui,
                        &cache_click,
                        &sort_click,
                        &search_click,
                        &expanded_click,
                        &selection_click,
                        &shared_click,
                    );
                } else if pid > 0 {
                    open_process_detail(
                        &ui,
                        pid as u32,
                        &cache_click,
                        &detail_text_click,
                        handle_leak_threshold,
                        &shared_click.split,
                    );
                }
            },
        );

        let weak_detail_ui = ui.as_weak();
        ui.on_detail_close(move || {
            if let Some(ui) = weak_detail_ui.upgrade() {
                ui.set_detail_visible(false);
            }
        });

        let weak_detail_copy = ui.as_weak();
        let detail_text_copy = detail_text.clone();
        let gen_detail_copy = feedback_gen.clone();
        ui.on_detail_copy(move || {
            let text = detail_text_copy.lock().unwrap().clone();
            if text.is_empty() {
                return;
            }
            set_clipboard_text(&text);
            if let Some(ui) = weak_detail_copy.upgrade() {
                show_transient_feedback(&ui, &gen_detail_copy, 2, "已复制进程详情到剪贴板".into());
            }
        });

        let weak_detail_kill = ui.as_weak();
        let gen_detail_kill = feedback_gen.clone();
        let sub_detail_kill = sub_handle.clone();
        let cache_detail_kill = cache_tick.clone();
        ui.on_detail_kill(move || {
            let Some(ui) = weak_detail_kill.upgrade() else {
                return;
            };
            let pid = ui.get_detail_pid();
            if pid <= 0 {
                return;
            }
            let title = ui.get_detail_title().to_string();
            ui.set_detail_visible(false);
            let target = cache_detail_kill
                .lock()
                .unwrap()
                .rows
                .iter()
                .find(|r| r.pid == pid as u32)
                .map(|r| find_stutter_core::process_control::KillTarget {
                    pid: r.pid,
                    created_at: r.created_at.unwrap_or(0),
                });
            let Some(target) = target else {
                show_transient_feedback(&ui, &gen_detail_kill, 1, "进程已退出或已变化".into());
                return;
            };
            trigger_smart_kill(
                &ui,
                vec![target],
                false,
                title,
                gen_detail_kill.clone(),
                sub_detail_kill.clone(),
            );
        });

        let weak_detail_loc = ui.as_weak();
        let gen_detail_loc = feedback_gen.clone();
        ui.on_detail_open_location(move || {
            let Some(ui) = weak_detail_loc.upgrade() else {
                return;
            };
            let pid = ui.get_detail_pid();
            if pid <= 0 {
                return;
            }
            if let Err(e) = open_process_location(pid as u32) {
                show_transient_feedback(&ui, &gen_detail_loc, 3, format!("{}", e));
            }
        });

        // C7: 系统资源诊断弹窗回调（实时内核归因、复制报告、定位进程、弹窗内一键重启服务）
        #[expect(clippy::type_complexity)]
        let run_kernel_diag: Arc<dyn Fn(&crate::ProcessList, bool) + Send + Sync> = {
            let cache_diag = cache_tick.clone();
            let shared_diag = shared.clone();
            let plain_diag = diag_plain_text.clone();
            Arc::new(move |ui: &crate::ProcessList, clear_feedback: bool| {
                ui.set_diag_visible(true);
                ui.set_diag_busy(true);
                if clear_feedback {
                    ui.set_diag_feedback_text(SharedString::new());
                    ui.set_diag_feedback_kind(0);
                }
                let snapshot = cache_diag.lock().unwrap().clone();
                let sys_status = assess_system_handles(&snapshot, &shared_diag);
                let threshold = shared_diag.handle_threshold;
                let weak = ui.as_weak();
                let plain_slot = plain_diag.clone();
                let _ = std::thread::Builder::new()
                    .name("kernel-diag".into())
                    .spawn(move || {
                        let report = crate::kernel_diag::collect_live_diagnosis(
                            snapshot.summary,
                            &snapshot.rows,
                            sys_status.as_ref(),
                            threshold,
                        );
                        *plain_slot.lock().unwrap() = report.plain_text.clone();
                        let rows_ui: Vec<crate::DiagFindingRow> = report
                            .findings
                            .into_iter()
                            .map(|f| crate::DiagFindingRow {
                                title: f.title.into(),
                                metric: f.metric.into(),
                                category_code: f.category.code(),
                                category_badge: f.category.badge().into(),
                                action_text: f.action_text.into(),
                                locate_filter: f.locate_filter.unwrap_or_default().into(),
                                restart_services: f.restart_services.join(",").into(),
                                restart_label: f.restart_label.into(),
                                reload_driver: f.reload_driver,
                            })
                            .collect();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = weak.upgrade() {
                                ui.set_diag_busy(false);
                                ui.set_diag_summary(report.summary_line.into());
                                ui.set_diag_verdict_level(report.verdict.level);
                                ui.set_diag_verdict_headline(report.verdict.headline.into());
                                ui.set_diag_verdict_detail(report.verdict.detail.into());
                                ui.set_diag_findings(slint::ModelRc::new(slint::VecModel::from(
                                    rows_ui,
                                )));
                                ui.set_diag_handle_breakdown(report.handle_breakdown.into());
                                ui.set_diag_hidden_findings(report.hidden_findings as i32);
                            }
                        });
                    });
            })
        };

        {
            let weak_diag = ui.as_weak();
            let runner = run_kernel_diag.clone();
            ui.on_kernel_diag_requested(move || {
                if let Some(ui) = weak_diag.upgrade() {
                    runner(&ui, true);
                }
            });
        }
        {
            let weak_diag = ui.as_weak();
            let runner = run_kernel_diag.clone();
            let sub_diag = sub_handle.clone();
            ui.on_diag_refresh(move || {
                sub_diag.request_sample_now();
                if let Some(ui) = weak_diag.upgrade() {
                    runner(&ui, false);
                }
            });
        }
        {
            let weak_diag = ui.as_weak();
            ui.on_diag_close(move || {
                if let Some(ui) = weak_diag.upgrade() {
                    ui.set_diag_visible(false);
                }
            });
        }
        {
            let weak_diag = ui.as_weak();
            let plain_copy = diag_plain_text.clone();
            ui.on_diag_copy(move || {
                let text = plain_copy.lock().unwrap().clone();
                if text.is_empty() {
                    return;
                }
                set_clipboard_text(&text);
                if let Some(ui) = weak_diag.upgrade() {
                    ui.set_diag_feedback_kind(2);
                    ui.set_diag_feedback_text("已复制系统诊断报告到剪贴板".into());
                }
            });
        }
        {
            let weak_diag = ui.as_weak();
            let cache_loc = cache_tick.clone();
            let sort_loc = sort.clone();
            let search_loc = search.clone();
            let expanded_loc = expanded.clone();
            let selection_loc = selection.clone();
            let shared_loc = shared.clone();
            ui.on_diag_locate(move |filter: slint::SharedString| {
                let Some(ui) = weak_diag.upgrade() else {
                    return;
                };
                ui.set_diag_visible(false);
                let raw = filter.trim().to_string();
                let keyword = raw
                    .strip_suffix(".exe")
                    .or_else(|| raw.strip_suffix(".EXE"))
                    .unwrap_or(&raw)
                    .to_string();
                {
                    let mut nav = shared_loc.navigation.lock().unwrap();
                    nav.filter = None;
                    nav.pending = None;
                    nav.notice.clear();
                }
                *search_loc.lock().unwrap() = keyword.clone();
                ui.set_search_text(keyword.into());
                render(
                    &ui,
                    &cache_loc,
                    &sort_loc,
                    &search_loc,
                    &expanded_loc,
                    &selection_loc,
                    &shared_loc,
                );
            });
        }
        {
            let weak_diag = ui.as_weak();
            let runner = run_kernel_diag.clone();
            let sub_diag = sub_handle.clone();
            // C7: 弹窗内一键重载显卡驱动，与手动按 Win+Ctrl+Shift+B 等价，用于回收图形缓存占用的内核池
            ui.on_diag_reload_driver({
                let weak_done = weak_diag.clone();
                let runner_done = runner.clone();
                let sub_done = sub_diag.clone();
                move || {
                    let Some(ui) = weak_done.upgrade() else {
                        return;
                    };
                    if ui.get_diag_action_busy() {
                        return;
                    }
                    ui.set_diag_action_busy(true);
                    ui.set_diag_feedback_kind(1);
                    ui.set_diag_feedback_text("正在重载显卡驱动（屏幕会短暂黑屏闪一下）…".into());
                    let weak_after = weak_done.clone();
                    let runner_after = runner_done.clone();
                    let sub_after = sub_done.clone();
                    let _ = std::thread::Builder::new()
                        .name("diag-reload-driver".into())
                        .spawn(move || {
                            let resp = find_stutter_core::win32::reload_graphics_driver();
                            let ok = resp.is_ok();
                            let msg = match resp {
                                Ok(()) => "已发出显卡驱动重载请求（屏幕会短暂闪一下），内核池占用稍后自动回落。".to_string(),
                                Err(e) => e,
                            };
                            if ok {
                                std::thread::sleep(Duration::from_millis(1200));
                                sub_after.request_sample_now();
                            }
                            let _ = slint::invoke_from_event_loop(move || {
                                if let Some(ui) = weak_after.upgrade() {
                                    ui.set_diag_action_busy(false);
                                    ui.set_diag_feedback_kind(if ok { 2 } else { 3 });
                                    ui.set_diag_feedback_text(msg.into());
                                    if ok && ui.get_diag_visible() {
                                        runner_after(&ui, false);
                                    }
                                }
                            });
                        });
                }
            });
            ui.on_diag_restart_service(move |services_csv: slint::SharedString, title: slint::SharedString| {
                let Some(ui) = weak_diag.upgrade() else {
                    return;
                };
                let services: Vec<String> = services_csv
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                if services.is_empty() {
                    return;
                }
                ui.set_diag_action_busy(true);
                ui.set_diag_feedback_kind(1);
                ui.set_diag_feedback_text(format!("正在重启服务：{}（{}）…", services.join("、"), title).into());
                let weak_done = weak_diag.clone();
                let runner_done = runner.clone();
                let sub_done = sub_diag.clone();
                let _ = std::thread::Builder::new()
                    .name("diag-restart-service".into())
                    .spawn(move || {
                        let resp = find_stutter_core::process_control::restart_services_smart(&services);
                        let ok = resp.is_ok();
                        let msg = resp.message.clone();
                        if ok {
                            sub_done.request_sample_now();
                            std::thread::sleep(Duration::from_millis(650));
                        }
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(ui) = weak_done.upgrade() {
                                ui.set_diag_action_busy(false);
                                ui.set_diag_feedback_kind(if ok { 2 } else { 3 });
                                ui.set_diag_feedback_text(msg.into());
                                if ok && ui.get_diag_visible() {
                                    runner_done(&ui, false);
                                }
                            }
                        });
                    });
            });
        }

        let resize_session =
            std::rc::Rc::new(std::cell::RefCell::new(ResizeSession::default()));

        let session_for_start = resize_session.clone();
        let weak_start = ui.as_weak();
        ui.on_resize_started(move || {
            if let Some(ui) = weak_start.upgrade() {
                let window = ui.window();
                crate::window::reconcile_geometry(window);
                let (x, y, w, h) = window_logical_rect(window);
                let cursor = cursor_screen_px();
                session_for_start
                    .borrow_mut()
                    .start(x, y, w, h, cursor, window.scale_factor());
            }
        });

        let session_for_move = resize_session.clone();
        let weak_resize = ui.as_weak();
        ui.on_resize_requested(move |edge: crate::ResizeEdge| {
            if let Some(ui) = weak_resize.upgrade() {
                let window = ui.window();
                let mut session = session_for_move.borrow_mut();
                let (dx, dy) = session.displacement(cursor_screen_px());
                let fallback = if session.has_base() {
                    None
                } else {
                    Some(window_logical_rect(window))
                };
                let (new_x, new_y, new_w, new_h) = session.apply(edge, dx, dy, fallback);
                let (px, py, pw, ph) =
                    logical_to_physical_rect(new_x, new_y, new_w, new_h, session.scale());
                if session.need_apply(px, py, pw, ph) {
                    crate::window::set_window_rect(window, px, py, pw, ph);
                    session.mark_applied(px, py, pw, ph);
                    let weak_check = ui.as_weak();
                    slint::Timer::single_shot(Duration::from_millis(50), move || {
                        if let Some(ui) = weak_check.upgrade() {
                            crate::window::reconcile_geometry(ui.window());
                        }
                    });
                }
            }
        });

        subscription.prepare_if_idle();
        sync_compare_ui(&ui, &shared);
        render(&ui, &cache, &sort, &search, &expanded, &selection, &shared);
        ui.show()?;
        if let Some(rect) = initial_rect {
            crate::window::set_window_rect(ui.window(), rect.0, rect.1, rect.2, rect.3);
        }
        subscription.set_active(true)?;

        crate::window::fit_window_to_work(ui.window());
        crate::window::install_native_resize(ui.window());

        ui.set_refresh_interval_index(interval_ms_to_index(initial_refresh_ms));
        ui.set_refresh_hint_text(SharedString::from(header_text(initial_refresh_ms)));

        crate::window::ensure_app_window_for(ui.window());
        crate::window::bring_to_front_ex(ui.window(), false);

        let weak_style = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(500), move || {
            if let Some(ui) = weak_style.upgrade() {
                crate::window::ensure_app_window_for(ui.window());
                crate::window::fit_window_to_work(ui.window());
                crate::window::install_native_resize(ui.window());
            }
        });

        let weak_tick = ui.as_weak();
        let sort_tick = sort.clone();
        let search_tick = search.clone();
        let expanded_tick = expanded.clone();
        let selection_tick = selection.clone();
        let shared_tick = shared.clone();
        let tick_timer = slint::Timer::default();
        tick_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(CPU_REFRESH_MS),
            move || {
                if let Some(ui) = weak_tick.upgrade() {
                    // 最小化到任务栏时窗口看不见，不必每秒重排重绘；恢复后下一拍自动接上
                    let shown = ui.window().is_visible() && !crate::window::is_minimized(ui.window());
                    if shown && !crate::window::size_move_active() {
                        crate::window::reconcile_geometry(ui.window());
                        render_pending_snapshot(
                            &ui,
                            &cache_tick,
                            &sort_tick,
                            &search_tick,
                            &expanded_tick,
                            &selection_tick,
                            &shared_tick,
                        );
                    }
                }
            },
        );

        let sub_interval = sub_handle.clone();
        let weak_interval_ui = ui.as_weak();
        let ref_ms_cb = refresh_ms_atomic.clone();
        let persist_interval = persist_now.clone();
        ui.on_refresh_interval_changed(move |value: slint::SharedString| {
            let ms = interval_text_to_ms(value.as_str());
            ref_ms_cb.store(ms, Ordering::Relaxed);
            sub_interval.set_refresh_ms(ms);
            if let Some(ui) = weak_interval_ui.upgrade() {
                ui.set_refresh_hint_text(SharedString::from(header_text(ms)));
                persist_interval(ui.window());
            }
        });

        Ok(Self {
            ui,
            cache,
            sort,
            search,
            expanded,
            selection,
            shared,
            detail_text,
            pinned,
            show_dev_columns,
            refresh_ms: refresh_ms_atomic,
            saved_rect,
            subscription,
            _timer: tick_timer,
            id,
            on_closed,
        })
    }

    // C5: 复用现有窗口并直接带到最前，可选按指定指标切换排序
    pub fn focus_with_sort(&self, sort_col: Option<&str>, avoid_overlay: Option<&slint::Window>) {
        if let Some(col) = sort_col {
            {
                let mut g = self.sort.lock().unwrap();
                g.0 = col.to_string();
                g.1 = false;
            }
            {
                let mut nav = self.shared.navigation.lock().unwrap();
                nav.filter = None;
                nav.pending = None;
                nav.notice.clear();
                nav.scroll_to_target = false;
            }
        }
        self.refresh_with_anchor(avoid_overlay);
    }

    pub fn navigate_current_process(&self, name: &str, avoid_overlay: Option<&slint::Window>) {
        let name = name.trim();
        if name.is_empty() {
            return;
        }
        {
            let mut nav = self.shared.navigation.lock().unwrap();
            nav.filter = Some(ProcessFilter::CurrentName(name.into()));
            nav.pending = None;
            nav.notice.clear();
            nav.scroll_to_target = true;
        }
        *self.search.lock().unwrap() = name.into();
        self.ui.set_search_text(name.into());
        self.ui.set_detail_visible(false);
        self.refresh_with_anchor(avoid_overlay);
    }

    pub fn refresh(&self) {
        self.refresh_with_anchor(None);
    }

    pub fn refresh_with_anchor(&self, avoid_overlay: Option<&slint::Window>) {
        let keep_topmost = self.pinned.load(Ordering::Relaxed);
        let sub = self.subscription.handle();
        // 采样已停或 Slint 认为窗口隐藏，都说明窗口需要重新走一次正规 show()：
        // 窗口隐藏后被 Win32 强显示过时，Slint 侧仍停在不可见状态，不会重绘，
        // 于是窗口在但一片空白，之后任何唤起都只会把它再拉到前面，永远空白。
        let need_reveal = !self.ui.window().is_visible() || !sub.is_active();
        if need_reveal {
            reveal_process_list_window(&self.ui, &sub, &self.saved_rect, &self.pinned, avoid_overlay);
        } else if !self.ui.get_is_maximized()
            && let Some(ov) = avoid_overlay
                && let Some(moved) =
                    crate::window::ensure_window_avoids_overlay(self.ui.window(), ov)
                {
                    *self.saved_rect.lock().unwrap() = Some(moved);
                }

        crate::window::bring_to_front_ex(self.ui.window(), keep_topmost);
        self.shared.render_pending.store(false, Ordering::Release);
        render(
            &self.ui,
            &self.cache,
            &self.sort,
            &self.search,
            &self.expanded,
            &self.selection,
            &self.shared,
        );

        if let Err(e) = self.subscription.activate_and_sample_now() {
            log::warn!("恢复进程共享采样线程失败: {e}");
        }
    }

    pub fn window(&self) -> &slint::Window {
        self.ui.window()
    }

    pub fn id(&self) -> usize {
        self.id
    }

    pub fn set_on_closed(&self, f: impl Fn() + 'static) {
        *self.on_closed.borrow_mut() = Some(Box::new(f));
    }

    #[allow(dead_code)]
    pub fn show_dev_columns(&self) -> bool {
        self.show_dev_columns.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub fn refresh_ms(&self) -> u64 {
        self.refresh_ms.load(Ordering::Relaxed)
    }
}

impl Drop for ProcessListWindow {
    fn drop(&mut self) {}
}


/// 把「进程详情」主窗口从关闭状态重新带回屏幕。
/// 关键点：只能走 Slint 的 hide()/show()。窗口隐藏期间一旦被 Win32 直接显示，
/// Slint 侧仍认为窗口不可见，既不重绘也不恢复采样，留下一个标题存在、内容全白的僵尸窗口，
/// 之后所有唤起都只是把它再拉到前面，所以必须先正规隐藏再正规显示。
fn reveal_process_list_window(
    ui: &crate::ProcessList,
    sub: &SamplerSubscriptionHandle,
    saved_rect: &Mutex<Option<(i32, i32, i32, i32)>>,
    pinned: &Arc<AtomicBool>,
    avoid_overlay: Option<&slint::Window>,
) {
    let is_maximized = ui.get_is_maximized();
    if ui.window().is_visible() {
        let _ = ui.hide();
    }
    sub.prepare_if_idle();
    // 先取出快照再释放锁：块内还要写回 saved_rect，持锁进入会自死锁
    let saved_rect_now = *saved_rect.lock().unwrap();
    if let Some((x, y, w, h)) = saved_rect_now {
        // C15: 从隐藏状态重新唤起时先计算避开当前悬浮窗的落点
        let target = if is_maximized {
            crate::window::clamp_rect_to_nearest_monitor(x, y, w, h)
        } else {
            crate::window::plan_secondary_rect(
                WINDOW_LOGICAL_W,
                WINDOW_LOGICAL_H,
                avoid_overlay,
                Some((x, y, w, h)),
            )
            .unwrap_or_else(|| crate::window::clamp_rect_to_nearest_monitor(x, y, w, h))
        };
        crate::window::set_window_rect(ui.window(), target.0, target.1, target.2, target.3);
        *saved_rect.lock().unwrap() = Some(target);
    } else {
        crate::window::clamp_position_before_show(ui.window());
    }
    let _ = ui.show();
    crate::window::ensure_app_window_for(ui.window());
    if !is_maximized
        && let Some(ov) = avoid_overlay
            && let Some(moved) = crate::window::ensure_window_avoids_overlay(ui.window(), ov) {
                *saved_rect.lock().unwrap() = Some(moved);
            }
    let weak_refresh = ui.as_weak();
    let pin_flag = pinned.clone();
    slint::Timer::single_shot(Duration::from_millis(50), move || {
        if let Some(ui) = weak_refresh.upgrade() {
            crate::window::reconcile_geometry(ui.window());
            crate::window::fit_window_to_work(ui.window());
            crate::window::bring_to_front_ex(ui.window(), pin_flag.load(Ordering::Relaxed));
        }
    });
    sub.activate_and_sample_now();
}


const RESIZE_MIN_W: f32 = 560.0;
const RESIZE_MAX_W: f32 = 3840.0;
const RESIZE_MIN_H: f32 = 340.0;
const RESIZE_MAX_H: f32 = 2160.0;


const WINDOW_LOGICAL_W: f32 = 880.0;
const WINDOW_LOGICAL_H: f32 = 580.0;


fn window_logical_rect(window: &slint::Window) -> (f32, f32, f32, f32) {
    let scale = window.scale_factor();
    let pos = window.position();
    let size = window.size();
    (
        pos.x as f32 / scale,
        pos.y as f32 / scale,
        size.width as f32 / scale,
        size.height as f32 / scale,
    )
}


#[cfg(windows)]
fn cursor_screen_px() -> Option<(f32, f32)> {
    use windows::Win32::Foundation::POINT;
    use windows::Win32::UI::WindowsAndMessaging::GetCursorPos;
    let mut pt = POINT::default();


    unsafe { GetCursorPos(&mut pt) }.ok().map(|_| (pt.x as f32, pt.y as f32))
}

#[cfg(not(windows))]
fn cursor_screen_px() -> Option<(f32, f32)> {
    None
}


#[derive(Debug, Default)]
pub(crate) struct ResizeSession {

    base: Option<(f32, f32, f32, f32)>,

    press_cursor: Option<(f32, f32)>,

    scale: f32,


    last_applied: Option<(i32, i32, i32, i32)>,
}

impl ResizeSession {


    fn start(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        cursor_px: Option<(f32, f32)>,
        scale: f32,
    ) {
        self.base = Some((x, y, w, h));
        self.press_cursor = cursor_px;
        self.scale = scale;
        self.last_applied = None;
    }


    fn scale(&self) -> f32 {
        if self.base.is_some() {
            self.scale
        } else {
            1.0
        }
    }


    fn has_base(&self) -> bool {
        self.base.is_some()
    }


    fn displacement(&self, now_px: Option<(f32, f32)>) -> (f32, f32) {
        match (self.press_cursor, now_px) {
            (Some((cx, cy)), Some((nx, ny))) => {
                let scale = self.scale();
                ((nx - cx) / scale, (ny - cy) / scale)
            }
            _ => (0.0, 0.0),
        }
    }


    #[allow(clippy::too_many_arguments)]
    fn apply(
        &mut self,
        edge: crate::ResizeEdge,
        dx: f32,
        dy: f32,
        fallback: Option<(f32, f32, f32, f32)>,
    ) -> (f32, f32, f32, f32) {
        let (bx, by, bw, bh) = self.base.or(fallback).unwrap_or((0.0, 0.0, 0.0, 0.0));
        compute_resized_rect(
            edge,
            dx,
            dy,
            bx,
            by,
            bw,
            bh,
            RESIZE_MIN_W,
            RESIZE_MAX_W,
            RESIZE_MIN_H,
            RESIZE_MAX_H,
        )
    }


    fn need_apply(&self, px: i32, py: i32, pw: i32, ph: i32) -> bool {
        self.last_applied != Some((px, py, pw, ph))
    }


    fn mark_applied(&mut self, px: i32, py: i32, pw: i32, ph: i32) {
        self.last_applied = Some((px, py, pw, ph));
    }
}


fn logical_to_physical_rect(
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    scale: f32,
) -> (i32, i32, i32, i32) {
    (
        (x * scale).round() as i32,
        (y * scale).round() as i32,
        ((w * scale).round() as i32).max(1),
        ((h * scale).round() as i32).max(1),
    )
}


#[allow(clippy::too_many_arguments)]
fn compute_resized_rect(
    edge: crate::ResizeEdge,
    dx: f32,
    dy: f32,
    cur_x: f32,
    cur_y: f32,
    cur_w: f32,
    cur_h: f32,
    min_w: f32,
    max_w: f32,
    min_h: f32,
    max_h: f32,
) -> (f32, f32, f32, f32) {
    let (mut new_x, mut new_y, mut new_w, mut new_h) = (cur_x, cur_y, cur_w, cur_h);

    match edge {
        crate::ResizeEdge::Right => new_w = cur_w + dx,
        crate::ResizeEdge::Bottom => new_h = cur_h + dy,
        crate::ResizeEdge::Left => {
            new_w = cur_w - dx;
            new_x = cur_x + dx;
        }
        crate::ResizeEdge::Top => {
            new_h = cur_h - dy;
            new_y = cur_y + dy;
        }
        crate::ResizeEdge::TopLeft => {
            new_w = cur_w - dx;
            new_h = cur_h - dy;
            new_x = cur_x + dx;
            new_y = cur_y + dy;
        }
        crate::ResizeEdge::TopRight => {
            new_w = cur_w + dx;
            new_h = cur_h - dy;
            new_y = cur_y + dy;
        }
        crate::ResizeEdge::BottomLeft => {
            new_w = cur_w - dx;
            new_h = cur_h + dy;
            new_x = cur_x + dx;
        }
        crate::ResizeEdge::BottomRight => {
            new_w = cur_w + dx;
            new_h = cur_h + dy;
        }
        _ => return (cur_x, cur_y, cur_w, cur_h),
    }

    new_w = new_w.clamp(min_w, max_w);
    new_h = new_h.clamp(min_h, max_h);


    if matches!(
        edge,
        crate::ResizeEdge::Left | crate::ResizeEdge::TopLeft | crate::ResizeEdge::BottomLeft
    ) {
        new_x = cur_x + (cur_w - new_w);
    }
    if matches!(
        edge,
        crate::ResizeEdge::Top | crate::ResizeEdge::TopLeft | crate::ResizeEdge::TopRight
    ) {
        new_y = cur_y + (cur_h - new_h);
    }

    (new_x, new_y, new_w, new_h)
}


const INTERVAL_OPTIONS: [(u64, &str); 5] = [
    (500, "0.5s"),
    (1_000, "1s"),
    (2_000, "2s"),
    (5_000, "5s"),
    (30_000, "30s"),
];


fn interval_ms_to_index(ms: u64) -> i32 {
    INTERVAL_OPTIONS
        .iter()
        .enumerate()
        .min_by_key(|(_, (opt, _))| opt.abs_diff(ms))
        .map(|(i, _)| i as i32)
        .unwrap_or((INTERVAL_OPTIONS.len() - 1) as i32)
}


fn interval_text_to_ms(text: &str) -> u64 {
    INTERVAL_OPTIONS
        .iter()
        .find(|(_, label)| *label == text)
        .map(|(ms, _)| *ms)
        .unwrap_or(30_000)
}


fn interval_ms_to_text(ms: u64) -> &'static str {
    INTERVAL_OPTIONS[interval_ms_to_index(ms) as usize].1
}


fn header_text(list_interval_ms: u64) -> String {
    format!(
        "进程详情（CPU 1s · 其余 {}）",
        interval_ms_to_text(list_interval_ms)
    )
}


fn manual_sample_ready_with_gap(
    forced: bool,
    last: Option<Instant>,
    now: Instant,
    gap: Duration,
) -> bool {
    forced && last.is_none_or(|t| now.duration_since(t) >= gap)
}


#[derive(Clone, Debug, PartialEq, Eq)]
struct ProcessTarget {
    pid: u32,
    name: String,
    created_at: Option<u64>,
}

impl ProcessTarget {
    fn from_row(row: &ProcessRow) -> Self {
        Self { pid: row.pid, name: row.name.clone(), created_at: row.created_at }
    }

    fn matches(&self, row: &ProcessRow) -> bool {
        self.pid == row.pid && self.created_at.is_some() && self.created_at == row.created_at
            && self.name.eq_ignore_ascii_case(&row.name)
    }
}

#[derive(Clone)]
enum ProcessFilter {
    Instance(ProcessTarget),
    CurrentName(String),
}

impl ProcessFilter {
    fn matches(&self, row: &ProcessRow) -> bool {
        match self {
            Self::Instance(target) => target.matches(row),
            Self::CurrentName(name) => row.name.eq_ignore_ascii_case(name),
        }
    }
}

#[derive(Default)]
struct ProcessNavigation {
    filter: Option<ProcessFilter>,

    displayed_alert: Option<ProcessTarget>,
    pending: Option<(ProcessTarget, Option<Instant>)>,
    scroll_to_target: bool,
    notice: String,
}

// C6: 更新并评估 System (PID 4) 的句柄基线与上涨趋势
fn assess_system_handles(
    snapshot: &ProcessSnapshot,
    shared: &RenderShared,
) -> Option<crate::kernel_diag::SystemHandleStatus> {
    let sys_handles = snapshot
        .rows
        .iter()
        .find(|r| crate::kernel_diag::is_system_kernel_process(r.pid, &r.name))
        .and_then(|r| r.handle_count)?;
    let mut trend = shared.system_handle_trend.lock().unwrap();
    let sample_at = snapshot.sample_started.unwrap_or_else(Instant::now);
    trend.record(sample_at, sys_handles);
    Some(trend.assess(sys_handles, snapshot.rows.len(), shared.handle_threshold))
}

fn highest_handles<'a>(
    rows: impl Iterator<Item = &'a ProcessRow>,
    threshold: u32,
    process_count: usize,
    sys_status: Option<&crate::kernel_diag::SystemHandleStatus>,
) -> Option<(&'a ProcessRow, u32)> {
    rows.filter_map(|r| Some((r, r.handle_count?)))
        .filter(|(r, count)| {
            crate::kernel_diag::is_process_handle_high(
                r.pid,
                &r.name,
                *count,
                threshold,
                process_count,
                sys_status,
            )
        })
        .max_by_key(|(row, count)| (*count, std::cmp::Reverse(row.pid)))
}

fn apply_handle_badge(
    item: &mut crate::ProcessRowData,
    pid: u32,
    name: &str,
    count: Option<u32>,
    threshold: u32,
    process_count: usize,
    sys_status: Option<&crate::kernel_diag::SystemHandleStatus>,
) {
    if let Some(count) = count.filter(|count| {
        crate::kernel_diag::is_process_handle_high(
            pid,
            name,
            *count,
            threshold,
            process_count,
            sys_status,
        )
    }) {
        item.handle_high = true;
        item.handle_badge = format!("⚠ {}句柄", short_handles(count)).into();
    }
}

fn render_resource_summary(
    ui: &crate::ProcessList,
    snapshot: &ProcessSnapshot,
    shared: &RenderShared,
) -> Option<crate::kernel_diag::SystemHandleStatus> {
    let (physical, ratio, pool, pool_tip, handles) = snapshot.summary.map_or_else(
        || ("内存 —".into(), 0.0, "内核池 —".into(), String::new(), "句柄 —".into()),
        |s| s.labels_compact(),
    );
    ui.set_system_physical_text(physical.into());
    ui.set_system_physical_ratio(ratio);
    ui.set_system_pool_text(pool.into());
    ui.set_system_pool_tip(pool_tip.into());
    ui.set_system_handles_text(handles.into());
    ui.set_system_pool_level(snapshot.summary.map_or(0, |s| s.pool_level()));

    let sys_status = assess_system_handles(snapshot, shared);
    let highest = highest_handles(
        snapshot.rows.iter(),
        shared.handle_threshold,
        snapshot.rows.len(),
        sys_status.as_ref(),
    );
    let (alert, is_sys_alert) = match highest {
        Some((r, n)) if crate::kernel_diag::is_system_kernel_process(r.pid, &r.name) => {
            let reason = match &sys_status {
                Some(crate::kernel_diag::SystemHandleStatus::Growing { per_min, .. }) => {
                    format!("系统句柄上涨 · {} ({} · +{}/分)", r.name, short_handles(n), per_min)
                }
                _ => format!("系统句柄异常 · {} ({})", r.name, short_handles(n)),
            };
            (reason, true)
        }
        Some((r, n)) => (format!("句柄偏高 · {} ({})", r.name, short_handles(n)), false),
        None => (String::new(), false),
    };
    ui.set_handle_alert_text(alert.into());
    ui.set_handle_alert_is_system(is_sys_alert);
    shared.navigation.lock().unwrap().displayed_alert =
        highest.filter(|(r, _)| !crate::kernel_diag::is_system_kernel_process(r.pid, &r.name))
            .map(|(r, _)| ProcessTarget::from_row(r));
    sys_status
}


fn resolve_navigation(
    nav: &mut ProcessNavigation,
    groups: &[GroupedProcess],
    snapshot: &ProcessSnapshot,
    threshold: u32,
    sys_status: Option<&crate::kernel_diag::SystemHandleStatus>,
) -> Option<(String, String)> {
    let (target, requested) = nav.pending.as_ref()?;
    if requested.is_some_and(|since| snapshot.sample_started.is_none_or(|t| t < since)) {
        return None;
    }
    let target = target.clone();
    nav.pending = None;
    let matched = groups.iter().find_map(|g| {
        std::iter::once(&g.root)
            .chain(&g.children)
            .find(|r| target.matches(r))
            .map(|r| (g, r))
    });
    match matched {
        Some((g, r))
            if r.handle_count.is_some_and(|h| {
                crate::kernel_diag::is_process_handle_high(
                    r.pid,
                    &r.name,
                    h,
                    threshold,
                    snapshot.rows.len(),
                    sys_status,
                )
            }) =>
        {
            let key = group_key(g);
            let name = target.name.clone();
            nav.filter = Some(ProcessFilter::Instance(target));
            nav.scroll_to_target = true;
            nav.notice.clear();
            Some((name, key))
        }
        _ => {
            nav.notice = match snapshot.rows.iter().find(|r| r.pid == target.pid) {
                Some(r) if r.created_at.is_none() || r.handle_count.is_none() => {
                    "当前采样无法核对目标进程"
                }
                Some(r) if target.matches(r) => "目标进程的句柄数已回落",
                _ => "目标进程已退出或变化",
            }
            .into();
            None
        }
    }
}


struct RenderShared {
    highlight_pct: f32,
    handle_threshold: u32,
    navigation: Mutex<ProcessNavigation>,
    system_handle_trend: Mutex<crate::kernel_diag::SystemHandleTrend>,
    render_pending: AtomicBool,
    /// C8/C9/C10: 独立应用边界判定的手动规则与自学习记忆。
    split: Arc<Mutex<SplitSettings>>,
    last_split_observation: Mutex<Option<Instant>>,
    /// C11: 已加入对比的对象。
    compare: Mutex<CompareSelection>,
    compare_only: AtomicBool,
}

// C12: 对比浮窗只存在于 UI 线程，且必须在「进程详情」主窗口关闭后继续独立运行
thread_local! {
    static COMPARE_FLOAT: std::cell::RefCell<Option<crate::compare::CompareFloatWindow>> =
        const { std::cell::RefCell::new(None) };
}

fn compare_float_alive() -> bool {
    COMPARE_FLOAT.with(|slot| slot.borrow().as_ref().is_some_and(|w| w.is_alive()))
}

// C33: 进入纯净暂停模式时关闭可能置顶的对比浮窗，释放其定时采样且不在屏幕保留浮窗
pub fn close_compare_float_if_open() {
    COMPARE_FLOAT.with(|slot| {
        *slot.borrow_mut() = None;
    });
}

#[derive(Clone)]
pub struct ResourceLaunch {
    pub name: String,
    pub pid: u32,
    pub created_at: i64,
    pub prefer_event: bool,
}

// 返回「进程详情」时统一走主入口（可复用窗口，也可在窗口已关闭后重建）
thread_local! {
    static REVEAL_PROCESS_LIST: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>> =
        const { std::cell::RefCell::new(None) };
    #[expect(clippy::type_complexity)]
    static OPEN_RESOURCE: std::cell::RefCell<Option<std::rc::Rc<dyn Fn(ResourceLaunch)>>> =
        const { std::cell::RefCell::new(None) };
}

pub fn set_open_resource_hook(f: std::rc::Rc<dyn Fn(ResourceLaunch)>) {
    OPEN_RESOURCE.with(|slot| *slot.borrow_mut() = Some(f));
}

fn open_resource(launch: ResourceLaunch) {
    let hook = OPEN_RESOURCE.with(|slot| slot.borrow().clone());
    if let Some(hook) = hook {
        hook(launch);
    }
}

pub fn set_reveal_process_list_hook(f: std::rc::Rc<dyn Fn()>) {
    REVEAL_PROCESS_LIST.with(|slot| *slot.borrow_mut() = Some(f));
}

fn reveal_process_list() -> bool {
    let hook = REVEAL_PROCESS_LIST.with(|slot| slot.borrow().clone());
    match hook {
        Some(f) => {
            f();
            true
        }
        None => false,
    }
}


#[allow(clippy::too_many_arguments)]
fn request_immediate_refresh(
    ui: &crate::ProcessList,
    cache: &ProcessSnapshotCache,
    sort: &Mutex<(String, bool)>,
    search: &Mutex<String>,
    expanded: &Mutex<std::collections::HashSet<String>>,
    selection: &Mutex<SelectionState>,
    shared: &RenderShared,
    subscription: &SamplerSubscriptionHandle,
) {
    render(ui, cache, sort, search, expanded, selection, shared);
    subscription.request_sample_now();
}


#[allow(clippy::too_many_arguments)]
fn render_pending_snapshot(
    ui: &crate::ProcessList,
    cache: &ProcessSnapshotCache,
    sort: &Mutex<(String, bool)>,
    search: &Mutex<String>,
    expanded: &Mutex<std::collections::HashSet<String>>,
    selection: &Mutex<SelectionState>,
    shared: &RenderShared,
) {
    if ui.window().is_visible()
        && !crate::window::size_move_active()
        && shared.render_pending.swap(false, Ordering::AcqRel)
    {
        render(ui, cache, sort, search, expanded, selection, shared);
    }
}

fn sort_child_rows(rows: &mut [ProcessRow], column: &str, ascending: bool) {
    rows.sort_by(|a, b| {
        let ord = match column {
            "name" => a
                .display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase()),
            "pid" => a.pid.cmp(&b.pid),
            "cpu" => a
                .cpu_usage
                .partial_cmp(&b.cpu_usage)
                .unwrap_or(std::cmp::Ordering::Equal),
            "mem" => a.memory_bytes.cmp(&b.memory_bytes),
            "pmem" => a.physical_mem_bytes.cmp(&b.physical_mem_bytes),
            "disk" => (a.disk_read_bps + a.disk_write_bps)
                .cmp(&(b.disk_read_bps + b.disk_write_bps)),
            "net" => a.net_bps.cmp(&b.net_bps),
            "nettotal" => a.net_total_bytes.cmp(&b.net_total_bytes),
            "port" => a.ports.len().cmp(&b.ports.len()),
            _ => std::cmp::Ordering::Equal,
        };
        if ascending { ord } else { ord.reverse() }
    });
}


#[allow(clippy::too_many_arguments)]
fn render(
    ui: &crate::ProcessList,
    cache: &ProcessSnapshotCache,
    sort: &Mutex<(String, bool)>,
    search: &Mutex<String>,
    expanded: &Mutex<std::collections::HashSet<String>>,
    selection: &Mutex<SelectionState>,
    shared: &RenderShared,
) {
    use slint::Model as _;
    let snapshot = cache.lock().unwrap().clone();
    let nb_cpus = snapshot.nb_cpus.max(1);
    let total_mem = snapshot.total_mem;
    let rates_ready = snapshot.full_at.is_some();
    let highlight_pct = shared.highlight_pct;
    crate::process_icons::set_list_scale(ui.window().scale_factor());
    let sys_status = render_resource_summary(ui, &snapshot, shared);

    let (column, ascending) = {
        let s = sort.lock().unwrap();
        (s.0.clone(), s.1)
    };
    let mut groups = {
        let mut settings = shared.split.lock().unwrap();
        if let Some(full_at) = snapshot.full_at {
            let mut observed = shared.last_split_observation.lock().unwrap();
            if observed.is_none_or(|previous| previous < full_at) {
                settings.observe_survival(&snapshot.rows);
                *observed = Some(full_at);
            }
        }
        snapshot.groups(&settings)
    };
    let group_variants = compute_group_variants(&groups);
    let total_groups = groups.len();
    let total_procs = snapshot.rows.len();
    if total_procs > 0 {
        ui.set_summary_count_text(SharedString::from(format!(
            "{} 应用 · {} 进程",
            total_groups, total_procs
        )));
    }
    sort_groups(&mut groups, &column, ascending);
    ui.set_sort_column(SharedString::from(column.clone()));
    ui.set_sort_ascending(ascending);

    // C11/C20: 对比项固定在顶部且不随搜索/筛选/排序丢失——先从完整列表里定位它们所属的应用
    let (compare_keys, compare_order, compare_group_map): (
        Vec<String>,
        HashMap<String, i32>,
        HashMap<String, String>,
    ) = {
        let cmp = shared.compare.lock().unwrap();
        let keys = cmp.keys();
        let order = keys
            .iter()
            .enumerate()
            .map(|(i, k)| (k.clone(), i as i32 + 1))
            .collect();
        let mut gmap = HashMap::new();
        for g in cmp.groups() {
            for m in &g.members {
                gmap.insert(m.key.clone(), g.id.clone());
            }
        }
        (keys, order, gmap)
    };
    let pinned_groups: Vec<GroupedProcess> = if compare_order.is_empty() {
        Vec::new()
    } else {
        let mut pinned: Vec<GroupedProcess> = Vec::new();
        for key in &compare_keys {
            let found = if let Some(gk) = key.strip_prefix("g:") {
                groups.iter().find(|g| group_key(g) == gk).cloned()
            } else if let Some((pid, created)) = parse_pid_key(key) {
                find_pid_row(&snapshot.rows, pid, created).and_then(|row| {
                    groups
                        .iter()
                        .find(|g| {
                            (g.root.pid == row.pid && g.root.created_at == row.created_at)
                                || g.children.iter().any(|c| {
                                    c.pid == row.pid && c.created_at == row.created_at
                                })
                        })
                        .cloned()
                })
            } else {
                None
            };
            if let Some(g) = found {
                let gkey = group_key(&g);
                if !pinned.iter().any(|p| group_key(p) == gkey) {
                    pinned.push(g);
                }
            }
        }
        pinned
    };
    let pinned_keys: Vec<String> = pinned_groups.iter().map(group_key).collect();

    let mut nav = shared.navigation.lock().unwrap();
    if let Some((name, key)) = resolve_navigation(
        &mut nav,
        &groups,
        &snapshot,
        shared.handle_threshold,
        sys_status.as_ref(),
    ) {
        *search.lock().unwrap() = name.clone();
        ui.set_search_text(name.into());
        expanded.lock().unwrap().insert(key);
    }
    let filter = nav.filter.clone();
    let keyword = search.lock().unwrap().clone();
    if let Some(filter) = &filter {
        groups.retain(|g| {
            std::iter::once(&g.root)
                .chain(&g.children)
                .any(|r| filter.matches(r))
        });
    } else if !keyword.trim().is_empty() {
        groups = filter_groups(&groups, &keyword);
    }

    let notice = if !nav.notice.is_empty() {
        nav.notice.clone()
    } else {
        match &filter {
            Some(ProcessFilter::CurrentName(name))
                if snapshot.rows.is_empty() && snapshot.full_at.is_none() =>
            {
                format!("正在查看当前运行的 {name}…")
            }
            Some(ProcessFilter::CurrentName(name)) if groups.is_empty() => {
                format!("当前未发现 {name}")
            }
            Some(ProcessFilter::CurrentName(name)) => format!("正在筛选：{name}"),
            Some(ProcessFilter::Instance(_)) if groups.is_empty() => {
                "目标进程已退出或变化".into()
            }
            Some(ProcessFilter::Instance(t)) => {
                format!("已定位高句柄进程：{} (PID {})", t.name, t.pid)
            }
            _ => String::new(),
        }
    };
    ui.set_navigation_status(notice.into());
    ui.set_has_active_filter(filter.is_some());
    let target = match &filter {
        Some(ProcessFilter::Instance(target)) => Some(target),
        _ => None,
    };
    let scroll_requested = nav.scroll_to_target;
    if !groups.is_empty() {
        nav.scroll_to_target = false;
    }
    drop(nav);

    let expanded_set = expanded.lock().unwrap().clone();

    // C11: 已加入对比的应用固定在列表顶部，不随排序、搜索、筛选变化跳动
    let compare_only = shared.compare_only.load(Ordering::Relaxed);
    if compare_only && !compare_order.is_empty() {
        groups.retain(|g| pinned_keys.contains(&group_key(g)));
    }
    groups.retain(|g| !pinned_keys.contains(&group_key(g)));
    groups.splice(0..0, pinned_groups.iter().cloned());

    let mut items: Vec<crate::ProcessRowData> = Vec::new();
    let make_row = |r: &ProcessRow, is_child: bool, is_main_child: bool, variant: &str| {
        let mut item = row_display(
            r,
            nb_cpus,
            highlight_pct,
            is_child,
            is_main_child,
            rates_ready,
            variant,
        );
        apply_handle_badge(
            &mut item,
            r.pid,
            &r.name,
            r.handle_count,
            shared.handle_threshold,
            total_procs,
            sys_status.as_ref(),
        );
        item.located = target.is_some_and(|t| t.matches(r));
        item.compare_order = compare_order.get(item.row_key.as_str()).copied().unwrap_or(0);
        item.compare_group = compare_group_map
            .get(item.row_key.as_str())
            .cloned()
            .unwrap_or_default()
            .into();
        item.compare_on = item.compare_order > 0;
        item
    };
    for g in &groups {
        let gkey = group_key(g);
        let variant = group_variants.get(&gkey).map(String::as_str).unwrap_or("");
        if g.children.is_empty() && g.services.is_empty() && g.windows.is_empty() {
            items.push(make_row(&g.root, false, false, variant));
        } else {
            // C11: 置顶只决定位置，不强制展开——否则对比项一直摊开，
            // 会把搜索命中的其他行挤出视口，也让人没法把它收起来
            let is_expanded = expanded_set.contains(&gkey);
            let agg = group_aggregate(g);
            let mut group = group_display(
                g,
                &agg,
                nb_cpus,
                highlight_pct,
                total_mem,
                rates_ready,
                is_expanded,
                variant,
            );
            let largest = highest_handles(
                std::iter::once(&g.root).chain(&g.children),
                shared.handle_threshold,
                total_procs,
                sys_status.as_ref(),
            );
            if let Some((row, count)) = largest {
                apply_handle_badge(
                    &mut group,
                    row.pid,
                    &row.name,
                    Some(count),
                    shared.handle_threshold,
                    total_procs,
                    sys_status.as_ref(),
                );
            }
            group.compare_order = compare_order.get(group.row_key.as_str()).copied().unwrap_or(0);
            group.compare_group = compare_group_map
                .get(group.row_key.as_str())
                .cloned()
                .unwrap_or_default()
                .into();
            group.compare_on = group.compare_order > 0;
            items.push(group);
            if is_expanded {
                for w in &g.windows {
                    items.push(row_to_slint(RowSpec {
                        row_key: format!("w:{}", w.hwnd),
                        pid: w.pid,
                        name: w.title.clone(),
                        name_full: format!("窗口: {}（所属 PID {} · 双击切换到此窗口）", w.title, w.pid),
                        cpu: "—".into(),
                        cpu_idle: true,
                        mem: "—".into(),
                        mem_idle: true,
                        physical_mem: "—".into(),
                        physical_mem_idle: true,
                        disk: "—".into(),
                        disk_idle: true,
                        net: "—".into(),
                        net_idle: true,
                        net_total: "—".into(),
                        net_total_idle: true,
                        port: "—".into(),
                        port_idle: true,
                        is_child: true,
                        is_window: true,
                        ..RowSpec::default()
                    }));
                }

                if !g.services.is_empty() {
                    for svc in &g.services {
                        let full = format!("托管服务: {}", svc);
                        items.push(row_to_slint(RowSpec {
                            row_key: format!("s:{}:{}", gkey, svc),
                            name: svc.clone(),
                            name_full: full,
                            cpu: "—".into(),
                            cpu_idle: true,
                            mem: "—".into(),
                            mem_idle: true,
                            physical_mem: "—".into(),
                            physical_mem_idle: true,
                            disk: "—".into(),
                            disk_idle: true,
                            net: "—".into(),
                            net_idle: true,
                            net_total: "—".into(),
                            net_total_idle: true,
                            port: "—".into(),
                            port_idle: true,
                            is_child: true,
                            is_service: true,
                            ..RowSpec::default()
                        }));
                    }
                }

                if !g.children.is_empty() {
                    items.push(make_row(&g.root, true, true, ""));
                    let mut kids = g.children.clone();
                    sort_child_rows(&mut kids, &column, ascending);
                    for r in &kids {
                        items.push(make_row(r, true, false, ""));
                    }
                }
            }
        }
    }

    {
        let sel_key = selection.lock().unwrap().row_key.clone();
        if !sel_key.is_empty() {
            if let Some(matched) = items.iter().find(|it| it.row_key.as_str() == sel_key) {
                set_selection(
                    ui,
                    selection,
                    matched.row_key.to_string(),
                    matched.pid,
                    matched.name.to_string(),
                    matched.is_group,
                    matched.child_count,
                );
            } else {
                clear_selection(ui, selection);
            }
        }
    }

    let scroll_to = scroll_requested
        .then(|| items.iter().position(|item| item.located).unwrap_or(0) as i32)
        .filter(|_| !items.is_empty());
    let current = ui.get_process_model();
    match current
        .as_any()
        .downcast_ref::<slint::VecModel<crate::ProcessRowData>>()
    {
        Some(model) if model.row_count() == items.len() => {
            for (i, item) in items.iter().enumerate() {
                if model.row_data(i).as_ref() != Some(item) {
                    model.set_row_data(i, item.clone());
                }
            }
        }
        _ => {
            ui.set_process_model(slint::ModelRc::new(slint::VecModel::from(items)));
        }
    }
    if let Some(index) = scroll_to {
        ui.invoke_scroll_to_row(index);
    }
}


/// 多关键词同时筛选：任一关键词命中名称 / PID / 显示名 / 窗口标题 / 子进程即保留。
fn filter_groups(groups: &[GroupedProcess], keyword: &str) -> Vec<GroupedProcess> {
    let keywords = crate::compare::split_keywords(keyword);
    if keywords.is_empty() {
        return groups.to_vec();
    }

    let mut port_pids: std::collections::HashSet<u32> = Default::default();
    for kw in &keywords {
        if let Some(port) = parse_port(kw).filter(|p| *p > 0) {
            for (pid, _, _, _) in port_owners(port) {
                port_pids.insert(pid);
            }
        }
    }

    groups
        .iter()
        .filter(|g| {
            if port_pids.contains(&g.root.pid)
                || g.children.iter().any(|c| port_pids.contains(&c.pid))
            {
                return true;
            }
            let mut haystacks: Vec<String> = Vec::with_capacity(4 + g.children.len() * 2);
            haystacks.push(g.name.to_ascii_lowercase());
            haystacks.push(g.root.pid.to_string());
            haystacks.push(g.root.display_name.to_ascii_lowercase());
            if let Some(path) = g.root.exe_path.as_deref() {
                haystacks.push(path.to_ascii_lowercase());
            }
            for w in &g.windows {
                haystacks.push(w.title.to_ascii_lowercase());
            }
            for c in &g.children {
                haystacks.push(c.pid.to_string());
                haystacks.push(c.display_name.to_ascii_lowercase());
                if let Some(path) = c.exe_path.as_deref() {
                    haystacks.push(path.to_ascii_lowercase());
                }
            }
            crate::compare::matches_any_keyword(&keywords, &haystacks)
        })
        .cloned()
        .collect()
}


fn parse_port(kw: &str) -> Option<u16> {
    let t = kw.trim();
    if t.is_empty() || t.len() > 5 {
        return None;
    }
    if !t.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    t.parse::<u16>().ok()
}

// C4 & C5: 验证开发列数据完备、热力零值弱化以及双屏恢复位置夹回可见工作区
#[cfg(test)]
mod tests {
    use super::*;

    fn kill_pids(targets: Vec<find_stutter_core::process_control::KillTarget>) -> Vec<u32> {
        targets.into_iter().map(|t| t.pid).collect()
    }

    fn sample_process_row() -> ProcessRow {
        ProcessRow {
            pid: 4242,
            created_at: None,
            handle_count: Some(120),
            thread_count: Some(8),
            parent_pid: 0,
            name: "node.exe".into(),
            display_name: "Node.js".into(),
            exe_path: None,
            exe_path_verified: false,
            cpu_usage: 0.0,
            memory_bytes: 200 * 1024 * 1024,
            physical_mem_bytes: 180 * 1024 * 1024,
            memory_pct: 1.0,
            physical_mem_pct: 0.9,
            disk_read_bps: 0,
            disk_write_bps: 0,
            net_bps: 0,
            net_total_bytes: 0,
            net_known: true,
            ports: vec![3000, 8080],
            status: "运行中".into(),
        }
    }

    #[test]
    fn c4_dev_columns_data_preserved_while_idle_zeroes_muted() {
        let row = sample_process_row();
        let ui_row = row_display(&row, 8, 30.0, false, false, true, "");
        assert_eq!(ui_row.pid, 4242);
        assert_eq!(ui_row.disk.as_str(), "—");
        assert!(ui_row.disk_idle);
        assert!(ui_row.cpu_idle);
        assert_eq!(ui_row.port.as_str(), "3000, 8080");
        assert!(!ui_row.port_idle);
    }

    #[test]
    fn c8_c10_c12_snapshot_membership_shares_cpu_updates_and_applies_rule_changes() {
        use crate::app_split::RelationMode;
        use crate::compare::CompareSource;

        let mut root = sample_process_row();
        root.cpu_usage = 12.0;
        let mut child = root.clone();
        child.pid += 1;
        child.parent_pid = root.pid;
        child.name = "companion.exe".into();
        let pid = root.pid;
        let child_pid = child.pid;
        let root_key = format!("g:{}:{pid}", root.name);
        let mut settings = SplitSettings::default();
        settings.set_relation(&root.name, &child.name, Some(RelationMode::KeepMerged));
        let snapshot = ProcessSnapshot {
            rows: vec![root, child],
            nb_cpus: 2,
            ..ProcessSnapshot::default()
        };

        let first = snapshot.memberships(&settings);
        let mut cpu_tick = snapshot.clone();
        cpu_tick.rows[1].cpu_usage = 30.0;
        assert!(Arc::ptr_eq(&first, &cpu_tick.memberships(&settings)));
        assert_eq!(group_aggregate(&cpu_tick.groups(&settings)[0]).cpu_usage, 42.0);

        let hub = SharedProcessSampler::new(
            Some(PathBuf::from("c8-c10-c12-membership-test")),
            Arc::new(|_| unreachable!()),
            SamplerTiming::default(),
        );
        *hub.cache.lock().unwrap() = Arc::new(cpu_tick);
        *hub.split.lock().unwrap() = settings;
        let cache = &hub.cache;
        let split = &hub.split;
        let source = SnapshotCompareSource {
            subscription: hub.register(30_000, true, Arc::new(|| {})),
        };
        assert_eq!(source.sample(std::slice::from_ref(&root_key))[0].cpu_pct, 21.0);
        assert_eq!(kill_pids(collect_group_pids(pid, &root_key, cache, split)), [pid, child_pid]);

        split.lock().unwrap().set_relation("node.exe", "companion.exe", Some(RelationMode::Independent));
        assert_eq!(source.sample(std::slice::from_ref(&root_key))[0].cpu_pct, 6.0);
        assert_eq!(kill_pids(collect_group_pids(pid, &root_key, cache, split)), [pid]);

        let next = ProcessSnapshot {
            rows: vec![sample_process_row()],
            ..ProcessSnapshot::default()
        };
        assert!(!Arc::ptr_eq(&first, &next.memberships(&split.lock().unwrap())));
    }

    #[test]
    fn c12_compare_keeps_shared_samples_fresh_after_detail_closes() {
        struct TestSource;
        impl ProcessSnapshotSource for TestSource {
            fn initial_rows(&mut self) -> Vec<ProcessRow> { vec![sample_process_row()] }
            fn sample(&mut self) -> Vec<ProcessRow> { self.initial_rows() }
            fn refresh_cpu_only(&mut self) -> Option<&find_stutter_core::win32::CpuUsageTable> { None }
            fn cpu_count(&self) -> usize { 1 }
            fn total_memory(&self) -> u64 { 1 }
            fn system_mem_summary(&mut self) -> Option<SystemMemSummary> { None }
            fn service_map(&mut self) -> HashMap<u32, Vec<String>> { HashMap::new() }
            fn window_map(&mut self) -> HashMap<u32, Vec<crate::window::AppWindowInfo>> { HashMap::new() }
        }

        let timing = SamplerTiming { min_refresh_ms: 5, ..SamplerTiming::default() };
        let hub = SharedProcessSampler::new(
            Some(PathBuf::from("c12-compare-sampler-test")),
            Arc::new(|_| Box::new(TestSource)),
            timing,
        );
        let (notify, observed) = std::sync::mpsc::channel();
        let detail = hub.register_inactive(50, Arc::new(move || { let _ = notify.send(()); }));
        detail.set_active(true).unwrap();
        let compare = hub.subscribe_compare(10).unwrap();
        assert_eq!(hub.state.lock().unwrap().min_refresh_ms(&timing), Some(50));
        let previous = loop {
            observed.recv_timeout(Duration::from_secs(2)).unwrap();
            if let Some(at) = hub.cache.lock().unwrap().full_at {
                break at;
            }
        };
        drop(detail);
        let deadline = Instant::now() + Duration::from_secs(2);
        while hub.cache.lock().unwrap().full_at <= Some(previous) {
            assert!(Instant::now() < deadline, "compare lost its shared sampler");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(hub.state.lock().unwrap().worker_spawn_count, 1);
        drop(compare);
        assert!(!hub.has_active_subscribers());
    }

    #[test]
    fn c5_window_rect_clamped_into_visible_work_area() {
        let clamped = crate::window::clamp_rect_to_work(2400, 900, 880, 580, (0, 0, 1920, 1040));
        assert!(clamped.0 >= 0 && clamped.0 + clamped.2 <= 1920);
        assert!(clamped.1 >= 0 && clamped.1 + clamped.3 <= 1040);
    }

    use crate::window::AppWindowInfo;

    fn c25_row(
        pid: u32,
        parent: u32,
        name: &str,
        display: &str,
        path: &str,
        created: u64,
    ) -> ProcessRow {
        let mut row = sample_process_row();
        row.pid = pid;
        row.parent_pid = parent;
        row.name = name.to_string();
        row.display_name = display.to_string();
        row.exe_path = Some(path.to_string());
        row.exe_path_verified = true;
        row.created_at = Some(created);
        row.cpu_usage = 0.0;
        row.memory_bytes = 0;
        row.physical_mem_bytes = 0;
        row.ports.clear();
        row.handle_count = Some(10);
        row.thread_count = Some(1);
        row
    }

    fn c25_window(pid: u32, hwnd: usize, title: &str) -> AppWindowInfo {
        AppWindowInfo {
            hwnd,
            pid,
            title: title.to_string(),
        }
    }

    fn c25_hub(
        rows: Vec<ProcessRow>,
        windows: HashMap<u32, Vec<AppWindowInfo>>,
        settings: SplitSettings,
    ) -> Arc<SharedProcessSampler> {
        let hub = SharedProcessSampler::new(
            Some(PathBuf::from(format!("c25-test-{}", rows.first().map(|r| r.pid).unwrap_or(0)))),
            Arc::new(|_| unreachable!()),
            SamplerTiming::default(),
        );
        *hub.cache.lock().unwrap() = Arc::new(ProcessSnapshot {
            rows,
            windows: Arc::new(windows),
            nb_cpus: 8,
            total_mem: 16 * 1024 * 1024 * 1024,
            ..ProcessSnapshot::default()
        });
        *hub.split.lock().unwrap() = settings;
        hub
    }

    #[test]
    fn c8_c25_same_name_different_install_groups_stay_independent() {
        const MIB: u64 = 1024 * 1024;
        let daily_path = r"D:\app\dsh\app\DeepSeek Harness.exe";
        let test_path = r"D:\dsh-build\portable-test\app\DeepSeek Harness.exe";
        let mut daily_root = c25_row(100, 0, "DeepSeek Harness.exe", "DeepSeek Harness", daily_path, 1000);
        daily_root.cpu_usage = 10.0;
        daily_root.memory_bytes = 100 * MIB;
        daily_root.physical_mem_bytes = 80 * MIB;
        let mut daily_child = c25_row(101, 100, "DeepSeek Harness.exe", "DeepSeek Harness", daily_path, 1001);
        daily_child.cpu_usage = 5.0;
        daily_child.memory_bytes = 50 * MIB;
        daily_child.physical_mem_bytes = 40 * MIB;
        let mut daily_grand = c25_row(102, 101, "DeepSeek Harness.exe", "DeepSeek Harness", daily_path, 1002);
        daily_grand.cpu_usage = 2.0;
        daily_grand.memory_bytes = 20 * MIB;
        daily_grand.physical_mem_bytes = 10 * MIB;
        let mut test_root = c25_row(200, 0, "DeepSeek Harness.exe", "DeepSeek Harness", test_path, 2000);
        test_root.cpu_usage = 7.0;
        test_root.memory_bytes = 70 * MIB;
        test_root.physical_mem_bytes = 60 * MIB;
        let mut test_child = c25_row(201, 200, "DeepSeek Harness.exe", "DeepSeek Harness", test_path, 2001);
        test_child.cpu_usage = 3.0;
        test_child.memory_bytes = 30 * MIB;
        test_child.physical_mem_bytes = 15 * MIB;
        let mut other = c25_row(300, 0, "other.exe", "Other", r"D:\app\other\other.exe", 1500);
        other.cpu_usage = 1.0;
        let rows = vec![daily_root, daily_child, daily_grand, test_root, test_child, other];
        let windows: HashMap<u32, Vec<AppWindowInfo>> = HashMap::from([
            (100, vec![c25_window(100, 1, "daily")]),
            (200, vec![c25_window(200, 2, "test")]),
            (300, vec![c25_window(300, 3, "other")]),
        ]);
        let settings = SplitSettings::default();
        let groups = group_processes_with(&rows, &HashMap::new(), &windows, &settings);
        assert_eq!(groups.len(), 3, "两个安装目录各自成组，其他单进程应用不受影响");
        let daily = groups.iter().find(|g| g.root.pid == 100).unwrap();
        let test = groups.iter().find(|g| g.root.pid == 200).unwrap();
        assert_eq!(daily.total_count(), 3);
        assert!(daily.children.iter().any(|c| c.pid == 101));
        assert!(daily.children.iter().any(|c| c.pid == 102));
        assert_eq!(daily.windows.len(), 1);
        assert_eq!(daily.windows[0].title, "daily");
        assert_eq!(test.total_count(), 2);
        assert!(test.children.iter().any(|c| c.pid == 201));
        assert_eq!(test.windows.len(), 1);
        assert_eq!(test.windows[0].title, "test");
        let daily_agg = group_aggregate(daily);
        assert!((daily_agg.cpu_usage - 17.0).abs() < 0.01);
        assert_eq!(daily_agg.memory_bytes, 170 * MIB);
        assert_eq!(daily_agg.physical_mem_bytes, 130 * MIB);
        let test_agg = group_aggregate(test);
        assert!((test_agg.cpu_usage - 10.0).abs() < 0.01);
        assert_eq!(test_agg.memory_bytes, 100 * MIB);
        assert_eq!(test_agg.physical_mem_bytes, 75 * MIB);

        let daily_key = group_key(daily);
        let test_key = group_key(test);
        assert_eq!(daily_key, "deepseek harness.exe:100:1000");
        assert_eq!(test_key, "deepseek harness.exe:200:2000");
        assert_ne!(daily_key, test_key);
        let variants = compute_group_variants(&groups);
        assert_eq!(variants.get(&daily_key).map(String::as_str), Some("dsh"));
        assert_eq!(variants.get(&test_key).map(String::as_str), Some("portable-test"));
        assert!(!variants.contains_key(&group_key(groups.iter().find(|g| g.root.pid == 300).unwrap())));

        let display = group_display(
            daily,
            &daily_agg,
            8,
            30.0,
            16 * 1024 * MIB,
            true,
            false,
            variants.get(&daily_key).unwrap(),
        );
        assert_eq!(display.name.as_str(), "DeepSeek Harness");
        assert_eq!(display.variant.as_str(), "dsh");
        assert_eq!(display.child_count, 3);
        assert!(display.name_full.contains(daily_path));

        let filtered = filter_groups(&groups, "portable-test");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].root.pid, 200);

        let hub = c25_hub(rows, windows, settings);
        let cache = &hub.cache;
        let split = &hub.split;
        let daily_row_key = format!("g:{daily_key}");
        let test_row_key = format!("g:{test_key}");
        let daily_target = build_compare_target(&daily_row_key, 100, "DeepSeek Harness", true, cache, split).unwrap();
        let test_target = build_compare_target(&test_row_key, 200, "DeepSeek Harness", true, cache, split).unwrap();
        assert_eq!(daily_target.key, daily_row_key);
        assert_eq!(test_target.key, test_row_key);
        assert_eq!(daily_target.name, "dsh · DeepSeek Harness");
        assert_eq!(test_target.name, "portable-test · DeepSeek Harness");
        assert_eq!(kill_pids(collect_group_pids(100, &daily_row_key, cache, split)), vec![100, 101, 102]);
        assert_eq!(kill_pids(collect_group_pids(200, &test_row_key, cache, split)), vec![200, 201]);
        assert_eq!(kill_pids(collect_tree_pids_in_group(101, "p:101:1001", cache, split)), vec![101, 102]);
        let child_target = build_compare_target("p:102:1002", 102, "DeepSeek Harness", false, cache, split).unwrap();
        assert_eq!(child_target.key, "p:102:1002");
        assert_eq!(child_target.app_name, "dsh · DeepSeek Harness");
        assert!(child_target.label.contains("dsh · DeepSeek Harness"));
    }

    #[test]
    fn c8_c10_manual_same_exe_independent_not_merged_back() {
        let path = r"D:\app\acme\app.exe";
        let root = c25_row(100, 0, "app.exe", "App", path, 1000);
        let child = c25_row(101, 100, "app.exe", "App", path, 1001);
        let grand = c25_row(102, 101, "app.exe", "App", path, 1002);
        let rows = vec![root, child, grand];
        let windows: HashMap<u32, Vec<AppWindowInfo>> =
            HashMap::from([(100, vec![c25_window(100, 1, "app")])]);
        let mut settings = SplitSettings::default();
        settings.set_relation("app.exe", "app.exe", Some(crate::app_split::RelationMode::Independent));
        let groups = group_processes_with(&rows, &HashMap::new(), &windows, &settings);
        assert_eq!(groups.len(), 3, "手动独立规则必须立即生效，且不得在二次合并中被吞并");
        let mut roots: Vec<u32> = groups.iter().map(|g| g.root.pid).collect();
        roots.sort_unstable();
        assert_eq!(roots, vec![100, 101, 102]);
        let variants = compute_group_variants(&groups);
        for g in &groups {
            assert_eq!(
                variants.get(&group_key(g)).cloned(),
                Some(format!("PID {}", g.root.pid))
            );
        }

        settings.set_relation("app.exe", "app.exe", Some(crate::app_split::RelationMode::KeepMerged));
        let merged = group_processes_with(&rows, &HashMap::new(), &windows, &settings);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].root.pid, 100);
        assert_eq!(merged[0].total_count(), 3);
    }

    #[test]
    fn c8_c25_same_path_window_evidence_and_stable_root() {
        let path_a = r"D:\app\acme\app.exe";
        let rows = vec![
            c25_row(100, 0, "app.exe", "App", path_a, 1000),
            c25_row(200, 0, "app.exe", "App", path_a, 2000),
            c25_row(300, 0, "app.exe", "App", path_a, 3000),
        ];
        let windows: HashMap<u32, Vec<AppWindowInfo>> = HashMap::from([
            (100, vec![c25_window(100, 1, "a")]),
            (200, vec![c25_window(200, 2, "b")]),
        ]);
        let groups = group_processes_with(&rows, &HashMap::new(), &windows, &SplitSettings::default());
        assert_eq!(groups.len(), 3, "同一路径多个带窗口的根是同时运行的独立实例，不合并");
        let variants = compute_group_variants(&groups);
        let mut labels: Vec<String> = groups.iter().filter_map(|g| variants.get(&group_key(g)).cloned()).collect();
        labels.sort();
        assert_eq!(labels, vec!["PID 100", "PID 200", "PID 300"]);

        let path_b = r"D:\app\acme\helper.exe";
        let mut big = c25_row(600, 0, "helper.exe", "Helper", path_b, 3000);
        big.memory_bytes = 900 * 1024 * 1024;
        big.physical_mem_bytes = 800 * 1024 * 1024;
        let child = c25_row(601, 600, "helper.exe", "Helper", path_b, 3001);
        let main = c25_row(602, 0, "helper.exe", "Helper", path_b, 2000);
        let fragment = c25_row(603, 0, "helper.exe", "Helper", path_b, 2500);
        let rows2 = vec![big, child, main, fragment];
        let windows2: HashMap<u32, Vec<AppWindowInfo>> =
            HashMap::from([(602, vec![c25_window(602, 4, "main")])]);
        let groups2 = group_processes_with(&rows2, &HashMap::new(), &windows2, &SplitSettings::default());
        assert_eq!(groups2.len(), 1, "同路径唯一带窗口实例吸收同路径无窗口碎片");
        assert_eq!(groups2[0].root.pid, 602, "根选择按最早创建时间，不随进程数/内存翻转");
        assert_eq!(groups2[0].total_count(), 4);
        assert_eq!(group_key(&groups2[0]), "helper.exe:602:2000");
    }

    #[test]
    fn c25_pid_reuse_and_stale_keys_do_not_bind_or_kill_new_instance() {
        let path = r"D:\app\acme\app.exe";
        let old_rows = vec![c25_row(100, 0, "app.exe", "App", path, 1000)];
        let old_group_key = "g:app.exe:100:1000";
        let hub = c25_hub(old_rows, HashMap::new(), SplitSettings::default());
        let cache = &hub.cache;
        let split = &hub.split;
        assert_eq!(kill_pids(collect_group_pids(100, old_group_key, cache, split)), vec![100]);
        assert!(build_compare_target(old_group_key, 100, "App", true, cache, split).is_some());

        let new_rows = vec![c25_row(100, 0, "app.exe", "App", path, 2000)];
        *hub.cache.lock().unwrap() = Arc::new(ProcessSnapshot {
            rows: new_rows,
            nb_cpus: 8,
            total_mem: 16 * 1024 * 1024 * 1024,
            ..ProcessSnapshot::default()
        });
        assert!(collect_group_pids(100, old_group_key, cache, split).is_empty(), "旧分组标识不能结束复用 PID 的新实例");
        assert!(collect_tree_pids_in_group(100, "p:100:1000", cache, split).is_empty());
        assert!(build_compare_target(old_group_key, 100, "App", true, cache, split).is_none());
        assert!(build_compare_target("p:100:1000", 100, "App", false, cache, split).is_none());
        let new_group_key = "g:app.exe:100:2000";
        assert_eq!(kill_pids(collect_group_pids(100, new_group_key, cache, split)), vec![100]);
        let target = build_compare_target(new_group_key, 100, "App", true, cache, split).unwrap();
        assert_eq!(target.key, new_group_key);
    }

    #[test]
    fn c8_c25_kill_scope_stops_at_independent_app_boundary() {
        let path = r"D:\app\acme\shared.exe";
        let launcher = c25_row(100, 0, "launcher.exe", "Launcher", r"D:\app\acme\launcher.exe", 1000);
        let app = c25_row(101, 100, "app.exe", "App", path, 1001);
        let grand = c25_row(102, 101, "app.exe", "App", path, 1002);
        let other_app = c25_row(103, 100, "app.exe", "App", path, 1003);
        let rows = vec![launcher, app, grand, other_app];
        let windows: HashMap<u32, Vec<AppWindowInfo>> =
            HashMap::from([(100, vec![c25_window(100, 1, "launcher")])]);
        let mut settings = SplitSettings::default();
        settings.set_relation("launcher.exe", "app.exe", Some(crate::app_split::RelationMode::Independent));
        let groups = group_processes_with(&rows, &HashMap::new(), &windows, &settings);
        assert_eq!(groups.len(), 3, "拆出的两个独立应用即使同名同路径也必须各自成组");
        let hub = c25_hub(rows, windows, settings);
        let cache = &hub.cache;
        let split = &hub.split;
        let group_101 = "g:app.exe:101:1001";
        let group_103 = "g:app.exe:103:1003";
        assert_eq!(kill_pids(collect_group_pids(101, group_101, cache, split)), vec![101, 102]);
        assert_eq!(kill_pids(collect_group_pids(103, group_103, cache, split)), vec![103]);
        assert_eq!(kill_pids(collect_tree_pids_in_group(101, "p:101:1001", cache, split)), vec![101, 102]);
        assert_eq!(kill_pids(collect_tree_pids_in_group(102, "p:102:1002", cache, split)), vec![102]);
        assert!(!kill_pids(collect_group_pids(101, group_101, cache, split)).contains(&103));
        assert!(!kill_pids(collect_tree_pids_in_group(101, "p:101:1001", cache, split)).contains(&103));
    }

    #[test]
    fn c9_c25_system_and_service_groups_keep_existing_behavior() {
        let rows = vec![
            c25_row(400, 0, "svchost.exe", "服务宿主", r"C:\Windows\System32\svchost.exe", 1000),
            c25_row(401, 0, "svchost.exe", "服务宿主", r"C:\Windows\System32\svchost.exe", 1100),
            c25_row(410, 0, "conhost.exe", "控制台窗口主机", r"C:\Windows\System32\conhost.exe", 1200),
            c25_row(411, 0, "conhost.exe", "控制台窗口主机", r"C:\Windows\System32\conhost.exe", 1300),
            c25_row(420, 0, "WUDFHost.exe", "WUDFHost", r"C:\Windows\System32\WUDFHost.exe", 1400),
            c25_row(421, 0, "WUDFHost.exe", "WUDFHost", r"C:\Windows\System32\WUDFHost.exe", 1500),
            c25_row(430, 0, "svc.exe", "Svc", r"C:\Program Files\Svc\svc.exe", 1600),
            c25_row(431, 0, "svc.exe", "Svc", r"C:\Program Files\Svc\svc.exe", 1700),
        ];
        let services = HashMap::from([
            (430, vec!["ServiceA".to_string()]),
            (431, vec!["ServiceB".to_string()]),
        ]);
        let groups = group_processes_with(&rows, &services, &HashMap::new(), &SplitSettings::default());
        assert_eq!(groups.iter().filter(|g| g.name.eq_ignore_ascii_case("svchost.exe")).count(), 2);
        assert_eq!(groups.iter().filter(|g| g.name.eq_ignore_ascii_case("conhost.exe")).count(), 2);
        let wudf: Vec<_> = groups.iter().filter(|g| g.name.eq_ignore_ascii_case("WUDFHost.exe")).collect();
        assert_eq!(wudf.len(), 1);
        assert_eq!(wudf[0].total_count(), 2);
        assert_eq!(groups.iter().filter(|g| g.name.eq_ignore_ascii_case("svc.exe")).count(), 2);
        let variants = compute_group_variants(&groups);
        for g in groups.iter().filter(|g| is_unmerged_exe(&g.name.to_ascii_lowercase())) {
            assert!(!variants.contains_key(&group_key(g)), "系统/控制台边界进程保持简洁，不加重名标识");
        }
    }

    #[test]
    fn c25_variant_extends_parent_dirs_until_unique() {
        let rows = vec![
            c25_row(100, 0, "tool.exe", "Tool", r"C:\one\dsh\app\tool.exe", 1000),
            c25_row(200, 0, "tool.exe", "Tool", r"D:\two\dsh\app\tool.exe", 2000),
        ];
        let windows: HashMap<u32, Vec<AppWindowInfo>> = HashMap::from([
            (100, vec![c25_window(100, 1, "one")]),
            (200, vec![c25_window(200, 2, "two")]),
        ]);
        let groups = group_processes_with(&rows, &HashMap::new(), &windows, &SplitSettings::default());
        let variants = compute_group_variants(&groups);
        assert_eq!(variants.get(&group_key(&groups[0])).map(String::as_str), Some("one"));
        assert_eq!(variants.get(&group_key(&groups[1])).map(String::as_str), Some("two"));
    }
}
