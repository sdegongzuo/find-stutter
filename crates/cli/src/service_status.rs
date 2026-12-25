use std::path::Path;

use chrono::Utc;
use rusqlite::OpenFlags;
use serde_json::{json, Value};


pub const SERVICE_NAME: &str = "FindStutter";


const HEARTBEAT_STALE_SECS: i64 = 10;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScmState {
    Running,
    Stopped,
    StartPending,
    StopPending,
    ContinuePending,
    PausePending,
    Paused,
    NotFound,
}

impl ScmState {

    pub fn as_str(self) -> &'static str {
        match self {
            ScmState::Running => "running",
            ScmState::Stopped => "stopped",
            ScmState::StartPending => "start_pending",
            ScmState::StopPending => "stop_pending",
            ScmState::ContinuePending => "continue_pending",
            ScmState::PausePending => "pause_pending",
            ScmState::Paused => "paused",
            ScmState::NotFound => "not_found",
        }
    }


    pub fn exit_code(self) -> i32 {
        match self {
            ScmState::Running => 0,
            ScmState::NotFound => 2,
            _ => 1,
        }
    }
}


pub fn query_scm_state() -> anyhow::Result<ScmState> {
    #[cfg(windows)]
    {
        use windows_service::service::{ServiceAccess, ServiceState};
        use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
        let service = match manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            Ok(s) => s,
            Err(_) => return Ok(ScmState::NotFound),
        };
        let status = service.query_status()?;
        Ok(match status.current_state {
            ServiceState::Stopped => ScmState::Stopped,
            ServiceState::StartPending => ScmState::StartPending,
            ServiceState::StopPending => ScmState::StopPending,
            ServiceState::Running => ScmState::Running,
            ServiceState::ContinuePending => ScmState::ContinuePending,
            ServiceState::PausePending => ScmState::PausePending,
            ServiceState::Paused => ScmState::Paused,
        })
    }
    #[cfg(not(windows))]
    {
        anyhow::bail!("当前平台不支持 SCM 查询（仅 Windows）")
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatHealth {
    Running,
    Stale,
    Paused,
    Stopped,
    NoDatabase,
}

impl HeartbeatHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            HeartbeatHealth::Running => "running",
            HeartbeatHealth::Stale => "stale",
            HeartbeatHealth::Paused => "paused",
            HeartbeatHealth::Stopped => "stopped",
            HeartbeatHealth::NoDatabase => "no_database",
        }
    }
}

fn effective_heartbeat_health(
    health: HeartbeatHealth,
    clean_paused: bool,
    scm_running: bool,
) -> HeartbeatHealth {
    if clean_paused && scm_running && health == HeartbeatHealth::Stale {
        HeartbeatHealth::Paused
    } else {
        health
    }
}


#[derive(Debug, Clone, PartialEq)]
pub struct HeartbeatInfo {
    pub health: HeartbeatHealth,

    pub last_ts: Option<String>,

    pub age_secs: Option<f64>,
}


pub fn query_heartbeat(db_path: &Path) -> HeartbeatInfo {
    if let Some(snap) = find_stutter_core::live_shm::read_live_snapshot(db_path)
        && let Some(parsed) = snap.heartbeat_utc() {
            let age = Utc::now()
                .signed_duration_since(parsed)
                .num_milliseconds()
                .max(0) as f64
                / 1000.0;
            if age < HEARTBEAT_STALE_SECS as f64 {
                return HeartbeatInfo {
                    health: HeartbeatHealth::Running,
                    last_ts: snap.heartbeat_rfc3339(),
                    age_secs: Some(age),
                };
            }
        }
    if !db_path.exists() {
        return HeartbeatInfo {
            health: HeartbeatHealth::NoDatabase,
            last_ts: None,
            age_secs: None,
        };
    }
    let conn = match rusqlite::Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(_) => {
            return HeartbeatInfo {
                health: HeartbeatHealth::NoDatabase,
                last_ts: None,
                age_secs: None,
            }
        }
    };
    let ts: Option<String> = conn
        .query_row(
            "SELECT timestamp FROM service_heartbeat WHERE id = 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .ok();
    let Some(ts) = ts else {

        return HeartbeatInfo {
            health: HeartbeatHealth::Stopped,
            last_ts: None,
            age_secs: None,
        };
    };
    match chrono::DateTime::parse_from_rfc3339(&ts) {
        Ok(parsed) => {
            let age = Utc::now()
                .signed_duration_since(parsed.with_timezone(&Utc))
                .num_milliseconds()
                .max(0) as f64
                / 1000.0;
            let health = if age < HEARTBEAT_STALE_SECS as f64 {
                HeartbeatHealth::Running
            } else {
                HeartbeatHealth::Stale
            };
            HeartbeatInfo {
                health,
                last_ts: Some(ts),
                age_secs: Some(age),
            }
        }
        Err(_) => HeartbeatInfo {
            health: HeartbeatHealth::Stale,
            last_ts: Some(ts),
            age_secs: None,
        },
    }
}


pub fn status_json() -> Value {
    let db_path = crate::query::db_path_from_config();
    let clean_paused = find_stutter_core::desktop_probe_shm::clean_paused(Path::new(&db_path));
    let scm_state = query_scm_state();
    let mut hb = query_heartbeat(Path::new(&db_path));
    hb.health = effective_heartbeat_health(
        hb.health,
        clean_paused == Some(true),
        matches!(scm_state, Ok(ScmState::Running)),
    );
    let scm = scm_state
        .map(|s| json!({"state": s.as_str(), "exit_code": s.exit_code()}))
        .unwrap_or_else(|e| json!({"state": "error", "error": e.to_string()}));
    let prefs=find_stutter_core::power::read_persisted_probe_prefs(Path::new(&db_path));
    let on_battery=find_stutter_core::power::query_on_battery();
    json!({
        "probe":{
            "enabled":prefs.enabled,
            "ac_only":prefs.ac_only,
            "on_battery":on_battery,
            "battery_paused":prefs.enabled && prefs.ac_only && on_battery,
            "clean_paused":clean_paused,
        },
        "scm": scm,
        "heartbeat": {
            "health": hb.health.as_str(),
            "last_ts": hb.last_ts,
            "age_secs": hb.age_secs,
        },
        "db": {
            "path": db_path,
            "exists": Path::new(&db_path).exists(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // C33: 纯净暂停期间心跳停止但服务仍在运行，健康度应报告 paused 而不是 stale
    #[test]
    fn c33_clean_paused_heartbeat_health_is_paused() {
        assert_eq!(
            effective_heartbeat_health(HeartbeatHealth::Stale, true, true),
            HeartbeatHealth::Paused
        );
        assert_eq!(
            effective_heartbeat_health(HeartbeatHealth::Stale, false, true),
            HeartbeatHealth::Stale
        );
        assert_eq!(
            effective_heartbeat_health(HeartbeatHealth::Stale, true, false),
            HeartbeatHealth::Stale
        );
        assert_eq!(
            effective_heartbeat_health(HeartbeatHealth::Running, true, true),
            HeartbeatHealth::Running
        );
        assert_eq!(HeartbeatHealth::Paused.as_str(), "paused");
    }
}
