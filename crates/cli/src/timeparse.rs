use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, Utc};


pub fn parse_time_arg(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }

    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }


    let normalized = s.replace('T', " ");
    if let Ok(ndt) = NaiveDateTime::parse_from_str(&normalized, "%Y-%m-%d %H:%M:%S") {
        return Some(ndt.and_local_timezone(Local).single()?.with_timezone(&Utc));
    }

    if let Ok(ndt) = NaiveDateTime::parse_from_str(&normalized, "%Y-%m-%d %H:%M") {
        return Some(ndt.and_local_timezone(Local).single()?.with_timezone(&Utc));
    }

    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        let ndt = d.and_hms_opt(0, 0, 0)?;
        return Some(ndt.and_local_timezone(Local).single()?.with_timezone(&Utc));
    }
    None
}
