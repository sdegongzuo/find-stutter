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


// C2: Export 的时间边界需换算成与库内 timestamp 一致的 UTC RFC3339 字符串（+00:00 后缀），再做 BETWEEN 比较
pub fn export_bound_utc_rfc3339(raw: &str) -> Option<String> {
    parse_time_arg(raw).map(|dt| dt.to_rfc3339())
}


#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;

    // C2: 不带时区的命令行时间按当前系统本地时区解析，带偏移的 RFC3339 按其自身偏移解析
    #[test]
    fn c2_local_time_is_parsed_in_local_zone_and_rfc3339_keeps_its_offset() {
        let local_expected = |y, m, d, hh, mm, ss| {
            NaiveDate::from_ymd_opt(y, m, d)
                .unwrap()
                .and_hms_opt(hh, mm, ss)
                .unwrap()
                .and_local_timezone(Local)
                .single()
                .unwrap()
                .with_timezone(&Utc)
        };

        let local = parse_time_arg("2026-12-14 19:00").unwrap();
        assert_eq!(local, local_expected(2026, 12, 14, 19, 0, 0));
        let local_sec = parse_time_arg("2026-12-14 19:00:30").unwrap();
        assert_eq!(local_sec, local_expected(2026, 12, 14, 19, 0, 30));
        let date_only = parse_time_arg("2026-12-14").unwrap();
        assert_eq!(date_only, local_expected(2026, 12, 14, 0, 0, 0));

        let plus8 = parse_time_arg("2026-12-14T19:00:00+08:00").unwrap();
        assert_eq!((plus8.hour(), plus8.minute()), (11, 0));
        let utc = parse_time_arg("2026-12-14T19:00:00+00:00").unwrap();
        assert_eq!(utc.hour(), 19);
        let minus5 = parse_time_arg("2026-12-14T19:00:00-05:00").unwrap();
        assert_eq!(minus5.to_rfc3339(), "2026-12-15T00:00:00+00:00");
    }

    // C2: Export 边界转成 UTC 的 +00:00 形式，与落库 timestamp 字符串可直接比较
    #[test]
    fn c2_export_bound_is_utc_rfc3339_with_stored_suffix() {
        let expected_local = NaiveDate::from_ymd_opt(2026, 12, 14)
            .unwrap()
            .and_hms_opt(19, 0, 0)
            .unwrap()
            .and_local_timezone(Local)
            .single()
            .unwrap()
            .with_timezone(&Utc)
            .to_rfc3339();
        let local_bound = export_bound_utc_rfc3339("2026-12-14 19:00").unwrap();
        assert_eq!(local_bound, expected_local);
        assert!(local_bound.ends_with("+00:00"));

        let from = export_bound_utc_rfc3339("2026-12-14T19:00:00+08:00").unwrap();
        assert_eq!(from, "2026-12-14T11:00:00+00:00");
        let to = export_bound_utc_rfc3339("2026-12-15T03:00:00+08:00").unwrap();
        assert_eq!(to, "2026-12-14T19:00:00+00:00");
        assert!(export_bound_utc_rfc3339("not-a-time").is_none());
        // C2: 与库内实际存储的 UTC 串做 BETWEEN 字符串比较：UTC 19:00 前的事件应被 +08:00 的 03:00 上限包含
        let stored = "2026-12-14T18:59:59.500000000+00:00";
        assert!(from.as_str() <= stored && stored <= to.as_str());
        let outside = "2026-12-14T11:00:00.000000100+00:00";
        assert!(from.as_str() <= outside);
        assert!(!(stored <= from.as_str()));
    }
}
