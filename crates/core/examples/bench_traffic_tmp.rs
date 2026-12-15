use rusqlite::Connection;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).expect("db path");
    let conn = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    find_stutter_core::logger::tune_sqlite_memory(&conn);

    for _ in 0..3 {
        let t = Instant::now();
        let (first, last): (Option<String>, i64) = conn.query_row(
            "SELECT (SELECT MIN(timestamp) FROM samples), (SELECT COALESCE(MAX(id), 0) FROM samples)", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        println!("bounds {:?} first={:?} last={}", t.elapsed(), first, last);
    }
    let (rev, dbid): (i64, i64) = conn.query_row("SELECT revision, database_id FROM sample_history_revision WHERE id = 1", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
    println!("revision={} dbid={}", rev, dbid);

    let max_id: i64 = conn.query_row("SELECT COALESCE(MAX(id),0) FROM samples", [], |r| r.get(0))?;
    for gap in [60i64, 3600, 10_000, 70_000, 150_000] {
        let from = max_id - gap;
        let t = Instant::now();
        let mut stmt = conn.prepare("SELECT timestamp, net_sent_bytes, net_recv_bytes FROM samples WHERE id > ?1")?;
        let mut rows = stmt.query([from])?;
        let mut n = 0usize;
        while let Some(r) = rows.next()? {
            let _ts: String = r.get(0)?;
            let _s: Option<i64> = r.get(1)?;
            let _r: Option<i64> = r.get(2)?;
            n += 1;
        }
        println!("append gap={} rows={} {:?}", gap, n, t.elapsed());
    }
    Ok(())
}
