// 旧版便携数据库（v0.3.0 及之前）到受保护 ProgramData 数据库的事务迁移与校验。
use crate::service_check::TableCount;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct PreparedMigration {
    pub target_db: PathBuf,
    pub legacy_db: PathBuf,
    pub legacy_sidecars: Vec<PathBuf>,
    pub backup_dir: PathBuf,
    pub expected_counts: Vec<TableCount>,
}

impl PreparedMigration {
    /// 升级完成并验证运行后调用：清理旧位置 DB 副本，保留受保护备份。
    pub fn finalize(self) {
        for path in std::iter::once(self.legacy_db.clone()).chain(self.legacy_sidecars.clone()) {
            if path.exists() {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// 任意后续步骤失败时回滚：删除刚迁入的目标库与备份，旧库和旧附属文件保持原位。
    pub fn rollback(self) {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let mut p = self.target_db.as_os_str().to_os_string();
            p.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(p));
        }
        let _ = std::fs::remove_dir_all(&self.backup_dir);
    }
}

fn sidecar_path(db: &Path, suffix: &str) -> PathBuf {
    let mut s = db.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

fn validate_regular_source(path: &Path) -> anyhow::Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    let meta = std::fs::symlink_metadata(path)?;
    anyhow::ensure!(meta.is_file(), "旧数据库文件不是普通文件: {}", path.display());
    anyhow::ensure!(
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0,
        "旧数据库文件是重解析点，拒绝迁移: {}",
        path.display()
    );
    Ok(())
}

fn copy_exclusive(src: &Path, dst: &Path) -> anyhow::Result<()> {
    validate_regular_source(src)?;
    let mut input = std::fs::File::open(src)?;
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(dst)?;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 { break; }
        out.write_all(&buf[..n])?;
    }
    out.sync_all()?;
    Ok(())
}

fn unique_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}", std::process::id())
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn table_counts(conn: &rusqlite::Connection) -> anyhow::Result<Vec<TableCount>> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?;
    let names: Vec<String> = stmt.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
    let mut out = Vec::new();
    for name in names {
        let sql = format!("SELECT COUNT(*) FROM {}", quote_ident(&name));
        let rows: i64 = conn.query_row(&sql, [], |r| r.get(0))?;
        out.push(TableCount { table: name, rows });
    }
    Ok(out)
}

fn verify_sqlite_file(path: &Path, checkpoint: bool) -> anyhow::Result<Vec<TableCount>> {
    let flags = if checkpoint {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
    } | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
        | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = rusqlite::Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    anyhow::ensure!(integrity == "ok", "旧数据库完整性校验失败: {integrity}");
    if checkpoint {
        let mode: String = conn.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
        anyhow::ensure!(mode.eq_ignore_ascii_case("delete"), "旧数据库无法切回 DELETE 日志模式: {mode}");
    }
    let counts = table_counts(&conn)?;
    drop(conn);
    // 检查点后不应再残留 WAL/SHM；残留文件交给调用方清理
    Ok(counts)
}

fn same_counts(a: &[TableCount], b: &[TableCount]) -> bool {
    a == b
}

/// 在服务已停止、目标目录已受保护后执行迁移准备。目标库已有非空数据时跳过（不覆盖）。
pub fn prepare_legacy_migration(
    target_db: &Path,
    legacy_db: &Path,
) -> anyhow::Result<Option<PreparedMigration>> {
    if target_db.exists() {
        let len = std::fs::symlink_metadata(target_db)?.len();
        if len > 0 {
            return Ok(None);
        }
    }
    if !legacy_db.exists() {
        return Ok(None);
    }
    validate_regular_source(legacy_db)?;
    let dir = target_db
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow::anyhow!("目标数据库缺少目录"))?;
    std::fs::create_dir_all(dir)?;
    let mut legacy_sidecars = Vec::new();
    for suffix in ["-wal", "-shm", "-journal"] {
        let p = sidecar_path(legacy_db, suffix);
        if p.exists() {
            validate_regular_source(&p)?;
            legacy_sidecars.push(p);
        }
    }
    // 先完整备份旧库及其附属文件，任何失败都保留旧库原位
    let suffix = unique_suffix();
    let backup_dir = dir.join("backups").join(format!("migration-{suffix}"));
    std::fs::create_dir_all(&backup_dir)?;
    let cleanup_backup = |dir: &Path| { let _ = std::fs::remove_dir_all(dir); };
    let backup_db = backup_dir.join("stutter.db");
    if let Err(e) = copy_exclusive(legacy_db, &backup_db) {
        cleanup_backup(&backup_dir);
        return Err(e);
    }
    for sidecar in &legacy_sidecars {
        let name = sidecar.file_name().unwrap_or_default();
        if let Err(e) = copy_exclusive(sidecar, &backup_dir.join(name)) {
            cleanup_backup(&backup_dir);
            return Err(e);
        }
    }

    let tmp_db = dir.join(format!(".migration-{suffix}.db"));
    let tmp_wal = sidecar_path(&tmp_db, "-wal");
    let tmp_result = (|| -> anyhow::Result<Vec<TableCount>> {
        copy_exclusive(legacy_db, &tmp_db)?;
        let legacy_wal = sidecar_path(legacy_db, "-wal");
        if legacy_wal.exists() {
            copy_exclusive(&legacy_wal, &tmp_wal)?;
        }
        let expected = verify_sqlite_file(&tmp_db, true)?;
        Ok(expected)
    })();
    let expected = match tmp_result {
        Ok(counts) => counts,
        Err(e) => {
            for p in [&tmp_db, &tmp_wal] {
                let _ = std::fs::remove_file(p);
            }
            cleanup_backup(&backup_dir);
            return Err(e);
        }
    };
    let _ = std::fs::remove_file(&tmp_wal);
    // 目标为空或不存在：移除空占位再原子改名
    if target_db.exists() {
        std::fs::remove_file(target_db)?;
    }
    if let Err(e) = std::fs::rename(&tmp_db, target_db) {
        let _ = std::fs::remove_file(&tmp_db);
        cleanup_backup(&backup_dir);
        return Err(e.into());
    }
    // 迁移后再次校验目标库完整性与记录数完全一致
    let verify = verify_sqlite_file(target_db, false).and_then(|actual| {
        if same_counts(&expected, &actual) {
            Ok(())
        } else {
            anyhow::bail!("迁移后记录数不一致")
        }
    });
    if let Err(e) = verify {
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let _ = std::fs::remove_file(sidecar_path(target_db, suffix));
        }
        cleanup_backup(&backup_dir);
        return Err(e);
    }
    Ok(Some(PreparedMigration {
        target_db: target_db.to_path_buf(),
        legacy_db: legacy_db.to_path_buf(),
        legacy_sidecars,
        backup_dir,
        expected_counts: expected,
    }))
}

/// 在常见旧位置查找便携数据库：当前 exe 目录、旧 LocalAppData 副本目录，以及旧 config.toml 相对路径。
fn legacy_db_candidates(exe_dir: &Path) -> Vec<PathBuf> {
    let mut candidates = vec![exe_dir.join("stutter.db")];
    if let Some(lad) = std::env::var_os("LOCALAPPDATA") {
        candidates.push(PathBuf::from(lad).join("FindStutter").join("stutter.db"));
    }
    for ancestor in exe_dir.ancestors() {
        let cfg = ancestor.join("config.toml");
        if let Ok(content) = std::fs::read_to_string(&cfg)
            && let Ok(parsed) = toml::from_str::<crate::types::Config>(&content)
        {
            let p = Path::new(&parsed.storage.db_path);
            if p.is_relative() {
                candidates.push(ancestor.join(p));
            } else {
                candidates.push(p.to_path_buf());
            }
            break;
        }
    }
    candidates
}

pub fn find_legacy_db(exe_dir: &Path, target_db: &Path) -> Option<PathBuf> {
    legacy_db_candidates(exe_dir).into_iter().find(|p| {
        !crate::security::paths_eq_ci(p, target_db)
            && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
    })
}

pub fn verify_migrated_history(target_db: &Path, expected: &[TableCount]) -> anyhow::Result<()> {
    let actual = verify_sqlite_file(target_db, false)?;
    for exp in expected {
        let Some(found) = actual.iter().find(|c| c.table == exp.table) else {
            anyhow::bail!("迁移后缺少表 {}", exp.table);
        };
        anyhow::ensure!(
            found.rows >= exp.rows,
            "表 {} 记录数减少（期望至少 {}，实际 {}）",
            exp.table,
            exp.rows,
            found.rows
        );
    }
    Ok(())
}

/// 启动后验证运行实例确实写入同一数据库（有心跳），且迁移历史记录没有减少。
pub fn verify_service_database(
    target_db: &Path,
    expected: Option<&[TableCount]>,
) -> anyhow::Result<()> {
    let conn = rusqlite::Connection::open_with_flags(
        target_db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
            | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
            | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(std::time::Duration::from_secs(2))?;
    let has_heartbeat: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='service_heartbeat'",
        [],
        |r| r.get(0),
    )?;
    anyhow::ensure!(has_heartbeat > 0, "运行实例尚未写入数据库心跳表");
    let hb: i64 = conn.query_row("SELECT COUNT(*) FROM service_heartbeat", [], |r| r.get(0))?;
    anyhow::ensure!(hb > 0, "运行实例数据库心跳为空");
    if let Some(expected) = expected {
        let actual = table_counts(&conn)?;
        for exp in expected {
            let Some(found) = actual.iter().find(|c| c.table == exp.table) else {
                anyhow::bail!("迁移后缺少表 {}", exp.table);
            };
            anyhow::ensure!(
                found.rows >= exp.rows,
                "表 {} 记录数减少（期望至少 {}，实际 {}）",
                exp.table,
                exp.rows,
                found.rows
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fs_mig_{tag}_{}", unique_suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_legacy_db(path: &Path, rows: i64) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch("CREATE TABLE stutter_events(id INTEGER PRIMARY KEY, timestamp TEXT, duration_ms INTEGER); CREATE TABLE samples(timestamp TEXT, cpu_usage REAL); CREATE TABLE usage_context_events(ts_ms INTEGER);").unwrap();
        for i in 0..rows {
            conn.execute("INSERT INTO stutter_events(timestamp,duration_ms) VALUES(?1,?2)", rusqlite::params![format!("2026-12-26T00:00:{i:02}Z"), 120 + i]).unwrap();
            conn.execute("INSERT INTO samples(timestamp,cpu_usage) VALUES(?1,?2)", rusqlite::params![format!("2026-12-26T00:00:{i:02}Z"), 12.5]).unwrap();
            conn.execute("INSERT INTO usage_context_events(ts_ms) VALUES(?1)", [1_700_000_000_000i64 + i]).unwrap();
        }
    }

    #[test]
    fn migration_preserves_history_and_finalize_cleans_legacy() {
        let dir = temp_dir("ok");
        let legacy = dir.join("legacy").join("stutter.db");
        std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        make_legacy_db(&legacy, 5);
        let target = dir.join("protected").join("stutter.db");
        let prepared = prepare_legacy_migration(&target, &legacy).unwrap().expect("migrated");
        assert_eq!(prepared.expected_counts.iter().find(|c| c.table == "stutter_events").unwrap().rows, 5);
        assert!(target.exists());
        verify_migrated_history(&target, &prepared.expected_counts).unwrap();
        let backup_db = prepared.backup_dir.join("stutter.db");
        assert!(backup_db.exists());
        prepared.finalize();
        assert!(!legacy.exists());
        assert!(backup_db.exists());
        assert!(target.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_legacy_fails_without_touching_target_then_retry_succeeds() {
        let dir = temp_dir("corrupt");
        let legacy = dir.join("legacy.db");
        std::fs::write(&legacy, b"not a sqlite database").unwrap();
        let target = dir.join("protected").join("stutter.db");
        assert!(prepare_legacy_migration(&target, &legacy).is_err());
        assert!(!target.exists(), "失败后目标库不得残留");
        assert!(legacy.exists(), "失败后旧库必须保留");
        std::fs::remove_file(&legacy).unwrap();
        make_legacy_db(&legacy, 3);
        let prepared = prepare_legacy_migration(&target, &legacy).unwrap().expect("retry migrated");
        assert_eq!(prepared.expected_counts.iter().find(|c| c.table == "stutter_events").unwrap().rows, 3);
        verify_migrated_history(&target, &prepared.expected_counts).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_removes_target_and_keeps_legacy() {
        let dir = temp_dir("rollback");
        let legacy = dir.join("legacy.db");
        make_legacy_db(&legacy, 2);
        let target = dir.join("protected").join("stutter.db");
        let prepared = prepare_legacy_migration(&target, &legacy).unwrap().expect("migrated");
        let backup = prepared.backup_dir.clone();
        prepared.rollback();
        assert!(!target.exists());
        assert!(!backup.exists());
        assert!(legacy.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_lookup_finds_exe_dir_db_and_skips_target() {
        let root = temp_dir("legacy_lookup");
        let exe_dir = root.join("portable");
        std::fs::create_dir_all(&exe_dir).unwrap();
        let legacy = exe_dir.join("stutter.db");
        make_legacy_db(&legacy, 1);
        let target = root.join("protected").join("stutter.db");
        assert_eq!(find_legacy_db(&exe_dir, &target), Some(legacy.clone()));
        assert_ne!(find_legacy_db(&exe_dir, &legacy), Some(legacy));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_candidates_include_config_relative_db() {
        let root = temp_dir("legacy_cfg");
        let mut cfg = crate::types::Config::default();
        cfg.storage.db_path = "old/data.db".into();
        std::fs::write(root.join("config.toml"), toml::to_string(&cfg).unwrap()).unwrap();
        let exe_dir = root.join("bin");
        std::fs::create_dir_all(&exe_dir).unwrap();
        let candidates = legacy_db_candidates(&exe_dir);
        assert!(candidates.iter().any(|p| p == &root.join("old").join("data.db")), "{candidates:?}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
