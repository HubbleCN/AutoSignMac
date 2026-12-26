use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Policy {
    pub hours: i64,
    pub scan: i64,
    pub retry: i64,
    pub threshold: i64,
    pub autostart: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRow {
    pub udid: String,
    pub core_id: String,
    pub name: String,
    pub model: String,
    pub os_version: String,
    pub pairing_state: String,
    pub transport_type: String,
    pub online: bool,
    pub locked: Option<bool>,
    pub hidden: bool,
    pub last_seen: i64,
    pub last_error: String,
    pub created: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LibraryItem {
    pub hash: String,
    pub name: String,
    pub bundle: String,
    pub version: String,
    pub build: String,
    pub extensions: i64,
    pub size: u64,
    pub created: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRow {
    pub id: i64,
    pub name: String,
    pub bundle_id: String,
    pub signed_bundle_id: String,
    pub ipa_hash: String,
    pub device_udid: String,
    pub team_id: String,
    pub identity_sha1: String,
    pub expires: i64,
    pub enabled: bool,
    pub profile_uuid: String,
    pub status: String,
    pub last_signed: i64,
    pub last_installed: i64,
    pub last_error: String,
    pub xcode_project: String,
    pub xcode_scheme: String,
    pub xcode_config: String,
    pub last_built: i64,
    pub created: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobRow {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub app_id: Option<i64>,
    pub state: String,
    pub reason: String,
    pub attempts: i64,
    pub next_retry: i64,
    pub created: i64,
    pub ended: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventRow {
    pub id: i64,
    pub job_id: i64,
    pub state: String,
    pub ts: i64,
    pub reason: String,
}

pub struct Store {
    db_path: PathBuf,
    conn: Connection,
    _access: Option<fs::File>,
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Store {
    /// Open (or create) the AutoSignMac SQLite database in WAL mode.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        fs::create_dir_all(dir)?;
        let access = Self::access_file(dir)?;
        access.try_lock_shared().map_err(|_| std::io::Error::other("正在恢复备份，请稍后再试"))?;
        Self::open_locked(dir, Some(access))
    }

    pub(crate) fn access_file(dir: &Path) -> std::io::Result<fs::File> {
        fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
            .open(dir.join(".store.lock"))
    }

    pub(crate) fn open_locked(dir: &Path, access: Option<fs::File>) -> Result<Self, StoreError> {
        let db_path = dir.join("autosign.sqlite3");
        let conn = Connection::open(&db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let store = Self { db_path, conn, _access: access };
        store.migrate()?;
        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Create a consistent SQLite online backup snapshot at `dest`.
    pub fn snapshot_to(&self, dest: &Path) -> Result<(), StoreError> {
        let mut out_conn = Connection::open(dest)?;
        let backup = rusqlite::backup::Backup::new(&self.conn, &mut out_conn)?;
        backup.run_to_completion(5, std::time::Duration::from_millis(50), None)?;
        Ok(())
    }

    fn migrate(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                hours INTEGER NOT NULL DEFAULT 72,
                scan INTEGER NOT NULL DEFAULT 30,
                retry INTEGER NOT NULL DEFAULT 30,
                threshold INTEGER NOT NULL DEFAULT 5,
                autostart INTEGER NOT NULL DEFAULT 0
            );

            INSERT OR IGNORE INTO policy (id, hours, scan, retry, threshold, autostart)
            VALUES (1, 72, 30, 30, 5, 0);

            CREATE TABLE IF NOT EXISTS devices (
                udid TEXT PRIMARY KEY,
                core_id TEXT NOT NULL DEFAULT '',
                name TEXT NOT NULL DEFAULT '',
                model TEXT NOT NULL DEFAULT '',
                os_version TEXT NOT NULL DEFAULT '',
                pairing_state TEXT NOT NULL DEFAULT '',
                transport_type TEXT NOT NULL DEFAULT '',
                online INTEGER NOT NULL DEFAULT 0,
                locked INTEGER,
                hidden INTEGER NOT NULL DEFAULT 0,
                last_seen INTEGER NOT NULL DEFAULT 0,
                last_error TEXT NOT NULL DEFAULT '',
                created INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS library (
                hash TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                bundle TEXT NOT NULL,
                version TEXT NOT NULL DEFAULT '',
                build TEXT NOT NULL DEFAULT '',
                extensions INTEGER NOT NULL DEFAULT 0,
                size INTEGER NOT NULL DEFAULT 0,
                created INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS apps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                bundle_id TEXT NOT NULL,
                signed_bundle_id TEXT NOT NULL,
                ipa_hash TEXT NOT NULL,
                device_udid TEXT NOT NULL,
                team_id TEXT NOT NULL,
                identity_sha1 TEXT NOT NULL,
                expires INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                profile_uuid TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                last_signed INTEGER NOT NULL DEFAULT 0,
                last_installed INTEGER NOT NULL DEFAULT 0,
                last_error TEXT NOT NULL DEFAULT '',
                xcode_project TEXT NOT NULL DEFAULT '',
                xcode_scheme TEXT NOT NULL DEFAULT '',
                xcode_config TEXT NOT NULL DEFAULT 'Release',
                last_built INTEGER NOT NULL DEFAULT 0,
                created INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'renew',
                app_id INTEGER,
                state TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_retry INTEGER NOT NULL DEFAULT 0,
                created INTEGER NOT NULL,
                ended INTEGER
            );

            CREATE INDEX IF NOT EXISTS jobs_open_app ON jobs(app_id, id DESC) WHERE ended IS NULL;
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id INTEGER NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
                state TEXT NOT NULL,
                ts INTEGER NOT NULL,
                reason TEXT NOT NULL DEFAULT ''
            );
            ",
        )?;
        // Idempotent schema upgrades for existing databases
        let _ = self.conn.execute(
            "ALTER TABLE devices ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0",
            [],
        );
        for ddl in [
            "ALTER TABLE apps ADD COLUMN xcode_project TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE apps ADD COLUMN xcode_scheme TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE apps ADD COLUMN xcode_config TEXT NOT NULL DEFAULT 'Release'",
            "ALTER TABLE apps ADD COLUMN last_built INTEGER NOT NULL DEFAULT 0",
        ] {
            let _ = self.conn.execute(ddl, []);
        }
        Ok(())
    }

    pub fn get_policy(&self) -> Result<Policy, StoreError> {
        let row = self.conn.query_row(
            "SELECT hours, scan, retry, threshold, autostart FROM policy WHERE id = 1",
            [],
            |r| {
                Ok(Policy {
                    hours: r.get(0)?,
                    scan: r.get(1)?,
                    retry: r.get(2)?,
                    threshold: r.get(3)?,
                    autostart: r.get::<_, i64>(4)? != 0,
                })
            },
        )?;
        Ok(row)
    }

    pub fn update_policy(&self, policy: &Policy) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE policy SET hours = ?1, scan = ?2, retry = ?3, threshold = ?4, autostart = ?5 WHERE id = 1",
            params![
                policy.hours,
                policy.scan,
                policy.retry,
                policy.threshold,
                if policy.autostart { 1 } else { 0 },
            ],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_device(
        &self,
        udid: &str,
        core_id: &str,
        name: &str,
        model: &str,
        os_version: &str,
        pairing_state: &str,
        transport_type: &str,
        online: bool,
        locked: Option<bool>,
        last_error: &str,
        ts: i64,
    ) -> Result<(), StoreError> {
        let locked_val: Option<i64> = locked.map(|b| if b { 1 } else { 0 });
        self.conn.execute(
            "
            INSERT INTO devices (
                udid, core_id, name, model, os_version, pairing_state, transport_type,
                online, locked, last_seen, last_error, created
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?10)
            ON CONFLICT(udid) DO UPDATE SET
                core_id = ?2,
                name = ?3,
                model = ?4,
                os_version = ?5,
                pairing_state = ?6,
                transport_type = ?7,
                online = ?8,
                locked = ?9,
                last_seen = CASE WHEN ?8 = 1 THEN ?10 ELSE last_seen END,
                last_error = ?11
            ",
            params![
                udid,
                core_id,
                name,
                model,
                os_version,
                pairing_state,
                transport_type,
                if online { 1 } else { 0 },
                locked_val,
                ts,
                last_error,
            ],
        )?;
        Ok(())
    }

    fn query_devices(&self, sql: &str) -> Result<Vec<DeviceRow>, StoreError> {
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt
            .query_map([], |r| {
                let locked_int: Option<i64> = r.get(8)?;
                Ok(DeviceRow {
                    udid: r.get(0)?,
                    core_id: r.get(1)?,
                    name: r.get(2)?,
                    model: r.get(3)?,
                    os_version: r.get(4)?,
                    pairing_state: r.get(5)?,
                    transport_type: r.get(6)?,
                    online: r.get::<_, i64>(7)? != 0,
                    locked: locked_int.map(|v| v != 0),
                    hidden: r.get::<_, i64>(9)? != 0,
                    last_seen: r.get(10)?,
                    last_error: r.get(11)?,
                    created: r.get(12)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceRow>, StoreError> {
        self.query_devices(
            "SELECT udid, core_id, name, model, os_version, pairing_state, transport_type,
                    online, locked, hidden, last_seen, last_error, created
             FROM devices WHERE hidden = 0 ORDER BY created DESC",
        )
    }

    pub fn list_hidden_devices(&self) -> Result<Vec<DeviceRow>, StoreError> {
        self.query_devices(
            "SELECT udid, core_id, name, model, os_version, pairing_state, transport_type,
                    online, locked, hidden, last_seen, last_error, created
             FROM devices WHERE hidden = 1 ORDER BY created DESC",
        )
    }

    pub fn list_all_devices(&self) -> Result<Vec<DeviceRow>, StoreError> {
        self.query_devices(
            "SELECT udid, core_id, name, model, os_version, pairing_state, transport_type,
                    online, locked, hidden, last_seen, last_error, created
             FROM devices ORDER BY created DESC",
        )
    }

    pub fn set_device_hidden(&self, udid: &str, hidden: bool) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE devices SET hidden = ?1 WHERE UPPER(udid) = UPPER(?2)",
            params![if hidden { 1 } else { 0 }, udid],
        )?;
        Ok(())
    }

    pub fn get_device(&self, udid: &str) -> Result<Option<DeviceRow>, StoreError> {
        Ok(self
            .list_all_devices()?
            .into_iter()
            .find(|d| d.udid.eq_ignore_ascii_case(udid)))
    }

    pub fn upsert_library_item(&self, item: &LibraryItem) -> Result<(), StoreError> {
        self.conn.execute(
            "
            INSERT INTO library (hash, name, bundle, version, build, extensions, size, created)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(hash) DO UPDATE SET
                name = ?2, bundle = ?3, version = ?4, build = ?5, extensions = ?6, size = ?7, created = ?8
            ",
            params![
                item.hash,
                item.name,
                item.bundle,
                item.version,
                item.build,
                item.extensions,
                item.size as i64,
                item.created,
            ],
        )?;
        Ok(())
    }

    pub fn list_library(&self) -> Result<Vec<LibraryItem>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT hash, name, bundle, version, build, extensions, size, created FROM library ORDER BY created DESC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LibraryItem {
                    hash: r.get(0)?,
                    name: r.get(1)?,
                    bundle: r.get(2)?,
                    version: r.get(3)?,
                    build: r.get(4)?,
                    extensions: r.get(5)?,
                    size: r.get::<_, i64>(6)? as u64,
                    created: r.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn delete_library_item(&self, hash: &str) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM library WHERE hash = ?1", params![hash])?;
        Ok(())
    }

    /// Remove older unreferenced library entries for `bundle_id`, keeping `keep_hash`
    /// and any hash still referenced by a managed app. Returns removed hashes.
    pub fn prune_unreferenced_library_by_bundle(
        &self,
        bundle_id: &str,
        keep_hash: &str,
    ) -> Result<Vec<String>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT hash FROM library
             WHERE bundle = ?1
               AND hash != ?2
               AND hash NOT IN (SELECT ipa_hash FROM apps WHERE ipa_hash != '')",
        )?;
        let stale = stmt
            .query_map(params![bundle_id, keep_hash], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if !stale.is_empty() {
            self.conn.execute(
                "DELETE FROM library
                 WHERE bundle = ?1
                   AND hash != ?2
                   AND hash NOT IN (SELECT ipa_hash FROM apps WHERE ipa_hash != '')",
                params![bundle_id, keep_hash],
            )?;
        }
        Ok(stale)
    }

    /// Across all bundles, keep the newest entry per bundle plus any entry still
    /// referenced by a managed app. Returns removed hashes.
    pub fn prune_duplicate_library_items(&self) -> Result<Vec<String>, StoreError> {
        let referenced: HashSet<String> = {
            let mut stmt = self
                .conn
                .prepare("SELECT DISTINCT ipa_hash FROM apps WHERE ipa_hash != ''")?;
            stmt.query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<HashSet<_>, _>>()?
        };

        let rows: Vec<(String, String)> = {
            let mut stmt = self
                .conn
                .prepare("SELECT hash, bundle FROM library ORDER BY created DESC, rowid DESC")?;
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?
        };

        let mut seen_bundles: HashSet<String> = HashSet::new();
        let mut stale = Vec::new();
        for (hash, bundle) in rows {
            let is_newest = seen_bundles.insert(bundle);
            if !is_newest && !referenced.contains(&hash) {
                stale.push(hash);
            }
        }
        for hash in &stale {
            self.delete_library_item(hash)?;
        }
        Ok(stale)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_app(
        &self,
        name: &str,
        bundle_id: &str,
        signed_bundle_id: &str,
        ipa_hash: &str,
        device_udid: &str,
        team_id: &str,
        identity_sha1: &str,
        enabled: bool,
        ts: i64,
    ) -> Result<i64, StoreError> {
        self.conn.execute(
            "
            INSERT INTO apps (
                name, bundle_id, signed_bundle_id, ipa_hash, device_udid,
                team_id, identity_sha1, enabled, created
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            ",
            params![
                name,
                bundle_id,
                signed_bundle_id,
                ipa_hash,
                device_udid,
                team_id,
                identity_sha1,
                if enabled { 1 } else { 0 },
                ts,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_apps(&self) -> Result<Vec<AppRow>, StoreError> {
        self.query_apps("ORDER BY expires ASC, id ASC", [])
    }

    fn query_apps(&self, filter: &str, args: impl rusqlite::Params) -> Result<Vec<AppRow>, StoreError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id, name, bundle_id, signed_bundle_id, ipa_hash, device_udid,
                    team_id, identity_sha1, expires, enabled, profile_uuid, status,
                    last_signed, last_installed, last_error,
                    xcode_project, xcode_scheme, xcode_config, last_built, created
             FROM apps {filter}",
        ))?;
        let rows = stmt
            .query_map(args, |r| {
                Ok(AppRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    bundle_id: r.get(2)?,
                    signed_bundle_id: r.get(3)?,
                    ipa_hash: r.get(4)?,
                    device_udid: r.get(5)?,
                    team_id: r.get(6)?,
                    identity_sha1: r.get(7)?,
                    expires: r.get(8)?,
                    enabled: r.get::<_, i64>(9)? != 0,
                    profile_uuid: r.get(10)?,
                    status: r.get(11)?,
                    last_signed: r.get(12)?,
                    last_installed: r.get(13)?,
                    last_error: r.get(14)?,
                    xcode_project: r.get(15)?,
                    xcode_scheme: r.get(16)?,
                    xcode_config: r.get(17)?,
                    last_built: r.get(18)?,
                    created: r.get(19)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn set_app_xcode_source(
        &self,
        app_id: i64,
        project: &str,
        scheme: &str,
        config: &str,
    ) -> Result<(), StoreError> {
        let cfg = if config.trim().is_empty() {
            "Release"
        } else {
            config.trim()
        };
        self.conn.execute(
            "UPDATE apps SET xcode_project = ?1, xcode_scheme = ?2, xcode_config = ?3 WHERE id = ?4",
            params![project.trim(), scheme.trim(), cfg, app_id],
        )?;
        Ok(())
    }

    /// Publish a build only while it still owns the job. Delete stale files after commit.
    pub fn finish_build(
        &self,
        job_id: i64,
        app_id: i64,
        item: &LibraryItem,
        name: Option<&str>,
        signed_bundle: Option<&str>,
    ) -> Result<Option<Vec<String>>, StoreError> {
        let tx = self.begin_write()?;
        if !self.is_current_build(job_id, app_id)? {
            return Ok(None);
        }
        self.upsert_library_item(item)?;
        self.update_app_after_build(app_id, name, &item.bundle, signed_bundle, &item.hash, item.created)?;
        let stale = self.prune_unreferenced_library_by_bundle(&item.bundle, &item.hash)?;
        let reason = format!("已编译 {} ({})，等待签名并保数据覆盖安装…", item.version, item.build);
        self.update_job(job_id, "queued", &reason, 0, 0, None, item.created)?;
        tx.commit()?;
        Ok(Some(stale))
    }

    pub fn fail_build(&self, job_id: i64, app_id: i64, msg: &str, ts: i64) -> Result<bool, StoreError> {
        let tx = self.begin_write()?;
        if !self.is_current_build(job_id, app_id)? {
            return Ok(false);
        }
        self.update_job(job_id, "failed", msg, 1, 0, Some(ts), ts)?;
        self.update_app_error(app_id, "failed", msg)?;
        tx.commit()?;
        Ok(true)
    }

    pub fn is_current_build(&self, job_id: i64, app_id: i64) -> Result<bool, StoreError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM jobs WHERE id = ?1 AND app_id = ?2
             AND state = 'building' AND ended IS NULL)",
            params![job_id, app_id], |r| r.get(0),
        )?)
    }

    pub fn update_app_after_build(
        &self,
        app_id: i64,
        name: Option<&str>,
        bundle_id: &str,
        signed_bundle_id: Option<&str>,
        ipa_hash: &str,
        built_ts: i64,
    ) -> Result<(), StoreError> {
        let Some(existing) = self.get_app(app_id)? else {
            return Err(StoreError::Db(rusqlite::Error::QueryReturnedNoRows));
        };
        let next_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(existing.name.as_str());
        let next_signed = signed_bundle_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(if existing.signed_bundle_id.is_empty() {
                bundle_id
            } else {
                existing.signed_bundle_id.as_str()
            });
        self.conn.execute(
            "UPDATE apps
             SET name = ?1, bundle_id = ?2, signed_bundle_id = ?3, ipa_hash = ?4,
                 last_built = ?5, last_error = ''
             WHERE id = ?6",
            params![next_name, bundle_id, next_signed, ipa_hash, built_ts, app_id],
        )?;
        Ok(())
    }

    pub fn get_app(&self, app_id: i64) -> Result<Option<AppRow>, StoreError> {
        Ok(self.query_apps("WHERE id = ?1", [app_id])?.pop())
    }

    pub fn find_app_by_device_and_bundle(
        &self,
        device_udid: &str,
        signed_bundle_id: &str,
    ) -> Result<Option<AppRow>, StoreError> {
        Ok(self.list_apps()?.into_iter().find(|a| {
            a.device_udid.eq_ignore_ascii_case(device_udid)
                && a.signed_bundle_id.eq_ignore_ascii_case(signed_bundle_id)
        }))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_app_deployment(
        &self,
        app_id: i64,
        name: &str,
        bundle_id: &str,
        ipa_hash: &str,
        team_id: &str,
        identity_sha1: &str,
        enabled: bool,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE apps
             SET name = ?1, bundle_id = ?2, ipa_hash = ?3, team_id = ?4,
                 identity_sha1 = ?5, enabled = ?6, last_error = ''
             WHERE id = ?7",
            params![
                name,
                bundle_id,
                ipa_hash,
                team_id,
                identity_sha1,
                if enabled { 1 } else { 0 },
                app_id,
            ],
        )?;
        Ok(())
    }

    pub fn list_apps_by_ipa_hash(&self, ipa_hash: &str) -> Result<Vec<AppRow>, StoreError> {
        Ok(self
            .list_apps()?
            .into_iter()
            .filter(|a| a.ipa_hash == ipa_hash)
            .collect())
    }

    pub fn update_app_verified(
        &self,
        app_id: i64,
        profile_uuid: &str,
        expires: i64,
        ts: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE apps SET profile_uuid = ?1, expires = ?2, status = 'verified', last_signed = ?3, last_installed = ?3, last_error = '' WHERE id = ?4",
            params![profile_uuid, expires, ts, app_id],
        )?;
        Ok(())
    }

    pub fn update_app_error(&self, app_id: i64, status: &str, err: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE apps SET status = ?1, last_error = ?2 WHERE id = ?3",
            params![status, err, app_id],
        )?;
        Ok(())
    }

    pub fn set_app_enabled(&self, app_id: i64, enabled: bool) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE apps SET enabled = ?1 WHERE id = ?2",
            params![if enabled { 1 } else { 0 }, app_id],
        )?;
        Ok(())
    }

    pub fn delete_app(&self, app_id: i64) -> Result<(), StoreError> {
        self.conn
            .execute("DELETE FROM apps WHERE id = ?1", params![app_id])?;
        Ok(())
    }

    pub fn begin_write(&self) -> Result<Transaction<'_>, StoreError> {
        Ok(Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?)
    }

    pub fn recover_startup_jobs(&self, ts: i64) -> Result<(), StoreError> {
        let tx = self.begin_write()?;
        // Older versions incorrectly marked suspended jobs as finished.
        self.conn.execute(
            "UPDATE jobs SET ended = NULL, next_retry = 0
             WHERE state IN ('auth', 'paused') AND ended IS NOT NULL
             AND id IN (SELECT MAX(id) FROM jobs GROUP BY app_id)
             AND app_id IN (SELECT id FROM apps WHERE status IN ('auth', 'paused'))", [],
        )?;
        for job in self.open_jobs(None)? {
            if job.state == "building" {
                let reason = "上次编译中断，请重新编译";
                self.update_job(job.id, "failed", reason, job.attempts, 0, Some(ts), ts)?;
                if let Some(id) = job.app_id {
                    self.update_app_error(id, "failed", reason)?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn create_job(
        &self,
        name: &str,
        kind: &str,
        app_id: Option<i64>,
        state: &str,
        reason: &str,
        ts: i64,
    ) -> Result<i64, StoreError> {
        self.conn.execute(
            "INSERT INTO jobs (name, kind, app_id, state, reason, attempts, next_retry, created)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, ?6)",
            params![name, kind, app_id, state, reason, ts],
        )?;
        let id = self.conn.last_insert_rowid();
        self.record_event(id, state, reason, ts)?;
        Ok(id)
    }

    pub fn update_job(
        &self,
        job_id: i64,
        state: &str,
        reason: &str,
        attempts: i64,
        next_retry: i64,
        ended: Option<i64>,
        ts: i64,
    ) -> Result<(), StoreError> {
        let tx = self.conn.is_autocommit().then(|| self.begin_write()).transpose()?;
        let changed = self.conn.execute(
            "UPDATE jobs SET state = ?1, reason = ?2, attempts = ?3, next_retry = ?4, ended = ?5 WHERE id = ?6 AND ended IS NULL",
            params![state, reason, attempts, next_retry, ended, job_id],
        )?;
        if changed > 0 {
            self.record_event(job_id, state, reason, ts)?;
        }
        if let Some(tx) = tx { tx.commit()?; }
        Ok(())
    }

    pub fn record_event(
        &self,
        job_id: i64,
        state: &str,
        reason: &str,
        ts: i64,
    ) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO events (job_id, state, ts, reason) VALUES (?1, ?2, ?3, ?4)",
            params![job_id, state, ts, reason],
        )?;
        Ok(())
    }

    pub fn list_jobs(&self) -> Result<Vec<JobRow>, StoreError> {
        self.query_jobs("ORDER BY id DESC", [])
    }

    pub fn open_jobs(&self, app_id: Option<i64>) -> Result<Vec<JobRow>, StoreError> {
        match app_id {
            Some(id) => self.query_jobs("WHERE ended IS NULL AND app_id = ?1 ORDER BY id DESC", [id]),
            None => self.query_jobs("WHERE ended IS NULL ORDER BY id DESC", []),
        }
    }

    fn query_jobs(&self, filter: &str, args: impl rusqlite::Params) -> Result<Vec<JobRow>, StoreError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT id, name, kind, app_id, state, reason, attempts, next_retry, created, ended FROM jobs {filter}"
        ))?;
        let rows = stmt
            .query_map(args, |r| {
                Ok(JobRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    kind: r.get(2)?,
                    app_id: r.get(3)?,
                    state: r.get(4)?,
                    reason: r.get(5)?,
                    attempts: r.get(6)?,
                    next_retry: r.get(7)?,
                    created: r.get(8)?,
                    ended: r.get(9)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn list_events(&self) -> Result<Vec<EventRow>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, job_id, state, ts, reason FROM events ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(EventRow {
                    id: r.get(0)?,
                    job_id: r.get(1)?,
                    state: r.get(2)?,
                    ts: r.get(3)?,
                    reason: r.get(4)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn is_job_open(&self, job_id: i64) -> Result<bool, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT ended IS NULL FROM jobs WHERE id = ?1")?;
        let mut rows = stmt.query(params![job_id])?;
        match rows.next()? {
            Some(row) => Ok(row.get::<_, i64>(0)? != 0),
            None => Ok(false),
        }
    }

    pub fn has_open_job_for_app(&self, app_id: i64) -> Result<bool, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(1) FROM jobs WHERE app_id = ?1 AND ended IS NULL",
            params![app_id],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    /// Enqueue a manual deploy/renew/upgrade job for `app_id`, cancelling any previous open
    /// job(s) for that app first so the new request always supersedes earlier runs.
    pub fn enqueue_manual_job(
        &self,
        app_id: i64,
        kind: &str,
        reason: &str,
        ts: i64,
    ) -> Result<i64, StoreError> {
        let Some(app) = self.get_app(app_id)? else {
            return Err(StoreError::Db(rusqlite::Error::QueryReturnedNoRows));
        };
        let tx = self.begin_write()?;
        let cancel_reason = match kind {
            "build" => "已有新的编译任务，旧任务自动取消",
            "upgrade" => "已有新的升级任务，旧任务自动取消",
            "deploy" => "已有新的部署任务，旧任务自动取消",
            _ => "已有新的续签任务，旧任务自动取消",
        };
        self.cancel_open_jobs_for_app_with_reason(app_id, cancel_reason, ts)?;
        let state = if kind == "build" { "building" } else { "queued" };
        let id = self.create_job(&app.name, kind, Some(app_id), state, reason, ts)?;
        tx.commit()?;
        Ok(id)
    }

    /// Reset a paused/auth/offline/locked/retry job back to `queued` so the scheduler runs it immediately.
    pub fn resume_job(&self, job_id: i64, ts: i64) -> Result<(), StoreError> {
        let tx = self.begin_write()?;
        let Some(job) = self.query_jobs("WHERE id = ?1 AND ended IS NULL", [job_id])?.pop() else {
            return Ok(());
        };
        if matches!(
            job.state.as_str(),
            "paused" | "auth" | "offline" | "locked" | "retry"
        ) {
            self.update_job(job_id, "queued", "用户手动恢复任务，等待立即执行", 0, 0, None, ts)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Clear `next_retry` on waiting `offline` / `locked` jobs (optionally scoped to one device UDID)
    /// so the scheduler re-checks them immediately on the next tick.
    pub fn wake_waiting_jobs(&self, udid_filter: Option<&str>) -> Result<usize, StoreError> {
        let changed = match udid_filter {
            Some(udid) => self.conn.execute(
                "UPDATE jobs
                 SET next_retry = 0
                 WHERE ended IS NULL
                   AND state IN ('offline', 'locked')
                   AND next_retry > 0
                   AND app_id IN (SELECT id FROM apps WHERE UPPER(device_udid) = UPPER(?1))",
                params![udid],
            )?,
            None => self.conn.execute(
                "UPDATE jobs
                 SET next_retry = 0
                 WHERE ended IS NULL
                   AND state IN ('offline', 'locked')
                   AND next_retry > 0",
                [],
            )?,
        };
        Ok(changed)
    }

    /// Return the earliest `next_retry` timestamp among active waiting jobs, or `Some(0)` if
    /// any job is queued to run immediately.
    pub fn soonest_retry_ts(&self) -> Result<Option<i64>, StoreError> {
        let ts: Option<i64> = self.conn.query_row(
            "SELECT MIN(CASE WHEN state = 'queued' OR next_retry <= 0 THEN 0 ELSE next_retry END)
             FROM jobs
             WHERE ended IS NULL
               AND state IN ('queued', 'offline', 'locked', 'retry')",
            [],
            |r| r.get(0),
        )?;
        Ok(ts)
    }

    /// Mark an open job as cancelled.
    pub fn cancel_job(&self, job_id: i64, ts: i64) -> Result<(), StoreError> {
        let tx = self.begin_write()?;
        let Some(job) = self.query_jobs("WHERE id = ?1 AND ended IS NULL", [job_id])?.pop() else {
            return Ok(());
        };
        self.update_job(job_id, "cancelled", "用户已取消任务", job.attempts, 0, Some(ts), ts)?;
        tx.commit()?;
        Ok(())
    }

    /// Cancel all open jobs belonging to `app_id` with an explicit reason.
    pub fn cancel_open_jobs_for_app_with_reason(
        &self,
        app_id: i64,
        reason: &str,
        ts: i64,
    ) -> Result<usize, StoreError> {
        let open_ids: Vec<(i64, i64)> = self
            .open_jobs(Some(app_id))?
            .into_iter()
            .map(|j| (j.id, j.attempts))
            .collect();
        let count = open_ids.len();
        for (job_id, attempts) in open_ids {
            self.update_job(job_id, "cancelled", reason, attempts, 0, Some(ts), ts)?;
        }
        Ok(count)
    }

    /// Cancel all open jobs belonging to `app_id` (used when unbinding a managed app).
    pub fn cancel_open_jobs_for_app(&self, app_id: i64, ts: i64) -> Result<usize, StoreError> {
        self.cancel_open_jobs_for_app_with_reason(app_id, "应用已解绑，任务自动取消", ts)
    }

    /// Delete all finished jobs (and cascade-delete their timeline events).
    pub fn clear_finished_jobs(&self) -> Result<usize, StoreError> {
        let n = self
            .conn
            .execute("DELETE FROM jobs WHERE ended IS NOT NULL", [])?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_restores_only_the_latest_legacy_pause() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let app = store.insert_app("App", "a", "a", "h", "u", "t", "s", true, 1).unwrap();
        let old = store.enqueue_manual_job(app, "renew", "old", 2).unwrap();
        store.update_job(old, "auth", "expired", 0, 0, Some(3), 3).unwrap();
        let latest = store.enqueue_manual_job(app, "renew", "latest", 4).unwrap();
        store.update_job(latest, "paused", "error", 5, 9, Some(5), 5).unwrap();
        store.update_app_error(app, "paused", "error").unwrap();
        store.recover_startup_jobs(6).unwrap();
        store.resume_job(old, 7).unwrap();
        assert!(!store.is_job_open(old).unwrap());
        assert!(store.is_job_open(latest).unwrap());
        assert_eq!(store.soonest_retry_ts().unwrap(), None);
        store.resume_job(latest, 8).unwrap();
        assert_eq!(store.soonest_retry_ts().unwrap(), Some(0));
    }

    #[test]
    fn superseded_and_interrupted_builds_cannot_publish() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let app = store.insert_app("App", "a", "a", "old", "u", "t", "s", true, 1).unwrap();
        let first = store.enqueue_manual_job(app, "build", "first", 2).unwrap();
        let second = store.enqueue_manual_job(app, "build", "second", 3).unwrap();
        let item = LibraryItem {
            hash: "new".into(), name: "App".into(), bundle: "a".into(),
            version: "1".into(), build: "2".into(), extensions: 0, size: 1, created: 4,
        };
        store.update_job(first, "building", "late", 0, 0, None, 4).unwrap();
        assert!(!store.fail_build(first, app, "late error", 4).unwrap());
        assert_eq!(store.finish_build(first, app, &item, None, None).unwrap(), None);
        assert!(store.list_library().unwrap().is_empty());
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        store.recover_startup_jobs(5).unwrap();
        assert!(!store.is_job_open(second).unwrap());
        assert_eq!(store.get_app(app).unwrap().unwrap().ipa_hash, "old");
        let latest = store.enqueue_manual_job(app, "build", "third", 6).unwrap();
        assert!(store.finish_build(latest, app, &item, None, None).unwrap().is_some());
        assert_eq!(store.get_app(app).unwrap().unwrap().ipa_hash, "new");
        let jobs = store.open_jobs(Some(app)).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].state, "queued");
    }

    #[test]
    fn store_full_crud_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();

        let p = store.get_policy().unwrap();
        assert_eq!(p.hours, 72);
        let updated = Policy {
            hours: 48,
            scan: 15,
            retry: 10,
            threshold: 3,
            autostart: true,
        };
        store.update_policy(&updated).unwrap();
        assert_eq!(store.get_policy().unwrap(), updated);

        store
            .upsert_device("UDID1", "CORE1", "iPhone", "iPhone 16 Pro", "27.3", "paired", "localNetwork", true, Some(false), "", 1000)
            .unwrap();
        assert_eq!(store.list_devices().unwrap().len(), 1);
        assert!(store.list_hidden_devices().unwrap().is_empty());

        // Hide device -> stays hidden across subsequent upsert/refresh
        store.set_device_hidden("udid1", true).unwrap();
        assert!(store.list_devices().unwrap().is_empty());
        assert_eq!(store.list_hidden_devices().unwrap().len(), 1);
        store
            .upsert_device("UDID1", "CORE1", "iPhone", "iPhone 16 Pro", "27.3", "paired", "localNetwork", false, None, "", 2000)
            .unwrap();
        assert!(store.list_devices().unwrap().is_empty());
        assert_eq!(store.list_hidden_devices().unwrap().len(), 1);

        // Restore device -> visible again
        store.set_device_hidden("UDID1", false).unwrap();
        assert_eq!(store.list_devices().unwrap().len(), 1);
        assert!(store.list_hidden_devices().unwrap().is_empty());

        let app_id = store
            .insert_app("Demo", "com.demo", "com.demo.s", "hash1", "UDID1", "TEAM1", "SHA1", true, 1000)
            .unwrap();
        let job_id = store
            .create_job("Demo", "renew", Some(app_id), "queued", "start", 1000)
            .unwrap();
        assert!(store.has_open_job_for_app(app_id).unwrap());
        store
            .update_job(job_id, "verified", "done", 1, 0, Some(1020), 1020)
            .unwrap();
        assert!(!store.has_open_job_for_app(app_id).unwrap());
        assert_eq!(store.list_events().unwrap().len(), 2);

        // Find by device + signed_bundle_id, upgrade in place, check IPA reference protection
        assert!(store.find_app_by_device_and_bundle("udid1", "com.demo.s").unwrap().is_some());
        assert_eq!(store.list_apps_by_ipa_hash("hash1").unwrap().len(), 1);
        store
            .update_app_deployment(app_id, "Demo v2", "com.demo", "hash2", "TEAM2", "SHA2", true)
            .unwrap();
        assert!(store.list_apps_by_ipa_hash("hash1").unwrap().is_empty());
        assert_eq!(store.list_apps_by_ipa_hash("hash2").unwrap().len(), 1);
        assert_eq!(store.get_app(app_id).unwrap().unwrap().name, "Demo v2");

        // Bind Xcode source and update after build
        store
            .set_app_xcode_source(app_id, "/tmp/Demo.xcodeproj", "Demo", "Release")
            .unwrap();
        let bound = store.get_app(app_id).unwrap().unwrap();
        assert_eq!(bound.xcode_project, "/tmp/Demo.xcodeproj");
        assert_eq!(bound.xcode_scheme, "Demo");
        assert_eq!(bound.xcode_config, "Release");
        store
            .update_app_after_build(app_id, Some("Demo v3"), "com.demo", None, "hash3", 1025)
            .unwrap();
        let rebuilt = store.get_app(app_id).unwrap().unwrap();
        assert_eq!(rebuilt.ipa_hash, "hash3");
        assert_eq!(rebuilt.last_built, 1025);
        assert_eq!(rebuilt.name, "Demo v3");

        // Cancel open jobs on unbind and clear finished jobs
        let open_id = store
            .create_job("Demo v2", "upgrade", Some(app_id), "queued", "up", 1030)
            .unwrap();
        assert_eq!(store.cancel_open_jobs_for_app(app_id, 1040).unwrap(), 1);
        assert!(store
            .list_jobs()
            .unwrap()
            .into_iter()
            .find(|j| j.id == open_id)
            .unwrap()
            .ended
            .is_some());
        assert_eq!(store.clear_finished_jobs().unwrap(), 2);
        assert!(store.list_jobs().unwrap().is_empty());
        assert!(store.list_events().unwrap().is_empty());
    }

    #[test]
    fn prune_library_keeps_latest_and_referenced_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.sqlite3")).unwrap();

        let mk = |hash: &str, bundle: &str, created: i64| LibraryItem {
            hash: hash.to_string(),
            name: "Demo".to_string(),
            bundle: bundle.to_string(),
            version: "1.0.0".to_string(),
            build: "1".to_string(),
            extensions: 0,
            size: 1024,
            created,
        };
        store.upsert_library_item(&mk("h1", "com.demo.app", 100)).unwrap();
        store.upsert_library_item(&mk("h2", "com.demo.app", 200)).unwrap();
        store.upsert_library_item(&mk("h3", "com.demo.app", 300)).unwrap();
        store.upsert_library_item(&mk("ho", "com.other.app", 150)).unwrap();

        let app_id = store
            .insert_app("Demo", "com.demo.app", "com.demo.app", "h1", "DEV1", "T1", "S1", true, 100)
            .unwrap();

        // h2 is unreferenced and older; h1 is referenced; h3 is keep_hash; ho is another bundle
        let removed = store
            .prune_unreferenced_library_by_bundle("com.demo.app", "h3")
            .unwrap();
        assert_eq!(removed, vec!["h2"]);

        // Re-upserting an existing hash refreshes its created timestamp
        store.upsert_library_item(&mk("h3", "com.demo.app", 400)).unwrap();
        let h3_ts = store
            .list_library()
            .unwrap()
            .into_iter()
            .find(|i| i.hash == "h3")
            .unwrap()
            .created;
        assert_eq!(h3_ts, 400);

        // Once app upgrades to h3, h1 becomes unreferenced duplicate and gets pruned
        store
            .update_app_deployment(app_id, "Demo", "com.demo.app", "h3", "T1", "S1", true)
            .unwrap();
        let dup_removed = store.prune_duplicate_library_items().unwrap();
        assert_eq!(dup_removed, vec!["h1"]);

        let remaining: Vec<String> = store.list_library().unwrap().into_iter().map(|i| i.hash).collect();
        assert_eq!(remaining, vec!["h3", "ho"]);
    }

    #[test]
    fn enqueue_manual_job_cancels_previous_open_jobs_before_creating_new() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.sqlite3")).unwrap();
        let app_id = store
            .insert_app("Demo", "com.demo", "com.demo", "h1", "DEV1", "T1", "S1", true, 100)
            .unwrap();

        let j_locked = store
            .create_job("Demo", "renew", Some(app_id), "locked", "设备已锁屏", 100)
            .unwrap();
        let j_queued = store
            .create_job("Demo", "renew", Some(app_id), "queued", "等待执行", 110)
            .unwrap();
        let j_building = store
            .create_job("Demo", "build", Some(app_id), "building", "正在编译", 120)
            .unwrap();

        let j_new = store
            .enqueue_manual_job(app_id, "renew", "用户手动触发续签", 200)
            .unwrap();
        assert!(j_new > j_building);
        assert!(!store.is_job_open(j_locked).unwrap());
        assert!(!store.is_job_open(j_queued).unwrap());
        assert!(!store.is_job_open(j_building).unwrap());
        assert!(store.is_job_open(j_new).unwrap());

        for old_id in [j_locked, j_queued, j_building] {
            let old = store
                .list_jobs()
                .unwrap()
                .into_iter()
                .find(|j| j.id == old_id)
                .unwrap();
            assert_eq!(old.state, "cancelled");
            assert!(old.ended.is_some());
            assert!(old.reason.contains("新"));
        }

        let cur = store
            .list_jobs()
            .unwrap()
            .into_iter()
            .find(|j| j.id == j_new)
            .unwrap();
        assert_eq!(cur.state, "queued");
        assert!(cur.ended.is_none());
    }
}
