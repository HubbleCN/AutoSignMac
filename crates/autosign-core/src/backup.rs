use crate::crypto::{decrypt_bytes, encrypt_bytes, ensure_storage_key};
use crate::store::Store;
use scrypt::{scrypt, Params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::Path;
use thiserror::Error;
use zip::write::SimpleFileOptions;
use zip::{ZipArchive, ZipWriter};

const MAGIC: &[u8; 8] = b"ASBKP002";
const SALT_LEN: usize = 16;
const MIN_PASS_LEN: usize = 8;
const SCRYPT_LOG_N: u8 = 14;
const SCRYPT_R: u32 = 8;
const SCRYPT_P: u32 = 1;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("store error: {0}")]
    Store(#[from] crate::store::StoreError),
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
    #[error("backup error: {0}")]
    Invalid(String),
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    version: u32,
    include_ipas: bool,
    files: HashMap<String, String>,
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], BackupError> {
    if passphrase.len() < MIN_PASS_LEN || passphrase.len() > 256 {
        return Err(BackupError::Invalid("备份口令长度必须为 8 至 256 位".to_string()));
    }
    let params = Params::new(SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P, 32)
        .map_err(|_| BackupError::Invalid("scrypt 参数无效".to_string()))?;
    let mut key = [0u8; 32];
    scrypt(passphrase.as_bytes(), salt, &params, &mut key)
        .map_err(|_| BackupError::Invalid("派生备份密钥失败".to_string()))?;
    Ok(key)
}

/// Export a mandatory passphrase-encrypted `.asb` backup (ASBKP002 = magic + salt + AES-256-GCM(zip)).
pub fn export_backup(
    store: &Store,
    state_dir: &Path,
    passphrase: &str,
    include_ipas: bool,
) -> Result<Vec<u8>, BackupError> {
    let key_bytes = ensure_storage_key(state_dir)?;
    let tmp_db = state_dir.join(format!("backup-snap-{}.sqlite3", uuid::Uuid::new_v4()));
    store.snapshot_to(&tmp_db)?;
    let db_bytes = fs::read(&tmp_db)?;
    let _ = fs::remove_file(&tmp_db);

    let mut files_meta = HashMap::new();
    let mut zip_buf = Vec::new();
    {
        let mut zw = ZipWriter::new(Cursor::new(&mut zip_buf));
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        let entries: Vec<(String, Vec<u8>)> = {
            let mut v = vec![
                ("autosign.sqlite3".to_string(), db_bytes),
                ("storage.key".to_string(), key_bytes.to_vec()),
            ];
            if include_ipas {
                for entry in fs::read_dir(state_dir)? {
                    let entry = entry?;
                    let p = entry.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("enc") {
                        v.push((entry.file_name().to_string_lossy().into_owned(), fs::read(p)?));
                    }
                }
            }
            v
        };

        for (name, data) in entries {
            let sha = hex::encode(Sha256::digest(&data));
            files_meta.insert(name.clone(), sha);
            zw.start_file(name, opts)?;
            zw.write_all(&data)?;
        }

        let manifest = Manifest {
            version: 2,
            include_ipas,
            files: files_meta,
        };
        let manifest_bytes =
            serde_json::to_vec(&manifest).map_err(|e| BackupError::Invalid(e.to_string()))?;
        zw.start_file("manifest.json", opts)?;
        zw.write_all(&manifest_bytes)?;
        zw.finish()?;
    }

    let mut salt = [0u8; SALT_LEN];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
    let enc_key = derive_key(passphrase, &salt)?;
    let sealed = encrypt_bytes(&zip_buf, &enc_key, MAGIC)?;

    let mut out = Vec::with_capacity(MAGIC.len() + SALT_LEN + sealed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Decrypt, verify SHA-256 manifest, save pre-restore emergency snapshot, and restore `.asb` into `state_dir`.
pub fn restore_backup(
    blob: &[u8],
    state_dir: &Path,
    passphrase: &str,
) -> Result<usize, BackupError> {
    if blob.len() < MAGIC.len() + SALT_LEN + 28 || &blob[..8] != MAGIC {
        return Err(BackupError::Invalid("无效的 .asb 加密备份文件".to_string()));
    }
    let salt = &blob[8..8 + SALT_LEN];
    let sealed = &blob[8 + SALT_LEN..];
    let enc_key = derive_key(passphrase, salt)?;
    let zip_bytes = decrypt_bytes(sealed, &enc_key, MAGIC)
        .map_err(|_| BackupError::Invalid("备份口令错误或备份文件已损坏".to_string()))?;

    let mut za = ZipArchive::new(Cursor::new(&zip_bytes))?;
    let mut extracted: HashMap<String, Vec<u8>> = HashMap::new();
    for i in 0..za.len() {
        let mut f = za.by_index(i)?;
        let name = f.name().to_string();
        if name.contains('/') || name.contains("..") {
            return Err(BackupError::Invalid("备份包含非法路径".to_string()));
        }
        let mut data = Vec::new();
        f.read_to_end(&mut data)?;
        if extracted.insert(name, data).is_some() {
            return Err(BackupError::Invalid("备份包含重复文件".into()));
        }
    }

    drop(za);
    drop(zip_bytes);
    let manifest_raw = extracted
        .remove("manifest.json")
        .ok_or_else(|| BackupError::Invalid("备份缺少 manifest.json".to_string()))?;
    let manifest: Manifest = serde_json::from_slice(&manifest_raw)
        .map_err(|e| BackupError::Invalid(format!("manifest 解析失败: {e}")))?;

    if manifest.version != 2 || manifest.files.len() != extracted.len() {
        return Err(BackupError::Invalid("备份版本或文件清单无效".into()));
    }
    for (name, expected_sha) in &manifest.files {
        let data = extracted
            .get(name)
            .ok_or_else(|| BackupError::Invalid(format!("备份缺少文件: {name}")))?;
        let actual_sha = hex::encode(Sha256::digest(data));
        if &actual_sha != expected_sha {
            return Err(BackupError::Invalid(format!("文件校验失败: {name}")));
        }
    }

    let db_data = extracted
        .get("autosign.sqlite3")
        .ok_or_else(|| BackupError::Invalid("备份缺少数据库文件".to_string()))?;
    let key_data = extracted
        .get("storage.key")
        .ok_or_else(|| BackupError::Invalid("备份缺少 storage.key".to_string()))?;
    let key: &[u8; 32] = key_data.as_slice().try_into()
        .map_err(|_| BackupError::Invalid("storage.key 长度无效".into()))?;

    fs::create_dir_all(state_dir)?;
    let dir = state_dir.canonicalize()?;
    let parent = dir.parent().ok_or_else(|| BackupError::Invalid("无效的数据目录".into()))?;
    let stage = tempfile::Builder::new().prefix(".autosign-restore-").tempdir_in(parent)?;
    let dest = stage.path();
    write_secret_file(&dest.join("autosign.sqlite3"), db_data)?;
    write_secret_file(&dest.join("storage.key"), key_data)?;
    let mut restored_ipas = 0;
    for (name, data) in &extracted {
        if let Some(hash) = name.strip_suffix(".enc") {
            let plain = decrypt_bytes(data, key, hash.as_bytes())?;
            if hex::encode(Sha256::digest(&plain)) != hash {
                return Err(BackupError::Invalid(format!("IPA 内容校验失败: {name}")));
            }
            write_secret_file(&dest.join(name), data)?;
            restored_ipas += 1;
        }
    }
    {
        let db = rusqlite::Connection::open(dest.join("autosign.sqlite3"))
            .map_err(crate::store::StoreError::from)?;
        let ok: bool = db.query_row(
            "SELECT (SELECT * FROM pragma_integrity_check LIMIT 1) = 'ok'
             AND (SELECT count(*) FROM sqlite_master WHERE type='table'
                  AND name IN ('apps','jobs','library','policy')) = 4", [], |r| r.get(0),
        ).map_err(crate::store::StoreError::from)?;
        if !ok {
            return Err(BackupError::Invalid("备份数据库完整性检查失败".into()));
        }
    }
    let staged = Store::open_locked(dest, None)?;
    staged.list_apps()?;
    staged.list_library()?;
    staged.recover_startup_jobs(crate::store::unix_now())?;
    drop(staged);

    // Keep the same lock inode across the directory exchange.
    let access = Store::access_file(&dir)?;
    access.try_lock().map_err(|_| BackupError::Invalid("数据正在使用，请稍后再试".into()))?;
    let same_key = dir.join("storage.key").is_file() && fs::read(dir.join("storage.key"))? == *key_data;
    drop(extracted);
    if !dir.join("autosign.sqlite3").is_file() && dir.join("storage.key").exists() && !same_key {
        return Err(BackupError::Invalid("本地数据库缺失，无法为现有密钥创建应急快照".into()));
    }
    if dir.join("autosign.sqlite3").is_file() {
        let current = Store::open_locked(&dir, None)?;
        let snapshot = export_backup(&current, &dir, passphrase, true)?;
        let backups = dir.join("backups");
        fs::create_dir_all(&backups)?;
        let name = format!("pre-restore-{}-{}.asb", crate::store::unix_now(), uuid::Uuid::new_v4());
        write_secret_file(&backups.join(name), &snapshot)?;
    }

    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let target = dest.join(&name);
        let text = name.to_string_lossy();
        if matches!(text.as_ref(), "autosign.sqlite3" | "autosign.sqlite3-wal" |
            "autosign.sqlite3-shm" | "autosign.sqlite3-journal" | "storage.key")
            || (text.ends_with(".enc") && (!same_key || target.exists())) {
            continue;
        }
        preserve_entry(&entry.path(), &target)?;
    }
    // This is the only commit point. On failure TempDir removes the staged copy.
    // After success it owns the previous directory, including obsolete WAL files.
    exchange_dirs(&dir, dest)?;
    Ok(restored_ipas)
}

fn preserve_entry(src: &Path, dst: &Path) -> std::io::Result<()> {
    let meta = src.symlink_metadata()?;
    if !meta.is_dir() {
        return fs::hard_link(src, dst);
    }
    fs::create_dir(dst)?;
    for child in fs::read_dir(src)? {
        let child = child?;
        preserve_entry(&child.path(), &dst.join(child.file_name()))?;
    }
    fs::set_permissions(dst, meta.permissions())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn exchange_dirs(a: &Path, b: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let a = CString::new(a.as_os_str().as_bytes())?;
    let b = CString::new(b.as_os_str().as_bytes())?;
    // SAFETY: both paths remain valid NUL-terminated strings for the syscall.
    #[cfg(target_os = "macos")]
    let rc = unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) };
    #[cfg(target_os = "linux")]
    let rc = unsafe {
        libc::renameat2(libc::AT_FDCWD, a.as_ptr(), libc::AT_FDCWD, b.as_ptr(), libc::RENAME_EXCHANGE)
    };
    if rc != 0 { return Err(std::io::Error::last_os_error()); }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn exchange_dirs(_: &Path, _: &Path) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

fn write_secret_file(path: &Path, data: &[u8]) -> Result<(), BackupError> {
    let mut f = File::create(path)?;
    f.write_all(data)?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_excludes_live_connections_and_preserves_emergency_snapshot() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let pass = "StrongPass123!";
        let incoming = Store::open(src.path()).unwrap();
        let blob = export_backup(&incoming, src.path(), pass, false).unwrap();
        let current = Store::open(dst.path()).unwrap();
        current.insert_app("Old", "a", "a", "h", "u", "t", "s", true, 1).unwrap();
        let key = ensure_storage_key(dst.path()).unwrap();
        let hash = hex::encode(Sha256::digest(b"old"));
        let file = format!("{hash}.enc");
        let data = encrypt_bytes(b"old", &key, hash.as_bytes()).unwrap();
        fs::write(dst.path().join(&file), &data).unwrap();
        let result = restore_backup(&blob, dst.path(), pass);
        assert!(matches!(result, Err(BackupError::Invalid(msg)) if msg.contains("正在使用")));
        assert_eq!(current.list_apps().unwrap()[0].name, "Old");
        assert_eq!(ensure_storage_key(dst.path()).unwrap(), key);
        assert_eq!(fs::read(dst.path().join(&file)).unwrap(), data);
        drop(current);
        assert_eq!(restore_backup(&blob, dst.path(), pass).unwrap(), 0);
        assert!(Store::open(dst.path()).unwrap().list_apps().unwrap().is_empty());
        assert!(!dst.path().join(&file).exists());
        let snap = fs::read_dir(dst.path().join("backups")).unwrap().next().unwrap().unwrap();
        let recovery = tempfile::tempdir().unwrap();
        assert_eq!(restore_backup(&fs::read(snap.path()).unwrap(), recovery.path(), pass).unwrap(), 1);
        assert_eq!(ensure_storage_key(recovery.path()).unwrap(), key);
        assert_eq!(fs::read(recovery.path().join(file)).unwrap(), data);
        assert_eq!(Store::open(recovery.path()).unwrap().list_apps().unwrap()[0].name, "Old");
    }

    #[test]
    fn backup_export_and_restore_roundtrip() {
        let src = tempfile::tempdir().unwrap();
        let store = Store::open(src.path()).unwrap();
        let _ = store.insert_app("App1", "com.a", "com.a", "h1", "U1", "T1", "S1", true, 100);
        let key = ensure_storage_key(src.path()).unwrap();
        let hash = hex::encode(Sha256::digest(b"ipa"));
        let encrypted = encrypt_bytes(b"ipa", &key, hash.as_bytes()).unwrap();
        let file = format!("{hash}.enc");
        fs::write(src.path().join(&file), &encrypted).unwrap();

        let blob = export_backup(&store, src.path(), "StrongPass123!", true).unwrap();
        assert!(blob.starts_with(MAGIC));

        // Wrong passphrase must fail
        let dst_bad = tempfile::tempdir().unwrap();
        assert!(restore_backup(&blob, dst_bad.path(), "WrongPass123!").is_err());

        // Correct passphrase restores DB, key, and encrypted IPA
        let dst = tempfile::tempdir().unwrap();
        let count = restore_backup(&blob, dst.path(), "StrongPass123!").unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            fs::read(dst.path().join(&file)).unwrap(),
            encrypted
        );
        let restored_store = Store::open(dst.path()).unwrap();
        assert_eq!(restored_store.list_apps().unwrap().len(), 1);
    }
}
