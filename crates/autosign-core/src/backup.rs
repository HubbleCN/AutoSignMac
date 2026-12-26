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
                if let Ok(rd) = fs::read_dir(state_dir) {
                    for e in rd.filter_map(Result::ok) {
                        let p = e.path();
                        if p.extension().and_then(|s| s.to_str()) == Some("enc") {
                            if let (Some(fname), Ok(data)) = (p.file_name(), fs::read(&p)) {
                                v.push((fname.to_string_lossy().into_owned(), data));
                            }
                        }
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
        extracted.insert(name, data);
    }

    let manifest_raw = extracted
        .remove("manifest.json")
        .ok_or_else(|| BackupError::Invalid("备份缺少 manifest.json".to_string()))?;
    let manifest: Manifest = serde_json::from_slice(&manifest_raw)
        .map_err(|e| BackupError::Invalid(format!("manifest 解析失败: {e}")))?;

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
    if key_data.len() != 32 {
        return Err(BackupError::Invalid("storage.key 长度无效".to_string()));
    }

    // Save pre-restore emergency snapshot if existing DB is present
    if state_dir.join("autosign.sqlite3").is_file() && state_dir.join("storage.key").is_file() {
        let backups_dir = state_dir.join("backups");
        fs::create_dir_all(&backups_dir)?;
        let existing_store = Store::open(state_dir)?;
        let snap = export_backup(&existing_store, state_dir, passphrase, false)?;
        let snap_path = backups_dir.join(format!("pre-restore-{}.asb", crate::store::unix_now()));
        fs::write(snap_path, snap)?;
    }

    fs::create_dir_all(state_dir)?;
    fs::write(state_dir.join("autosign.sqlite3"), db_data)?;
    write_secret_file(&state_dir.join("storage.key"), key_data)?;

    let mut restored_ipas = 0usize;
    for (name, data) in &extracted {
        if name.ends_with(".enc") {
            fs::write(state_dir.join(name), data)?;
            restored_ipas += 1;
        }
    }
    Ok(restored_ipas)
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
    fn backup_export_and_restore_roundtrip() {
        let src = tempfile::tempdir().unwrap();
        let store = Store::open(src.path()).unwrap();
        let _ = store.insert_app("App1", "com.a", "com.a", "h1", "U1", "T1", "S1", true, 100);
        fs::write(src.path().join("deadbeef.enc"), b"encrypted-ipa-data").unwrap();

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
            fs::read(dst.path().join("deadbeef.enc")).unwrap(),
            b"encrypted-ipa-data"
        );
        let restored_store = Store::open(dst.path()).unwrap();
        assert_eq!(restored_store.list_apps().unwrap().len(), 1);
    }
}
