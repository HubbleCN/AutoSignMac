use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use thiserror::Error;

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid key length: expected {KEY_LEN} bytes, got {0}")]
    InvalidKeyLength(usize),
    #[error("ciphertext too short")]
    CiphertextTooShort,
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption failed (wrong key, wrong AAD, or corrupted data)")]
    DecryptFailed,
}

/// Load existing 32-byte `storage.key` from `dir`, or atomically create a new one with mode 0600.
pub fn ensure_storage_key(dir: &Path) -> Result<[u8; KEY_LEN], CryptoError> {
    fs::create_dir_all(dir)?;
    let path = dir.join("storage.key");
    if path.exists() {
        let bytes = fs::read(&path)?;
        if bytes.len() != KEY_LEN {
            return Err(CryptoError::InvalidKeyLength(bytes.len()));
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }

    let mut key = [0u8; KEY_LEN];
    rand::thread_rng().fill_bytes(&mut key);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path)?;
    file.write_all(&key)?;
    file.sync_all()?;
    Ok(key)
}

/// Encrypt plaintext using AES-256-GCM. Output layout: `[12-byte nonce][ciphertext + 16-byte tag]`.
pub fn encrypt_bytes(
    plaintext: &[u8],
    key: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::EncryptFailed)?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::EncryptFailed)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt AES-256-GCM blob produced by [`encrypt_bytes`].
pub fn decrypt_bytes(
    blob: &[u8],
    key: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if blob.len() < NONCE_LEN + 16 {
        return Err(CryptoError::CiphertextTooShort);
    }
    let (nonce_bytes, ct) = blob.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::DecryptFailed)?;
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| CryptoError::DecryptFailed)
}

/// Mask a device UDID for safe display/logging while preserving prefix and suffix.
pub fn mask_udid(udid: &str) -> String {
    let trimmed = udid.trim();
    if trimmed.len() <= 10 {
        return "••••".to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let head: String = chars[..chars.len().min(8)].iter().collect();
    let tail: String = chars[chars.len().saturating_sub(4)..].iter().collect();
    format!("{head}••••{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes_gcm_roundtrip_and_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let key = ensure_storage_key(dir.path()).unwrap();
        let key2 = ensure_storage_key(dir.path()).unwrap();
        assert_eq!(key, key2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join("storage.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let secret = b"apple-session-token-payload";
        let aad = b"account:1";
        let enc = encrypt_bytes(secret, &key, aad).unwrap();
        assert_ne!(&enc[NONCE_LEN..], secret);

        let dec = decrypt_bytes(&enc, &key, aad).unwrap();
        assert_eq!(dec, secret);

        // Wrong AAD must fail
        assert!(decrypt_bytes(&enc, &key, b"account:2").is_err());

        // Tampered ciphertext must fail
        let mut tampered = enc.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_bytes(&tampered, &key, aad).is_err());

        // Short blob must fail
        assert!(decrypt_bytes(b"short", &key, aad).is_err());
    }

    #[test]
    fn udid_masking() {
        assert_eq!(
            mask_udid("00008140-0011223344556677"),
            "00008140••••6677"
        );
        assert_eq!(mask_udid("123456"), "••••");
    }
}
