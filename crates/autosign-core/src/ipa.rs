use crate::crypto::{decrypt_bytes, encrypt_bytes, ensure_storage_key};
use crate::xcode::ProvisioningProfile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;
use zip::ZipArchive;

pub const MAX_IPA_BYTES: u64 = 256 * 1024 * 1024;
const MH_MAGIC_64: u32 = 0xFEED_FACF;
const FAT_MAGIC: u32 = 0xCAFE_BABE;
const FAT_CIGAM: u32 = 0xBEBA_FECA;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const LC_ENCRYPTION_INFO_64: u32 = 0x2C;

#[derive(Debug, Error)]
pub enum IpaError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("preflight failed: {0}")]
    Preflight(String),
    #[error("codesign failed: {0}")]
    Codesign(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionInfo {
    pub path: String,
    pub bundle_id: String,
    pub executable: String,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpaReport {
    pub hash: String,
    pub name: String,
    pub bundle_id: String,
    pub version: String,
    pub build: String,
    pub size: u64,
    pub extensions: Vec<ExtensionInfo>,
    pub encrypted: bool,
}

/// Inspect Mach-O 64-bit load commands to verify single-arch `arm64` and `cryptid == 0`.
pub fn check_macho_arm64_unencrypted(bytes: &[u8]) -> Result<bool, IpaError> {
    if bytes.len() < 32 {
        return Err(IpaError::Preflight("Mach-O 文件过短".to_string()));
    }
    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic_be == FAT_MAGIC || magic_be == FAT_CIGAM {
        return Err(IpaError::Preflight("暂不支持多架构 Fat 二进制，请使用单架构 arm64 IPA".to_string()));
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic != MH_MAGIC_64 {
        return Err(IpaError::Preflight("仅支持 64 位 Mach-O 二进制".to_string()));
    }
    let cputype = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if cputype != CPU_TYPE_ARM64 {
        return Err(IpaError::Preflight("仅支持 arm64 架构 iOS 应用".to_string()));
    }
    let ncmds = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]) as usize;
    let sizeofcmds = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) as usize;
    let mut offset = 32usize;
    let end = offset.saturating_add(sizeofcmds).min(bytes.len());

    let mut found_crypt = false;
    let mut cryptid = 0u32;

    for _ in 0..ncmds {
        if offset + 8 > end {
            break;
        }
        let cmd = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]);
        let cmdsize = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        if cmdsize < 8 || offset + cmdsize > end {
            return Err(IpaError::Preflight("Mach-O load command 越界".to_string()));
        }
        if cmd == LC_ENCRYPTION_INFO_64 && cmdsize >= 20 {
            found_crypt = true;
            cryptid = u32::from_le_bytes([
                bytes[offset + 16],
                bytes[offset + 17],
                bytes[offset + 18],
                bytes[offset + 19],
            ]);
            break;
        }
        offset += cmdsize;
    }

    if found_crypt && cryptid != 0 {
        return Err(IpaError::Preflight(
            "应用二进制已加密（cryptid != 0），无法重签".to_string(),
        ));
    }
    Ok(false)
}

/// Run read-only Mach-O & Info.plist preflight checks on an `.ipa` file.
pub fn preflight_ipa(ipa_path: &Path) -> Result<IpaReport, IpaError> {
    let meta = fs::metadata(ipa_path)?;
    if meta.len() == 0 || meta.len() > MAX_IPA_BYTES {
        return Err(IpaError::Preflight("IPA 文件为空或超过 256 MiB 限制".to_string()));
    }

    let mut hash_buf = Vec::new();
    File::open(ipa_path)?.read_to_end(&mut hash_buf)?;
    let hash = hex::encode(Sha256::digest(&hash_buf));

    let file = File::open(ipa_path)?;
    let mut zip = ZipArchive::new(file)?;

    // Locate unique top-level Payload/<Name>.app/Info.plist
    let mut app_dirs = Vec::new();
    for i in 0..zip.len() {
        let name = zip.by_index(i)?.name().to_string();
        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() == 3 && parts[0] == "Payload" && parts[1].ends_with(".app") && parts[2] == "Info.plist" {
            app_dirs.push(format!("Payload/{}", parts[1]));
        }
    }
    app_dirs.sort();
    app_dirs.dedup();
    if app_dirs.len() != 1 {
        return Err(IpaError::Preflight(format!(
            "IPA 必须包含唯一主包（检测到 {} 个）",
            app_dirs.len()
        )));
    }
    let app_prefix = &app_dirs[0];
    let info_bytes = read_zip_entry(&mut zip, &format!("{app_prefix}/Info.plist"))?;
    let info_val: plist::Value = plist::from_bytes(&info_bytes)
        .map_err(|e| IpaError::Preflight(format!("主 Info.plist 解析失败: {e}")))?;
    let info = info_val
        .as_dictionary()
        .ok_or_else(|| IpaError::Preflight("主 Info.plist 格式无效".to_string()))?;

    let bundle_id = dict_str(info, "CFBundleIdentifier")
        .ok_or_else(|| IpaError::Preflight("主 Info.plist 缺少 CFBundleIdentifier".to_string()))?;
    let exec_name = dict_str(info, "CFBundleExecutable")
        .ok_or_else(|| IpaError::Preflight("主 Info.plist 缺少 CFBundleExecutable".to_string()))?;
    let name = dict_str(info, "CFBundleDisplayName")
        .or_else(|| dict_str(info, "CFBundleName"))
        .unwrap_or_else(|| bundle_id.clone());
    let version = dict_str(info, "CFBundleShortVersionString").unwrap_or_else(|| "1.0".to_string());
    let build = dict_str(info, "CFBundleVersion").unwrap_or_else(|| "1".to_string());

    let main_bin = read_zip_entry(&mut zip, &format!("{app_prefix}/{exec_name}"))?;
    let encrypted = check_macho_arm64_unencrypted(&main_bin)?;

    // Inspect direct PlugIns/*.appex extensions
    let mut ext_dirs = Vec::new();
    for i in 0..zip.len() {
        let entry_name = zip.by_index(i)?.name().to_string();
        if let Some(rest) = entry_name.strip_prefix(&format!("{app_prefix}/PlugIns/")) {
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() == 2 && parts[0].ends_with(".appex") && parts[1] == "Info.plist" {
                ext_dirs.push(format!("{app_prefix}/PlugIns/{}", parts[0]));
            }
        }
    }
    ext_dirs.sort();
    ext_dirs.dedup();

    let mut extensions = Vec::new();
    for ext_dir in ext_dirs {
        let ext_info_bytes = read_zip_entry(&mut zip, &format!("{ext_dir}/Info.plist"))?;
        let ext_val: plist::Value = plist::from_bytes(&ext_info_bytes)
            .map_err(|e| IpaError::Preflight(format!("扩展 Info.plist 解析失败: {e}")))?;
        let ext_dict = ext_val
            .as_dictionary()
            .ok_or_else(|| IpaError::Preflight("扩展 Info.plist 格式无效".to_string()))?;
        let ext_bundle = dict_str(ext_dict, "CFBundleIdentifier")
            .ok_or_else(|| IpaError::Preflight("扩展缺少 CFBundleIdentifier".to_string()))?;
        let ext_exec = dict_str(ext_dict, "CFBundleExecutable")
            .ok_or_else(|| IpaError::Preflight("扩展缺少 CFBundleExecutable".to_string()))?;
        let ext_bin = read_zip_entry(&mut zip, &format!("{ext_dir}/{ext_exec}"))?;
        let ext_enc = check_macho_arm64_unencrypted(&ext_bin)?;
        extensions.push(ExtensionInfo {
            path: ext_dir,
            bundle_id: ext_bundle,
            executable: ext_exec,
            encrypted: ext_enc,
        });
    }

    Ok(IpaReport {
        hash,
        name,
        bundle_id,
        version,
        build,
        size: meta.len(),
        extensions,
        encrypted,
    })
}

/// Run preflight checks on an IPA, encrypt its raw bytes with AES-256-GCM using `storage.key`
/// (AAD = SHA-256 hex hash), and atomically write `{hash}.enc` with mode 0600 inside `state_dir`.
pub fn import_ipa_encrypted(ipa_path: &Path, state_dir: &Path) -> Result<IpaReport, IpaError> {
    let report = preflight_ipa(ipa_path)?;
    let key = ensure_storage_key(state_dir)?;
    let mut raw = Vec::new();
    File::open(ipa_path)?.read_to_end(&mut raw)?;
    let enc = encrypt_bytes(&raw, &key, report.hash.as_bytes())?;

    let dest = state_dir.join(format!("{}.enc", report.hash));
    let tmp = state_dir.join(format!("{}.{}.tmp", report.hash, uuid::Uuid::new_v4()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(&enc)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &dest)?;
    Ok(report)
}

/// Decrypt `{ipa_hash}.enc` from `state_dir` into `dest_path`, falling back to `{ipa_hash}.ipa`
/// for backwards compatibility with earlier CLI runs.
pub fn materialize_ipa_temp(
    ipa_hash: &str,
    state_dir: &Path,
    dest_path: &Path,
) -> Result<(), IpaError> {
    let enc_path = state_dir.join(format!("{ipa_hash}.enc"));
    if enc_path.is_file() {
        let key = ensure_storage_key(state_dir)?;
        let blob = fs::read(&enc_path)?;
        let plain = decrypt_bytes(&blob, &key, ipa_hash.as_bytes())?;
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(dest_path, plain)?;
        return Ok(());
    }

    let plain_path = state_dir.join(format!("{ipa_hash}.ipa"));
    if plain_path.is_file() {
        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&plain_path, dest_path)?;
        return Ok(());
    }

    Err(IpaError::Preflight(format!(
        "找不到本地 IPA 文件: {}",
        enc_path.display()
    )))
}

/// Remove `{ipa_hash}.enc`, `{ipa_hash}.ipa`, and cached icon files from `state_dir`.
pub fn delete_ipa_files(ipa_hash: &str, state_dir: &Path) {
    let _ = fs::remove_file(state_dir.join(format!("{ipa_hash}.enc")));
    let _ = fs::remove_file(state_dir.join(format!("{ipa_hash}.ipa")));
    let icons_dir = state_dir.join("icons");
    let _ = fs::remove_file(icons_dir.join(format!("{ipa_hash}.png")));
    let _ = fs::remove_file(icons_dir.join(format!("{ipa_hash}.none")));
}

struct TempIconDir(PathBuf);

impl Drop for TempIconDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Extract the highest-resolution primary app icon from an `.ipa` archive and normalize it
/// to a standard 128×128 RGBA PNG (converting Apple's proprietary CgBI format if present).
pub fn extract_ipa_icon(ipa_path: &Path) -> Result<Option<Vec<u8>>, IpaError> {
    let file = File::open(ipa_path)?;
    let mut zip = ZipArchive::new(file)?;

    // Locate unique top-level Payload/<Name>.app/Info.plist
    let mut app_prefix = None;
    for i in 0..zip.len() {
        let name = zip.by_index(i)?.name().to_string();
        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() == 3
            && parts[0] == "Payload"
            && parts[1].ends_with(".app")
            && parts[2] == "Info.plist"
        {
            app_prefix = Some(format!("Payload/{}", parts[1]));
            break;
        }
    }
    let Some(app_prefix) = app_prefix else {
        return Ok(None);
    };

    let info_bytes = read_zip_entry(&mut zip, &format!("{app_prefix}/Info.plist"))?;
    let info_val: plist::Value = plist::from_bytes(&info_bytes)
        .map_err(|e| IpaError::Preflight(format!("主 Info.plist 解析失败: {e}")))?;
    let mut prefixes: Vec<String> = Vec::new();
    if let Some(info) = info_val.as_dictionary() {
        for icons_key in ["CFBundleIcons", "CFBundleIcons~ipad"] {
            if let Some(arr) = info
                .get(icons_key)
                .and_then(plist::Value::as_dictionary)
                .and_then(|d| d.get("CFBundlePrimaryIcon"))
                .and_then(plist::Value::as_dictionary)
                .and_then(|d| d.get("CFBundleIconFiles"))
                .and_then(plist::Value::as_array)
            {
                for v in arr {
                    if let Some(s) = v.as_string().filter(|s| !s.is_empty()) {
                        prefixes.push(s.to_string());
                    }
                }
            }
        }
        if let Some(arr) = info
            .get("CFBundleIconFiles")
            .and_then(plist::Value::as_array)
        {
            for v in arr {
                if let Some(s) = v.as_string().filter(|s| !s.is_empty()) {
                    prefixes.push(s.to_string());
                }
            }
        }
        if let Some(s) = info.get("CFBundleIconFile").and_then(plist::Value::as_string) {
            if !s.is_empty() {
                prefixes.push(s.to_string());
            }
        }
    }

    let prefix_slash = format!("{app_prefix}/");
    let mut primary_candidates: Vec<(String, u64)> = Vec::new();
    let mut fallback_candidates: Vec<(String, u64)> = Vec::new();

    for i in 0..zip.len() {
        let entry = zip.by_index(i)?;
        let full_name = entry.name().to_string();
        let Some(fname) = full_name.strip_prefix(&prefix_slash) else {
            continue;
        };
        if fname.contains('/') || fname.is_empty() {
            continue;
        }
        let lower = fname.to_lowercase();
        let is_png = lower.ends_with(".png") || lower.starts_with("itunesartwork");
        if !is_png {
            continue;
        }
        let size = entry.size();
        let matched_prefix = prefixes.iter().any(|p| {
            let pl = p.to_lowercase();
            lower == pl
                || lower == format!("{pl}.png")
                || lower.starts_with(&format!("{pl}@"))
                || lower.starts_with(&format!("{pl}-"))
                || lower.starts_with(&pl)
        });
        if matched_prefix {
            primary_candidates.push((full_name, size));
        } else if lower.starts_with("appicon") || lower.starts_with("icon") {
            fallback_candidates.push((full_name, size));
        }
    }

    let mut candidates = if !primary_candidates.is_empty() {
        primary_candidates
    } else {
        fallback_candidates
    };
    if candidates.is_empty() {
        return Ok(None);
    }

    candidates.sort_by(|a, b| {
        let score = |(name, size): &(String, u64)| -> (u8, u8, u64) {
            let nl = name.to_lowercase();
            let scale = if nl.contains("@3x") {
                3
            } else if nl.contains("@2x") {
                2
            } else {
                1
            };
            let preferred_size = if nl.contains("60x60") || nl.contains("76x76") || nl.contains("83.5x83.5") {
                2
            } else if nl.contains("120") || nl.contains("180") || nl.contains("1024") {
                1
            } else {
                0
            };
            (scale, preferred_size, *size)
        };
        score(b).cmp(&score(a))
    });

    let chosen = candidates[0].0.clone();
    let raw_bytes = read_zip_entry(&mut zip, &chosen)?;
    Ok(normalize_icon_png(&raw_bytes))
}

fn normalize_icon_png(raw: &[u8]) -> Option<Vec<u8>> {
    let png_magic = b"\x89PNG\r\n\x1a\n";
    let tmp_dir = std::env::temp_dir().join(format!("autosign-icon-{}", uuid::Uuid::new_v4()));
    if fs::create_dir_all(&tmp_dir).is_err() {
        return None;
    }
    let _guard = TempIconDir(tmp_dir.clone());

    let raw_path = tmp_dir.join("raw.png");
    let reverted_path = tmp_dir.join("reverted.png");
    let final_path = tmp_dir.join("icon128.png");
    if fs::write(&raw_path, raw).is_err() {
        return None;
    }

    let is_cgbi = raw.len() > 16 && &raw[12..16] == b"CgBI";
    let source_for_sips = if is_cgbi {
        let ok = Command::new("/usr/bin/xcrun")
            .args(["-sdk", "iphoneos", "pngcrush", "-q", "-revert-iphone-optimizations"])
            .arg(&raw_path)
            .arg(&reverted_path)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok && reverted_path.is_file() {
            &reverted_path
        } else {
            &raw_path
        }
    } else {
        &raw_path
    };

    let sips_ok = Command::new("/usr/bin/sips")
        .args(["-Z", "128", "-s", "format", "png"])
        .arg(source_for_sips)
        .args(["--out"])
        .arg(&final_path)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    let out_bytes = if sips_ok && final_path.is_file() {
        fs::read(&final_path).ok()?
    } else {
        fs::read(source_for_sips).ok()?
    };

    if out_bytes.len() > 8 && &out_bytes[..8] == png_magic {
        Some(out_bytes)
    } else {
        None
    }
}

/// Persist an already-extracted icon PNG (or a `.none` sentinel) into `state_dir/icons/`.
pub fn save_cached_icon(ipa_hash: &str, state_dir: &Path, icon: Option<&[u8]>) {
    let icons_dir = state_dir.join("icons");
    let _ = fs::create_dir_all(&icons_dir);
    let png_path = icons_dir.join(format!("{ipa_hash}.png"));
    let none_path = icons_dir.join(format!("{ipa_hash}.none"));
    match icon {
        Some(bytes) => {
            let _ = fs::write(png_path, bytes);
            let _ = fs::remove_file(none_path);
        }
        None => {
            let _ = fs::write(none_path, b"");
            let _ = fs::remove_file(png_path);
        }
    }
}

/// Load a cached icon PNG for `ipa_hash`, or decrypt the stored IPA once to extract & cache it.
pub fn extract_or_load_cached_icon(ipa_hash: &str, state_dir: &Path) -> Option<Vec<u8>> {
    let icons_dir = state_dir.join("icons");
    let png_path = icons_dir.join(format!("{ipa_hash}.png"));
    if png_path.is_file() {
        return fs::read(&png_path).ok();
    }
    let none_path = icons_dir.join(format!("{ipa_hash}.none"));
    if none_path.is_file() {
        return None;
    }

    let tmp_dir = std::env::temp_dir().join(format!("autosign-ipa-ico-{}", uuid::Uuid::new_v4()));
    if fs::create_dir_all(&tmp_dir).is_err() {
        return None;
    }
    let _guard = TempIconDir(tmp_dir.clone());
    let tmp_ipa = tmp_dir.join("source.ipa");
    if materialize_ipa_temp(ipa_hash, state_dir, &tmp_ipa).is_err() {
        return None;
    }
    match extract_ipa_icon(&tmp_ipa) {
        Ok(Some(bytes)) => {
            save_cached_icon(ipa_hash, state_dir, Some(&bytes));
            Some(bytes)
        }
        Ok(None) => {
            save_cached_icon(ipa_hash, state_dir, None);
            None
        }
        Err(_) => None,
    }
}

fn read_zip_entry(zip: &mut ZipArchive<File>, name: &str) -> Result<Vec<u8>, IpaError> {
    let mut entry = zip
        .by_name(name)
        .map_err(|_| IpaError::Preflight(format!("IPA 缺少必要文件: {name}")))?;
    let mut buf = Vec::new();
    entry.read_to_end(&mut buf)?;
    Ok(buf)
}

fn dict_str(dict: &plist::Dictionary, key: &str) -> Option<String> {
    dict.get(key)
        .and_then(plist::Value::as_string)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

/// Unzip an IPA, rewrite bundle IDs/display name if requested, embed provisioning profiles,
/// sign all nested frameworks/dylibs/extensions/main bundle via macOS `/usr/bin/codesign`,
/// verify with `--verify --deep --strict`, and return the path to the signed `.app`.
#[allow(clippy::too_many_arguments)]
pub fn resign_ipa(
    ipa_path: &Path,
    work_dir: &Path,
    identity_sha1: &str,
    main_profile_bytes: &[u8],
    main_profile: &ProvisioningProfile,
    ext_profiles: &HashMap<String, (Vec<u8>, ProvisioningProfile)>,
    target_bundle_id: &str,
    display_name: Option<&str>,
) -> Result<PathBuf, IpaError> {
    if work_dir.exists() {
        fs::remove_dir_all(work_dir)?;
    }
    fs::create_dir_all(work_dir)?;

    let file = File::open(ipa_path)?;
    let mut zip = ZipArchive::new(file)?;
    zip.extract(work_dir)?;

    let payload = work_dir.join("Payload");
    let app_dir = fs::read_dir(&payload)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("app"))
        .ok_or_else(|| IpaError::Preflight("解压后未找到 Payload/*.app".to_string()))?;

    let main_info_path = app_dir.join("Info.plist");
    let mut main_info = plist::Value::from_file(&main_info_path)
        .map_err(|e| IpaError::Preflight(format!("读取 Info.plist 失败: {e}")))?
        .into_dictionary()
        .ok_or_else(|| IpaError::Preflight("Info.plist 顶层不是字典".to_string()))?;

    let orig_bundle = dict_str(&main_info, "CFBundleIdentifier").unwrap_or_default();
    main_info.insert(
        "CFBundleIdentifier".to_string(),
        plist::Value::String(target_bundle_id.to_string()),
    );
    if let Some(dn) = display_name.map(str::trim).filter(|s| !s.is_empty()) {
        main_info.insert(
            "CFBundleDisplayName".to_string(),
            plist::Value::String(dn.to_string()),
        );
    }
    plist::Value::Dictionary(main_info)
        .to_file_xml(&main_info_path)
        .map_err(|e| IpaError::Preflight(format!("写入 Info.plist 失败: {e}")))?;

    // Sign nested dylibs & frameworks first
    let frameworks_dir = app_dir.join("Frameworks");
    if frameworks_dir.is_dir() {
        for entry in fs::read_dir(&frameworks_dir)?.filter_map(Result::ok) {
            let p = entry.path();
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if ext == "framework" || ext == "dylib" {
                codesign_path(&p, identity_sha1, None)?;
            }
        }
    }

    // Sign PlugIns/*.appex extensions if present
    let plugins_dir = app_dir.join("PlugIns");
    if plugins_dir.is_dir() {
        for entry in fs::read_dir(&plugins_dir)?.filter_map(Result::ok) {
            let ext_path = entry.path();
            if ext_path.extension().and_then(|s| s.to_str()) != Some("appex") {
                continue;
            }
            let ext_info_path = ext_path.join("Info.plist");
            let mut ext_info = plist::Value::from_file(&ext_info_path)
                .map_err(|e| IpaError::Preflight(format!("读取扩展 Info.plist 失败: {e}")))?
                .into_dictionary()
                .ok_or_else(|| IpaError::Preflight("扩展 Info.plist 无效".to_string()))?;
            let orig_ext_bundle = dict_str(&ext_info, "CFBundleIdentifier").unwrap_or_default();
            let new_ext_bundle = if !orig_bundle.is_empty() && orig_ext_bundle.starts_with(&orig_bundle) {
                format!("{target_bundle_id}{}", &orig_ext_bundle[orig_bundle.len()..])
            } else {
                orig_ext_bundle.clone()
            };
            ext_info.insert(
                "CFBundleIdentifier".to_string(),
                plist::Value::String(new_ext_bundle.clone()),
            );
            plist::Value::Dictionary(ext_info)
                .to_file_xml(&ext_info_path)
                .map_err(|e| IpaError::Preflight(format!("写入扩展 Info.plist 失败: {e}")))?;

            let (raw_prof, prof_meta) = ext_profiles
                .get(&new_ext_bundle)
                .or_else(|| ext_profiles.get(&orig_ext_bundle))
                .ok_or_else(|| {
                    IpaError::Codesign(format!("缺少扩展描述文件: {new_ext_bundle}"))
                })?;
            fs::write(ext_path.join("embedded.mobileprovision"), raw_prof)?;
            let ent_path = work_dir.join(format!("ext-{}.entitlements", uuid::Uuid::new_v4()));
            fs::write(&ent_path, &prof_meta.entitlements_xml)?;
            codesign_path(&ext_path, identity_sha1, Some(&ent_path))?;
            let _ = fs::remove_file(&ent_path);
        }
    }

    // Embed main provisioning profile & sign main bundle
    fs::write(app_dir.join("embedded.mobileprovision"), main_profile_bytes)?;
    let main_ent_path = work_dir.join("main.entitlements");
    fs::write(&main_ent_path, &main_profile.entitlements_xml)?;
    codesign_path(&app_dir, identity_sha1, Some(&main_ent_path))?;
    let _ = fs::remove_file(&main_ent_path);

    // Strict verification
    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&app_dir)
        .output()?;
    if !verify.status.success() {
        return Err(IpaError::Codesign(format!(
            "签名校验失败: {}",
            String::from_utf8_lossy(&verify.stderr).trim()
        )));
    }
    Ok(app_dir)
}

fn codesign_path(path: &Path, sha1: &str, entitlements: Option<&Path>) -> Result<(), IpaError> {
    let mut cmd = Command::new("/usr/bin/codesign");
    cmd.args(["--force", "--sign", sha1, "--timestamp=none"]);
    if let Some(ent) = entitlements {
        cmd.arg("--entitlements").arg(ent);
    }
    cmd.arg(path);
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(IpaError::Codesign(format!(
            "{}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_macho(cputype: u32, cryptid: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        buf[4..8].copy_from_slice(&cputype.to_le_bytes());
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        buf[20..24].copy_from_slice(&24u32.to_le_bytes()); // sizeofcmds = 24
        buf[32..36].copy_from_slice(&LC_ENCRYPTION_INFO_64.to_le_bytes());
        buf[36..40].copy_from_slice(&24u32.to_le_bytes());
        buf[48..52].copy_from_slice(&cryptid.to_le_bytes());
        buf
    }

    #[test]
    fn macho_preflight_checks_arch_and_encryption() {
        assert_eq!(check_macho_arm64_unencrypted(&make_macho(CPU_TYPE_ARM64, 0)).unwrap(), false);
        assert!(check_macho_arm64_unencrypted(&make_macho(CPU_TYPE_ARM64, 1)).is_err());
        assert!(check_macho_arm64_unencrypted(&make_macho(0x0100_0007, 0)).is_err()); // x86_64
        let fat = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(check_macho_arm64_unencrypted(&fat).is_err());
    }

    #[test]
    fn encrypted_ipa_import_and_materialize_roundtrip() {
        use zip::write::SimpleFileOptions;
        use zip::ZipWriter;

        let dir = tempfile::tempdir().unwrap();
        let src_ipa = dir.path().join("demo.ipa");
        {
            let f = File::create(&src_ipa).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("Payload/Demo.app/Info.plist", opts).unwrap();
            let info = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>com.example.demo</string>
    <key>CFBundleExecutable</key><string>Demo</string>
    <key>CFBundleDisplayName</key><string>Demo App</string>
    <key>CFBundleShortVersionString</key><string>1.2.3</string>
    <key>CFBundleVersion</key><string>45</string>
</dict>
</plist>"#;
            zw.write_all(info.as_bytes()).unwrap();
            zw.start_file("Payload/Demo.app/Demo", opts).unwrap();
            zw.write_all(&make_macho(CPU_TYPE_ARM64, 0)).unwrap();
            zw.finish().unwrap();
        }

        let state_dir = dir.path().join("state");
        let report = import_ipa_encrypted(&src_ipa, &state_dir).unwrap();
        assert_eq!(report.bundle_id, "com.example.demo");
        assert_eq!(report.name, "Demo App");
        assert_eq!(report.version, "1.2.3");
        assert_eq!(report.build, "45");

        let enc_path = state_dir.join(format!("{}.enc", report.hash));
        assert!(enc_path.is_file());
        let raw_ipa = fs::read(&src_ipa).unwrap();
        let enc_bytes = fs::read(&enc_path).unwrap();
        assert_ne!(enc_bytes, raw_ipa);

        let restored_ipa = dir.path().join("restored.ipa");
        materialize_ipa_temp(&report.hash, &state_dir, &restored_ipa).unwrap();
        assert_eq!(fs::read(&restored_ipa).unwrap(), raw_ipa);

        let recheck = preflight_ipa(&restored_ipa).unwrap();
        assert_eq!(recheck.hash, report.hash);

        delete_ipa_files(&report.hash, &state_dir);
        assert!(!enc_path.exists());
    }

    #[test]
    fn extract_ipa_icon_reads_primary_png() {
        use zip::write::SimpleFileOptions;
        use zip::ZipWriter;

        // Minimal valid 1x1 blue PNG
        let tiny_png: &[u8] = &[
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x63, 0x60, 0x60, 0xF8, 0xFF, 0x1F, 0x00, 0x05, 0x00, 0x01, 0xFF, 0x89, 0x99,
            0x3D, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];

        let dir = tempfile::tempdir().unwrap();
        let src_ipa = dir.path().join("icon-demo.ipa");
        {
            let f = File::create(&src_ipa).unwrap();
            let mut zw = ZipWriter::new(f);
            let opts = SimpleFileOptions::default();
            zw.start_file("Payload/Demo.app/Info.plist", opts).unwrap();
            let info = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>com.example.demo</string>
    <key>CFBundleExecutable</key><string>Demo</string>
    <key>CFBundleIcons</key>
    <dict>
        <key>CFBundlePrimaryIcon</key>
        <dict>
            <key>CFBundleIconFiles</key>
            <array><string>AppIcon60x60</string></array>
        </dict>
    </dict>
</dict>
</plist>"#;
            zw.write_all(info.as_bytes()).unwrap();
            zw.start_file("Payload/Demo.app/AppIcon60x60@2x.png", opts)
                .unwrap();
            zw.write_all(tiny_png).unwrap();
            zw.finish().unwrap();
        }

        let icon = extract_ipa_icon(&src_ipa).unwrap().expect("expected icon bytes");
        assert!(icon.starts_with(b"\x89PNG\r\n\x1a\n"));
    }
}
