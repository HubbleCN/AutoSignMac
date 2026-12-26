use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum XcodeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("command failed: {0}")]
    Command(String),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("provisioning error: {0}")]
    Provision(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SigningIdentity {
    pub sha1: String,
    pub common_name: String,
    pub team_id: String,
    pub team_name: String,
    pub email_hint: String,
    pub cert_expires: i64,
    pub valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct XcodeProjectInfo {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub schemes: Vec<String>,
    pub configurations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecentXcodeProject {
    pub name: String,
    pub path: String,
    pub kind: String,
    pub modified: i64,
}

/// Default Xcode DerivedData directory on macOS.
pub fn derived_data_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    PathBuf::from(home).join("Library/Developer/Xcode/DerivedData")
}

/// Discover recently opened Xcode projects/workspaces from `~/Library/Developer/Xcode/DerivedData`.
pub fn list_recent_projects() -> Vec<RecentXcodeProject> {
    list_recent_projects_in_dir(&derived_data_dir())
}

fn is_noise_project_path(raw: &str) -> bool {
    raw.contains("/autosign-stub-")
        || raw.contains("/DerivedData/")
        || raw.contains("/SourcePackages/")
        || raw.contains("/Pods/Pods.xcodeproj")
        || raw.starts_with("/tmp/")
        || raw.starts_with("/var/folders/")
        || raw.starts_with("/private/tmp/")
        || raw.starts_with("/private/var/folders/")
}

/// Testable helper that scans a DerivedData directory's `*/info.plist` files.
pub fn list_recent_projects_in_dir(dir: &Path) -> Vec<RecentXcodeProject> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut best_by_path: HashMap<String, RecentXcodeProject> = HashMap::new();

    for entry in entries.flatten() {
        let entry_path = entry.path();
        if !entry_path.is_dir() {
            continue;
        }
        let info_path = entry_path.join("info.plist");
        if !info_path.is_file() {
            continue;
        }
        let Ok(plist::Value::Dictionary(dict)) = plist::Value::from_file(&info_path) else {
            continue;
        };
        let Some(raw_workspace) = dict.get("WorkspacePath").and_then(plist::Value::as_string) else {
            continue;
        };
        let trimmed = raw_workspace.trim_end_matches('/');
        if trimmed.is_empty() || is_noise_project_path(trimmed) {
            continue;
        }
        let proj_path = Path::new(trimmed);
        let kind = match proj_path.extension().and_then(|e| e.to_str()) {
            Some("xcworkspace") => "xcworkspace",
            Some("xcodeproj") => "xcodeproj",
            _ => continue,
        };
        if !proj_path.exists() {
            continue;
        }
        let name = proj_path
            .file_stem()
            .or_else(|| proj_path.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("XcodeProject")
            .to_string();

        let modified = dict
            .get("LastAccessedDate")
            .and_then(plist::Value::as_date)
            .map(std::time::SystemTime::from)
            .or_else(|| fs::metadata(&info_path).and_then(|m| m.modified()).ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let key = trimmed.to_string();
        match best_by_path.get(&key) {
            Some(existing) if existing.modified >= modified => {}
            _ => {
                best_by_path.insert(
                    key.clone(),
                    RecentXcodeProject {
                        name,
                        path: key,
                        kind: kind.to_string(),
                        modified,
                    },
                );
            }
        }
    }

    let mut items: Vec<RecentXcodeProject> = best_by_path.into_values().collect();
    items.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| a.name.cmp(&b.name)));
    items.truncate(12);
    items
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvisioningProfile {
    pub uuid: String,
    pub name: String,
    pub team_id: String,
    pub team_name: String,
    pub app_id: String,
    pub bundle_id: String,
    pub created: i64,
    pub expires: i64,
    pub devices: Vec<String>,
    pub entitlements_xml: String,
    pub is_local: bool,
    pub path: Option<String>,
}

/// Default Xcode provisioning profiles directory on macOS.
pub fn profiles_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    PathBuf::from(home).join("Library/Developer/Xcode/UserData/Provisioning Profiles")
}

/// Enumerate valid `Apple Development` signing identities from the macOS Keychain,
/// enriched with Team ID (`OU`), Organization (`O`), and certificate expiration date.
pub fn list_identities() -> Result<Vec<SigningIdentity>, XcodeError> {
    let out = Command::new("/usr/bin/security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()?;
    if !out.status.success() {
        return Err(XcodeError::Command(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let cert_map = load_keychain_cert_map().unwrap_or_default();

    let mut result = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        // Format: 1) <40-hex-SHA1> "Apple Development: user@example.com (CODE)"
        let Some((_, rest)) = trimmed.split_once(')') else {
            continue;
        };
        let rest = rest.trim();
        let Some((sha1, quoted)) = rest.split_once(' ') else {
            continue;
        };
        let sha1 = sha1.trim().to_uppercase();
        if sha1.len() != 40 || !sha1.chars().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let common_name = quoted.trim().trim_matches('"').to_string();
        if !common_name.starts_with("Apple Development:")
            && !common_name.starts_with("iPhone Developer:")
        {
            continue;
        }

        let (team_id, team_name, cert_expires) = cert_map
            .get(&sha1)
            .cloned()
            .unwrap_or_else(|| (String::new(), String::new(), 0));

        let email_hint = extract_email_hint(&common_name);

        result.push(SigningIdentity {
            sha1,
            common_name,
            team_id,
            team_name,
            email_hint,
            cert_expires,
            valid: true,
        });
    }
    Ok(result)
}

fn extract_email_hint(cn: &str) -> String {
    let after_colon = cn.split_once(':').map(|(_, r)| r.trim()).unwrap_or(cn);
    after_colon
        .split_once(" (")
        .map(|(email, _)| email.trim().to_string())
        .unwrap_or_else(|| after_colon.to_string())
}

fn load_keychain_cert_map() -> Result<HashMap<String, (String, String, i64)>, XcodeError> {
    let out = Command::new("/usr/bin/security")
        .args(["find-certificate", "-a", "-Z", "-p", "-c", "Apple Development"])
        .output()?;
    if !out.status.success() {
        return Ok(HashMap::new());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut map = HashMap::new();
    let mut current_sha1 = String::new();
    let mut in_pem = false;
    let mut pem_buf = String::new();

    for line in text.lines() {
        if let Some(hex) = line.strip_prefix("SHA-1 hash:") {
            current_sha1 = hex.trim().to_uppercase();
            continue;
        }
        if line.contains("-----BEGIN CERTIFICATE-----") {
            in_pem = true;
            pem_buf.clear();
        }
        if in_pem {
            pem_buf.push_str(line);
            pem_buf.push('\n');
        }
        if line.contains("-----END CERTIFICATE-----") && in_pem {
            in_pem = false;
            if !current_sha1.is_empty() {
                if let Ok(meta) = parse_x509_meta(pem_buf.as_bytes()) {
                    map.insert(current_sha1.clone(), meta);
                }
            }
            pem_buf.clear();
        }
    }
    Ok(map)
}

fn parse_x509_meta(pem_bytes: &[u8]) -> Result<(String, String, i64), XcodeError> {
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(pem_bytes).map_err(|e| XcodeError::Parse(format!("{e}")))?;
    let cert = pem
        .parse_x509()
        .map_err(|e| XcodeError::Parse(format!("{e}")))?;
    let team_id = cert
        .subject()
        .iter_organizational_unit()
        .next()
        .and_then(|a| a.as_str().ok())
        .unwrap_or("")
        .to_string();
    let team_name = cert
        .subject()
        .iter_organization()
        .next()
        .and_then(|a| a.as_str().ok())
        .unwrap_or("")
        .to_string();
    let expires = cert.validity().not_after.timestamp();
    Ok((team_id, team_name, expires))
}

/// Decode a `.mobileprovision` CMS file using macOS `/usr/bin/security cms -D`.
pub fn decode_mobileprovision_file(path: &Path) -> Result<ProvisioningProfile, XcodeError> {
    let out = Command::new("/usr/bin/security")
        .args(["cms", "-D", "-i"])
        .arg(path)
        .output()?;
    if !out.status.success() {
        return Err(XcodeError::Command(format!(
            "解码描述文件失败 ({}): {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let mut prof = parse_profile_plist(&out.stdout)?;
    prof.path = Some(path.display().to_string());
    Ok(prof)
}

/// Decode raw `.mobileprovision` bytes using a temporary file and `/usr/bin/security cms -D`.
pub fn decode_mobileprovision_bytes(raw: &[u8]) -> Result<ProvisioningProfile, XcodeError> {
    let tmp = std::env::temp_dir().join(format!("autosign-prof-{}.mobileprovision", uuid::Uuid::new_v4()));
    fs::write(&tmp, raw)?;
    let res = decode_mobileprovision_file(&tmp);
    let _ = fs::remove_file(&tmp);
    res
}

/// Parse decoded XML plist bytes of a `.mobileprovision` file into [`ProvisioningProfile`].
pub fn parse_profile_plist(xml_bytes: &[u8]) -> Result<ProvisioningProfile, XcodeError> {
    let value: plist::Value =
        plist::from_bytes(xml_bytes).map_err(|e| XcodeError::Parse(format!("plist parse: {e}")))?;
    let dict = value
        .as_dictionary()
        .ok_or_else(|| XcodeError::Parse("描述文件顶层不是字典".to_string()))?;

    let uuid = dict
        .get("UUID")
        .and_then(plist::Value::as_string)
        .unwrap_or("")
        .to_string();
    let name = dict
        .get("Name")
        .and_then(plist::Value::as_string)
        .unwrap_or("")
        .to_string();
    let team_id = dict
        .get("TeamIdentifier")
        .and_then(plist::Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(plist::Value::as_string)
        .unwrap_or("")
        .to_string();
    let team_name = dict
        .get("TeamName")
        .and_then(plist::Value::as_string)
        .unwrap_or("")
        .to_string();

    let created = dict
        .get("CreationDate")
        .and_then(plist::Value::as_date)
        .map(|d| DateTime::<Utc>::from(std::time::SystemTime::from(d)).timestamp())
        .unwrap_or(0);
    let expires = dict
        .get("ExpirationDate")
        .and_then(plist::Value::as_date)
        .map(|d| DateTime::<Utc>::from(std::time::SystemTime::from(d)).timestamp())
        .unwrap_or(0);

    let devices: Vec<String> = dict
        .get("ProvisionedDevices")
        .and_then(plist::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(plist::Value::as_string)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let ent_dict = dict
        .get("Entitlements")
        .and_then(plist::Value::as_dictionary)
        .ok_or_else(|| XcodeError::Parse("描述文件缺少 Entitlements".to_string()))?;

    let app_id = ent_dict
        .get("application-identifier")
        .and_then(plist::Value::as_string)
        .unwrap_or("")
        .to_string();

    let prefix = format!("{team_id}.");
    let bundle_id = if !team_id.is_empty() && app_id.starts_with(&prefix) {
        app_id[prefix.len()..].to_string()
    } else {
        app_id.clone()
    };

    let mut ent_buf = Vec::new();
    plist::to_writer_xml(&mut ent_buf, &plist::Value::Dictionary(ent_dict.clone()))
        .map_err(|e| XcodeError::Parse(format!("serialize entitlements: {e}")))?;
    let entitlements_xml = String::from_utf8_lossy(&ent_buf).into_owned();

    let is_local = !devices.is_empty()
        && !dict
            .get("ProvisionsAllDevices")
            .and_then(plist::Value::as_boolean)
            .unwrap_or(false);

    Ok(ProvisioningProfile {
        uuid,
        name,
        team_id,
        team_name,
        app_id,
        bundle_id,
        created,
        expires,
        devices,
        entitlements_xml,
        is_local,
        path: None,
    })
}

/// List all valid `.mobileprovision` files cached by Xcode on this Mac, sorted by expiry desc.
pub fn list_local_profiles() -> Result<Vec<ProvisioningProfile>, XcodeError> {
    let dir = profiles_dir();
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut profiles = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("mobileprovision") {
            continue;
        }
        if let Ok(prof) = decode_mobileprovision_file(&path) {
            profiles.push(prof);
        }
    }
    profiles.sort_by(|a, b| b.expires.cmp(&a.expires));
    Ok(profiles)
}

/// Delete cached `.mobileprovision` file(s) matching `uuid` from Xcode's local cache directory.
pub fn delete_local_profile(uuid: &str) -> Result<bool, XcodeError> {
    let trimmed = uuid.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(XcodeError::Parse("无效的描述文件 UUID".to_string()));
    }
    let dir = profiles_dir();
    if !dir.is_dir() {
        return Ok(false);
    }

    let mut removed = false;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_symlink()
            || path.extension().and_then(|s| s.to_str()) != Some("mobileprovision")
        {
            continue;
        }
        let stem_match = path
            .file_stem()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case(trimmed))
            .unwrap_or(false);
        let content_match = if stem_match {
            true
        } else {
            decode_mobileprovision_file(&path)
                .map(|p| p.uuid.eq_ignore_ascii_case(trimmed))
                .unwrap_or(false)
        };
        if content_match {
            fs::remove_file(&path)?;
            removed = true;
        }
    }
    Ok(removed)
}

/// RAII guard that removes the temporary Stub workspace on drop.
struct WorkDirGuard(PathBuf);

impl Drop for WorkDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// RAII guard that restores moved-aside cached provisioning profiles if `xcodebuild` fails.
struct ProfileBackupGuard {
    moves: Vec<(PathBuf, PathBuf)>,
    committed: bool,
}

impl Drop for ProfileBackupGuard {
    fn drop(&mut self) {
        if self.committed {
            for (_, backup) in &self.moves {
                let _ = fs::remove_file(backup);
            }
        } else {
            for (orig, backup) in &self.moves {
                if !orig.exists() && backup.exists() {
                    let _ = fs::rename(backup, orig);
                }
            }
        }
    }
}

/// Generate a minimal placeholder iOS app Xcode project and invoke Apple's official
/// `xcodebuild -allowProvisioningUpdates` to obtain a genuine 7-day provisioning profile.
pub fn provision_fresh_profile(
    team_id: &str,
    bundle_id: &str,
    udid: &str,
    force_fresh: bool,
) -> Result<(Vec<u8>, ProvisioningProfile), XcodeError> {
    if team_id.trim().is_empty() || bundle_id.trim().is_empty() || udid.trim().is_empty() {
        return Err(XcodeError::Provision("team_id、bundle_id、udid 均不能为空".to_string()));
    }

    let work_dir = std::env::temp_dir().join(format!("autosign-stub-{}", uuid::Uuid::new_v4()));
    let dd_dir = work_dir.join("dd");
    let proj_dir = work_dir.join("Stub.xcodeproj");
    let src_dir = work_dir.join("Stub");
    fs::create_dir_all(&proj_dir)?;
    fs::create_dir_all(&src_dir)?;
    // Declared before `guard` so Rust drops `guard` FIRST (restoring backups) before deleting `work_dir`.
    let _work_guard = WorkDirGuard(work_dir.clone());

    write_stub_project(&proj_dir, &src_dir)?;

    let mut guard = ProfileBackupGuard {
        moves: Vec::new(),
        committed: false,
    };

    if force_fresh {
        let cache_dir = profiles_dir();
        if cache_dir.is_dir() {
            let backup_dir = work_dir.join("profile-backups");
            fs::create_dir_all(&backup_dir)?;
            for entry in fs::read_dir(&cache_dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("mobileprovision")
                    || path.is_symlink()
                {
                    continue;
                }
                if let Ok(prof) = decode_mobileprovision_file(&path) {
                    if prof.team_id == team_id && prof.bundle_id == bundle_id {
                        let backup_path =
                            backup_dir.join(path.file_name().unwrap_or_default());
                        fs::rename(&path, &backup_path)?;
                        guard.moves.push((path, backup_path));
                    }
                }
            }
        }
    }

    let out = Command::new("/usr/bin/xcodebuild")
        .args([
            "-project",
            proj_dir.to_str().unwrap_or_default(),
            "-scheme",
            "Stub",
            "-configuration",
            "Debug",
            "-destination",
            &format!("id={udid}"),
            "-derivedDataPath",
            dd_dir.to_str().unwrap_or_default(),
            "-allowProvisioningUpdates",
            "-allowProvisioningDeviceRegistration",
            &format!("DEVELOPMENT_TEAM={team_id}"),
            &format!("PRODUCT_BUNDLE_IDENTIFIER={bundle_id}"),
            "CODE_SIGN_STYLE=Automatic",
            "TARGETED_DEVICE_FAMILY=1,2",
            "IPHONEOS_DEPLOYMENT_TARGET=15.0",
            "build",
        ])
        .output()?;

    if !out.status.success() {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let lower = combined.to_lowercase();
        let friendly = if lower.contains("no accounts") {
            "Xcode 中没有已登录的 Apple ID，请在 Xcode → Settings → Accounts 登录"
        } else if lower.contains("maximum") {
            "已达到 Apple 免费账号的 App ID / 证书 / 应用数量上限"
        } else if lower.contains("authentication") || lower.contains("session has expired") {
            "Xcode Apple ID 会话已过期，请在 Xcode 设置中重新登录"
        } else if lower.contains("locked") || lower.contains("passcode") {
            "设备当前已锁屏，请解锁后重试"
        } else if lower.contains("timed out") {
            "连接设备请求超时，请确认设备在线后重试"
        } else if lower.contains("cannot be registered") || lower.contains("identifier") {
            "Bundle ID 已被其他团队占用或不可注册，请更换自定义 Bundle ID"
        } else {
            "xcodebuild 刷新描述文件失败"
        };
        let snippet: String = combined.lines().rev().take(12).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | ");
        return Err(XcodeError::Provision(format!("{friendly}：{snippet}")));
    }

    let embedded = work_dir
        .join("build/Debug-iphoneos/Stub.app/embedded.mobileprovision");
    let alt_embedded = dd_dir.join("Build/Products/Debug-iphoneos/Stub.app/embedded.mobileprovision");
    let prof_path = if alt_embedded.is_file() {
        alt_embedded
    } else if embedded.is_file() {
        embedded
    } else {
        return Err(XcodeError::Provision(
            "xcodebuild 完成但未生成 embedded.mobileprovision".to_string(),
        ));
    };

    let raw = fs::read(&prof_path)?;
    let prof = decode_mobileprovision_bytes(&raw)?;
    if prof.team_id != team_id || prof.bundle_id != bundle_id {
        return Err(XcodeError::Provision(format!(
            "生成的描述文件不匹配：team={} bundle={}",
            prof.team_id, prof.bundle_id
        )));
    }
    if !prof.devices.iter().any(|d| d.eq_ignore_ascii_case(udid)) {
        return Err(XcodeError::Provision(format!(
            "描述文件未包含目标设备 UDID（{udid}），请先在 Xcode 中连接一次该设备"
        )));
    }

    guard.committed = true;
    Ok((raw, prof))
}

fn write_stub_project(proj_dir: &Path, src_dir: &Path) -> Result<(), XcodeError> {
    fs::write(
        src_dir.join("main.m"),
        r#"#import <UIKit/UIKit.h>
@interface StubDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end
@implementation StubDelegate
@end
int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([StubDelegate class]));
    }
}
"#,
    )?;

    fs::write(
        src_dir.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
    <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>Stub</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>LSRequiresIPhoneOS</key><true/>
</dict>
</plist>
"#,
    )?;

    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		A10000010000000000000001 /* main.m in Sources */ = {isa = PBXBuildFile; fileRef = A10000020000000000000001 /* main.m */; };
		A10000020000000000000001 /* main.m */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.objc; path = main.m; sourceTree = "<group>"; };
		A10000020000000000000002 /* Info.plist */ = {isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = Info.plist; sourceTree = "<group>"; };
		A10000020000000000000003 /* Stub.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Stub.app; sourceTree = BUILT_PRODUCTS_DIR; };
		A10000030000000000000001 /* Frameworks */ = {isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (); runOnlyForDeploymentPostprocessing = 0; };
		A10000040000000000000001 = {isa = PBXGroup; children = (A10000040000000000000002 /* Stub */, A10000040000000000000003 /* Products */); sourceTree = "<group>"; };
		A10000040000000000000002 /* Stub */ = {isa = PBXGroup; children = (A10000020000000000000001 /* main.m */, A10000020000000000000002 /* Info.plist */); path = Stub; sourceTree = "<group>"; };
		A10000040000000000000003 /* Products */ = {isa = PBXGroup; children = (A10000020000000000000003 /* Stub.app */); name = Products; sourceTree = "<group>"; };
		A10000050000000000000001 /* Stub */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = A10000080000000000000002 /* Build configuration list for PBXNativeTarget "Stub" */;
			buildPhases = (A10000060000000000000001 /* Sources */, A10000030000000000000001 /* Frameworks */);
			buildRules = ();
			dependencies = ();
			name = Stub;
			productName = Stub;
			productReference = A10000020000000000000003 /* Stub.app */;
			productType = "com.apple.product-type.application";
		};
		A10000070000000000000001 /* Project object */ = {
			isa = PBXProject;
			attributes = { LastUpgradeCheck = 1600; };
			buildConfigurationList = A10000080000000000000001 /* Build configuration list for PBXProject "Stub" */;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (en, Base);
			mainGroup = A10000040000000000000001;
			productRefGroup = A10000040000000000000003 /* Products */;
			projectDirPath = "";
			projectRoot = "";
			targets = (A10000050000000000000001 /* Stub */);
		};
		A10000060000000000000001 /* Sources */ = {isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (A10000010000000000000001 /* main.m in Sources */); runOnlyForDeploymentPostprocessing = 0; };
		A10000090000000000000001 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = { ALWAYS_SEARCH_USER_PATHS = NO; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 15.0; CLANG_ENABLE_OBJC_ARC = YES; CLANG_ENABLE_MODULES = YES; }; name = Debug; };
		A10000090000000000000002 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = { CODE_SIGN_STYLE = Automatic; CODE_SIGN_IDENTITY = "Apple Development"; INFOPLIST_FILE = Stub/Info.plist; PRODUCT_BUNDLE_IDENTIFIER = org.autosign.stub; PRODUCT_NAME = Stub; GENERATE_INFOPLIST_FILE = NO; OTHER_LDFLAGS = ("-framework", UIKit, "-framework", Foundation); }; name = Debug; };
		A10000080000000000000001 /* Build configuration list for PBXProject "Stub" */ = {isa = XCConfigurationList; buildConfigurations = (A10000090000000000000001 /* Debug */); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
		A10000080000000000000002 /* Build configuration list for PBXNativeTarget "Stub" */ = {isa = XCConfigurationList; buildConfigurations = (A10000090000000000000002 /* Debug */); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
	};
	rootObject = A10000070000000000000001 /* Project object */;
}
"#;
    fs::write(proj_dir.join("project.pbxproj"), pbxproj)?;

    let schemes_dir = proj_dir.join("xcshareddata/xcschemes");
    fs::create_dir_all(&schemes_dir)?;
    let scheme = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme
   LastUpgradeVersion = "1600"
   version = "1.7">
   <BuildAction
      parallelizeBuildables = "YES"
      buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry
            buildForTesting = "NO"
            buildForRunning = "YES"
            buildForProfiling = "NO"
            buildForArchiving = "NO"
            buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "A10000050000000000000001"
               BuildableName = "Stub.app"
               BlueprintName = "Stub"
               ReferencedContainer = "container:Stub.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <LaunchAction
      buildConfiguration = "Debug"
      selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB"
      selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB"
      launchStyle = "0"
      useCustomWorkingDirectory = "NO"
      ignoresPersistentStateOnLaunch = "NO"
      debugDocumentVersioning = "YES"
      debugServiceExtension = "internal"
      allowLocationSimulation = "YES">
   </LaunchAction>
</Scheme>
"#;
    fs::write(schemes_dir.join("Stub.xcscheme"), scheme)?;
    Ok(())
}

fn project_flag_and_kind(project_path: &Path) -> Result<(&'static str, &'static str), XcodeError> {
    let ext = project_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "xcodeproj" => Ok(("-project", "xcodeproj")),
        "xcworkspace" => Ok(("-workspace", "xcworkspace")),
        _ => Err(XcodeError::Parse(
            "请选择有效的 .xcodeproj 或 .xcworkspace 文件".to_string(),
        )),
    }
}

/// Parse the JSON output of `xcodebuild -list -json` into [`XcodeProjectInfo`],
/// ranking primary app schemes ahead of Widget/Extension/Tests schemes.
pub fn parse_xcodebuild_list_json(
    json_bytes: &[u8],
    project_path: &Path,
    kind: &str,
) -> Result<XcodeProjectInfo, XcodeError> {
    let val: serde_json::Value =
        serde_json::from_slice(json_bytes).map_err(|e| XcodeError::Parse(format!("JSON 解析失败: {e}")))?;
    let root = val
        .get("project")
        .or_else(|| val.get("workspace"))
        .ok_or_else(|| XcodeError::Parse("xcodebuild -list 缺少 project/workspace 字段".to_string()))?;

    let fallback_name = project_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("XcodeProject")
        .to_string();
    let name = root
        .get("name")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(fallback_name);

    let mut schemes: Vec<String> = root
        .get("schemes")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let name_lower = name.to_lowercase();
    schemes.sort_by_key(|s| {
        let sl = s.to_lowercase();
        let exact_match = if sl == name_lower { 0 } else { 1 };
        let secondary = if sl.contains("test")
            || sl.contains("widget")
            || sl.contains("extension")
            || sl.contains("notification")
            || sl.contains("share")
            || sl.contains("intent")
        {
            1
        } else {
            0
        };
        (secondary, exact_match, s.len(), s.clone())
    });

    let mut configurations: Vec<String> = root
        .get("configurations")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if configurations.is_empty() {
        configurations = vec!["Release".to_string(), "Debug".to_string()];
    } else {
        // Put Release first if present
        configurations.sort_by_key(|c| match c.as_str() {
            "Release" => 0,
            "Debug" => 1,
            _ => 2,
        });
    }

    Ok(XcodeProjectInfo {
        name,
        path: project_path.display().to_string(),
        kind: kind.to_string(),
        schemes,
        configurations,
    })
}

/// Inspect a local `.xcodeproj` or `.xcworkspace` via `xcodebuild -list -json`.
pub fn inspect_project(project_path: &Path) -> Result<XcodeProjectInfo, XcodeError> {
    if !project_path.exists() {
        return Err(XcodeError::Parse(format!(
            "找不到 Xcode 工程路径: {}",
            project_path.display()
        )));
    }
    let (flag, kind) = project_flag_and_kind(project_path)?;
    let out = Command::new("/usr/bin/xcodebuild")
        .args([flag])
        .arg(project_path)
        .args(["-list", "-json"])
        .output()?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let msg = stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("xcodebuild -list 执行失败");
        return Err(XcodeError::Command(format!("解析 Xcode 工程失败: {msg}")));
    }
    parse_xcodebuild_list_json(&out.stdout, project_path, kind)
}

/// Incrementally build a local Xcode project/workspace (unsigned for `iphoneos`) and package
/// the resulting `.app` bundle into a standard `.ipa` at `out_ipa`.
pub fn build_project_to_ipa(
    project_path: &Path,
    scheme: &str,
    configuration: &str,
    state_dir: &Path,
    out_ipa: &Path,
) -> Result<PathBuf, XcodeError> {
    if !project_path.exists() {
        return Err(XcodeError::Command(format!(
            "找不到 Xcode 工程: {}",
            project_path.display()
        )));
    }
    let scheme_trimmed = scheme.trim();
    if scheme_trimmed.is_empty() {
        return Err(XcodeError::Command("Scheme 不能为空".to_string()));
    }
    let config = if configuration.trim().is_empty() {
        "Release"
    } else {
        configuration.trim()
    };
    let (flag, _) = project_flag_and_kind(project_path)?;

    let mut hasher = Sha256::new();
    hasher.update(project_path.to_string_lossy().as_bytes());
    hasher.update(b"::");
    hasher.update(scheme_trimmed.as_bytes());
    let key = &hex::encode(hasher.finalize())[..16];
    let dd_dir = state_dir.join("xcode-dd").join(key);
    fs::create_dir_all(&dd_dir)?;
    crate::build_cache::mark_used(&dd_dir)?;

    let out = Command::new("/usr/bin/xcodebuild")
        .arg(flag)
        .arg(project_path)
        .args([
            "-scheme",
            scheme_trimmed,
            "-configuration",
            config,
            "-sdk",
            "iphoneos",
            "-destination",
            "generic/platform=iOS",
            "-derivedDataPath",
        ])
        .arg(&dd_dir)
        .args([
            "CODE_SIGNING_ALLOWED=NO",
            "CODE_SIGNING_REQUIRED=NO",
            "CODE_SIGN_IDENTITY=",
            "EXPANDED_CODE_SIGN_IDENTITY=",
            "PROVISIONING_PROFILE_SPECIFIER=",
            "build",
        ])
        .output()?;

    if !out.status.success() {
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let err_lines: Vec<&str> = combined
            .lines()
            .filter(|l| l.contains("error:") || l.contains("BUILD FAILED"))
            .rev()
            .take(6)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let summary = if !err_lines.is_empty() {
            err_lines.join(" | ")
        } else {
            combined
                .lines()
                .rev()
                .take(8)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ")
        };
        return Err(XcodeError::Command(format!(
            "Xcode 编译失败（{scheme_trimmed} · {config}）：{summary}"
        )));
    }

    let products_dir = dd_dir.join("Build/Products").join(format!("{config}-iphoneos"));
    if !products_dir.is_dir() {
        return Err(XcodeError::Command(format!(
            "编译完成但未找到产物目录: {}",
            products_dir.display()
        )));
    }

    let mut apps: Vec<PathBuf> = fs::read_dir(&products_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app"))
        .collect();
    apps.sort();

    let preferred_name = format!("{scheme_trimmed}.app");
    let built_app = apps
        .iter()
        .find(|p| p.file_name().and_then(|s| s.to_str()) == Some(preferred_name.as_str()))
        .or_else(|| apps.first())
        .cloned()
        .ok_or_else(|| {
            XcodeError::Command(format!(
                "产物目录中未找到 .app 文件: {}",
                products_dir.display()
            ))
        })?;

    let app_file_name = built_app
        .file_name()
        .ok_or_else(|| XcodeError::Command("无效的 .app 文件名".to_string()))?;

    let staging_dir = std::env::temp_dir().join(format!("autosign-pack-{}", uuid::Uuid::new_v4()));
    let payload_dir = staging_dir.join("Payload");
    fs::create_dir_all(&payload_dir)?;
    let _staging_guard = WorkDirGuard(staging_dir.clone());

    let dest_app = payload_dir.join(app_file_name);
    let ditto = Command::new("/usr/bin/ditto")
        .arg(&built_app)
        .arg(&dest_app)
        .output()?;
    if !ditto.status.success() {
        return Err(XcodeError::Command(format!(
            "拷贝 .app 失败: {}",
            String::from_utf8_lossy(&ditto.stderr).trim()
        )));
    }

    if let Some(parent) = out_ipa.parent() {
        fs::create_dir_all(parent)?;
    }
    let _ = fs::remove_file(out_ipa);
    let zip_out = Command::new("/usr/bin/zip")
        .current_dir(&staging_dir)
        .args(["-r", "-q", "-y"])
        .arg(out_ipa)
        .arg("Payload")
        .output()?;
    if !zip_out.status.success() {
        return Err(XcodeError::Command(format!(
            "封装 .ipa 失败: {}",
            String::from_utf8_lossy(&zip_out.stderr).trim()
        )));
    }

    Ok(out_ipa.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_profile_xml_extracts_fields() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>UUID</key><string>11111111-2222-3333-4444-555555555555</string>
    <key>Name</key><string>iOS Team Provisioning Profile: com.example.demo</string>
    <key>TeamIdentifier</key><array><string>DEMO123456</string></array>
    <key>TeamName</key><string>Demo Team</string>
    <key>CreationDate</key><date>2026-12-24T12:00:00Z</date>
    <key>ExpirationDate</key><date>2026-12-31T12:00:00Z</date>
    <key>ProvisionedDevices</key><array><string>00008140-0000111122223333</string></array>
    <key>Entitlements</key>
    <dict>
        <key>application-identifier</key><string>DEMO123456.com.example.demo</string>
        <key>get-task-allow</key><true/>
    </dict>
</dict>
</plist>"#;
        let prof = parse_profile_plist(xml.as_bytes()).unwrap();
        assert_eq!(prof.uuid, "11111111-2222-3333-4444-555555555555");
        assert_eq!(prof.team_id, "DEMO123456");
        assert_eq!(prof.bundle_id, "com.example.demo");
        assert_eq!(prof.devices, vec!["00008140-0000111122223333"]);
        assert!(prof.is_local);
        assert!(prof.expires > prof.created);
        assert_eq!(prof.expires - prof.created, 7 * 86400);
    }

    #[test]
    fn extract_email_hint_parses_apple_dev_cn() {
        assert_eq!(
            extract_email_hint("Apple Development: dev@example.com (AB12CD34EF)"),
            "dev@example.com"
        );
    }

    #[test]
    fn delete_local_profile_rejects_invalid_uuid() {
        assert!(delete_local_profile("").is_err());
        assert!(delete_local_profile("../etc/passwd").is_err());
        assert!(delete_local_profile("foo/bar").is_err());
    }

    #[test]
    fn write_stub_project_generates_scheme_and_pbxproj() {
        let dir = tempfile::tempdir().unwrap();
        let proj_dir = dir.path().join("Stub.xcodeproj");
        let src_dir = dir.path().join("Stub");
        fs::create_dir_all(&proj_dir).unwrap();
        fs::create_dir_all(&src_dir).unwrap();
        write_stub_project(&proj_dir, &src_dir).unwrap();

        let pbx = fs::read_to_string(proj_dir.join("project.pbxproj")).unwrap();
        assert!(pbx.contains("CLANG_ENABLE_OBJC_ARC = YES;"));
        assert!(pbx.contains("CLANG_ENABLE_MODULES = YES;"));
        assert!(pbx.contains("OTHER_LDFLAGS"));
        let scheme = fs::read_to_string(proj_dir.join("xcshareddata/xcschemes/Stub.xcscheme")).unwrap();
        assert!(scheme.contains("A10000050000000000000001"));
        assert!(scheme.contains("Stub.app"));
    }

    #[test]
    fn parse_xcodebuild_list_json_handles_project_and_workspace() {
        let proj_json = br#"{
            "project": {
                "name": "DemoApp",
                "configurations": ["Debug", "Release"],
                "schemes": ["DemoWidget", "DemoAppUITests", "DemoApp"]
            }
        }"#;
        let info = parse_xcodebuild_list_json(
            proj_json,
            Path::new("/tmp/DemoApp.xcodeproj"),
            "xcodeproj",
        )
        .unwrap();
        assert_eq!(info.name, "DemoApp");
        assert_eq!(info.schemes[0], "DemoApp");
        assert_eq!(info.configurations[0], "Release");

        let ws_json = br#"{
            "workspace": {
                "name": "DemoWS",
                "schemes": ["DemoApp"]
            }
        }"#;
        let ws_info = parse_xcodebuild_list_json(
            ws_json,
            Path::new("/tmp/DemoWS.xcworkspace"),
            "xcworkspace",
        )
        .unwrap();
        assert_eq!(ws_info.kind, "xcworkspace");
        assert_eq!(ws_info.schemes, vec!["DemoApp"]);
        assert_eq!(ws_info.configurations, vec!["Release", "Debug"]);
    }

    #[test]
    fn inspect_project_rejects_invalid_extension() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("README.md");
        fs::write(&bad, "hi").unwrap();
        assert!(inspect_project(&bad).is_err());
    }

    #[test]
    fn list_recent_projects_parses_derived_data_and_filters_noise() {
        let root = tempfile::tempdir().unwrap();
        // Use a non-/tmp synthetic path? On macOS tempdir is under /var/folders,
        // so test with real dir under HOME/.cache or check that non-noise paths work.
        // Wait: is_noise_project_path filters /var/folders/ and /tmp/.
        // Verify helper behavior cleanly by placing projects in a temp folder created inside CARGO_TARGET_TMPDIR or cwd?
        // Actually we can verify via a path without /var/folders prefix in unit test, or check filter directly.
        assert!(is_noise_project_path("/tmp/foo/Demo.xcodeproj"));
        assert!(is_noise_project_path("/private/var/folders/xx/autosign-stub-1/Stub.xcodeproj"));
        assert!(is_noise_project_path("/Users/a/Library/Developer/Xcode/DerivedData/X/Y.xcodeproj"));
        assert!(!is_noise_project_path("/Users/a/Documents/workspace/DemoApp.xcodeproj"));

        let dd = root.path().join("DerivedData");
        let work_dir = std::env::current_dir()
            .unwrap()
            .join(format!(".tmp-autosign-test-{}", uuid::Uuid::new_v4()));
        struct CleanupDir(PathBuf);
        impl Drop for CleanupDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _guard = CleanupDir(work_dir.clone());

        let proj_old = work_dir.join("Alpha.xcodeproj");
        let proj_new = work_dir.join("Beta.xcworkspace");
        let proj_missing = work_dir.join("Missing.xcodeproj");
        let proj_stub = work_dir.join("autosign-stub-123").join("Stub.xcodeproj");
        fs::create_dir_all(&proj_old).unwrap();
        fs::create_dir_all(&proj_new).unwrap();
        fs::create_dir_all(&proj_stub).unwrap();

        let write_info = |folder: &str, wp: &Path, date: &str| {
            let sub = dd.join(folder);
            fs::create_dir_all(&sub).unwrap();
            let xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>WorkspacePath</key><string>{}</string>
  <key>LastAccessedDate</key><date>{date}</date>
</dict></plist>"#,
                wp.display()
            );
            fs::write(sub.join("info.plist"), xml).unwrap();
        };

        write_info("Alpha-1", &proj_old, "2026-12-20T10:00:00Z");
        write_info("Alpha-2", &proj_old, "2026-12-22T10:00:00Z"); // duplicate, newer
        write_info("Beta-1", &proj_new, "2026-12-25T12:00:00Z");
        write_info("Missing-1", &proj_missing, "2026-12-26T12:00:00Z");
        write_info("Stub-1", &proj_stub, "2026-12-26T12:00:00Z");

        let list = list_recent_projects_in_dir(&dd);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "Beta");
        assert_eq!(list[0].kind, "xcworkspace");
        assert_eq!(list[1].name, "Alpha");
        assert_eq!(list[1].kind, "xcodeproj");
        assert!(list[0].modified > list[1].modified);
    }
}
