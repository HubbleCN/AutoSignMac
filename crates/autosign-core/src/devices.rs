use crate::crypto::mask_udid;
use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::process::Command;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DeviceError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("device offline: {0}")]
    Offline(String),
    #[error("device locked: {0}")]
    Locked(String),
    #[error("devicectl failed: {0}")]
    Command(String),
    #[error("invalid response: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub identifier: String,
    pub udid: String,
    pub udid_masked: String,
    pub name: String,
    pub model: String,
    pub os_version: String,
    pub pairing_state: String,
    pub transport_type: String,
    pub online: bool,
    pub locked: Option<bool>,
    pub unlocked_since_boot: Option<bool>,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub bundle_id: String,
    pub name: String,
    pub version: String,
    pub build: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub uuid: String,
    pub name: String,
    pub team_id: String,
    pub created: i64,
    pub expires: i64,
    pub has_expired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyResult {
    pub ok: bool,
    pub app_present: bool,
    pub profile_present: bool,
    pub profile_uuid: String,
    pub profile_expires_ts: i64,
    pub reason: String,
}

fn run_devicectl(args: &[&str], device: Option<&str>, timeout_secs: u64) -> Result<Value, DeviceError> {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.arg("devicectl").args(args);
    if let Some(id) = device {
        cmd.args(["--device", id]);
    }
    let timeout_str = timeout_secs.to_string();
    cmd.args(["-q", "-j", "-", "--timeout", &timeout_str]);

    let out = cmd.output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    if !out.status.success() {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            stdout.trim().to_string()
        };
        let lower = detail.to_lowercase();
        if lower.contains("locked") || lower.contains("passcode") {
            return Err(DeviceError::Locked("设备已锁屏，请解锁后重试".to_string()));
        }
        if lower.contains("not currently reachable")
            || lower.contains("error 1011")
            || lower.contains("0x3f3")
        {
            return Err(DeviceError::Offline(
                "设备当前离线或不在同一局域网（不可达）".to_string(),
            ));
        }
        if lower.contains("could not be established")
            || lower.contains("connection reset")
            || lower.contains("unavailable")
            || lower.contains("timed out")
            || lower.contains("invalidated")
            || lower.contains("error 4000")
        {
            return Err(DeviceError::Offline(summarize_error(&detail)));
        }
        return Err(DeviceError::Command(summarize_error(&detail)));
    }

    let parsed: Value =
        serde_json::from_str(&stdout).map_err(|e| DeviceError::Parse(format!("JSON 解析失败: {e}")))?;
    let outcome = parsed
        .pointer("/info/outcome")
        .and_then(Value::as_str)
        .unwrap_or("");
    if outcome != "success" {
        return Err(DeviceError::Command(format!(
            "CoreDevice 返回非成功状态: {outcome}"
        )));
    }
    let result = parsed
        .get("result")
        .cloned()
        .ok_or_else(|| DeviceError::Parse("响应缺少 result 字段".to_string()))?;

    if let Some(expected) = device {
        if let Some(actual) = result.get("deviceIdentifier").and_then(Value::as_str) {
            if actual != expected {
                return Err(DeviceError::Parse("响应设备标识不匹配".to_string()));
            }
        }
    }
    Ok(result)
}

fn summarize_error(raw: &str) -> String {
    raw.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('{'))
        .unwrap_or("CoreDevice 操作失败")
        .chars()
        .take(200)
        .collect()
}

fn str_at<'a>(v: &'a Value, paths: &[&str]) -> &'a str {
    for p in paths {
        if let Some(s) = v.pointer(p).and_then(Value::as_str) {
            return s;
        }
    }
    ""
}

/// Enumerate physical iPhone / iPad devices known to Xcode CoreDevice (`xcrun devicectl`).
pub fn list_devices() -> Result<Vec<DeviceInfo>, DeviceError> {
    let result = run_devicectl(&["list", "devices"], None, 15)?;
    let arr = result
        .get("devices")
        .and_then(Value::as_array)
        .ok_or_else(|| DeviceError::Parse("响应缺少 devices 数组".to_string()))?;

    let mut out = Vec::new();
    for entry in arr {
        let fidelity = str_at(
            entry,
            &["/properties/hardware/fidelity", "/hardwareProperties/reality"],
        );
        if fidelity != "physical" {
            continue;
        }
        let family = str_at(
            entry,
            &[
                "/properties/hardware/productFamily",
                "/hardwareProperties/platform",
            ],
        );
        if !matches!(family, "iPhone" | "iPad" | "iOS") {
            continue;
        }

        let identifier = str_at(entry, &["/identifier"]).to_string();
        let udid = str_at(
            entry,
            &["/properties/hardware/udid", "/hardwareProperties/udid"],
        )
        .to_string();
        let name = str_at(entry, &["/properties/device/name", "/deviceProperties/name"])
            .to_string();
        let model = str_at(
            entry,
            &[
                "/properties/hardware/marketingName",
                "/hardwareProperties/marketingName",
            ],
        )
        .to_string();
        let os_version = str_at(
            entry,
            &[
                "/properties/software/osVersionNumber/stringValue",
                "/deviceProperties/osVersionNumber",
            ],
        )
        .to_string();
        let pairing_state = str_at(
            entry,
            &[
                "/properties/connection/pairingState",
                "/connectionProperties/pairingState",
            ],
        )
        .to_string();
        let transport_type = str_at(
            entry,
            &[
                "/properties/connection/transportType",
                "/connectionProperties/transportType",
            ],
        )
        .to_string();

        let udid_masked = mask_udid(&udid);
        out.push(DeviceInfo {
            identifier,
            udid,
            udid_masked,
            name: if name.is_empty() { model.clone() } else { name },
            model,
            os_version,
            pairing_state,
            transport_type,
            online: false,
            locked: None,
            unlocked_since_boot: None,
            last_error: String::new(),
        });
    }
    Ok(out)
}

/// Probe live connectivity and lock state for a single CoreDevice identifier.
pub fn probe_device(identifier: &str) -> (bool, Option<bool>, Option<bool>, String) {
    match run_devicectl(&["device", "info", "lockState"], Some(identifier), 15) {
        Ok(res) => {
            let locked = res.get("passcodeRequired").and_then(Value::as_bool);
            let unlocked = res.get("unlockedSinceBoot").and_then(Value::as_bool);
            (true, locked, unlocked, String::new())
        }
        Err(DeviceError::Locked(msg)) => (true, Some(true), None, msg),
        Err(DeviceError::Offline(msg)) => (false, None, None, msg),
        Err(err) => (false, None, None, err.to_string()),
    }
}

/// List non-default (developer/sideloaded) apps installed on the device.
pub fn list_device_apps(identifier: &str) -> Result<Vec<InstalledApp>, DeviceError> {
    let res = run_devicectl(
        &["device", "info", "apps", "--no-include-default-apps"],
        Some(identifier),
        20,
    )?;
    let arr = res
        .get("apps")
        .and_then(Value::as_array)
        .ok_or_else(|| DeviceError::Parse("apps 字段无效".to_string()))?;

    Ok(arr
        .iter()
        .map(|a| InstalledApp {
            bundle_id: str_at(a, &["/bundleIdentifier"]).to_string(),
            name: str_at(a, &["/name"]).to_string(),
            version: str_at(a, &["/version"]).to_string(),
            build: str_at(a, &["/bundleVersion"]).to_string(),
        })
        .collect())
}

/// List provisioning profiles currently installed on the device.
pub fn list_device_profiles(identifier: &str) -> Result<Vec<DeviceProfile>, DeviceError> {
    let res = run_devicectl(
        &["device", "profile", "list", "--type", "provisioning"],
        Some(identifier),
        20,
    )?;
    let arr = res
        .get("provisioningProfiles")
        .and_then(Value::as_array)
        .ok_or_else(|| DeviceError::Parse("provisioningProfiles 字段无效".to_string()))?;

    let mut out = Vec::new();
    for p in arr {
        let parse_ts = |k: &str| {
            p.get(k)
                .and_then(Value::as_str)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.timestamp())
                .unwrap_or(0)
        };
        out.push(DeviceProfile {
            uuid: str_at(p, &["/uuid"]).to_string(),
            name: str_at(p, &["/name"]).to_string(),
            team_id: str_at(p, &["/teamIdentifier"]).to_string(),
            created: parse_ts("creationDate"),
            expires: parse_ts("expirationDate"),
            has_expired: p.get("hasExpired").and_then(Value::as_bool).unwrap_or(false),
        });
    }
    Ok(out)
}

/// Overwrite-install a signed `.app` bundle onto the device (NEVER uninstalls existing app).
pub fn install_app_bundle(identifier: &str, app_dir: &Path) -> Result<(), DeviceError> {
    let app_str = app_dir
        .to_str()
        .ok_or_else(|| DeviceError::Command("应用路径包含无效字符".to_string()))?;
    run_devicectl(&["device", "install", "app", app_str], Some(identifier), 120)?;
    Ok(())
}

/// Strictly verify that the target app is installed and the expected provisioning profile UUID
/// is present on-device with an expiration timestamp strictly later than `min_expiry`.
pub fn verify_installed_app(
    identifier: &str,
    bundle_id: &str,
    expected_profile_uuid: &str,
    min_expiry: i64,
) -> Result<VerifyResult, DeviceError> {
    verify_installed_app_for_team(identifier, bundle_id, expected_profile_uuid, "", min_expiry)
}

/// Strictly verify an installed app and its provisioning profile. When `expected_profile_uuid`
/// is empty or missing on-device (e.g. crash recovery after `installing`), falls back to the
/// newest non-expired profile matching `team_id` and `bundle_id` with `expires > min_expiry`.
pub fn verify_installed_app_for_team(
    identifier: &str,
    bundle_id: &str,
    expected_profile_uuid: &str,
    team_id: &str,
    min_expiry: i64,
) -> Result<VerifyResult, DeviceError> {
    let apps = list_device_apps(identifier)?;
    let profiles = list_device_profiles(identifier)?;
    let app_present = apps.iter().any(|a| a.bundle_id == bundle_id);

    let exact_hit = if !expected_profile_uuid.is_empty() {
        profiles
            .iter()
            .find(|p| p.uuid.eq_ignore_ascii_case(expected_profile_uuid))
    } else {
        None
    };

    let hit = exact_hit.or_else(|| {
        if team_id.is_empty() {
            return None;
        }
        profiles
            .iter()
            .filter(|p| {
                !p.has_expired
                    && p.team_id == team_id
                    && p.expires > min_expiry
                    && (p.name.ends_with(bundle_id) || p.name.contains(bundle_id))
            })
            .max_by_key(|p| p.expires)
    });

    let Some(prof) = hit else {
        return Ok(VerifyResult {
            ok: false,
            app_present,
            profile_present: false,
            profile_uuid: String::new(),
            profile_expires_ts: 0,
            reason: "设备上未找到新签发的描述文件 UUID".to_string(),
        });
    };

    if prof.has_expired {
        return Ok(VerifyResult {
            ok: false,
            app_present,
            profile_present: true,
            profile_uuid: prof.uuid.clone(),
            profile_expires_ts: prof.expires,
            reason: "设备报告该描述文件已过期".to_string(),
        });
    }
    if prof.expires <= min_expiry {
        return Ok(VerifyResult {
            ok: false,
            app_present,
            profile_present: true,
            profile_uuid: prof.uuid.clone(),
            profile_expires_ts: prof.expires,
            reason: "描述文件到期时间未推进".to_string(),
        });
    }
    if !app_present {
        return Ok(VerifyResult {
            ok: false,
            app_present: false,
            profile_present: true,
            profile_uuid: prof.uuid.clone(),
            profile_expires_ts: prof.expires,
            reason: "设备上未找到目标应用".to_string(),
        });
    }

    Ok(VerifyResult {
        ok: true,
        app_present: true,
        profile_present: true,
        profile_uuid: prof.uuid.clone(),
        profile_expires_ts: prof.expires,
        reason: "应用与新描述文件均已核验通过".to_string(),
    })
}
