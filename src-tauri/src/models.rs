use autosign_core::store::{EventRow, JobRow, Policy};
use autosign_core::xcode::{ProvisioningProfile, SigningIdentity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WorkerStatus {
    pub running: bool,
    pub last_tick: i64,
    pub last_scan: i64,
    pub last_probe: i64,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceView {
    pub udid: String,
    pub udid_masked: String,
    pub core_id: String,
    pub name: String,
    pub model: String,
    pub os_version: String,
    pub pairing_state: String,
    pub transport_type: String,
    pub online: bool,
    pub locked: Option<bool>,
    pub last_seen: i64,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LibraryItemView {
    pub hash: String,
    pub name: String,
    pub bundle: String,
    pub version: String,
    pub build: String,
    pub extensions: i64,
    pub size: u64,
    pub created: i64,
    pub icon_data_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedAppView {
    pub id: i64,
    pub name: String,
    pub bundle_id: String,
    pub signed_bundle_id: String,
    pub ipa_hash: String,
    pub icon_data_url: Option<String>,
    pub device_udid: String,
    pub device_name: String,
    pub device_online: bool,
    pub team_id: String,
    pub identity_sha1: String,
    pub identity_email: String,
    pub identity_team_name: String,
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
    pub ipa_version: String,
    pub ipa_build: String,
    pub created: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopState {
    pub policy: Policy,
    pub identities: Vec<SigningIdentity>,
    pub profiles: Vec<ProvisioningProfile>,
    pub devices: Vec<DeviceView>,
    pub hidden_devices: Vec<DeviceView>,
    pub apps: Vec<ManagedAppView>,
    pub library: Vec<LibraryItemView>,
    pub jobs: Vec<JobRow>,
    pub events: Vec<EventRow>,
    pub worker: WorkerStatus,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeployAppReq {
    pub ipa_hash: String,
    pub device_udid: String,
    pub identity_sha1: String,
    pub signed_bundle_id: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BuildDeployReq {
    pub project_path: String,
    pub scheme: String,
    pub configuration: String,
    pub device_udid: String,
    pub identity_sha1: String,
    pub signed_bundle_id: String,
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeployResult {
    pub app_id: i64,
    pub upgraded: bool,
}
