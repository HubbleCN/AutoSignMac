import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";

export type Policy = {
  hours: number;
  scan: number;
  retry: number;
  threshold: number;
  autostart: boolean;
};

export type SigningIdentity = {
  sha1: string;
  common_name: string;
  team_id: string;
  team_name: string;
  email_hint: string;
  cert_expires: number;
  valid: boolean;
};

export type ProvisioningProfile = {
  uuid: string;
  name: string;
  team_id: string;
  team_name: string;
  app_id: string;
  bundle_id: string;
  created: number;
  expires: number;
  devices: string[];
  entitlements_xml: string;
  is_local: boolean;
  path: string | null;
};

export type DeviceView = {
  udid: string;
  udid_masked: string;
  core_id: string;
  name: string;
  model: string;
  os_version: string;
  pairing_state: string;
  transport_type: string;
  online: boolean;
  locked: boolean | null;
  last_seen: number;
  last_error: string;
};

export type InstalledApp = {
  bundle_id: string;
  name: string;
  version: string;
  build: string;
};

export type DeviceProfile = {
  uuid: string;
  name: string;
  team_id: string;
  created: number;
  expires: number;
  has_expired: boolean;
};

export type LibraryItem = {
  hash: string;
  name: string;
  bundle: string;
  version: string;
  build: string;
  extensions: number;
  size: number;
  created: number;
  icon_data_url: string | null;
};

export type ManagedAppView = {
  id: number;
  name: string;
  bundle_id: string;
  signed_bundle_id: string;
  ipa_hash: string;
  icon_data_url: string | null;
  device_udid: string;
  device_name: string;
  device_online: boolean;
  team_id: string;
  identity_sha1: string;
  identity_email: string;
  identity_team_name: string;
  expires: number;
  enabled: boolean;
  profile_uuid: string;
  status: string;
  last_signed: number;
  last_installed: number;
  last_error: string;
  xcode_project: string;
  xcode_scheme: string;
  xcode_config: string;
  last_built: number;
  ipa_version: string;
  ipa_build: string;
  created: number;
};

export type XcodeProjectInfo = {
  name: string;
  path: string;
  kind: string;
  schemes: string[];
  configurations: string[];
};

export type RecentXcodeProject = {
  name: string;
  path: string;
  kind: string;
  modified: number;
};

export type BuildDeployReq = {
  project_path: string;
  scheme: string;
  configuration: string;
  device_udid: string;
  identity_sha1: string;
  signed_bundle_id: string;
  name: string;
  enabled: boolean;
};

export type JobRow = {
  id: number;
  name: string;
  kind: string;
  app_id: number | null;
  state: string;
  reason: string;
  attempts: number;
  next_retry: number;
  created: number;
  ended: number | null;
};

export type EventRow = {
  id: number;
  job_id: number;
  state: string;
  ts: number;
  reason: string;
};

export type WorkerStatus = {
  running: boolean;
  last_tick: number;
  last_scan: number;
  last_probe: number;
  last_error: string;
};

export type DesktopState = {
  policy: Policy;
  identities: SigningIdentity[];
  profiles: ProvisioningProfile[];
  devices: DeviceView[];
  hidden_devices: DeviceView[];
  apps: ManagedAppView[];
  library: LibraryItem[];
  jobs: JobRow[];
  events: EventRow[];
  worker: WorkerStatus;
};

export type DeployAppReq = {
  ipa_hash: string;
  device_udid: string;
  identity_sha1: string;
  signed_bundle_id: string;
  name: string;
  enabled: boolean;
};

export type DeployResult = {
  app_id: number;
  upgraded: boolean;
};

export const getState = (forceRefresh = false) =>
  invoke<DesktopState>("get_state", { forceRefresh });
export const refreshDevices = (probe: boolean) => invoke<DeviceView[]>("refresh_devices", { probe });
export const probeSingleDevice = (udid: string) => invoke<DeviceView>("probe_single_device", { udid });
export const getDeviceApps = (udid: string) => invoke<InstalledApp[]>("get_device_apps", { udid });
export const getDeviceProfiles = (udid: string) => invoke<DeviceProfile[]>("get_device_profiles", { udid });
export const hideDevice = (udid: string) => invoke<void>("hide_device", { udid });
export const restoreDevice = (udid: string) => invoke<void>("restore_device", { udid });
export const importIpa = (path: string) => invoke<LibraryItem>("import_ipa", { path });
export const deleteLibraryIpa = (hash: string) => invoke<void>("delete_library_ipa", { hash });
export const deployApp = (req: DeployAppReq) => invoke<DeployResult>("deploy_app", { req });
export const renewApp = (appId: number) => invoke<number>("renew_app", { appId });
export const renewAllApps = () => invoke<number>("renew_all_apps");
export const setAppEnabled = (appId: number, enabled: boolean) => invoke<void>("set_app_enabled", { appId, enabled });
export const deleteApp = (appId: number) => invoke<void>("delete_app", { appId });
export const resumeJob = (jobId: number) => invoke<void>("resume_job", { jobId });
export const cancelJob = (jobId: number) => invoke<void>("cancel_job", { jobId });
export const clearFinishedJobs = () => invoke<number>("clear_finished_jobs");
export const triggerScanNow = () => invoke<void>("trigger_scan_now");
export const updatePolicy = (policy: Policy) => invoke<Policy>("update_policy", { policy });
export const exportBackupFile = (destPath: string, passphrase: string, includeIpas: boolean) =>
  invoke<void>("export_backup_file", { destPath, passphrase, includeIpas });
export const restoreBackupFile = (srcPath: string, passphrase: string) =>
  invoke<number>("restore_backup_file", { srcPath, passphrase });
export const openXcode = () => invoke<void>("open_xcode");
export const deleteLocalProfile = (uuid: string) => invoke<boolean>("delete_local_profile", { uuid });
export const listRecentXcodeProjects = () =>
  invoke<RecentXcodeProject[]>("list_recent_xcode_projects");
export const inspectXcodeProject = (path: string) => invoke<XcodeProjectInfo>("inspect_xcode_project", { path });
export const bindAppXcodeProject = (
  appId: number,
  projectPath: string,
  scheme: string,
  configuration: string,
) => invoke<void>("bind_app_xcode_project", { appId, projectPath, scheme, configuration });
export const buildAndUpdateApp = (appId: number) => invoke<number>("build_and_update_app", { appId });
export const buildAndDeployNewApp = (req: BuildDeployReq) =>
  invoke<number>("build_and_deploy_new_app", { req });

export async function pickXcodeProject(): Promise<string | null> {
  const res = await open({
    multiple: false,
    filters: [{ name: "Xcode 工程", extensions: ["xcodeproj", "xcworkspace"] }],
  });
  return typeof res === "string" ? res : null;
}

export async function pickIpaFile(): Promise<string | null> {
  const res = await open({
    multiple: false,
    filters: [{ name: "iOS IPA 安装包", extensions: ["ipa"] }],
  });
  return typeof res === "string" ? res : null;
}

export async function pickBackupOpenFile(): Promise<string | null> {
  const res = await open({
    multiple: false,
    filters: [{ name: "AutoSign 加密备份", extensions: ["asb"] }],
  });
  return typeof res === "string" ? res : null;
}

export async function pickBackupSaveFile(): Promise<string | null> {
  const stamp = new Date().toISOString().slice(0, 10);
  const res = await save({
    defaultPath: `autosign-mac-backup-${stamp}.asb`,
    filters: [{ name: "AutoSign 加密备份", extensions: ["asb"] }],
  });
  return typeof res === "string" ? res : null;
}
