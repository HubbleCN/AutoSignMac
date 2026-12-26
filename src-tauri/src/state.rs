use crate::models::{DesktopState, DeviceView, LibraryItemView, ManagedAppView, WorkerStatus};
use autosign_core::crypto::mask_udid;
use autosign_core::devices;
use autosign_core::ipa::extract_or_load_cached_icon;
use autosign_core::store::{unix_now, DeviceRow, LibraryItem, Store};
use autosign_core::xcode::{
    list_identities, list_local_profiles, ProvisioningProfile, SigningIdentity,
};
use base64::Engine as _;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tauri::menu::MenuItem;
use tokio::sync::Notify;

pub const XCODE_CACHE_TTL_SECS: i64 = 60;

#[derive(Default)]
pub struct XcodeCache {
    pub fetched_at: i64,
    pub identities: Vec<SigningIdentity>,
    pub profiles: Vec<ProvisioningProfile>,
}

pub struct AppState {
    pub state_dir: PathBuf,
    pub worker: Arc<Mutex<WorkerStatus>>,
    pub tick_notify: Arc<Notify>,
    pub scheduler_lock: Arc<tokio::sync::Mutex<()>>,
    pub build_lock: Arc<tokio::sync::Mutex<()>>,
    pub xcode_cache: Arc<Mutex<XcodeCache>>,
    pub tray_status_item: Arc<Mutex<Option<MenuItem<tauri::Wry>>>>,
}

pub fn open_store(dir: &Path) -> Result<Store, String> {
    Store::open(dir).map_err(|e| format!("打开数据库失败: {e}"))
}

pub fn load_xcode_credentials(
    cache_arc: &Arc<Mutex<XcodeCache>>,
    force_refresh: bool,
) -> (Vec<SigningIdentity>, Vec<ProvisioningProfile>) {
    let now = unix_now();
    if !force_refresh {
        if let Ok(cache) = cache_arc.lock() {
            if cache.fetched_at > 0 && now - cache.fetched_at < XCODE_CACHE_TTL_SECS {
                return (cache.identities.clone(), cache.profiles.clone());
            }
        }
    }
    let identities = list_identities().unwrap_or_default();
    let profiles = list_local_profiles().unwrap_or_default();
    if let Ok(mut cache) = cache_arc.lock() {
        cache.fetched_at = now;
        cache.identities = identities.clone();
        cache.profiles = profiles.clone();
    }
    (identities, profiles)
}

pub fn invalidate_xcode_cache(cache_arc: &Arc<Mutex<XcodeCache>>) {
    if let Ok(mut cache) = cache_arc.lock() {
        cache.fetched_at = 0;
    }
}

pub fn sync_devices_into_store(store: &Store, probe: bool) -> Result<Vec<DeviceView>, String> {
    let discovered = devices::list_devices().map_err(|e| format!("发现设备失败: {e}"))?;
    let now = unix_now();
    let existing: HashMap<String, _> = store
        .list_all_devices()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|d| (d.udid.to_uppercase(), d))
        .collect();

    for mut d in discovered {
        let prev = existing.get(&d.udid.to_uppercase());
        let is_hidden = prev.map(|p| p.hidden).unwrap_or(false);
        if probe && !is_hidden {
            let (online, locked, _, err) = devices::probe_device(&d.identifier);
            d.online = online;
            d.locked = locked;
            d.last_error = err;
        } else if let Some(p) = prev {
            d.online = p.online;
            d.locked = p.locked;
            d.last_error = p.last_error.clone();
        }
        store
            .upsert_device(
                &d.udid,
                &d.identifier,
                &d.name,
                &d.model,
                &d.os_version,
                &d.pairing_state,
                &d.transport_type,
                d.online,
                d.locked,
                &d.last_error,
                now,
            )
            .map_err(|e| e.to_string())?;
    }

    build_device_views(store)
}

pub fn map_device_views(rows: Vec<DeviceRow>) -> Vec<DeviceView> {
    rows.into_iter()
        .map(|d| DeviceView {
            udid_masked: mask_udid(&d.udid),
            udid: d.udid,
            core_id: d.core_id,
            name: d.name,
            model: d.model,
            os_version: d.os_version,
            pairing_state: d.pairing_state,
            transport_type: d.transport_type,
            online: d.online,
            locked: d.locked,
            last_seen: d.last_seen,
            last_error: d.last_error,
        })
        .collect()
}

pub fn build_device_views(store: &Store) -> Result<Vec<DeviceView>, String> {
    Ok(map_device_views(
        store.list_devices().map_err(|e| e.to_string())?,
    ))
}

pub fn resolve_core_id(state_dir: &Path, udid: &str) -> Result<String, String> {
    if let Ok(list) = devices::list_devices() {
        if let Some(d) = list.into_iter().find(|d| d.udid.eq_ignore_ascii_case(udid)) {
            return Ok(d.identifier);
        }
    }
    let store = open_store(state_dir)?;
    store
        .get_device(udid)
        .map_err(|e| e.to_string())?
        .map(|d| d.core_id)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| "未找到该设备的 CoreDevice 标识符".to_string())
}

pub fn build_desktop_state(
    state_dir: &Path,
    worker: WorkerStatus,
    xcode_cache: &Arc<Mutex<XcodeCache>>,
    force_refresh: bool,
) -> Result<DesktopState, String> {
    let store = open_store(state_dir)?;
    let policy = store.get_policy().map_err(|e| e.to_string())?;
    let (identities, profiles) = load_xcode_credentials(xcode_cache, force_refresh);

    let all_rows = store.list_all_devices().map_err(|e| e.to_string())?;
    let device_views = if all_rows.is_empty() {
        sync_devices_into_store(&store, false).unwrap_or_default()
    } else {
        build_device_views(&store)?
    };
    let hidden_devices = map_device_views(
        store.list_hidden_devices().map_err(|e| e.to_string())?,
    );

    let dev_map: HashMap<String, &DeviceView> = device_views
        .iter()
        .map(|d| (d.udid.to_uppercase(), d))
        .collect();
    let id_map: HashMap<String, &SigningIdentity> = identities
        .iter()
        .map(|id| (id.sha1.to_uppercase(), id))
        .collect();

    let raw_library = store.list_library().map_err(|e| e.to_string())?;
    let raw_apps = store.list_apps().map_err(|e| e.to_string())?;
    let lib_map: HashMap<&str, &LibraryItem> =
        raw_library.iter().map(|l| (l.hash.as_str(), l)).collect();

    let mut icon_map: HashMap<String, Option<String>> = HashMap::new();
    for hash in raw_library
        .iter()
        .map(|l| l.hash.as_str())
        .chain(raw_apps.iter().map(|a| a.ipa_hash.as_str()))
    {
        if !hash.is_empty() && !icon_map.contains_key(hash) {
            let data_url = extract_or_load_cached_icon(hash, state_dir).map(|bytes| {
                let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
                format!("data:image/png;base64,{encoded}")
            });
            icon_map.insert(hash.to_string(), data_url);
        }
    }

    let apps = raw_apps
        .into_iter()
        .map(|a| {
            let dev = dev_map.get(&a.device_udid.to_uppercase());
            let ident = id_map.get(&a.identity_sha1.to_uppercase());
            let lib_entry = lib_map.get(a.ipa_hash.as_str());
            let icon_data_url = icon_map.get(&a.ipa_hash).cloned().flatten();
            ManagedAppView {
                id: a.id,
                name: a.name,
                bundle_id: a.bundle_id,
                signed_bundle_id: a.signed_bundle_id,
                ipa_hash: a.ipa_hash,
                icon_data_url,
                device_udid: a.device_udid,
                device_name: dev.map(|d| d.name.clone()).unwrap_or_default(),
                device_online: dev.map(|d| d.online).unwrap_or(false),
                team_id: a.team_id,
                identity_sha1: a.identity_sha1,
                identity_email: ident.map(|i| i.email_hint.clone()).unwrap_or_default(),
                identity_team_name: ident.map(|i| i.team_name.clone()).unwrap_or_default(),
                expires: a.expires,
                enabled: a.enabled,
                profile_uuid: a.profile_uuid,
                status: a.status,
                last_signed: a.last_signed,
                last_installed: a.last_installed,
                last_error: a.last_error,
                xcode_project: a.xcode_project,
                xcode_scheme: a.xcode_scheme,
                xcode_config: a.xcode_config,
                last_built: a.last_built,
                ipa_version: lib_entry.map(|l| l.version.clone()).unwrap_or_default(),
                ipa_build: lib_entry.map(|l| l.build.clone()).unwrap_or_default(),
                created: a.created,
            }
        })
        .collect();

    let library = raw_library
        .into_iter()
        .map(|l| {
            let icon_data_url = icon_map.get(&l.hash).cloned().flatten();
            LibraryItemView {
                hash: l.hash,
                name: l.name,
                bundle: l.bundle,
                version: l.version,
                build: l.build,
                extensions: l.extensions,
                size: l.size,
                created: l.created,
                icon_data_url,
            }
        })
        .collect();
    let jobs = store.list_jobs().map_err(|e| e.to_string())?;
    let events = store.list_events().map_err(|e| e.to_string())?;

    Ok(DesktopState {
        policy,
        identities,
        profiles,
        devices: device_views,
        hidden_devices,
        apps,
        library,
        jobs,
        events,
        worker,
    })
}
