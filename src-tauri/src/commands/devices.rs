use crate::models::DeviceView;
use crate::state::{open_store, resolve_core_id, sync_devices_into_store, AppState};
use autosign_core::crypto::mask_udid;
use autosign_core::devices::{self, DeviceProfile, InstalledApp};
use autosign_core::store::unix_now;
use tauri::State;

#[tauri::command]
pub async fn refresh_devices(probe: bool, state: State<'_, AppState>) -> Result<Vec<DeviceView>, String> {
    let dir = state.state_dir.clone();
    let worker_arc = state.worker.clone();
    let notify = state.tick_notify.clone();
    let (views, woke) = tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        let views = sync_devices_into_store(&store, probe)?;
        let mut woke_total = 0usize;
        if probe {
            if let Ok(mut w) = worker_arc.lock() {
                w.last_probe = unix_now();
            }
            for v in &views {
                if v.online && v.locked != Some(true) {
                    woke_total += store.wake_waiting_jobs(Some(&v.udid)).unwrap_or(0);
                }
            }
        }
        Ok::<_, String>((views, woke_total))
    })
    .await
    .map_err(|e| e.to_string())??;
    if woke > 0 {
        notify.notify_one();
    }
    Ok(views)
}

#[tauri::command]
pub async fn probe_single_device(udid: String, state: State<'_, AppState>) -> Result<DeviceView, String> {
    let dir = state.state_dir.clone();
    let worker_arc = state.worker.clone();
    let notify = state.tick_notify.clone();
    let (view, woke) = tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        let discovered = devices::list_devices().map_err(|e| e.to_string())?;
        let Some(mut dev) = discovered
            .into_iter()
            .find(|d| d.udid.eq_ignore_ascii_case(&udid))
        else {
            return Err("未在 CoreDevice 中发现该设备".to_string());
        };
        let (online, locked, _, err) = devices::probe_device(&dev.identifier);
        dev.online = online;
        dev.locked = locked;
        dev.last_error = err;
        let now = unix_now();
        store
            .upsert_device(
                &dev.udid,
                &dev.identifier,
                &dev.name,
                &dev.model,
                &dev.os_version,
                &dev.pairing_state,
                &dev.transport_type,
                dev.online,
                dev.locked,
                &dev.last_error,
                now,
            )
            .map_err(|e| e.to_string())?;
        let woke = if dev.online && dev.locked != Some(true) {
            store.wake_waiting_jobs(Some(&dev.udid)).unwrap_or(0)
        } else {
            0
        };
        if let Ok(mut w) = worker_arc.lock() {
            w.last_probe = now;
        }
        Ok((
            DeviceView {
                udid_masked: mask_udid(&dev.udid),
                udid: dev.udid,
                core_id: dev.identifier,
                name: dev.name,
                model: dev.model,
                os_version: dev.os_version,
                pairing_state: dev.pairing_state,
                transport_type: dev.transport_type,
                online: dev.online,
                locked: dev.locked,
                last_seen: now,
                last_error: dev.last_error,
            },
            woke,
        ))
    })
    .await
    .map_err(|e| e.to_string())??;
    if woke > 0 {
        notify.notify_one();
    }
    Ok(view)
}

#[tauri::command]
pub async fn get_device_apps(udid: String, state: State<'_, AppState>) -> Result<Vec<InstalledApp>, String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let core_id = resolve_core_id(&dir, &udid)?;
        devices::list_device_apps(&core_id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn get_device_profiles(udid: String, state: State<'_, AppState>) -> Result<Vec<DeviceProfile>, String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let core_id = resolve_core_id(&dir, &udid)?;
        devices::list_device_profiles(&core_id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn hide_device(udid: String, state: State<'_, AppState>) -> Result<(), String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        store
            .set_device_hidden(&udid, true)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn restore_device(udid: String, state: State<'_, AppState>) -> Result<(), String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        store
            .set_device_hidden(&udid, false)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
