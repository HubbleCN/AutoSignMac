use crate::models::{DeployAppReq, DeployResult};
use crate::state::{open_store, AppState};
use crate::tray::update_tray_summary;
use autosign_core::ipa::{
    delete_ipa_files, extract_ipa_icon, import_ipa_encrypted, save_cached_icon,
};
use autosign_core::store::{unix_now, LibraryItem};
use autosign_core::xcode::list_identities;
use std::path::PathBuf;
use tauri::{AppHandle, Emitter, State};

#[tauri::command]
pub async fn import_ipa(path: String, state: State<'_, AppState>) -> Result<LibraryItem, String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        let src = PathBuf::from(&path);
        let report = import_ipa_encrypted(&src, &dir).map_err(|e| format!("导入 IPA 失败: {e}"))?;
        let extracted_icon = extract_ipa_icon(&src).ok().flatten();
        save_cached_icon(&report.hash, &dir, extracted_icon.as_deref());
        let item = LibraryItem {
            hash: report.hash,
            name: report.name,
            bundle: report.bundle_id,
            version: report.version,
            build: report.build,
            extensions: report.extensions.len() as i64,
            size: report.size,
            created: unix_now(),
        };
        store.upsert_library_item(&item).map_err(|e| e.to_string())?;
        if let Ok(stale) = store.prune_unreferenced_library_by_bundle(&item.bundle, &item.hash) {
            for h in stale {
                delete_ipa_files(&h, &dir);
            }
        }
        Ok(item)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn delete_library_ipa(hash: String, state: State<'_, AppState>) -> Result<(), String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        let refs = store
            .list_apps_by_ipa_hash(&hash)
            .map_err(|e| e.to_string())?;
        if !refs.is_empty() {
            let names: Vec<String> = refs.into_iter().map(|a| a.name).collect();
            return Err(format!(
                "该 IPA 正被托管应用「{}」用于 7 天自动续签，请先解绑应用或升级为新版 IPA 后再删除",
                names.join("、")
            ));
        }
        store.delete_library_item(&hash).map_err(|e| e.to_string())?;
        delete_ipa_files(&hash, &dir);
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn deploy_app(
    req: DeployAppReq,
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<DeployResult, String> {
    let dir = state.state_dir.clone();
    let notify = state.tick_notify.clone();
    let tray_item = state.tray_status_item.clone();
    let result = tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        let lib = store
            .list_library()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|i| i.hash == req.ipa_hash)
            .ok_or_else(|| "找不到指定的 IPA 安装包".to_string())?;
        let identities = list_identities().map_err(|e| e.to_string())?;
        let ident = identities
            .into_iter()
            .find(|i| i.sha1.eq_ignore_ascii_case(&req.identity_sha1))
            .ok_or_else(|| "找不到指定的 Apple Development 签名身份".to_string())?;

        let signed_bundle = req.signed_bundle_id.trim();
        let target_bundle = if signed_bundle.is_empty() {
            lib.bundle.as_str()
        } else {
            signed_bundle
        };
        let display_name = if req.name.trim().is_empty() {
            lib.name.as_str()
        } else {
            req.name.trim()
        };

        let now = unix_now();
        let (app_id, upgraded) = if let Some(existing) = store
            .find_app_by_device_and_bundle(&req.device_udid, target_bundle)
            .map_err(|e| e.to_string())?
        {
            store
                .update_app_deployment(
                    existing.id,
                    display_name,
                    &lib.bundle,
                    &lib.hash,
                    &ident.team_id,
                    &ident.sha1,
                    req.enabled,
                )
                .map_err(|e| e.to_string())?;
            if let Ok(stale) = store.prune_unreferenced_library_by_bundle(&lib.bundle, &lib.hash) {
                for h in stale {
                    delete_ipa_files(&h, &dir);
                }
            }
            store
                .enqueue_manual_job(existing.id, "upgrade", "原地升级并保数据覆盖安装", now)
                .map_err(|e| e.to_string())?;
            (existing.id, true)
        } else {
            let app_id = store
                .insert_app(
                    display_name,
                    &lib.bundle,
                    target_bundle,
                    &lib.hash,
                    &req.device_udid,
                    &ident.team_id,
                    &ident.sha1,
                    req.enabled,
                    now,
                )
                .map_err(|e| e.to_string())?;
            store
                .enqueue_manual_job(app_id, "deploy", "首次签名并覆盖安装", now)
                .map_err(|e| e.to_string())?;
            (app_id, false)
        };
        Ok::<_, String>(DeployResult { app_id, upgraded })
    })
    .await
    .map_err(|e| e.to_string())??;

    update_tray_summary(&app_handle, &state.state_dir, &tray_item);
    let _ = app_handle.emit("state-changed", ());
    notify.notify_one();
    Ok(result)
}

#[tauri::command]
pub async fn renew_app(
    app_id: i64,
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<i64, String> {
    let dir = state.state_dir.clone();
    let notify = state.tick_notify.clone();
    let tray_item = state.tray_status_item.clone();
    let job_id = tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        store
            .enqueue_manual_job(app_id, "renew", "用户手动触发续签", unix_now())
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    update_tray_summary(&app_handle, &state.state_dir, &tray_item);
    let _ = app_handle.emit("state-changed", ());
    notify.notify_one();
    Ok(job_id)
}

#[tauri::command]
pub async fn renew_all_apps(
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    let dir = state.state_dir.clone();
    let notify = state.tick_notify.clone();
    let tray_item = state.tray_status_item.clone();
    let count = tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        let now = unix_now();
        let apps = store.list_apps().map_err(|e| e.to_string())?;
        let mut n = 0usize;
        for app in apps {
            store
                .enqueue_manual_job(app.id, "renew", "用户触发全部续签", now)
                .map_err(|e| e.to_string())?;
            n += 1;
        }
        Ok::<_, String>(n)
    })
    .await
    .map_err(|e| e.to_string())??;
    if count > 0 {
        update_tray_summary(&app_handle, &state.state_dir, &tray_item);
        let _ = app_handle.emit("state-changed", ());
        notify.notify_one();
    }
    Ok(count)
}

#[tauri::command]
pub async fn set_app_enabled(app_id: i64, enabled: bool, state: State<'_, AppState>) -> Result<(), String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        store.set_app_enabled(app_id, enabled).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn delete_app(
    app_id: i64,
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let dir = state.state_dir.clone();
    let tray_item = state.tray_status_item.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        let _ = store.cancel_open_jobs_for_app(app_id, unix_now());
        store.delete_app(app_id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    update_tray_summary(&app_handle, &state.state_dir, &tray_item);
    let _ = app_handle.emit("state-changed", ());
    Ok(())
}

#[tauri::command]
pub async fn clear_finished_jobs(
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    let dir = state.state_dir.clone();
    let tray_item = state.tray_status_item.clone();
    let n = tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        store.clear_finished_jobs().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    update_tray_summary(&app_handle, &state.state_dir, &tray_item);
    let _ = app_handle.emit("state-changed", ());
    Ok(n)
}

#[tauri::command]
pub async fn resume_job(job_id: i64, state: State<'_, AppState>) -> Result<(), String> {
    let dir = state.state_dir.clone();
    let notify = state.tick_notify.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        store.resume_job(job_id, unix_now()).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;
    notify.notify_one();
    Ok(())
}

#[tauri::command]
pub async fn cancel_job(job_id: i64, state: State<'_, AppState>) -> Result<(), String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        store.cancel_job(job_id, unix_now()).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn trigger_scan_now(state: State<'_, AppState>) -> Result<(), String> {
    let dir = state.state_dir.clone();
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(store) = open_store(&dir) {
            let _ = store.wake_waiting_jobs(None);
        }
    })
    .await;
    state.tick_notify.notify_one();
    Ok(())
}
