use crate::models::DesktopState;
use crate::state::{build_desktop_state, open_store, AppState};
use autosign_core::backup::{export_backup, restore_backup};
use autosign_core::store::Policy;
use std::fs;
use tauri::{AppHandle, State};
use tauri_plugin_autostart::ManagerExt as AutostartExt;
use tracing::warn;

#[tauri::command]
pub async fn get_state(
    force_refresh: Option<bool>,
    state: State<'_, AppState>,
) -> Result<DesktopState, String> {
    let dir = state.state_dir.clone();
    let worker_snapshot = state.worker.lock().map(|w| w.clone()).unwrap_or_default();
    let cache = state.xcode_cache.clone();
    let force = force_refresh.unwrap_or(false);
    tokio::task::spawn_blocking(move || build_desktop_state(&dir, worker_snapshot, &cache, force))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn update_policy(
    policy: Policy,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Policy, String> {
    let clamped = Policy {
        hours: policy.hours.clamp(1, 144),
        scan: policy.scan.clamp(5, 360),
        retry: policy.retry.clamp(5, 360),
        threshold: policy.threshold.clamp(1, 10),
        autostart: policy.autostart,
    };

    let dir = state.state_dir.clone();
    let saved = clamped.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        store.update_policy(&saved).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;

    let manager = app.autolaunch();
    let res = if clamped.autostart {
        manager.enable()
    } else {
        manager.disable()
    };
    if let Err(err) = res {
        warn!("更新 LaunchAgent 开机自启状态失败: {err}");
    }

    state.tick_notify.notify_one();
    Ok(clamped)
}

#[tauri::command]
pub async fn export_backup_file(
    dest_path: String,
    passphrase: String,
    include_ipas: bool,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        let blob = export_backup(&store, &dir, &passphrase, include_ipas)
            .map_err(|e| format!("导出备份失败: {e}"))?;
        fs::write(&dest_path, blob).map_err(|e| format!("写入备份文件失败: {e}"))?;
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn restore_backup_file(
    src_path: String,
    passphrase: String,
    state: State<'_, AppState>,
) -> Result<usize, String> {
    let dir = state.state_dir.clone();
    let notify = state.tick_notify.clone();
    let _scheduler = state.scheduler_lock.lock().await;
    let _build = state.build_lock.lock().await;
    let count = tokio::task::spawn_blocking(move || {
        let blob = fs::read(&src_path).map_err(|e| format!("读取备份文件失败: {e}"))?;
        restore_backup(&blob, &dir, &passphrase).map_err(|e| format!("恢复备份失败: {e}"))
    })
    .await
    .map_err(|e| e.to_string())??;
    notify.notify_one();
    Ok(count)
}
