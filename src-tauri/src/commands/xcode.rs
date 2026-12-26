use crate::models::BuildDeployReq;
use crate::state::{invalidate_xcode_cache, open_store, AppState};
use crate::tray::{send_notification, update_tray_summary};
use autosign_core::ipa::{
    delete_ipa_files, extract_ipa_icon, import_ipa_encrypted, save_cached_icon,
};
use autosign_core::store::{unix_now, LibraryItem};
use autosign_core::xcode::{
    build_project_to_ipa, delete_local_profile as remove_cached_profile, inspect_project,
    list_identities, list_recent_projects, RecentXcodeProject, XcodeProjectInfo,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use tauri::menu::MenuItem;
use tauri::{AppHandle, Emitter, State};
use tokio::sync::Notify;

#[tauri::command]
pub async fn open_xcode() -> Result<(), String> {
    Command::new("/usr/bin/open")
        .args(["-a", "Xcode"])
        .spawn()
        .map_err(|e| format!("打开 Xcode 失败: {e}"))?;
    Ok(())
}

#[tauri::command]
pub async fn delete_local_profile(uuid: String, state: State<'_, AppState>) -> Result<bool, String> {
    let cache = state.xcode_cache.clone();
    let res = tokio::task::spawn_blocking(move || {
        remove_cached_profile(&uuid).map_err(|e| format!("删除本地描述文件失败: {e}"))
    })
    .await
    .map_err(|e| e.to_string())??;
    invalidate_xcode_cache(&cache);
    Ok(res)
}

#[tauri::command]
pub async fn list_recent_xcode_projects(
    state: State<'_, AppState>,
) -> Result<Vec<RecentXcodeProject>, String> {
    let dir = state.state_dir.clone();
    tokio::task::spawn_blocking(move || {
        let mut by_path: std::collections::HashMap<String, RecentXcodeProject> =
            list_recent_projects()
                .into_iter()
                .map(|p| (p.path.clone(), p))
                .collect();

        if let Ok(store) = open_store(&dir) {
            if let Ok(apps) = store.list_apps() {
                for app in apps {
                    let raw = app.xcode_project.trim().trim_end_matches('/');
                    if raw.is_empty() {
                        continue;
                    }
                    let proj_path = Path::new(raw);
                    let kind = match proj_path.extension().and_then(|e| e.to_str()) {
                        Some("xcworkspace") => "xcworkspace",
                        Some("xcodeproj") => "xcodeproj",
                        _ => continue,
                    };
                    if !proj_path.exists() {
                        continue;
                    }
                    let modified = app.last_built.max(app.created);
                    match by_path.get_mut(raw) {
                        Some(existing) => {
                            if modified > existing.modified {
                                existing.modified = modified;
                            }
                        }
                        None => {
                            let name = proj_path
                                .file_stem()
                                .or_else(|| proj_path.file_name())
                                .and_then(|s| s.to_str())
                                .unwrap_or("XcodeProject")
                                .to_string();
                            by_path.insert(
                                raw.to_string(),
                                RecentXcodeProject {
                                    name,
                                    path: raw.to_string(),
                                    kind: kind.to_string(),
                                    modified,
                                },
                            );
                        }
                    }
                }
            }
        }

        let mut items: Vec<RecentXcodeProject> = by_path.into_values().collect();
        items.sort_by(|a, b| b.modified.cmp(&a.modified).then_with(|| a.name.cmp(&b.name)));
        items.truncate(12);
        Ok(items)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn inspect_xcode_project(path: String) -> Result<XcodeProjectInfo, String> {
    tokio::task::spawn_blocking(move || {
        inspect_project(Path::new(path.trim())).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn bind_app_xcode_project(
    app_id: i64,
    project_path: String,
    scheme: String,
    configuration: String,
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let dir = state.state_dir.clone();
    let p = project_path.trim().to_string();
    let s = scheme.trim().to_string();
    let c = if configuration.trim().is_empty() {
        "Release".to_string()
    } else {
        configuration.trim().to_string()
    };

    tokio::task::spawn_blocking(move || {
        if !p.is_empty() {
            let info = inspect_project(Path::new(&p)).map_err(|e| e.to_string())?;
            if s.is_empty() {
                return Err("请选择有效的 Scheme".to_string());
            }
            if !info.schemes.is_empty() && !info.schemes.iter().any(|x| x == &s) {
                return Err(format!("工程 {} 中未找到 Scheme「{s}」", info.name));
            }
        }
        let store = open_store(&dir)?;
        store
            .set_app_xcode_source(app_id, &p, &s, &c)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())??;

    let _ = app_handle.emit("state-changed", ());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_build_and_install(
    app_handle: AppHandle,
    state_dir: PathBuf,
    build_lock: Arc<tokio::sync::Mutex<()>>,
    tick_notify: Arc<Notify>,
    tray_status_item: Arc<Mutex<Option<MenuItem<tauri::Wry>>>>,
    app_id: i64,
    job_id: i64,
    app_name: String,
    project_path: String,
    scheme: String,
    configuration: String,
    override_name: Option<String>,
    override_signed_bundle: Option<String>,
) {
    tauri::async_runtime::spawn(async move {
        let _guard = build_lock.lock().await;
        let handle_bg = app_handle.clone();
        let dir_bg = state_dir.clone();
        let tray_bg = tray_status_item.clone();
        let name_bg = app_name.clone();
        let proj_bg = project_path.clone();
        let scheme_bg = scheme.clone();
        let cfg_bg = configuration.clone();

        let res = tokio::task::spawn_blocking(move || -> Result<Option<(String, String)>, String> {
            if let Ok(store) = open_store(&dir_bg) {
                if !store.is_job_open(job_id).unwrap_or(false) {
                    return Ok(None);
                }
            }
            let tmp_ipa = std::env::temp_dir().join(format!(
                "autosign-xcode-build-{}.ipa",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            let build_res = build_project_to_ipa(
                Path::new(&proj_bg),
                &scheme_bg,
                &cfg_bg,
                &dir_bg,
                &tmp_ipa,
            );
            if let Err(e) = build_res {
                let _ = fs::remove_file(&tmp_ipa);
                return Err(e.to_string());
            }

            if let Ok(store) = open_store(&dir_bg) {
                if !store.is_job_open(job_id).unwrap_or(false) {
                    let _ = fs::remove_file(&tmp_ipa);
                    return Ok(None);
                }
                let _ = store.update_job(
                    job_id,
                    "building",
                    "编译完成，正在预检、加密入库并提取图标…",
                    0,
                    0,
                    None,
                    unix_now(),
                );
                update_tray_summary(&handle_bg, &dir_bg, &tray_bg);
                let _ = handle_bg.emit("state-changed", ());
            }

            let report = import_ipa_encrypted(&tmp_ipa, &dir_bg)
                .map_err(|e| format!("预检或加密入库失败: {e}"));
            let extracted_icon = if report.is_ok() {
                extract_ipa_icon(&tmp_ipa).ok().flatten()
            } else {
                None
            };
            let _ = fs::remove_file(&tmp_ipa);
            let report = report?;

            save_cached_icon(&report.hash, &dir_bg, extracted_icon.as_deref());
            let now = unix_now();
            let item = LibraryItem {
                hash: report.hash.clone(),
                name: report.name.clone(),
                bundle: report.bundle_id.clone(),
                version: report.version.clone(),
                build: report.build.clone(),
                extensions: report.extensions.len() as i64,
                size: report.size,
                created: now,
            };
            let store = open_store(&dir_bg)?;
            store.upsert_library_item(&item).map_err(|e| e.to_string())?;
            store
                .update_app_after_build(
                    app_id,
                    override_name.as_deref(),
                    &report.bundle_id,
                    override_signed_bundle.as_deref(),
                    &report.hash,
                    now,
                )
                .map_err(|e| e.to_string())?;
            if let Ok(stale) =
                store.prune_unreferenced_library_by_bundle(&report.bundle_id, &report.hash)
            {
                for h in stale {
                    delete_ipa_files(&h, &dir_bg);
                }
            }

            let ver_label = format!("{} ({})", report.version, report.build);
            let _ = store.update_job(
                job_id,
                "queued",
                &format!("已编译 {ver_label}，等待签名并保数据覆盖安装…"),
                0,
                0,
                None,
                now,
            );
            Ok(Some((report.name, ver_label)))
        })
        .await;

        match res {
            Ok(Ok(Some(_))) => {
                update_tray_summary(&app_handle, &state_dir, &tray_status_item);
                let _ = app_handle.emit("state-changed", ());
                tick_notify.notify_one();
            }
            Ok(Ok(None)) => {
                update_tray_summary(&app_handle, &state_dir, &tray_status_item);
                let _ = app_handle.emit("state-changed", ());
            }
            Ok(Err(err_msg)) => {
                let now = unix_now();
                let mut should_notify = false;
                if let Ok(store) = open_store(&state_dir) {
                    if store.is_job_open(job_id).unwrap_or(false) {
                        let _ = store.update_job(job_id, "failed", &err_msg, 1, 0, Some(now), now);
                        let _ = store.update_app_error(app_id, "failed", &err_msg);
                        should_notify = true;
                    }
                }
                update_tray_summary(&app_handle, &state_dir, &tray_status_item);
                let _ = app_handle.emit("state-changed", ());
                if should_notify {
                    send_notification(&app_handle, &format!("{name_bg} 编译失败"), &err_msg);
                }
            }
            Err(join_err) => {
                let now = unix_now();
                let msg = join_err.to_string();
                if let Ok(store) = open_store(&state_dir) {
                    if store.is_job_open(job_id).unwrap_or(false) {
                        let _ = store.update_job(job_id, "failed", &msg, 1, 0, Some(now), now);
                    }
                }
                update_tray_summary(&app_handle, &state_dir, &tray_status_item);
                let _ = app_handle.emit("state-changed", ());
            }
        }
    });
}

#[tauri::command]
pub async fn build_and_update_app(
    app_id: i64,
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<i64, String> {
    let dir = state.state_dir.clone();
    let (job_id, app_name, proj, scheme, cfg) = tokio::task::spawn_blocking(move || {
        let store = open_store(&dir)?;
        let app = store
            .get_app(app_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "找不到指定的托管应用".to_string())?;
        if app.xcode_project.trim().is_empty() || app.xcode_scheme.trim().is_empty() {
            return Err("请先为该应用绑定 Xcode 工程与 Scheme".to_string());
        }
        let cfg = if app.xcode_config.trim().is_empty() {
            "Release".to_string()
        } else {
            app.xcode_config.clone()
        };
        let now = unix_now();
        let _ = store.cancel_open_jobs_for_app_with_reason(
            app.id,
            "已有新的编译更新任务，旧任务自动取消",
            now,
        );
        let reason = format!("正在编译 Xcode 工程（{} · {}）…", app.xcode_scheme, cfg);
        let job_id = store
            .create_job(&app.name, "build", Some(app.id), "building", &reason, now)
            .map_err(|e| e.to_string())?;
        Ok::<_, String>((job_id, app.name, app.xcode_project, app.xcode_scheme, cfg))
    })
    .await
    .map_err(|e| e.to_string())??;

    update_tray_summary(&app_handle, &state.state_dir, &state.tray_status_item);
    let _ = app_handle.emit("state-changed", ());

    spawn_build_and_install(
        app_handle,
        state.state_dir.clone(),
        state.build_lock.clone(),
        state.tick_notify.clone(),
        state.tray_status_item.clone(),
        app_id,
        job_id,
        app_name,
        proj,
        scheme,
        cfg,
        None,
        None,
    );
    Ok(job_id)
}

#[tauri::command]
pub async fn build_and_deploy_new_app(
    req: BuildDeployReq,
    app_handle: AppHandle,
    state: State<'_, AppState>,
) -> Result<i64, String> {
    let dir = state.state_dir.clone();
    let (app_id, job_id, app_name, proj, scheme, cfg, override_name, override_signed) =
        tokio::task::spawn_blocking(move || {
            let proj = req.project_path.trim().to_string();
            let scheme = req.scheme.trim().to_string();
            let cfg = if req.configuration.trim().is_empty() {
                "Release".to_string()
            } else {
                req.configuration.trim().to_string()
            };
            let info = inspect_project(Path::new(&proj)).map_err(|e| e.to_string())?;
            if scheme.is_empty() {
                return Err("请选择有效的 Scheme".to_string());
            }
            let identities = list_identities().map_err(|e| e.to_string())?;
            let ident = identities
                .into_iter()
                .find(|i| i.sha1.eq_ignore_ascii_case(&req.identity_sha1))
                .ok_or_else(|| "找不到指定的 Apple Development 签名身份".to_string())?;

            let custom_name = req.name.trim().to_string();
            let display_name = if custom_name.is_empty() {
                scheme.clone()
            } else {
                custom_name.clone()
            };
            let custom_bundle = req.signed_bundle_id.trim().to_string();
            let now = unix_now();
            let store = open_store(&dir)?;

            let app_id = if !custom_bundle.is_empty() {
                if let Some(existing) = store
                    .find_app_by_device_and_bundle(&req.device_udid, &custom_bundle)
                    .map_err(|e| e.to_string())?
                {
                    store
                        .set_app_xcode_source(existing.id, &proj, &scheme, &cfg)
                        .map_err(|e| e.to_string())?;
                    existing.id
                } else {
                    let id = store
                        .insert_app(
                            &display_name,
                            &custom_bundle,
                            &custom_bundle,
                            "",
                            &req.device_udid,
                            &ident.team_id,
                            &ident.sha1,
                            req.enabled,
                            now,
                        )
                        .map_err(|e| e.to_string())?;
                    store
                        .set_app_xcode_source(id, &proj, &scheme, &cfg)
                        .map_err(|e| e.to_string())?;
                    id
                }
            } else {
                let id = store
                    .insert_app(
                        &display_name,
                        "",
                        "",
                        "",
                        &req.device_udid,
                        &ident.team_id,
                        &ident.sha1,
                        req.enabled,
                        now,
                    )
                    .map_err(|e| e.to_string())?;
                store
                    .set_app_xcode_source(id, &proj, &scheme, &cfg)
                    .map_err(|e| e.to_string())?;
                id
            };

            let _ = store.cancel_open_jobs_for_app_with_reason(
                app_id,
                "已有新的编译部署任务，旧任务自动取消",
                now,
            );
            let reason = format!(
                "正在编译 Xcode 工程 {}（{} · {}）…",
                info.name, scheme, cfg
            );
            let job_id = store
                .create_job(&display_name, "build", Some(app_id), "building", &reason, now)
                .map_err(|e| e.to_string())?;

            Ok::<_, String>((
                app_id,
                job_id,
                display_name,
                proj,
                scheme,
                cfg,
                if custom_name.is_empty() { None } else { Some(custom_name) },
                if custom_bundle.is_empty() { None } else { Some(custom_bundle) },
            ))
        })
        .await
        .map_err(|e| e.to_string())??;

    update_tray_summary(&app_handle, &state.state_dir, &state.tray_status_item);
    let _ = app_handle.emit("state-changed", ());

    spawn_build_and_install(
        app_handle,
        state.state_dir.clone(),
        state.build_lock.clone(),
        state.tick_notify.clone(),
        state.tray_status_item.clone(),
        app_id,
        job_id,
        app_name,
        proj,
        scheme,
        cfg,
        override_name,
        override_signed,
    );
    Ok(job_id)
}
