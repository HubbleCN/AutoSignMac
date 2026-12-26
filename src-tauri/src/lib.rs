mod commands;
mod models;
mod scheduler;
mod state;
mod tray;

use autosign_core::default_data_dir;
use models::WorkerStatus;
use scheduler::start_scheduler;
use state::{AppState, XcodeCache};
use std::fs;
use std::sync::{Arc, Mutex};
use tauri::menu::MenuItem;
use tauri::{RunEvent, WindowEvent};
use tauri_plugin_autostart::MacosLauncher;
use tokio::sync::Notify;
use tray::{setup_tray, show_main_window};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .try_init();

    let state_dir = default_data_dir();
    let _ = fs::create_dir_all(&state_dir);

    let worker = Arc::new(Mutex::new(WorkerStatus::default()));
    let tick_notify = Arc::new(Notify::new());
    let scheduler_lock = Arc::new(tokio::sync::Mutex::new(()));
    let build_lock = Arc::new(tokio::sync::Mutex::new(()));
    let xcode_cache = Arc::new(Mutex::new(XcodeCache::default()));
    let tray_status_item: Arc<Mutex<Option<MenuItem<tauri::Wry>>>> = Arc::new(Mutex::new(None));

    let app_state = AppState {
        state_dir: state_dir.clone(),
        worker: worker.clone(),
        tick_notify: tick_notify.clone(),
        scheduler_lock: scheduler_lock.clone(),
        build_lock: build_lock.clone(),
        xcode_cache: xcode_cache.clone(),
        tray_status_item: tray_status_item.clone(),
    };

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, None))
        .manage(app_state)
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(move |app| {
            if let Ok(store) = state::open_store(&state_dir) {
                store.recover_startup_jobs(autosign_core::store::unix_now())?;
                if let Ok(stale) = store.prune_duplicate_library_items() {
                    for h in stale {
                        autosign_core::ipa::delete_ipa_files(&h, &state_dir);
                    }
                }
            }

            setup_tray(
                app,
                state_dir.clone(),
                tick_notify.clone(),
                tray_status_item.clone(),
            )?;

            scheduler::start_cache_cleanup(state_dir.clone(), build_lock.clone());
            start_scheduler(
                app.handle().clone(),
                state_dir.clone(),
                worker.clone(),
                tick_notify.clone(),
                scheduler_lock.clone(),
                xcode_cache.clone(),
                tray_status_item.clone(),
            );
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::system::get_state,
            commands::system::update_policy,
            commands::system::export_backup_file,
            commands::system::restore_backup_file,
            commands::devices::refresh_devices,
            commands::devices::probe_single_device,
            commands::devices::get_device_apps,
            commands::devices::get_device_profiles,
            commands::devices::hide_device,
            commands::devices::restore_device,
            commands::apps::import_ipa,
            commands::apps::delete_library_ipa,
            commands::apps::deploy_app,
            commands::apps::renew_app,
            commands::apps::renew_all_apps,
            commands::apps::set_app_enabled,
            commands::apps::delete_app,
            commands::apps::resume_job,
            commands::apps::cancel_job,
            commands::apps::clear_finished_jobs,
            commands::apps::trigger_scan_now,
            commands::xcode::open_xcode,
            commands::xcode::delete_local_profile,
            commands::xcode::list_recent_xcode_projects,
            commands::xcode::inspect_xcode_project,
            commands::xcode::bind_app_xcode_project,
            commands::xcode::build_and_update_app,
            commands::xcode::build_and_deploy_new_app,
        ])
        .build(tauri::generate_context!())
        .expect("error while building AutoSignMac");

    app.run(|app_handle, event| {
        #[cfg(target_os = "macos")]
        if let RunEvent::Reopen {
            has_visible_windows,
            ..
        } = event
        {
            if !has_visible_windows {
                show_main_window(app_handle);
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (app_handle, event);
    });
}
