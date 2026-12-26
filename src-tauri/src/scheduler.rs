use crate::models::WorkerStatus;
use crate::state::{invalidate_xcode_cache, open_store, XcodeCache};
use crate::tray::{send_notification, update_tray_summary};
use autosign_core::scheduler::{run_tick_with_hook, LiveRenewalEngine};
use autosign_core::store::unix_now;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::MenuItem;
use tauri::{AppHandle, Emitter};
use tokio::sync::Notify;
use tracing::{info, warn};

pub fn start_cache_cleanup(state_dir: PathBuf, build_lock: Arc<tokio::sync::Mutex<()>>) {
    tauri::async_runtime::spawn(async move {
        loop {
            let dir = state_dir.clone();
            let guard = build_lock.clone().lock_owned().await;
            let result = tokio::task::spawn_blocking(move || {
                let _guard = guard;
                autosign_core::build_cache::prune_build_cache(&dir, std::time::SystemTime::now())
            })
            .await;
            match result {
                Ok(Ok(0)) => {}
                Ok(Ok(count)) => info!("已清理 {count} 个超过 30 天未使用的构建缓存"),
                Ok(Err(err)) => warn!("构建缓存清理未全部完成: {err}"),
                Err(err) => warn!("构建缓存清理任务异常: {err}"),
            }
            tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
        }
    });
}

pub fn start_scheduler(
    app_handle: AppHandle,
    state_dir: PathBuf,
    worker: Arc<Mutex<WorkerStatus>>,
    tick_notify: Arc<Notify>,
    scheduler_lock: Arc<tokio::sync::Mutex<()>>,
    xcode_cache: Arc<Mutex<XcodeCache>>,
    tray_status_item: Arc<Mutex<Option<MenuItem<tauri::Wry>>>>,
) {
    if let Ok(mut w) = worker.lock() {
        w.running = true;
    }

    tauri::async_runtime::spawn(async move {
        // Give the UI a moment to finish initial rendering before first background tick
        tokio::time::sleep(Duration::from_secs(2)).await;
        update_tray_summary(&app_handle, &state_dir, &tray_status_item);

        loop {
            let sleep_secs = {
                let dir = state_dir.clone();
                let worker_arc = worker.clone();
                let cache_arc = xcode_cache.clone();
                let tray_arc = tray_status_item.clone();
                let handle_for_hook = app_handle.clone();
                let _guard = scheduler_lock.lock().await;

                let res = tokio::task::spawn_blocking(
                    move || -> (u64, Result<usize, String>, Vec<(String, String)>) {
                        let store = match open_store(&dir) {
                            Ok(s) => s,
                            Err(e) => return (30 * 60, Err(e), Vec::new()),
                        };
                        let before_states: HashMap<i64, String> = store
                            .list_jobs()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|j| (j.id, j.state))
                            .collect();

                        let scan_mins = store.get_policy().map(|p| p.scan).unwrap_or(30).max(5);
                        let scan_secs = (scan_mins as u64) * 60;
                        let mut engine = LiveRenewalEngine { state_dir: &dir };
                        let now = unix_now();
                        let tick_res = run_tick_with_hook(&store, &mut engine, now, || {
                            update_tray_summary(&handle_for_hook, &dir, &tray_arc);
                            let _ = handle_for_hook.emit("state-changed", ());
                        })
                        .map_err(|e| e.to_string());

                        let mut notifications: Vec<(String, String)> = Vec::new();
                        if let Ok(after_jobs) = store.list_jobs() {
                            for j in after_jobs {
                                let prev = before_states.get(&j.id).map(String::as_str);
                                if prev == Some(j.state.as_str()) {
                                    continue;
                                }
                                match j.state.as_str() {
                                    "verified" => notifications.push((
                                        format!("{} 续签成功", j.name),
                                        "已完成覆盖安装并核验描述文件到期时间推进。".to_string(),
                                    )),
                                    "auth" => notifications.push((
                                        "需要重新登录 Xcode".to_string(),
                                        format!("{} 续签暂停：{}", j.name, j.reason),
                                    )),
                                    "paused" => notifications.push((
                                        format!("{} 续签已暂停", j.name),
                                        j.reason.clone(),
                                    )),
                                    "locked" => notifications.push((
                                        "等待设备解锁".to_string(),
                                        format!("请解锁设备以继续为「{}」自动续签。", j.name),
                                    )),
                                    _ => {}
                                }
                            }
                        }

                        if matches!(tick_res, Ok(n) if n > 0) {
                            invalidate_xcode_cache(&cache_arc);
                        }

                        let after = unix_now();
                        let sleep_secs = match store.soonest_retry_ts().ok().flatten() {
                            Some(0) => 15,
                            Some(ts) => {
                                let delta = (ts - after).max(15) as u64;
                                delta.min(scan_secs)
                            }
                            None => scan_secs,
                        };
                        (sleep_secs, tick_res, notifications)
                    },
                )
                .await;

                match res {
                    Ok((secs, tick_res, notifications)) => {
                        let now = unix_now();
                        if let Ok(mut w) = worker_arc.lock() {
                            w.last_tick = now;
                            w.last_scan = now;
                            match tick_res {
                                Ok(n) => {
                                    w.last_error.clear();
                                    if n > 0 {
                                        info!("后台续签周期完成，核验通过 {n} 个应用");
                                    }
                                }
                                Err(e) => {
                                    warn!("后台续签周期出错: {e}");
                                    w.last_error = e;
                                }
                            }
                        }
                        for (title, body) in notifications {
                            send_notification(&app_handle, &title, &body);
                        }
                        update_tray_summary(&app_handle, &state_dir, &tray_status_item);
                        let _ = app_handle.emit("state-changed", ());
                        secs
                    }
                    Err(e) => {
                        if let Ok(mut w) = worker_arc.lock() {
                            w.last_error = e.to_string();
                        }
                        60
                    }
                }
            };

            // Sleep in 15s wall-clock heartbeats so waking a sleeping Mac triggers an immediate scan.
            let target_wall = unix_now() + sleep_secs as i64;
            let mut prev_wall = unix_now();
            loop {
                let remaining = target_wall - unix_now();
                if remaining <= 0 {
                    break;
                }
                let step = Duration::from_secs(remaining.min(15) as u64);
                let woken_by_notify = tokio::select! {
                    _ = tokio::time::sleep(step) => false,
                    _ = tick_notify.notified() => true,
                };
                if woken_by_notify {
                    break;
                }
                let curr_wall = unix_now();
                if curr_wall - prev_wall > 45 {
                    info!("检测到系统从休眠唤醒，立即触发续签扫描");
                    if let Ok(store) = open_store(&state_dir) {
                        let _ = store.wake_waiting_jobs(None);
                    }
                    break;
                }
                prev_wall = curr_wall;
            }
        }
    });
}
