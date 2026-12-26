use crate::state::open_store;
use autosign_core::store::unix_now;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{App, AppHandle, Manager};
use tauri_plugin_notification::NotificationExt;
use tokio::sync::Notify;
use tracing::warn;

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

fn format_short_remaining(secs: i64) -> String {
    if secs <= 0 {
        return "已过期".to_string();
    }
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    if days > 0 {
        format!("{days}天{hours}小时")
    } else if hours > 0 {
        format!("{hours}小时")
    } else {
        format!("{}分钟", (secs / 60).max(1))
    }
}

pub fn compute_tray_summary(state_dir: &Path) -> String {
    let Ok(store) = open_store(state_dir) else {
        return "AutoSignMac · 后台运行中".to_string();
    };
    let jobs = store.open_jobs(None).unwrap_or_default();
    if let Some(j) = jobs
        .iter()
        .find(|j| matches!(j.state.as_str(), "building" | "signing" | "installing" | "verifying"))
    {
        return if j.state == "building" {
            format!("正在编译「{}」…", j.name)
        } else {
            format!("正在处理「{}」…", j.name)
        };
    }
    let auth_count = jobs.iter().filter(|j| j.state == "auth").count();
    if auth_count > 0 {
        return format!("{auth_count} 个任务需要重新登录 Xcode");
    }
    let paused_count = jobs.iter().filter(|j| j.state == "paused").count();
    if paused_count > 0 {
        return format!("{paused_count} 个任务已暂停，请检查");
    }
    let locked_count = jobs
        .iter()
        .filter(|j| j.ended.is_none() && j.state == "locked")
        .count();
    if locked_count > 0 {
        return format!("{locked_count} 个任务等待设备解锁");
    }
    let apps = store.list_apps().unwrap_or_default();
    if apps.is_empty() {
        return "暂无托管应用 · 后台待命".to_string();
    }
    let now = unix_now();
    if let Some(soonest) = apps
        .iter()
        .filter(|a| a.expires > 0)
        .map(|a| a.expires)
        .min()
    {
        format!(
            "托管 {} 个应用 · 最快 {} 后到期",
            apps.len(),
            format_short_remaining(soonest - now)
        )
    } else {
        format!("托管 {} 个应用 · 等待首次安装", apps.len())
    }
}

pub fn update_tray_summary(
    app: &AppHandle,
    state_dir: &Path,
    tray_status_item: &Arc<Mutex<Option<MenuItem<tauri::Wry>>>>,
) {
    let text = compute_tray_summary(state_dir);
    if let Ok(guard) = tray_status_item.lock() {
        if let Some(item) = guard.as_ref() {
            let _ = item.set_text(&text);
        }
    }
    if let Some(tray) = app.tray_by_id("main-tray") {
        let _ = tray.set_tooltip(Some(&format!("AutoSignMac · {text}")));
    }
}

pub fn send_notification(app: &AppHandle, title: &str, body: &str) {
    if let Err(err) = app.notification().builder().title(title).body(body).show() {
        warn!("发送系统通知失败: {err}");
    }
}

pub fn setup_tray(
    app: &App,
    state_dir: PathBuf,
    tick_notify: Arc<Notify>,
    tray_status_item: Arc<Mutex<Option<MenuItem<tauri::Wry>>>>,
) -> tauri::Result<()> {
    let status_text = compute_tray_summary(&state_dir);
    let status_item = MenuItem::with_id(app, "status", &status_text, false, None::<&str>)?;
    let sep_top = PredefinedMenuItem::separator(app)?;
    let show_item = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
    let scan_item = MenuItem::with_id(app, "scan", "立即扫描续签", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出 AutoSignMac", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&status_item, &sep_top, &show_item, &scan_item, &sep, &quit_item],
    )?;

    if let Ok(mut guard) = tray_status_item.lock() {
        *guard = Some(status_item);
    }

    let mut tray_builder = TrayIconBuilder::with_id("main-tray")
        .menu(&menu)
        .tooltip(&format!("AutoSignMac · {status_text}"))
        .on_menu_event(move |app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "scan" => {
                if let Ok(store) = open_store(&state_dir) {
                    let _ = store.wake_waiting_jobs(None);
                }
                tick_notify.notify_one();
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Ok(tray_icon) =
        tauri::image::Image::from_bytes(include_bytes!("../icons/tray-template.png"))
    {
        tray_builder = tray_builder.icon_templated(tray_icon);
    } else if let Some(icon) = app.default_window_icon().cloned() {
        tray_builder = tray_builder.icon(icon);
    }
    let _ = tray_builder.build(app)?;
    Ok(())
}
