use crate::devices::{self, VerifyResult};
use crate::ipa;
use crate::store::{AppRow, Store};
use crate::xcode;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Error)]
pub enum RenewalError {
    #[error("device offline: {0}")]
    Offline(String),
    #[error("device locked: {0}")]
    Locked(String),
    #[error("auth required: {0}")]
    AuthRequired(String),
    #[error("failed: {0}")]
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct ProvisionResult {
    pub profile_uuid: String,
    pub expires: i64,
    pub app_dir_marker: String,
}

/// Abstract renewal operations so the state machine can be rigorously unit-tested (21-day simulation).
pub trait RenewalEngine {
    fn probe_device(&mut self, udid: &str) -> Result<bool, RenewalError>;
    fn refresh_and_install(
        &mut self,
        app: &AppRow,
        now: i64,
        report: &mut dyn FnMut(&str, &str),
    ) -> Result<ProvisionResult, RenewalError>;
    fn verify(
        &mut self,
        app: &AppRow,
        expected_uuid: &str,
        min_expiry: i64,
    ) -> Result<VerifyResult, RenewalError>;
}

/// Production engine backed by native Xcode (`xcodebuild`), `codesign`, and `xcrun devicectl`.
pub struct LiveRenewalEngine<'a> {
    pub state_dir: &'a Path,
}

impl<'a> RenewalEngine for LiveRenewalEngine<'a> {
    fn probe_device(&mut self, udid: &str) -> Result<bool, RenewalError> {
        let devs = devices::list_devices().map_err(|e| RenewalError::Offline(e.to_string()))?;
        let Some(dev) = devs.into_iter().find(|d| d.udid.eq_ignore_ascii_case(udid)) else {
            return Err(RenewalError::Offline("未在 CoreDevice 中发现目标设备".to_string()));
        };
        let (online, locked, unlocked_since_boot, err) = devices::probe_device(&dev.identifier);
        if !online {
            return Err(RenewalError::Offline(err));
        }
        if unlocked_since_boot == Some(false) {
            return Err(RenewalError::Locked(
                "设备重启后尚未首次解锁，等待解锁后自动续签".to_string(),
            ));
        }
        if locked == Some(true) {
            return Err(RenewalError::Locked(
                "设备当前已锁屏，等待解锁后自动续签".to_string(),
            ));
        }
        if unlocked_since_boot.is_none() && !err.is_empty() {
            return Err(RenewalError::Locked(err));
        }
        Ok(true)
    }

    fn refresh_and_install(
        &mut self,
        app: &AppRow,
        _now: i64,
        report: &mut dyn FnMut(&str, &str),
    ) -> Result<ProvisionResult, RenewalError> {
        let devs = devices::list_devices().map_err(|e| RenewalError::Offline(e.to_string()))?;
        let Some(dev) = devs
            .into_iter()
            .find(|d| d.udid.eq_ignore_ascii_case(&app.device_udid))
        else {
            return Err(RenewalError::Offline("目标设备当前离线".to_string()));
        };

        let work_dir =
            std::env::temp_dir().join(format!("autosign-resign-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&work_dir).map_err(|e| RenewalError::Failed(e.to_string()))?;
        let _cleanup = TempDirGuard(work_dir.clone());

        let tmp_ipa = work_dir.join("source.ipa");
        ipa::materialize_ipa_temp(&app.ipa_hash, self.state_dir, &tmp_ipa)
            .map_err(|e| RenewalError::Failed(e.to_string()))?;

        let report_ipa =
            ipa::preflight_ipa(&tmp_ipa).map_err(|e| RenewalError::Failed(e.to_string()))?;

        report("signing", "正在通过 Xcode 刷新 7 天描述文件…");
        let (raw_prof, prof) = xcode::provision_fresh_profile(
            &app.team_id,
            &app.signed_bundle_id,
            &app.device_udid,
            true,
        )
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("会话") || msg.contains("登录") {
                RenewalError::AuthRequired(msg)
            } else {
                RenewalError::Failed(msg)
            }
        })?;

        let mut ext_profiles = HashMap::new();
        for ext in &report_ipa.extensions {
            let new_ext_bundle = if !report_ipa.bundle_id.is_empty()
                && ext.bundle_id.starts_with(&report_ipa.bundle_id)
            {
                format!(
                    "{}{}",
                    app.signed_bundle_id,
                    &ext.bundle_id[report_ipa.bundle_id.len()..]
                )
            } else {
                ext.bundle_id.clone()
            };
            let (ext_raw, ext_prof) = xcode::provision_fresh_profile(
                &app.team_id,
                &new_ext_bundle,
                &app.device_udid,
                true,
            )
            .map_err(|e| {
                let msg = e.to_string();
                if msg.contains("会话") || msg.contains("登录") {
                    RenewalError::AuthRequired(msg)
                } else {
                    RenewalError::Failed(format!("扩展 {new_ext_bundle} 描述文件失败: {msg}"))
                }
            })?;
            ext_profiles.insert(new_ext_bundle, (ext_raw, ext_prof));
        }

        report("signing", "正在使用本机钥匙串证书重签 IPA…");
        let resign_dir = work_dir.join("app");
        let signed_app = ipa::resign_ipa(
            &tmp_ipa,
            &resign_dir,
            &app.identity_sha1,
            &raw_prof,
            &prof,
            &ext_profiles,
            &app.signed_bundle_id,
            Some(&app.name),
        )
        .map_err(|e| RenewalError::Failed(e.to_string()))?;

        report("installing", "正在向设备保数据覆盖安装…");
        devices::install_app_bundle(&dev.identifier, &signed_app).map_err(|e| match e {
            devices::DeviceError::Offline(m) => RenewalError::Offline(m),
            devices::DeviceError::Locked(m) => RenewalError::Locked(m),
            devices::DeviceError::Command(msg) => {
                // Device may have auto-locked or gone offline mid-signing (e.g. CoreDeviceError 3002).
                let (online, locked, unlocked_since_boot, _) =
                    devices::probe_device(&dev.identifier);
                if !online {
                    RenewalError::Offline("安装时设备已离线，等待上线后自动重试".to_string())
                } else if locked == Some(true) || unlocked_since_boot == Some(false) {
                    RenewalError::Locked("安装时设备已锁屏，等待解锁后自动续签".to_string())
                } else {
                    RenewalError::Failed(msg)
                }
            }
            other => RenewalError::Failed(other.to_string()),
        })?;

        Ok(ProvisionResult {
            profile_uuid: prof.uuid,
            expires: prof.expires,
            app_dir_marker: dev.identifier,
        })
    }

    fn verify(
        &mut self,
        app: &AppRow,
        expected_uuid: &str,
        min_expiry: i64,
    ) -> Result<VerifyResult, RenewalError> {
        let devs = devices::list_devices().map_err(|e| RenewalError::Offline(e.to_string()))?;
        let Some(dev) = devs
            .into_iter()
            .find(|d| d.udid.eq_ignore_ascii_case(&app.device_udid))
        else {
            return Err(RenewalError::Offline("核验时设备离线".to_string()));
        };
        devices::verify_installed_app_for_team(
            &dev.identifier,
            &app.signed_bundle_id,
            expected_uuid,
            &app.team_id,
            min_expiry,
        )
        .map_err(|e| match e {
            devices::DeviceError::Locked(m) => RenewalError::Locked(m),
            other => RenewalError::Offline(other.to_string()),
        })
    }
}

/// Execute one deterministic scheduler tick at simulated/real timestamp `now`.
pub fn run_tick<E: RenewalEngine>(
    store: &Store,
    engine: &mut E,
    now: i64,
) -> Result<usize, crate::store::StoreError> {
    run_tick_with_hook(store, engine, now, || {})
}

/// Execute one scheduler tick, invoking `on_change` whenever any job transitions state so
/// the desktop shell can emit real-time UI updates and refresh tray summaries immediately.
pub fn run_tick_with_hook<E: RenewalEngine, H: FnMut()>(
    store: &Store,
    engine: &mut E,
    now: i64,
    mut on_change: H,
) -> Result<usize, crate::store::StoreError> {
    let policy = store.get_policy()?;
    let apps = store.list_apps()?;
    let mut verified_count = 0usize;

    // 1. First recover any open jobs left in `signing` / `installing` / `verifying` (verify before re-installing!)
    for job in store.list_jobs()? {
        if job.ended.is_some() {
            continue;
        }
        if let Some(app_id) = job.app_id {
            if let Some(app) = store.get_app(app_id)? {
                if matches!(job.state.as_str(), "installing" | "verifying") {
                    match engine.verify(&app, "", app.expires) {
                        Ok(res) if res.ok => {
                            let resolved_uuid = if !res.profile_uuid.is_empty() {
                                res.profile_uuid.as_str()
                            } else {
                                app.profile_uuid.as_str()
                            };
                            store.update_app_verified(
                                app.id,
                                resolved_uuid,
                                res.profile_expires_ts,
                                now,
                            )?;
                            store.update_job(
                                job.id,
                                "verified",
                                "重启后核验已推进，无需重复覆盖安装",
                                job.attempts,
                                0,
                                Some(now),
                                now,
                            )?;
                            on_change();
                            verified_count += 1;
                            continue;
                        }
                        Ok(_) => {
                            store.update_job(
                                job.id,
                                "retry",
                                "重启后核验未发现到期时间推进，等待重试",
                                job.attempts,
                                now,
                                None,
                                now,
                            )?;
                            on_change();
                        }
                        Err(RenewalError::Offline(msg)) => {
                            store.update_job(job.id, "offline", &msg, job.attempts, now + 60, None, now)?;
                            on_change();
                            continue;
                        }
                        Err(RenewalError::Locked(msg)) => {
                            store.update_job(job.id, "locked", &msg, job.attempts, now + 60, None, now)?;
                            on_change();
                            continue;
                        }
                        Err(_) => {}
                    }
                }
            }
        }
    }

    // 2. Scan apps with an explicit open job OR enabled apps entering the renewal window
    for snapshot in apps {
        let Some(app) = store.get_app(snapshot.id)? else {
            continue;
        };
        let existing = store
            .list_jobs()?
            .into_iter()
            .find(|j| j.app_id == Some(app.id) && j.ended.is_none());

        let (job_id, attempts) = match existing {
            Some(j) => {
                if matches!(j.state.as_str(), "paused" | "auth" | "building") || j.next_retry > now {
                    continue;
                }
                (j.id, j.attempts)
            }
            None => {
                if !app.enabled {
                    continue;
                }
                let due = app.expires == 0 || (app.expires - now) <= policy.hours * 3600;
                if !due {
                    continue;
                }
                let id = store.create_job(&app.name, "renew", Some(app.id), "queued", "进入续签窗口", now)?;
                on_change();
                (id, 0)
            }
        };

        // Check device connectivity & lock state first (offline/locked NEVER increments attempts)
        let probe_res = engine.probe_device(&app.device_udid);
        if !store.is_job_open(job_id)? {
            continue;
        }
        match probe_res {
            Ok(_) => {}
            Err(RenewalError::Offline(msg)) => {
                store.update_job(job_id, "offline", &msg, attempts, now + policy.scan * 60, None, now)?;
                store.update_app_error(app.id, "offline", &msg)?;
                on_change();
                continue;
            }
            Err(RenewalError::Locked(msg)) => {
                store.update_job(job_id, "locked", &msg, attempts, now + 60, None, now)?;
                store.update_app_error(app.id, "locked", &msg)?;
                on_change();
                continue;
            }
            Err(e) => {
                let next_attempts = attempts + 1;
                let state = if next_attempts >= policy.threshold { "paused" } else { "retry" };
                let ended = if state == "paused" { Some(now) } else { None };
                store.update_job(job_id, state, &e.to_string(), next_attempts, now + policy.retry * 60, ended, now)?;
                store.update_app_error(app.id, state, &e.to_string())?;
                on_change();
                continue;
            }
        }

        // Re-fetch fresh AppRow right before installing in case a concurrent build updated ipa_hash.
        let Some(app) = store.get_app(app.id)? else {
            continue;
        };

        let mut progress_cb = |phase: &str, msg: &str| {
            if store.is_job_open(job_id).unwrap_or(false) {
                let _ = store.update_job(job_id, phase, msg, attempts, 0, None, now);
                on_change();
            }
        };

        let install_res = engine.refresh_and_install(&app, now, &mut progress_cb);
        if !store.is_job_open(job_id)? {
            continue;
        }
        match install_res {
            Ok(prov) => {
                store.update_job(job_id, "verifying", "正在核验设备应用与描述文件到期时间…", attempts, 0, None, now)?;
                on_change();
                let verify_res = engine.verify(&app, &prov.profile_uuid, app.expires);
                if !store.is_job_open(job_id)? {
                    continue;
                }
                match verify_res {
                    Ok(v) if v.ok => {
                        store.update_app_verified(app.id, &prov.profile_uuid, v.profile_expires_ts, now)?;
                        store.update_job(
                            job_id,
                            "verified",
                            "覆盖安装并核验描述文件到期时间推进成功",
                            attempts,
                            0,
                            Some(now),
                            now,
                        )?;
                        on_change();
                        verified_count += 1;
                    }
                    Ok(v) => {
                        let next_attempts = attempts + 1;
                        let state = if next_attempts >= policy.threshold { "paused" } else { "retry" };
                        let ended = if state == "paused" { Some(now) } else { None };
                        store.update_job(job_id, state, &v.reason, next_attempts, now + policy.retry * 60, ended, now)?;
                        store.update_app_error(app.id, state, &v.reason)?;
                        on_change();
                    }
                    Err(RenewalError::Offline(msg)) => {
                        store.update_job(job_id, "offline", &msg, attempts, now + policy.scan * 60, None, now)?;
                        on_change();
                    }
                    Err(RenewalError::Locked(msg)) => {
                        store.update_job(job_id, "locked", &msg, attempts, now + 60, None, now)?;
                        on_change();
                    }
                    Err(e) => {
                        let next_attempts = attempts + 1;
                        let state = if next_attempts >= policy.threshold { "paused" } else { "retry" };
                        let ended = if state == "paused" { Some(now) } else { None };
                        store.update_job(job_id, state, &e.to_string(), next_attempts, now + policy.retry * 60, ended, now)?;
                        on_change();
                    }
                }
            }
            Err(RenewalError::Offline(msg)) => {
                store.update_job(job_id, "offline", &msg, attempts, now + policy.scan * 60, None, now)?;
                store.update_app_error(app.id, "offline", &msg)?;
                on_change();
            }
            Err(RenewalError::Locked(msg)) => {
                store.update_job(job_id, "locked", &msg, attempts, now + 60, None, now)?;
                store.update_app_error(app.id, "locked", &msg)?;
                on_change();
            }
            Err(RenewalError::AuthRequired(msg)) => {
                store.update_job(job_id, "auth", &msg, attempts, 0, Some(now), now)?;
                store.update_app_error(app.id, "auth", &msg)?;
                on_change();
            }
            Err(RenewalError::Failed(msg)) => {
                let next_attempts = attempts + 1;
                let state = if next_attempts >= policy.threshold { "paused" } else { "retry" };
                let ended = if state == "paused" { Some(now) } else { None };
                store.update_job(job_id, state, &msg, next_attempts, now + policy.retry * 60, ended, now)?;
                store.update_app_error(app.id, state, &msg)?;
                on_change();
            }
        }
    }

    Ok(verified_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockEngine {
        online: bool,
        locked: bool,
        auth_fail: bool,
        reject_verify_same_expiry: bool,
        seq: u32,
        install_calls: u32,
    }

    impl RenewalEngine for MockEngine {
        fn probe_device(&mut self, _udid: &str) -> Result<bool, RenewalError> {
            if !self.online {
                return Err(RenewalError::Offline("offline".to_string()));
            }
            if self.locked {
                return Err(RenewalError::Locked("locked".to_string()));
            }
            Ok(true)
        }

        fn refresh_and_install(
            &mut self,
            app: &AppRow,
            now: i64,
            report: &mut dyn FnMut(&str, &str),
        ) -> Result<ProvisionResult, RenewalError> {
            report("signing", "mock signing");
            if self.auth_fail {
                return Err(RenewalError::AuthRequired("need xcode login".to_string()));
            }
            report("installing", "mock installing");
            self.install_calls += 1;
            self.seq += 1;
            let expires = if self.reject_verify_same_expiry {
                app.expires
            } else {
                now + 7 * 86400
            };
            Ok(ProvisionResult {
                profile_uuid: format!("uuid-{}", self.seq),
                expires,
                app_dir_marker: "dev".to_string(),
            })
        }

        fn verify(
            &mut self,
            app: &AppRow,
            expected_uuid: &str,
            min_expiry: i64,
        ) -> Result<VerifyResult, RenewalError> {
            let new_exp = if self.reject_verify_same_expiry {
                app.expires
            } else {
                min_expiry + 4 * 86400
            };
            Ok(VerifyResult {
                ok: new_exp > min_expiry,
                app_present: true,
                profile_present: true,
                profile_uuid: if expected_uuid.is_empty() {
                    format!("uuid-{}", self.seq)
                } else {
                    expected_uuid.to_string()
                },
                profile_expires_ts: new_exp,
                reason: if new_exp > min_expiry {
                    "ok".to_string()
                } else {
                    "expiry did not advance".to_string()
                },
            })
        }
    }

    #[test]
    fn unattended_21_day_simulation_and_fault_rules() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let start = 1_800_000_000i64;
        let app_id = store
            .insert_app("TestApp", "com.t", "com.t", "h", "U1", "T1", "S1", true, start)
            .unwrap();
        store
            .update_app_verified(app_id, "uuid-0", start + 7 * 86400, start)
            .unwrap();

        let mut engine = MockEngine {
            online: true,
            locked: false,
            auth_fail: false,
            reject_verify_same_expiry: false,
            seq: 0,
            install_calls: 0,
        };

        let mut renewals = 0usize;
        let mut t = start;
        for step in 0..(21 * 48) {
            t += 1800; // 30-min scan
            // Simulate device offline/locked for hours on day 4 without counting failures
            engine.online = !(step >= 190 && step <= 200);
            engine.locked = step >= 201 && step <= 205;
            renewals += run_tick(&store, &mut engine, t).unwrap();
        }
        assert!(renewals >= 4, "expected >= 4 renewals across 21 days, got {renewals}");
        assert!(store.get_app(app_id).unwrap().unwrap().expires > t);
        assert!(store.list_jobs().unwrap().iter().all(|j| j.state == "verified"));
    }

    #[test]
    fn offline_never_counts_failure_and_auth_pauses_immediately() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let now = 1_800_000_000i64;
        let app_id = store
            .insert_app("TestApp", "com.t", "com.t", "h", "U1", "T1", "S1", true, now)
            .unwrap();

        let mut engine = MockEngine {
            online: false,
            locked: false,
            auth_fail: false,
            reject_verify_same_expiry: false,
            seq: 0,
            install_calls: 0,
        };

        for i in 0..10 {
            run_tick(&store, &mut engine, now + i * 3600).unwrap();
        }
        let job = store.list_jobs().unwrap().into_iter().next().unwrap();
        assert_eq!(job.state, "offline");
        assert_eq!(job.attempts, 0);

        // Come back online with auth error -> pauses immediately as `auth`
        engine.online = true;
        engine.auth_fail = true;
        run_tick(&store, &mut engine, now + 20 * 3600).unwrap();
        let job2 = store.list_jobs().unwrap().into_iter().next().unwrap();
        assert_eq!(job2.state, "auth");
        assert!(job2.ended.is_some());

        // App must still exist
        assert!(store.get_app(app_id).unwrap().is_some());
    }

    #[test]
    fn rejects_unadvanced_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let now = 1_800_000_000i64;
        let app_id = store
            .insert_app("TestApp", "com.t", "com.t", "h", "U1", "T1", "S1", true, now)
            .unwrap();
        store
            .update_app_verified(app_id, "uuid-0", now + 3600, now)
            .unwrap();

        let mut engine = MockEngine {
            online: true,
            locked: false,
            auth_fail: false,
            reject_verify_same_expiry: true,
            seq: 0,
            install_calls: 0,
        };
        let verified = run_tick(&store, &mut engine, now + 10).unwrap();
        assert_eq!(verified, 0);
        let job = store.list_jobs().unwrap().into_iter().next().unwrap();
        assert_eq!(job.state, "retry");
        assert_eq!(job.attempts, 1);
    }

    #[test]
    fn manual_renew_runs_even_when_not_expiring_and_resume_cancel_work() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let now = 1_800_000_000i64;
        let app_id = store
            .insert_app("ManualApp", "com.m", "com.m", "h", "U1", "T1", "S1", false, now)
            .unwrap();
        store
            .update_app_verified(app_id, "uuid-0", now + 6 * 86400, now)
            .unwrap();

        let mut engine = MockEngine {
            online: true,
            locked: false,
            auth_fail: false,
            reject_verify_same_expiry: false,
            seq: 0,
            install_calls: 0,
        };

        // Disabled and far from expiry -> auto tick does nothing
        assert_eq!(run_tick(&store, &mut engine, now + 60).unwrap(), 0);
        assert_eq!(engine.install_calls, 0);

        // Enqueue manual renew -> executes immediately even though auto-renew is disabled
        let job_id = store
            .enqueue_manual_job(app_id, "renew", "manual trigger", now + 60)
            .unwrap();
        assert_eq!(run_tick(&store, &mut engine, now + 60).unwrap(), 1);
        assert_eq!(engine.install_calls, 1);
        assert_eq!(
            store.list_jobs().unwrap().into_iter().find(|j| j.id == job_id).unwrap().state,
            "verified"
        );

        // Pause then resume and cancel
        let j2 = store.create_job("ManualApp", "renew", Some(app_id), "paused", "err", now + 100).unwrap();
        store.resume_job(j2, now + 120).unwrap();
        assert_eq!(
            store.list_jobs().unwrap().into_iter().find(|j| j.id == j2).unwrap().state,
            "queued"
        );
        store.cancel_job(j2, now + 130).unwrap();
        let cancelled = store.list_jobs().unwrap().into_iter().find(|j| j.id == j2).unwrap();
        assert_eq!(cancelled.state, "cancelled");
        assert!(cancelled.ended.is_some());

        // Locked device uses 60s short retry, counts 0 failures, and wake_waiting_jobs clears next_retry
        engine.locked = true;
        let j3 = store
            .enqueue_manual_job(app_id, "renew", "locked check", now + 200)
            .unwrap();
        assert_eq!(run_tick(&store, &mut engine, now + 200).unwrap(), 0);
        let locked_job = store.list_jobs().unwrap().into_iter().find(|j| j.id == j3).unwrap();
        assert_eq!(locked_job.state, "locked");
        assert_eq!(locked_job.attempts, 0);
        assert_eq!(locked_job.next_retry, now + 260);
        assert_eq!(store.soonest_retry_ts().unwrap(), Some(now + 260));
        assert_eq!(store.wake_waiting_jobs(Some("U1")).unwrap(), 1);
        assert_eq!(store.soonest_retry_ts().unwrap(), Some(0));
    }

    #[test]
    fn building_job_is_skipped_and_new_renew_supersedes_locked_job() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let now = 1_800_000_000i64;
        let app_id = store
            .insert_app("SupersedeApp", "com.s", "com.s", "h", "U1", "T1", "S1", true, now)
            .unwrap();
        store
            .update_app_verified(app_id, "uuid-0", now + 3600, now)
            .unwrap();

        let mut engine = MockEngine {
            online: true,
            locked: false,
            auth_fail: false,
            reject_verify_same_expiry: false,
            seq: 0,
            install_calls: 0,
        };

        // Building job must not be hijacked by scheduler tick
        let build_job = store
            .create_job("SupersedeApp", "build", Some(app_id), "building", "正在编译", now)
            .unwrap();
        assert_eq!(run_tick(&store, &mut engine, now + 10).unwrap(), 0);
        assert_eq!(engine.install_calls, 0);
        assert!(store.is_job_open(build_job).unwrap());

        // New manual renew cancels the locked job and executes immediately on next tick
        let locked_job = store
            .enqueue_manual_job(app_id, "renew", "first renew", now + 20)
            .unwrap();
        assert!(!store.is_job_open(build_job).unwrap());
        engine.locked = true;
        assert_eq!(run_tick(&store, &mut engine, now + 20).unwrap(), 0);
        assert_eq!(
            store.list_jobs().unwrap().into_iter().find(|j| j.id == locked_job).unwrap().state,
            "locked"
        );

        engine.locked = false;
        let fresh_job = store
            .enqueue_manual_job(app_id, "renew", "second renew", now + 25)
            .unwrap();
        assert_ne!(fresh_job, locked_job);
        assert_eq!(
            store.list_jobs().unwrap().into_iter().find(|j| j.id == locked_job).unwrap().state,
            "cancelled"
        );
        assert_eq!(run_tick(&store, &mut engine, now + 25).unwrap(), 1);
        assert_eq!(
            store.list_jobs().unwrap().into_iter().find(|j| j.id == fresh_job).unwrap().state,
            "verified"
        );
    }

    #[test]
    fn scheduler_refetches_latest_app_row_before_install() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let now = 1_800_000_000i64;
        let app_id = store
            .insert_app("AppA", "com.a", "com.a", "old_hash", "U1", "T1", "S1", true, now)
            .unwrap();

        struct MutatingEngine<'a> {
            store: &'a Store,
            app_id: i64,
            seen_hash: String,
        }

        impl<'a> RenewalEngine for MutatingEngine<'a> {
            fn probe_device(&mut self, _udid: &str) -> Result<bool, RenewalError> {
                // Simulate concurrent Xcode build finishing & pruning old_hash during probe.
                self.store
                    .update_app_after_build(self.app_id, None, "com.a", None, "new_hash", 1_800_000_010)
                    .unwrap();
                Ok(true)
            }
            fn refresh_and_install(
                &mut self,
                app: &AppRow,
                now: i64,
                _report: &mut dyn FnMut(&str, &str),
            ) -> Result<ProvisionResult, RenewalError> {
                self.seen_hash = app.ipa_hash.clone();
                Ok(ProvisionResult {
                    profile_uuid: "uuid-new".to_string(),
                    expires: now + 7 * 86400,
                    app_dir_marker: "dev".to_string(),
                })
            }
            fn verify(
                &mut self,
                _app: &AppRow,
                expected_uuid: &str,
                min_expiry: i64,
            ) -> Result<VerifyResult, RenewalError> {
                Ok(VerifyResult {
                    ok: true,
                    app_present: true,
                    profile_present: true,
                    profile_uuid: expected_uuid.to_string(),
                    profile_expires_ts: min_expiry + 7 * 86400,
                    reason: "ok".to_string(),
                })
            }
        }

        let mut engine = MutatingEngine {
            store: &store,
            app_id,
            seen_hash: String::new(),
        };
        assert_eq!(run_tick(&store, &mut engine, now + 10).unwrap(), 1);
        assert_eq!(engine.seen_hash, "new_hash");
    }
}
