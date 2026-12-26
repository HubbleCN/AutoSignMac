use autosign_core::devices::{install_app_bundle, list_devices, probe_device, verify_installed_app};
use autosign_core::ipa::{preflight_ipa, resign_ipa};
use autosign_core::xcode::{list_identities, list_local_profiles, provision_fresh_profile};
use std::collections::HashMap;
use std::path::PathBuf;
use tracing::Level;

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).cloned();
        }
        if let Some(v) = args[i].strip_prefix(&format!("{flag}=")) {
            return Some(v.to_string());
        }
        i += 1;
    }
    None
}

fn print_usage() {
    eprintln!("AutoSignMac (Xcode 官方凭证引擎) CLI");
    eprintln!("用法:");
    eprintln!("  autosign-cli identities");
    eprintln!("  autosign-cli profiles");
    eprintln!("  autosign-cli devices [--probe]");
    eprintln!("  autosign-cli preflight <ipa_path>");
    eprintln!("  autosign-cli provision --team <team_id> --bundle-id <id> --udid <udid> [--fresh]");
    eprintln!("  autosign-cli deploy <ipa_path> --udid <udid> --team <team_id> --identity <sha1> [--bundle-id <id>]");
}

fn main() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(Level::WARN)
        .try_init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        print_usage();
        std::process::exit(1);
    };

    match cmd {
        "identities" => match list_identities() {
            Ok(ids) => {
                if ids.is_empty() {
                    println!("未在钥匙串中找到有效的 Apple Development 签名身份。");
                } else {
                    println!("找到 {} 个有效签名身份:", ids.len());
                    for id in ids {
                        println!(
                            "  - {} | team={} ({}) | email={} | sha1={}",
                            id.common_name, id.team_id, id.team_name, id.email_hint, id.sha1
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                std::process::exit(1);
            }
        },
        "profiles" => match list_local_profiles() {
            Ok(profs) => {
                println!("找到 {} 份 Xcode 本地描述文件:", profs.len());
                let now = autosign_core::store::unix_now();
                for p in profs {
                    let rem_h = (p.expires - now) as f64 / 3600.0;
                    println!(
                        "  - {} | team={} | uuid={} | 剩余 {:.1}h | 设备 {}",
                        p.bundle_id,
                        p.team_id,
                        p.uuid,
                        rem_h,
                        p.devices.len()
                    );
                }
            }
            Err(e) => {
                eprintln!("FAIL: {e}");
                std::process::exit(1);
            }
        },
        "devices" => {
            let do_probe = args.iter().any(|a| a == "--probe");
            match list_devices() {
                Ok(mut devs) => {
                    if devs.is_empty() {
                        println!("未发现物理 iPhone / iPad 设备。");
                        return;
                    }
                    println!("发现 {} 台物理设备:", devs.len());
                    for d in &mut devs {
                        if do_probe {
                            let (online, locked, _, err) = probe_device(&d.identifier);
                            d.online = online;
                            d.locked = locked;
                            d.last_error = err;
                        }
                        let state = if do_probe {
                            if d.online {
                                match d.locked {
                                    Some(true) => "在线(已锁屏)",
                                    Some(false) => "在线(已解锁)",
                                    None => "在线",
                                }
                            } else {
                                "离线"
                            }
                        } else {
                            "未探测"
                        };
                        println!(
                            "  - {} ({}, iOS {}) | {} | {} | udid={} | id={}",
                            d.name,
                            d.model,
                            d.os_version,
                            d.transport_type,
                            state,
                            d.udid_masked,
                            d.identifier
                        );
                        if !d.last_error.is_empty() {
                            println!("      提示: {}", d.last_error);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("FAIL: {e}");
                    std::process::exit(1);
                }
            }
        }
        "preflight" => {
            let Some(path) = args.get(1) else {
                eprintln!("缺少 IPA 文件路径");
                std::process::exit(1);
            };
            match preflight_ipa(&PathBuf::from(path)) {
                Ok(rep) => {
                    println!("{}", serde_json::to_string_pretty(&rep).unwrap());
                }
                Err(e) => {
                    eprintln!("FAIL: {e}");
                    std::process::exit(1);
                }
            }
        }
        "provision" => {
            let team = arg_val(&args[1..], "--team").unwrap_or_default();
            let bundle = arg_val(&args[1..], "--bundle-id").unwrap_or_default();
            let udid = arg_val(&args[1..], "--udid").unwrap_or_default();
            let fresh = args.iter().any(|a| a == "--fresh");
            match provision_fresh_profile(&team, &bundle, &udid, fresh) {
                Ok((_, prof)) => {
                    println!(
                        "OK: uuid={} bundle={} team={} expires={}",
                        prof.uuid, prof.bundle_id, prof.team_id, prof.expires
                    );
                }
                Err(e) => {
                    eprintln!("FAIL: {e}");
                    std::process::exit(1);
                }
            }
        }
        "deploy" => {
            let Some(ipa_arg) = args.get(1).filter(|s| !s.starts_with('-')) else {
                eprintln!("缺少 IPA 路径");
                print_usage();
                std::process::exit(1);
            };
            let udid = arg_val(&args[2..], "--udid").unwrap_or_default();
            let team = arg_val(&args[2..], "--team").unwrap_or_default();
            let identity = arg_val(&args[2..], "--identity").unwrap_or_default();
            let ipa_path = PathBuf::from(ipa_arg);
            let rep = match preflight_ipa(&ipa_path) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("预检失败: {e}");
                    std::process::exit(1);
                }
            };
            let target_bundle = arg_val(&args[2..], "--bundle-id").unwrap_or(rep.bundle_id.clone());
            let devs = list_devices().unwrap_or_default();
            let Some(dev) = devs.into_iter().find(|d| d.udid.eq_ignore_ascii_case(&udid)) else {
                eprintln!("未找到 UDID 对应的设备: {udid}");
                std::process::exit(1);
            };
            let (raw_prof, prof) =
                match provision_fresh_profile(&team, &target_bundle, &udid, true) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("刷新描述文件失败: {e}");
                        std::process::exit(1);
                    }
                };
            let mut ext_profiles = HashMap::new();
            for ext in &rep.extensions {
                let new_ext_bundle = if !rep.bundle_id.is_empty()
                    && ext.bundle_id.starts_with(&rep.bundle_id)
                {
                    format!(
                        "{target_bundle}{}",
                        &ext.bundle_id[rep.bundle_id.len()..]
                    )
                } else {
                    ext.bundle_id.clone()
                };
                match provision_fresh_profile(&team, &new_ext_bundle, &udid, true) {
                    Ok(v) => {
                        ext_profiles.insert(new_ext_bundle, v);
                    }
                    Err(e) => {
                        eprintln!("刷新扩展描述文件失败 ({new_ext_bundle}): {e}");
                        std::process::exit(1);
                    }
                }
            }
            let work = std::env::temp_dir().join(format!(
                "autosign-deploy-{}-{}",
                std::process::id(),
                autosign_core::store::unix_now()
            ));
            let app = match resign_ipa(
                &ipa_path,
                &work,
                &identity,
                &raw_prof,
                &prof,
                &ext_profiles,
                &target_bundle,
                None,
            ) {
                Ok(a) => a,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&work);
                    eprintln!("签名失败: {e}");
                    std::process::exit(1);
                }
            };
            let install_res = install_app_bundle(&dev.identifier, &app);
            let _ = std::fs::remove_dir_all(&work);
            if let Err(e) = install_res {
                eprintln!("覆盖安装失败: {e}");
                std::process::exit(1);
            }
            match verify_installed_app(&dev.identifier, &target_bundle, &prof.uuid, 0) {
                Ok(v) if v.ok => println!("OK: {}", v.reason),
                Ok(v) => {
                    eprintln!("核验未通过: {}", v.reason);
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("核验查询失败: {e}");
                    std::process::exit(1);
                }
            }
        }
        _ => {
            eprintln!("未知子命令: {cmd}");
            print_usage();
            std::process::exit(1);
        }
    }
}
