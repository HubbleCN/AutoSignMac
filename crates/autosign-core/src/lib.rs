pub mod backup;
pub mod build_cache;
pub mod crypto;
pub mod devices;
pub mod ipa;
pub mod scheduler;
pub mod store;
pub mod xcode;

use std::path::PathBuf;

/// Default application support directory: ~/Library/Application Support/AutoSignMac
pub fn default_data_dir() -> PathBuf {
    if let Some(dirs) = directories::ProjectDirs::from("com", "autosign", "AutoSignMac") {
        return dirs.data_dir().to_path_buf();
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("AutoSignMac");
    }
    PathBuf::from(".autosignmac-data")
}
