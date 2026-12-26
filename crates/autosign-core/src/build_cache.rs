//! Only Xcode DerivedData created by AutoSignMac lives under this root.
use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

const RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const LAST_USED: &str = ".autosign-last-used";

pub(crate) fn mark_used(dir: &Path) -> io::Result<()> {
    // Replace the marker without following an existing link. Even failed builds
    // count as use, since the next attempt can reuse intermediate products.
    tempfile::NamedTempFile::new_in(dir)?.persist(dir.join(LAST_USED))?;
    Ok(())
}

fn expired(dir: &Path, cutoff: SystemTime) -> io::Result<bool> {
    let marker = dir.join(LAST_USED);
    match marker.symlink_metadata() {
        Ok(meta) => return Ok(meta.is_file() && meta.modified()? < cutoff),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    // Older releases did not write markers. A directory's own mtime does not
    // change when Xcode rewrites an existing file several levels below it.
    let mut pending = vec![dir.to_owned()];
    while let Some(path) = pending.pop() {
        let meta = path.symlink_metadata()?;
        if meta.modified()? >= cutoff {
            return Ok(false);
        }
        if meta.is_dir() {
            for entry in fs::read_dir(path)? {
                pending.push(entry?.path());
            }
        }
    }
    Ok(true)
}

/// Call under the desktop build lock, shared with builds and backup restores.
pub fn prune_build_cache(state_dir: &Path, now: SystemTime) -> io::Result<usize> {
    let root = state_dir.join("xcode-dd");
    match root.symlink_metadata() {
        Ok(meta) if !meta.is_dir() => return Ok(0),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
        _ => {}
    }
    let Some(cutoff) = now.checked_sub(RETENTION) else {
        return Ok(0);
    };
    let mut removed = 0;
    let mut error = None;
    for entry in fs::read_dir(root)? {
        let result = entry.and_then(|entry| {
            let name = entry.file_name();
            let key = name.as_encoded_bytes();
            if key.len() != 16
                || !key
                    .iter()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
                || !entry.file_type()?.is_dir()
            {
                return Ok(());
            }
            let dir = entry.path();
            if expired(&dir, cutoff)? {
                fs::remove_dir_all(dir)?;
                removed += 1;
            }
            Ok(())
        });
        if let Err(e) = result {
            error = Some(e);
        }
    }
    error.map_or(Ok(removed), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(path: &Path, ts: SystemTime) {
        fs::File::open(path).unwrap().set_modified(ts).unwrap();
    }

    #[test]
    fn only_unused_builds_older_than_thirty_days_are_removed() {
        let state = tempfile::tempdir().unwrap();
        let root = state.path().join("xcode-dd");
        let now = SystemTime::now();
        let cutoff = now - RETENTION;
        let old = cutoff - Duration::from_secs(1);
        let build = |name: &str, ts| {
            let dir = root.join(name);
            fs::create_dir_all(&dir).unwrap();
            mark_used(&dir).unwrap();
            stamp(&dir.join(LAST_USED), ts);
            dir
        };
        let stale = build("0123456789abcdef", old);
        let boundary = build("0000000000000001", cutoff);
        let reused = build("0000000000000002", old);
        mark_used(&reused).unwrap();
        let unrelated = build("other", old);
        assert_eq!(prune_build_cache(state.path(), now).unwrap(), 1);
        assert!(!stale.exists());
        assert!(boundary.exists() && reused.exists() && unrelated.exists());
    }

    #[test]
    fn legacy_builds_use_nested_modification_times() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("xcode-dd/0123456789abcdef");
        let products = dir.join("Build");
        fs::create_dir_all(&products).unwrap();
        let file = products.join("app");
        fs::write(&file, b"product").unwrap();
        let now = SystemTime::now();
        let old = now - RETENTION - Duration::from_secs(60);
        stamp(&products, old);
        stamp(&dir, old);
        assert_eq!(prune_build_cache(state.path(), now).unwrap(), 0);
        stamp(&file, old);
        assert_eq!(prune_build_cache(state.path(), now).unwrap(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn never_follows_symlinked_cache_roots_or_projects() {
        use std::os::unix::fs::symlink;
        let state = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        let target = external.path().join("0123456789abcdef");
        fs::create_dir(&target).unwrap();
        let root = state.path().join("xcode-dd");
        let future = SystemTime::now() + RETENTION + Duration::from_secs(60);
        symlink(external.path(), &root).unwrap();
        assert_eq!(prune_build_cache(state.path(), future).unwrap(), 0);
        fs::remove_file(&root).unwrap();
        fs::create_dir(&root).unwrap();
        symlink(&target, root.join("0123456789abcdef")).unwrap();
        assert_eq!(prune_build_cache(state.path(), future).unwrap(), 0);
        assert!(target.exists());
    }
}
