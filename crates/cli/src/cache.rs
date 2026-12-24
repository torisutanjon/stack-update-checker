//! Six-hour cache: decides offline whether a scan is due.

use crate::npm::{self, LOCKFILES, ReadError};
use crate::privacy::{NpmName, Registries};
use crate::registry::Packument;
use aws_lc_rs::digest::{Context, Digest, SHA256};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const TTL: u64 = 6 * 60 * 60;
pub const COOLDOWN: u64 = 15 * 60;
const SCHEMA: u32 = 8;
const KEEP: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Every folder of records; `locks` is not one.
const FOLDERS: [&str; 13] = [
    "projects",
    "packages",
    "sources",
    "sites",
    "releases",
    "pages",
    "hosts",
    "public",
    "hits",
    "advisories",
    "github",
    "chunks",
    "kev",
];

#[derive(Serialize, Deserialize)]
struct Project {
    schema: u32,
    fingerprint: String,
    at: u64,
    retry: Option<u64>, // None: complete. Some: seconds to wait before the next try
    text: Option<String>, // the last report, as printed without colors
    text_at: u64,
}

#[derive(Serialize, Deserialize)]
struct Record<T> {
    schema: u32,
    key: String,
    at: u64,
    value: T, // &T to write, T to read
}

#[derive(Debug)]
pub enum Start {
    Fresh,
    Cooldown(u64 /* seconds left */),
    Busy,
    Unavailable,
    Scan(File /* holds the lock */),
}

pub struct Cache {
    root: PathBuf,
    project: String,
    pub ttl: u64,       // how long fetched records stay fresh
    pub workers: usize, // fetches at once
    pub force: bool,    // only records that cannot change are still fresh
}

pub fn root(env: &[(OsString, OsString)]) -> Option<PathBuf> {
    let var = |name: &str| {
        env.iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| PathBuf::from(value))
    };
    let base = if cfg!(windows) {
        var("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|home| home.join("Library/Caches"))
    } else {
        var("XDG_CACHE_HOME")
            .filter(|path| path.is_absolute())
            .or_else(|| var("HOME").map(|home| home.join(".cache")))
    };
    base.filter(|path| path.is_absolute())
        .map(|path| path.join("stack-update-checker"))
}

pub fn fingerprint(dir: &Path, registries: &Registries) -> String {
    let mut context = Context::new(&SHA256);
    for part in [
        &SCHEMA.to_string(),
        env!("CARGO_PKG_VERSION"),
        &registries.key(),
    ] {
        feed(&mut context, part.as_bytes());
    }
    for file in ["package.json", "node_modules/.package-lock.json"]
        .into_iter()
        .chain(LOCKFILES)
    {
        match npm::read(&dir.join(file)) {
            Ok(bytes) => {
                context.update(&[1]);
                feed(&mut context, &bytes);
            }
            Err(ReadError::Missing) => context.update(&[0]),
            Err(_) => context.update(&[2]),
        }
    }
    hex(context.finish())
}

/// Length-prefixed, so neighbouring parts cannot run into each other.
fn feed(context: &mut Context, part: &[u8]) {
    context.update(&(part.len() as u64).to_le_bytes());
    context.update(part);
}

fn hex(digest: Digest) -> String {
    digest
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sha256(bytes: &[u8]) -> String {
    let mut context = Context::new(&SHA256);
    context.update(bytes);
    hex(context.finish())
}

/// Is a record made at `at` still younger than `ttl`? False if `at` is in the future.
pub fn young(at: u64, now: u64, ttl: u64) -> bool {
    now.checked_sub(at).is_some_and(|age| age < ttl)
}

impl Cache {
    pub fn new(root: PathBuf, dir: &Path) -> io::Result<Self> {
        let dir = fs::canonicalize(dir)?;
        Ok(Self {
            root,
            project: sha256(dir.as_os_str().as_encoded_bytes()),
            ttl: TTL,
            workers: 8,
            force: false,
        })
    }

    /// `force`: scan even if the last one is still fresh or cooling down. The lock still holds.
    pub fn start(&self, fingerprint: &str, now: u64, force: bool) -> Start {
        let state = || (!force).then(|| self.state(fingerprint, now)).flatten();
        if let Some(state) = state() {
            return state;
        }
        let locks = self.root.join("locks");
        // ponytail: lock files are never evicted (one empty file per project); removing one safely needs a second lock
        let Ok(lock) = private_dir(&locks).and_then(|()| {
            File::options()
                .write(true)
                .create(true)
                .truncate(false)
                .open(locks.join(&self.project))
        }) else {
            return Start::Unavailable;
        };
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Start::Busy,
            Err(TryLockError::Error(_)) => return Start::Unavailable,
        }
        // another process may just have finished
        if let Some(state) = state() {
            return state;
        }
        // at 0 is never fresh: only proves the result can be saved, before any request
        let (text_at, text) = self
            .saved()
            .map_or((0, None), |(at, text)| (at, Some(text)));
        let probe = Project {
            schema: SCHEMA,
            fingerprint: fingerprint.to_owned(),
            at: 0,
            retry: Some(0),
            text,
            text_at,
        };
        if write(&self.project_path(), &probe).is_err() {
            return Start::Unavailable;
        }
        Start::Scan(lock)
    }

    fn state(&self, fingerprint: &str, now: u64) -> Option<Start> {
        let record: Project = load(&self.project_path())?;
        if record.schema != SCHEMA || record.fingerprint != fingerprint {
            return None;
        }
        match record.retry {
            None => young(record.at, now, self.ttl).then_some(Start::Fresh),
            Some(wait) => {
                young(record.at, now, wait).then(|| Start::Cooldown(wait - (now - record.at)))
            }
        }
    }

    /// The last report of this project, whatever has changed since.
    pub fn saved(&self) -> Option<(u64, String)> {
        let record: Project = load(&self.project_path())?;
        (record.schema == SCHEMA).then_some(())?;
        Some((record.text_at, record.text?))
    }

    /// Is a record made at `at` still good enough not to be fetched again?
    pub fn fresh(&self, at: u64, now: u64, ttl: u64) -> bool {
        // u64::MAX: keyed by its own revision, so it cannot change
        (!self.force || ttl == u64::MAX) && young(at, now, ttl)
    }

    /// Removes every record. Locks stay, and so does the GitHub pause in `hosts`.
    pub fn clear(&self) -> io::Result<()> {
        for folder in FOLDERS.into_iter().filter(|&folder| folder != "hosts") {
            match fs::remove_dir_all(self.root.join(folder)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        Ok(())
    }

    /// `fingerprint` must be the one taken before the inventory was read.
    pub fn finish(
        &self,
        lock: File,
        fingerprint: &str,
        now: u64,
        retry: Option<u64>,
        text: &str,
    ) -> io::Result<()> {
        let record = Project {
            schema: SCHEMA,
            fingerprint: fingerprint.to_owned(),
            at: now,
            retry,
            text: Some(text.to_owned()),
            text_at: now,
        };
        write(&self.project_path(), &record)?;
        // ponytail: eviction is by age only, no size cap; add one if the cache grows too large
        for folder in FOLDERS {
            evict(&self.root.join(folder));
        }
        drop(lock);
        Ok(())
    }

    /// Any age: the caller decides whether stale data is usable.
    pub fn get<T: DeserializeOwned>(&self, folder: &str, key: &str) -> Option<(u64, T)> {
        let record: Record<T> = load(&self.record_path(folder, key))?;
        (record.schema == SCHEMA && record.key == key).then_some((record.at, record.value))
    }

    pub fn put<T: Serialize>(
        &self,
        folder: &str,
        key: &str,
        value: &T,
        now: u64,
    ) -> io::Result<()> {
        let record = Record {
            schema: SCHEMA,
            key: key.to_owned(),
            at: now,
            value,
        };
        write(&self.record_path(folder, key), &record)
    }

    pub fn packument(&self, name: &NpmName) -> Option<(u64, Packument)> {
        self.get("packages", name.as_str())
    }

    pub fn store(&self, name: &NpmName, packument: &Packument, now: u64) -> io::Result<()> {
        self.put("packages", name.as_str(), packument, now)
    }

    fn project_path(&self) -> PathBuf {
        self.root.join("projects").join(&self.project)
    }

    // hashed: a key may hold '/' and is not a safe file name
    fn record_path(&self, folder: &str, key: &str) -> PathBuf {
        self.root.join(folder).join(sha256(key.as_bytes()))
    }
}

fn evict(folder: &Path) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        let expired = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .is_ok_and(|modified| modified.elapsed().is_ok_and(|age| age > KEEP));
        if expired {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn load<T: DeserializeOwned>(path: &Path) -> Option<T> {
    serde_json::from_slice(&npm::read(path).ok()?).ok()
}

fn write(path: &Path, value: &impl Serialize) -> io::Result<()> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    private_dir(parent)?;
    let mut tmp = name.to_owned();
    tmp.push(format!(".{}.tmp", std::process::id()));
    let tmp = parent.join(tmp);
    let _ = fs::remove_file(&tmp);
    let mut file = File::create_new(&tmp)?;
    let written = serde_json::to_vec(value)
        .map_err(io::Error::from)
        .and_then(|bytes| file.write_all(&bytes));
    drop(file);
    let renamed = written.and_then(|()| fs::rename(&tmp, path));
    if renamed.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    renamed
}

fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use semver::Version;
    use std::collections::BTreeMap;
    use std::time::SystemTime;

    const NOW: u64 = 1_000_000;

    fn temp(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("suc-cache-{}-{test}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("project")).unwrap();
        dir
    }

    fn setup(test: &str) -> (PathBuf, Cache) {
        let dir = temp(test);
        let cache = Cache::new(dir.join("cache"), &dir.join("project")).unwrap();
        (dir, cache)
    }

    fn scan(cache: &Cache, fingerprint: &str, now: u64) -> File {
        match cache.start(fingerprint, now, false) {
            Start::Scan(lock) => lock,
            other => panic!("{other:?}"),
        }
    }

    fn done(cache: &Cache, fingerprint: &str, at: u64, retry: Option<u64>) {
        let lock = scan(cache, fingerprint, at);
        cache.finish(lock, fingerprint, at, retry, "").unwrap();
    }

    fn packument() -> Packument {
        let version = |text| Version::parse(text).unwrap();
        Packument {
            latest: Some(version("1.0.0")),
            versions: BTreeMap::from([
                (version("1.0.0"), false),
                (version("2.0.0-rc.1+build.5"), true),
            ]),
            etag: Some("\"v1\"".to_owned()),
        }
    }

    fn record(cache: &Cache, folder: &str) -> PathBuf {
        let mut files = fs::read_dir(cache.root.join(folder)).unwrap();
        let path = files.next().unwrap().unwrap().path();
        assert!(files.next().is_none());
        path
    }

    #[test]
    fn ttl_boundary() {
        let (_, cache) = setup("ttl");
        done(&cache, "f", NOW, None);
        assert!(matches!(
            cache.start("f", NOW + TTL - 1, false),
            Start::Fresh
        ));
        assert!(matches!(cache.start("f", NOW + TTL, false), Start::Scan(_)));
        assert!(matches!(cache.start("f", NOW - 1, false), Start::Scan(_)));
    }

    #[test]
    fn failure_cools_down() {
        let (_, cache) = setup("cooldown");
        done(&cache, "f", NOW, Some(COOLDOWN));
        assert!(matches!(
            cache.start("f", NOW + COOLDOWN - 1, false),
            Start::Cooldown(1)
        ));
        assert!(matches!(
            cache.start("f", NOW + COOLDOWN, false),
            Start::Scan(_)
        ));
        assert!(matches!(cache.start("g", NOW, false), Start::Scan(_)));
    }

    #[test]
    fn long_retry_is_respected() {
        let (_, cache) = setup("retry");
        done(&cache, "f", NOW, Some(7200));
        assert!(matches!(
            cache.start("f", NOW + 7199, false),
            Start::Cooldown(1)
        ));
        assert!(matches!(
            cache.start("f", NOW + 7200, false),
            Start::Scan(_)
        ));
    }

    #[test]
    fn second_start_is_busy() {
        let (_, cache) = setup("busy");
        let lock = scan(&cache, "f", NOW);
        assert!(matches!(cache.start("f", NOW, false), Start::Busy));
        drop(lock);
        assert!(matches!(cache.start("f", NOW, false), Start::Scan(_)));
    }

    #[test]
    fn corrupt_or_old_schema_is_a_miss() {
        let (_, cache) = setup("corrupt");
        let name = NpmName::for_test("a");
        done(&cache, "f", NOW, None);
        cache.store(&name, &packument(), NOW).unwrap();
        for folder in ["projects", "packages"] {
            let path = record(&cache, folder);
            let good = fs::read_to_string(&path).unwrap();
            let old = good.replacen(&format!("\"schema\":{SCHEMA}"), "\"schema\":1", 1);
            assert_ne!(old, good);
            for bad in [old.as_str(), "{"] {
                fs::write(&path, bad).unwrap();
                if folder == "projects" {
                    assert!(
                        matches!(cache.start("f", NOW, false), Start::Scan(_)),
                        "{bad}"
                    );
                } else {
                    assert_eq!(cache.packument(&name), None, "{bad}");
                }
            }
        }
    }

    #[test]
    fn fingerprint_tracks_inputs() {
        let dir = temp("fingerprint").join("project");
        let env = || {
            [
                ("npm_config_userconfig", dir.join("user.npmrc")),
                ("npm_config_globalconfig", dir.join("global.npmrc")),
                ("npm_config_local_prefix", dir.clone()),
                ("npm_execpath", dir.join("npm/bin/npm-cli.js")),
            ]
            .map(|(key, value)| (OsString::from(key), value.into_os_string()))
        };
        let take = || fingerprint(&dir, &Registries::load(&dir, env(), false));
        let mut seen = vec![take()];
        assert_eq!(take(), seen[0]);
        assert_eq!(seen[0].len(), 64);
        fs::create_dir_all(dir.join("node_modules")).unwrap();
        for (file, contents) in [
            ("package.json", "{}"),
            ("npm-shrinkwrap.json", "{}"),
            ("package-lock.json", "{}"),
            ("node_modules/.package-lock.json", "{}"),
            ("yarn.lock", ""),
            (".npmrc", "registry=https://npm.corp.example/\n"),
        ] {
            fs::write(dir.join(file), contents).unwrap();
            let next = take();
            assert!(!seen.contains(&next), "{file}");
            assert_eq!(take(), next, "{file}");
            seen.push(next);
        }
    }

    #[test]
    fn change_during_scan_is_not_fresh() {
        let (dir, cache) = setup("change");
        let project = dir.join("project");
        let take = || fingerprint(&project, &Registries::load(&project, [], false));
        let before = take();
        let lock = scan(&cache, &before, NOW);
        fs::write(project.join("package.json"), "{}").unwrap();
        cache.finish(lock, &before, NOW, None, "").unwrap();
        assert!(matches!(cache.start(&take(), NOW, false), Start::Scan(_)));
    }

    #[test]
    fn packument_round_trip() {
        let (_, cache) = setup("packument");
        let name = NpmName::for_test("@s/n");
        cache.store(&name, &packument(), NOW).unwrap();
        assert_eq!(cache.packument(&name), Some((NOW, packument())));
        assert_eq!(cache.packument(&NpmName::for_test("other")), None);
    }

    #[test]
    fn put_get_round_trip() {
        let (_, cache) = setup("generic");
        cache.put("hosts", "a.test", &7u64, NOW).unwrap();
        assert_eq!(cache.get::<u64>("hosts", "a.test"), Some((NOW, 7)));
        assert_eq!(cache.get::<u64>("hosts", "b.test"), None);
        // a record found under another key's file name is a miss
        let folder = cache.root.join("hosts");
        fs::rename(record(&cache, "hosts"), folder.join(sha256(b"b.test"))).unwrap();
        assert_eq!(cache.get::<u64>("hosts", "b.test"), None);
    }

    #[test]
    fn fresh_start_writes_nothing() {
        let (dir, cache) = setup("nothing");
        assert!(!dir.join("cache").exists());
        done(&cache, "f", NOW, None);
        fs::remove_dir_all(cache.root.join("locks")).unwrap();
        assert!(matches!(cache.start("f", NOW, false), Start::Fresh));
        assert!(!cache.root.join("locks").exists());
    }

    #[test]
    fn unwritable_state_is_unavailable() {
        let (_, cache) = setup("unwritable");
        fs::create_dir_all(&cache.root).unwrap();
        fs::write(cache.root.join("projects"), "").unwrap();
        assert!(matches!(cache.start("f", NOW, false), Start::Unavailable));
    }

    #[test]
    fn eviction() {
        let (_, cache) = setup("eviction");
        let month = Duration::from_secs(31 * 24 * 60 * 60);
        let mut files = Vec::new();
        for folder in [
            "projects",
            "packages",
            "sources",
            "sites",
            "releases",
            "pages",
            "hosts",
            "public",
            "hits",
            "advisories",
            "github",
            "chunks",
            "kev",
        ] {
            fs::create_dir_all(cache.root.join(folder)).unwrap();
            for (name, age) in [("old", month), ("new", Duration::ZERO)] {
                let path = cache.root.join(folder).join(name);
                let file = File::create(&path).unwrap();
                file.set_modified(SystemTime::now() - age).unwrap();
                files.push((path, age.is_zero()));
            }
        }
        done(&cache, "f", NOW, None);
        for (path, kept) in files {
            assert_eq!(path.exists(), kept, "{}", path.display());
        }
    }

    #[test]
    fn cache_clear_keeps_locks_and_hosts() {
        let (_, cache) = setup("clear");
        done(&cache, "f", NOW, None);
        for folder in ["hosts", "packages"] {
            cache.put(folder, "a", &1u8, NOW).unwrap();
        }
        cache.clear().unwrap();
        assert_eq!(cache.get::<u8>("hosts", "a"), Some((NOW, 1)));
        assert_eq!(cache.get::<u8>("packages", "a"), None);
        assert!(!cache.root.join("projects").exists());
        assert!(cache.root.join("locks").exists());
        cache.clear().unwrap();
    }

    #[test]
    fn root_ignores_relative_paths() {
        let env = |value: &str| {
            ["LOCALAPPDATA", "HOME", "XDG_CACHE_HOME"]
                .map(|key| (OsString::from(key), OsString::from(value)))
        };
        assert_eq!(root(&env("relative")), None);
        assert_eq!(root(&env("")), None);
        assert_eq!(root(&[]), None);
        let absolute = std::env::temp_dir();
        let found = root(&env(absolute.to_str().unwrap())).unwrap();
        assert!(found.starts_with(&absolute));
        assert!(found.ends_with("stack-update-checker"));
        if cfg!(all(unix, not(target_os = "macos"))) {
            let mut mixed = env("/home/u");
            mixed[2].1 = "relative".into();
            assert_eq!(
                root(&mixed),
                Some("/home/u/.cache/stack-update-checker".into())
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn directories_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (_, cache) = setup("mode");
        done(&cache, "f", NOW, None);
        cache
            .store(&NpmName::for_test("a"), &packument(), NOW)
            .unwrap();
        for folder in ["", "locks", "projects", "packages"] {
            let mode = fs::metadata(cache.root.join(folder))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "{folder}");
        }
    }
}
