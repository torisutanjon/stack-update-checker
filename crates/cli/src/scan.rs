//! One launch: decide whether a scan is due, run it, return the text to show.

use crate::cache::{self, Cache, Start, TTL};
use crate::npm::{self, Dependency, Inventory, Kind, Origin};
use crate::privacy::{NpmName, Privacy, Registries};
use crate::registry::{FetchError, Packument};
use crate::report::{Finding, Report, count, describe};
use crate::version::assess;
use semver::Version;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

const WORKERS: usize = 8; // net.rs limits requests per host, the total and the time
const NO_CACHE: &str = "[stack-check] No usable cache directory; scan skipped.\n";

/// Text to print; empty means stay silent.
pub fn run(
    dir: &Path,
    env: &[(OsString, OsString)],
    color: bool,
    now: impl Fn() -> u64,
    fetch: impl Fn(&NpmName, Option<&Packument>) -> Result<Packument, FetchError> + Sync,
) -> String {
    let Some(cache) = cache::root(env).and_then(|root| Cache::new(root, dir).ok()) else {
        return NO_CACHE.to_owned();
    };
    // before discover: a change made during the scan must not look fresh
    let registries = Registries::load(dir, env.iter().cloned());
    let fingerprint = cache::fingerprint(dir, &registries);
    let lock = match cache.start(&fingerprint, now()) {
        Start::Fresh | Start::Busy => return String::new(),
        Start::Cooldown(seconds) => {
            let minutes = seconds.div_ceil(60);
            return format!("[stack-check] Last check was incomplete. Next try in {minutes}m.\n");
        }
        Start::Unavailable => return NO_CACHE.to_owned(),
        Start::Scan(lock) => lock,
    };
    let Ok(inventory) = npm::discover(dir) else {
        return "[stack-check] package.json could not be read; nothing was checked.\n".to_owned();
    };
    let report = check(&inventory, &registries, &cache, &now, fetch);
    // unsaved state only means the next launch scans again
    let _ = cache.finish(lock, &fingerprint, now(), report.retry);
    report.render(color)
}

fn check(
    inventory: &Inventory,
    registries: &Registries,
    cache: &Cache,
    now: &impl Fn() -> u64,
    fetch: impl Fn(&NpmName, Option<&Packument>) -> Result<Packument, FetchError> + Sync,
) -> Report {
    let mut findings = Vec::new();
    let mut checked = 0;
    let mut gaps: Vec<String> = inventory.gaps.iter().map(describe).collect();
    let (mut unresolved, mut private, mut unknown) = (0, 0, 0);
    let (mut not_public, mut failed, mut stale) = (0, 0, 0);
    let (mut wait, mut proxied) = (0, false);

    let mut wanted: Vec<(&Dependency, NpmName)> = Vec::new();
    for dep in inventory.dependencies.iter().filter(|dep| dep.direct) {
        if dep.version.is_none() && dep.origin != Origin::Elsewhere {
            if !matches!(dep.kind, Kind::Peer | Kind::Optional) {
                unresolved += 1;
            }
            continue;
        }
        match registries.classify(dep) {
            Privacy::Npm(name) => wanted.push((dep, name)),
            Privacy::Private => private += 1,
            Privacy::Unknown => unknown += 1,
        }
    }

    // one cache read and at most one fetch per name
    let mut records: BTreeMap<NpmName, Option<(u64, Packument)>> = BTreeMap::new();
    for (_, name) in &wanted {
        records
            .entry(name.clone())
            .or_insert_with(|| cache.packument(name));
    }
    let due: Vec<_> = records
        .iter()
        .filter(|(_, record)| {
            !record
                .as_ref()
                .is_some_and(|(at, _)| cache::young(*at, now(), TTL))
        })
        .map(|(name, record)| (name, record.as_ref().map(|(_, packument)| packument)))
        .collect();
    let mut fetched = BTreeMap::new();
    fetch_all(&due, &fetch, |name, result| {
        if let Ok(packument) = &result {
            let _ = cache.store(name, packument, now());
        }
        fetched.insert(name.clone(), result);
    });

    for (dep, name) in wanted {
        let record = records.get(&name).and_then(Option::as_ref);
        let (packument, old) = match (fetched.get(&name), record) {
            (None, Some((_, packument))) | (Some(Ok(packument)), _) => (packument, false),
            // with a record it is a failed refresh: a firewall 403 must not drop findings
            (Some(Err(FetchError::NotPublic)), None) => {
                not_public += 1;
                continue;
            }
            (error, record) => {
                match error {
                    Some(Err(FetchError::RateLimited(seconds))) => wait = wait.max(*seconds),
                    Some(Err(FetchError::Proxied)) => proxied = true,
                    _ => {}
                }
                failed += 1;
                let Some((_, packument)) = record else {
                    continue;
                };
                stale += 1;
                (packument, true)
            }
        };
        let assessed = dep.version.as_deref().and_then(|version| {
            let assessment = assess(version, dep.declared.as_deref(), packument)?;
            Some((Version::parse(version).ok()?, assessment))
        });
        let Some((installed, assessment)) = assessed else {
            unresolved += 1;
            continue;
        };
        if !old {
            checked += 1;
        }
        findings.extend(Finding::new(name, installed, assessment));
    }

    for (n, noun, rest) in [
        (unresolved, "package", " without a resolved version"),
        (private, "private package", " not checked"),
        (unknown, "package", " of unknown origin not checked"),
        (not_public, "package", " not found on the npm registry"),
        (failed, "package", " could not be fetched"),
        (stale, "package", " from an earlier check"),
    ] {
        if n > 0 {
            gaps.push(count(n, noun) + rest);
        }
    }
    if proxied {
        gaps.push("proxy configured, network skipped".to_owned());
    }
    Report {
        findings,
        checked,
        gaps,
        retry: (failed > 0).then(|| wait.clamp(cache::COOLDOWN, TTL)),
    }
}

/// Fetches `due` on up to WORKERS threads; `done` runs on this thread as results arrive.
fn fetch_all(
    due: &[(&NpmName, Option<&Packument>)],
    fetch: &(impl Fn(&NpmName, Option<&Packument>) -> Result<Packument, FetchError> + Sync),
    mut done: impl FnMut(&NpmName, Result<Packument, FetchError>),
) {
    let next = AtomicUsize::new(0);
    let (sender, receiver) = mpsc::channel();
    thread::scope(|scope| {
        for _ in 0..WORKERS.min(due.len()) {
            let (sender, next) = (sender.clone(), &next);
            scope.spawn(move || {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(name, old)) = due.get(index) else {
                        break;
                    };
                    if sender.send((index, fetch(name, old))).is_err() {
                        break;
                    }
                }
            });
        }
        drop(sender);
        for (index, result) in receiver {
            done(due[index].0, result);
        }
    });
}
