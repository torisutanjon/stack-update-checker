//! One launch: decide whether a scan is due, run it, return the text to show.

use crate::cache::{self, Cache, Start, TTL};
use crate::npm::{self, Inventory, Kind, Origin};
use crate::privacy::{NpmName, Privacy, Registries};
use crate::registry::{FetchError, Packument};
use crate::report::{Finding, Report, count, describe};
use crate::version::assess;
use semver::Version;
use std::ffi::OsString;
use std::path::Path;

// no request starts after this, so a last 5s one ends within the 60s mandatory limit
const MAX_SECS: u64 = 55; // ponytail: serial requests with one deadline; SUC-010 adds budgets and concurrency

const NO_CACHE: &str = "[stack-check] No usable cache directory; scan skipped.\n";

/// Text to print; empty means stay silent.
pub fn run(
    dir: &Path,
    env: &[(OsString, OsString)],
    color: bool,
    now: impl Fn() -> u64,
    fetch: impl FnMut(&NpmName) -> Result<Packument, FetchError>,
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
    let _ = cache.finish(lock, &fingerprint, now(), report.complete);
    report.render(color)
}

fn check(
    inventory: &Inventory,
    registries: &Registries,
    cache: &Cache,
    now: &impl Fn() -> u64,
    mut fetch: impl FnMut(&NpmName) -> Result<Packument, FetchError>,
) -> Report {
    let started = now();
    let mut findings = Vec::new();
    let mut checked = 0;
    let mut gaps: Vec<String> = inventory.gaps.iter().map(describe).collect();
    let (mut unresolved, mut private, mut unknown) = (0, 0, 0);
    let (mut not_public, mut failed, mut stale) = (0, 0, 0);
    let (mut stopped, mut proxied) = (false, false);

    for dep in inventory.dependencies.iter().filter(|dep| dep.direct) {
        if dep.version.is_none() && dep.origin != Origin::Elsewhere {
            if !matches!(dep.kind, Kind::Peer | Kind::Optional) {
                unresolved += 1;
            }
            continue;
        }
        let name = match registries.classify(dep) {
            Privacy::Npm(name) => name,
            Privacy::Private => {
                private += 1;
                continue;
            }
            Privacy::Unknown => {
                unknown += 1;
                continue;
            }
        };
        let record = cache.packument(&name);
        let (packument, old) = match record {
            Some((at, packument)) if cache::young(at, now(), TTL) => (packument, false),
            record => {
                let in_time = !stopped && now().saturating_sub(started) < MAX_SECS;
                match in_time.then(|| fetch(&name)) {
                    Some(Ok(packument)) => {
                        let _ = cache.store(&name, &packument, now());
                        (packument, false)
                    }
                    // with a record it is a failed refresh: a firewall 403 must not drop findings
                    Some(Err(FetchError::NotPublic)) if record.is_none() => {
                        not_public += 1;
                        continue;
                    }
                    error => {
                        match error {
                            Some(Err(FetchError::RateLimited)) => stopped = true,
                            Some(Err(FetchError::Proxied)) => (stopped, proxied) = (true, true),
                            _ => {}
                        }
                        failed += 1;
                        let Some((_, packument)) = record else {
                            continue;
                        };
                        stale += 1;
                        (packument, true)
                    }
                }
            }
        };
        let assessed = dep.version.as_deref().and_then(|version| {
            let assessment = assess(version, dep.declared.as_deref(), &packument)?;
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
        complete: failed == 0,
    }
}
