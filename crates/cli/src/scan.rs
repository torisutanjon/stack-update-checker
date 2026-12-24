//! One launch: decide whether a scan is due, run it, return the text to show.

use crate::cache::{self, COOLDOWN, Cache, Start, TTL};
use crate::config::Config;
use crate::github;
use crate::kev::Kev;
use crate::net;
use crate::npm::{self, Dependency, Inventory, Kind, Origin};
use crate::osv::{Advisory, Found};
use crate::pages::{self, Page};
use crate::privacy::{self, NpmName, Privacy, PublicName, Registries};
use crate::registry::{FetchError, Packument};
use crate::releases::{self, Releases};
use crate::report::{Finding, Report, Urgency, count, describe, width};
use crate::security;
use crate::sources::{self, Site, Sources};
use crate::version::{Change, assess};
use semver::Version;
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;

const NO_CACHE: &str = "[stack-check] No usable cache directory; scan skipped.\n";
const UNREADABLE: &str = "[stack-check] package.json could not be read; nothing was checked.\n";
const BUSY: &str = "[stack-check] Another check is running.\n";
const NEEDS_NPM: &str = "[stack-check] Run this through npm: npm exec -- stack-check check\n";
const NEVER: &str = "No check has run yet.\n";
const SOURCES_TTL: u64 = 7 * 24 * 60 * 60;
const GITHUB: &str = "api.github.com";

/// Everything a scan asks the network for.
pub trait Fetch: Sync {
    fn packument(&self, name: &NpmName, old: Option<&Packument>) -> Result<Packument, FetchError>;
    fn sources(&self, name: &NpmName) -> Result<Sources, net::Error>;
    fn releases(&self, repo: &str, old: Option<&Releases>) -> Result<Releases, net::Error>;
    fn site(&self, url: &str) -> Result<Site, net::Error>;
    fn page(&self, url: &str, old: Option<&Page>) -> Result<Page, net::Error>;
    /// Does npm show `name` without credentials?
    fn public(&self, name: &NpmName) -> Result<bool, net::Error>;
    fn affecting(&self, packages: &[(PublicName, Version)]) -> Result<Vec<Found>, net::Error>;
    fn advisory(&self, id: &str) -> Result<Advisory, net::Error>;
    /// GitHub's records naming any of one `github::chunks`, and whether that is all of them.
    fn github(&self, packages: &[(PublicName, Version)]) -> Result<github::Answer, net::Error>;
    fn kev(&self, old: Option<&Kev>) -> Result<Kev, net::Error>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Next to `dev`: says nothing unless there is something to say.
    Auto,
    Check {
        force: bool,
    },
    /// Advisories only; the project still counts as not checked.
    Security,
}

/// The project root and its cache.
fn open(dir: &Path, env: &[(OsString, OsString)]) -> Result<(PathBuf, Cache), String> {
    // a workspace member shares the lockfile and settings of its root
    let dir = npm::root(dir);
    let cache = cache::root(env).and_then(|root| Cache::new(root, &dir).ok());
    cache
        .map(|cache| (dir, cache))
        .ok_or_else(|| NO_CACHE.to_owned())
}

/// Ok: text to print, empty means stay silent. Err: the check could not run.
pub fn run(
    dir: &Path,
    env: &[(OsString, OsString)],
    mode: Mode,
    config: &Config,
    color: bool,
    now: impl Fn() -> u64,
    fetch: impl Fetch,
) -> Result<String, String> {
    let auto = mode == Mode::Auto;
    let force = mode == Mode::Check { force: true };
    if auto && !config.enabled {
        return Ok(String::new());
    }
    let color = color && config.colors;
    let width = width(env);
    let cwd = dir;
    let (dir, mut cache) = open(dir, env)?;
    let dir = dir.as_path();
    (cache.ttl, cache.workers, cache.force) = (config.ttl, config.workers, force);
    // before discover: a change made during the scan must not look fresh
    let registries = Registries::load(dir, env.iter().cloned(), config.npm_registry).member(cwd);
    // such a scan could name nothing, and would replace a report that did
    if !auto && !privacy::from_npm(env) && npm::npm_locked(dir) {
        return Err(NEEDS_NPM.to_owned());
    }
    let fingerprint = cache::fingerprint(dir, &registries);
    let discover = || npm::discover(dir).map_err(|_| UNREADABLE.to_owned());
    if mode == Mode::Security {
        // no request without somewhere to keep what it answers, a GitHub limit above all
        cache
            .put("hosts", "probe", &(), now())
            .map_err(|_| NO_CACHE.to_owned())?;
        let inventory = discover()?;
        let mut report = check(&inventory, &registries, &cache, &now, &fetch, config, true);
        return Ok(report.render(color, width));
    }
    let lock = match cache.start(&fingerprint, now(), force) {
        Start::Fresh => {
            let saved = cache.saved().map(|(_, text)| text).unwrap_or_default();
            return Ok(if auto && config.silent {
                String::new()
            } else {
                saved
            });
        }
        Start::Busy if auto => return Ok(String::new()),
        Start::Busy => return Err(BUSY.to_owned()),
        Start::Cooldown(seconds) => {
            let minutes = seconds.div_ceil(60);
            let saved = cache.saved().filter(|_| !auto);
            let saved = saved.map(|(_, text)| text).unwrap_or_default();
            return Ok(format!(
                "{saved}[stack-check] Last check was incomplete. Next try in {minutes}m.\n"
            ));
        }
        Start::Unavailable => return Err(NO_CACHE.to_owned()),
        Start::Scan(lock) => lock,
    };
    let inventory = discover()?;
    let mut report = check(&inventory, &registries, &cache, &now, &fetch, config, false);
    report.hide(config.minimum, &config.ignore);
    let text = report.render(false, width);
    // unsaved state only means the next launch scans again
    let _ = cache.finish(lock, &fingerprint, now(), report.retry, &text);
    Ok(if color {
        report.render(true, width)
    } else {
        text
    })
}

/// The saved report and its age. No network.
pub fn status(dir: &Path, env: &[(OsString, OsString)], now: u64) -> Result<String, String> {
    let (_, cache) = open(dir, env)?;
    let Some((at, text)) = cache.saved() else {
        return Ok(NEVER.to_owned());
    };
    let minutes = now.saturating_sub(at) / 60;
    let age = if minutes < 60 {
        format!("{minutes}m")
    } else {
        format!("{}h", minutes / 60)
    };
    Ok(format!("{text}Checked {age} ago.\n"))
}

/// The official sources already known for the direct dependencies. No network.
pub fn sources(
    dir: &Path,
    env: &[(OsString, OsString)],
    config: &Config,
) -> Result<String, String> {
    let cwd = dir;
    let (dir, cache) = open(dir, env)?;
    let registries = Registries::load(&dir, env.iter().cloned(), config.npm_registry).member(cwd);
    let inventory = npm::discover(&dir).map_err(|_| UNREADABLE.to_owned())?;
    let (mut names, mut others) = (BTreeSet::new(), BTreeSet::new());
    for dep in inventory.dependencies.iter().filter(|dep| dep.direct) {
        match registries.classify(dep) {
            // the name comes from a project file and is printed
            Privacy::Npm(name) if npm::safe_name(name.as_str()) => {
                names.insert(name);
            }
            _ => {
                others.insert(&dep.name);
            }
        }
    }
    let mut out = "[stack-check] Sources of direct dependencies\n".to_owned();
    for name in &names {
        let known = sources::curated(name).or_else(|| {
            cache
                .get::<Option<Sources>>("sources", name.as_str())
                .and_then(|(_, known)| known)
        });
        let text = match known {
            None => "not looked up yet".to_owned(),
            Some(known) => {
                let found: Vec<_> = [
                    ("repository", known.repo),
                    ("website", known.site),
                    ("feed", known.feed),
                ]
                .into_iter()
                .filter_map(|(label, url)| Some(format!("{label}: {}", url?)))
                .collect();
                if found.is_empty() {
                    "no official source found".to_owned()
                } else {
                    found.join(" | ")
                }
            }
        };
        out += &format!("{} | {text}\n", name.as_str());
    }
    if !others.is_empty() {
        let others = count(others.len(), "private or unknown-origin package");
        out += &format!("{others} not looked up\n");
    }
    Ok(out)
}

/// Removes every cached record of every project; locks and the GitHub pause stay.
pub fn clear(dir: &Path, env: &[(OsString, OsString)]) -> Result<String, String> {
    let (_, cache) = open(dir, env)?;
    cache
        .clear()
        .map_err(|_| "[stack-check] The cache could not be cleared.\n".to_owned())?;
    Ok("[stack-check] Cache cleared.\n".to_owned())
}

/// GitHub counts requests per address: a limit holds for every project here.
pub(crate) struct Github {
    paused: u64,
    limit: AtomicU64, // met in this scan
}

impl Github {
    fn load(cache: &Cache, now: u64) -> Self {
        let until = cache.get::<u64>("hosts", GITHUB);
        Self {
            paused: until.map_or(0, |(_, until)| until.saturating_sub(now)),
            limit: AtomicU64::new(0),
        }
    }

    pub(crate) fn ask<T>(
        &self,
        call: impl FnOnce() -> Result<T, net::Error>,
    ) -> Result<T, net::Error> {
        let wait = self.paused.max(self.limit.load(Ordering::Relaxed));
        if wait > 0 {
            return Err(net::Error::RateLimited(wait));
        }
        let result = call();
        if let Err(net::Error::RateLimited(seconds)) = result {
            self.limited(seconds);
        }
        result
    }

    pub(crate) fn limited(&self, seconds: u64) {
        let seconds = seconds.clamp(COOLDOWN, TTL);
        self.limit.fetch_max(seconds, Ordering::Relaxed);
    }

    fn save(self, cache: &Cache, now: u64) {
        let limit = self.limit.into_inner();
        if limit > 0 {
            // unsaved only means this process's limit is forgotten
            let _ = cache.put("hosts", GITHUB, &(now + limit), now);
        }
    }
}

fn check(
    inventory: &Inventory,
    registries: &Registries,
    cache: &Cache,
    now: &impl Fn() -> u64,
    fetch: &impl Fetch,
    config: &Config,
    security_only: bool,
) -> Report {
    // first: advisories matter most when the request budget runs out
    let github = Github::load(cache, now());
    let survey = security::survey(
        inventory,
        registries,
        cache,
        now,
        fetch,
        &github,
        config.transitive,
    );
    let mut findings = Vec::new();
    let mut fresh = Vec::new(); // findings from current registry data, by index
    let mut checked = 0;
    let mut gaps: Vec<String> = inventory.gaps.iter().map(describe).collect();
    let (mut unresolved, mut private, mut unknown) = (0, 0, 0);
    let (mut not_public, mut failed, mut stale) = (0, 0, 0);
    let (mut wait, mut proxied) = (0, false);

    let mut wanted: Vec<(&Dependency, NpmName)> = Vec::new();
    let released = |dep: &&Dependency| match dep.kind {
        Kind::Dev => config.dev,
        _ => config.direct,
    };
    for dep in inventory
        .dependencies
        .iter()
        .filter(|dep| dep.direct && !security_only)
        .filter(released)
    {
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
    // a fix for a flagged transitive dependency needs its versions too
    for (name, _) in survey.flagged.keys() {
        records
            .entry(name.clone())
            .or_insert_with(|| cache.packument(name));
    }
    let mut due: Vec<_> = records
        .iter()
        .filter(|(_, record)| {
            !record
                .as_ref()
                .is_some_and(|(at, _)| cache.fresh(*at, now(), cache.ttl))
        })
        .map(|(name, record)| (name, record.as_ref().map(|(_, packument)| packument)))
        .collect();
    due.sort_by_key(|(name, _)| !survey.flagged.keys().any(|(flagged, _)| flagged == *name));
    let mut fetched = BTreeMap::new();
    let packument = |name: &NpmName, old: Option<&Packument>| fetch.packument(name, old);
    fetch_all(&due, cache.workers, &packument, |name, _, result| {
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
            let declared = dep.declared.as_deref();
            let assessment = assess(version, declared, packument, config.prereleases)?;
            Some((Version::parse(version).ok()?, assessment))
        });
        let Some((installed, assessment)) = assessed else {
            unresolved += 1;
            continue;
        };
        if !old {
            checked += 1;
        }
        if let Some(finding) = Finding::new(name, installed, assessment) {
            if !old {
                fresh.push(findings.len());
            }
            findings.push(finding);
        }
    }

    let packument = |name: &NpmName| match fetched.get(name) {
        Some(Ok(packument)) => Some(packument),
        _ => records.get(name)?.as_ref().map(|(_, packument)| packument),
    };
    // after the loop above: pushing keeps the `fresh` indexes valid
    for ((name, installed), security) in security::resolve(&survey, packument, fetch) {
        let mut matched = false;
        for finding in &mut findings {
            if finding.name == name && finding.installed == installed {
                finding.secure(security.clone());
                matched = true;
            }
        }
        if !matched {
            findings.push(Finding::advised(name, installed, security));
        }
    }

    let notes = annotate(
        &mut findings,
        fresh,
        cache,
        now,
        fetch,
        &github,
        config.crawl,
    );
    github.save(cache, now());

    for (n, noun, rest) in [
        (unresolved, "package", " without a resolved version"),
        (private, "private package", " not checked"),
        (unknown, "package", " of unknown origin not checked"),
        (not_public, "package", " not found on the npm registry"),
        (failed, "package", " could not be fetched"),
        (stale, "package", " from an earlier check"),
        (notes.failed, "source", " could not be read"),
        (notes.left, "source", " left for the next check"),
        (notes.unknown, "package", " without a known release source"),
        (
            survey.unsent,
            "package",
            " not checked for advisories (private, unknown origin or no version)",
        ),
        (
            survey.failed,
            "package",
            " could not be checked for advisories",
        ),
        (survey.left, "package", " left for the next advisory check"),
        (
            survey.unchecked,
            "package",
            " not cross-checked with GitHub advisories",
        ),
    ] {
        if n > 0 {
            gaps.push(count(n, noun) + rest);
        }
    }
    if survey.stale > 0 {
        let packages = count(survey.stale, "package");
        gaps.push(format!("advisories of {packages} from an earlier check"));
    }
    if survey.details > 0 {
        let noun = if survey.details == 1 {
            "advisory"
        } else {
            "advisories"
        };
        gaps.push(format!("{} {noun} without details", survey.details));
    }
    gaps.extend(survey.kev_gap.map(str::to_owned));
    for (on, scope) in [
        (config.direct || security_only, "direct dependency updates"),
        (
            config.dev || security_only,
            "development dependency updates",
        ),
        (config.transitive, "transitive advisories"),
    ] {
        if !on {
            gaps.push(format!("{scope} off by settings"));
        }
    }
    if config.invalid > 0 {
        gaps.push(count(config.invalid, "invalid setting") + " ignored");
    }
    if proxied {
        gaps.push("proxy configured, network skipped".to_owned());
    }
    Report {
        findings,
        checked,
        advised: survey.checked,
        sources: notes.checked,
        gaps,
        // a source that failed is asked again on the usual schedule
        retry: (failed > 0
            || notes.left > 0
            || survey.failed > 0
            || survey.left > 0
            || survey.details > 0
            || survey.github_left
            || survey.kev_left)
            .then(|| wait.max(notes.wait).max(survey.wait).clamp(COOLDOWN, TTL)),
        ttl: (!security_only).then_some(config.ttl),
        hidden: 0,
        links: config.show_sources,
    }
}

/// What looking for release notes came to.
#[derive(Default)]
struct Notes {
    checked: usize,
    failed: usize,
    left: usize,
    wait: u64,
    unknown: usize, // packages with no repository
}

/// Links the `fresh` findings to the release of the version they suggest, then reads official sites.
fn annotate(
    findings: &mut [Finding],
    mut fresh: Vec<usize>,
    cache: &Cache,
    now: &impl Fn() -> u64,
    fetch: &impl Fetch,
    github: &Github,
    websites: bool,
) -> Notes {
    // MID before LOW: when the budget runs out, the urgent ones have been asked
    fresh.sort_by_key(|&at| findings[at].urgency);
    let mut curated = BTreeMap::new();
    let mut wanted = Vec::new();
    for &at in &fresh {
        let name = &findings[at].name;
        match sources::curated(name) {
            Some(known) => {
                curated.insert(name.clone(), known);
            }
            None => wanted.push(name.clone()),
        }
    }
    let ask = |name: &NpmName, _: Option<&Sources>| fetch.sources(name);
    let mut known = gather(cache, "sources", wanted, SOURCES_TTL, now, ask);
    known.got.extend(curated);

    let mut unknown = BTreeSet::new();
    let mut repos = Vec::new();
    // deprecated without an update: no release to link
    for &at in fresh.iter().filter(|&&at| findings[at].update.is_some()) {
        let name = &findings[at].name;
        match known.got.get(name).map(|sources| &sources.repo) {
            Some(Some(repo)) => repos.push(repo.clone()),
            Some(None) => {
                unknown.insert(name);
            }
            None => {}
        }
    }
    let unknown = unknown.len();

    let ask = |repo: &String, old: Option<&Releases>| {
        if repo.starts_with("https://github.com/") {
            github.ask(|| fetch.releases(repo, old))
        } else {
            fetch.releases(repo, old)
        }
    };
    let released = gather(cache, "releases", repos, cache.ttl, now, ask);

    for &at in &fresh {
        let finding = &mut findings[at];
        let notes = finding.update.as_ref().and_then(|update| {
            let sources = known.got.get(&finding.name)?;
            let repo = sources.repo.as_ref()?;
            let release = releases::find(
                &released.got.get(repo)?.list,
                finding.name.as_str(),
                repo,
                sources.mono,
                &update.version,
            )?;
            Some((releases::link(repo, &release.tag), release.date.clone()))
        });
        finding.notes = notes;
    }

    let crawled = if websites {
        crawl(findings, &fresh, &known.got, cache, now, fetch)
    } else {
        Notes::default()
    };

    Notes {
        checked: released.fresh + crawled.checked,
        failed: known.failed + released.failed + crawled.failed,
        left: known.left + released.left + crawled.left,
        wait: known.wait.max(released.wait),
        unknown,
    }
}

/// Looks for announcements and end of life notices on the official sites of the `fresh` findings.
fn crawl(
    findings: &mut [Finding],
    fresh: &[usize],
    known: &BTreeMap<NpmName, Sources>,
    cache: &Cache,
    now: &impl Fn() -> u64,
    fetch: &impl Fetch,
) -> Notes {
    // a website's limit is its own: it must not move the next check
    fn unlimited<T>(result: Result<T, net::Error>) -> Result<T, net::Error> {
        result.map_err(|error| match error {
            net::Error::RateLimited(_) => net::Error::Unavailable,
            error => error,
        })
    }
    let selected: Vec<_> = fresh
        .iter()
        .filter(|&&at| {
            let finding = &findings[at];
            let major = finding
                .update
                .as_ref()
                .is_some_and(|update| update.change == Change::Major);
            finding.notes.is_none() || major
        })
        .filter_map(|&at| Some((at, known.get(&findings[at].name)?)))
        .collect();

    let homes = selected
        .iter()
        .filter(|(_, sources)| sources.feed.is_none())
        .filter_map(|(_, sources)| sources.site.clone())
        .collect();
    let ask = |url: &String, _: Option<&Site>| unlimited(fetch.site(url));
    let sites = gather(cache, "sites", homes, SOURCES_TTL, now, ask);
    let urls_of = |sources: &Sources| -> Vec<String> {
        if let Some(feed) = &sources.feed {
            return vec![feed.clone()];
        }
        let site = sources.site.as_ref().and_then(|url| sites.got.get(url));
        site.map_or_else(Vec::new, |site| {
            site.feed.iter().chain(&site.pages).cloned().collect()
        })
    };
    let urls = selected
        .iter()
        .flat_map(|(_, sources)| urls_of(sources))
        .collect();
    let ask = |url: &String, old: Option<&Page>| unlimited(fetch.page(url, old));
    let read = gather(cache, "pages", urls, cache.ttl, now, ask);

    for (at, sources) in selected {
        let finding = &mut findings[at];
        let names = pages::names(finding.name.as_str(), sources.repo.as_deref(), sources.mono);
        let urls = urls_of(sources);
        let items = || {
            urls.iter()
                .filter_map(|url| Some((url, read.got.get(url)?)))
                .flat_map(|(url, page)| page.items.iter().map(move |item| (url, item)))
        };
        if finding.notes.is_none()
            && let Some(update) = &finding.update
        {
            finding.notes = items()
                .find(|(url, item)| pages::announces(url, item, &names, sources.mono, update))
                .map(|(_, item)| (item.url.clone(), item.date.clone()));
        }
        finding.notice = items()
            .find(|(_, item)| pages::ends(item, &names, finding.installed.major))
            .map(|(_, item)| item.url.clone());
        if finding.notice.is_some() {
            finding.urgency = finding.urgency.min(Urgency::Mid); // render sorts again
        }
    }

    Notes {
        checked: read.fresh,
        failed: sites.failed + read.failed,
        left: sites.left + read.left,
        wait: 0,
        unknown: 0,
    }
}

pub(crate) struct Gathered<K, T> {
    pub(crate) got: BTreeMap<K, T>,
    pub(crate) fresh: usize,
    pub(crate) failed: usize,
    pub(crate) left: usize,
    pub(crate) wait: u64,
}

/// One cached value per key. A failure keeps the old value; with none, it cools down.
pub(crate) fn gather<K, T>(
    cache: &Cache,
    folder: &str,
    keys: Vec<K>,
    ttl: u64,
    now: &impl Fn() -> u64,
    fetch: impl Fn(&K, Option<&T>) -> Result<T, net::Error> + Sync,
) -> Gathered<K, T>
where
    K: Ord + Clone + Sync + AsRef<str>,
    T: Serialize + DeserializeOwned + Send + Sync,
{
    let mut out = Gathered {
        got: BTreeMap::new(),
        fresh: 0,
        failed: 0,
        left: 0,
        wait: 0,
    };
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    for key in keys {
        if !seen.insert(key.clone()) {
            continue;
        }
        match cache.get::<Option<T>>(folder, key.as_ref()) {
            Some((at, Some(value))) if cache.fresh(at, now(), ttl) => {
                out.fresh += 1;
                out.got.insert(key, value);
            }
            Some((at, None)) if cache.fresh(at, now(), COOLDOWN) => out.failed += 1,
            record => {
                let (at, old) = record.unwrap_or((0, None));
                records.push((at, key, old));
            }
        }
    }
    // the longest unasked first
    records.sort_by_key(|&(at, ..)| at);
    let due: Vec<_> = records
        .iter()
        .map(|(_, key, old)| (key, old.as_ref()))
        .collect();
    fetch_all(
        &due,
        cache.workers,
        &fetch,
        |key, old, result| match result {
            Ok(value) => {
                let value = Some(value);
                let _ = cache.put(folder, key.as_ref(), &value, now());
                if let Some(value) = value {
                    out.fresh += 1;
                    out.got.insert(key.clone(), value);
                }
            }
            // not asked, or told to wait: nothing was learned
            Err(net::Error::Budget) => out.left += 1,
            Err(net::Error::RateLimited(seconds)) => {
                out.left += 1;
                out.wait = out.wait.max(seconds);
            }
            Err(_) => {
                out.failed += 1;
                if old.is_none() {
                    let _ = cache.put(folder, key.as_ref(), &None::<T>, now());
                }
            }
        },
    );
    for (_, key, old) in records {
        if let Some(old) = old {
            out.got.entry(key).or_insert(old);
        }
    }
    out
}

/// Fetches `due` on up to `workers` threads; `done` runs on this thread as results arrive.
fn fetch_all<K: Sync, T: Sync, R: Send>(
    due: &[(&K, Option<&T>)],
    workers: usize,
    fetch: &(impl Fn(&K, Option<&T>) -> R + Sync),
    mut done: impl FnMut(&K, Option<&T>, R),
) {
    let next = AtomicUsize::new(0);
    let (sender, receiver) = mpsc::channel();
    thread::scope(|scope| {
        for _ in 0..workers.min(due.len()) {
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
            done(due[index].0, due[index].1, result);
        }
    });
}
