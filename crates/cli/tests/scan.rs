use semver::Version;
use stack_check_scan::cache::{self, COOLDOWN, Cache, Start, TTL};
use stack_check_scan::config::Config;
use stack_check_scan::github;
use stack_check_scan::kev::Kev;
use stack_check_scan::net;
use stack_check_scan::osv::{Advisory, Affected, Found, Op, Range, Severity};
use stack_check_scan::pages::{Item, Page};
use stack_check_scan::privacy::Registries;
use stack_check_scan::privacy::{NpmName, PublicName};
use stack_check_scan::registry::{FetchError, Packument};
use stack_check_scan::releases::{Release, Releases};
use stack_check_scan::report::Urgency;
use stack_check_scan::scan::{self, Fetch, Mode, run};
use stack_check_scan::sources::{Site, Sources};
use std::cell::Cell;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Barrier, Mutex};

const START: u64 = 1_000_000;

struct Fixture {
    project: PathBuf,
    env: Vec<(OsString, OsString)>,
    clock: Cell<u64>,
    config: Config,
}

fn tarball(name: &str) -> String {
    let base = name.split_once('/').map_or(name, |(_, base)| base);
    format!("https://registry.npmjs.org/{name}/-/{base}-1.0.0.tgz")
}

/// A project whose direct dependencies are all installed at 1.0.0 from npmjs.
fn fixture(test_name: &str, names: &[&str]) -> Fixture {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("scan")
        .join(test_name);
    let _ = fs::remove_dir_all(&dir);
    let project = dir.join("project");
    fs::create_dir_all(project.join("node_modules")).unwrap();
    let env = [
        ("npm_config_userconfig", dir.join("user.npmrc")),
        ("npm_config_globalconfig", dir.join("global.npmrc")),
        ("npm_config_local_prefix", project.clone()),
        ("npm_execpath", dir.join("npm/bin/npm-cli.js")),
        ("XDG_CACHE_HOME", dir.join("cache")),
        ("HOME", dir.join("home")),
        ("LOCALAPPDATA", dir.join("local")),
    ]
    .map(|(key, value)| (OsString::from(key), value.into_os_string()));
    let fixture = Fixture {
        project,
        env: env.into(),
        clock: Cell::new(START),
        config: Config::default(),
    };
    let entries: Vec<_> = names
        .iter()
        .map(|name| (*name, Some(tarball(name))))
        .collect();
    write(&fixture, &entries, &[]);
    fixture
}

/// `direct`: (name, resolved). `transitive` names are locked but not declared.
fn write(fixture: &Fixture, direct: &[(&str, Option<String>)], transitive: &[&str]) {
    let declared: Vec<_> = direct
        .iter()
        .map(|(name, _)| format!("\"{name}\":\"^1.0.0\""))
        .collect();
    let declared = declared.join(",");
    let transitive = transitive.iter().map(|name| (*name, Some(tarball(name))));
    let packages: Vec<_> = direct
        .iter()
        .map(|(name, resolved)| (*name, resolved.clone()))
        .chain(transitive)
        .map(|(name, resolved)| {
            let resolved = resolved.map_or(String::new(), |r| format!(",\"resolved\":\"{r}\""));
            format!("\"node_modules/{name}\":{{\"version\":\"1.0.0\"{resolved}}}")
        })
        .collect();
    let lock = format!(
        "{{\"lockfileVersion\":3,\"packages\":{{{}}}}}",
        packages.join(",")
    );
    let manifest = format!("{{\"dependencies\":{{{declared}}}}}");
    fs::write(fixture.project.join("package.json"), manifest).unwrap();
    fs::write(fixture.project.join("package-lock.json"), &lock).unwrap();
    fs::write(
        fixture.project.join("node_modules/.package-lock.json"),
        &lock,
    )
    .unwrap();
}

fn newer() -> Result<Packument, FetchError> {
    let version = |text| Version::parse(text).unwrap();
    Ok(Packument {
        latest: Some(version("2.0.0")),
        versions: [(version("1.0.0"), false), (version("2.0.0"), false)].into(),
        etag: None,
    })
}

type PackumentAnswer<'a> =
    &'a (dyn Fn(&str, Option<&Packument>) -> Result<Packument, FetchError> + Sync);
type SourcesAnswer<'a> = &'a (dyn Fn(&str) -> Result<Sources, net::Error> + Sync);
type ReleasesAnswer<'a> = &'a (dyn Fn(&str) -> Result<Releases, net::Error> + Sync);

type SiteAnswer<'a> = &'a (dyn Fn(&str) -> Result<Site, net::Error> + Sync);
type PageAnswer<'a> = &'a (dyn Fn(&str) -> Result<Page, net::Error> + Sync);

/// What reached each fetch, sorted.
#[derive(Debug, Default, PartialEq)]
struct Calls {
    packuments: Vec<String>,
    sources: Vec<String>,
    releases: Vec<String>,
    sites: Vec<String>,
    pages: Vec<String>,
}

type PublicAnswer<'a> = &'a (dyn Fn(&str) -> Result<bool, net::Error> + Sync);
/// Gets "name@version" per package.
type AffectingAnswer<'a> = &'a (dyn Fn(&[String]) -> Result<Vec<Found>, net::Error> + Sync);
type AdvisoryAnswer<'a> = &'a (dyn Fn(&str) -> Result<Advisory, net::Error> + Sync);

type GithubAnswer<'a> = &'a (dyn Fn(&[String]) -> Result<github::Answer, net::Error> + Sync);
type KevAnswer<'a> = &'a (dyn Fn() -> Result<Kev, net::Error> + Sync);

struct Osv<'a> {
    github: GithubAnswer<'a>,
    kev: KevAnswer<'a>,
    public: PublicAnswer<'a>,
    affecting: AffectingAnswer<'a>,
    advisory: AdvisoryAnswer<'a>,
}

/// What reached the advisory fetches, sorted. Apart from Calls: OSV is asked on every scan.
#[derive(Debug, Default)]
struct Asked {
    public: Vec<String>,
    sent: Vec<String>,
    advisories: Vec<String>,
    github: Vec<String>,
    kev: usize,
}

const CLEAN: Osv = Osv {
    github: &|_| Ok((Vec::new(), true, None)),
    kev: &|| Err(net::Error::Unavailable),
    public: &|_| Ok(true),
    affecting: &|sent| Ok(sent.iter().map(|_| found_hits(&[])).collect()),
    advisory: &|_| Err(net::Error::Unavailable),
};

fn found_hits(ids: &[&str]) -> Found {
    Found {
        hits: ids.iter().map(|id| format!("{id}@2026")).collect(),
        whole: true,
    }
}

struct Fake<'a> {
    osv: &'a Osv<'a>,
    asked: &'a Mutex<Asked>,
    packument: PackumentAnswer<'a>,
    sources: SourcesAnswer<'a>,
    releases: ReleasesAnswer<'a>,
    site: SiteAnswer<'a>,
    page: PageAnswer<'a>,
    calls: &'a Mutex<Calls>,
}

impl Fetch for Fake<'_> {
    fn packument(&self, name: &NpmName, old: Option<&Packument>) -> Result<Packument, FetchError> {
        let name = name.as_str();
        self.calls.lock().unwrap().packuments.push(name.to_owned());
        (self.packument)(name, old)
    }

    fn sources(&self, name: &NpmName) -> Result<Sources, net::Error> {
        let name = name.as_str();
        self.calls.lock().unwrap().sources.push(name.to_owned());
        (self.sources)(name)
    }

    fn releases(&self, repo: &str, _: Option<&Releases>) -> Result<Releases, net::Error> {
        self.calls.lock().unwrap().releases.push(repo.to_owned());
        (self.releases)(repo)
    }

    fn site(&self, url: &str) -> Result<Site, net::Error> {
        self.calls.lock().unwrap().sites.push(url.to_owned());
        (self.site)(url)
    }

    fn page(&self, url: &str, _: Option<&Page>) -> Result<Page, net::Error> {
        self.calls.lock().unwrap().pages.push(url.to_owned());
        (self.page)(url)
    }

    fn public(&self, name: &NpmName) -> Result<bool, net::Error> {
        let name = name.as_str();
        self.asked.lock().unwrap().public.push(name.to_owned());
        (self.osv.public)(name)
    }

    fn affecting(&self, packages: &[(PublicName, Version)]) -> Result<Vec<Found>, net::Error> {
        let sent: Vec<_> = packages
            .iter()
            .map(|(name, version)| format!("{}@{version}", name.as_str()))
            .collect();
        self.asked.lock().unwrap().sent.extend(sent.clone());
        (self.osv.affecting)(&sent)
    }

    fn advisory(&self, id: &str) -> Result<Advisory, net::Error> {
        self.asked.lock().unwrap().advisories.push(id.to_owned());
        (self.osv.advisory)(id)
    }

    fn github(&self, packages: &[(PublicName, Version)]) -> Result<github::Answer, net::Error> {
        let sent: Vec<_> = packages
            .iter()
            .map(|(name, version)| format!("{}@{version}", name.as_str()))
            .collect();
        self.asked.lock().unwrap().github.extend(sent.clone());
        (self.osv.github)(&sent)
    }

    fn kev(&self, _: Option<&Kev>) -> Result<Kev, net::Error> {
        self.asked.lock().unwrap().kev += 1;
        (self.osv.kev)()
    }
}

fn launch_all(
    fixture: &Fixture,
    packument: PackumentAnswer,
    sources: SourcesAnswer,
    releases: ReleasesAnswer,
) -> (String, Calls) {
    let site = |_: &str| Ok(Site::default());
    let page = |_: &str| Ok(Page::default());
    launch_crawl(fixture, packument, sources, releases, &site, &page)
}

fn launch_crawl(
    fixture: &Fixture,
    packument: PackumentAnswer,
    sources: SourcesAnswer,
    releases: ReleasesAnswer,
    site: SiteAnswer,
    page: PageAnswer,
) -> (String, Calls) {
    let (output, calls, _) = launch_fake(fixture, &CLEAN, packument, sources, releases, site, page);
    (output, calls)
}

fn launch_fake(
    fixture: &Fixture,
    osv: &Osv,
    packument: PackumentAnswer,
    sources: SourcesAnswer,
    releases: ReleasesAnswer,
    site: SiteAnswer,
    page: PageAnswer,
) -> (String, Calls, Asked) {
    let auto = Mode::Auto;
    let (output, calls, asked) =
        launch_mode(fixture, auto, osv, packument, sources, releases, site, page);
    (output.unwrap_or_else(|error| error), calls, asked)
}

/// The table as one line per finding: "● HIGH a 1.0.0 2.0.0 • issue • issue".
fn flat(output: String) -> String {
    let mut text = String::new();
    let mut row: [String; 5] = Default::default();
    // the banner above the table has the same sides: it stays as printed
    let mut table = false;
    for line in output.lines() {
        table = line.starts_with('┌') || (table && !line.starts_with("Next check"));
        if let Some(line) = line.strip_prefix('│').filter(|_| table) {
            for (i, (cell, part)) in row.iter_mut().zip(line.split('│')).enumerate() {
                // a name is cut anywhere, the rest between words
                if i > 0 && !cell.is_empty() && !part.trim().is_empty() {
                    cell.push(' ');
                }
                *cell += part.trim();
            }
        } else if line.starts_with(['┌', '┝', '╞', '├', '└']) {
            let [name, severity, current, latest, issues] = std::mem::take(&mut row);
            if !name.is_empty() && name != "package" {
                text += &format!("{severity} {name} {current} {latest} {issues}\n");
            }
        } else {
            text += line;
            text += "\n";
        }
    }
    text
}

#[allow(clippy::too_many_arguments)]
fn launch_mode(
    fixture: &Fixture,
    mode: Mode,
    osv: &Osv,
    packument: PackumentAnswer,
    sources: SourcesAnswer,
    releases: ReleasesAnswer,
    site: SiteAnswer,
    page: PageAnswer,
) -> (Result<String, String>, Calls, Asked) {
    let calls = Mutex::new(Calls::default());
    let asked = Mutex::new(Asked::default());
    let fake = Fake {
        osv,
        asked: &asked,
        packument,
        sources,
        releases,
        site,
        page,
        calls: &calls,
    };
    let output = run(
        &fixture.project,
        &fixture.env,
        mode,
        &fixture.config,
        false,
        || fixture.clock.get(),
        fake,
    );
    let mut calls = calls.into_inner().unwrap();
    calls.packuments.sort();
    calls.sources.sort();
    calls.releases.sort();
    calls.sites.sort();
    calls.pages.sort();
    let mut asked = asked.into_inner().unwrap();
    asked.public.sort();
    asked.sent.sort();
    asked.advisories.sort();
    asked.github.sort();
    (output.map(flat), calls, asked)
}

/// One launch: the output and the names that reached the packument fetch, sorted.
fn launch_with(
    fixture: &Fixture,
    answer: impl Fn(&str, Option<&Packument>) -> Result<Packument, FetchError> + Sync,
) -> (String, Vec<String>) {
    let (output, calls) = launch_all(fixture, &answer, &|_| Ok(Sources::default()), &|_| {
        Ok(Releases::default())
    });
    (output, calls.packuments)
}

fn launch(fixture: &Fixture) -> (String, Vec<String>) {
    launch_with(fixture, |_, _| newer())
}

fn advance(fixture: &Fixture, seconds: u64) {
    fixture.clock.set(fixture.clock.get() + seconds);
}

#[test]
fn silent_until_the_ttl_passes() {
    let fixture = fixture("ttl", &["a"]);
    let (output, fetched) = launch(&fixture);
    assert!(output.contains("│ 1 actionable finding "), "{output}");
    assert_eq!(fetched, ["a"]);
    assert_eq!(launch(&fixture), (String::new(), vec![]));
    advance(&fixture, TTL);
    assert_eq!(launch(&fixture), (output, fetched));
}

#[test]
fn lockfile_change_fetches_only_the_new_dependency() {
    let fixture = fixture("change", &["a"]);
    launch(&fixture);
    write(
        &fixture,
        &[("a", Some(tarball("a"))), ("b", Some(tarball("b")))],
        &[],
    );
    let (output, fetched) = launch(&fixture);
    assert_eq!(fetched, ["b"]);
    assert!(output.contains("2 package versions checked"), "{output}");
}

#[test]
fn failure_cools_down_then_retries() {
    let fixture = fixture("cooldown", &["a"]);
    let (output, _) = launch_with(&fixture, |_, _| Err(FetchError::Unavailable));
    assert!(
        output.contains("Partial coverage: 1 package could not be fetched."),
        "{output}"
    );
    assert!(output.contains("Next check: 15m"), "{output}");
    let (output, fetched) = launch(&fixture);
    assert_eq!(
        output,
        "[stack-check] Last check was incomplete. Next try in 15m.\n"
    );
    assert!(fetched.is_empty());
    advance(&fixture, COOLDOWN - 1);
    assert!(launch(&fixture).0.contains("Next try in 1m."));
    advance(&fixture, 1);
    assert_eq!(launch(&fixture).1, ["a"]);
}

#[test]
fn failed_refresh_keeps_the_old_finding() {
    let fixture = fixture("stale", &["a"]);
    launch(&fixture);
    advance(&fixture, TTL);
    let (output, fetched) = launch_with(&fixture, |_, _| Err(FetchError::Unavailable));
    assert_eq!(fetched, ["a"]);
    assert!(output.contains("a 1.0.0 2.0.0"), "{output}");
    assert!(
        output.contains("1 package from an earlier check"),
        "{output}"
    );
    assert!(output.contains("0 package versions checked"), "{output}");
}

#[test]
fn unsendable_and_unpublished_names_are_counted_not_named() {
    let fixture = fixture("private", &[]);
    write(
        &fixture,
        &[
            ("secret-corp", Some("https://npm.corp.example/x.tgz".into())),
            ("secret-local", None),
            ("secret-gone", Some(tarball("secret-gone"))),
        ],
        &[],
    );
    let (output, fetched) = launch_with(&fixture, |_, _| Err(FetchError::NotPublic));
    assert_eq!(fetched, ["secret-gone"]);
    for gap in [
        "1 private package",
        "1 package of unknown origin",
        "1 package not found on the npm registry",
    ] {
        assert!(output.contains(gap), "{gap}: {output}");
    }
    assert!(!output.contains("secret"), "{output}");
    assert!(output.contains("Next check: 6h"), "{output}");
}

#[test]
fn transitive_dependencies_are_never_fetched() {
    let fixture = fixture("transitive", &[]);
    write(&fixture, &[("a", Some(tarball("a")))], &["deep"]);
    assert_eq!(launch(&fixture).1, ["a"]);
}

#[test]
fn not_public_on_refresh_keeps_the_old_finding() {
    let fixture = fixture("blocked", &["a"]);
    launch(&fixture);
    advance(&fixture, TTL);
    let (output, fetched) = launch_with(&fixture, |_, _| Err(FetchError::NotPublic));
    assert_eq!(fetched, ["a"]);
    assert!(output.contains("a 1.0.0 2.0.0"), "{output}");
    assert!(
        output.contains("1 package could not be fetched"),
        "{output}"
    );
    assert!(
        output.contains("1 package from an earlier check"),
        "{output}"
    );
    assert!(!output.contains("not found"), "{output}");
}

#[test]
fn unwritable_state_fetches_nothing() {
    let fixture = fixture("unwritable", &["a"]);
    let (_, root) = fixture
        .env
        .iter()
        .find(|(key, _)| {
            key == if cfg!(windows) {
                "LOCALAPPDATA"
            } else if cfg!(target_os = "macos") {
                "HOME"
            } else {
                "XDG_CACHE_HOME"
            }
        })
        .unwrap();
    let mut root = PathBuf::from(root);
    if cfg!(target_os = "macos") {
        root.push("Library/Caches");
    }
    root.push("stack-update-checker");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("projects"), "").unwrap();
    for _ in 0..2 {
        let (output, fetched) = launch(&fixture);
        assert!(output.contains("No usable cache directory"), "{output}");
        assert!(fetched.is_empty());
    }
}

#[test]
fn retry_after_sets_the_cooldown() {
    for (name, seconds, minutes) in [("retry", 7200, 120), ("retry-max", u64::MAX, 360)] {
        let fixture = fixture(name, &["a"]);
        let (output, _) = launch_with(&fixture, |_, _| Err(FetchError::RateLimited(seconds)));
        assert!(
            output.contains(&format!("Next check: {minutes}m")),
            "{output}"
        );
        advance(&fixture, minutes * 60 - 1);
        let (output, fetched) = launch(&fixture);
        assert!(output.contains("Next try in 1m."), "{output}");
        assert!(fetched.is_empty());
        advance(&fixture, 1);
        assert_eq!(launch(&fixture).1, ["a"]);
    }
}

#[test]
fn old_record_is_offered_for_revalidation() {
    let fixture = fixture("revalidate", &["a"]);
    launch_with(&fixture, |_, old| {
        assert_eq!(old, None);
        newer()
    });
    advance(&fixture, TTL);
    let (output, fetched) = launch_with(&fixture, |_, old| {
        assert_eq!(old, newer().ok().as_ref());
        newer()
    });
    assert_eq!(fetched, ["a"]);
    assert!(output.contains("1 package version checked"), "{output}");
}

#[test]
fn duplicate_names_fetch_once() {
    let fixture = fixture("duplicate", &["a"]);
    let manifest = r#"{"dependencies":{"a":"^1.0.0","b":"npm:a@^1.0.0"}}"#;
    let resolved = tarball("a");
    let lock = format!(
        r#"{{"lockfileVersion":3,"packages":{{
            "node_modules/a":{{"version":"1.0.0","resolved":"{resolved}"}},
            "node_modules/b":{{"name":"a","version":"1.0.0","resolved":"{resolved}"}}}}}}"#
    );
    fs::write(fixture.project.join("package.json"), manifest).unwrap();
    for file in ["package-lock.json", "node_modules/.package-lock.json"] {
        fs::write(fixture.project.join(file), &lock).unwrap();
    }
    let (output, fetched) = launch(&fixture);
    assert_eq!(fetched, ["a"]);
    assert!(output.contains("2 package versions checked"), "{output}");
}

#[test]
fn fetches_run_in_parallel() {
    let fixture = fixture("parallel", &["a", "b"]);
    // a serial scan would wait here forever
    let barrier = Barrier::new(2);
    let (_, fetched) = launch_with(&fixture, |_, _| {
        barrier.wait();
        newer()
    });
    assert_eq!(fetched, ["a", "b"]);
}

#[test]
fn partial_scan_resumes() {
    let fixture = fixture("resume", &["a", "b"]);
    let (output, fetched) = launch_with(&fixture, |name, _| match name {
        "a" => newer(),
        _ => Err(FetchError::Unavailable),
    });
    assert_eq!(fetched, ["a", "b"]);
    assert!(
        output.contains("1 package could not be fetched"),
        "{output}"
    );
    advance(&fixture, COOLDOWN);
    assert_eq!(launch(&fixture).1, ["b"]);
}

fn repo(name: &str) -> String {
    format!("https://github.com/o/{name}")
}

fn found(name: &str) -> Result<Sources, net::Error> {
    Ok(Sources {
        repo: Some(repo(name)),
        ..Sources::default()
    })
}

fn released(tag: &str, date: Option<&str>) -> Result<Releases, net::Error> {
    Ok(Releases {
        list: vec![Release {
            tag: tag.to_owned(),
            date: date.map(str::to_owned),
        }],
        etag: None,
    })
}

/// A launch where everything is newer and every repository has released 2.0.0.
fn launch_notes(fixture: &Fixture) -> (String, Calls) {
    launch_all(fixture, &|_, _| newer(), &found, &|_| {
        released("v2.0.0", None)
    })
}

/// Another lockfile, same direct dependencies: a rescan inside the TTL.
fn touch(fixture: &Fixture, names: &[&str]) {
    let entries: Vec<_> = names
        .iter()
        .map(|name| (*name, Some(tarball(name))))
        .collect();
    write(fixture, &entries, &[]);
    let lockfile = fixture.project.join("package-lock.json");
    let changed = fs::read_to_string(&lockfile).unwrap() + "\n";
    fs::write(lockfile, changed).unwrap();
}

#[test]
fn release_link_for_curated_and_unknown_packages() {
    let fixture = fixture("notes", &["a", "drizzle-orm"]);
    let (output, calls) = launch_all(&fixture, &|_, _| newer(), &found, &|url| {
        if url.ends_with("/drizzle-orm") {
            released("v2.0.0", Some("2025-06-03"))
        } else {
            released("2.0.0", None)
        }
    });
    for line in [
        "● MID a 1.0.0 2.0.0 • major release • release notes https://github.com/o/a/releases/tag/2.0.0\n",
        "● MID drizzle-orm 1.0.0 2.0.0 • major release • released 2025-06-03 https://github.com/drizzle-team/drizzle-orm/releases/tag/v2.0.0\n",
        "2 package versions checked on the npm registry | 2 official sources checked | ",
    ] {
        assert!(output.contains(line), "{line}: {output}");
    }
    assert!(!output.contains("npmjs.com/package/a"), "{output}");
    assert_eq!(calls.sources, ["a"]);
    assert_eq!(
        calls.releases,
        ["https://github.com/drizzle-team/drizzle-orm", &repo("a")]
    );
}

#[test]
fn no_source_calls_without_a_fresh_finding() {
    let fixture = fixture("quiet", &["stale"]);
    launch_notes(&fixture);
    advance(&fixture, 8 * 24 * 60 * 60);
    write(
        &fixture,
        &[
            ("private", Some("https://npm.corp.example/x.tgz".into())),
            ("unknown", None),
            ("gone", Some(tarball("gone"))),
            ("stale", Some(tarball("stale"))),
            ("same", Some(tarball("same"))),
        ],
        &[],
    );
    let (output, calls) = launch_crawl(
        &fixture,
        &|name, _| match name {
            "gone" => Err(FetchError::NotPublic),
            "stale" => Err(FetchError::Unavailable),
            _ => newer().map(|mut packument| {
                packument.latest = Some(Version::new(1, 0, 0));
                packument.versions.remove(&Version::new(2, 0, 0));
                packument
            }),
        },
        &|_| homepage(),
        &|_| released("v2.0.0", None),
        &|_| feed_site(),
        &|_| page(&[]),
    );
    assert!(output.contains("stale 1.0.0 2.0.0"), "{output}");
    assert_eq!(calls.packuments, ["gone", "same", "stale"]);
    assert_eq!((calls.sources, calls.releases), (vec![], vec![]));
    assert_eq!((calls.sites, calls.pages), (vec![], vec![]));
}

#[test]
fn one_repository_is_asked_once() {
    let fixture = fixture("shared-repo", &["a", "b"]);
    let (_, calls) = launch_all(&fixture, &|_, _| newer(), &|_| found("r"), &|_| {
        released("v2.0.0", None)
    });
    assert_eq!(calls.releases, [repo("r")]);
}

#[test]
fn cached_sources_and_releases_are_not_asked_again() {
    let fixture = fixture("notes-cache", &["a"]);
    let (first, _) = launch_notes(&fixture);
    touch(&fixture, &["a"]);
    assert_eq!(launch_notes(&fixture), (first, Calls::default()));
}

#[test]
fn spent_budget_leaves_the_rest_for_the_next_check() {
    let fixture = fixture("budget", &["a", "b"]);
    let (output, _) = launch_all(&fixture, &|_, _| newer(), &found, &|url| {
        if url.ends_with("/b") {
            Err(net::Error::Budget)
        } else {
            released("v2.0.0", None)
        }
    });
    assert!(
        output.contains("1 source left for the next check"),
        "{output}"
    );
    assert!(output.contains("Next check: 15m"), "{output}");
    advance(&fixture, COOLDOWN);
    let (output, calls) = launch_notes(&fixture);
    let expected = Calls {
        releases: vec![repo("b")],
        ..Calls::default()
    };
    assert_eq!(calls, expected);
    assert!(output.contains("Next check: 6h"), "{output}");
}

#[test]
fn github_limit_holds_for_every_project() {
    let first = fixture("limit-a", &["a"]);
    let (output, _) = launch_all(&first, &|_, _| newer(), &found, &|_| {
        Err(net::Error::RateLimited(7200))
    });
    assert!(output.contains("Next check: 120m"), "{output}");

    let mut second = fixture("limit-b", &["b", "c"]);
    for (key, value) in &mut second.env {
        if ["XDG_CACHE_HOME", "HOME", "LOCALAPPDATA"].contains(&key.to_str().unwrap()) {
            let shared = first.env.iter().find(|(other, _)| other == key).unwrap();
            value.clone_from(&shared.1);
        }
    }
    let launch = |fixture: &Fixture| {
        launch_all(
            fixture,
            &|_, _| newer(),
            &|name| match name {
                "c" => Ok(Sources {
                    repo: Some("https://gitlab.com/g/c".to_owned()),
                    ..Sources::default()
                }),
                name => found(name),
            },
            &|_| released("v2.0.0", None),
        )
    };
    advance(&second, 60);
    let (output, calls) = launch(&second);
    assert_eq!(calls.releases, ["https://gitlab.com/g/c"]);
    assert!(output.contains("Next check: 119m"), "{output}");
    advance(&second, 7140);
    assert_eq!(launch(&second).1.releases, [repo("b")]);
}

#[test]
fn failed_source_is_a_gap_and_keeps_the_usual_schedule() {
    let fixture = fixture("source-down", &["a"]);
    let down = |fixture: &Fixture| {
        launch_all(fixture, &|_, _| newer(), &found, &|_| {
            Err(net::Error::Unavailable)
        })
    };
    let (output, _) = down(&fixture);
    assert!(output.contains("1 source could not be read"), "{output}");
    assert!(output.contains("Next check: 6h"), "{output}");
    touch(&fixture, &["a"]);
    let (output, calls) = down(&fixture);
    assert_eq!(calls, Calls::default());
    assert!(output.contains("1 source could not be read"), "{output}");
}

#[test]
fn failed_refresh_keeps_the_old_release_link() {
    let fixture = fixture("source-stale", &["a"]);
    launch_notes(&fixture);
    advance(&fixture, TTL);
    let (output, calls) = launch_all(&fixture, &|_, _| newer(), &found, &|_| {
        Err(net::Error::Unavailable)
    });
    assert_eq!(calls.releases, [repo("a")]);
    assert!(output.contains("/o/a/releases/tag/v2.0.0"), "{output}");
    assert!(output.contains("1 source could not be read"), "{output}");
}

#[test]
fn package_without_a_repository_is_counted() {
    let fixture = fixture("no-repo", &["a"]);
    let (output, _) = launch(&fixture);
    assert!(
        output.contains("1 package without a known release source"),
        "{output}"
    );
    assert!(
        output.contains("Packages: https://www.npmjs.com/package/<name>"),
        "{output}"
    );
}

const SITE: &str = "https://a.test";
const FEED: &str = "https://a.test/feed.xml";

/// A package known only by its homepage.
fn homepage() -> Result<Sources, net::Error> {
    Ok(Sources {
        site: Some(SITE.to_owned()),
        ..Sources::default()
    })
}

fn feed_site() -> Result<Site, net::Error> {
    Ok(Site {
        feed: Some(FEED.to_owned()),
        pages: Vec::new(),
    })
}

/// (title, path, date)
fn page(items: &[(&str, &str, Option<&str>)]) -> Result<Page, net::Error> {
    let items = items
        .iter()
        .map(|(title, path, date)| Item {
            title: (*title).to_owned(),
            url: format!("{SITE}/{path}"),
            date: date.map(str::to_owned),
        })
        .collect();
    Ok(Page {
        items,
        ..Page::default()
    })
}

/// Installed 1.0.0, latest as given.
fn latest(text: &str, deprecated: bool) -> Result<Packument, FetchError> {
    let version = |text| Version::parse(text).unwrap();
    Ok(Packument {
        latest: Some(version(text)),
        versions: [(version("1.0.0"), deprecated), (version(text), deprecated)].into(),
        etag: None,
    })
}

/// A launch where every package has only a homepage with a feed.
fn launch_site(
    fixture: &Fixture,
    version: &str,
    site: SiteAnswer,
    feed: PageAnswer,
) -> (String, Calls) {
    launch_crawl(
        fixture,
        &|_, _| latest(version, false),
        &|_| homepage(),
        &|_| Ok(Releases::default()),
        site,
        feed,
    )
}

#[test]
fn unknown_package_goes_from_homepage_to_an_end_of_life_line() {
    let fixture = fixture("crawl-eol", &["a"]);
    let (output, calls) = launch_site(&fixture, "2.0.0", &|_| feed_site(), &|_| {
        page(&[("a 1.x end of life", "eol", None)])
    });
    let line = "● MID a 1.0.0 2.0.0 • major release • end of life notice: https://a.test/eol\n";
    assert!(output.contains(line), "{output}");
    assert!(output.contains("1 official source checked"), "{output}");
    assert_eq!(
        (calls.sites, calls.pages),
        (vec![SITE.into()], vec![FEED.into()])
    );
}

#[test]
fn announcement_fills_the_link_before_which_the_notice_stands() {
    let fixture = fixture("crawl-notes", &["a"]);
    let (output, _) = launch_site(&fixture, "2.0.0", &|_| feed_site(), &|_| {
        page(&[
            ("a 2.0 beta", "beta", None),
            ("a 2.0 is out", "two", Some("2025-06-03")),
            ("End of life for a v1", "eol", None),
        ])
    });
    let line = "● MID a 1.0.0 2.0.0 • major release • end of life notice: https://a.test/eol • released 2025-06-03 https://a.test/two\n";
    assert!(output.contains(line), "{output}");
}

#[test]
fn low_finding_with_a_notice_is_raised_and_sorted_first() {
    let fixture = fixture("crawl-raise", &["a", "b"]);
    let (output, calls) = launch_site(&fixture, "1.0.1", &|_| feed_site(), &|_| {
        page(&[("b 1 is no longer maintained", "eol", None)])
    });
    let raised = output.find("\n● MID b 1.0.0").expect("raised");
    assert!(
        raised < output.find("\n● LOW a 1.0.0").expect("low"),
        "{output}"
    );
    // two packages, one site
    assert_eq!(
        (calls.sites, calls.pages),
        (vec![SITE.into()], vec![FEED.into()])
    );
}

#[test]
fn minor_update_with_a_release_link_is_not_crawled() {
    let fixture = fixture("crawl-skip", &["a"]);
    let (output, calls) = launch_crawl(
        &fixture,
        &|_, _| latest("1.1.0", false),
        &|_| {
            Ok(Sources {
                site: Some(SITE.to_owned()),
                ..found("a")?
            })
        },
        &|_| released("v1.1.0", None),
        &|_| feed_site(),
        &|_| page(&[]),
    );
    assert!(output.contains("/o/a/releases/tag/v1.1.0"), "{output}");
    assert_eq!((calls.sites, calls.pages), (vec![], vec![]));
}

#[test]
fn deprecated_without_an_update_is_crawled_but_has_no_release_lookup() {
    let fixture = fixture("crawl-deprecated", &["a"]);
    let (output, calls) = launch_crawl(
        &fixture,
        &|_, _| latest("1.0.0", true),
        &|_| {
            Ok(Sources {
                site: Some(SITE.to_owned()),
                ..found("a")?
            })
        },
        &|_| released("v1.0.0", None),
        &|_| feed_site(),
        &|_| page(&[("a 1 EOL", "eol", None)]),
    );
    assert!(
        output.contains("• deprecated • end of life notice: https://a.test/eol"),
        "{output}"
    );
    assert!(calls.releases.is_empty());
    assert_eq!(calls.pages, [FEED]);
}

#[test]
fn website_limit_is_a_gap_and_keeps_the_usual_schedule() {
    for (name, site_limited) in [("crawl-429-site", true), ("crawl-429-page", false)] {
        let fixture = fixture(name, &["a"]);
        let limited = || net::Error::RateLimited(7200);
        let (output, _) = launch_site(
            &fixture,
            "2.0.0",
            &|_| {
                if site_limited {
                    Err(limited())
                } else {
                    feed_site()
                }
            },
            &|_| Err(limited()),
        );
        assert!(output.contains("1 source could not be read"), "{output}");
        assert!(output.contains("Next check: 6h"), "{output}");
    }
}

#[test]
fn spent_budget_on_a_website_comes_back_soon() {
    let fixture = fixture("crawl-budget", &["a"]);
    let (output, _) = launch_site(&fixture, "2.0.0", &|_| feed_site(), &|_| {
        Err(net::Error::Budget)
    });
    assert!(
        output.contains("1 source left for the next check"),
        "{output}"
    );
    assert!(output.contains("Next check: 15m"), "{output}");
}

/// A launch with the given advisory answers: the output and what was asked about advisories.
fn launch_osv(fixture: &Fixture, osv: &Osv, packument: PackumentAnswer) -> (String, Asked) {
    let (output, _, asked) = launch_fake(
        fixture,
        osv,
        packument,
        &|_| Ok(Sources::default()),
        &|_| Ok(Releases::default()),
        &|_| Ok(Site::default()),
        &|_| Ok(Page::default()),
    );
    (output, asked)
}

/// GHSA-1 is reported for the listed "name@version".
fn reporting(
    listed: &'static [&'static str],
) -> impl Fn(&[String]) -> Result<Vec<Found>, net::Error> + Sync {
    move |sent: &[String]| {
        Ok(sent
            .iter()
            .map(|key| match listed.contains(&key.as_str()) {
                true => found_hits(&["GHSA-1"]),
                false => found_hits(&[]),
            })
            .collect())
    }
}

/// Every version of `a` and `deep` below 2.0.0 is affected.
fn detail(id: &str) -> Result<Advisory, net::Error> {
    let affected = Affected {
        any: vec![Range {
            all: vec![(Op::Lt, Version::new(2, 0, 0))],
            doubt: Vec::new(),
        }],
        unclear: false,
    };
    Ok(Advisory {
        id: id.to_owned(),
        aliases: Vec::new(),
        withdrawn: false,
        severity: Some(Severity::High),
        cvss: Vec::new(),
        packages: ["a", "deep"]
            .map(|name| (name.to_owned(), affected.clone()))
            .into(),
    })
}

fn down(_: &[String]) -> Result<Vec<Found>, net::Error> {
    Err(net::Error::Unavailable)
}

fn has(output: &str, text: &str) {
    assert!(output.contains(text), "{text:?}: {output}");
}

const ADVISORY: &str = "▲ GHSA-1 high";

fn scan_newer(fixture: &Fixture, osv: &Osv) -> (String, Asked) {
    launch_osv(fixture, osv, &|_, _| newer())
}

#[test]
fn transitive_advisory_is_reported_with_its_place() {
    let fixture = fixture("osv-transitive", &[]);
    write(&fixture, &[("a", Some(tarball("a")))], &["deep"]);
    let osv = Osv {
        affecting: &reporting(&["deep@1.0.0"]),
        advisory: &detail,
        ..CLEAN
    };
    let (output, asked) = scan_newer(&fixture, &osv);
    has(
        &output,
        &format!(
            "\n● HIGH deep 1.0.0 - {ADVISORY} ✔ fix: 2.0.0 (breaking) • installed at: node_modules/deep\n"
        ),
    );
    has(&output, "2 package versions checked for known advisories");
    assert_eq!(asked.sent, ["a@1.0.0", "deep@1.0.0", "deep@2.0.0"]);
    assert_eq!(asked.advisories, ["GHSA-1"]);
}

#[test]
fn private_and_unproven_scoped_names_never_reach_osv() {
    let fixture = fixture("osv-private", &[]);
    let mut entries = vec![
        ("secret-corp", Some("https://npm.corp.example/x.tgz".into())),
        ("secret-local", None),
    ];
    for name in ["@s/closed", "@s/down", "@s/open", "plain"] {
        entries.push((name, Some(tarball(name))));
    }
    write(&fixture, &entries, &[]);
    let osv = Osv {
        public: &|name| match name {
            "@s/closed" => Ok(false),
            "@s/down" => Err(net::Error::Status(403)),
            _ => Ok(true),
        },
        ..CLEAN
    };
    let (output, asked) = scan_newer(&fixture, &osv);
    assert_eq!(asked.public, ["@s/closed", "@s/down", "@s/open"]);
    assert_eq!(asked.sent, ["@s/open@1.0.0", "plain@1.0.0"]);
    has(
        &output,
        "3 packages not checked for advisories (private, unknown origin or no version)",
    );
    has(&output, "1 package could not be checked for advisories");
    has(&output, "Next check: 15m");
}

#[test]
fn scoped_proof_is_asked_once() {
    for (name, public) in [("osv-proof-yes", true), ("osv-proof-no", false)] {
        let fixture = fixture(name, &[]);
        write(&fixture, &[], &["@s/deep"]);
        let answer = move |_: &str| Ok(public);
        let osv = Osv {
            public: &answer,
            ..CLEAN
        };
        assert_eq!(scan_newer(&fixture, &osv).1.public, ["@s/deep"]);
        write(&fixture, &[], &["@s/deep", "touched"]);
        let (_, asked) = scan_newer(&fixture, &osv);
        assert!(asked.public.is_empty());
        assert_eq!(asked.sent.contains(&"@s/deep@1.0.0".to_owned()), public);
    }
}

#[test]
fn proofs_are_capped_and_resume() {
    let names: Vec<_> = (0..60).map(|i| format!("@s/n{i:02}")).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let fixture = fixture("osv-cap", &[]);
    write(&fixture, &[], &names);
    let (output, asked) = scan_newer(&fixture, &CLEAN);
    assert_eq!((asked.public.len(), asked.sent.len()), (50, 50));
    has(&output, "10 packages left for the next advisory check");
    has(&output, "Next check: 15m");
    advance(&fixture, COOLDOWN);
    let (output, asked) = scan_newer(&fixture, &CLEAN);
    assert_eq!((asked.public.len(), asked.sent.len()), (10, 60));
    has(&output, "60 package versions checked for known advisories");
    has(&output, "Next check: 6h");
}

#[test]
fn osv_failure_is_a_gap_and_retries() {
    let fixture = fixture("osv-down", &["a"]);
    let github = |_: &[String]| Err(net::Error::Unavailable);
    let osv = Osv {
        affecting: &down,
        github: &github,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, "1 package could not be checked for advisories");
    has(
        &output,
        "1 package not cross-checked with GitHub advisories",
    );
    has(&output, "0 package versions checked for known advisories");
    has(&output, "Next check: 15m");
    advance(&fixture, COOLDOWN);
    let (output, _) = scan_newer(&fixture, &CLEAN);
    assert!(
        !output.contains("advisories of") && !output.contains("could not"),
        "{output}"
    );
}

#[test]
fn osv_failure_keeps_known_hits() {
    let fixture = fixture("osv-keep", &["a"]);
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        advisory: &detail,
        ..CLEAN
    };
    scan_newer(&fixture, &osv);
    advance(&fixture, TTL);
    let osv = Osv {
        affecting: &down,
        ..CLEAN
    };
    let (output, asked) = scan_newer(&fixture, &osv);
    has(&output, ADVISORY);
    has(&output, "fix: 2.0.0 (breaking, may have other advisories)");
    has(&output, "advisories of 1 package from an earlier check");
    assert!(asked.advisories.is_empty());
}

#[test]
fn cleared_hit_does_not_come_back() {
    let fixture = fixture("osv-cleared", &["a"]);
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        advisory: &detail,
        ..CLEAN
    };
    has(&scan_newer(&fixture, &osv).0, ADVISORY);
    advance(&fixture, TTL);
    assert!(!scan_newer(&fixture, &CLEAN).0.contains("GHSA-1"));
    advance(&fixture, TTL);
    let osv = Osv {
        affecting: &down,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    assert!(
        !output.contains("GHSA-1") && !output.contains("earlier"),
        "{output}"
    );
}

#[test]
fn missing_details_still_reported() {
    let fixture = fixture("osv-details", &["a"]);
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, "· GHSA-1 severity unknown");
    has(&output, "patch unknown");
    has(&output, "1 advisory without details");
    has(&output, "Next check: 15m");
}

#[test]
fn patched_version_is_rechecked() {
    let fixture = fixture("osv-recheck", &["a"]);
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0", "a@2.0.0"]),
        advisory: &detail,
        ..CLEAN
    };
    let (output, asked) = scan_newer(&fixture, &osv);
    has(&output, "fix: 2.0.0 (breaking, has other advisories)");
    assert_eq!(asked.sent, ["a@1.0.0", "a@2.0.0"]);
}

#[test]
fn up_to_date_direct_package_with_advisory_is_reported() {
    let fixture = fixture("osv-current", &["a"]);
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        advisory: &detail,
        ..CLEAN
    };
    let (output, _) = launch_osv(&fixture, &osv, &|_, _| latest("1.0.0", false));
    has(&output, "│ 1 actionable finding ");
    has(&output, "\n● HIGH a 1.0.0 - ");
    has(&output, "no patched version");
}

#[test]
fn security_runs_before_packuments() {
    let fixture = fixture("osv-first", &["a"]);
    let asked_osv = AtomicBool::new(false);
    let affecting = |sent: &[String]| {
        asked_osv.store(true, Ordering::SeqCst);
        (CLEAN.affecting)(sent)
    };
    let osv = Osv {
        affecting: &affecting,
        ..CLEAN
    };
    let first = AtomicBool::new(false);
    launch_osv(&fixture, &osv, &|_, _| {
        first.store(asked_osv.load(Ordering::SeqCst), Ordering::SeqCst);
        newer()
    });
    assert!(first.load(Ordering::SeqCst));
}

/// A GitHub or OSV record saying `name` is affected below `below`.
fn rated(id: &str, severity: Severity, name: &str, below: u64, aliases: &[&str]) -> Advisory {
    let affected = Affected {
        any: vec![Range {
            all: vec![(Op::Lt, Version::new(below, 0, 0))],
            doubt: Vec::new(),
        }],
        unclear: false,
    };
    Advisory {
        id: id.to_owned(),
        aliases: aliases.iter().map(|alias| (*alias).to_owned()).collect(),
        withdrawn: false,
        packages: [(name.to_owned(), affected)].into(),
        severity: Some(severity),
        cvss: Vec::new(),
    }
}

fn listing(
    records: Vec<Advisory>,
) -> impl Fn(&[String]) -> Result<github::Answer, net::Error> + Sync {
    move |_: &[String]| Ok((records.clone(), true, None))
}

#[test]
fn osv_down_github_still_reports() {
    let fixture = fixture("gh-alone", &["a"]);
    let github = listing(vec![rated("GHSA-1", Severity::High, "a", 2, &[])]);
    let osv = Osv {
        affecting: &down,
        github: &github,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, ADVISORY);
    has(&output, "1 package version checked for known advisories");
    has(&output, "1 package could not be checked for advisories");
    has(&output, "Next check: 15m");

    // both down: what GitHub said last is kept
    advance(&fixture, TTL);
    let none = |_: &[String]| Err(net::Error::Unavailable);
    let osv = Osv {
        affecting: &down,
        github: &none,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, ADVISORY);
    has(&output, "advisories of 1 package from an earlier check");

    // GitHub clears it, and it stays cleared
    advance(&fixture, TTL);
    assert!(!scan_newer(&fixture, &CLEAN).0.contains("GHSA-1"));
    advance(&fixture, TTL);
    let osv = Osv {
        github: &none,
        ..CLEAN
    };
    assert!(!scan_newer(&fixture, &osv).0.contains("GHSA-1"));
}

#[test]
fn github_only_advisory_is_added() {
    let added = fixture("gh-added", &["a"]);
    let github = listing(vec![
        rated("GHSA-2", Severity::Critical, "a", 2, &[]),
        rated("GHSA-3", Severity::Critical, "other", 2, &[]),
        rated("GHSA-4", Severity::Critical, "a", 1, &[]),
    ]);
    let osv = Osv {
        github: &github,
        ..CLEAN
    };
    let (output, _) = scan_newer(&added, &osv);
    has(&output, "\n● HIGH a 1.0.0");
    has(&output, "▲ GHSA-2 ");
    has(&output, "fix: 2.0.0");
    assert!(
        !output.contains("GHSA-3") && !output.contains("GHSA-4"),
        "{output}"
    );

    // the newer version is reported too; a name in another case is not a "no"
    let fixture = fixture("gh-no-fix", &["a"]);
    let github = listing(vec![
        rated("GHSA-2", Severity::Low, "a", 3, &[]),
        rated("GHSA-5", Severity::Low, "A", 3, &[]),
    ]);
    let osv = Osv {
        github: &github,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, "· GHSA-5 low unconfirmed");
    assert!(!output.contains("fix: 2.0.0"), "{output}");
}

#[test]
fn withdrawn_on_github_only_drops_that_record() {
    let fixture = fixture("gh-withdrawn", &["a"]);
    let gone = |id| Advisory {
        withdrawn: true,
        ..rated(id, Severity::Critical, "a", 2, &[])
    };
    let github = listing(vec![gone("GHSA-1"), gone("GHSA-2")]);
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        advisory: &detail,
        github: &github,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, ADVISORY);
    assert!(!output.contains("GHSA-2"), "{output}");
}

#[test]
fn same_advisory_from_both_sources_is_one() {
    let fixture = fixture("gh-same", &["a"]);
    let osv_record = |id: &str| {
        Ok(Advisory {
            severity: Some(Severity::Low),
            ..detail(id)?
        })
    };
    let mut record = rated("GHSA-1", Severity::Critical, "a", 2, &["GHSA-1", "CVE-1"]);
    record.cvss = serde_json::from_str(r#"[{"vector": "CVSS:3.1/AV:N", "tenths": 98}]"#).unwrap();
    let github = listing(vec![record]);
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        advisory: &osv_record,
        github: &github,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    assert_eq!(output.matches(" GHSA-").count(), 1, "{output}");
    has(&output, "▲ GHSA-1 critical 9.8 ✔ ");
    has(&output, "\n● HIGH a 1.0.0");
}

fn catalog(cves: &[&str]) -> Result<Kev, net::Error> {
    Ok(Kev {
        cves: cves.iter().map(|cve| (*cve).to_owned()).collect(),
        modified: None,
    })
}

const EXPLOITED: &str = "exploited (KEV)";

#[test]
fn kev_marks_only_applicable_cves() {
    let fixture = fixture("kev-marks", &["a"]);
    let github = listing(vec![
        rated("GHSA-1", Severity::Low, "a", 2, &["CVE-1"]),
        rated("GHSA-3", Severity::Low, "a", 2, &["CVE-3"]),
    ]);
    // OSV reports a record whose range says otherwise: not confirmed
    let unsure = |id: &str| Ok(rated(id, Severity::Low, "a", 1, &["CVE-2"]));
    let kev = || catalog(&["CVE-1", "CVE-2"]);
    let affecting = |sent: &[String]| {
        Ok(sent
            .iter()
            .map(|key| match key.as_str() {
                "a@1.0.0" => found_hits(&["GHSA-2"]),
                _ => found_hits(&[]),
            })
            .collect())
    };
    let osv = Osv {
        affecting: &affecting,
        advisory: &unsure,
        github: &github,
        kev: &kev,
        ..CLEAN
    };
    let (output, asked) = scan_newer(&fixture, &osv);
    assert_eq!(asked.kev, 1);
    assert_eq!(output.matches(EXPLOITED).count(), 1, "{output}");
    has(&output, &format!("· GHSA-1 low {EXPLOITED}"));
    has(&output, "\n● HIGH a 1.0.0");
}

#[test]
fn kev_not_asked_without_a_cve() {
    let fixture = fixture("kev-unasked", &["a"]);
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        advisory: &detail,
        ..CLEAN
    };
    let (output, asked) = scan_newer(&fixture, &osv);
    assert_eq!(asked.kev, 0);
    assert!(!output.contains("(KEV)"), "{output}");
}

#[test]
fn kev_failure_is_a_gap() {
    let github = listing(vec![rated("GHSA-1", Severity::Low, "a", 2, &["CVE-1"])]);
    let with_cve = Osv {
        github: &github,
        ..CLEAN
    };
    let missing = fixture("kev-down", &["a"]);
    let (output, _) = scan_newer(&missing, &with_cve);
    has(&output, "known exploited list not available");
    has(&output, "Next check: 6h");

    let budget = || Err(net::Error::Budget);
    let spent = fixture("kev-budget", &["a"]);
    let (output, _) = scan_newer(
        &spent,
        &Osv {
            kev: &budget,
            ..with_cve
        },
    );
    has(&output, "Next check: 15m");

    let kev = || catalog(&["CVE-1"]);
    let kept = fixture("kev-old", &["a"]);
    scan_newer(
        &kept,
        &Osv {
            kev: &kev,
            ..with_cve
        },
    );
    advance(&kept, TTL);
    let (output, _) = scan_newer(&kept, &with_cve);
    has(&output, "known exploited list from an earlier check");
    has(&output, EXPLOITED);
}

#[test]
fn github_limit_is_shared_with_releases() {
    let shared = fixture("gh-limit", &["a"]);
    let limited = |_: &[String]| Err(net::Error::RateLimited(7200));
    let osv = Osv {
        github: &limited,
        ..CLEAN
    };
    let launch = |osv: &Osv| {
        launch_fake(
            &shared,
            osv,
            &|_, _| newer(),
            &found,
            &|_| released("v2.0.0", None),
            &|_| Ok(Site::default()),
            &|_| Ok(Page::default()),
        )
    };
    let (output, calls, _) = launch(&osv);
    assert!(calls.releases.is_empty(), "{:?}", calls.releases);
    has(
        &output,
        "1 package not cross-checked with GitHub advisories",
    );
    has(&output, "Next check: 120m");

    // still paused for the next scan
    write(
        &shared,
        &[("a", Some(tarball("a"))), ("b", Some(tarball("b")))],
        &[],
    );
    let (output, calls, asked) = launch(&CLEAN);
    assert!(asked.github.is_empty() && calls.releases.is_empty());
    has(
        &output,
        "2 packages not cross-checked with GitHub advisories",
    );
}

#[test]
fn private_names_never_reach_github() {
    let fixture = fixture("gh-private", &[]);
    let mut entries = vec![
        ("secret-corp", Some("https://npm.corp.example/x.tgz".into())),
        ("secret-local", None),
    ];
    for name in ["@s/closed", "@s/down", "@s/open", "plain"] {
        entries.push((name, Some(tarball(name))));
    }
    write(&fixture, &entries, &[]);
    let osv = Osv {
        public: &|name| match name {
            "@s/closed" => Ok(false),
            "@s/down" => Err(net::Error::Status(403)),
            _ => Ok(true),
        },
        ..CLEAN
    };
    let (_, asked) = scan_newer(&fixture, &osv);
    assert_eq!(asked.github, ["@s/open@1.0.0", "plain@1.0.0"]);
}

#[test]
fn github_chunks_converge_across_scans() {
    let prefix = "x".repeat(200);
    let names: Vec<_> = (0..400).map(|i| format!("{prefix}-{i:03}")).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let fixture = fixture("gh-converge", &[]);
    write(&fixture, &[], &names);
    let (output, first) = scan_newer(&fixture, &CLEAN);
    assert!(first.github.len() < 400);
    has(&output, "Next check: 15m");
    advance(&fixture, COOLDOWN);
    let (output, second) = scan_newer(&fixture, &CLEAN);
    assert_eq!(first.github.len() + second.github.len(), 400);
    assert!(second.github.iter().all(|key| !first.github.contains(key)));
    has(&output, "Next check: 6h");
}

#[test]
fn exploited_advisory_is_printed_first() {
    let fixture = fixture("kev-first", &["a"]);
    let github = listing(
        (1..=6)
            .map(|n| {
                let severity = if n == 6 {
                    Severity::Low
                } else {
                    Severity::High
                };
                let cve = format!("CVE-{n}");
                rated(&format!("GHSA-{n}"), severity, "a", 2, &[&cve])
            })
            .collect(),
    );
    let kev = || catalog(&["CVE-6"]);
    let osv = Osv {
        github: &github,
        kev: &kev,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    let first = output
        .split(['▲', '■', '·'])
        .map(str::trim)
        .find(|part| part.starts_with("GHSA-"));
    assert!(
        first.is_some_and(|part| part.starts_with("GHSA-6 ")),
        "{output}"
    );
    for n in 1..=6 {
        has(&output, &format!(" GHSA-{n} "));
    }
}

/// The fix line when 2.0.0 and 3.0.0 answer with these ids, whole or not.
fn fix_among(name: &str, two: (&[&str], bool), three: (&[&str], bool)) -> String {
    let fixture = fixture(name, &["a"]);
    let affecting = |sent: &[String]| {
        Ok(sent
            .iter()
            .map(|key| {
                let (ids, whole) = match key.as_str() {
                    "a@2.0.0" => two,
                    "a@3.0.0" => three,
                    _ => (&["GHSA-1"][..], true),
                };
                Found {
                    whole,
                    ..found_hits(ids)
                }
            })
            .collect())
    };
    let osv = Osv {
        affecting: &affecting,
        advisory: &detail,
        ..CLEAN
    };
    let version = |text| Version::parse(text).unwrap();
    let packument = |_: &str, _: Option<&Packument>| {
        Ok(Packument {
            latest: Some(version("3.0.0")),
            versions: ["1.0.0", "2.0.0", "3.0.0"]
                .map(|v| (version(v), false))
                .into(),
            etag: None,
        })
    };
    let (output, _) = launch_osv(&fixture, &osv, &packument);
    let fix = output
        .split(['•', '✔', '✖', '·', '\n'])
        .map(str::trim)
        .find(|part| part.starts_with("fix: ") || part.starts_with("patch"));
    fix.unwrap_or_default().to_owned()
}

#[test]
fn fix_without_a_clean_candidate() {
    assert_eq!(
        fix_among("fix-unanswered", (&["GHSA-2"], true), (&[], false)),
        "fix: 3.0.0 (breaking, may have other advisories)"
    );
    assert_eq!(
        fix_among("fix-other", (&["MAL-1"], true), (&["GHSA-2"], true)),
        "fix: 3.0.0 (breaking, has other advisories)"
    );
    assert_eq!(
        fix_among("fix-malware", (&["MAL-1"], true), (&["MAL-2"], false)),
        "patch unknown"
    );
}

#[test]
fn partial_hits_are_kept() {
    let fixture = fixture("osv-partial", &["a"]);
    let partial = |sent: &[String]| {
        let found = |_: &String| Found {
            whole: false,
            ..found_hits(&["GHSA-1"])
        };
        Ok(sent.iter().map(found).collect())
    };
    let osv = Osv {
        affecting: &partial,
        advisory: &detail,
        ..CLEAN
    };
    has(&scan_newer(&fixture, &osv).0, ADVISORY);
    advance(&fixture, TTL);
    let osv = Osv {
        affecting: &down,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, ADVISORY);
}

#[test]
fn partial_github_findings_are_kept() {
    let fixture = fixture("gh-partial", &["a"]);
    let record = rated("GHSA-1", Severity::High, "a", 2, &[]);
    let partial = |_: &[String]| Ok((vec![record.clone()], false, None));
    let osv = Osv {
        github: &partial,
        ..CLEAN
    };
    has(&scan_newer(&fixture, &osv).0, ADVISORY);
    advance(&fixture, TTL);
    let osv = Osv {
        github: &|_| Err(net::Error::Unavailable),
        ..CLEAN
    };
    has(&scan_newer(&fixture, &osv).0, ADVISORY);
}

#[test]
fn github_limit_on_a_later_page_pauses_and_is_not_stored() {
    let fixture = fixture("gh-page-limit", &["a"]);
    let limited = |_: &[String]| Ok((Vec::new(), false, Some(net::Error::RateLimited(7200))));
    let osv = Osv {
        github: &limited,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(
        &output,
        "1 package not cross-checked with GitHub advisories",
    );
    has(&output, "Next check: 120m");
    advance(&fixture, 7200);
    let (_, asked) = scan_newer(&fixture, &CLEAN);
    assert_eq!(asked.github, ["a@1.0.0"]);
}

fn replace_lock(fixture: &Fixture, file: &str, contents: &str) {
    fs::remove_file(fixture.project.join("package-lock.json")).unwrap();
    fs::write(fixture.project.join(file), contents).unwrap();
}

fn yarn_v1(version: &str) -> String {
    format!(
        "# yarn lockfile v1\n\na@^1.0.0:\n  version \"{version}\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-{version}.tgz\"\n"
    )
}

#[test]
fn yarn1_project_is_checked() {
    let fixture = fixture("yarn1", &["a"]);
    replace_lock(&fixture, "yarn.lock", &yarn_v1("1.0.0"));
    let (output, fetched) = launch(&fixture);
    assert!(output.contains("a 1.0.0 2.0.0"), "{output}");
    assert_eq!(fetched, ["a"]);
}

#[test]
fn changing_yarn_lock_rescans() {
    let fixture = fixture("yarn-change", &["a"]);
    replace_lock(&fixture, "yarn.lock", &yarn_v1("1.0.0"));
    launch(&fixture);
    assert_eq!(launch(&fixture), (String::new(), vec![]));
    let changed = yarn_v1("1.0.0") + "\n";
    fs::write(fixture.project.join("yarn.lock"), changed).unwrap();
    assert!(!launch(&fixture).0.is_empty());
}

#[test]
fn pnpm_project_sends_nothing() {
    let fixture = fixture("pnpm", &["a"]);
    replace_lock(
        &fixture,
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n",
    );
    let (output, calls, asked) = launch_fake(
        &fixture,
        &CLEAN,
        &|_, _| newer(),
        &|_| Ok(Sources::default()),
        &|_| Ok(Releases::default()),
        &|_| Ok(Site::default()),
        &|_| Ok(Page::default()),
    );
    assert!(output.starts_with("[stack-check] "), "{output}");
    assert_eq!(calls, Calls::default());
    assert_eq!(
        (asked.public, asked.sent, asked.github),
        (vec![], vec![], vec![])
    );
}

fn without_releases(fixture: &Fixture) -> (String, Calls) {
    launch_all(fixture, &|_, _| newer(), &|name| found(name), &|_| {
        released("v2.0.0", None)
    })
}

#[test]
fn cache_hours_sets_freshness_and_next_check() {
    let mut fixture = fixture("config-ttl", &["a"]);
    fixture.config.ttl = 60 * 60;
    let (output, _) = launch(&fixture);
    has(&output, "Next check: 1h");
    advance(&fixture, 60 * 60 - 1);
    assert_eq!(launch(&fixture), (String::new(), vec![]));
    advance(&fixture, 1);
    assert_eq!(launch(&fixture).1, ["a"]);
}

#[test]
fn disabled_is_silent_and_asks_nothing() {
    let mut fixture = fixture("config-off", &["a"]);
    fixture.config.enabled = false;
    assert_eq!(launch(&fixture), (String::new(), vec![]));
}

#[test]
fn minimum_urgency_hides_lower_findings() {
    let mut fixture = fixture("config-minimum", &["a"]);
    fixture.config.minimum = Urgency::High;
    let (output, _) = launch(&fixture);
    has(&output, "No known actionable findings");
    has(&output, "\n1 hidden by settings\n");
    assert!(!output.contains("a 1.0.0"), "{output}");
}

#[test]
fn ignored_package_is_hidden_and_counted() {
    let mut fixture = fixture("config-ignore", &["a", "b"]);
    fixture.config.ignore = ["a".to_owned()].into();
    let (output, _) = launch(&fixture);
    has(&output, "│ 1 actionable finding ");
    has(&output, "b 1.0.0 2.0.0");
    has(&output, "\n1 hidden by settings\n");
    assert!(!output.contains("a 1.0.0"), "{output}");
}

#[test]
fn ignore_never_hides_an_advisory() {
    let mut fixture = fixture("config-ignore-advisory", &["a"]);
    fixture.config.ignore = ["a".to_owned()].into();
    fixture.config.minimum = Urgency::High;
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        advisory: &detail,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, "a 1.0.0 2.0.0");
    has(&output, ADVISORY);
    assert!(!output.contains("hidden by settings"), "{output}");
}

#[test]
fn direct_off_skips_release_lookups_but_not_advisories() {
    let mut fixture = fixture("config-direct", &["a"]);
    fixture.config.direct = false;
    let (output, calls) = without_releases(&fixture);
    assert_eq!(calls, Calls::default());
    has(&output, "1 package version checked for known advisories");
}

#[test]
fn dev_off_skips_release_lookups_of_dev_dependencies() {
    let mut fixture = fixture("config-dev", &["a", "b"]);
    fixture.config.dev = false;
    let manifest = r#"{"dependencies":{"a":"^1.0.0"},"devDependencies":{"b":"^1.0.0"}}"#;
    fs::write(fixture.project.join("package.json"), manifest).unwrap();
    let (output, calls) = without_releases(&fixture);
    assert_eq!(calls.packuments, ["a"]);
    has(&output, "2 package versions checked for known advisories");
}

#[test]
fn transitive_off_asks_about_direct_only() {
    let mut fixture = fixture("config-transitive", &[]);
    fixture.config.transitive = false;
    write(&fixture, &[("a", Some(tarball("a")))], &["deep"]);
    let (_, asked) = scan_newer(&fixture, &CLEAN);
    assert_eq!(asked.sent, ["a@1.0.0"]);
}

#[test]
fn prereleases_are_offered_only_when_asked() {
    let pre = |_: &str, _: Option<&Packument>| {
        let version = |text| Version::parse(text).unwrap();
        Ok(Packument {
            latest: Some(version("1.0.0")),
            versions: [(version("1.0.0"), false), (version("2.0.0-rc.1"), false)].into(),
            etag: None,
        })
    };
    let mut fixture = fixture("config-pre", &["a"]);
    let (output, _) = launch_with(&fixture, pre);
    has(&output, "No known actionable findings");
    fixture.config.prereleases = true;
    advance(&fixture, TTL);
    has(&launch_with(&fixture, pre).0, "a 1.0.0 2.0.0-rc.1");
}

#[test]
fn crawl_off_reads_no_website() {
    let mut fixture = fixture("config-crawl", &["a"]);
    fixture.config.crawl = false;
    let (_, calls) = launch_site(&fixture, "2.0.0", &|_| feed_site(), &|_| page(&[]));
    assert_eq!((calls.sites, calls.pages), (vec![], vec![]));
}

const PNPM_LOCK: &str = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n";

#[test]
fn npm_registry_unlocks_pnpm() {
    let mut fixture = fixture("config-registry", &["a"]);
    replace_lock(&fixture, "pnpm-lock.yaml", PNPM_LOCK);
    fixture.config.npm_registry = true;
    // a pnpm project has no npm config to read
    fixture.env.retain(|(key, _)| key != "npm_execpath");
    let (output, fetched) = launch(&fixture);
    assert_eq!(fetched, ["a"]);
    has(&output, "a 1.0.0 2.0.0");
}

#[test]
fn npm_registry_is_refused_when_a_config_names_another_registry() {
    let mut fixture = fixture("config-registry-other", &["a"]);
    replace_lock(&fixture, "pnpm-lock.yaml", PNPM_LOCK);
    fixture.config.npm_registry = true;
    let rc = "registry=https://npm.corp.example/\n";
    fs::write(fixture.project.join("pnpm-workspace.yaml"), rc).unwrap();
    let (_, fetched) = launch(&fixture);
    assert!(fetched.is_empty());
}

#[test]
fn workers_bound_the_parallel_fetches() {
    let mut fixture = fixture("config-workers", &["a", "b", "c", "d"]);
    fixture.config.workers = 1;
    let (running, most) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let (_, fetched) = launch_with(&fixture, |_, _| {
        most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(20));
        running.fetch_sub(1, Ordering::SeqCst);
        newer()
    });
    assert_eq!(fetched.len(), 4);
    assert_eq!(most.load(Ordering::SeqCst), 1);
}

#[test]
fn show_sources_off_hides_release_links_only() {
    let mut fixture = fixture("config-sources", &["a"]);
    fixture.config.show_sources = false;
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        advisory: &detail,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, ADVISORY);
    assert!(!output.contains("npmjs.com"), "{output}");
}

#[test]
fn invalid_settings_are_one_gap_line() {
    let mut fixture = fixture("config-invalid", &["a"]);
    fixture.config.invalid = 2;
    has(&launch(&fixture).0, "; 2 invalid settings ignored.");
}

/// One launch in `mode` with a newer version, a known repository and no advisories.
fn manual(fixture: &Fixture, mode: Mode, osv: &Osv) -> (Result<String, String>, Calls, Asked) {
    launch_mode(
        fixture,
        mode,
        osv,
        &|_, _| newer(),
        &|name| found(name),
        &|_| released("v2.0.0", None),
        &|_| Ok(Site::default()),
        &|_| Ok(Page::default()),
    )
}

fn status(fixture: &Fixture) -> String {
    flat(scan::status(&fixture.project, &fixture.env, fixture.clock.get()).unwrap())
}

fn listed(fixture: &Fixture) -> String {
    scan::sources(&fixture.project, &fixture.env, &fixture.config).unwrap()
}

const CHECK: Mode = Mode::Check { force: false };
const FORCE: Mode = Mode::Check { force: true };
const NONE: &str = "No check has run yet.\n";

#[test]
fn check_repeats_the_saved_report_while_fresh() {
    let fixture = fixture("check-fresh", &["a"]);
    let (first, _, _) = manual(&fixture, CHECK, &CLEAN);
    has(first.as_ref().unwrap(), "a 1.0.0 2.0.0");
    let (again, calls, asked) = manual(&fixture, CHECK, &CLEAN);
    assert_eq!((again, calls), (first, Calls::default()));
    assert!(asked.sent.is_empty());
}

#[test]
fn silent_off_repeats_the_saved_report() {
    let mut fixture = fixture("silent-off", &["a"]);
    fixture.config.silent = false;
    let (first, _) = launch(&fixture);
    assert_eq!(launch(&fixture), (first, vec![]));
}

#[test]
fn check_says_when_another_one_is_running() {
    let fixture = fixture("check-busy", &["a"]);
    let root = cache::root(&fixture.env).unwrap();
    let cache = Cache::new(root, &fixture.project).unwrap();
    let registries = Registries::load(&fixture.project, fixture.env.clone(), false);
    let fingerprint = cache::fingerprint(&fixture.project, &registries);
    let Start::Scan(_lock) = cache.start(&fingerprint, START, false) else {
        panic!("no lock");
    };
    let (output, calls, _) = manual(&fixture, FORCE, &CLEAN);
    assert_eq!(
        output,
        Err("[stack-check] Another check is running.\n".to_owned())
    );
    assert_eq!(calls, Calls::default());
}

#[test]
fn force_refetches_but_respects_the_github_pause() {
    let fixture = fixture("force", &["a"]);
    assert!(manual(&fixture, CHECK, &CLEAN).0.is_ok());
    let (_, calls, asked) = manual(&fixture, FORCE, &CLEAN);
    assert_eq!(calls.packuments, ["a"]);
    assert_eq!(calls.releases.len(), 1);
    assert_eq!(asked.github, ["a@1.0.0"]);
    let limited = Osv {
        github: &|_| Err(net::Error::RateLimited(3600)),
        ..CLEAN
    };
    assert!(manual(&fixture, FORCE, &limited).0.is_ok());
    let (output, calls, asked) = manual(&fixture, FORCE, &CLEAN);
    assert!(output.is_ok());
    assert_eq!(calls.packuments, ["a"]);
    assert!(calls.releases.is_empty() && asked.github.is_empty());
}

#[test]
fn status_survives_an_interrupted_scan() {
    let fixture = fixture("status", &["a"]);
    assert_eq!(status(&fixture), NONE);
    let (report, _) = launch(&fixture);
    advance(&fixture, 60 * 60);
    let expected = format!("{report}Checked 1h ago.\n");
    assert_eq!(status(&fixture), expected);
    // the next scan starts and never finishes
    fs::write(fixture.project.join("package.json"), "{").unwrap();
    let (output, _, _) = manual(&fixture, CHECK, &CLEAN);
    assert!(output.is_err(), "{output:?}");
    assert_eq!(status(&fixture), expected);
}

#[test]
fn status_and_sources_make_no_requests() {
    let fixture = fixture("sources", &["a", "secret"]);
    write(
        &fixture,
        &[
            ("a", Some(tarball("a"))),
            ("secret", Some("https://npm.corp.example/x.tgz".into())),
        ],
        &[],
    );
    // neither takes a `Fetch`, so there is nothing they could ask
    assert_eq!(status(&fixture), NONE);
    let output = listed(&fixture);
    has(&output, "a | not looked up yet\n");
    has(
        &output,
        "1 private or unknown-origin package not looked up\n",
    );
    assert!(!output.contains("secret"), "{output}");
    assert!(manual(&fixture, CHECK, &CLEAN).0.is_ok());
    has(
        &listed(&fixture),
        &format!("a | repository: {}\n", repo("a")),
    );
}

#[test]
fn security_does_not_mark_the_project_checked() {
    let fixture = fixture("security", &["a", "b"]);
    let osv = Osv {
        affecting: &reporting(&["a@1.0.0"]),
        advisory: &detail,
        ..CLEAN
    };
    let (output, calls, _) = manual(&fixture, Mode::Security, &osv);
    let output = output.unwrap();
    has(&output, "│ 1 actionable finding ");
    has(&output, ADVISORY);
    assert!(!output.contains("b 1.0.0"), "{output}");
    assert!(!output.contains("Next check"), "{output}");
    assert_eq!(calls.packuments, ["a"]);
    assert!(calls.sources.is_empty() && calls.releases.is_empty());
    assert_eq!(status(&fixture), NONE);
    assert!(!launch(&fixture).0.is_empty());
}

#[test]
fn a_member_config_counts_from_its_folder() {
    // pnpm names no host, so npmRegistry decides, unless a config names another registry
    let lock = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.0.0\n  m: {}\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\nsnapshots:\n  a@1.0.0: {}\n";
    for (test_name, npmrc, fetched) in [
        ("member-plain", "", vec!["a"]),
        (
            "member-config",
            "registry=https://npm.corp.example/\n",
            vec![],
        ),
    ] {
        let mut fixture = fixture(test_name, &[]);
        fixture.config.npm_registry = true;
        let root = fixture.project.clone();
        fs::remove_file(root.join("package-lock.json")).unwrap();
        fs::remove_file(root.join("node_modules/.package-lock.json")).unwrap();
        let manifest = r#"{"workspaces":["m"],"dependencies":{"a":"^1.0.0"}}"#;
        fs::write(root.join("package.json"), manifest).unwrap();
        fs::write(root.join("pnpm-lock.yaml"), lock).unwrap();
        fs::write(root.join("pnpm-workspace.yaml"), "packages:\n  - m\n").unwrap();
        fs::create_dir_all(root.join("m")).unwrap();
        fs::write(root.join("m/package.json"), "{}").unwrap();
        fs::write(root.join("m/.npmrc"), npmrc).unwrap();
        fixture.project = root.join("m");
        // the npm prefix stays the root
        let (output, names) = launch(&fixture);
        assert_eq!(names, fetched, "{test_name}: {output}");
    }
}

#[test]
fn check_during_cooldown_prints_the_saved_report_first() {
    let fixture = fixture("cooldown-check", &["a"]);
    let (saved, _) = launch_with(&fixture, |_, _| Err(FetchError::Proxied));
    let line = "[stack-check] Last check was incomplete. Next try in 15m.\n";
    let check = |mode| {
        launch_mode(
            &fixture,
            mode,
            &CLEAN,
            &|_, _| newer(),
            &|_| Ok(Sources::default()),
            &|_| Ok(Releases::default()),
            &|_| Ok(Site::default()),
            &|_| Ok(Page::default()),
        )
        .0
    };
    assert_eq!(check(Mode::Check { force: false }), Ok(saved + line));
    assert_eq!(check(Mode::Auto), Ok(line.to_owned()));
}

#[test]
fn a_manual_scan_of_an_npm_lockfile_needs_npm() {
    let mut fixture = fixture("needs-npm", &["a"]);
    let (saved, _) = launch(&fixture);
    fixture.env.retain(|(key, _)| key != "npm_execpath");
    for mode in [Mode::Check { force: true }, Mode::Security] {
        let (result, calls, asked) = launch_mode(
            &fixture,
            mode,
            &CLEAN,
            &|_, _| newer(),
            &|_| Ok(Sources::default()),
            &|_| Ok(Releases::default()),
            &|_| Ok(Site::default()),
            &|_| Ok(Page::default()),
        );
        assert_eq!(
            result,
            Err("[stack-check] Run this through npm: npm exec -- stack-check check\n".to_owned())
        );
        assert_eq!(calls, Calls::default());
        assert_eq!(asked.sent, Vec::<String>::new());
    }
    let status = flat(scan::status(&fixture.project, &fixture.env, START).unwrap());
    assert!(status.starts_with(&saved), "{status}");
}

#[test]
fn a_scope_turned_off_is_a_gap() {
    let mut fixture = fixture("config-gaps", &["a"]);
    (
        fixture.config.direct,
        fixture.config.dev,
        fixture.config.transitive,
    ) = (false, false, false);
    let (output, _) = scan_newer(&fixture, &CLEAN);
    for gap in [
        "direct dependency updates off by settings",
        "development dependency updates off by settings",
        "transitive advisories off by settings",
    ] {
        has(&output, gap);
    }
}

#[test]
fn five_thousand_dependencies_finish_bounded() {
    let names: Vec<_> = (0..5000).map(|i| format!("p{i}")).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let fixture = fixture("five-thousand", &names);
    let start = std::time::Instant::now();
    let (output, fetched) = launch(&fixture);
    assert!(start.elapsed() < std::time::Duration::from_secs(60));
    assert_eq!(fetched.len(), 5000);
    assert!(output.contains("│ 5000 actionable findings "), "{output}");
    // the report is capped, not one line per package
    assert!(output.lines().count() < 100, "{}", output.lines().count());
}
