use semver::Version;
use stack_check_scan::cache::{COOLDOWN, TTL};
use stack_check_scan::net;
use stack_check_scan::osv::{Advisory, Affected, Found, Op, Range};
use stack_check_scan::pages::{Item, Page};
use stack_check_scan::privacy::{NpmName, PublicName};
use stack_check_scan::registry::{FetchError, Packument};
use stack_check_scan::releases::{Release, Releases};
use stack_check_scan::scan::{Fetch, run};
use stack_check_scan::sources::{Site, Sources};
use std::cell::Cell;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Barrier, Mutex};

const START: u64 = 1_000_000;

struct Fixture {
    project: PathBuf,
    env: Vec<(OsString, OsString)>,
    clock: Cell<u64>,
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

struct Osv<'a> {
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
}

const CLEAN: Osv = Osv {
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
    let calls = Mutex::new(Calls::default());
    let asked = Mutex::new(Asked::default());
    let fake = Fake {
        osv: &CLEAN,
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
    (output, calls)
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
    assert!(
        output.starts_with("[stack-check] 1 actionable finding\n"),
        "{output}"
    );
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
    assert!(output.contains("a 1.0.0 -> 2.0.0"), "{output}");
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
    assert!(output.contains("a 1.0.0 -> 2.0.0"), "{output}");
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
        "MID   a 1.0.0 -> 2.0.0 | major release | https://github.com/o/a/releases/tag/2.0.0\n",
        "MID   drizzle-orm 1.0.0 -> 2.0.0 | major release | released 2025-06-03 | https://github.com/drizzle-team/drizzle-orm/releases/tag/v2.0.0\n",
        "2 package versions checked on the npm registry | 2 official sources checked | ",
    ] {
        assert!(output.contains(line), "{line}: {output}");
    }
    assert!(!output.contains("npmjs.com"), "{output}");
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
    assert!(output.contains("stale 1.0.0 -> 2.0.0"), "{output}");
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
        output.contains("https://www.npmjs.com/package/a"),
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
    let line = "MID   a 1.0.0 -> 2.0.0 | major release | end of life notice: https://a.test/eol | https://www.npmjs.com/package/a\n";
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
    let line = "MID   a 1.0.0 -> 2.0.0 | major release | released 2025-06-03 | end of life notice: https://a.test/eol | https://a.test/two\n";
    assert!(output.contains(line), "{output}");
}

#[test]
fn low_finding_with_a_notice_is_raised_and_sorted_first() {
    let fixture = fixture("crawl-raise", &["a", "b"]);
    let (output, calls) = launch_site(&fixture, "1.0.1", &|_| feed_site(), &|_| {
        page(&[("b 1 is no longer maintained", "eol", None)])
    });
    let raised = output.find("\nMID   b 1.0.0").expect("raised");
    assert!(
        raised < output.find("\nLOW   a 1.0.0").expect("low"),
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
        output.contains("deprecated | end of life notice: https://a.test/eol | "),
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
    let calls = Mutex::new(Calls::default());
    let asked = Mutex::new(Asked::default());
    let fake = Fake {
        osv,
        asked: &asked,
        packument,
        sources: &|_| Ok(Sources::default()),
        releases: &|_| Ok(Releases::default()),
        site: &|_| Ok(Site::default()),
        page: &|_| Ok(Page::default()),
        calls: &calls,
    };
    let clock = || fixture.clock.get();
    let output = run(&fixture.project, &fixture.env, false, clock, fake);
    let mut asked = asked.into_inner().unwrap();
    asked.public.sort();
    asked.sent.sort();
    asked.advisories.sort();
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
        severity: None,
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

const ADVISORY: &str = "Advisory: GHSA-1 | https://github.com/advisories/GHSA-1";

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
            "\nHIGH  deep 1.0.0 | https://www.npmjs.com/package/deep\n      {ADVISORY}\n      \
             Patched: 2.0.0 | breaking upgrade\n      Installed at: node_modules/deep\n"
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
    let osv = Osv {
        affecting: &down,
        ..CLEAN
    };
    let (output, _) = scan_newer(&fixture, &osv);
    has(&output, "1 package could not be checked for advisories");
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
    has(
        &output,
        "Patched: 2.0.0 | breaking upgrade | may have other advisories",
    );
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
    has(&output, ADVISORY);
    has(&output, "Patched version unknown | see the advisory");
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
    has(
        &output,
        "Patched: 2.0.0 | breaking upgrade | may have other advisories",
    );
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
    has(&output, "[stack-check] 1 actionable finding\n");
    has(
        &output,
        "\nHIGH  a 1.0.0 | https://www.npmjs.com/package/a\n",
    );
    has(&output, "No patched version published | see the advisory");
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
