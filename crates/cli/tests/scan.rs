use semver::Version;
use stack_check_scan::cache::{COOLDOWN, TTL};
use stack_check_scan::net;
use stack_check_scan::privacy::NpmName;
use stack_check_scan::registry::{FetchError, Packument};
use stack_check_scan::releases::{Release, Releases};
use stack_check_scan::scan::{Fetch, run};
use stack_check_scan::sources::Sources;
use std::cell::Cell;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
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

/// What reached each fetch, sorted.
#[derive(Debug, Default, PartialEq)]
struct Calls {
    packuments: Vec<String>,
    sources: Vec<String>,
    releases: Vec<String>,
}

struct Fake<'a> {
    packument: PackumentAnswer<'a>,
    sources: SourcesAnswer<'a>,
    releases: ReleasesAnswer<'a>,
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
}

fn launch_all(
    fixture: &Fixture,
    packument: PackumentAnswer,
    sources: SourcesAnswer,
    releases: ReleasesAnswer,
) -> (String, Calls) {
    let calls = Mutex::new(Calls::default());
    let fake = Fake {
        packument,
        sources,
        releases,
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
        output.starts_with("[stack-check] 1 actionable update\n"),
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
    write(fixture, &entries, &["touched"]);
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
    let (output, calls) = launch_all(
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
        &found,
        &|_| released("v2.0.0", None),
    );
    assert!(output.contains("stale 1.0.0 -> 2.0.0"), "{output}");
    assert_eq!(calls.packuments, ["gone", "same", "stale"]);
    assert_eq!((calls.sources, calls.releases), (vec![], vec![]));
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
