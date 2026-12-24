use semver::Version;
use stack_check_scan::cache::{COOLDOWN, TTL};
use stack_check_scan::privacy::NpmName;
use stack_check_scan::registry::{FetchError, Packument};
use stack_check_scan::scan::run;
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

/// One launch: the output and the names that reached fetch, sorted.
fn launch_with(
    fixture: &Fixture,
    answer: impl Fn(&str, Option<&Packument>) -> Result<Packument, FetchError> + Sync,
) -> (String, Vec<String>) {
    let fetched = Mutex::new(Vec::new());
    let output = run(
        &fixture.project,
        &fixture.env,
        false,
        || fixture.clock.get(),
        |name: &NpmName, old: Option<&Packument>| {
            fetched.lock().unwrap().push(name.as_str().to_owned());
            answer(name.as_str(), old)
        },
    );
    let mut fetched = fetched.into_inner().unwrap();
    fetched.sort();
    (output, fetched)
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
