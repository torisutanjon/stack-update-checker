use stack_check_scan::npm::{Dependency, Gap, Inventory, Kind, Origin, ReadError, discover, root};
use std::fs;
use std::path::PathBuf;

const PKG: &str = "package.json";
const LOCK: &str = "package-lock.json";
const INSTALLED: &str = "node_modules/.package-lock.json";
const EMPTY_LOCK: &str = r#"{"lockfileVersion":3,"packages":{}}"#;

fn project(test_name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test_name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (file, contents) in files {
        let path = dir.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
    dir
}

fn run(test_name: &str, files: &[(&str, &str)]) -> Inventory {
    discover(&project(test_name, files)).unwrap()
}

fn at<'a>(inventory: &'a Inventory, location: &str) -> &'a Dependency {
    inventory
        .dependencies
        .iter()
        .find(|d| d.location.as_deref() == Some(location))
        .unwrap()
}

fn named<'a>(inventory: &'a Inventory, name: &str) -> &'a Dependency {
    inventory
        .dependencies
        .iter()
        .find(|d| d.name == name)
        .unwrap()
}

fn tarball(name: &str, version: &str) -> String {
    let base = name.rsplit('/').next().unwrap();
    format!("https://registry.npmjs.org/{name}/-/{base}-{version}.tgz")
}

#[test]
fn v3_direct_transitive_and_duplicate_versions() {
    let manifest = r#"{"dependencies":{"a":"^1"},"devDependencies":{"d":"~2"}}"#;
    for lockfile_version in [3, 2] {
        let lock = format!(
            r#"{{"lockfileVersion":{lockfile_version},"packages":{{
                "":{{"dependencies":{{"a":"^1"}},"devDependencies":{{"d":"~2"}}}},
                "node_modules/a":{{"version":"1.2.3"}},
                "node_modules/a/node_modules/b":{{"version":"2.0.0"}},
                "node_modules/b":{{"version":"1.0.0"}},
                "node_modules/d":{{"version":"2.1.0","dev":true}},
                "node_modules/o":{{"version":"1.0.0","devOptional":true}},
                "node_modules/p":{{"version":"1.0.0","peer":true}}}}}}"#
        );
        let inv = run("v3", &[(PKG, manifest), (LOCK, &lock)]);
        assert_eq!(inv.gaps, [Gap::InstalledUnknown]);
        assert_eq!(inv.dependencies.len(), 6);
        let a = at(&inv, "node_modules/a");
        assert_eq!(a.version.as_deref(), Some("1.2.3"));
        assert_eq!(a.declared.as_deref(), Some("^1"));
        assert!(a.direct);
        assert_eq!(a.kind, Kind::Prod);
        let d = at(&inv, "node_modules/d");
        assert!(d.direct);
        assert_eq!(d.kind, Kind::Dev);
        let nested = at(&inv, "node_modules/a/node_modules/b");
        assert_eq!(nested.name, "b");
        assert_eq!(nested.version.as_deref(), Some("2.0.0"));
        assert!(!nested.direct);
        assert_eq!(nested.declared, None);
        assert_eq!(at(&inv, "node_modules/b").version.as_deref(), Some("1.0.0"));
        assert_eq!(at(&inv, "node_modules/o").kind, Kind::Optional);
        assert_eq!(at(&inv, "node_modules/p").kind, Kind::Peer);
    }
}

#[test]
fn alias_uses_the_real_name() {
    let manifest = r#"{"dependencies":{"x":"npm:@s/real@^1"}}"#;
    let lock = format!(
        r#"{{"lockfileVersion":3,"packages":{{
            "":{manifest},
            "node_modules/x":{{"name":"@s/real","version":"1.0.0","resolved":"{}"}}}}}}"#,
        tarball("@s/real", "1.0.0")
    );
    let inv = run("alias", &[(PKG, manifest), (LOCK, &lock)]);
    assert_eq!(inv.gaps, [Gap::InstalledUnknown]);
    let x = at(&inv, "node_modules/x");
    assert_eq!(x.name, "@s/real");
    assert_eq!(x.alias.as_deref(), Some("x"));
    assert_eq!(x.declared.as_deref(), Some("^1"));
    assert_eq!(x.origin, Origin::Npmjs);

    let unlocked = run("alias_unlocked", &[(PKG, manifest)]);
    let x = named(&unlocked, "@s/real");
    assert_eq!(x.alias.as_deref(), Some("x"));
    assert_eq!(x.declared.as_deref(), Some("^1"));
}

#[test]
fn only_an_exact_npmjs_tarball_is_npmjs() {
    use Origin::{Elsewhere, Npmjs, Unproven};
    let exact = format!(r#""{}""#, tarball("a", "1.0.0"));
    let cases: [(&str, String, &str, Origin); 13] = [
        ("a", exact.clone(), "", Npmjs),
        (
            "@s/a",
            format!(r#""{}""#, tarball("@s/a", "1.0.0")),
            "",
            Npmjs,
        ),
        (
            "a",
            r#""https://npm.corp.test/a/-/a-1.0.0.tgz""#.into(),
            "",
            Elsewhere,
        ),
        (
            "a",
            r#""git+ssh://git@github.com/o/a.git#abc""#.into(),
            "",
            Elsewhere,
        ),
        ("a", r#""file:../a""#.into(), "", Elsewhere),
        (
            "a",
            r#""https://t@registry.npmjs.org/a/-/a-1.0.0.tgz""#.into(),
            "",
            Elsewhere,
        ),
        ("a", "null".into(), "", Unproven),
        ("a", "false".into(), "", Unproven),
        ("a", exact.clone(), r#","inBundle":true"#, Unproven),
        (
            "a",
            r#""http://registry.npmjs.org/a/-/a-1.0.0.tgz""#.into(),
            "",
            Unproven,
        ),
        ("a", format!(r#""{}""#, tarball("b", "1.0.0")), "", Unproven),
        (
            "a",
            format!(r#""{}?x=1""#, tarball("a", "1.0.0")),
            "",
            Unproven,
        ),
        (
            "a\\u0007",
            format!(r#""{}""#, tarball("a\\u0007", "1.0.0")),
            "",
            Unproven,
        ),
    ];
    for (name, resolved, extra, expected) in cases {
        let lock = format!(
            r#"{{"lockfileVersion":3,"packages":{{
                "node_modules/{name}":{{"version":"1.0.0","resolved":{resolved}{extra}}}}}}}"#
        );
        let inv = run("origin", &[(PKG, "{}"), (LOCK, &lock)]);
        assert_eq!(inv.gaps, [Gap::InstalledUnknown], "{name} {resolved}");
        assert_eq!(
            inv.dependencies[0].origin, expected,
            "{name} {resolved}{extra}"
        );
    }
}

#[test]
fn non_registry_spec_overrides_npmjs_origin() {
    let manifest = r#"{"dependencies":{"a":"file:../a"}}"#;
    let lock = format!(
        r#"{{"lockfileVersion":3,"packages":{{
            "":{manifest},
            "node_modules/a":{{"version":"1.0.0","resolved":"{}"}}}}}}"#,
        tarball("a", "1.0.0")
    );
    let inv = run("override", &[(PKG, manifest), (LOCK, &lock)]);
    let a = named(&inv, "a");
    assert_eq!(a.origin, Origin::Elsewhere);
    assert_eq!(a.declared, None);

    for spec in [
        "user/repo",
        "./a",
        "a.tgz",
        "a.tar.gz",
        "a.tar",
        "private.TGZ",
        "..\\\\a",
    ] {
        let manifest = format!(r#"{{"dependencies":{{"a":"{spec}"}}}}"#);
        let inv = run("override_unlocked", &[(PKG, &manifest)]);
        assert_eq!(named(&inv, "a").origin, Origin::Elsewhere, "{spec}");
        assert_eq!(named(&inv, "a").declared, None, "{spec}");
    }
}

#[test]
fn links_and_workspaces_are_elsewhere() {
    let manifest = r#"{"workspaces":["packages/*"],"dependencies":{"out":"file:../out"}}"#;
    let lock = r#"{"lockfileVersion":3,"packages":{
        "":{"workspaces":["packages/*"],"dependencies":{"out":"file:../out"}},
        "../out":{"name":"out","version":"3.0.0"},
        "node_modules/out":{"resolved":"../out","link":true},
        "packages/w":{"name":"w","version":"1.0.0"},
        "node_modules/w":{"resolved":"packages/w","link":true}}}"#;
    let inv = run("links", &[(PKG, manifest), (LOCK, lock)]);
    assert_eq!(inv.gaps, [Gap::InstalledUnknown]);
    assert_eq!(inv.dependencies.len(), 2);
    for (name, version) in [("out", "3.0.0"), ("w", "1.0.0")] {
        let d = named(&inv, name);
        assert_eq!(d.version.as_deref(), Some(version));
        assert_eq!(d.origin, Origin::Elsewhere);
    }
    assert!(named(&inv, "out").direct);
    assert!(!named(&inv, "w").direct);
}

#[test]
fn drift_is_reported() {
    let manifest =
        r#"{"dependencies":{"changed":"^2","added":"^1"},"devDependencies":{"same":"^1"}}"#;
    let lock = r#"{"lockfileVersion":3,"packages":{
        "":{"dependencies":{"changed":"^1","removed":"^1"},"devDependencies":{"same":"^1"}},
        "node_modules/changed":{"version":"1.0.0"},
        "node_modules/removed":{"version":"1.0.0"},
        "node_modules/same":{"version":"1.0.0","dev":true}}}"#;
    let inv = run("drift", &[(PKG, manifest), (LOCK, lock)]);
    let names = ["added", "changed", "removed"].map(String::from).to_vec();
    assert_eq!(inv.gaps, [Gap::InstalledUnknown, Gap::Drift(names)]);
    let added = named(&inv, "added");
    assert_eq!(added.version, None);
    assert_eq!(added.location, None);
    assert_eq!(added.origin, Origin::Unproven);
    assert!(added.direct);
    assert!(!named(&inv, "removed").direct);

    let manifest = r#"{"optionalDependencies":{"o":"^1"},"peerDependencies":{"p":"^1"}}"#;
    let lock = format!(r#"{{"lockfileVersion":3,"packages":{{"":{manifest}}}}}"#);
    let inv = run("no_drift", &[(PKG, manifest), (LOCK, &lock)]);
    assert_eq!(inv.gaps, [Gap::InstalledUnknown]);
    assert_eq!(named(&inv, "o").kind, Kind::Optional);
    assert_eq!(named(&inv, "p").kind, Kind::Peer);
}

#[test]
fn lockfile_problems_keep_direct_dependencies() {
    let manifest = r#"{"dependencies":{"a":"^1"}}"#;
    let invalid = Gap::LockfileUnusable(ReadError::Invalid);
    let cases = [
        (None, Gap::LockfileMissing),
        (Some("{"), invalid),
        (
            Some("<<<<<<< HEAD\n{}\n=======\n{}\n>>>>>>> b\n"),
            Gap::LockfileUnusable(ReadError::Invalid),
        ),
        (
            Some(r#"{"lockfileVersion":3}"#),
            Gap::LockfileUnusable(ReadError::Invalid),
        ),
        (
            Some(r#"{"lockfileVersion":4,"packages":{}}"#),
            Gap::LockfileVersionUnsupported,
        ),
        (Some(r#"{"packages":{}}"#), Gap::LockfileVersionUnsupported),
    ];
    for (lock, gap) in cases {
        let mut files = vec![(PKG, manifest)];
        files.extend(lock.map(|l| (LOCK, l)));
        let inv = run("lock_problems", &files);
        assert_eq!(inv.gaps, [gap], "{lock:?}");
        assert_eq!(inv.dependencies.len(), 1);
        let a = named(&inv, "a");
        assert!(a.direct);
        assert_eq!(a.version, None);
        assert_eq!(a.declared.as_deref(), Some("^1"));
    }
}

#[test]
fn shrinkwrap_wins_even_when_corrupt() {
    let manifest = r#"{"dependencies":{"a":"^1"}}"#;
    let lock = r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}"#;
    let inv = run(
        "shrinkwrap",
        &[(PKG, manifest), (LOCK, lock), ("npm-shrinkwrap.json", "{")],
    );
    assert_eq!(inv.gaps, [Gap::LockfileUnusable(ReadError::Invalid)]);
    assert_eq!(named(&inv, "a").version, None);
}

#[test]
fn other_lockfiles_are_reported() {
    let inv = run(
        "other",
        &[(PKG, "{}"), (LOCK, EMPTY_LOCK), ("yarn.lock", "")],
    );
    assert_eq!(
        inv.gaps,
        [Gap::OtherLockfile("yarn.lock"), Gap::InstalledUnknown]
    );
}

#[test]
fn manifest_errors() {
    let err = |dir: PathBuf| discover(&dir).unwrap_err();
    assert_eq!(err(project("no_manifest", &[])), ReadError::Missing);
    assert_eq!(err(project("bad", &[(PKG, "{")])), ReadError::Invalid);

    let dir = project("manifest_dir", &[]);
    fs::create_dir(dir.join(PKG)).unwrap();
    assert_eq!(err(dir), ReadError::Unreadable);

    let dir = project("manifest_huge", &[]);
    let file = fs::File::create(dir.join(PKG)).unwrap();
    file.set_len(32 * 1024 * 1024 + 1).unwrap();
    assert_eq!(err(dir), ReadError::TooLarge);
}

#[test]
fn bom_and_zero_dependencies() {
    let lock = format!("\u{feff}{EMPTY_LOCK}");
    let inv = run("bom", &[(PKG, "\u{feff}{}"), (LOCK, &lock)]);
    assert_eq!(inv.dependencies, []);
    assert_eq!(inv.gaps, [Gap::InstalledUnknown]);
}

#[test]
fn urls_and_credentials_are_not_kept() {
    let manifest = r#"{"dependencies":{"g":"git+https://SECRET@host.test/g.git"}}"#;
    let lock = r#"{"lockfileVersion":3,"packages":{
        "":{"dependencies":{"g":"git+https://SECRET@host.test/old.git"}},
        "node_modules/g":{"version":"1.0.0","resolved":"git+https://SECRET@host.test/g.git"},
        "node_modules/h":{"version":"1.0.0","resolved":"https://SECRET@host.test/h.tgz"}}}"#;
    let inv = run("secrets", &[(PKG, manifest), (LOCK, lock)]);
    assert_eq!(inv.dependencies.len(), 2);
    assert!(!format!("{inv:?}").contains("SECRET"));
}

#[test]
fn v1_nested_alias_git_and_bundled() {
    let manifest = r#"{"dependencies":{"a":"^1","x":"npm:@s/real@^1","g":"git+https://SECRET@host.test/g.git"},"devDependencies":{"d":"^2"}}"#;
    let lock = format!(
        r#"{{"lockfileVersion":1,"dependencies":{{
            "a":{{"version":"1.2.3","resolved":"{a}","dependencies":{{
                "b":{{"version":"2.0.0","bundled":true,"resolved":"{b}"}}}}}},
            "d":{{"version":"2.1.0","dev":true}},
            "o":{{"version":"1.0.0","dev":true,"optional":true,"resolved":false}},
            "x":{{"version":"npm:@s/real@1.0.0","resolved":"{x}"}},
            "g":{{"version":"git+https://SECRET@host.test/g.git#abc","from":"git+https://SECRET@host.test/g.git"}},
            "h":{{"version":"npm:h@git+https://SECRET@host.test/h.git"}}}}}}"#,
        a = tarball("a", "1.2.3"),
        b = tarball("b", "2.0.0"),
        x = tarball("@s/real", "1.0.0"),
    );
    let inv = run("v1_nested", &[(PKG, manifest), (LOCK, &lock)]);
    assert_eq!(inv.gaps, [Gap::InstalledUnknown]);
    assert_eq!(inv.dependencies.len(), 7);

    let a = at(&inv, "node_modules/a");
    assert_eq!(a.version.as_deref(), Some("1.2.3"));
    assert_eq!(a.declared.as_deref(), Some("^1"));
    assert_eq!(
        (a.kind, a.direct, a.origin),
        (Kind::Prod, true, Origin::Npmjs)
    );

    let b = at(&inv, "node_modules/a/node_modules/b");
    assert_eq!(b.name, "b");
    assert_eq!(b.version.as_deref(), Some("2.0.0"));
    assert_eq!((b.direct, b.origin), (false, Origin::Unproven));

    assert_eq!(at(&inv, "node_modules/d").kind, Kind::Dev);
    let o = at(&inv, "node_modules/o");
    assert_eq!((o.kind, o.origin), (Kind::Optional, Origin::Unproven));

    let x = at(&inv, "node_modules/x");
    assert_eq!(x.name, "@s/real");
    assert_eq!(x.alias.as_deref(), Some("x"));
    assert_eq!(x.version.as_deref(), Some("1.0.0"));
    assert_eq!((x.direct, x.origin), (true, Origin::Npmjs));

    for location in ["node_modules/g", "node_modules/h"] {
        let dependency = at(&inv, location);
        assert_eq!(dependency.version, None);
        assert_eq!(dependency.origin, Origin::Elsewhere);
    }
    assert!(!format!("{inv:?}").contains("SECRET"));
}

#[test]
fn v1_drift_is_missing_entries_only() {
    let manifest = r#"{"dependencies":{"changed":"^2","added":"^1"}}"#;
    let lock = r#"{"lockfileVersion":1,"dependencies":{
        "changed":{"version":"1.0.0"},"removed":{"version":"1.0.0"}}}"#;
    let inv = run("v1_drift", &[(PKG, manifest), (LOCK, lock)]);
    assert_eq!(
        inv.gaps,
        [Gap::InstalledUnknown, Gap::Drift(vec!["added".to_owned()])]
    );

    let inv = run(
        "v1_empty",
        &[(PKG, "{}"), (LOCK, r#"{"lockfileVersion":1}"#)],
    );
    assert_eq!(inv.gaps, [Gap::InstalledUnknown]);
    assert_eq!(inv.dependencies, []);
}

#[test]
fn v1_deep_nesting_is_invalid_not_a_crash() {
    let depth = 10_000;
    let lock = format!(
        r#"{{"lockfileVersion":1,"dependencies":{{"a":{}{{}}{}}}}}"#,
        r#"{"dependencies":{"a":"#.repeat(depth),
        "}}".repeat(depth)
    );
    let inv = run("v1_deep", &[(PKG, "{}"), (LOCK, &lock)]);
    assert_eq!(inv.gaps, [Gap::LockfileUnusable(ReadError::Invalid)]);
}

#[test]
fn v1_nesting_of_55_levels_is_accepted() {
    let depth = 54;
    let lock = format!(
        r#"{{"lockfileVersion":1,"dependencies":{{"a":{}{{}}{}}}}}"#,
        r#"{"dependencies":{"a":"#.repeat(depth),
        "}}".repeat(depth)
    );
    let inv = run("v1_levels", &[(PKG, "{}"), (LOCK, &lock)]);
    assert_eq!(inv.gaps, [Gap::InstalledUnknown]);
    assert_eq!(inv.dependencies.len(), 55);
}

// 500 KB copied 70 times: just over the 32 MiB budget from a lockfile of about 500 KB
#[test]
fn v1_copied_locations_are_bounded() {
    let long = "a".repeat(500_000);
    let children = (0..70)
        .map(|i| format!(r#""c{i}":{{}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let lock = format!(
        r#"{{"lockfileVersion":1,"dependencies":{{"{long}":{{"dependencies":{{{children}}}}}}}}}"#
    );
    let inv = run("v1_amplified", &[(PKG, "{}"), (LOCK, &lock)]);
    assert_eq!(inv.gaps, [Gap::LockfileUnusable(ReadError::TooLarge)]);
}

#[test]
fn copied_link_targets_are_bounded() {
    let long = "a".repeat(500_000);
    let links = (0..70)
        .map(|i| format!(r#""node_modules/l{i}":{{"link":true,"resolved":"t"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let lock = packages(&format!(r#""t":{{"name":"{long}"}},{links}"#));
    let inv = run("link_amplified", &[(PKG, "{}"), (LOCK, &lock)]);
    assert_eq!(inv.gaps, [Gap::LockfileUnusable(ReadError::TooLarge)]);
}

#[test]
fn credentials_in_an_alias_name_are_not_kept() {
    let manifest = r#"{"dependencies":{"y":"npm:x@git+https://SECRET@host"}}"#;
    for files in [
        vec![(PKG, manifest)],
        vec![(PKG, manifest), (LOCK, EMPTY_LOCK)],
    ] {
        let inv = run("alias_secret", &files);
        assert!(!format!("{inv:?}").contains("SECRET"));
        assert_eq!(named(&inv, "y").origin, Origin::Elsewhere);
    }
}

fn installed_gaps(test_name: &str, lock: &str, installed: &str) -> Vec<Gap> {
    run(
        test_name,
        &[(PKG, "{}"), (LOCK, lock), (INSTALLED, installed)],
    )
    .gaps
}

fn packages(entries: &str) -> String {
    format!(r#"{{"lockfileVersion":3,"packages":{{{entries}}}}}"#)
}

#[test]
fn installed_matches() {
    // npm's hidden lockfile has no "" root and omits link targets outside node_modules
    let lock = packages(
        r#""":{},"../out":{"name":"out","version":"3.0.0"},
        "node_modules/out":{"resolved":"../out","link":true},
        "node_modules/a":{"version":"1.0.0"}"#,
    );
    let installed = packages(
        r#""node_modules/out":{"resolved":"../out","link":true},
        "node_modules/a":{"version":"1.0.0"}"#,
    );
    assert_eq!(installed_gaps("installed_matches", &lock, &installed), []);

    let v1 = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0",
        "dependencies":{"b":{"version":"2.0.0"}}}}}"#;
    let installed = packages(
        r#""node_modules/a":{"version":"1.0.0"},
        "node_modules/a/node_modules/b":{"version":"2.0.0"}"#,
    );
    assert_eq!(installed_gaps("installed_matches_v1", v1, &installed), []);
}

#[test]
fn missing_optional_is_not_a_difference() {
    let lock = packages(r#""node_modules/o":{"version":"1.0.0","optional":true}"#);
    assert_eq!(
        installed_gaps("installed_optional", &lock, &packages("")),
        []
    );
    // direct, so mark_direct would report the kind from package.json instead
    let manifest = r#"{"dependencies":{"o":"^1"}}"#;
    let lock = packages(
        r#""":{"dependencies":{"o":"^1"}},"node_modules/o":{"version":"1.0.0","optional":true}"#,
    );
    let files = [(PKG, manifest), (LOCK, &lock), (INSTALLED, &packages(""))];
    assert_eq!(run("installed_optional_direct", &files).gaps, []);
}

#[test]
fn installed_version_differs() {
    let lock =
        packages(r#""node_modules/a":{"version":"1.0.0"},"node_modules/gone":{"version":"1.0.0"}"#);
    let installed = packages(
        r#""node_modules/a":{"version":"1.0.1"},"node_modules/extra":{"version":"1.0.0"}"#,
    );
    assert_eq!(
        installed_gaps("installed_differs", &lock, &installed),
        [Gap::InstalledDiffers(3)]
    );
}

#[test]
fn no_node_modules_is_unknown() {
    let inv = run("installed_absent", &[(PKG, "{}"), (LOCK, EMPTY_LOCK)]);
    assert_eq!(inv.gaps, [Gap::InstalledUnknown]);
    assert_eq!(
        installed_gaps("installed_corrupt", EMPTY_LOCK, "{"),
        [Gap::InstalledUnknown]
    );
}

fn yarn_v1(entries: &[(&str, &str)]) -> String {
    entries.iter().fold(
        "# yarn lockfile v1\n".to_owned(),
        |lock, (name, version)| {
            format!(
                "{lock}\n{name}@^1:\n  version \"{version}\"\n  resolved \"{}\"\n",
                tarball(name, version)
            )
        },
    )
}

#[test]
fn package_manager_field_picks_the_lockfile() {
    let npm_lock = r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0"}}}"#;
    let yarn_lock = yarn_v1(&[("a", "1.5.0")]);
    for (manager, version, other) in [
        (r#","packageManager":"yarn@1.22.22""#, "1.5.0", LOCK),
        (r#","packageManager":"npm@10.0.0""#, "1.0.0", "yarn.lock"),
        (r#","packageManager":"pnpm@9.0.0""#, "1.0.0", "yarn.lock"),
        ("", "1.0.0", "yarn.lock"),
    ] {
        let manifest = format!(r#"{{"dependencies":{{"a":"^1"}}{manager}}}"#);
        let inv = run(
            "package_manager",
            &[
                (PKG, &manifest),
                (LOCK, npm_lock),
                ("yarn.lock", &yarn_lock),
            ],
        );
        assert_eq!(
            inv.gaps,
            [Gap::OtherLockfile(other), Gap::InstalledUnknown],
            "{manager}"
        );
        assert_eq!(
            named(&inv, "a").version.as_deref(),
            Some(version),
            "{manager}"
        );
        assert!(named(&inv, "a").direct);
    }
}

#[test]
fn member_folder_uses_the_workspace_root() {
    for (name, marker, contents) in [
        ("root_workspaces", PKG, r#"{"workspaces":["packages/*"]}"#),
        (
            "root_pnpm",
            "pnpm-workspace.yaml",
            "packages:\n  - packages/*\n",
        ),
    ] {
        let dir = project(
            name,
            &[
                (".git/HEAD", ""),
                (marker, contents),
                ("yarn.lock", "# yarn lockfile v1\n"),
                ("packages/w/package.json", "{}"),
            ],
        );
        assert_eq!(root(&dir.join("packages/w")), dir);
        assert_eq!(root(&dir), dir);
    }
}

#[test]
fn nested_project_without_workspaces_stays_put() {
    let dir = project(
        "nested",
        &[
            (".git/HEAD", ""),
            (PKG, "{}"),
            (LOCK, EMPTY_LOCK),
            ("sub/package.json", "{}"),
            // past the repository boundary
            ("repo/.git/HEAD", ""),
            ("repo/w/package.json", "{}"),
        ],
    );
    assert_eq!(root(&dir.join("sub")), dir.join("sub"));
    fs::write(dir.join(PKG), r#"{"workspaces":["*"]}"#).unwrap();
    assert_eq!(root(&dir.join("repo/w")), dir.join("repo/w"));
}

#[test]
fn npm_member_dependencies_are_direct() {
    let manifest = r#"{"workspaces":["packages/*"],"dependencies":{"a":"^1"}}"#;
    let lock = r#"{"lockfileVersion":3,"packages":{
        "":{"workspaces":["packages/*"],"dependencies":{"a":"^1"}},
        "node_modules/a":{"version":"1.0.0"},
        "node_modules/h":{"version":"3.0.0"},
        "node_modules/w":{"resolved":"packages/w","link":true},
        "packages/w":{"name":"w","version":"1.0.0",
            "dependencies":{"a":"^2","gone":"^1"},"devDependencies":{"h":"^3"}},
        "packages/w/node_modules/a":{"version":"2.0.0"}}}"#;
    let inv = run("members", &[(PKG, manifest), (LOCK, lock)]);
    assert_eq!(
        inv.gaps,
        [Gap::InstalledUnknown, Gap::Drift(vec!["gone".to_owned()])]
    );
    let own = at(&inv, "packages/w/node_modules/a");
    assert!(own.direct);
    assert_eq!(own.declared.as_deref(), Some("^2"));
    assert_eq!(at(&inv, "node_modules/a").declared.as_deref(), Some("^1"));
    let hoisted = at(&inv, "node_modules/h");
    assert!(hoisted.direct);
    assert_eq!(hoisted.kind, Kind::Dev);
    assert!(named(&inv, "gone").direct);
}

#[test]
fn lockfile_drift_and_second_ranges_without_npm() {
    let manifest = r#"{"dependencies":{"a":"^1","added":"^1"}}"#;
    let lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1\n        version: 1.0.0\n\n  packages/w:\n    dependencies:\n      a:\n        specifier: '>=1'\n        version: 1.0.0\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n";
    let inv = run("pnpm_drift", &[(PKG, manifest), ("pnpm-lock.yaml", lock)]);
    assert_eq!(
        inv.gaps,
        [Gap::InstalledUnknown, Gap::Drift(vec!["added".to_owned()])]
    );
    let ranges: Vec<_> = inv
        .dependencies
        .iter()
        .filter(|d| d.name == "a" && d.direct)
        .map(|d| (d.declared.as_deref().unwrap(), d.version.as_deref()))
        .collect();
    assert_eq!(ranges, [("^1", Some("1.0.0")), (">=1", Some("1.0.0"))]);
}

#[test]
fn workspaces_are_a_gap_for_old_lockfiles_only() {
    let manifest = r#"{"workspaces":["packages/*"]}"#;
    let cases = [
        (LOCK, r#"{"lockfileVersion":1}"#.to_owned()),
        ("yarn.lock", yarn_v1(&[])),
    ];
    for (file, lock) in cases {
        let inv = run("old_workspaces", &[(PKG, manifest), (file, &lock)]);
        assert_eq!(inv.gaps, [Gap::Workspaces, Gap::InstalledUnknown], "{file}");
    }
}

#[test]
fn only_a_workspace_member_uses_the_root() {
    let npm = r#"{"lockfileVersion":3,"packages":{"":{},"packages/w":{}}}"#;
    let bun = r#"{"lockfileVersion":1,"workspaces":{"":{},"packages/w":{},},}"#;
    let pnpm = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n\n  packages/w:\n    dependencies:\n";
    let berry = "__metadata:\n  version: 8\n\n\"w@workspace:packages/w\":\n  resolution: \"w@workspace:packages/w\"\n";
    let yarn = "# yarn lockfile v1\n";
    for (name, file, lock) in [
        ("member_npm", LOCK, npm),
        ("member_bun", "bun.lock", bun),
        ("member_pnpm", "pnpm-lock.yaml", pnpm),
        ("member_berry", "yarn.lock", berry),
        ("member_yarn", "yarn.lock", yarn),
    ] {
        let dir = project(
            name,
            &[
                (".git/HEAD", ""),
                (PKG, r#"{"workspaces":["packages/*"]}"#),
                (file, lock),
                ("packages/w/package.json", "{}"),
                ("packages/w/src/a.js", ""),
                ("tools/x/package.json", "{}"),
                ("packages/w2/package.json", "{}"),
            ],
        );
        assert_eq!(root(&dir.join("packages/w")), dir, "{name}");
        assert_eq!(root(&dir.join("packages/w/src")), dir, "{name}");
        // Yarn 1 names no members: its gap covers them
        if name != "member_yarn" {
            for other in ["tools/x", "packages/w2"] {
                assert_eq!(root(&dir.join(other)), dir.join(other), "{name}");
            }
        }
    }
}

#[test]
fn catalog_specs_keep_the_lockfile_origin() {
    let manifest = r#"{"dependencies":{"a":"catalog:","b":"^1"}}"#;
    let lock = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: 'catalog:'\n        version: 1.0.0\n      b:\n        specifier: ^1\n        version: 1.0.0\n\n  packages/w:\n    dependencies:\n      b:\n        specifier: 'catalog:'\n        version: 1.0.0\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: sha512-x}\n\n  b@1.0.0:\n    resolution: {integrity: sha512-x}\n";
    let inv = run("catalog", &[(PKG, manifest), ("pnpm-lock.yaml", lock)]);
    assert_eq!(inv.dependencies.len(), 3);
    for dep in &inv.dependencies {
        assert_eq!(dep.origin, Origin::Configured, "{dep:?}");
    }
}
