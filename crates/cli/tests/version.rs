use semver::Version;
use stack_check_scan::registry::Packument;
use stack_check_scan::version::{Assessment, Change, Update, assess, parse_range};

fn v(s: &str) -> Version {
    Version::parse(s).unwrap()
}

fn packument(latest: Option<&str>, versions: &[&str], deprecated: &[&str]) -> Packument {
    Packument {
        etag: None,
        latest: latest.map(v),
        versions: versions
            .iter()
            .map(|s| (v(s), false))
            .chain(deprecated.iter().map(|s| (v(s), true)))
            .collect(),
    }
}

fn update(version: &str, change: Change) -> Option<Update> {
    Some(Update {
        version: v(version),
        change,
    })
}

fn run(installed: &str, declared: &str, packument: &Packument) -> Assessment {
    assess(installed, Some(declared), packument, false).unwrap()
}

#[test]
fn ranges_match_npm() {
    const POOL: &str =
        "0.0.3 0.0.4 0.2.3 0.2.9 0.3.0 1.0.0 1.2.0 1.2.3 1.2.9 1.3.0 2.0.0 2.3.4 2.3.9 2.4.0 3.1.0";
    const ONE: &str = "1.0.0 1.2.0 1.2.3 1.2.9 1.3.0";
    const LOW: &str = "0.0.3 0.0.4 0.2.3 0.2.9 0.3.0";
    let cases: &[(&[&str], &str)] = &[
        (&["", "*", "x", "||", "^1 ||"], POOL),
        (&["1", "1.x", "~1"], ONE),
        (&["1.2", "=1.2"], "1.2.0 1.2.3 1.2.9"),
        (&["v1.2.3", "=v1.2.3", "1.2.3+b"], "1.2.3"),
        (
            &["^1.2.3", ">= 1.2.3 < 2", ">=1.2.3 <2.0.0-0"],
            "1.2.3 1.2.9 1.3.0",
        ),
        (&["^0.2.3"], "0.2.3 0.2.9"),
        (&["^0.0.3"], "0.0.3"),
        (&["^0.0"], "0.0.3 0.0.4"),
        (&["^0.x", "<1.x"], LOW),
        (&["~1.2.3", "~>1.2.3", "~ 1.2.3"], "1.2.3 1.2.9"),
        (&[">1.2"], "1.3.0 2.0.0 2.3.4 2.3.9 2.4.0 3.1.0"),
        (
            &["<=1.2"],
            "0.0.3 0.0.4 0.2.3 0.2.9 0.3.0 1.0.0 1.2.0 1.2.3 1.2.9",
        ),
        (&[">1"], "2.0.0 2.3.4 2.3.9 2.4.0 3.1.0"),
        (&["1.2 - 2.3"], "1.2.0 1.2.3 1.2.9 1.3.0 2.0.0 2.3.4 2.3.9"),
        (&["1.2.3 - 2.3.4"], "1.2.3 1.2.9 1.3.0 2.0.0 2.3.4"),
        (
            &["* - 2"],
            "0.0.3 0.0.4 0.2.3 0.2.9 0.3.0 1.0.0 1.2.0 1.2.3 1.2.9 1.3.0 2.0.0 2.3.4 2.3.9 2.4.0",
        ),
        (&["^1 || ^3"], "1.0.0 1.2.0 1.2.3 1.2.9 1.3.0 3.1.0"),
    ];
    for (specs, expected) in cases {
        for spec in *specs {
            let reqs = parse_range(spec).unwrap_or_else(|| panic!("{spec:?} not parsed"));
            let matched: Vec<&str> = POOL
                .split(' ')
                .filter(|s| reqs.iter().any(|req| req.matches(&v(s))))
                .collect();
            assert_eq!(matched.join(" "), *expected, "{spec:?}");
        }
    }
    for spec in [
        "latest", "1,2", ">*", "1.x.3", "xyz", "*.1", "^", ">=", "< =1.2", "> = 1", "~ > 1",
    ] {
        assert_eq!(parse_range(spec), None, "{spec:?}");
    }
}

#[test]
fn latest_and_compatible_differ() {
    let p = packument(Some("2.0.0"), &["1.0.0", "1.1.0", "2.0.0"], &[]);
    let a = run("1.0.0", "^1", &p);
    assert_eq!(a.latest, update("2.0.0", Change::Major));
    assert_eq!(a.compatible, update("1.1.0", Change::Minor));
    assert_eq!(assess("1.0.0", None, &p, false).unwrap().compatible, None);
    assert_eq!(run("1.0.0", "latest", &p).compatible, None);
}

#[test]
fn numeric_not_lexical() {
    let p = packument(None, &["1.9.0", "1.10.0"], &[]);
    let a = run("1.9.0", "^1", &p);
    assert_eq!(a.latest, update("1.10.0", Change::Minor));
    assert_eq!(a.compatible, update("1.10.0", Change::Minor));
}

#[test]
fn prerelease_latest_tag_falls_back_to_stable() {
    let p = packument(Some("2.0.0-rc.1"), &["1.0.0", "1.0.1", "2.0.0-rc.1"], &[]);
    assert_eq!(run("1.0.0", "*", &p).latest, update("1.0.1", Change::Patch));
}

#[test]
fn installed_newer_than_latest_has_no_update() {
    let p = packument(Some("1.0.0"), &["1.0.0", "2.0.0"], &[]);
    let a = run("2.0.0", "*", &p);
    assert_eq!((a.latest, a.compatible), (None, None));
}

#[test]
fn prerelease_to_its_release() {
    let p = packument(Some("2.0.0"), &["2.0.0-beta.1", "2.0.0"], &[]);
    let a = run("2.0.0-beta.1", "^2.0.0-beta.1", &p);
    assert_eq!(a.latest, update("2.0.0", Change::Patch));
}

#[test]
fn build_metadata_is_not_an_update() {
    let p = packument(Some("1.0.0+2"), &["1.0.0+1", "1.0.0+2"], &[]);
    let a = run("1.0.0+1", "*", &p);
    assert_eq!((a.latest, a.compatible), (None, None));
}

#[test]
fn deprecated_versions() {
    let p = packument(None, &["1.1.0"], &["1.0.0", "1.2.0"]);
    let a = run("1.0.0", "^1", &p);
    assert_eq!(a.deprecated, Some(true));
    assert_eq!(a.latest, update("1.1.0", Change::Minor));
    assert_eq!(a.compatible, update("1.1.0", Change::Minor));
    assert_eq!(run("1.1.0", "^1", &p).deprecated, Some(false));
    assert_eq!(run("0.9.0", "^1", &p).deprecated, None);
}

#[test]
fn compatible_prefers_the_latest_tag() {
    let p = packument(Some("1.1.0"), &["1.0.0", "1.1.0", "1.2.0"], &[]);
    assert_eq!(
        run("1.0.0", "^1", &p).compatible,
        update("1.1.0", Change::Minor)
    );
}

#[test]
fn compatible_skips_a_deprecated_latest_tag() {
    let p = packument(Some("1.2.0"), &["1.0.0", "1.1.0"], &["1.2.0"]);
    let a = run("1.0.0", "^1", &p);
    assert_eq!(a.latest, update("1.2.0", Change::Minor));
    assert_eq!(a.compatible, update("1.1.0", Change::Minor));
}

#[test]
fn invalid_installed_is_none() {
    let p = packument(None, &["1.0.0"], &[]);
    assert_eq!(assess("not-a-version", Some("*"), &p, false), None);
}
