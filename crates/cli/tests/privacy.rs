use stack_check_scan::npm::{Dependency, Kind, Origin};
use stack_check_scan::privacy::{Privacy, Registries};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

const NPMJS: &str = "registry=https://registry.npmjs.org/\n";
const CORP: &str = "registry=https://npm.corp.example/\n";

type Env = Vec<(OsString, OsString)>;

fn project(test_name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("privacy")
        .join(test_name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (file, contents) in files {
        let path = dir.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }
    dir
}

fn var(key: &str, value: impl Into<OsString>) -> (OsString, OsString) {
    (key.into(), value.into())
}

/// The four required variables; the files they point at are optional.
fn base(dir: &Path) -> Env {
    vec![
        var("npm_config_userconfig", dir.join("user.npmrc")),
        var("npm_config_globalconfig", dir.join("global.npmrc")),
        var("npm_config_local_prefix", dir),
        var("npm_execpath", dir.join("npm/bin/npm-cli.js")),
    ]
}

fn dep(name: &str, origin: Origin) -> Dependency {
    Dependency {
        name: name.to_owned(),
        alias: None,
        declared: None,
        version: None,
        kind: Kind::Prod,
        direct: true,
        location: None,
        origin,
    }
}

fn classify(registries: &Registries, name: &str) -> Privacy {
    registries.classify(&dep(name, Origin::Npmjs))
}

fn assert_npm(registries: &Registries, name: &str) {
    match classify(registries, name) {
        Privacy::Npm(npm) => assert_eq!(npm.as_str(), name),
        other => panic!("{name}: {other:?}"),
    }
}

/// Loads a project whose environment is the base plus `extra`.
fn load(test_name: &str, files: &[(&str, &str)], extra: Env) -> Registries {
    let dir = project(test_name, files);
    let mut env = base(&dir);
    env.extend(extra);
    Registries::load(&dir, env)
}

#[test]
fn default_config_allows_npmjs_origin() {
    let registries = load("default", &[], vec![]);
    for name in ["left-pad", "@types/node"] {
        assert_npm(&registries, name);
        assert_eq!(
            registries.classify(&dep(name, Origin::Elsewhere)),
            Privacy::Private
        );
        assert_eq!(
            registries.classify(&dep(name, Origin::Unproven)),
            Privacy::Unknown
        );
    }
}

#[test]
fn corporate_registry_is_private() {
    let env = load(
        "corp_env",
        &[],
        vec![var("npm_config_registry", "https://npm.corp.example/")],
    );
    assert_eq!(classify(&env, "a"), Privacy::Private);
    for file in [".npmrc", "user.npmrc", "global.npmrc", "npm/npmrc"] {
        let test_name = format!("corp_{}", file.replace('/', "_"));
        let registries = load(&test_name, &[(file, CORP)], vec![]);
        assert_eq!(classify(&registries, "a"), Privacy::Private, "{file}");
    }
}

#[test]
fn scope_registry_affects_only_its_scope() {
    let corp_scope = load(
        "scope_corp",
        &[(".npmrc", "@corp:registry=https://npm.corp.example/\n")],
        vec![],
    );
    assert_eq!(classify(&corp_scope, "@corp/a"), Privacy::Private);
    assert_npm(&corp_scope, "@other/a");
    assert_npm(&corp_scope, "a");

    let public_scope = load(
        "scope_public",
        &[(
            ".npmrc",
            "registry=https://npm.corp.example/\n@corp:registry=https://registry.npmjs.org/\n",
        )],
        vec![],
    );
    assert_npm(&public_scope, "@corp/a");
    assert_eq!(classify(&public_scope, "@other/a"), Privacy::Private);
    assert_eq!(classify(&public_scope, "a"), Privacy::Private);
}

#[test]
fn earlier_layer_wins() {
    let project_wins = load(
        "layer_project",
        &[(".npmrc", NPMJS), ("user.npmrc", CORP)],
        vec![],
    );
    assert_npm(&project_wins, "a");

    let env_wins = load(
        "layer_env",
        &[(".npmrc", NPMJS)],
        vec![var("npm_config_registry", "https://npm.corp.example/")],
    );
    assert_eq!(classify(&env_wins, "a"), Privacy::Private);
}

#[test]
fn unclear_config_is_unknown() {
    let dir = project("unclear_missing", &[]);
    for skipped in 0..base(&dir).len() {
        let mut env = base(&dir);
        env.remove(skipped);
        let registries = Registries::load(&dir, env);
        assert_eq!(classify(&registries, "a"), Privacy::Unknown, "{skipped}");
    }

    let other = project("unclear_other_prefix", &[]);
    let dir = project("unclear_env", &[("adir/file", "")]);
    let replaced = [
        (3, var("npm_execpath", dir.join("yarn/bin/yarn.js"))),
        (2, var("npm_config_local_prefix", other)),
        (0, var("npm_config_userconfig", dir.join("adir"))),
    ];
    for (index, variable) in replaced {
        let mut env = base(&dir);
        env[index] = variable;
        let registries = Registries::load(&dir, env);
        assert_eq!(classify(&registries, "a"), Privacy::Unknown, "{index}");
    }

    let files = [
        "registry=${X}\n",
        "[section]\n",
        "\"registry\"=https://npm.corp.example/\n",
        "scope=@corp\n",
    ];
    for (index, contents) in files.into_iter().enumerate() {
        let test_name = format!("unclear_file_{index}");
        let registries = load(&test_name, &[(".npmrc", contents)], vec![]);
        assert_eq!(classify(&registries, "a"), Privacy::Unknown, "{contents}");
    }

    let scope = load(
        "unclear_scope_env",
        &[],
        vec![var("npm_config_scope", "@corp")],
    );
    assert_eq!(classify(&scope, "a"), Privacy::Unknown);

    // Windows environment keys are case-insensitive, so the pair cannot exist there
    if cfg!(not(windows)) {
        let conflict = load(
            "unclear_conflict",
            &[],
            vec![
                var("NPM_CONFIG_REGISTRY", "https://npm.corp.example/"),
                var("npm_config_registry", "https://registry.npmjs.org/"),
            ],
        );
        assert_eq!(classify(&conflict, "a"), Privacy::Unknown);
    }
}

#[test]
fn unrelated_lines_are_ignored() {
    let noise = "\u{feff}; comment\r\n# [comment]\r\n\r\n//host/:_authToken=${T}\r\nca[]=x\r\n";
    let clean = load("noise", &[(".npmrc", noise)], vec![]);
    assert_npm(&clean, "a");

    let lone_cr = format!("{noise}a=b\rregistry=https://npm.corp.example/\r\n");
    let lone = load("noise_lone_cr", &[(".npmrc", &lone_cr)], vec![]);
    assert_eq!(classify(&lone, "a"), Privacy::Private);

    let bom = format!("\u{feff}{CORP}");
    let bom = load("noise_bom", &[(".npmrc", &bom)], vec![]);
    assert_eq!(classify(&bom, "a"), Privacy::Private);
}

#[test]
fn accepted_npmjs_spellings() {
    let spellings = [
        "https://registry.npmjs.org",
        "https://registry.npmjs.org/",
        "\"https://registry.npmjs.org/\"",
        "'https://registry.npmjs.org'",
    ];
    for (index, value) in spellings.into_iter().enumerate() {
        let test_name = format!("spelling_{index}");
        let contents = format!("registry = {value}\n");
        let registries = load(&test_name, &[(".npmrc", &contents)], vec![]);
        assert_npm(&registries, "a");
    }
    let http = load(
        "spelling_http",
        &[(".npmrc", "registry=http://registry.npmjs.org/\n")],
        vec![],
    );
    assert_eq!(classify(&http, "a"), Privacy::Private);
}
