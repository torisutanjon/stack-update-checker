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
    Registries::load(&dir, env, false)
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
        let registries = Registries::load(&dir, env, false);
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
        let registries = Registries::load(&dir, env, false);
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

fn fetched(registries: &Registries) -> Privacy {
    registries.classify(&dep("a", Origin::Fetched))
}

fn is_npm(privacy: Privacy) -> bool {
    matches!(privacy, Privacy::Npm(_))
}

fn home_var(dir: &Path) -> (OsString, OsString) {
    let key = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    var(key, dir.join("home"))
}

#[test]
fn fetched_needs_no_npm_config() {
    let dir = project("fetched_bare", &[]);
    let registries = Registries::load(&dir, [], false);
    assert!(is_npm(fetched(&registries)));
    assert_eq!(classify(&registries, "a"), Privacy::Unknown);
}

#[test]
fn fetched_is_unknown_when_a_config_names_another_registry() {
    let line = "npmRegistryServer: \"https://npm.corp.example/\"\n";
    let files = [
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        "bunfig.toml",
        "pnpm-workspace.yaml",
        "home/.npmrc",
        "home/.yarnrc",
        "home/.yarnrc.yml",
        "home/.bunfig.toml",
    ];
    for file in files {
        let test_name = format!("other_{}", file.replace('/', "_"));
        let dir = project(&test_name, &[(file, line)]);
        let registries = Registries::load(&dir, [home_var(&dir)], false);
        assert_eq!(fetched(&registries), Privacy::Unknown, "{file}");
    }
    let lines = [
        "@corp:registry=https://npm.corp.example/\n",
        "[install.scopes]\n",
        "registry=https://registry.npmjs.org.corp.example/\n",
        "registry=https://npm.corp.example/api/registry.npmjs.org/\n",
    ];
    for (index, contents) in lines.into_iter().enumerate() {
        let dir = project(&format!("other_line_{index}"), &[(".npmrc", contents)]);
        let registries = Registries::load(&dir, [], false);
        assert_eq!(fetched(&registries), Privacy::Unknown, "{contents}");
    }
    let dir = project("other_env", &[]);
    for key in ["npm_config_registry", "YARN_NPM_REGISTRY_SERVER"] {
        let registries = Registries::load(&dir, [var(key, "https://npm.corp.example/")], false);
        assert_ne!(
            fetched(&registries),
            fetched(&Registries::load(&dir, [], false))
        );
        assert!(!is_npm(fetched(&registries)), "{key}");
    }
    let dir = project("other_unreadable", &[(".npmrc/file", "")]);
    assert_eq!(
        fetched(&Registries::load(&dir, [], false)),
        Privacy::Unknown
    );
    let dir = project("other_not_utf8", &[]);
    fs::write(dir.join(".yarnrc"), [0xff, 0xfe]).unwrap();
    assert_eq!(
        fetched(&Registries::load(&dir, [], false)),
        Privacy::Unknown
    );
}

#[test]
fn npmjs_auth_line_is_not_another_registry() {
    let contents = "# registry=https://npm.corp.example/\n\
        //registry.npmjs.org/:_authToken=${T}\n\
        registry=https://registry.npmjs.org\n\
        npmRegistryServer: \"https://registry.yarnpkg.com\"\n";
    let dir = project("npmjs_auth", &[(".npmrc", contents)]);
    let env = [var("npm_config_registry", "https://registry.npmjs.org/")];
    assert!(is_npm(fetched(&Registries::load(&dir, env, false))));
}

#[test]
fn configured_is_unknown_even_with_npm_config() {
    let registries = load("configured", &[], vec![]);
    let configured = registries.classify(&dep("a", Origin::Configured));
    assert_eq!(configured, Privacy::Unknown);
}

#[test]
fn fetched_reads_config_above_and_outside_the_project() {
    let line = "registry=https://npm.corp.example/\n";
    for file in [".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml"] {
        let test_name = format!("above_{file}");
        let dir = project(&test_name, &[(file, line), ("a/b/package.json", "{}")]);
        let registries = Registries::load(&dir.join("a/b"), [], false);
        assert_eq!(fetched(&registries), Privacy::Unknown, "{file}");
    }
    for (key, value, file) in [
        ("npm_config_userconfig", "etc/user", "etc/user"),
        ("NPM_CONFIG_GLOBALCONFIG", "etc/global", "etc/global"),
        ("XDG_CONFIG_HOME", "xdg", "xdg/.bunfig.toml"),
    ] {
        let dir = project(&format!("outside_{key}"), &[(file, line), ("p/x", "")]);
        let registries = Registries::load(&dir.join("p"), [var(key, dir.join(value))], false);
        assert_eq!(fetched(&registries), Privacy::Unknown, "{key}");
    }
}

#[test]
fn every_host_on_a_line_must_be_public() {
    for (index, line) in [
        "registries=[\"https://registry.npmjs.org\", \"https://npm.corp.example\"]\n",
        "registry=https://registry.npmjs.org:x@npm.corp.example/\n",
    ]
    .into_iter()
    .enumerate()
    {
        let dir = project(&format!("two_hosts_{index}"), &[(".npmrc", line)]);
        let registries = Registries::load(&dir, [], false);
        assert_eq!(fetched(&registries), Privacy::Unknown, "{line}");
    }
}

#[test]
fn only_package_manager_variables_count() {
    let dir = project("env_prefix", &[]);
    let corp = "https://docker.corp.example/";
    let registries = Registries::load(&dir, [var("DOCKER_REGISTRY", corp)], false);
    assert!(is_npm(fetched(&registries)));
    for key in ["PNPM_CONFIG_REGISTRY", "BUN_CONFIG_REGISTRY"] {
        let registries = Registries::load(&dir, [var(key, corp)], false);
        assert_eq!(fetched(&registries), Privacy::Unknown, "{key}");
    }
}

/// Whether a registry named in `file` is noticed: a download from an unnamed host then stays unknown.
fn noticed(test_name: &str, file: &str, extra: impl Fn(&Path) -> Env) -> bool {
    let dir = project(test_name, &[(file, CORP)]);
    let registries = Registries::load(&dir.join("p"), extra(&dir), false);
    registries.classify(&dep("a", Origin::Fetched)) == Privacy::Unknown
}

fn home_at(dir: &Path) -> (OsString, OsString) {
    var(
        if cfg!(windows) { "USERPROFILE" } else { "HOME" },
        dir.join("home"),
    )
}

#[test]
fn pnpm_config_directories_are_read() {
    for name in ["rc", "config.yaml", "auth.ini"] {
        let own = |dir: &Path| vec![var("PNPM_CONFIG_HOME", dir.join("pnpm-home"))];
        assert!(
            noticed("pnpm-own", &format!("pnpm-home/{name}"), own),
            "{name}"
        );
        let xdg = |dir: &Path| vec![var("XDG_CONFIG_HOME", dir.join("xdg"))];
        assert!(
            noticed("pnpm-xdg", &format!("xdg/pnpm/{name}"), xdg),
            "{name}"
        );
        for folder in ["home/.config/pnpm", "home/Library/Preferences/pnpm"] {
            let home = |dir: &Path| vec![home_at(dir)];
            assert!(
                noticed("pnpm-os", &format!("{folder}/{name}"), home),
                "{folder}/{name}"
            );
        }
        let local = |dir: &Path| vec![var("LOCALAPPDATA", dir.join("local"))];
        assert!(
            noticed("pnpm-windows", &format!("local/pnpm/config/{name}"), local),
            "{name}"
        );
    }
}

#[test]
fn npm_global_config_is_read() {
    let prefix = |dir: &Path| vec![var("PREFIX", dir.join("usr"))];
    assert!(noticed("global-prefix", "usr/etc/npmrc", prefix));
    let node = |dir: &Path| vec![var("npm_node_execpath", dir.join("node/bin/node"))];
    assert!(noticed("global-node", "node/etc/npmrc", node));
    let windows = |dir: &Path| vec![var("npm_node_execpath", dir.join("nodejs/node.exe"))];
    assert!(noticed("global-node-windows", "nodejs/etc/npmrc", windows));
    let appdata = |dir: &Path| vec![var("APPDATA", dir.join("roaming"))];
    assert!(noticed("global-appdata", "roaming/npm/etc/npmrc", appdata));
}

#[test]
fn renamed_yarn_config_is_read() {
    let named = |dir: &Path| vec![var("YARN_RC_FILENAME", ".team.yml"), home_at(dir)];
    assert!(noticed("yarn-name-above", ".team.yml", named));
    assert!(noticed("yarn-name-home", "home/.team.yml", named));
}

#[test]
fn a_workspace_member_config_only_adds_refusals() {
    for file in [".npmrc", ".yarnrc.yml"] {
        let dir = project("member", &[(&format!("p/m/{file}"), CORP)]);
        let root = Registries::load(&dir.join("p"), [], false);
        assert_ne!(root.classify(&dep("a", Origin::Fetched)), Privacy::Unknown);
        let member = root.member(&dir.join("p/m"));
        assert_eq!(
            member.classify(&dep("a", Origin::Fetched)),
            Privacy::Unknown
        );
    }
}
