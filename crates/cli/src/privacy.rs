//! Decides which names may be sent to the npm registry and to other providers.

use crate::npm::{self, Dependency, Origin, ReadError};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

const NPMJS: &str = "https://registry.npmjs.org";

/// May be sent to registry.npmjs.org only: a scoped name can still be private, see `public`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NpmName(String);

impl NpmName {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Unscoped npm names are public. `seen`: npm showed this scoped name anonymously.
    pub fn public(&self, seen: bool) -> Option<PublicName> {
        (seen || !self.0.starts_with('@')).then(|| PublicName(self.0.clone()))
    }

    #[cfg(test)]
    pub(crate) fn for_test(name: &str) -> NpmName {
        NpmName(name.to_owned())
    }
}

impl AsRef<str> for NpmName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// May be sent to every provider (contract C).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublicName(String);

impl PublicName {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[cfg(test)]
    pub(crate) fn for_test(name: &str) -> PublicName {
        PublicName(name.to_owned())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Privacy {
    Npm(NpmName),
    Private,
    Unknown,
}

pub struct Registries {
    /// "registry" or "@scope:registry" -> is it npmjs. None: npm config unknown.
    npm: Option<HashMap<String, bool>>,
    /// Some package manager's config names a registry other than npmjs.
    other: bool,
    /// The user's promise that packages with no host in the lockfile come from npmjs.
    npm_registry: bool,
}

impl Registries {
    pub fn load(
        dir: &Path,
        env: impl IntoIterator<Item = (OsString, OsString)>,
        npm_registry: bool,
    ) -> Self {
        let env: Vec<_> = env.into_iter().collect();
        Self {
            other: names_other_registry(dir, &env),
            npm: layers(dir, env),
            npm_registry,
        }
    }

    /// Adds the workspace member's own config: it can only refuse more.
    pub fn member(mut self, cwd: &Path) -> Self {
        self.other |= [".npmrc", ".yarnrc.yml"]
            .iter()
            .any(|file| file_names_other(&cwd.join(file)));
        self
    }

    /// Effective config in a stable order, for the cache fingerprint.
    pub(crate) fn key(&self) -> String {
        let npm = self.npm.as_ref();
        let npm = npm.map(|map| map.iter().collect::<BTreeMap<_, _>>());
        format!("{npm:?} {} {}", self.other, self.npm_registry)
    }

    pub fn classify(&self, dep: &Dependency) -> Privacy {
        let configured = self.npm.as_ref().map(|map| {
            dep.name
                .split_once('/')
                .and_then(|(scope, _)| map.get(&format!("{scope}:registry")))
                .or_else(|| map.get("registry"))
                .copied()
                .unwrap_or(true)
        });
        let public = || Privacy::Npm(NpmName(dep.name.clone()));
        match dep.origin {
            Origin::Elsewhere => Privacy::Private,
            _ if configured == Some(false) => Privacy::Private,
            Origin::Configured if self.npm_registry && !self.other => public(),
            Origin::Configured | Origin::Unproven => Privacy::Unknown,
            Origin::Fetched if self.other => Privacy::Unknown,
            Origin::Fetched => public(),
            Origin::Npmjs if configured.is_none() => Privacy::Unknown,
            Origin::Npmjs => public(),
        }
    }
}

/// Reads every package manager's config. No line is kept or printed: it may hold credentials.
fn names_other_registry(dir: &Path, env: &[(OsString, OsString)]) -> bool {
    let in_env = env.iter().any(|(key, value)| {
        let key = key.to_string_lossy().to_ascii_lowercase();
        ["npm_config_", "pnpm_config_", "yarn_", "bun_config_"]
            .iter()
            .any(|prefix| key.starts_with(prefix))
            && key.contains("registry")
            && !value.is_empty()
            && !public_registry(&value.to_string_lossy())
    });
    let home = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let var = |name: &str| {
        env.iter()
            .find(|(key, value)| key == name && !value.is_empty())
            .map(|(_, value)| Path::new(value))
    };
    let home = var(home);
    let dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_owned());
    let project = dir
        .ancestors()
        .flat_map(|folder| {
            [".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml"].map(|file| folder.join(file))
        })
        .chain([dir.join("pnpm-workspace.yaml")]);
    let user = home.into_iter().flat_map(|home| {
        [".npmrc", ".yarnrc", ".yarnrc.yml", ".bunfig.toml"].map(|file| home.join(file))
    });
    let named = env.iter().filter_map(|(key, value)| {
        let path = (!value.is_empty()).then(|| Path::new(value))?;
        match key.to_str()?.to_ascii_lowercase().as_str() {
            "npm_config_userconfig" | "npm_config_globalconfig" => Some(path.to_owned()),
            "xdg_config_home" => Some(path.join(".bunfig.toml")),
            _ => None,
        }
    });
    let renamed = var("YARN_RC_FILENAME").into_iter().flat_map(|name| {
        let folders = dir.ancestors().chain(home);
        folders.map(move |folder| folder.join(name))
    });
    // every system's locations are tried everywhere: a stray file only refuses more
    let pnpm = [
        var("PNPM_CONFIG_HOME").map(Path::to_owned),
        var("XDG_CONFIG_HOME").map(|path| path.join("pnpm")),
        home.map(|path| path.join(".config/pnpm")),
        home.map(|path| path.join("Library/Preferences/pnpm")),
        var("LOCALAPPDATA").map(|path| path.join("pnpm/config")),
    ]
    .into_iter()
    .flatten()
    .flat_map(|folder| ["rc", "config.yaml", "auth.ini"].map(|file| folder.join(file)));
    let node = var("npm_node_execpath").and_then(Path::parent);
    let global = [
        "/etc/npmrc",
        "/usr/etc/npmrc",
        "/usr/local/etc/npmrc",
        "/opt/homebrew/etc/npmrc",
    ]
    .into_iter()
    .map(PathBuf::from)
    .chain(
        [
            var("PREFIX").map(|path| path.join("etc/npmrc")),
            var("APPDATA").map(|path| path.join("npm/etc/npmrc")),
            // bin/node on Unix, node.exe on Windows
            node.and_then(Path::parent)
                .map(|path| path.join("etc/npmrc")),
            node.map(|path| path.join("etc/npmrc")),
        ]
        .into_iter()
        .flatten(),
    );
    in_env
        || project
            .chain(user)
            .chain(named)
            .chain(renamed)
            .chain(pnpm)
            .chain(global)
            .any(|file| file_names_other(&file))
}

/// Unreadable counts as naming one.
fn file_names_other(file: &Path) -> bool {
    match npm::read(file) {
        Err(ReadError::Missing) => false,
        Err(_) => true,
        Ok(bytes) => std::str::from_utf8(&bytes).map_or(true, |text| {
            text.split(['\r', '\n']).map(str::trim).any(|line| {
                let lower = line.to_ascii_lowercase();
                !line.starts_with(['#', ';'])
                    && (lower.contains("registr") || lower.contains("scope"))
                    && !public_registry(&lower)
            })
        }),
    }
}

/// Holds a URL, and every host it names is exactly npmjs or its Yarn mirror.
fn public_registry(text: &str) -> bool {
    let mut urls = text.split("//").skip(1).peekable();
    urls.peek().is_some()
        && urls.all(|url| {
            let authority = url
                .split(|c: char| c.is_whitespace() || "/\"'".contains(c))
                .next()
                .unwrap_or_default();
            let host = authority.split(':').next().unwrap_or_default();
            // before an '@' is a user name, not the host
            !authority.contains('@')
                && ["registry.npmjs.org", "registry.yarnpkg.com"].contains(&host)
        })
}

/// Whether `env` has what npm sets for the programs it runs; without it no npm name is public.
pub(crate) fn from_npm(env: &[(OsString, OsString)]) -> bool {
    [
        "npm_config_userconfig",
        "npm_config_globalconfig",
        "npm_config_local_prefix",
        "npm_execpath",
    ]
    .iter()
    .all(|name| {
        env.iter()
            .any(|(key, value)| key.eq_ignore_ascii_case(name) && !value.is_empty())
    })
}

fn is_registry(key: &str) -> bool {
    key == "registry" || (key.starts_with('@') && key.ends_with(":registry"))
}

fn layers(
    dir: &Path,
    env: impl IntoIterator<Item = (OsString, OsString)>,
) -> Option<HashMap<String, bool>> {
    let mut kept: HashMap<String, OsString> = HashMap::new();
    for (key, value) in env {
        let Some(key) = key.to_str().filter(|_| !value.is_empty()) else {
            continue;
        };
        let mut key = key.to_ascii_lowercase();
        if let Some(name) = key.strip_prefix("npm_config_") {
            key = name
                .char_indices()
                .map(|(i, c)| if c == '_' && i > 0 { '-' } else { c })
                .collect();
            let needed = ["scope", "userconfig", "globalconfig", "local-prefix"];
            if !is_registry(&key) && !needed.contains(&key.as_str()) {
                continue;
            }
        } else if key != "npm_execpath" {
            continue;
        }
        if kept
            .insert(key, value.clone())
            .is_some_and(|old| old != value)
        {
            return None;
        }
    }

    if kept.contains_key("scope") {
        return None;
    }
    let mut map = HashMap::new();
    for (key, value) in kept.iter().filter(|(key, _)| is_registry(key)) {
        let value = value.to_str().filter(|value| !value.contains("${"))?;
        map.insert(key.clone(), is_npmjs(value));
    }

    let path = |key: &str| kept.get(key).map(Path::new);
    let user = path("userconfig")?;
    let global = path("globalconfig")?;
    let prefix = path("local-prefix")?;
    let execpath = path("npm_execpath")?;
    if execpath.file_name()? != "npm-cli.js" {
        return None;
    }
    if fs::canonicalize(dir).ok()? != fs::canonicalize(prefix).ok()? {
        return None;
    }

    let builtin = execpath.parent()?.parent()?.join("npmrc");
    for file in [&dir.join(".npmrc"), user, global, &builtin] {
        match npm::read(file) {
            Err(ReadError::Missing) => {}
            Err(_) => return None,
            Ok(bytes) => {
                for (key, npmjs) in npmrc(&bytes)? {
                    map.entry(key).or_insert(npmjs);
                }
            }
        }
    }
    Some(map)
}

// values may hold credentials: none is kept or printed
fn npmrc(bytes: &[u8]) -> Option<HashMap<String, bool>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut map = HashMap::new();
    // npm's ini also breaks lines on a lone '\r'
    for line in text.split(['\r', '\n']).map(str::trim) {
        if line.is_empty() || line.starts_with([';', '#']) {
            continue;
        }
        if line.starts_with('[') {
            return None;
        }
        let (key, value) = line.split_once('=').unwrap_or((line, ""));
        let key = key.trim();
        if key.starts_with("//") {
            continue;
        }
        if !key.is_ascii() || key.contains(['"', '\'', '\\', '$', ';', '#']) {
            return None;
        }
        let key = key.strip_suffix("[]").unwrap_or(key);
        if key == "scope" {
            return None;
        }
        if is_registry(key) {
            if value.contains("${") {
                return None;
            }
            map.insert(key.to_owned(), is_npmjs(value));
        }
    }
    Some(map)
}

fn is_npmjs(value: &str) -> bool {
    let value = value.trim();
    let unquoted = ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(value);
    unquoted.trim_end_matches('/') == NPMJS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_name_needs_proof() {
        let plain = NpmName::for_test("a");
        assert_eq!(plain.public(false).unwrap().as_str(), "a");
        let scoped = NpmName::for_test("@s/n");
        assert_eq!(scoped.public(false), None);
        assert_eq!(scoped.public(true).unwrap().as_str(), "@s/n");
    }
}
