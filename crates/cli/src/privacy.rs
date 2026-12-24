//! Decides which names may be sent to the npm registry and to other providers.

use crate::npm::{self, Dependency, Origin, ReadError};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs;
use std::path::Path;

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

/// "registry" or "@scope:registry" -> is it npmjs. None: config unknown.
pub struct Registries(Option<HashMap<String, bool>>);

impl Registries {
    pub fn load(dir: &Path, env: impl IntoIterator<Item = (OsString, OsString)>) -> Self {
        Self(layers(dir, env))
    }

    /// Effective config in a stable order, for the cache fingerprint.
    pub(crate) fn key(&self) -> String {
        format!(
            "{:?}",
            self.0
                .as_ref()
                .map(|map| map.iter().collect::<BTreeMap<_, _>>())
        )
    }

    pub fn classify(&self, dep: &Dependency) -> Privacy {
        let configured = self.0.as_ref().map(|map| {
            dep.name
                .split_once('/')
                .and_then(|(scope, _)| map.get(&format!("{scope}:registry")))
                .or_else(|| map.get("registry"))
                .copied()
                .unwrap_or(true)
        });
        if dep.origin == Origin::Elsewhere || configured == Some(false) {
            Privacy::Private
        } else if dep.origin == Origin::Unproven || configured.is_none() {
            Privacy::Unknown
        } else {
            Privacy::Npm(NpmName(dep.name.clone()))
        }
    }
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
