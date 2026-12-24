//! Offline npm dependency discovery from package.json and the npm lockfile.

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

const MAX_BYTES: u64 = 32 * 1024 * 1024;
pub(crate) const OTHER_LOCKFILES: [&str; 4] =
    ["yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Prod,
    Dev,
    Optional,
    Peer,
}

/// Evidence only. `Npmjs` does not mean public: the registry config decides (SUC-007).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Npmjs,
    /// The lockfile names npmjs as the real download host.
    Fetched,
    /// From the configured registry, which the lockfile does not name.
    Configured,
    Elsewhere,
    Unproven,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    Missing,
    Unreadable,
    TooLarge,
    Invalid,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Gap {
    LockfileMissing,
    LockfileUnusable(ReadError),
    LockfileVersionUnsupported,
    OtherLockfile(&'static str),
    Workspaces,
    Drift(Vec<String>),
    InstalledUnknown,
    InstalledDiffers(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub name: String,
    pub alias: Option<String>,
    pub declared: Option<String>,
    pub version: Option<String>,
    pub kind: Kind,
    pub direct: bool,
    pub location: Option<String>,
    pub origin: Origin,
}

#[derive(Debug)]
pub struct Inventory {
    pub dependencies: Vec<Dependency>,
    pub gaps: Vec<Gap>,
}

// also used for packages[""]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Manifest {
    dependencies: Option<BTreeMap<String, String>>,
    dev_dependencies: Option<BTreeMap<String, String>>,
    optional_dependencies: Option<BTreeMap<String, String>>,
    peer_dependencies: Option<BTreeMap<String, String>>,
    workspaces: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Lockfile<'a> {
    lockfile_version: Option<u64>,
    #[serde(borrow)]
    packages: Option<BTreeMap<String, &'a RawValue>>,
    // version 1 only; v2 repeats it for npm 6 and it is ignored there
    #[serde(borrow)]
    dependencies: Option<BTreeMap<String, &'a RawValue>>,
}

#[derive(Deserialize)]
struct V1Entry {
    version: Option<String>,
    resolved: Option<Value>,
    #[serde(default)]
    bundled: bool,
    #[serde(default)]
    dev: bool,
    #[serde(default)]
    optional: bool,
    dependencies: Option<BTreeMap<String, V1Entry>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Entry {
    name: Option<String>,
    version: Option<String>,
    // Value because old lockfiles may hold `false`
    resolved: Option<Value>,
    #[serde(default)]
    link: bool,
    #[serde(default)]
    in_bundle: bool,
    #[serde(default)]
    dev: bool,
    #[serde(default)]
    optional: bool,
    #[serde(default)]
    dev_optional: bool,
    #[serde(default)]
    peer: bool,
}

pub(crate) type Declared = BTreeMap<String, (Kind, String)>;

pub fn discover(dir: &Path) -> Result<Inventory, ReadError> {
    let bytes = read(&dir.join("package.json"))?;
    let manifest: Manifest = parse(&bytes)?;

    let mut gaps: Vec<Gap> = OTHER_LOCKFILES
        .into_iter()
        .filter(|file| dir.join(file).exists())
        .map(Gap::OtherLockfile)
        .collect();
    if manifest.workspaces.is_some() {
        gaps.push(Gap::Workspaces);
    }

    let declared = declared(&manifest);

    let lock = match read(&dir.join("npm-shrinkwrap.json")) {
        Err(ReadError::Missing) => read(&dir.join("package-lock.json")),
        result => result,
    };
    let parsed = match lock {
        Ok(bytes) => parse_lock(&bytes),
        Err(ReadError::Missing) => Err(Gap::LockfileMissing),
        Err(error) => Err(Gap::LockfileUnusable(error)),
    };
    let locked = parsed.is_ok();
    let (mut dependencies, root) = parsed.unwrap_or_else(|gap| {
        gaps.push(gap);
        (Vec::new(), None)
    });

    // before mark_direct, which overwrites kind
    if locked {
        gaps.extend(installed_gap(dir, &dependencies));
    }

    let drift = mark_direct(&mut dependencies, &declared, root.as_ref());
    if locked && !drift.is_empty() {
        gaps.push(Gap::Drift(drift));
    }
    Ok(Inventory { dependencies, gaps })
}

/// Compares what npm installed with the project lockfile.
// ponytail: trusts npm's hidden lockfile; npm also checks folder mtimes, add if stale reports appear
fn installed_gap(dir: &Path, locked: &[Dependency]) -> Option<Gap> {
    let Ok((installed, _)) = read(&dir.join("node_modules/.package-lock.json"))
        .map_err(Gap::LockfileUnusable)
        .and_then(|bytes| parse_lock(&bytes))
    else {
        return Some(Gap::InstalledUnknown);
    };
    let mut installed: HashMap<Option<&str>, Option<&str>> = installed
        .iter()
        .map(|dep| (dep.location.as_deref(), dep.version.as_deref()))
        .collect();
    let mut differences = 0;
    for dep in locked {
        match installed.remove(&dep.location.as_deref()) {
            // a version may be unknown: a git entry, or a link target npm leaves out
            Some(version) => {
                if version
                    .zip(dep.version.as_deref())
                    .is_some_and(|(a, b)| a != b)
                {
                    differences += 1;
                }
            }
            None if dep.kind != Kind::Optional => differences += 1,
            None => {}
        }
    }
    differences += installed.len();
    (differences > 0).then_some(Gap::InstalledDiffers(differences))
}

pub(crate) fn read(path: &Path) -> Result<Vec<u8>, ReadError> {
    // checked before opening: a FIFO would block
    let metadata = fs::metadata(path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => ReadError::Missing,
        _ => ReadError::Unreadable,
    })?;
    if !metadata.is_file() {
        return Err(ReadError::Unreadable);
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| ReadError::Unreadable)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(ReadError::TooLarge);
    }
    if bytes.starts_with(b"\xef\xbb\xbf") {
        bytes.drain(..3);
    }
    Ok(bytes)
}

// serde's message is dropped: it can quote file content
fn parse<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, ReadError> {
    serde_json::from_slice(bytes).map_err(|_| ReadError::Invalid)
}

pub(crate) fn declared(m: &Manifest) -> Declared {
    // npm's order, later wins
    [
        (Kind::Peer, &m.peer_dependencies),
        (Kind::Prod, &m.dependencies),
        (Kind::Optional, &m.optional_dependencies),
        (Kind::Dev, &m.dev_dependencies),
    ]
    .into_iter()
    .flat_map(|(kind, map)| {
        map.iter()
            .flatten()
            .map(move |(name, spec)| (name.clone(), (kind, spec.clone())))
    })
    .collect()
}

/// (real name, range), or None when the spec is not a registry spec.
pub(crate) fn registry_spec<'a>(key: &'a str, spec: &'a str) -> Option<(&'a str, &'a str)> {
    let (name, range) = match spec.strip_prefix("npm:") {
        Some(rest) => {
            let (name, range) = match rest.rsplit_once('@') {
                Some((name, range)) if !name.is_empty() => (name, range),
                _ => (rest, ""),
            };
            // a URL with credentials must not end up in the name
            if !safe_name(name) {
                return None;
            }
            (name, range)
        }
        None => (key, spec),
    };
    // npm matches the archive suffix in any case
    let lower = range.to_ascii_lowercase();
    let local = range.contains([':', '/', '\\'])
        || range.starts_with('.')
        || [".tgz", ".tar.gz", ".tar"]
            .iter()
            .any(|suffix| lower.ends_with(suffix));
    (!local).then_some((name, range))
}

fn parse_lock(bytes: &[u8]) -> Result<(Vec<Dependency>, Option<Declared>), Gap> {
    let invalid = |_: ReadError| Gap::LockfileUnusable(ReadError::Invalid);
    let lockfile: Lockfile = parse(bytes).map_err(invalid)?;

    let packages = match lockfile.lockfile_version {
        Some(1) => {
            let mut entries = BTreeMap::new();
            for (key, raw) in lockfile.dependencies.unwrap_or_default() {
                let entry: V1Entry = parse(raw.get().as_bytes()).map_err(invalid)?;
                entries.insert(key, entry);
            }
            let mut dependencies = Vec::new();
            walk_v1("", entries, &mut dependencies, &mut 0)?;
            return Ok((dependencies, None));
        }
        Some(2 | 3) => lockfile
            .packages
            .ok_or(Gap::LockfileUnusable(ReadError::Invalid))?,
        _ => return Err(Gap::LockfileVersionUnsupported),
    };

    let mut root = None;
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    for (key, raw) in packages {
        let json = raw.get().as_bytes();
        if key.is_empty() {
            root = Some(declared(&parse(json).map_err(invalid)?));
        } else {
            entries.insert(key, parse(json).map_err(invalid)?);
        }
    }
    let targets: HashSet<&str> = entries
        .values()
        .filter(|entry| entry.link)
        .filter_map(|entry| entry.resolved.as_ref()?.as_str())
        .collect();

    let mut dependencies = Vec::new();
    let mut total = 0;
    for (key, entry) in &entries {
        let Some((_, local)) = key.rsplit_once("node_modules/") else {
            continue;
        };
        if targets.contains(key.as_str()) {
            continue;
        }
        let resolved = entry.resolved.as_ref().and_then(Value::as_str);
        let target = resolved
            .filter(|_| entry.link)
            .and_then(|path| entries.get(path));
        let name = target
            .and_then(|t| t.name.as_deref())
            .or(entry.name.as_deref())
            .unwrap_or(local);
        let version = target
            .and_then(|t| t.version.as_deref())
            .or(entry.version.as_deref());
        let alias = (local != name).then_some(local);
        charge(
            &mut total,
            [
                name.len(),
                alias.map_or(0, str::len),
                version.map_or(0, str::len),
                key.len(),
            ],
        )?;
        dependencies.push(Dependency {
            name: name.to_owned(),
            alias: alias.map(str::to_owned),
            declared: None,
            version: version.map(str::to_owned),
            kind: if entry.optional || entry.dev_optional {
                Kind::Optional
            } else if entry.dev {
                Kind::Dev
            } else if entry.peer {
                Kind::Peer
            } else {
                Kind::Prod
            },
            direct: false,
            location: Some(key.clone()),
            origin: if entry.link {
                Origin::Elsewhere
            } else {
                origin(name, version, resolved, entry.in_bundle)
            },
        });
    }
    Ok((dependencies, root))
}

/// Bytes of name + alias + version + location copied into the inventory, shared by v1 and v2/v3.
pub(crate) fn charge(total: &mut usize, parts: [usize; 4]) -> Result<(), Gap> {
    *total = parts.into_iter().fold(*total, usize::saturating_add);
    if *total > MAX_BYTES as usize {
        return Err(Gap::LockfileUnusable(ReadError::TooLarge));
    }
    Ok(())
}

fn walk_v1(
    prefix: &str,
    entries: BTreeMap<String, V1Entry>,
    out: &mut Vec<Dependency>,
    total: &mut usize,
) -> Result<(), Gap> {
    for (key, entry) in entries {
        let resolved = entry.resolved.as_ref().and_then(Value::as_str);
        let version = entry.version.as_deref();
        // checked parts only: a URL after "npm:" must not end up in the name
        let aliased = version
            .and_then(|v| v.strip_prefix("npm:")?.rsplit_once('@'))
            .filter(|(name, version)| safe_name(name) && safe_version(version));
        let (name, version, origin) = match (aliased, version) {
            (Some((name, version)), _) => (
                name,
                Some(version),
                origin(name, Some(version), resolved, entry.bundled),
            ),
            // may be a URL with credentials
            (None, Some(v)) if v.contains(':') => (key.as_str(), None, Origin::Elsewhere),
            _ => (
                key.as_str(),
                version,
                origin(&key, version, resolved, entry.bundled),
            ),
        };
        let alias = (key != name).then_some(key.as_str());
        charge(
            total,
            [
                name.len(),
                alias.map_or(0, str::len),
                version.map_or(0, str::len),
                prefix.len() + "node_modules/".len() + key.len(),
            ],
        )?;
        let location = format!("{prefix}node_modules/{key}");
        out.push(Dependency {
            name: name.to_owned(),
            alias: alias.map(str::to_owned),
            declared: None,
            version: version.map(str::to_owned),
            kind: if entry.optional {
                Kind::Optional
            } else if entry.dev {
                Kind::Dev
            } else {
                Kind::Prod
            },
            direct: false,
            location: Some(location.clone()),
            origin,
        });
        // serde_json's 128-level limit bounds the depth
        if let Some(children) = entry.dependencies {
            walk_v1(&format!("{location}/"), children, out, total)?;
        }
    }
    Ok(())
}

fn origin(name: &str, version: Option<&str>, resolved: Option<&str>, bundled: bool) -> Origin {
    let Some(resolved) = resolved else {
        return Origin::Unproven;
    };
    let host = resolved
        .strip_prefix("https://")
        .or_else(|| resolved.strip_prefix("http://"))
        .and_then(|rest| rest.split(['/', '?', '#']).next());
    if host != Some("registry.npmjs.org") {
        return Origin::Elsewhere;
    }
    let Some(version) = version else {
        return Origin::Unproven;
    };
    let base = name.split_once('/').map_or(name, |(_, base)| base);
    if bundled
        || !safe_name(name)
        || !safe_version(version)
        || resolved != format!("https://registry.npmjs.org/{name}/-/{base}-{version}.tgz")
    {
        return Origin::Unproven;
    }
    Origin::Npmjs
}

pub(crate) fn safe_name(name: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && !p.starts_with('.')
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._~".contains(c))
    };
    name.len() <= 214
        && match name.strip_prefix('@') {
            Some(scoped) => scoped
                .split_once('/')
                .is_some_and(|(scope, base)| part(scope) && part(base)),
            None => part(name),
        }
}

pub(crate) fn safe_version(version: &str) -> bool {
    !version.is_empty()
        && version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-+".contains(c))
}

/// Marks or adds the direct dependencies and returns the names that drifted from the lockfile.
fn mark_direct(
    deps: &mut Vec<Dependency>,
    declared: &Declared,
    root: Option<&Declared>,
) -> Vec<String> {
    let index: HashMap<String, usize> = deps
        .iter()
        .enumerate()
        .filter_map(|(i, dep)| Some((dep.location.clone()?, i)))
        .collect();
    let mut drift = BTreeSet::new();
    if let Some(root) = root {
        drift.extend(
            declared
                .iter()
                .filter(|(key, value)| root.get(*key) != Some(*value))
                .map(|(key, _)| key.clone()),
        );
        drift.extend(
            root.keys()
                .filter(|key| !declared.contains_key(*key))
                .cloned(),
        );
    }

    for (key, (kind, spec)) in declared {
        let registry = registry_spec(key, spec);
        let range = registry.map(|(_, range)| range.to_owned());
        let found = index
            .get(&format!("node_modules/{key}"))
            .and_then(|&i| deps.get_mut(i));
        if let Some(dep) = found {
            dep.direct = true;
            dep.kind = *kind;
            dep.declared = range;
            if registry.is_none() {
                dep.origin = Origin::Elsewhere;
            }
            continue;
        }
        let name = registry.map_or(key.as_str(), |(name, _)| name);
        deps.push(Dependency {
            name: name.to_owned(),
            alias: (key != name).then(|| key.clone()),
            declared: range,
            version: None,
            kind: *kind,
            direct: true,
            location: None,
            origin: if registry.is_some() {
                Origin::Unproven
            } else {
                Origin::Elsewhere
            },
        });
        if !matches!(kind, Kind::Optional | Kind::Peer) {
            drift.insert(key.clone());
        }
    }
    drift.into_iter().collect()
}
