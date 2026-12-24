//! Offline dependency discovery from package.json and the project's lockfile.

use crate::lockfiles::{self, Direct, Locked};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 32 * 1024 * 1024;
pub(crate) const LOCKFILES: [&str; 6] = [
    "npm-shrinkwrap.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb", // binary: never read
];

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
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Manifest {
    dependencies: Option<BTreeMap<String, String>>,
    dev_dependencies: Option<BTreeMap<String, String>>,
    optional_dependencies: Option<BTreeMap<String, String>>,
    peer_dependencies: Option<BTreeMap<String, String>>,
    workspaces: Option<IgnoredAny>,
    // Value: a wrong type must not fail the whole manifest
    package_manager: Option<Value>,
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

/// The folder that holds the lockfile: `dir`, or the root of the workspace it belongs to.
pub fn root(dir: &Path) -> PathBuf {
    let locked = |dir: &Path| LOCKFILES.iter().any(|file| present(dir, file));
    let repository = |dir: &Path| dir.join(".git").exists();
    let workspaces = |dir: &Path| {
        dir.join("pnpm-workspace.yaml").is_file()
            || read(&dir.join("package.json"))
                .and_then(|bytes| parse::<Manifest>(&bytes).map(|m| m.workspaces.is_some()))
                .unwrap_or(false)
    };
    if !locked(dir) && !repository(dir) {
        for above in dir.ancestors().skip(1) {
            if locked(above) && workspaces(above) && member(above, dir) {
                return above.to_owned();
            }
            if repository(above) {
                break;
            }
        }
    }
    dir.to_owned()
}

/// Whether the workspace at `above` has `dir`, or the package it is in, as a member.
fn member(above: &Path, dir: &Path) -> bool {
    let package = dir
        .ancestors()
        .take_while(|folder| folder.starts_with(above))
        .find(|folder| present(folder, "package.json"));
    let Some(path) = package.and_then(|folder| folder.strip_prefix(above).ok()) else {
        return false;
    };
    if path.as_os_str().is_empty() {
        return true;
    }
    let parts: Option<Vec<_>> = path.iter().map(|part| part.to_str()).collect();
    // pnpm may keep no package.json at the root
    let manifest = read(&above.join("package.json"))
        .and_then(|bytes| parse::<Manifest>(&bytes))
        .unwrap_or_default();
    parts
        .zip(lockfile(above, &manifest))
        .is_some_and(|(parts, file)| {
            read(&above.join(file))
                .is_ok_and(|bytes| lockfiles::names_member(file, &bytes, &parts.join("/")))
        })
}

/// An unreadable file counts: it must not be skipped for another one.
fn present(dir: &Path, file: &str) -> bool {
    !matches!(fs::metadata(dir.join(file)), Err(error) if error.kind() == ErrorKind::NotFound)
}

/// The lockfile to read: the one of the declared package manager, else the first found.
fn lockfile(dir: &Path, manifest: &Manifest) -> Option<&'static str> {
    let npm = ["npm-shrinkwrap.json", "package-lock.json"]
        .into_iter()
        .find(|file| present(dir, file));
    let found: Vec<(&str, &'static str)> = [
        ("npm", npm),
        ("yarn", Some("yarn.lock")),
        ("pnpm", Some("pnpm-lock.yaml")),
        ("bun", Some("bun.lock")),
    ]
    .into_iter()
    .filter_map(|(manager, file)| Some((manager, file.filter(|file| present(dir, file))?)))
    .collect();
    let preferred = manifest
        .package_manager
        .as_ref()
        .and_then(Value::as_str)
        .and_then(|value| value.split('@').next());
    found
        .iter()
        .find(|(manager, _)| Some(*manager) == preferred)
        .or_else(|| found.first())
        .map(|(_, file)| *file)
}

/// Whether npm's own lockfile is the one that would be read.
pub(crate) fn npm_locked(dir: &Path) -> bool {
    read(&dir.join("package.json"))
        .and_then(|bytes| parse::<Manifest>(&bytes))
        .is_ok_and(|manifest| {
            matches!(
                lockfile(dir, &manifest),
                Some("npm-shrinkwrap.json" | "package-lock.json")
            )
        })
}

/// The inventory of one lockfile, and whether its format leaves workspaces out.
fn read_lock(dir: &Path, file: &str, declared: &Declared) -> Result<(Locked, bool), Gap> {
    let bytes = read(&dir.join(file)).map_err(Gap::LockfileUnusable)?;
    match file {
        "yarn.lock" => {
            let locked = lockfiles::yarn(&bytes, declared)?;
            let berry = bytes
                .split(|&byte| byte == b'\n')
                .any(|line| line.trim_ascii_end() == b"__metadata:");
            Ok((locked, !berry))
        }
        "pnpm-lock.yaml" => Ok((lockfiles::pnpm(&bytes)?, false)),
        "bun.lock" => Ok((lockfiles::bun(&bytes)?, false)),
        _ => parse_lock(&bytes),
    }
}

pub fn discover(dir: &Path) -> Result<Inventory, ReadError> {
    let bytes = read(&dir.join("package.json"))?;
    let manifest: Manifest = parse(&bytes)?;
    let declared = declared(&manifest);
    let chosen = lockfile(dir, &manifest);
    let npm = matches!(chosen, Some("npm-shrinkwrap.json" | "package-lock.json"));

    let mut gaps: Vec<Gap> = LOCKFILES
        .into_iter()
        .filter(|&file| {
            Some(file) != chosen
                // npm itself ignores it next to a shrinkwrap
                && !(file == "package-lock.json" && chosen == Some("npm-shrinkwrap.json"))
                && present(dir, file)
        })
        .map(Gap::OtherLockfile)
        .collect();

    let parsed = match chosen {
        Some(file) => read_lock(dir, file, &declared),
        None => Err(Gap::LockfileMissing),
    };
    let locked = parsed.is_ok();
    let (parsed, old) = parsed.unwrap_or_else(|gap| {
        gaps.push(gap);
        Default::default()
    });
    let Locked {
        deps: mut dependencies,
        mut direct,
        root,
    } = parsed;
    if old && manifest.workspaces.is_some() {
        gaps.push(Gap::Workspaces);
    }

    // before marking, which overwrites kind
    if locked && npm {
        gaps.extend(installed_gap(dir, &dependencies));
    } else if locked {
        gaps.push(Gap::InstalledUnknown);
    }

    let mut drift = BTreeSet::new();
    if npm || !locked {
        drift.extend(mark_direct(&mut dependencies, &declared, root.as_ref()));
        if !npm || manifest.workspaces.is_none() {
            direct.clear();
        }
    } else if let Some(root) = &root {
        // peers are left out: pnpm may add them to what the project lists
        let peer = |key: &String| matches!(declared.get(key), Some((Kind::Peer, _)));
        drift.extend(
            declared
                .iter()
                .filter(|(key, value)| !peer(key) && root.get(*key) != Some(*value))
                .map(|(key, _)| key.clone()),
        );
        drift.extend(
            root.keys()
                .filter(|key| !declared.contains_key(*key))
                .cloned(),
        );
        direct.extend(
            declared
                .iter()
                .filter(|(key, _)| !root.contains_key(*key))
                .map(|(key, (kind, spec))| Direct {
                    key: key.clone(),
                    kind: *kind,
                    spec: spec.clone(),
                    at: None,
                }),
        );
    }
    if let Err(gap) = mark(&mut dependencies, direct, &mut drift) {
        gaps.push(gap);
    }
    if locked && !drift.is_empty() {
        gaps.push(Gap::Drift(drift.into_iter().collect()));
    }
    Ok(Inventory { dependencies, gaps })
}

/// Marks or adds what the lockfile's parser found to be direct.
fn mark(
    deps: &mut Vec<Dependency>,
    direct: Vec<Direct>,
    drift: &mut BTreeSet<String>,
) -> Result<(), Gap> {
    let mut seen = HashSet::new();
    let mut total = 0;
    for Direct {
        key,
        kind,
        spec,
        at,
    } in direct
    {
        let registry = registry_spec(&key, &spec);
        let range = registry.map(|(_, range)| range.to_owned());
        let alias = |name: &str| (key != name).then(|| key.clone());
        let Some((at, dep)) = at.and_then(|at| Some((at, deps.get_mut(at)?))) else {
            if !matches!(kind, Kind::Optional | Kind::Peer) {
                drift.insert(key.clone());
            }
            if seen.insert((None, format!("{key}@{spec}"))) {
                let name = registry.map_or(key.as_str(), |(name, _)| name);
                deps.push(Dependency {
                    name: name.to_owned(),
                    alias: alias(name),
                    declared: range,
                    version: None,
                    kind,
                    direct: true,
                    location: None,
                    origin: if registry.is_some() {
                        Origin::Unproven
                    } else {
                        Origin::Elsewhere
                    },
                });
            }
            continue;
        };
        if !dep.direct {
            dep.direct = true;
            dep.kind = kind;
            dep.alias = alias(&dep.name);
            dep.declared = range;
            // a catalog: range is the workspace's, the lockfile still says where from
            if registry.is_none() && !spec.starts_with("catalog:") {
                dep.origin = Origin::Elsewhere;
            }
        } else if dep.declared == range {
            if kind != Kind::Dev && dep.kind == Kind::Dev {
                dep.kind = kind;
            }
        } else if seen.insert((Some(at), range.clone().unwrap_or_default())) {
            // another workspace asks for another range
            let mut again = Dependency {
                name: dep.name.clone(),
                alias: alias(&dep.name),
                declared: range,
                version: dep.version.clone(),
                kind,
                direct: true,
                // the place is already listed
                location: None,
                origin: dep.origin,
            };
            if registry.is_none() && !spec.starts_with("catalog:") {
                again.origin = Origin::Elsewhere;
            }
            charge(
                &mut total,
                [
                    again.name.len(),
                    again.alias.as_ref().map_or(0, String::len),
                    again.version.as_ref().map_or(0, String::len),
                    0,
                ],
            )?;
            deps.push(again);
        }
    }
    Ok(())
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
        .deps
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

/// `direct` holds what workspace members ask for. True: a version 1 lockfile.
pub(crate) fn parse_lock(bytes: &[u8]) -> Result<(Locked, bool), Gap> {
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
            let locked = Locked {
                deps: dependencies,
                ..Locked::default()
            };
            return Ok((locked, true));
        }
        Some(2 | 3) => lockfile
            .packages
            .ok_or(Gap::LockfileUnusable(ReadError::Invalid))?,
        _ => return Err(Gap::LockfileVersionUnsupported),
    };

    let mut root = None;
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    let mut members = Vec::new();
    for (key, raw) in packages {
        let json = raw.get().as_bytes();
        if key.is_empty() {
            root = Some(declared(&parse(json).map_err(invalid)?));
        } else {
            // a workspace member; "../" is a local package outside the project
            if !key.contains("node_modules/") && !key.starts_with("..") {
                let manifest: Manifest = parse(json).map_err(invalid)?;
                members.push((key.clone(), declared(&manifest)));
            }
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
    let direct = member_direct(&dependencies, members, &mut total)?;
    let locked = Locked {
        deps: dependencies,
        direct,
        root,
    };
    Ok((locked, false))
}

/// Finds each member's dependencies where Node would: its own folder, then the ones above.
fn member_direct(
    deps: &[Dependency],
    members: Vec<(String, Declared)>,
    total: &mut usize,
) -> Result<Vec<Direct>, Gap> {
    let index: HashMap<&str, usize> = deps
        .iter()
        .enumerate()
        .filter_map(|(i, dep)| Some((dep.location.as_deref()?, i)))
        .collect();
    let mut direct = Vec::new();
    for (member, declared) in members {
        for (key, (kind, spec)) in declared {
            let mut folder = Some(member.as_str());
            let mut at = None;
            while at.is_none() {
                let path = match folder {
                    Some(folder) => format!("{folder}/node_modules/{key}"),
                    None => format!("node_modules/{key}"),
                };
                // also bounds the work a deep member path can cause
                charge(total, [path.len(), spec.len(), 0, 0])?;
                at = index.get(path.as_str()).copied();
                if folder.is_none() {
                    break;
                }
                folder = folder.and_then(|f| f.rsplit_once('/')).map(|(up, _)| up);
            }
            direct.push(Direct {
                key,
                kind,
                spec,
                at,
            });
        }
    }
    Ok(direct)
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
