//! Offline parsers for the Yarn, pnpm and Bun lockfiles.
// Release builds abort on panic: nothing here indexes or slices unchecked.

use crate::npm::{
    Declared, Dependency, Gap, Kind, Manifest, Origin, ReadError, charge, declared as sections,
    registry_spec, safe_name, safe_version,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

const YARN_HOSTS: [&str; 2] = ["registry.yarnpkg.com", "registry.npmjs.org"];
const INVALID: Gap = Gap::LockfileUnusable(ReadError::Invalid);

#[derive(Debug)]
pub(crate) struct Direct {
    pub(crate) key: String,
    pub(crate) kind: Kind,
    pub(crate) spec: String,
    /// None: not in the lockfile.
    pub(crate) at: Option<usize>,
}

#[derive(Debug, Default)]
pub(crate) struct Locked {
    pub(crate) deps: Vec<Dependency>,
    pub(crate) direct: Vec<Direct>,
    pub(crate) root: Option<Declared>,
}

#[derive(Default)]
struct Builder {
    out: Locked,
    total: usize,
}

impl Builder {
    /// `key` is what the project calls it, `location` the lockfile's own key.
    fn dep(
        &mut self,
        name: &str,
        key: &str,
        version: Option<&str>,
        location: &str,
        mut origin: Origin,
    ) -> Result<usize, Gap> {
        // may be a URL with credentials
        let clean = |text: &str| !text.contains("//") && !text.contains("%2F%2F");
        let name = if safe_name(name) || (clean(name) && !name.contains(':')) {
            name
        } else {
            "unnamed"
        };
        let key = if clean(key) { key } else { name };
        let location = if clean(location) { location } else { name };
        let version = version.filter(|v| {
            let plain = !v.contains([':', '/']);
            if !plain {
                origin = Origin::Elsewhere;
            }
            plain
        });
        if matches!(origin, Origin::Fetched | Origin::Configured)
            && !(safe_name(name) && version.is_some_and(safe_version))
        {
            origin = Origin::Unproven;
        }
        let alias = (key != name).then_some(key);
        charge(
            &mut self.total,
            [
                name.len(),
                alias.map_or(0, str::len),
                version.map_or(0, str::len),
                location.len(),
            ],
        )?;
        self.out.deps.push(Dependency {
            name: name.to_owned(),
            alias: alias.map(str::to_owned),
            declared: None,
            version: version.map(str::to_owned),
            kind: Kind::Prod,
            direct: false,
            location: Some(location.to_owned()),
            origin,
        });
        Ok(self.out.deps.len() - 1)
    }

    /// `member`: length of the workspace name used to look `key` up.
    fn direct(
        &mut self,
        key: &str,
        kind: Kind,
        spec: &str,
        at: Option<usize>,
        member: usize,
    ) -> Result<(), Gap> {
        charge(&mut self.total, [key.len(), spec.len(), member, 0])?;
        self.out.direct.push(Direct {
            key: key.to_owned(),
            kind,
            spec: spec.to_owned(),
            at,
        });
        Ok(())
    }
}

/// "name@rest", split at the first '@' that does not start a scope.
fn split(text: &str) -> Option<(&str, &str)> {
    let at = text.get(1..)?.find('@')? + 1;
    Some((text.get(..at)?, text.get(at + 1..)?))
}

fn exact(url: &str, host: &str, name: &str, version: &str) -> bool {
    let base = name.split_once('/').map_or(name, |(_, base)| base);
    url == format!("https://{host}/{name}/-/{base}-{version}.tgz")
}

struct Line<'a> {
    indent: usize,
    key: &'a str,
    value: &'a str,
}

fn unquote(text: &str) -> &str {
    ['"', '\'']
        .into_iter()
        .find_map(|q| text.strip_prefix(q)?.strip_suffix(q))
        .unwrap_or(text)
}

/// The closing quote of a string that opened just before `text`.
fn closing(text: &str, quote: char) -> Option<usize> {
    let mut escaped = false;
    text.char_indices()
        .find(|&(_, c)| {
            let found = c == quote && !escaped;
            escaped = c == '\\' && !escaped;
            found
        })
        .map(|(i, _)| i)
}

/// The "key: value" lines of the YAML that Yarn and pnpm write; anything else is skipped.
fn lines(text: &str) -> impl Iterator<Item = Line<'_>> {
    text.lines().filter_map(|line| {
        let body = line.trim_start_matches(' ');
        let indent = line.len() - body.len();
        let body = body.trim_end();
        if body.starts_with(['#', '-', ':']) {
            return None;
        }
        let long = body.strip_prefix("? ");
        let body = long.unwrap_or(body);
        let (key, rest) = match body.chars().next()? {
            quote @ ('"' | '\'') => {
                let inner = body.get(1..)?;
                let end = closing(inner, quote)?;
                let rest = inner.get(end + 1..)?;
                let value = match rest.strip_prefix(':') {
                    Some(value) => value,
                    None if rest.is_empty() && long.is_some() => rest,
                    None => return None,
                };
                (inner.get(..end)?, value)
            }
            _ => match body.split_once(": ") {
                Some(pair) => pair,
                None => match body.strip_suffix(':') {
                    Some(key) => (key, ""),
                    None => (long?, ""),
                },
            },
        };
        Some(Line {
            indent,
            key,
            value: unquote(rest.trim()),
        })
    })
}

pub(crate) fn yarn(bytes: &[u8], declared: &Declared) -> Result<Locked, Gap> {
    let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?;
    let mut builder = Builder::default();
    let mut patterns: HashMap<&str, usize> = HashMap::new();
    if text.lines().any(|line| line.trim_end() == "__metadata:") {
        berry(text, &mut builder, &mut patterns)?;
    } else if text
        .lines()
        .any(|line| line.trim_end() == "# yarn lockfile v1")
    {
        classic(text, &mut builder, &mut patterns)?;
    } else {
        return Err(Gap::LockfileVersionUnsupported);
    }
    for (key, (kind, spec)) in declared {
        // a sibling workspace, not a package
        if spec.starts_with("workspace:") {
            continue;
        }
        let at = patterns
            .get(format!("{key}@{spec}").as_str())
            .or_else(|| patterns.get(format!("{key}@npm:{spec}").as_str()))
            .copied();
        builder.direct(key, *kind, spec, at, 0)?;
    }
    Ok(builder.out)
}

#[derive(Default)]
struct Classic<'a> {
    header: &'a str,
    version: Option<&'a str>,
    resolved: Option<&'a str>,
}

fn classic<'a>(
    text: &'a str,
    builder: &mut Builder,
    patterns: &mut HashMap<&'a str, usize>,
) -> Result<(), Gap> {
    let mut entry = Classic::default();
    for line in text.lines().map(str::trim_end) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            classic_entry(&entry, builder, patterns)?;
            entry = Classic {
                header: line.strip_suffix(':').unwrap_or_default(),
                ..Classic::default()
            };
        } else if let Some(version) = line.strip_prefix("  version ") {
            entry.version = Some(unquote(version));
        } else if let Some(resolved) = line.strip_prefix("  resolved ") {
            entry.resolved = Some(unquote(resolved));
        }
    }
    classic_entry(&entry, builder, patterns)
}

fn classic_entry<'a>(
    entry: &Classic<'a>,
    builder: &mut Builder,
    patterns: &mut HashMap<&'a str, usize>,
) -> Result<(), Gap> {
    let names: Vec<&str> = entry.header.split(", ").map(unquote).collect();
    let Some((key, _)) = names.first().and_then(|first| split(first)) else {
        // the initial entry, before the first header
        return if entry.header.is_empty() {
            Ok(())
        } else {
            Err(INVALID)
        };
    };
    let mut real = None;
    let (mut local, mut disagree) = (false, false);
    for (name, range) in names.iter().filter_map(|pattern| split(pattern)) {
        match registry_spec(name, range) {
            Some((name, _)) => disagree |= *real.get_or_insert(name) != name,
            None => local = true,
        }
    }
    let name = real.unwrap_or(key);
    let url = entry
        .resolved
        .map(|url| url.split_once('#').map_or(url, |(url, _)| url))
        .filter(|url| !url.is_empty());
    let origin = match (url, entry.version) {
        _ if local => Origin::Elsewhere,
        _ if disagree => Origin::Unproven,
        (None, _) => Origin::Unproven,
        (Some(url), Some(version))
            if YARN_HOSTS
                .iter()
                .any(|host| exact(url, host, name, version)) =>
        {
            Origin::Fetched
        }
        (Some(_), None) => Origin::Unproven,
        _ => Origin::Elsewhere,
    };
    let at = builder.dep(
        name,
        key,
        entry.version,
        names.first().unwrap_or(&key),
        origin,
    )?;
    patterns.extend(names.iter().map(|pattern| (*pattern, at)));
    Ok(())
}

#[derive(Default)]
struct Berry<'a> {
    header: &'a str,
    version: Option<&'a str>,
    resolution: Option<&'a str>,
    dependencies: Vec<(&'a str, &'a str)>,
}

fn berry<'a>(
    text: &'a str,
    builder: &mut Builder,
    patterns: &mut HashMap<&'a str, usize>,
) -> Result<(), Gap> {
    let mut entry = Berry::default();
    let mut members = Vec::new();
    let mut inside = false; // the dependencies block
    for line in lines(text) {
        match line.indent {
            0 => {
                berry_entry(&entry, builder, patterns, &mut members)?;
                entry = Berry {
                    header: line.key,
                    ..Berry::default()
                };
            }
            2 => {
                inside = line.key == "dependencies";
                match line.key {
                    "version" => entry.version = Some(line.value),
                    "resolution" => entry.resolution = Some(line.value),
                    _ => {}
                }
            }
            4 if inside => entry.dependencies.push((line.key, line.value)),
            _ => {}
        }
    }
    berry_entry(&entry, builder, patterns, &mut members)?;
    for (key, spec) in members {
        if spec.starts_with("workspace:") {
            continue;
        }
        // "npm:^1" is a range, "npm:name@^1" an alias
        let spec = spec
            .strip_prefix("npm:")
            .filter(|rest| rest.rfind('@').is_none_or(|at| at == 0))
            .unwrap_or(spec);
        let at = patterns
            .get(format!("{key}@{spec}").as_str())
            .or_else(|| patterns.get(format!("{key}@npm:{spec}").as_str()))
            .copied();
        builder.direct(key, Kind::Prod, spec, at, 0)?;
    }
    Ok(())
}

fn berry_entry<'a>(
    entry: &Berry<'a>,
    builder: &mut Builder,
    patterns: &mut HashMap<&'a str, usize>,
    members: &mut Vec<(&'a str, &'a str)>,
) -> Result<(), Gap> {
    if entry.header.is_empty() || entry.header == "__metadata" {
        return Ok(());
    }
    let first = entry.header.split(", ").next().unwrap_or_default();
    let Some((key, _)) = split(first) else {
        return Err(INVALID);
    };
    let resolution = entry.resolution.and_then(split);
    let (name, version, origin) = match resolution {
        Some((_, rest)) if rest.starts_with("workspace:") => {
            // the root's own come from package.json
            if rest != "workspace:." {
                members.extend_from_slice(&entry.dependencies);
            }
            return Ok(());
        }
        Some((_, rest)) if rest.contains("builtin<compat/") => return Ok(()),
        Some((name, rest)) => match rest.strip_prefix("npm:") {
            Some(version) => match version.split_once("::") {
                Some((version, _)) => (name, Some(version), Origin::Elsewhere),
                None => (name, Some(version), Origin::Configured),
            },
            None => (name, entry.version, Origin::Elsewhere),
        },
        None => (key, entry.version, Origin::Unproven),
    };
    let at = builder.dep(name, key, version, first, origin)?;
    patterns.extend(entry.header.split(", ").map(|pattern| (pattern, at)));
    Ok(())
}

struct Importer<'a> {
    root: bool,
    key: &'a str,
    kind: Kind,
    spec: &'a str,
    version: &'a str,
}

pub(crate) fn pnpm(bytes: &[u8]) -> Result<Locked, Gap> {
    let text = std::str::from_utf8(bytes).map_err(|_| INVALID)?;
    // the first document may describe pnpm itself
    let mut start = 0;
    let mut end = 0;
    for line in text.split_inclusive('\n') {
        end += line.len();
        if line.trim_end() == "---" {
            start = end;
        }
    }
    let text = text.get(start..).unwrap_or_default();
    let version = lines(text).find(|line| line.indent == 0 && line.key == "lockfileVersion");
    if text.starts_with('{') || version.is_none_or(|line| line.value != "9.0") {
        return Err(Gap::LockfileVersionUnsupported);
    }

    let mut builder = Builder::default();
    let mut index = HashMap::new();
    let mut importers: Vec<Importer> = Vec::new();
    let mut package: Option<(&str, &str)> = None; // key, resolution
    let mut section = "";
    let (mut root, mut kind, mut key) = (false, None, "");
    for line in lines(text) {
        if line.indent <= 2
            && let Some((key, resolution)) = package.take()
        {
            pnpm_package(key, resolution, &mut builder, &mut index)?;
        }
        match (section, line.indent) {
            (_, 0) => section = line.key,
            ("packages", 2) => package = Some((line.key, "")),
            ("packages", 4) if line.key == "resolution" => {
                if let Some((_, resolution)) = &mut package {
                    *resolution = line.value;
                }
            }
            ("importers", 2) => (root, kind, key) = (line.key == ".", None, ""),
            ("importers", 4) => {
                kind = match line.key {
                    "dependencies" => Some(Kind::Prod),
                    "devDependencies" => Some(Kind::Dev),
                    "optionalDependencies" => Some(Kind::Optional),
                    _ => None,
                };
                key = "";
            }
            ("importers", 6) => {
                key = line.key;
                if let Some(kind) = kind {
                    importers.push(Importer {
                        root,
                        key,
                        kind,
                        spec: "",
                        version: "",
                    });
                }
            }
            ("importers", 8) if kind.is_some() && !key.is_empty() => {
                if let Some(importer) = importers.last_mut() {
                    match line.key {
                        "specifier" => importer.spec = line.value,
                        "version" => importer.version = line.value,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if let Some((key, resolution)) = package {
        pnpm_package(key, resolution, &mut builder, &mut index)?;
    }

    let mut declared = Declared::new();
    // the order of npm::declared: later wins
    let rank = |kind: Kind| match kind {
        Kind::Dev => 2,
        Kind::Optional => 1,
        _ => 0,
    };
    for importer in importers {
        let Importer {
            key, kind, spec, ..
        } = importer;
        let version = importer
            .version
            .split_once('(')
            .map_or(importer.version, |(version, _)| version);
        if importer.root
            && declared
                .get(key)
                .is_none_or(|(old, _)| rank(kind) >= rank(*old))
        {
            declared.insert(key.to_owned(), (kind, spec.to_owned()));
        }
        let full = format!("{key}@{version}");
        let at = if version.starts_with(|c: char| c.is_ascii_digit()) {
            index.get(&full)
        } else {
            index.get(version).or_else(|| index.get(&full))
        };
        let mut at = at.copied();
        if at.is_none() && (version.starts_with("link:") || version.starts_with("file:")) {
            at = Some(builder.dep(key, key, None, key, Origin::Elsewhere)?);
        }
        builder.direct(key, kind, spec, at, 0)?;
    }
    builder.out.root = Some(declared);
    Ok(builder.out)
}

fn pnpm_package(
    key: &str,
    resolution: &str,
    builder: &mut Builder,
    index: &mut HashMap<String, usize>,
) -> Result<(), Gap> {
    let Some((name, version)) = split(key) else {
        return Err(INVALID);
    };
    let fields: Option<BTreeMap<&str, &str>> = resolution
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
        .map(|inner| {
            inner
                .split(", ")
                .filter_map(|field| field.split_once(": "))
                .map(|(field, value)| (field, unquote(value)))
                .collect()
        });
    let origin = match fields {
        None => Origin::Unproven,
        Some(fields)
            if ["type", "repo", "directory"]
                .iter()
                .any(|field| fields.contains_key(field)) =>
        {
            Origin::Elsewhere
        }
        Some(fields) => match fields.get("tarball") {
            Some(url) if exact(url, "registry.npmjs.org", name, version) => Origin::Fetched,
            Some(_) => Origin::Elsewhere,
            None if name.starts_with("@jsr/") => Origin::Elsewhere,
            None if fields.contains_key("integrity") => Origin::Configured,
            None => Origin::Unproven,
        },
    };
    let at = builder.dep(name, name, Some(version), key, origin)?;
    index.insert(key.to_owned(), at);
    Ok(())
}

/// Whether the lockfile lists a workspace at `path`. Yarn 1 lists none, so any counts.
pub(crate) fn names_member(file: &str, bytes: &[u8], path: &str) -> bool {
    if file == "bun.lock" {
        return serde_json::from_slice::<BunLock>(&strip_commas(bytes))
            .is_ok_and(|lock| lock.workspaces.contains_key(path));
    }
    if matches!(file, "package-lock.json" | "npm-shrinkwrap.json") {
        return serde_json::from_slice::<Value>(bytes)
            .is_ok_and(|lock| lock.get("packages").and_then(|all| all.get(path)).is_some());
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if file == "pnpm-lock.yaml" {
        let mut section = "";
        return lines(text).any(|line| {
            if line.indent == 0 {
                section = line.key;
            }
            section == "importers" && line.indent == 2 && line.key == path
        });
    }
    if text.lines().any(|line| line.trim_end() == "__metadata:") {
        return lines(text).any(|line| {
            line.key == "resolution"
                && split(line.value)
                    .is_some_and(|(_, rest)| rest.strip_prefix("workspace:") == Some(path))
        });
    }
    text.lines()
        .any(|line| line.trim_end() == "# yarn lockfile v1")
}

/// Bun writes JSON with trailing commas.
fn strip_commas(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let (mut string, mut escaped) = (false, false);
    for (i, &byte) in bytes.iter().enumerate() {
        if string {
            string = escaped || byte != b'"';
            escaped = !escaped && byte == b'\\';
        } else if byte == b'"' {
            string = true;
        } else if byte == b','
            && bytes
                .iter()
                .skip(i + 1)
                .find(|next| !next.is_ascii_whitespace())
                .is_some_and(|next| matches!(next, b'}' | b']'))
        {
            continue;
        }
        out.push(byte);
    }
    out
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BunLock {
    lockfile_version: Option<u64>,
    #[serde(default)]
    workspaces: BTreeMap<String, Value>,
    #[serde(default)]
    packages: BTreeMap<String, Vec<Value>>,
}

pub(crate) fn bun(bytes: &[u8]) -> Result<Locked, Gap> {
    let lock: BunLock = serde_json::from_slice(&strip_commas(bytes)).map_err(|_| INVALID)?;
    if !matches!(lock.lockfile_version, Some(0..=2)) {
        return Err(Gap::LockfileVersionUnsupported);
    }
    let mut builder = Builder::default();
    let mut index = HashMap::new();
    for (key, entry) in &lock.packages {
        let Some((name, version)) = entry.first().and_then(Value::as_str).and_then(split) else {
            return Err(INVALID);
        };
        if version.starts_with("workspace:") {
            continue;
        }
        let (version, origin) =
            if safe_version(version) && version.starts_with(|c: char| c.is_ascii_digit()) {
                // "": the default registry
                let default = entry.get(1).and_then(Value::as_str) == Some("");
                let origin = if default {
                    Origin::Fetched
                } else {
                    Origin::Elsewhere
                };
                (Some(version), origin)
            } else {
                (None, Origin::Elsewhere)
            };
        let at = builder.dep(name, name, version, key, origin)?;
        index.insert(key.as_str(), at);
    }
    for (path, value) in &lock.workspaces {
        let manifest = Manifest::deserialize(value).map_err(|_| INVALID)?;
        let declared = sections(&manifest);
        let member = value.get("name").and_then(Value::as_str).unwrap_or(path);
        for (key, (kind, spec)) in &declared {
            if spec.starts_with("workspace:") {
                continue;
            }
            let nested = (!path.is_empty()).then(|| {
                index
                    .get(format!("{member}/{key}").as_str())
                    .or_else(|| index.get(format!("{path}/{key}").as_str()))
            });
            let at = nested
                .flatten()
                .or_else(|| index.get(key.as_str()))
                .copied();
            builder.direct(key, *kind, spec, at, member.len() + path.len())?;
        }
        if path.is_empty() {
            builder.out.root = Some(declared);
        }
    }
    Ok(builder.out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::npm::{Origin, ReadError};

    fn declared(entries: &[(&str, &str)]) -> Declared {
        entries
            .iter()
            .map(|(key, spec)| (key.to_string(), (Kind::Prod, spec.to_string())))
            .collect()
    }

    fn of<'a>(locked: &'a Locked, name: &str, version: &str) -> &'a Dependency {
        locked
            .deps
            .iter()
            .find(|d| d.name == name && d.version.as_deref() == Some(version))
            .unwrap_or_else(|| panic!("{name}@{version}: {:?}", locked.deps))
    }

    fn direct<'a>(locked: &'a Locked, key: &str, spec: &str) -> Option<&'a Dependency> {
        let found = locked
            .direct
            .iter()
            .find(|d| d.key == key && d.spec == spec)
            .unwrap_or_else(|| panic!("{key}@{spec}: {:?}", locked.direct));
        found.at.map(|i| &locked.deps[i])
    }

    fn url(name: &str, version: &str) -> String {
        let base = name.rsplit('/').next().unwrap();
        format!("https://registry.yarnpkg.com/{name}/-/{base}-{version}.tgz")
    }

    fn classic() -> String {
        let entry = |header: &str, version: &str, resolved: &str| {
            format!(
                "{header}:\n  version \"{version}\"\n  resolved \"{resolved}\"\n  integrity sha512-x\n\n"
            )
        };
        "# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n\n\n".to_owned()
            + &entry("a@^1.0.0, a@^1.2.0", "1.2.3", &(url("a", "1.2.3") + "#abc"))
            + &entry("a@^2.0.0", "2.0.0", &url("a", "2.0.0"))
            + &entry("\"@s/b@^1\"", "1.0.0", &url("@s/b", "1.0.0"))
            + &entry("\"x@npm:@s/real@^3\"", "3.0.0", &url("@s/real", "3.0.0"))
            + &entry(
                "\"g@git+https://u:secret@h.test/g.git\"",
                "0.1.0",
                "git+https://u:secret@h.test/g.git#abc",
            )
            + &entry("\"l@file:../l\"", "1.0.0", "")
            + "n@^1:\n  version \"1.0.0\"\n  dependencies:\n    t \"^1\"\n\n"
            + &entry("p@^1", "1.0.0", "https://npm.corp.test/p/-/p-1.0.0.tgz")
    }

    fn berry() -> String {
        let entry = |header: &str, version: &str, resolution: &str| {
            format!(
                "\"{header}\":\n  version: {version}\n  resolution: \"{resolution}\"\n  checksum: 10c0/x\n  languageName: node\n  linkType: hard\n\n"
            )
        };
        "__metadata:\n  version: 8\n  cacheKey: 10c0\n\n".to_owned()
            + &entry("a@npm:^1.0.0, a@npm:^1.2.0", "1.2.3", "a@npm:1.2.3")
            + &entry("a@npm:^2.0.0", "2.0.0", "a@npm:2.0.0")
            + &entry("@s/b@npm:^1", "1.0.0", "@s/b@npm:1.0.0")
            + &entry("x@npm:@s/real@^3", "3.0.0", "@s/real@npm:3.0.0")
            + &entry(
                "p@npm:^1",
                "1.0.0",
                "p@npm:1.0.0::__archiveUrl=https%3A%2F%2Fnpm.corp.test%2Fp.tgz",
            )
            + &entry(
                "g@https://u:secret@h.test/g.git",
                "0.1.0",
                "g@https://u:secret@h.test/g.git#commit=abc",
            )
            + &entry(
                "t@patch:t@npm%3A^5#optional!builtin<compat/t>",
                "5.0.0",
                "t@patch:t@npm%3A5.0.0#optional!builtin<compat/t>::version=5.0.0&hash=1",
            )
            + &entry("root@workspace:.", "0.0.0-use.local", "root@workspace:.")
            + "\"w@workspace:*, w@workspace:packages/w\":\n  version: 0.0.0-use.local\n  resolution: \"w@workspace:packages/w\"\n  dependencies:\n    a: \"npm:^2.0.0\"\n    \"@s/b\": ^1\n    w2: \"workspace:*\"\n  languageName: unknown\n  linkType: soft\n"
    }

    const PNPM: &str = "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n    packageManagerDependencies:\n      pnpm:\n        specifier: 10.0.0\n        version: 10.0.0\n\npackages:\n\n  pnpm@10.0.0:\n    resolution: {integrity: sha512-x}\n\n---\nlockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.2.3(react@18.3.1)\n      '@s/b':\n        specifier: ^1\n        version: 1.0.0\n      x:\n        specifier: npm:@s/real@^3\n        version: '@s/real@3.0.0'\n      l:\n        specifier: link:../l\n        version: link:../l\n\n  packages/w:\n    devDependencies:\n      a:\n        specifier: ^2.0.0\n        version: 2.0.0\n\npackages:\n\n  '@s/b@1.0.0':\n    resolution: {integrity: sha512-x}\n    engines: {node: '>=18'}\n\n  '@s/real@3.0.0':\n    resolution: {integrity: sha512-x, tarball: https://registry.npmjs.org/@s/real/-/real-3.0.0.tgz}\n\n  a@1.2.3:\n    resolution: {integrity: sha512-x}\n\n  a@2.0.0:\n    resolution: {integrity: sha512-x}\n\n  t@1.0.0:\n    resolution: {integrity: sha512-x}\n\n  p@1.0.0:\n    resolution: {integrity: sha512-x, tarball: https://npm.corp.test/p/-/p-1.0.0.tgz}\n\n  g@https://u:secret@h.test/g.tar.gz:\n    resolution: {tarball: https://u:secret@h.test/g.tar.gz}\n\n  r@1.0.0:\n    resolution: {type: git, repo: ssh://git@h.test/r.git, commit: abc}\n\n  '@jsr/s__j@1.0.0':\n    resolution: {integrity: sha512-x}\n\n  n@1.0.0:\n    engines: {node: '>=18'}\n\nsnapshots:\n\n  a@1.2.3(react@18.3.1):\n    dependencies:\n      t: 1.0.0\n";

    const BUN: &str = r#"{
  "lockfileVersion": 1,
  "workspaces": {
    "": { "name": "root", "dependencies": { "a": "^1.0.0", "@s/b": "^1", "x": "npm:@s/real@^3", "w": "workspace:*", }, },
    "packages/w": { "name": "w", "dependencies": { "a": "^2.0.0", }, },
  },
  "packages": {
    "a": ["a@1.2.3", "", {}, "sha512-,}"],
    "@s/b": ["@s/b@1.0.0", "", {}, "sha512-x"],
    "x": ["@s/real@3.0.0", "", {}, "sha512-x"],
    "w": ["w@workspace:packages/w"],
    "w/a": ["a@2.0.0", "", {}, "sha512-x"],
    "t": ["t@1.0.0", "", {}, "sha512-x"],
    "p": ["p@1.0.0", "https://npm.corp.test/p/-/p-1.0.0.tgz", {}, "sha512-x"],
    "g": ["g@git+https://u:secret@h.test/g.git#abc", {}, "abc"],
    "l": ["l@file:../l", {}],
  },
}
"#;

    #[test]
    fn yarn_classic() {
        let declared = declared(&[
            ("a", "^1.0.0"),
            ("@s/b", "^1"),
            ("x", "npm:@s/real@^3"),
            ("gone", "^1"),
        ]);
        let locked = yarn(classic().as_bytes(), &declared).unwrap();
        for (name, version) in [("a", "1.2.3"), ("a", "2.0.0"), ("@s/b", "1.0.0")] {
            assert_eq!(of(&locked, name, version).origin, Origin::Fetched, "{name}");
        }
        let x = direct(&locked, "x", "npm:@s/real@^3").unwrap();
        assert_eq!((x.name.as_str(), x.origin), ("@s/real", Origin::Fetched));
        assert_eq!(x.alias.as_deref(), Some("x"));
        assert_eq!(
            direct(&locked, "a", "^1.0.0").unwrap().version.as_deref(),
            Some("1.2.3")
        );
        assert!(direct(&locked, "gone", "^1").is_none());
        assert_eq!(of(&locked, "g", "0.1.0").origin, Origin::Elsewhere);
        assert_eq!(of(&locked, "l", "1.0.0").origin, Origin::Elsewhere);
        assert_eq!(of(&locked, "n", "1.0.0").origin, Origin::Unproven);
        assert!(locked.deps.iter().all(|d| d.name != "t"));
    }

    #[test]
    fn yarn_berry() {
        let declared = declared(&[
            ("a", "^1.0.0"),
            ("x", "npm:@s/real@^3"),
            ("w", "workspace:*"),
            ("gone", "^1"),
        ]);
        let locked = yarn(berry().as_bytes(), &declared).unwrap();
        for (name, version) in [("a", "1.2.3"), ("a", "2.0.0"), ("@s/b", "1.0.0")] {
            assert_eq!(
                of(&locked, name, version).origin,
                Origin::Configured,
                "{name}"
            );
        }
        assert_eq!(
            direct(&locked, "a", "^1.0.0").unwrap().version.as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            direct(&locked, "x", "npm:@s/real@^3").unwrap().name,
            "@s/real"
        );
        // the member's dependencies
        assert_eq!(
            direct(&locked, "a", "^2.0.0").unwrap().version.as_deref(),
            Some("2.0.0")
        );
        assert_eq!(direct(&locked, "@s/b", "^1").unwrap().name, "@s/b");
        assert!(direct(&locked, "gone", "^1").is_none());
        assert!(locked.direct.iter().all(|d| d.key != "w" && d.key != "w2"));
        assert!(
            locked
                .deps
                .iter()
                .all(|d| !["w", "root", "t"].contains(&d.name.as_str()))
        );
        assert_eq!(of(&locked, "g", "0.1.0").origin, Origin::Elsewhere);
    }

    #[test]
    fn pnpm_9() {
        let locked = pnpm(PNPM.as_bytes()).unwrap();
        for (name, version) in [
            ("a", "1.2.3"),
            ("a", "2.0.0"),
            ("@s/b", "1.0.0"),
            ("t", "1.0.0"),
        ] {
            assert_eq!(
                of(&locked, name, version).origin,
                Origin::Configured,
                "{name}"
            );
        }
        assert_eq!(
            direct(&locked, "a", "^1.0.0").unwrap().version.as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            direct(&locked, "a", "^2.0.0").unwrap().version.as_deref(),
            Some("2.0.0")
        );
        let x = direct(&locked, "x", "npm:@s/real@^3").unwrap();
        assert_eq!((x.name.as_str(), x.origin), ("@s/real", Origin::Fetched));
        assert_eq!(
            direct(&locked, "l", "link:../l").unwrap().origin,
            Origin::Elsewhere
        );
        assert_eq!(of(&locked, "r", "1.0.0").origin, Origin::Elsewhere);
        assert_eq!(of(&locked, "@jsr/s__j", "1.0.0").origin, Origin::Elsewhere);
        assert_eq!(of(&locked, "n", "1.0.0").origin, Origin::Unproven);
        let root = locked.root.unwrap();
        assert_eq!(root.len(), 4);
        assert_eq!(root["a"], (Kind::Prod, "^1.0.0".to_owned()));
    }

    #[test]
    fn pnpm_environment_document_is_skipped() {
        let locked = pnpm(PNPM.as_bytes()).unwrap();
        assert!(locked.deps.iter().all(|d| d.name != "pnpm"));
        assert!(locked.direct.iter().all(|d| d.key != "pnpm"));
    }

    #[test]
    fn pnpm_13_is_unsupported() {
        for text in [
            "lockfileVersion: '13.0'\n",
            "{\"lockfileVersion\":\"9.0\"}",
            "lockfileVersion: 5.4\n",
            "lockfileVersion: '6.0'\n",
            "",
        ] {
            assert_eq!(
                pnpm(text.as_bytes()).unwrap_err(),
                Gap::LockfileVersionUnsupported,
                "{text}"
            );
        }
    }

    #[test]
    fn bun_text_lockfile() {
        let locked = bun(BUN.as_bytes()).unwrap();
        for (name, version) in [
            ("a", "1.2.3"),
            ("a", "2.0.0"),
            ("@s/b", "1.0.0"),
            ("t", "1.0.0"),
        ] {
            assert_eq!(of(&locked, name, version).origin, Origin::Fetched, "{name}");
        }
        assert_eq!(
            direct(&locked, "a", "^1.0.0").unwrap().version.as_deref(),
            Some("1.2.3")
        );
        assert_eq!(
            direct(&locked, "a", "^2.0.0").unwrap().version.as_deref(),
            Some("2.0.0")
        );
        assert_eq!(
            direct(&locked, "x", "npm:@s/real@^3").unwrap().name,
            "@s/real"
        );
        assert!(locked.direct.iter().all(|d| d.key != "w"));
        assert!(locked.deps.iter().all(|d| d.name != "w"));
        for name in ["g", "l"] {
            let dep = locked.deps.iter().find(|d| d.name == name).unwrap();
            assert_eq!(
                (dep.origin, dep.version.as_deref()),
                (Origin::Elsewhere, None)
            );
        }
        assert_eq!(locked.root.unwrap().len(), 4);
    }

    #[test]
    fn bun_comma_inside_a_string_is_kept() {
        assert_eq!(strip_commas(br#"{"a":",}\",]",}"#), br#"{"a":",}\",]"}"#);
    }

    #[test]
    fn private_registry_url_is_elsewhere() {
        let none = Declared::new();
        for locked in [
            yarn(classic().as_bytes(), &none).unwrap(),
            yarn(berry().as_bytes(), &none).unwrap(),
            pnpm(PNPM.as_bytes()).unwrap(),
            bun(BUN.as_bytes()).unwrap(),
        ] {
            assert_eq!(of(&locked, "p", "1.0.0").origin, Origin::Elsewhere);
        }
    }

    #[test]
    fn url_with_credentials_is_not_kept() {
        let none = Declared::new();
        for locked in [
            yarn(classic().as_bytes(), &none).unwrap(),
            yarn(berry().as_bytes(), &none).unwrap(),
            pnpm(PNPM.as_bytes()).unwrap(),
            bun(BUN.as_bytes()).unwrap(),
        ] {
            let kept = format!("{:?}{:?}", locked.deps, locked.direct);
            assert!(!kept.contains("secret") && !kept.contains("://"), "{kept}");
        }
    }

    #[test]
    fn truncated_input_is_never_proof_and_never_panics() {
        let declared = declared(&[("a", "^1.0.0")]);
        for text in [classic(), berry(), PNPM.to_owned(), BUN.to_owned()] {
            for end in 0..text.len() {
                let cut = &text.as_bytes()[..end];
                let _ = yarn(cut, &declared);
                let _ = pnpm(cut);
                let _ = bun(cut);
            }
        }
        assert_eq!(
            bun(&BUN.as_bytes()[..60]).unwrap_err(),
            Gap::LockfileUnusable(ReadError::Invalid)
        );
        assert_eq!(
            yarn(b"a@^1:\n", &declared).unwrap_err(),
            Gap::LockfileVersionUnsupported
        );
        let cut = yarn(b"# yarn lockfile v1\n\na@^1.0.0:\n  vers", &declared).unwrap();
        assert_eq!(cut.deps[0].version, None);
        assert_eq!(cut.deps[0].origin, Origin::Unproven);
    }

    #[test]
    fn a_name_that_cannot_be_split_is_invalid() {
        let none = Declared::new();
        let invalid = Gap::LockfileUnusable(ReadError::Invalid);
        for found in [
            yarn(b"# yarn lockfile v1\n\nbroken:\n  version \"1\"\n", &none),
            yarn(
                b"__metadata:\n  version: 8\n\n\"broken\":\n  version: 1\n",
                &none,
            ),
            pnpm(b"lockfileVersion: '9.0'\n\npackages:\n\n  broken:\n    resolution: {}\n"),
            bun(br#"{"lockfileVersion":1,"packages":{"a":["broken"]}}"#),
        ] {
            assert_eq!(found.unwrap_err(), invalid);
        }
    }
}
