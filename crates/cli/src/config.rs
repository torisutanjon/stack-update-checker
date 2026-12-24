//! Optional settings from the `stackUpdateChecker` key of the project's package.json.

use crate::npm;
use crate::report::Urgency;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    pub ttl: u64, // seconds
    pub minimum: Urgency,
    pub direct: bool,
    pub dev: bool,
    pub transitive: bool,
    pub prereleases: bool,
    pub crawl: bool,
    pub npm_registry: bool,
    pub workers: usize,
    pub requests: u32,
    pub timeout: Duration,
    pub scan: Duration,
    pub colors: bool,
    pub silent: bool,
    pub show_sources: bool,
    pub ignore: BTreeSet<String>,
    pub invalid: usize, // settings that fell back to their default
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            ttl: 6 * 60 * 60,
            minimum: Urgency::Low,
            direct: true,
            dev: true,
            transitive: true,
            prereleases: false,
            crawl: true,
            npm_registry: false,
            workers: 8,
            requests: 150,
            timeout: Duration::from_secs(5),
            scan: Duration::from_secs(60),
            colors: true,
            silent: true,
            show_sources: true,
            ignore: BTreeSet::new(),
            invalid: 0,
        }
    }
}

/// Never fails: an invalid setting keeps its default and is counted.
pub fn load(root: &Path) -> Config {
    let mut config = Config::default();
    let settings = npm::read(&root.join("package.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|mut manifest| manifest.get_mut("stackUpdateChecker").map(Value::take));
    let Some(settings) = settings else {
        return config;
    };
    let invalid = &mut 0;
    let Some(top) = settings.as_object() else {
        config.invalid = 1;
        return config;
    };
    flag(top, "enabled", &mut config.enabled, invalid);
    flag(top, "npmRegistry", &mut config.npm_registry, invalid);
    if let Some(hours) = number(top, "cacheHours", 24, invalid) {
        config.ttl = hours * 60 * 60;
    }
    if let Some(value) = top.get("minimumUrgency") {
        match value.as_str() {
            Some("low") => config.minimum = Urgency::Low,
            Some("mid") => config.minimum = Urgency::Mid,
            Some("high") => config.minimum = Urgency::High,
            _ => *invalid += 1,
        }
    }
    let scan = section(top, "scan", invalid);
    flag(scan, "directDependencies", &mut config.direct, invalid);
    flag(scan, "devDependencies", &mut config.dev, invalid);
    flag(scan, "transitiveSecurity", &mut config.transitive, invalid);
    flag(scan, "prereleases", &mut config.prereleases, invalid);
    flag(scan, "websiteCrawling", &mut config.crawl, invalid);
    let network = section(top, "network", invalid);
    if let Some(n) = number(network, "maxConcurrency", 8, invalid) {
        config.workers = n as usize;
    }
    if let Some(n) = number(network, "maxRequests", 150, invalid) {
        config.requests = n as u32;
    }
    if let Some(n) = number(network, "timeoutSeconds", 30, invalid) {
        config.timeout = Duration::from_secs(n);
    }
    if let Some(n) = number(network, "maxScanSeconds", 60, invalid) {
        config.scan = Duration::from_secs(n);
    }
    let output = section(top, "output", invalid);
    flag(output, "colors", &mut config.colors, invalid);
    flag(output, "silentOnCacheHit", &mut config.silent, invalid);
    flag(output, "showSources", &mut config.show_sources, invalid);
    names(top, "ignore", &mut config.ignore, invalid);
    config.invalid = *invalid;
    config
}

fn section<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    invalid: &mut usize,
) -> &'a Map<String, Value> {
    static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);
    match map.get(key) {
        None => &EMPTY,
        Some(value) => value.as_object().unwrap_or_else(|| {
            *invalid += 1;
            &EMPTY
        }),
    }
}

fn flag(map: &Map<String, Value>, key: &str, out: &mut bool, invalid: &mut usize) {
    if let Some(value) = map.get(key) {
        match value.as_bool() {
            Some(value) => *out = value,
            None => *invalid += 1,
        }
    }
}

/// A whole number from 1 to `max`.
fn number(map: &Map<String, Value>, key: &str, max: u64, invalid: &mut usize) -> Option<u64> {
    let value = map.get(key)?.as_u64().filter(|n| (1..=max).contains(n));
    if value.is_none() {
        *invalid += 1;
    }
    value
}

/// Each entry that is not a string counts once.
fn names(map: &Map<String, Value>, key: &str, out: &mut BTreeSet<String>, invalid: &mut usize) {
    let Some(value) = map.get(key) else {
        return;
    };
    let Some(list) = value.as_array() else {
        *invalid += 1;
        return;
    };
    for entry in list {
        match entry.as_str() {
            Some(name) => {
                out.insert(name.to_owned());
            }
            None => *invalid += 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn loaded(test: &str, package_json: &str) -> Config {
        let dir = std::env::temp_dir().join(format!("suc-config-{}-{test}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("package.json"), package_json).unwrap();
        load(&dir)
    }

    #[test]
    fn defaults_match_the_spec() {
        let expected = Config {
            enabled: true,
            ttl: 6 * 60 * 60,
            minimum: Urgency::Low,
            direct: true,
            dev: true,
            transitive: true,
            prereleases: false,
            crawl: true,
            npm_registry: false,
            workers: 8,
            requests: 150,
            timeout: Duration::from_secs(5),
            scan: Duration::from_secs(60),
            colors: true,
            silent: true,
            show_sources: true,
            ignore: BTreeSet::new(),
            invalid: 0,
        };
        assert_eq!(Config::default(), expected);
        assert_eq!(loaded("none", "{}"), expected);
        // the launcher's own keys are not settings
        let own = r#"{"stackUpdateChecker":{"originalScripts":{"dev":"x"}}}"#;
        assert_eq!(loaded("own", own), expected);
    }

    #[test]
    fn valid_settings_are_read() {
        let text = r#"{"stackUpdateChecker":{"enabled":false,"cacheHours":24,"minimumUrgency":"high",
            "npmRegistry":true,
            "scan":{"directDependencies":false,"devDependencies":false,"transitiveSecurity":false,
                "prereleases":true,"websiteCrawling":false},
            "network":{"maxConcurrency":1,"maxRequests":1,"timeoutSeconds":30,"maxScanSeconds":1},
            "output":{"colors":false,"silentOnCacheHit":false,"showSources":false},
            "ignore":["a","@s/n"]}}"#;
        let expected = Config {
            enabled: false,
            ttl: 24 * 60 * 60,
            minimum: Urgency::High,
            direct: false,
            dev: false,
            transitive: false,
            prereleases: true,
            crawl: false,
            npm_registry: true,
            workers: 1,
            requests: 1,
            timeout: Duration::from_secs(30),
            scan: Duration::from_secs(1),
            colors: false,
            silent: false,
            show_sources: false,
            ignore: ["a", "@s/n"].map(str::to_owned).into(),
            invalid: 0,
        };
        assert_eq!(loaded("valid", text), expected);
    }

    #[test]
    fn out_of_range_and_wrong_types_fall_back_and_are_counted() {
        let text = r#"{"stackUpdateChecker":{"enabled":"no","cacheHours":25,"minimumUrgency":"urgent",
            "npmRegistry":"yes","scan":{"prereleases":1},
            "network":{"maxConcurrency":9,"maxRequests":0,"timeoutSeconds":31,"maxScanSeconds":1.5},
            "output":[],"ignore":["a",2]}}"#;
        let expected = Config {
            ignore: ["a".to_owned()].into(),
            invalid: 11,
            ..Config::default()
        };
        assert_eq!(loaded("bad", text), expected);
        let expected = Config {
            invalid: 1,
            ..Config::default()
        };
        assert_eq!(loaded("flat", r#"{"stackUpdateChecker":true}"#), expected);
    }

    #[test]
    fn broken_package_json_gives_defaults() {
        assert_eq!(loaded("broken", "{"), Config::default());
        assert_eq!(load(Path::new("/nonexistent")), Config::default());
    }
}
