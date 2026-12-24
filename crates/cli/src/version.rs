//! npm version comparison.

use crate::registry::Packument;
use semver::{Version, VersionReq};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Major,
    Minor,
    Patch,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Update {
    pub version: Version,
    pub change: Change,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Assessment {
    pub deprecated: Option<bool>, // None: installed version is not in the registry
    pub latest: Option<Update>,   // None: no newer stable version
    pub compatible: Option<Update>, // None: nothing newer in range, or range not understood
}

/// None when the installed version is not valid semver.
pub fn assess(
    installed: &str,
    declared: Option<&str>,
    packument: &Packument,
    prereleases: bool,
) -> Option<Assessment> {
    let installed = Version::parse(installed).ok()?;
    let stable = || {
        packument
            .versions
            .iter()
            .filter(|(version, deprecated)| {
                (prereleases || version.pre.is_empty()) && !**deprecated
            })
            .map(|(version, _)| version)
    };
    let latest = packument
        .latest
        .as_ref()
        .filter(|version| version.pre.is_empty())
        .or_else(|| stable().next_back());
    // the `latest` tag is a stable release: a newer prerelease beats it
    let latest = if prereleases {
        latest.max(stable().next_back())
    } else {
        latest
    };
    let compatible = declared.and_then(parse_range).and_then(|reqs| {
        let satisfies = |version: &&Version| reqs.iter().any(|req| req.matches(version));
        latest
            .filter(|version| packument.versions.get(*version) == Some(&false))
            .filter(satisfies)
            .or_else(|| stable().rfind(satisfies))
    });
    let update = |version: Option<&Version>| {
        let version = version.filter(|version| installed.cmp_precedence(version).is_lt())?;
        let change = if version.major != installed.major {
            Change::Major
        } else if version.minor != installed.minor {
            Change::Minor
        } else {
            Change::Patch
        };
        Some(Update {
            version: version.clone(),
            change,
        })
    };
    Some(Assessment {
        deprecated: packument.versions.get(&installed).copied(),
        latest: update(latest),
        compatible: update(compatible),
    })
}

/// None: a tag or a range we do not understand.
pub fn parse_range(spec: &str) -> Option<Vec<VersionReq>> {
    spec.split("||").map(comparators).collect()
}

fn comparators(part: &str) -> Option<VersionReq> {
    const OPERATORS: [char; 5] = ['<', '>', '=', '~', '^'];
    if part.contains(',') {
        return None;
    }
    let mut words: Vec<String> = part.split_whitespace().map(str::to_owned).collect();
    if let [lo, dash, hi] = words.as_slice()
        && dash == "-"
    {
        words = vec![format!(">={lo}"), format!("<={hi}")];
    }
    let mut words = words.into_iter();
    let mut tokens = Vec::new();
    while let Some(mut token) = words.next() {
        while token.trim_start_matches(OPERATORS).is_empty() {
            // npm does not join a split operator: `< =1` is not `<=1`.
            let next = words.next()?;
            if next.starts_with(OPERATORS) {
                return None;
            }
            token.push_str(&next);
        }
        let rest = token.trim_start_matches(OPERATORS);
        let op = match &token[..token.len() - rest.len()] {
            "" | "=" => "=",
            "~>" => "~",
            op @ (">" | ">=" | "<" | "<=" | "~" | "^") => op,
            _ => return None,
        };
        let rest = rest.strip_prefix('v').unwrap_or(rest);
        match rest {
            "" => return None,
            "*" | "x" | "X" if op == ">" || op == "<" => return None,
            "*" | "x" | "X" => {}
            _ => tokens.push(format!("{op}{rest}")),
        }
    }
    if tokens.is_empty() {
        return Some(VersionReq::STAR);
    }
    VersionReq::parse(&tokens.join(", ")).ok()
}
