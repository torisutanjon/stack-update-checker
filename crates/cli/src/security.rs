//! What OSV hits mean for one installed version, and which versions could fix it.

use crate::osv::Advisory;
use crate::registry::Packument;
use semver::Version;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advice {
    pub ids: Vec<String>, // GHSA, CVE, MAL, others
    pub sure: bool,
    pub malicious: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    Version {
        version: Version,
        breaking: bool,
        verified: bool,
    },
    None,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Security {
    pub advice: Vec<Advice>,
    pub fix: Fix,
    pub places: Vec<String>,
    pub dev: bool,
}

/// One entry per advisory: records sharing an id or alias are the same one. A record None is not loaded.
pub fn group(name: &str, version: &Version, hits: &[(String, Option<Advisory>)]) -> Vec<Advice> {
    let mut groups: Vec<(BTreeSet<&str>, bool, bool)> = Vec::new();
    for (id, record) in hits {
        if record.as_ref().is_some_and(|record| record.withdrawn) {
            continue;
        }
        let mut sure = record
            .as_ref()
            .is_none_or(|record| record.affects(name, version) == Some(true));
        let mut malicious = sure && id.starts_with("MAL-");
        let mut ids = BTreeSet::from([id.as_str()]);
        ids.extend(record.iter().flat_map(|r| &r.aliases).map(String::as_str));
        groups.retain(|(other, other_sure, other_malicious)| {
            let apart = other.is_disjoint(&ids);
            if !apart {
                ids.extend(other);
                sure |= other_sure;
                malicious |= other_malicious;
            }
            apart
        });
        groups.push((ids, sure, malicious));
    }
    let mut advice: Vec<Advice> = groups
        .into_iter()
        .map(|(ids, sure, malicious)| {
            let mut ids: Vec<String> = ids.into_iter().map(str::to_owned).collect();
            let kinds = ["GHSA-", "CVE-", "MAL-"];
            // stable: the set already gave name order
            ids.sort_by_key(|id| {
                let kind = kinds.iter().position(|kind| id.starts_with(kind));
                kind.unwrap_or(kinds.len())
            });
            Advice {
                ids,
                sure,
                malicious,
            }
        })
        .collect();
    advice.sort_by(|a, b| (!a.malicious, !a.sure, &a.ids).cmp(&(!b.malicious, !b.sure, &b.ids)));
    advice
}

/// Newer versions no record reports, to be checked with OSV. Err: why there is none.
pub fn candidates(
    name: &str,
    installed: &Version,
    packument: Option<&Packument>,
    hits: &[(String, Option<Advisory>)],
) -> Result<Vec<Version>, Fix> {
    let records: Option<Vec<&Advisory>> = hits.iter().map(|(_, record)| record.as_ref()).collect();
    let (Some(packument), Some(records)) = (packument, records) else {
        return Err(Fix::Unknown);
    };
    let answers = |version: &Version| -> Vec<Option<bool>> {
        let live = records.iter().filter(|record| !record.withdrawn);
        live.map(|record| record.affects(name, version)).collect()
    };
    let newer = || {
        packument.versions.iter().filter(|(version, _)| {
            version.pre.is_empty() && installed.cmp_precedence(version).is_lt()
        })
    };
    let fixed: Vec<&Version> = newer()
        .filter(|&(version, deprecated)| {
            !deprecated && answers(version).iter().all(|a| *a == Some(false))
        })
        .map(|(version, _)| version)
        .collect();
    let same = || fixed.iter().filter(|v| v.major == installed.major);
    let picks = [
        same().next(),
        same().next_back(),
        fixed.first(),
        fixed.last(),
    ];
    let mut out: Vec<Version> = Vec::new();
    for &version in picks.into_iter().flatten() {
        if !out.contains(version) {
            out.push(version.clone());
        }
    }
    if !out.is_empty() {
        Ok(out)
    } else if newer().any(|(version, _)| answers(version).contains(&None)) {
        Err(Fix::Unknown)
    } else {
        Err(Fix::None)
    }
}

pub fn breaking(from: &Version, to: &Version) -> bool {
    from.major != to.major || (from.major == 0 && from.minor != to.minor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::{Affected, Op, Range};

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn below(text: &str) -> Range {
        Range {
            all: vec![(Op::Lt, version(text))],
            doubt: Vec::new(),
        }
    }

    /// A record for package "a": `any` empty means unclear.
    fn record(id: &str, aliases: &[&str], any: Vec<Range>) -> (String, Option<Advisory>) {
        let affected = Affected {
            any,
            unclear: false,
        };
        let advisory = Advisory {
            id: id.to_owned(),
            aliases: aliases.iter().map(|a| (*a).to_owned()).collect(),
            withdrawn: false,
            packages: [("a".to_owned(), affected)].into(),
        };
        (id.to_owned(), Some(advisory))
    }

    fn fixed(id: &str, aliases: &[&str], at: &str) -> (String, Option<Advisory>) {
        record(id, aliases, vec![below(at)])
    }

    fn advice(ids: &[&str], sure: bool, malicious: bool) -> Advice {
        Advice {
            ids: ids.iter().map(|id| (*id).to_owned()).collect(),
            sure,
            malicious,
        }
    }

    fn grouped(hits: &[(String, Option<Advisory>)]) -> Vec<Advice> {
        group("a", &version("1.0.0"), hits)
    }

    fn picks(
        versions: &[(&str, bool)],
        hits: &[(String, Option<Advisory>)],
    ) -> Result<Vec<Version>, Fix> {
        let packument = Packument {
            latest: None,
            versions: versions.iter().map(|&(v, d)| (version(v), d)).collect(),
            etag: None,
        };
        candidates("a", &version("1.0.0"), Some(&packument), hits)
    }

    #[test]
    fn aliases_merge_and_unrelated_stay_apart() {
        let hits = [
            fixed("GHSA-a", &["CVE-1"], "2.0.0"),
            fixed("GHSA-z", &["CVE-9"], "2.0.0"),
            fixed("OSV-b", &["CVE-2"], "2.0.0"),
            // joins the first and the third
            fixed("MAL-c", &["CVE-2", "CVE-1"], "2.0.0"),
        ];
        assert_eq!(
            grouped(&hits),
            [
                advice(&["GHSA-a", "CVE-1", "CVE-2", "MAL-c", "OSV-b"], true, true),
                advice(&["GHSA-z", "CVE-9"], true, false),
            ]
        );
    }

    #[test]
    fn withdrawn_is_dropped() {
        let mut gone = fixed("GHSA-a", &["CVE-1"], "2.0.0");
        gone.1.as_mut().unwrap().withdrawn = true;
        assert_eq!(grouped(&[gone]), []);
    }

    #[test]
    fn missing_record_is_reported() {
        let hits = [("GHSA-a".to_owned(), None)];
        assert_eq!(grouped(&hits), [advice(&["GHSA-a"], true, false)]);
    }

    #[test]
    fn server_match_local_no_is_unsure() {
        let hits = [
            fixed("MAL-a", &[], "1.0.0"),
            record("GHSA-b", &[], Vec::new()),
            fixed("GHSA-c", &[], "2.0.0"),
        ];
        assert_eq!(
            grouped(&hits),
            [
                advice(&["GHSA-c"], true, false),
                advice(&["GHSA-b"], false, false),
                advice(&["MAL-a"], false, false),
            ]
        );
    }

    #[test]
    fn candidates_prefer_same_major() {
        let versions = [
            "0.9.0", "1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0", "3.0.0",
        ]
        .map(|v| (v, false));
        let hits = [fixed("GHSA-a", &[], "1.2.0")];
        let expected = ["1.2.0", "1.3.0", "3.0.0"].map(version);
        assert_eq!(picks(&versions, &hits), Ok(expected.to_vec()));
    }

    #[test]
    fn prerelease_and_deprecated_are_not_fixes() {
        let versions = [("1.5.0-rc.1", false), ("1.5.0", true), ("1.6.0", false)];
        let hits = [fixed("GHSA-a", &[], "1.2.0")];
        assert_eq!(picks(&versions, &hits), Ok(vec![version("1.6.0")]));
    }

    #[test]
    fn no_fix_versus_unknown() {
        let versions = [("1.0.0", false), ("1.5.0", false)];
        let affected = [fixed("GHSA-a", &[], "9.0.0")];
        assert_eq!(picks(&versions, &affected), Err(Fix::None));
        let unclear = [record("GHSA-a", &[], Vec::new())];
        assert_eq!(picks(&versions, &unclear), Err(Fix::Unknown));
        let missing = [affected[0].clone(), ("GHSA-b".to_owned(), None)];
        assert_eq!(picks(&versions, &missing), Err(Fix::Unknown));
        assert_eq!(
            candidates("a", &version("1.0.0"), None, &affected),
            Err(Fix::Unknown)
        );
    }

    #[test]
    fn breaking_changes() {
        for (from, to, expected) in [
            ("1.0.0", "1.9.0", false),
            ("1.0.0", "2.0.0", true),
            ("0.1.0", "0.2.0", true),
            ("0.1.0", "0.1.1", false),
        ] {
            assert_eq!(
                breaking(&version(from), &version(to)),
                expected,
                "{from} {to}"
            );
        }
    }
}
