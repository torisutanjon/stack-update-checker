//! What OSV hits mean for one installed version, and which versions could fix it.

use crate::cache::{self, Cache};
use crate::github;
use crate::kev::Kev;
use crate::net;
use crate::npm::{Inventory, Kind, Origin};
use crate::osv::{Advisory, CHUNK, Cvss, Found, Severity};
use crate::privacy::{NpmName, Privacy, PublicName, Registries};
use crate::registry::Packument;
use crate::report::Urgency;
use crate::scan::{Fetch, Github, gather};
use semver::Version;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

const PROOFS: usize = 50; // scoped names asked about per scan
const PROOF_TTL: u64 = 30 * 24 * 60 * 60;
const CHUNKS: usize = 10; // GitHub requests for advisories per scan, before paging

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advice {
    pub ids: Vec<String>, // GHSA, CVE, MAL, others
    pub sure: bool,
    pub malicious: bool,
    pub severity: Option<Severity>,
    pub cvss: Option<Cvss>, // the highest score
    pub exploited: bool,    // listed by CISA KEV
}

pub fn urgency(advice: &Advice) -> Urgency {
    if !advice.sure {
        return Urgency::Mid;
    }
    if advice.exploited || advice.malicious {
        return Urgency::High;
    }
    match advice.severity {
        Some(Severity::Critical | Severity::High) => Urgency::High,
        Some(Severity::Low) => Urgency::Low,
        Some(Severity::Medium) | None => Urgency::Mid,
    }
}

fn highest<'a>(scores: impl IntoIterator<Item = &'a Cvss>) -> Option<Cvss> {
    scores.into_iter().max_by_key(|cvss| cvss.tenths).cloned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fix {
    Version {
        version: Version,
        breaking: bool,
        verified: bool,
        others: bool, // OSV reports the fix too, without malware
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
    let mut groups: Vec<(BTreeSet<&str>, Advice)> = Vec::new(); // ids are filled in last
    for (id, record) in hits {
        if record.as_ref().is_some_and(|record| record.withdrawn) {
            continue;
        }
        let sure = record
            .as_ref()
            .is_none_or(|record| record.affects(name, version) == Some(true));
        let mut advice = Advice {
            ids: Vec::new(),
            sure,
            malicious: sure && id.starts_with("MAL-"),
            severity: record.as_ref().and_then(Advisory::worst),
            cvss: highest(record.iter().flat_map(|r| &r.cvss)),
            exploited: false,
        };
        let mut ids = BTreeSet::from([id.as_str()]);
        ids.extend(record.iter().flat_map(|r| &r.aliases).map(String::as_str));
        groups.retain(|(other, one)| {
            let apart = other.is_disjoint(&ids);
            if !apart {
                ids.extend(other);
                advice.sure |= one.sure;
                advice.malicious |= one.malicious;
                advice.severity = advice.severity.max(one.severity);
                advice.cvss = highest(advice.cvss.iter().chain(&one.cvss));
            }
            apart
        });
        groups.push((ids, advice));
    }
    let mut advice: Vec<Advice> = groups
        .into_iter()
        .map(|(ids, mut advice)| {
            let mut ids: Vec<String> = ids.into_iter().map(str::to_owned).collect();
            let kinds = ["GHSA-", "CVE-", "MAL-"];
            // stable: the set already gave name order
            ids.sort_by_key(|id| {
                let kind = kinds.iter().position(|kind| id.starts_with(kind));
                kind.unwrap_or(kinds.len())
            });
            advice.ids = ids;
            advice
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
    } else if newer().any(|(version, _)| {
        // unclear, or fixed but deprecated
        let answers = answers(version);
        answers.contains(&None) || !answers.contains(&Some(true))
    }) {
        Err(Fix::Unknown)
    } else {
        Err(Fix::None)
    }
}

pub fn breaking(from: &Version, to: &Version) -> bool {
    from.major != to.major || (from.major == 0 && from.minor != to.minor)
}

/// An installed package version that advisories apply to, or may apply to.
pub(crate) struct Package {
    pub(crate) public: PublicName,
    pub(crate) hits: Vec<(String, Option<Advisory>)>,
    pub(crate) places: Vec<String>,
    pub(crate) dev: bool,
}

#[derive(Default)]
pub(crate) struct Survey {
    pub(crate) flagged: BTreeMap<(NpmName, Version), Package>,
    pub(crate) checked: usize,
    pub(crate) unsent: usize,
    pub(crate) failed: usize,
    pub(crate) left: usize,
    pub(crate) stale: usize,
    pub(crate) details: usize, // advisories without a record
    pub(crate) wait: u64,
    pub(crate) unchecked: usize,  // not cross-checked with GitHub
    pub(crate) github_left: bool, // some of those for budget or rate limit
    pub(crate) kev: Option<Kev>,
    pub(crate) kev_gap: Option<&'static str>,
    pub(crate) kev_left: bool,
}

struct Installed {
    places: Vec<String>,
    dev: bool,
    direct: bool,
}

/// Asks OSV and GitHub about every installed version whose name may leave the machine.
pub(crate) fn survey(
    inventory: &Inventory,
    registries: &Registries,
    cache: &Cache,
    now: &impl Fn() -> u64,
    fetch: &impl Fetch,
    github: &Github,
    transitive: bool,
) -> Survey {
    let mut out = Survey::default();

    let mut installed: BTreeMap<(NpmName, Version), Installed> = BTreeMap::new();
    for dep in &inventory.dependencies {
        if !transitive && !dep.direct {
            continue;
        }
        if dep.version.is_none()
            && dep.origin != Origin::Elsewhere
            && matches!(dep.kind, Kind::Peer | Kind::Optional)
        {
            continue;
        }
        let version = dep.version.as_deref().and_then(|v| Version::parse(v).ok());
        let (Some(version), Privacy::Npm(name)) = (version, registries.classify(dep)) else {
            out.unsent += 1;
            continue;
        };
        let entry = installed.entry((name, version)).or_insert(Installed {
            places: Vec::new(),
            dev: true,
            direct: false,
        });
        entry.places.extend(dep.location.clone());
        entry.dev &= dep.kind == Kind::Dev;
        entry.direct |= dep.direct;
    }
    // direct first: they get the budget
    let mut installed: Vec<_> = installed.into_iter().collect();
    installed.sort_by_key(|(_, entry)| !entry.direct);

    // a packument is proof enough: it was fetched without credentials
    let unproven: Vec<NpmName> = installed
        .iter()
        .map(|((name, _), _)| name)
        .filter(|name| name.as_str().starts_with('@') && cache.packument(name).is_none())
        .cloned()
        .collect();
    let asked = AtomicUsize::new(0);
    let unasked = Mutex::new(BTreeSet::new());
    let ask = |name: &NpmName, _: Option<&bool>| {
        let answer = if asked.fetch_add(1, Ordering::Relaxed) < PROOFS {
            fetch.public(name)
        } else {
            Err(net::Error::Budget)
        };
        if matches!(answer, Err(net::Error::Budget | net::Error::RateLimited(_))) {
            unasked.lock().unwrap().insert(name.clone());
        }
        answer
    };
    let proofs = gather(cache, "public", unproven.clone(), PROOF_TTL, now, ask);
    out.wait = proofs.wait;
    let unasked = unasked.into_inner().unwrap();
    let unproven: BTreeSet<NpmName> = unproven.into_iter().collect();

    let mut packages = Vec::new();
    for ((name, version), entry) in installed {
        let seen = match proofs.got.get(&name) {
            Some(&seen) => seen,
            None if unproven.contains(&name) => {
                if unasked.contains(&name) {
                    out.left += 1;
                } else {
                    out.failed += 1;
                }
                continue;
            }
            None => true, // unscoped, or its packument is cached
        };
        match name.public(seen) {
            Some(public) => packages.push((name, version, public, entry)),
            None => out.unsent += 1,
        }
    }

    let mut keys = Vec::new(); // per package: "id@modified", whole, stale
    for chunk in packages.chunks(CHUNK) {
        let query: Vec<_> = chunk
            .iter()
            .map(|(_, version, public, _)| (public.clone(), version.clone()))
            .collect();
        let answer = affecting(fetch, &query);
        if let Err(net::Error::RateLimited(seconds)) = answer {
            out.wait = out.wait.max(seconds);
        }
        for (at, (name, version, ..)) in chunk.iter().enumerate() {
            let (mut hits, whole) = match &answer {
                Ok(found) => (found[at].hits.clone(), found[at].whole),
                Err(_) => (Vec::new(), false),
            };
            match &answer {
                _ if whole => {}
                Err(net::Error::Budget | net::Error::RateLimited(_)) => out.left += 1,
                _ => out.failed += 1,
            }
            let key = format!("{}@{version}", name.as_str());
            let stored = cache.get::<Vec<String>>("hits", &key);
            let mut stale = false;
            if whole {
                // an old record is overwritten, so a cleared hit stays cleared
                if !hits.is_empty() || stored.is_some() {
                    let _ = cache.put("hits", &key, &hits, now());
                }
            } else {
                if let Some((_, old)) = stored
                    && !old.is_empty()
                {
                    stale = true;
                    let new: BTreeSet<String> = hits.iter().map(|hit| id(hit).to_owned()).collect();
                    hits.extend(old.into_iter().filter(|hit| !new.contains(id(hit))));
                }
                if !hits.is_empty() {
                    let _ = cache.put("hits", &key, &hits, now());
                }
            }
            keys.push((hits, whole, stale));
        }
    }

    // GitHub: what OSV missed or rates differently
    let query: Vec<_> = packages
        .iter()
        .map(|(_, version, public, _)| (public.clone(), version.clone()))
        .collect();
    let mut listed = Vec::new(); // per package, GitHub's records
    let mut asked = 0;
    for chunk in github::chunks(&query) {
        let names: Vec<_> = chunk
            .iter()
            .map(|(public, version)| format!("{}@{version}", public.as_str()))
            .collect();
        let key = names.join(",");
        // a chunk answered lately costs no budget: the next scan gets to the rest
        let kept = cache
            .get::<(Vec<Advisory>, bool)>("chunks", &key)
            .filter(|&(at, _)| cache::young(at, now(), cache.ttl));
        let answer = match kept {
            Some((_, (records, whole))) => Ok((records, whole, None)),
            None => {
                let answer = if asked < CHUNKS {
                    asked += 1;
                    github.ask(|| fetch.github(chunk))
                } else {
                    Err(net::Error::Budget)
                };
                match &answer {
                    Ok((.., Some(net::Error::RateLimited(seconds)))) => github.limited(*seconds),
                    Ok((records, whole, _)) => {
                        let _ = cache.put("chunks", &key, &(records, whole), now());
                    }
                    Err(_) => {}
                }
                answer
            }
        };
        let error = match &answer {
            Ok((.., error)) => error.as_ref(),
            Err(error) => Some(error),
        };
        if let Some(net::Error::RateLimited(seconds)) = error {
            out.wait = out.wait.max(*seconds);
        }
        let limited = matches!(error, Some(net::Error::Budget | net::Error::RateLimited(_)));
        let (records, whole) = match &answer {
            Ok((records, whole, _)) => (records.as_slice(), *whole),
            Err(_) => (&[][..], false),
        };
        for (public, version) in chunk {
            let name = public.as_str();
            // another case of the name is kept: `affects` then cannot tell
            let mut found: Vec<Advisory> = records
                .iter()
                .filter(|record| {
                    let mut named = record.packages.keys();
                    named.any(|key| key.eq_ignore_ascii_case(name))
                        && record.affects(name, version) != Some(false)
                })
                .cloned()
                .collect();
            if !whole {
                out.unchecked += 1;
                out.github_left |= limited;
            }
            let key = format!("{name}@{version}");
            let stored = cache.get::<Vec<Advisory>>("github", &key);
            let mut stale = false;
            if whole {
                if !found.is_empty() || stored.is_some() {
                    let _ = cache.put("github", &key, &found, now());
                }
            } else {
                if let Some((_, old)) = stored
                    && !old.is_empty()
                {
                    stale = true;
                    let new: BTreeSet<String> = found.iter().map(|r| r.id.clone()).collect();
                    found.extend(old.into_iter().filter(|r| !new.contains(&r.id)));
                }
                if !found.is_empty() {
                    let _ = cache.put("github", &key, &found, now());
                }
            }
            listed.push((found, whole, stale));
        }
    }

    let ask = |key: &String, _: Option<&Advisory>| fetch.advisory(id(key));
    let wanted = keys.iter().flat_map(|(hits, ..)| hits).cloned().collect();
    let details = gather(cache, "advisories", wanted, u64::MAX, now, ask);
    out.details = details.failed + details.left;
    out.wait = out.wait.max(details.wait);

    let mut cve = false;
    let answers = keys.into_iter().zip(listed);
    for ((name, version, public, entry), (osv, gh)) in packages.into_iter().zip(answers) {
        let ((keys, osv_whole, osv_stale), (records, gh_whole, gh_stale)) = (osv, gh);
        out.checked += usize::from(osv_whole || gh_whole);
        out.stale += usize::from(osv_stale || gh_stale);
        let mut hits: Vec<_> = keys
            .iter()
            .map(|key| (id(key).to_owned(), details.got.get(key).cloned()))
            .collect();
        hits.extend(records.into_iter().map(|r| (r.id.clone(), Some(r))));
        let advice = group(name.as_str(), &version, &hits);
        if !advice.is_empty() {
            let mut ids = advice.iter().flat_map(|advice| &advice.ids);
            cve |= ids.any(|id| id.starts_with("CVE-"));
            let package = Package {
                public,
                hits,
                places: entry.places,
                dev: entry.dev,
            };
            out.flagged.insert((name, version), package);
        }
    }
    if cve {
        let ask = |_: &String, old: Option<&Kev>| fetch.kev(old);
        let mut kev = gather(cache, "kev", vec!["cisa".to_owned()], cache.ttl, now, ask);
        out.wait = out.wait.max(kev.wait);
        out.kev_left = kev.left > 0;
        out.kev = kev.got.remove("cisa");
        out.kev_gap = match (&out.kev, kev.fresh) {
            (None, _) => Some("known exploited list not available"),
            (Some(_), 0) => Some("known exploited list from an earlier check"),
            _ => None,
        };
    }
    out
}

/// The advisory id of a hit "id@modified".
fn id(hit: &str) -> &str {
    hit.split_once('@').map_or(hit, |(id, _)| id)
}

/// One answer per package, or an error.
fn affecting(
    fetch: &impl Fetch,
    packages: &[(PublicName, Version)],
) -> Result<Vec<Found>, net::Error> {
    let found = fetch.affecting(packages)?;
    if found.len() == packages.len() {
        Ok(found)
    } else {
        Err(net::Error::Invalid)
    }
}

/// The advisories and the fix of every flagged package. A fix is checked with OSV again.
pub(crate) fn resolve<'a>(
    survey: &Survey,
    packument: impl Fn(&NpmName) -> Option<&'a Packument>,
    fetch: &impl Fetch,
) -> BTreeMap<(NpmName, Version), Security> {
    let picked: Vec<_> = survey
        .flagged
        .iter()
        .map(|(key, package)| {
            let (name, installed) = key;
            let picks = candidates(name.as_str(), installed, packument(name), &package.hits);
            (key, package, picks)
        })
        .collect();
    let queries: Vec<_> = picked
        .iter()
        .flat_map(|(_, package, picks)| {
            let versions = picks.iter().flatten();
            versions.map(|version| (package.public.clone(), version.clone()))
        })
        .collect();
    let mut answers = queries
        .chunks(CHUNK)
        .flat_map(|chunk| match affecting(fetch, chunk) {
            Ok(found) => found.into_iter().map(Some).collect(),
            Err(_) => vec![None; chunk.len()],
        });

    let mut out = BTreeMap::new();
    for (key, package, picks) in picked {
        let (name, installed) = key;
        let fix = match picks {
            Err(fix) => fix,
            Ok(mut versions) => {
                let checked: Vec<_> = answers.by_ref().take(versions.len()).collect();
                let clean = checked.iter().position(|answer| {
                    let found = answer.as_ref();
                    found.is_some_and(|found| found.whole && found.hits.is_empty())
                });
                let unanswered = || {
                    checked.iter().position(|answer| {
                        let found = answer.as_ref();
                        found.is_none_or(|found| !found.whole && found.hits.is_empty())
                    })
                };
                let other = || {
                    checked.iter().position(|answer| {
                        let hits = answer.iter().flat_map(|found| &found.hits);
                        !hits.into_iter().any(|hit| hit.starts_with("MAL-"))
                    })
                };
                let unsure = clean.or_else(unanswered);
                // never a version OSV calls malware
                match unsure.or_else(other) {
                    Some(at) => {
                        let version = versions.swap_remove(at);
                        Fix::Version {
                            breaking: breaking(installed, &version),
                            verified: clean.is_some(),
                            others: unsure.is_none(),
                            version,
                        }
                    }
                    None => Fix::Unknown,
                }
            }
        };
        let mut advice = group(name.as_str(), installed, &package.hits);
        for one in &mut advice {
            one.exploited = one.sure
                && survey
                    .kev
                    .as_ref()
                    .is_some_and(|kev| one.ids.iter().any(|id| kev.cves.contains(id)));
        }
        // most urgent first: the report prints only the first few
        advice.sort_by(|a, b| {
            let key = |one: &'_ Advice| {
                let severity = Reverse(one.severity);
                (
                    !one.malicious,
                    urgency(one),
                    !one.exploited,
                    !one.sure,
                    severity,
                )
            };
            key(a).cmp(&key(b)).then_with(|| a.ids.cmp(&b.ids))
        });
        let security = Security {
            advice,
            fix,
            places: package.places.clone(),
            dev: package.dev,
        };
        out.insert(key.clone(), security);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::{Affected, Op, Range};
    use crate::report::Finding;
    use crate::version::{Assessment, Change, Update};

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
            severity: None,
            cvss: Vec::new(),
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
            severity: None,
            cvss: None,
            exploited: false,
        }
    }

    #[test]
    fn urgency_table() {
        use Severity::{Critical, High, Low, Medium};
        let rated = |severity| Advice {
            severity,
            ..advice(&["GHSA-a"], true, false)
        };
        let exploited = Advice {
            exploited: true,
            ..rated(Some(Low))
        };
        let unsure = Advice {
            sure: false,
            ..rated(Some(Critical))
        };
        for (advice, expected) in [
            (exploited, Urgency::High),
            (rated(Some(Critical)), Urgency::High),
            (rated(Some(High)), Urgency::High),
            (advice(&["MAL-a"], true, true), Urgency::High),
            (rated(Some(Medium)), Urgency::Mid),
            (rated(None), Urgency::Mid),
            (rated(Some(Low)), Urgency::Low),
            (unsure, Urgency::Mid),
        ] {
            assert_eq!(urgency(&advice), expected, "{advice:?}");
        }

        // the update rows: major, minor, deprecation, patch
        let name = || NpmName::for_test("a");
        for (change, deprecated, expected) in [
            (Change::Major, false, Urgency::Mid),
            (Change::Minor, false, Urgency::Mid),
            (Change::Patch, true, Urgency::Mid),
            (Change::Patch, false, Urgency::Low),
        ] {
            let assessment = Assessment {
                deprecated: Some(deprecated),
                latest: Some(Update {
                    version: version("2.0.0"),
                    change,
                }),
                compatible: None,
            };
            let finding = Finding::new(name(), version("1.0.0"), assessment).unwrap();
            assert_eq!(finding.urgency, expected);
        }

        // highest wins, and a development dependency is not downgraded
        let security = Security {
            advice: vec![rated(Some(Low)), rated(Some(High))],
            fix: Fix::None,
            places: Vec::new(),
            dev: true,
        };
        let finding = Finding::advised(name(), version("1.0.0"), security);
        assert_eq!(finding.urgency, Urgency::High);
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
        // fixed versions exist but all are deprecated
        let deprecated = [("1.0.0", false), ("1.5.0", true)];
        let fixable = [fixed("GHSA-a", &[], "1.2.0")];
        assert_eq!(picks(&deprecated, &fixable), Err(Fix::Unknown));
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
