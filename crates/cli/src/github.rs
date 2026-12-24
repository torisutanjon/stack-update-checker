//! The GitHub Advisory Database: which advisories affect a set of npm versions.

use crate::net::{self, Access, Request};
use crate::osv::{self, Advisory, Affected, Cvss, Range, Severity};
use crate::privacy::PublicName;
use semver::Version;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::BufReader;

const API: &str = "https://api.github.com";
const MAX_URL: usize = 7000; // a longer one is answered with 414
const PAGES: usize = 3;
const MAX_BODY: u64 = 16 << 20;

/// Runs of packages whose request URL stays within MAX_URL.
pub fn chunks(packages: &[(PublicName, Version)]) -> Vec<&[(PublicName, Version)]> {
    let empty = url(API, &[]).len();
    let (mut out, mut from, mut length) = (Vec::new(), 0, empty);
    for (at, package) in packages.iter().enumerate() {
        let added = item(package).len() + 1; // and its comma
        if at > from && length + added > MAX_URL {
            out.push(&packages[from..at]);
            (from, length) = (at, empty);
        }
        length += added;
    }
    if from < packages.len() {
        out.push(&packages[from..]);
    }
    out
}

/// The records, whether that is all of them, and why a later page was not read.
pub type Answer = (Vec<Advisory>, bool, Option<net::Error>);

/// One of `chunks`.
pub fn advisories(
    client: &net::Client,
    packages: &[(PublicName, Version)],
) -> Result<Answer, net::Error> {
    fetch_advisories(client, API, packages)
}

/// Names and versions hold only what npm::discover allows: these three need escaping.
fn item((name, version): &(PublicName, Version)) -> String {
    let name = name.as_str().replace('@', "%40").replace('/', "%2F");
    format!("{name}@{}", version.to_string().replace('+', "%2B"))
}

fn url(base: &str, packages: &[(PublicName, Version)]) -> String {
    let affects: Vec<_> = packages.iter().map(item).collect();
    format!(
        "{base}/advisories?ecosystem=npm&per_page=100&affects={}",
        affects.join(",")
    )
}

fn fetch_advisories(
    client: &net::Client,
    base: &str,
    packages: &[(PublicName, Version)],
) -> Result<Answer, net::Error> {
    let same = format!("{base}/advisories?");
    let mut next = url(base, packages);
    let mut out = Vec::new();
    for page in 0..PAGES {
        let (advisories, link) = match get(client, &next) {
            Ok(got) => got,
            Err(error) if page == 0 => return Err(error),
            Err(error) => return Ok((out, false, Some(error))),
        };
        out.extend(advisories);
        match link {
            None => return Ok((out, true, None)),
            Some(link) if link.starts_with(&same) => next = link,
            Some(_) => break,
        }
    }
    Ok((out, false, None))
}

/// One page, and the URL of the next. An unreadable Link header gives an empty one.
fn get(client: &net::Client, url: &str) -> Result<(Vec<Advisory>, Option<String>), net::Error> {
    let request = Request {
        url,
        access: Access::Api,
        accept: "application/vnd.github+json",
        limit: MAX_BODY,
        etag: None,
        modified: None,
        json: None,
    };
    let reply = client.send(&request, |body| {
        Ok(serde_json::from_reader::<_, Vec<Wire>>(BufReader::new(
            body,
        ))?)
    })?;
    let wire = reply.value.ok_or(net::Error::Invalid)?;
    let next = reply.headers.get_all("link").iter().find_map(|header| {
        let Ok(header) = header.to_str() else {
            return Some(String::new());
        };
        // by '<': the URL itself may hold commas
        header.split('<').skip(1).find_map(|link| {
            let (url, rest) = link.split_once('>')?;
            rest.contains("rel=\"next\"").then(|| url.to_owned())
        })
    });
    let advisories = wire.into_iter().map(advisory).collect::<Result<_, _>>()?;
    Ok((advisories, next))
}

#[cfg(test)]
pub(crate) fn decode(bytes: &[u8]) -> Option<Vec<Advisory>> {
    let wire: Vec<Wire> = serde_json::from_slice(bytes).ok()?;
    wire.into_iter()
        .map(advisory)
        .collect::<Result<_, _>>()
        .ok()
}

#[derive(Deserialize)]
struct Wire {
    ghsa_id: String,
    severity: Option<String>,
    identifiers: Option<Vec<Identifier>>,
    withdrawn_at: Option<String>,
    vulnerabilities: Option<Vec<Vulnerability>>,
    cvss_severities: Option<Severities>,
}

#[derive(Deserialize)]
struct Identifier {
    value: String,
}

#[derive(Deserialize)]
struct Vulnerability {
    package: Option<Package>,
    vulnerable_version_range: Option<String>,
}

#[derive(Deserialize)]
struct Package {
    ecosystem: String,
    name: Option<String>,
}

#[derive(Deserialize)]
struct Severities {
    cvss_v3: Option<Score>,
    cvss_v4: Option<Score>,
}

#[derive(Deserialize)]
struct Score {
    vector_string: Option<String>,
    score: Option<f64>,
}

fn advisory(wire: Wire) -> Result<Advisory, net::Error> {
    if !osv::is_id(&wire.ghsa_id) {
        return Err(net::Error::Invalid);
    }
    let mut packages: BTreeMap<String, Affected> = BTreeMap::new();
    for entry in wire.vulnerabilities.into_iter().flatten() {
        let Some(name) = entry
            .package
            .filter(|package| package.ecosystem == "npm")
            .and_then(|package| package.name)
        else {
            continue;
        };
        let affected = packages.entry(name).or_default();
        match entry
            .vulnerable_version_range
            .as_deref()
            .and_then(osv::bounds)
        {
            Some(all) => affected.any.push(Range {
                all,
                doubt: Vec::new(),
            }),
            None => affected.unclear = true,
        }
    }
    let cvss = wire
        .cvss_severities
        .into_iter()
        .flat_map(|s| [s.cvss_v3, s.cvss_v4])
        .flatten()
        .filter_map(|score| {
            let tenths = score.score.filter(|score| *score > 0.0);
            let tenths = tenths.map(|score| (score * 10.0).round() as u8);
            Cvss::new(score.vector_string?, tenths)
        })
        .collect();
    let aliases = wire.identifiers.into_iter().flatten().map(|id| id.value);
    Ok(Advisory {
        id: wire.ghsa_id,
        aliases: aliases.filter(|id| osv::is_id(id)).collect(),
        withdrawn: wire.withdrawn_at.is_some(),
        packages,
        severity: wire.severity.as_deref().and_then(Severity::label),
        cvss,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::testing::{self, Requests, listener, response, serve};
    use serde_json::{Value, json};

    const TEST_BASE: &str = "http://github.test";

    fn server(
        respond: impl Fn(&str, usize) -> String + Send + Sync + 'static,
    ) -> (net::Client, Requests) {
        let (l, addr) = listener();
        let requests = serve(l, respond);
        (testing::client(&[("github.test", addr)]), requests)
    }

    fn package(name: &str, version: &str) -> (PublicName, Version) {
        (PublicName::for_test(name), Version::parse(version).unwrap())
    }

    fn record(id: &str) -> Value {
        json!({
            "ghsa_id": id,
            "severity": "high",
            "identifiers": [{"type": "GHSA", "value": id}, {"type": "CVE", "value": "CVE-1"}],
            "withdrawn_at": null,
            "vulnerabilities": [
                {"package": {"ecosystem": "npm", "name": "a"}, "vulnerable_version_range": "< 2.0.0"},
                {"package": {"ecosystem": "pip", "name": "b"}, "vulnerable_version_range": "< 2.0.0"},
            ],
            "cvss_severities": {
                "cvss_v3": {"vector_string": "CVSS:3.1/AV:N", "score": 8.1},
                "cvss_v4": {"vector_string": null, "score": 0.0},
            },
        })
    }

    fn one(record: Value) -> Result<Answer, net::Error> {
        let body = json!([record]).to_string();
        let (client, _) = server(move |_, _| response("200 OK", "", &body));
        fetch_advisories(&client, TEST_BASE, &[package("a", "1.0.0")])
    }

    #[test]
    fn chunks_respect_the_url_limit_and_lose_nothing() {
        let packages: Vec<_> = (0..900)
            .map(|i| package(&format!("@scope/package-{i:04}"), "1.0.0+build"))
            .collect();
        let chunks = chunks(&packages);
        assert!(chunks.len() > 1);
        assert!(chunks.iter().all(|c| url(API, c).len() <= MAX_URL));
        assert_eq!(chunks.concat(), packages);
        assert!(super::chunks(&[]).is_empty());
        let huge = [package(&"a".repeat(MAX_URL), "1.0.0")];
        assert_eq!(super::chunks(&huge), [&huge[..]]);
    }

    #[test]
    fn pages_follow_only_the_same_endpoint() {
        let page = |link: &str| {
            let header = format!("Link: <{link}>; rel=\"next\", <{TEST_BASE}/x>; rel=\"last\"\r\n");
            response("200 OK", &header, &json!([record("GHSA-a")]).to_string())
        };
        let next = format!("{TEST_BASE}/advisories?after=c,d");
        let packages = [package("@s/n", "1.0.0+b"), package("a", "2.0.0")];

        let first = page(&next);
        let (client, requests) = server(move |_, n| match n {
            0 => first.clone(),
            _ => response("200 OK", "", &json!([record("GHSA-b")]).to_string()),
        });
        let (found, whole, _) = fetch_advisories(&client, TEST_BASE, &packages).unwrap();
        assert!(whole);
        assert_eq!(
            found.iter().map(|a| &a.id).collect::<Vec<_>>(),
            ["GHSA-a", "GHSA-b"]
        );
        let sent = requests.lock().unwrap().clone();
        assert!(
            sent[0].starts_with(
                "GET /advisories?ecosystem=npm&per_page=100&affects=%40s%2Fn@1.0.0%2Bb,a@2.0.0 "
            ),
            "{}",
            sent[0]
        );
        assert!(
            sent[0]
                .to_ascii_lowercase()
                .contains("accept: application/vnd.github+json")
        );
        assert!(
            sent[1].starts_with("GET /advisories?after=c,d "),
            "{}",
            sent[1]
        );

        // endless, failing later, foreign host, other path
        for (link, fails, requested) in [
            (next.clone(), false, PAGES),
            (next.clone(), true, 2),
            ("http://evil.test/advisories?after=c".to_owned(), false, 1),
            (format!("{TEST_BASE}/user?after=c"), false, 1),
        ] {
            let first = page(&link);
            let (client, requests) = server(move |_, n| match n {
                0 => first.clone(),
                _ if fails => response("400 Bad Request", "", ""),
                _ => first.clone(),
            });
            let (found, whole, _) = fetch_advisories(&client, TEST_BASE, &packages).unwrap();
            assert!(!whole && !found.is_empty(), "{link}");
            assert_eq!(requests.lock().unwrap().len(), requested, "{link}");
        }

        // a limit on a later page is not lost
        let first = page(&next);
        let (client, _) = server(move |_, n| match n {
            0 => first.clone(),
            _ => response("429 Too Many Requests", "Retry-After: 120\r\n", ""),
        });
        let (found, whole, error) = fetch_advisories(&client, TEST_BASE, &packages).unwrap();
        assert!(!whole && !found.is_empty());
        assert_eq!(error, Some(net::Error::RateLimited(120)));

        let (client, _) = server(|_, _| response("400 Bad Request", "", ""));
        let failed = fetch_advisories(&client, TEST_BASE, &packages);
        assert_eq!(failed, Err(net::Error::Status(400)));
    }

    #[test]
    fn withdrawn_and_zero_score() {
        let (found, whole, _) = one(record("GHSA-a")).unwrap();
        assert!(whole);
        let advisory = &found[0];
        assert!(!advisory.withdrawn);
        assert_eq!(advisory.aliases, ["GHSA-a", "CVE-1"]);
        assert_eq!(advisory.severity, Some(Severity::High));
        assert_eq!(
            advisory.cvss,
            [Cvss::new("CVSS:3.1/AV:N".to_owned(), Some(81)).unwrap()]
        );
        assert_eq!(advisory.packages.keys().collect::<Vec<_>>(), ["a"]);
        assert_eq!(advisory.affects("a", &Version::new(1, 0, 0)), Some(true));
        assert_eq!(advisory.affects("a", &Version::new(2, 0, 0)), Some(false));

        let mut gone = record("GHSA-a");
        gone["withdrawn_at"] = json!("2026-01-01T00:00:00Z");
        gone["cvss_severities"]["cvss_v3"]["score"] = json!(0.0);
        let advisory = one(gone).unwrap().0.remove(0);
        assert!(advisory.withdrawn);
        assert_eq!(advisory.cvss[0].tenths, None);

        assert_eq!(one(record("a b")), Err(net::Error::Invalid));
    }

    #[test]
    fn unparsable_range_is_unclear() {
        for range in [json!("< 2.x"), json!(null)] {
            let mut odd = record("GHSA-a");
            odd["vulnerabilities"][0]["vulnerable_version_range"] = range;
            let advisory = one(odd).unwrap().0.remove(0);
            assert_eq!(advisory.affects("a", &Version::new(1, 0, 0)), None);
        }
    }
}
