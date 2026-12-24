//! OSV advisory data: which versions are reported, and what a record says.

use crate::net::{self, Access, Request};
use crate::privacy::PublicName;
use semver::Version;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::{self, BufReader};

const BASE: &str = "https://api.osv.dev";
pub const CHUNK: usize = 500;
const PAGES: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub hits: Vec<String>, // "id@modified"
    pub whole: bool,
}

/// At most CHUNK packages, one answer each, in order.
pub fn affecting(
    client: &net::Client,
    packages: &[(PublicName, Version)],
) -> Result<Vec<Found>, net::Error> {
    fetch_affecting(client, BASE, packages)
}

fn fetch_affecting(
    client: &net::Client,
    base: &str,
    packages: &[(PublicName, Version)],
) -> Result<Vec<Found>, net::Error> {
    if packages.len() > CHUNK {
        return Err(net::Error::Invalid);
    }
    let none = Found {
        hits: Vec::new(),
        whole: true,
    };
    let mut found = vec![none; packages.len()];
    let mut ask: Vec<(usize, Option<String>)> = (0..packages.len()).map(|i| (i, None)).collect();
    for page in 0..PAGES {
        if ask.is_empty() {
            break;
        }
        let results = match batch(client, base, packages, &ask) {
            Ok(results) => results,
            Err(error) if page == 0 => return Err(error),
            Err(_) => break,
        };
        let mut next = Vec::new();
        for (&(at, _), result) in ask.iter().zip(results) {
            let hits = result.vulns.into_iter();
            found[at]
                .hits
                .extend(hits.map(|hit| format!("{}@{}", hit.id, hit.modified)));
            if let Some(token) = result.next_page_token.filter(|token| !token.is_empty()) {
                next.push((at, Some(token)));
            }
        }
        ask = next;
    }
    for (at, _) in ask {
        found[at].whole = false;
    }
    Ok(found)
}

#[derive(Serialize)]
struct Queries<'a> {
    queries: Vec<Query<'a>>,
}

#[derive(Serialize)]
struct Query<'a> {
    package: QueryPackage<'a>,
    version: &'a Version,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<&'a str>,
}

#[derive(Serialize)]
struct QueryPackage<'a> {
    ecosystem: &'static str,
    name: &'a str,
}

#[derive(Deserialize)]
struct Batch {
    results: Vec<Answer>,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    vulns: Vec<Hit>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct Hit {
    id: String,
    modified: String,
}

fn batch(
    client: &net::Client,
    base: &str,
    packages: &[(PublicName, Version)],
    ask: &[(usize, Option<String>)],
) -> Result<Vec<Answer>, net::Error> {
    let queries = ask
        .iter()
        .map(|(at, token)| Query {
            package: QueryPackage {
                ecosystem: "npm",
                name: packages[*at].0.as_str(),
            },
            version: &packages[*at].1,
            page_token: token.as_deref(),
        })
        .collect();
    let json = serde_json::to_vec(&Queries { queries }).map_err(|_| net::Error::Invalid)?;
    let url = format!("{base}/v1/querybatch");
    let batch: Batch = send(client, &url, 32 * 1024 * 1024, Some(&json))?;
    let odd = |hit: &Hit| !is_id(&hit.id) || !is_time(&hit.modified);
    if batch.results.len() != ask.len() || batch.results.iter().any(|a| a.vulns.iter().any(odd)) {
        return Err(net::Error::Invalid);
    }
    Ok(batch.results)
}

fn send<T: DeserializeOwned>(
    client: &net::Client,
    url: &str,
    limit: u64,
    json: Option<&[u8]>,
) -> Result<T, net::Error> {
    let request = Request {
        url,
        access: Access::Api,
        accept: "application/json",
        limit,
        etag: None,
        modified: None,
        json,
    };
    let reply = client.send(&request, |body| {
        serde_json::from_reader::<_, T>(BufReader::new(body)).map_err(io::Error::from)
    })?;
    reply.value.ok_or(net::Error::Invalid)
}

pub(crate) fn is_id(text: &str) -> bool {
    (1..=100).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn is_time(text: &str) -> bool {
    (1..=40).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || b"TZ:.+-".contains(&b))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    Ge,
    Gt,
    Le,
    Lt,
}

pub type Bounds = Vec<(Op, Version)>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Range {
    pub all: Bounds,
    pub doubt: Bounds, // last known limit: beyond it unknown
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Affected {
    pub any: Vec<Range>,
    pub unclear: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub(crate) fn label(text: &str) -> Option<Self> {
        Some(match text.to_ascii_lowercase().as_str() {
            "low" => Self::Low,
            "moderate" | "medium" => Self::Medium,
            "high" => Self::High,
            "critical" => Self::Critical,
            _ => return None,
        })
    }

    /// CVSS v3 and v4 share these bands.
    fn band(tenths: u8) -> Option<Self> {
        Some(match tenths {
            1..=39 => Self::Low,
            40..=69 => Self::Medium,
            70..=89 => Self::High,
            90..=100 => Self::Critical,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cvss {
    pub vector: String,
    pub tenths: Option<u8>, // 81 = 8.1
}

impl Cvss {
    /// None unless a v3 or v4 vector that is safe to print.
    pub(crate) fn new(vector: String, tenths: Option<u8>) -> Option<Self> {
        let safe = (vector.starts_with("CVSS:3.") || vector.starts_with("CVSS:4."))
            && vector.len() <= 300
            && vector
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b":./".contains(&b));
        safe.then_some(Self { vector, tenths })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub withdrawn: bool,
    pub packages: BTreeMap<String, Affected>, // npm only
    pub severity: Option<Severity>,
    pub cvss: Vec<Cvss>,
}

impl Advisory {
    /// The higher of the label and the band of each score.
    pub fn worst(&self) -> Option<Severity> {
        let scored = self.cvss.iter().filter_map(|cvss| cvss.tenths);
        scored.filter_map(Severity::band).chain(self.severity).max()
    }

    pub fn malicious(&self) -> bool {
        self.id.starts_with("MAL-")
    }

    /// None: cannot tell.
    pub fn affects(&self, name: &str, version: &Version) -> Option<bool> {
        let affected = self.packages.get(name)?;
        let holds = |&(op, ref bound): &(Op, Version)| {
            let order = version.cmp_precedence(bound);
            match op {
                Op::Ge => order != Ordering::Less,
                Op::Gt => order == Ordering::Greater,
                Op::Le => order != Ordering::Greater,
                Op::Lt => order == Ordering::Less,
            }
        };
        let mut unclear = affected.unclear || affected.any.is_empty();
        for range in &affected.any {
            if range.all.iter().all(holds) {
                if range.doubt.iter().all(holds) {
                    return Some(true);
                }
                unclear = true;
            }
        }
        (!unclear).then_some(false)
    }
}

pub fn advisory(client: &net::Client, id: &str) -> Result<Advisory, net::Error> {
    fetch_advisory(client, BASE, id)
}

fn fetch_advisory(client: &net::Client, base: &str, id: &str) -> Result<Advisory, net::Error> {
    if !is_id(id) {
        return Err(net::Error::Invalid);
    }
    let url = format!("{base}/v1/vulns/{id}");
    let wire: Wire = send(client, &url, 8 * 1024 * 1024, None)?;
    if wire.id != id {
        return Err(net::Error::Invalid);
    }
    Ok(record(wire))
}

#[cfg(test)]
pub(crate) fn decode(bytes: &[u8]) -> Option<Advisory> {
    serde_json::from_slice(bytes).ok().map(record)
}

fn record(wire: Wire) -> Advisory {
    let mut packages: BTreeMap<String, Affected> = BTreeMap::new();
    for entry in wire.affected {
        let Some(package) = entry.package.as_ref().filter(|p| p.ecosystem == "npm") else {
            continue;
        };
        read_entry(&entry, packages.entry(package.name.clone()).or_default());
    }
    Advisory {
        id: wire.id,
        aliases: wire.aliases.into_iter().filter(|a| is_id(a)).collect(),
        withdrawn: wire.withdrawn.is_some(),
        packages,
        severity: wire
            .database_specific
            .as_ref()
            .and_then(|specific| Severity::label(specific.get("severity")?.as_str()?)),
        cvss: wire
            .severity
            .into_iter()
            .filter_map(|severity| Cvss::new(severity.score, None))
            .collect(),
    }
}

#[derive(Deserialize)]
struct Wire {
    id: String,
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    affected: Vec<Entry>,
    #[serde(default)]
    severity: Vec<Scored>,
    database_specific: Option<serde_json::Value>, // its shape differs between databases
}

#[derive(Deserialize)]
struct Scored {
    score: String,
}

#[derive(Deserialize)]
struct Entry {
    package: Option<EntryPackage>,
    #[serde(default)]
    ranges: Vec<Events>,
    #[serde(default)]
    versions: Vec<String>,
    database_specific: Option<Specific>,
}

#[derive(Deserialize)]
struct EntryPackage {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct Events {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<BTreeMap<String, String>>,
    database_specific: Option<Specific>,
}

#[derive(Deserialize)]
struct Specific {
    last_known_affected_version_range: Option<String>,
}

/// Adds what one affected[] entry says. An entry that yields no range is unclear.
fn read_entry(entry: &Entry, affected: &mut Affected) {
    let before = affected.any.len();
    for range in &entry.ranges {
        match range.kind.as_str() {
            "SEMVER" | "ECOSYSTEM" => {}
            "GIT" => continue,
            _ => {
                affected.unclear = true;
                continue;
            }
        }
        let last_known = [&range.database_specific, &entry.database_specific]
            .into_iter()
            .find_map(|s| s.as_ref()?.last_known_affected_version_range.as_deref());
        match ranges(&range.events) {
            Some((closed, open)) => {
                affected.any.extend(closed);
                if let Some(from) = open {
                    let doubt = last_known.map(bounds);
                    affected.unclear |= doubt == Some(None);
                    affected.any.push(Range {
                        all: vec![(Op::Ge, from)],
                        doubt: doubt.flatten().unwrap_or_default(),
                    });
                }
            }
            None => affected.unclear = true,
        }
    }
    for text in &entry.versions {
        match parse(text) {
            Some(version) => affected.any.push(Range {
                all: vec![(Op::Ge, version.clone()), (Op::Le, version)],
                doubt: Vec::new(),
            }),
            None => affected.unclear = true,
        }
    }
    affected.unclear |= affected.any.len() == before;
}

/// The closed ranges and where an open one starts. None: an event not understood.
fn ranges(events: &[BTreeMap<String, String>]) -> Option<(Vec<Range>, Option<Version>)> {
    // at the same version: fixed, introduced, last_affected
    const FIXED: u8 = 0;
    const INTRODUCED: u8 = 1;
    const LAST: u8 = 2;
    let mut sorted = Vec::new();
    for event in events {
        let mut fields = event.iter();
        let (Some((kind, text)), None) = (fields.next(), fields.next()) else {
            return None;
        };
        let kind = match kind.as_str() {
            "fixed" => FIXED,
            "introduced" => INTRODUCED,
            "last_affected" => LAST,
            _ => return None,
        };
        sorted.push((parse(text)?, kind));
    }
    sorted.sort_by(|a, b| a.0.cmp_precedence(&b.0).then(a.1.cmp(&b.1)));
    let mut closed = Vec::new();
    let mut open = None;
    for (version, kind) in sorted {
        if kind == INTRODUCED {
            open.get_or_insert(version);
        } else if let Some(from) = open.take() {
            let op = if kind == FIXED { Op::Lt } else { Op::Le };
            closed.push(Range {
                all: vec![(Op::Ge, from), (op, version)],
                doubt: Vec::new(),
            });
        }
    }
    Some((closed, open))
}

fn parse(text: &str) -> Option<Version> {
    if text == "0" {
        return Version::parse("0.0.0-0").ok();
    }
    // "13" and "13.0" are written for 13.0.0
    let mut text = text.to_owned();
    if text.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        for _ in text.split('.').count()..3 {
            text += ".0";
        }
    }
    Version::parse(&text).ok()
}

/// "< 1.2.3", ">= 1.0.0, <= 2.0.0", "= 1.0.0". None: not understood.
pub fn bounds(text: &str) -> Option<Bounds> {
    let mut bounds = Vec::new();
    for part in text.split(',').map(str::trim) {
        let version = part.trim_start_matches(['<', '>', '=']);
        let ops: &[Op] = match &part[..part.len() - version.len()] {
            ">=" => &[Op::Ge],
            ">" => &[Op::Gt],
            "<=" => &[Op::Le],
            "<" => &[Op::Lt],
            "=" => &[Op::Ge, Op::Le],
            _ => return None,
        };
        let version = parse(version.trim())?;
        bounds.extend(ops.iter().map(|&op| (op, version.clone())));
    }
    Some(bounds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::testing::{self, Requests, listener, response, serve};
    use serde_json::{Value, json};

    const TEST_BASE: &str = "http://osv.test";

    fn server(
        respond: impl Fn(&str, usize) -> String + Send + Sync + 'static,
    ) -> (net::Client, Requests) {
        let (l, addr) = listener();
        let requests = serve(l, respond);
        (testing::client(&[("osv.test", addr)]), requests)
    }

    fn ok(body: &Value) -> String {
        response("200 OK", "", &body.to_string())
    }

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn packages(names: &[&str]) -> Vec<(PublicName, Version)> {
        names
            .iter()
            .map(|name| (PublicName::for_test(name), version("1.0.0")))
            .collect()
    }

    fn hit(id: &str) -> Value {
        json!({"id": id, "modified": "2026-01-01T00:00:00.5Z"})
    }

    fn body(request: &str) -> Value {
        serde_json::from_str(request.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    #[test]
    fn batch_keeps_order_and_pages() {
        let (client, requests) = server(|_, n| match n {
            0 => ok(&json!({"results": [
                {"vulns": [hit("A-1")], "next_page_token": "t"},
                {},
                {"vulns": [hit("C-1")]},
            ]})),
            _ => ok(&json!({"results": [{"vulns": [hit("A-2")]}]})),
        });
        let found = fetch_affecting(&client, TEST_BASE, &packages(&["a", "b", "c"])).unwrap();
        let hits = |ids: &[&str]| Found {
            hits: ids
                .iter()
                .map(|id| format!("{id}@2026-01-01T00:00:00.5Z"))
                .collect(),
            whole: true,
        };
        assert_eq!(found, [hits(&["A-1", "A-2"]), hits(&[]), hits(&["C-1"])]);
        let requests = requests.lock().unwrap();
        assert!(requests[0].starts_with("POST /v1/querybatch "));
        let query =
            |name: &str| json!({"package": {"ecosystem": "npm", "name": name}, "version": "1.0.0"});
        assert_eq!(
            body(&requests[0]),
            json!({"queries": [query("a"), query("b"), query("c")]})
        );
        let mut again = query("a");
        again["page_token"] = json!("t");
        assert_eq!(body(&requests[1]), json!({"queries": [again]}));
    }

    #[test]
    fn short_or_odd_batch_is_invalid() {
        for reply in [
            json!({"results": []}),
            json!({"results": [{}, {}]}),
            json!({}),
            json!({"results": [{"vulns": [{"id": "a b", "modified": "2026"}]}]}),
            json!({"results": [{"vulns": [{"id": "A", "modified": "now\n"}]}]}),
            json!({"results": [{"vulns": [{"id": "A"}]}]}),
        ] {
            let text = reply.to_string();
            let (client, _) = server(move |_, _| response("200 OK", "", &text));
            let result = fetch_affecting(&client, TEST_BASE, &packages(&["a"]));
            assert_eq!(result, Err(net::Error::Invalid), "{reply}");
        }
    }

    #[test]
    fn page_failure_is_not_whole() {
        let first = json!({"results": [{"vulns": [hit("A-1")], "next_page_token": "t"}, {}]});
        for endless in [false, true] {
            let first = first.clone();
            let (client, requests) = server(move |_, n| match n {
                0 => ok(&first),
                _ if endless => ok(&json!({"results": [{"next_page_token": "t"}]})),
                _ => response("400 Bad Request", "", ""),
            });
            let found = fetch_affecting(&client, TEST_BASE, &packages(&["a", "b"])).unwrap();
            assert_eq!(found[0].hits.len(), 1);
            assert_eq!((found[0].whole, found[1].whole), (false, true));
            let sent = requests.lock().unwrap().len();
            assert_eq!(sent, if endless { PAGES } else { 2 });
        }
    }

    fn record(affected: Value) -> Advisory {
        let body = json!({"id": "GHSA-x", "affected": affected});
        let (client, _) = server(move |_, _| ok(&body));
        fetch_advisory(&client, TEST_BASE, "GHSA-x").unwrap()
    }

    fn npm(ranges: Value) -> Value {
        json!({"package": {"ecosystem": "npm", "name": "a"}, "ranges": ranges})
    }

    fn semver_range(events: Value) -> Value {
        json!([{"type": "SEMVER", "events": events}])
    }

    fn check(advisory: &Advisory, table: &[(&str, Option<bool>)]) {
        for (text, expected) in table {
            assert_eq!(
                advisory.affects("a", &version(text)),
                *expected,
                "{text} {advisory:?}"
            );
        }
    }

    #[test]
    fn affects_table() {
        let fixed = record(json!([npm(semver_range(
            json!([{"introduced": "0"}, {"fixed": "4.17.21"}])
        ))]));
        check(
            &fixed,
            &[
                ("4.17.20", Some(true)),
                ("4.17.21", Some(false)),
                ("4.17.21-rc.1", Some(true)),
                ("0.0.0-0", Some(true)),
            ],
        );
        assert_eq!(fixed.affects("b", &version("1.0.0")), None);

        let last = record(json!([npm(semver_range(
            json!([{"introduced": "1.0.0"}, {"last_affected": "2.0.0"}])
        ))]));
        check(
            &last,
            &[
                ("0.9.0", Some(false)),
                ("2.0.0", Some(true)),
                ("2.0.1", Some(false)),
            ],
        );

        let pairs = record(json!([npm(semver_range(json!([
            {"fixed": "4.0.0"},
            {"introduced": "3.0.0"},
            {"fixed": "2.0.0"},
            {"introduced": "1.0.0"},
        ])))]));
        check(
            &pairs,
            &[
                ("1.5.0", Some(true)),
                ("2.5.0", Some(false)),
                ("3.0.0", Some(true)),
                ("4.0.0", Some(false)),
            ],
        );

        let one = record(json!([npm(semver_range(
            json!([{"introduced": "1.0.0"}, {"last_affected": "1.0.0"}])
        ))]));
        check(&one, &[("1.0.0", Some(true)), ("1.0.1", Some(false))]);

        let entry =
            |from: &str, to: &str| npm(semver_range(json!([{"introduced": from}, {"fixed": to}])));
        let separate = record(json!([entry("1.0.0", "2.0.0"), entry("3.0.0", "4.0.0")]));
        check(
            &separate,
            &[
                ("1.0.0", Some(true)),
                ("3.0.0", Some(true)),
                ("2.0.0", Some(false)),
            ],
        );

        let listed = record(json!([{
            "package": {"ecosystem": "npm", "name": "a"},
            "versions": ["1.0.0", "1.0.2"],
        }]));
        check(&listed, &[("1.0.2", Some(true)), ("1.0.1", Some(false))]);

        let mut open = npm(semver_range(json!([{"introduced": "0"}])));
        open["database_specific"] = json!({"last_known_affected_version_range": "< 7.23.2"});
        check(
            &record(json!([open.clone()])),
            &[("7.0.0", Some(true)), ("7.23.2", None)],
        );
        open["database_specific"] = json!({"last_known_affected_version_range": "~7"});
        check(&record(json!([open])), &[("7.0.0", Some(true))]);

        for unknown in [
            json!([{"type": "GIT", "events": [{"introduced": "0"}]}]),
            semver_range(json!([{"introduced": "0"}, {"fixed": "two"}])),
            semver_range(json!([{"introduced": "0"}, {"limit": "2.0.0"}])),
            semver_range(json!([{"introduced": "0"}, {"surprise": "2.0.0"}])),
            json!([]),
        ] {
            check(&record(json!([npm(unknown)])), &[("1.0.0", None)]);
        }

        let other = record(json!([
            {"package": {"ecosystem": "PyPI", "name": "a"}, "versions": ["1.0.0"]},
        ]));
        assert!(other.packages.is_empty());
        check(&other, &[("1.0.0", None)]);
    }

    #[test]
    fn withdrawn_is_read() {
        let reply = json!({
            "id": "MAL-1",
            "withdrawn": "2026-01-01T00:00:00Z",
            "aliases": ["CVE-1", "bad alias"],
        });
        let (client, requests) = server(move |_, _| ok(&reply));
        let advisory = fetch_advisory(&client, TEST_BASE, "MAL-1").unwrap();
        assert!(advisory.withdrawn && advisory.malicious());
        assert_eq!(advisory.aliases, ["CVE-1"]);
        assert!(requests.lock().unwrap()[0].starts_with("GET /v1/vulns/MAL-1 "));
        assert_eq!(
            fetch_advisory(&client, TEST_BASE, "GHSA-y"),
            Err(net::Error::Invalid)
        );
        assert_eq!(
            fetch_advisory(&client, TEST_BASE, "a/../b"),
            Err(net::Error::Invalid)
        );
        assert_eq!(requests.lock().unwrap().len(), 2);
    }

    #[test]
    fn band_edges() {
        for (tenths, expected) in [
            (39, Some(Severity::Low)),
            (40, Some(Severity::Medium)),
            (69, Some(Severity::Medium)),
            (70, Some(Severity::High)),
            (89, Some(Severity::High)),
            (90, Some(Severity::Critical)),
            (0, None),
            (101, None),
        ] {
            assert_eq!(Severity::band(tenths), expected, "{tenths}");
        }
    }

    fn scored(severity: Value, database: &str) -> Advisory {
        let body = json!({
            "id": "GHSA-x",
            "severity": severity,
            "database_specific": {"severity": database},
        });
        let (client, _) = server(move |_, _| ok(&body));
        fetch_advisory(&client, TEST_BASE, "GHSA-x").unwrap()
    }

    #[test]
    fn cvss_v2_is_ignored() {
        let long = format!("CVSS:3.1/{}", "A".repeat(300));
        let advisory = scored(
            json!([
                {"type": "CVSS_V2", "score": "AV:N/AC:L/Au:N/C:P/I:P/A:P"},
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/\u{1b}[31m"},
                {"type": "CVSS_V3", "score": long},
                {"type": "CVSS_V4", "score": "CVSS:4.0/AV:N"},
            ]),
            "unrated",
        );
        let kept = Cvss {
            vector: "CVSS:4.0/AV:N".to_owned(),
            tenths: None,
        };
        assert_eq!(advisory.cvss, [kept]);
        assert_eq!((advisory.severity, advisory.worst()), (None, None));
        for (label, expected) in [
            ("LOW", Severity::Low),
            ("moderate", Severity::Medium),
            ("Medium", Severity::Medium),
            ("HIGH", Severity::High),
            ("Critical", Severity::Critical),
        ] {
            assert_eq!(scored(json!([]), label).worst(), Some(expected), "{label}");
        }
    }

    #[test]
    fn label_and_score_conflict_takes_the_higher() {
        let mut advisory = scored(json!([]), "low");
        let cvss = |tenths| Cvss::new("CVSS:3.1/AV:N".to_owned(), Some(tenths)).unwrap();
        advisory.cvss = vec![cvss(20), cvss(95)];
        assert_eq!(advisory.worst(), Some(Severity::Critical));
        advisory.severity = Some(Severity::High);
        advisory.cvss = vec![cvss(20)];
        assert_eq!(advisory.worst(), Some(Severity::High));
    }

    #[test]
    fn short_event_versions_are_padded() {
        let event = BTreeMap::from([("introduced".to_owned(), "13.0".to_owned())]);
        let (closed, open) = ranges(&[event]).unwrap();
        assert!(closed.is_empty());
        assert_eq!(open, Some(version("13.0.0")));
    }

    #[test]
    fn bounds_table() {
        let v = version;
        for (text, expected) in [
            ("< 1.2.3", Some(vec![(Op::Lt, v("1.2.3"))])),
            (
                ">= 1.0.0, <= 2.0.0",
                Some(vec![(Op::Ge, v("1.0.0")), (Op::Le, v("2.0.0"))]),
            ),
            (
                "= 1.0.0",
                Some(vec![(Op::Ge, v("1.0.0")), (Op::Le, v("1.0.0"))]),
            ),
            ("> 0", Some(vec![(Op::Gt, v("0.0.0-0"))])),
            ("", None),
            ("1.0.0", None),
            ("< 1.2", Some(vec![(Op::Lt, v("1.2.0"))])),
            (
                ">= 13.0, < 14.2.30",
                Some(vec![(Op::Ge, v("13.0.0")), (Op::Lt, v("14.2.30"))]),
            ),
            ("< 2.x", None),
            ("< 1.0.0 || > 2.0.0", None),
            ("< 1.0.0,", None),
        ] {
            assert_eq!(bounds(text), expected, "{text}");
        }
    }

    #[test]
    #[ignore = "needs the network"]
    fn live_lodash() {
        let client = net::Client::new([], &Default::default()).unwrap();
        let packages = [(PublicName::for_test("lodash"), version("4.17.20"))];
        let found = affecting(&client, &packages).unwrap();
        assert!(found[0].whole && !found[0].hits.is_empty());
        let affected = found[0].hits.iter().any(|hit| {
            let id = hit.split('@').next().unwrap();
            let advisory = advisory(&client, id).unwrap();
            advisory.affects("lodash", &packages[0].1) == Some(true)
        });
        assert!(affected, "{found:?}");
    }
}
