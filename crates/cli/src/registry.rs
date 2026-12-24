//! npm registry metadata, fetched through net.rs.

use crate::net::{self, Access, Request};
use crate::privacy::NpmName;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::BufReader;

const BASE: &str = "https://registry.npmjs.org";
const MAX_BODY: u64 = 64 * 1024 * 1024; // decompressed; `next` was 26 MB in 2026-12

#[derive(Debug, PartialEq, Eq)]
pub enum FetchError {
    NotPublic,
    /// Seconds to stay away, 0 if unstated.
    RateLimited(u64),
    Unavailable,
    Invalid,
    /// Only the caller produces it, when `net::Client::new` gives None.
    Proxied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packument {
    pub latest: Option<Version>, // dist-tags.latest, only if it is in `versions`
    pub versions: BTreeMap<Version, bool>, // value: deprecated
    pub etag: Option<String>,
}

/// `old` is revalidated: 304 returns it unchanged. Bump cache::SCHEMA when this parser keeps more fields.
pub fn packument(
    client: &net::Client,
    name: &NpmName,
    old: Option<&Packument>,
) -> Result<Packument, FetchError> {
    fetch(client, BASE, name, old)
}

/// Does npm show `name` without credentials? Err: no answer, never "no".
pub fn public(client: &net::Client, name: &NpmName) -> Result<bool, net::Error> {
    fetch_public(client, BASE, name)
}

fn fetch_public(client: &net::Client, base: &str, name: &NpmName) -> Result<bool, net::Error> {
    let name = name.as_str().replace('/', "%2f");
    let url = format!("{base}/-/package/{name}/dist-tags");
    let request = Request {
        url: &url,
        access: Access::Api,
        accept: "application/json",
        limit: 1024 * 1024,
        etag: None,
        modified: None,
        json: None,
    };
    let reply = client.send(&request, |body| {
        let tags: BTreeMap<String, String> = serde_json::from_reader(BufReader::new(body))?;
        if tags.is_empty() {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok(())
    });
    match reply {
        Ok(_) => Ok(true),
        Err(net::Error::Status(401 | 404)) => Ok(false),
        Err(error) => Err(error),
    }
}

fn fetch(
    client: &net::Client,
    base: &str,
    name: &NpmName,
    old: Option<&Packument>,
) -> Result<Packument, FetchError> {
    let url = format!("{base}/{}", name.as_str().replace('/', "%2f"));
    let request = Request {
        url: &url,
        access: Access::Api,
        accept: "application/vnd.npm.install-v1+json",
        limit: MAX_BODY,
        etag: old.and_then(|old| old.etag.as_deref()),
        modified: None,
        json: None,
    };
    let reply = client
        .send(&request, |body| {
            Ok(serde_json::from_reader::<_, Wire>(BufReader::new(body))?)
        })
        .map_err(|error| match error {
            net::Error::Status(401 | 403 | 404) => FetchError::NotPublic,
            net::Error::RateLimited(seconds) => FetchError::RateLimited(seconds),
            net::Error::Invalid => FetchError::Invalid,
            _ => FetchError::Unavailable,
        })?;
    let Some(wire) = reply.value else {
        return old.cloned().ok_or(FetchError::Invalid);
    };
    if wire.name != name.as_str() {
        return Err(FetchError::Invalid);
    }
    let versions: BTreeMap<Version, bool> = wire
        .versions
        .into_iter()
        .filter_map(|(version, meta)| {
            let deprecated = match meta.deprecated {
                Some(serde_json::Value::Bool(flag)) => flag,
                Some(serde_json::Value::String(text)) => !text.is_empty(),
                _ => false,
            };
            Some((Version::parse(&version).ok()?, deprecated))
        })
        .collect();
    let latest = wire
        .dist_tags
        .latest
        .and_then(|latest| Version::parse(&latest).ok())
        .filter(|latest| versions.contains_key(latest));
    let etag = reply
        .headers
        .get("etag")
        .and_then(|etag| etag.to_str().ok())
        .map(str::to_owned);
    Ok(Packument {
        latest,
        versions,
        etag,
    })
}

#[derive(Deserialize)]
struct Wire {
    name: String,
    #[serde(rename = "dist-tags", default)]
    dist_tags: Tags,
    versions: BTreeMap<String, Meta>,
}

#[derive(Deserialize, Default)]
struct Tags {
    latest: Option<String>,
}

#[derive(Deserialize)]
struct Meta {
    deprecated: Option<serde_json::Value>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::testing::{self, Requests, listener, response, serve};

    const TEST_BASE: &str = "http://registry.test";

    /// A registry that gives the same answer every time.
    fn registry(response: String) -> (net::Client, Requests) {
        let (l, addr) = listener();
        let requests = serve(l, move |_, _| response.clone());
        (testing::client(&[("registry.test", addr)]), requests)
    }

    fn fetch_one(response: String, name: &str) -> (Result<Packument, FetchError>, Requests) {
        let (client, requests) = registry(response);
        let name = NpmName::for_test(name);
        (fetch(&client, TEST_BASE, &name, None), requests)
    }

    fn ok(body: &str, name: &str) -> Result<Packument, FetchError> {
        fetch_one(response("200 OK", "", body), name).0
    }

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    #[test]
    fn terminal_escapes_in_versions_are_rejected() {
        let body = r#"{"name":"a","dist-tags":{"latest":"1.0.0-\u001b"},
            "versions":{"1.0.0":{"deprecated":"\u001b[2J"},"1.0.0-\u001b":{}}}"#;
        let printed = format!("{:?}", ok(body, "a"));
        assert!(!printed.contains("u{1b}"), "{printed}");
    }

    #[test]
    fn parses_versions_latest_and_deprecated() {
        let body = r#"{"name":"a","dist-tags":{"latest":"4.0.0"},"versions":{
            "1.0.0":{"deprecated":"use 4"},
            "2.0.0":{"deprecated":""},
            "3.0.0":{"deprecated":false},
            "4.0.0":{},
            "5.0.0":{"deprecated":true},
            "not-a-version":{}}}"#;
        let packument = ok(body, "a").unwrap();
        assert_eq!(packument.latest, Some(version("4.0.0")));
        let expected = [
            ("1.0.0", true),
            ("2.0.0", false),
            ("3.0.0", false),
            ("4.0.0", false),
            ("5.0.0", true),
        ];
        assert_eq!(
            packument.versions,
            expected.map(|(v, d)| (version(v), d)).into()
        );

        let body = r#"{"name":"a","dist-tags":{"latest":"9.0.0"},"versions":{"1.0.0":{}}}"#;
        assert_eq!(ok(body, "a").unwrap().latest, None);
        let body = r#"{"name":"a","versions":{}}"#;
        assert_eq!(ok(body, "a").unwrap().latest, None);
    }

    #[test]
    fn scoped_name_is_encoded_and_headers_sent() {
        let body = r#"{"name":"@s/n","versions":{}}"#;
        let (result, requests) = fetch_one(response("200 OK", "", body), "@s/n");
        result.unwrap();
        let request = requests.lock().unwrap()[0].to_ascii_lowercase();
        assert!(request.starts_with("get /@s%2fn http/1.1\r\n"), "{request}");
        assert!(request.contains("\r\naccept: application/vnd.npm.install-v1+json\r\n"));
        let agent = concat!(
            "\r\nuser-agent: stack-update-checker/",
            env!("CARGO_PKG_VERSION"),
            "\r\n"
        );
        assert!(request.contains(agent), "{request}");
        assert!(!request.contains("authorization"));
    }

    #[test]
    fn status_mapping() {
        for (status, expected) in [
            ("401 Unauthorized", FetchError::NotPublic),
            ("403 Forbidden", FetchError::NotPublic),
            ("404 Not Found", FetchError::NotPublic),
            ("429 Too Many Requests", FetchError::RateLimited(0)),
            ("500 Internal Server Error", FetchError::Unavailable),
        ] {
            let (result, _) = fetch_one(response(status, "", ""), "a");
            assert_eq!(result, Err(expected), "{status}");
        }
    }

    fn proof(status: &str, body: &str) -> Result<bool, net::Error> {
        let (client, _) = registry(response(status, "", body));
        fetch_public(&client, TEST_BASE, &NpmName::for_test("@s/n"))
    }

    #[test]
    fn public_status_table() {
        assert_eq!(proof("200 OK", r#"{"latest":"1.0.0"}"#), Ok(true));
        assert_eq!(proof("401 Unauthorized", ""), Ok(false));
        assert_eq!(proof("404 Not Found", ""), Ok(false));
        assert_eq!(proof("403 Forbidden", ""), Err(net::Error::Status(403)));
        assert_eq!(proof("500 Oops", ""), Err(net::Error::Unavailable));
        assert_eq!(
            proof("429 Too Many Requests", ""),
            Err(net::Error::RateLimited(0))
        );
        assert_eq!(proof("200 OK", "{}"), Err(net::Error::Invalid));
        assert_eq!(proof("200 OK", "<html>"), Err(net::Error::Invalid));
    }

    #[test]
    fn public_path_is_encoded() {
        let (client, requests) = registry(response("200 OK", "", r#"{"latest":"1.0.0"}"#));
        fetch_public(&client, TEST_BASE, &NpmName::for_test("@s/n")).unwrap();
        let request = requests.lock().unwrap()[0].to_ascii_lowercase();
        assert!(
            request.starts_with("get /-/package/@s%2fn/dist-tags http/1.1\r\n"),
            "{request}"
        );
        assert!(!request.contains("authorization"));
    }

    #[test]
    fn redirect_off_host_is_not_followed() {
        let (b, b_addr) = listener();
        let b_requests = serve(b, |_, _| {
            response("200 OK", "", r#"{"name":"a","versions":{}}"#)
        });
        let (a, a_addr) = listener();
        let a_requests = serve(a, |_, _| {
            response("302 Found", "Location: http://other.test/a\r\n", "")
        });
        let client = testing::client(&[("registry.test", a_addr), ("other.test", b_addr)]);
        let result = fetch(&client, TEST_BASE, &NpmName::for_test("a"), None);
        assert_eq!(result, Err(FetchError::Unavailable));
        assert_eq!(a_requests.lock().unwrap().len(), 1);
        assert_eq!(b_requests.lock().unwrap().len(), 0);
    }

    #[test]
    fn etag_round_trip() {
        let (l, addr) = listener();
        let requests = serve(l, |_, n| match n {
            0 => response(
                "200 OK",
                "ETag: \"v1\"\r\n",
                r#"{"name":"a","versions":{}}"#,
            ),
            _ => response("304 Not Modified", "", ""),
        });
        let client = testing::client(&[("registry.test", addr)]);
        let name = NpmName::for_test("a");
        let first = fetch(&client, TEST_BASE, &name, None).unwrap();
        assert_eq!(first.etag.as_deref(), Some("\"v1\""));
        assert_eq!(fetch(&client, TEST_BASE, &name, Some(&first)), Ok(first));
        let sent = requests.lock().unwrap()[1].to_ascii_lowercase();
        assert!(sent.contains("\r\nif-none-match: \"v1\"\r\n"), "{sent}");
    }

    #[test]
    fn wrong_name_and_bad_json_are_invalid() {
        for body in [r#"{"name":"b","versions":{}}"#, "<html>", r#"{"name":"a"}"#] {
            assert_eq!(ok(body, "a"), Err(FetchError::Invalid), "{body}");
        }
    }

    #[test]
    fn truncated_body_is_unavailable() {
        let response =
            "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{\"name\":";
        let (result, _) = fetch_one(response.to_string(), "a");
        assert_eq!(result, Err(FetchError::Unavailable));
    }

    #[test]
    #[ignore = "needs the network"]
    fn live_react() {
        let client = net::Client::new([], &Default::default()).unwrap();
        let packument = packument(&client, &NpmName::for_test("react"), None).unwrap();
        assert!(packument.latest.is_some());
    }
}
