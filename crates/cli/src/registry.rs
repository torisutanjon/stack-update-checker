//! npm registry client. The Agent stays private: per-request config could undo https_only and proxy(None).

use crate::privacy::NpmName;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::BufReader;
use std::time::Duration;
use ureq::{Agent, Error};

const BASE: &str = "https://registry.npmjs.org";
const MAX_BODY: u64 = 64 * 1024 * 1024; // decompressed; `next` was 26 MB in 2026-12

#[derive(Debug, PartialEq, Eq)]
pub enum FetchError {
    NotPublic,
    RateLimited,
    Unavailable,
    Invalid,
    /// Only the caller produces it, when `Client::new` gives None.
    Proxied,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packument {
    pub latest: Option<Version>, // dist-tags.latest, only if it is in `versions`
    pub versions: BTreeMap<Version, bool>, // value: deprecated
}

pub struct Client {
    agent: Agent,
    base: String,
}

impl Client {
    /// None when a proxy is configured: the caller must skip the network and report coverage.
    pub fn new(env: impl IntoIterator<Item = (OsString, OsString)>) -> Option<Self> {
        let proxied = env.into_iter().any(|(key, value)| {
            let proxies = [
                "proxy",
                "all_proxy",
                "https_proxy",
                "http_proxy",
                "npm_config_proxy",
                "npm_config_https_proxy",
            ];
            !value.is_empty() && proxies.iter().any(|proxy| key.eq_ignore_ascii_case(proxy))
        });
        (!proxied).then(|| Self::build(BASE, true))
    }

    fn build(base: &str, https_only: bool) -> Self {
        let config = Agent::config_builder()
            .https_only(https_only)
            .proxy(None)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(5)))
            .user_agent(concat!("stack-update-checker/", env!("CARGO_PKG_VERSION")))
            .build();
        Self {
            agent: config.into(),
            base: base.to_owned(),
        }
    }

    pub fn packument(&self, name: &NpmName) -> Result<Packument, FetchError> {
        let url = format!("{}/{}", self.base, name.as_str().replace('/', "%2f"));
        let mut response = self
            .agent
            .get(&url)
            .header("Accept", "application/vnd.npm.install-v1+json")
            .call()
            .map_err(|error| match error {
                Error::StatusCode(401 | 403 | 404) => FetchError::NotPublic,
                Error::StatusCode(429) => FetchError::RateLimited,
                _ => FetchError::Unavailable,
            })?;
        // redirects arrive here
        if response.status() != 200 {
            return Err(FetchError::Unavailable);
        }
        let body = response.body_mut().with_config().limit(MAX_BODY).reader();
        let wire: Wire = serde_json::from_reader(BufReader::new(body)).map_err(|error| {
            if error.is_io() {
                FetchError::Unavailable
            } else {
                FetchError::Invalid
            }
        })?;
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
        Ok(Packument { latest, versions })
    }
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
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// One entry per connection, holding the request text.
    type Requests = Arc<Mutex<Vec<String>>>;

    fn listener() -> (TcpListener, String) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        (l, base)
    }

    fn serve(l: TcpListener, response: String) -> Requests {
        let requests = Requests::default();
        let seen = requests.clone();
        thread::spawn(move || {
            for stream in l.incoming() {
                let mut stream = stream.unwrap();
                let mut request = Vec::new();
                let mut buf = [0; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&request).into_owned());
                let _ = stream.write_all(response.as_bytes());
            }
        });
        requests
    }

    fn response(status: &str, headers: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn fetch(response: String, name: &str) -> (Result<Packument, FetchError>, Requests) {
        let (l, base) = listener();
        let requests = serve(l, response);
        let client = Client::build(&base, false);
        (client.packument(&NpmName::for_test(name)), requests)
    }

    fn ok(body: &str, name: &str) -> Result<Packument, FetchError> {
        fetch(response("200 OK", "", body), name).0
    }

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap()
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
        let (result, requests) = fetch(response("200 OK", "", body), "@s/n");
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
            ("429 Too Many Requests", FetchError::RateLimited),
            ("500 Internal Server Error", FetchError::Unavailable),
        ] {
            let (result, _) = fetch(response(status, "", ""), "a");
            assert_eq!(result, Err(expected), "{status}");
        }
    }

    #[test]
    fn redirect_is_not_followed() {
        let (b, b_base) = listener();
        let b_requests = serve(b, response("200 OK", "", r#"{"name":"a","versions":{}}"#));
        let location = format!("Location: {b_base}/a\r\n");
        let (result, a_requests) = fetch(response("302 Found", &location, ""), "a");
        assert_eq!(result, Err(FetchError::Unavailable));
        assert_eq!(a_requests.lock().unwrap().len(), 1);
        assert_eq!(b_requests.lock().unwrap().len(), 0);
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
        let (result, _) = fetch(response.to_string(), "a");
        assert_eq!(result, Err(FetchError::Unavailable));
    }

    #[test]
    fn proxy_env_disables_client() {
        let env = |key: &str, value: &str| [(OsString::from(key), OsString::from(value))];
        for key in [
            "proxy",
            "all_proxy",
            "https_proxy",
            "http_proxy",
            "npm_config_proxy",
            "npm_config_https_proxy",
        ] {
            for key in [key.to_owned(), key.to_ascii_uppercase()] {
                assert!(Client::new(env(&key, "http://p:1")).is_none(), "{key}");
                assert!(Client::new(env(&key, "")).is_some(), "{key}");
            }
        }
    }

    #[test]
    fn production_client_is_locked_down() {
        let client = Client::new([]).unwrap();
        assert_eq!(client.base, BASE);
        let config = client.agent.config();
        assert!(config.https_only());
        assert!(config.proxy().is_none());
        assert_eq!(config.max_redirects(), 0);
    }

    #[test]
    #[ignore = "needs the network"]
    fn live_react() {
        let client = Client::new([]).unwrap();
        let packument = client.packument(&NpmName::for_test("react")).unwrap();
        assert!(packument.latest.is_some());
    }
}
