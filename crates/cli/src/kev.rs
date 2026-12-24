//! CISA's catalog of vulnerabilities known to be exploited.

use crate::net::{self, Access, Request};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::BufReader;

const URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const MAX_BODY: u64 = 16 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kev {
    pub cves: BTreeSet<String>,
    pub modified: Option<String>, // Last-Modified
}

/// `old` is revalidated: 304 returns it unchanged.
pub fn catalog(client: &net::Client, old: Option<&Kev>) -> Result<Kev, net::Error> {
    fetch(client, URL, old)
}

fn fetch(client: &net::Client, url: &str, old: Option<&Kev>) -> Result<Kev, net::Error> {
    let request = Request {
        url,
        access: Access::Api,
        accept: "application/json",
        limit: MAX_BODY,
        etag: None, // the server ignores it
        modified: old.and_then(|old| old.modified.as_deref()),
        json: None,
    };
    let reply = client.send(&request, |body| {
        Ok(serde_json::from_reader::<_, Wire>(BufReader::new(body))?)
    })?;
    let Some(wire) = reply.value else {
        return old.cloned().ok_or(net::Error::Invalid);
    };
    let modified = reply.headers.get("last-modified");
    collect(
        wire,
        modified
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
    )
}

fn collect(wire: Wire, modified: Option<String>) -> Result<Kev, net::Error> {
    if wire.vulnerabilities.is_empty() || wire.vulnerabilities.len() != wire.count {
        return Err(net::Error::Invalid);
    }
    Ok(Kev {
        cves: wire.vulnerabilities.into_iter().map(|v| v.cve).collect(),
        modified,
    })
}

#[cfg(test)]
pub(crate) fn decode(bytes: &[u8]) -> Option<Kev> {
    collect(serde_json::from_slice(bytes).ok()?, None).ok()
}

#[derive(Deserialize)]
struct Wire {
    count: usize,
    vulnerabilities: Vec<Vulnerability>,
}

#[derive(Deserialize)]
struct Vulnerability {
    #[serde(rename = "cveID")]
    cve: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::testing::{self, Requests, listener, response, serve};

    const TEST_URL: &str = "http://kev.test/kev.json";
    const DATE: &str = "Tue, 22 Dec 2026 10:00:00 GMT";

    fn server(reply: String) -> (net::Client, Requests) {
        let (l, addr) = listener();
        let requests = serve(l, move |_, _| reply.clone());
        (testing::client(&[("kev.test", addr)]), requests)
    }

    fn catalog_of(body: &str) -> Result<Kev, net::Error> {
        let headers = format!("Last-Modified: {DATE}\r\nETag: \"e\"\r\n");
        let (client, _) = server(response("200 OK", &headers, body));
        fetch(&client, TEST_URL, None)
    }

    #[test]
    fn reads_cves() {
        let kev = catalog_of(
            r#"{"count": 2, "vulnerabilities": [{"cveID": "CVE-2", "x": 1}, {"cveID": "CVE-1"}]}"#,
        )
        .unwrap();
        assert_eq!(kev.cves, ["CVE-1", "CVE-2"].map(str::to_owned).into());
        assert_eq!(kev.modified.as_deref(), Some(DATE));
    }

    #[test]
    fn not_modified_keeps_old() {
        let old = Kev {
            cves: ["CVE-1".to_owned()].into(),
            modified: Some(DATE.to_owned()),
        };
        let (client, requests) = server(response("304 Not Modified", "", ""));
        assert_eq!(fetch(&client, TEST_URL, Some(&old)), Ok(old));
        let sent = requests.lock().unwrap()[0].to_ascii_lowercase();
        let since = format!("\r\nif-modified-since: {}\r\n", DATE.to_ascii_lowercase());
        assert!(sent.contains(&since), "{sent}");
        assert!(!sent.contains("if-none-match"), "{sent}");
        assert_eq!(fetch(&client, TEST_URL, None), Err(net::Error::Status(304)));
    }

    #[test]
    fn empty_or_short_catalog_is_invalid() {
        for body in [
            r#"{"count": 0, "vulnerabilities": []}"#,
            r#"{"count": 2, "vulnerabilities": [{"cveID": "CVE-1"}]}"#,
            r#"{"vulnerabilities": [{"cveID": "CVE-1"}]}"#,
            r#"{"count": 1}"#,
            "<html>",
        ] {
            assert_eq!(catalog_of(body), Err(net::Error::Invalid), "{body}");
        }
    }
}
