//! Where a package publishes its news: a curated table, the npm manifest, the homepage.

use crate::markup::{self, Token};
use crate::net::{self, Access, Request};
use crate::privacy::NpmName;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use ureq::http::Uri;

pub const MAX_PAGE: u64 = 512 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sources {
    /// Canonical https://github.com/o/r or https://gitlab.com/g[/sub]/p
    pub repo: Option<String>,
    pub mono: bool,
    pub site: Option<String>,
    pub feed: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Site {
    pub feed: Option<String>,
    pub pages: Vec<String>,
}

const BASE: &str = "https://registry.npmjs.org";
const MAX_MANIFEST: u64 = 1 << 20;
/// Path segments worth reading, best first. The last two only repeat what a feed says.
const PAGES: [&str; 7] = [
    "changelog",
    "release-notes",
    "releases",
    "end-of-life",
    "eol",
    "blog",
    "news",
];
const BLOG: usize = 5;

#[derive(Deserialize)]
struct Curated {
    packages: BTreeMap<String, Sources>,
}

pub fn curated(name: &NpmName) -> Option<Sources> {
    serde_json::from_str::<Curated>(include_str!("sources.json"))
        .ok()?
        .packages
        .remove(name.as_str())
}

/// What the latest published manifest says.
pub fn manifest(client: &net::Client, name: &NpmName) -> Result<Sources, net::Error> {
    fetch_manifest(client, BASE, name)
}

fn fetch_manifest(client: &net::Client, base: &str, name: &NpmName) -> Result<Sources, net::Error> {
    let url = format!("{base}/{}/latest", name.as_str().replace('/', "%2f"));
    let request = Request {
        url: &url,
        access: Access::Api,
        accept: "application/json",
        limit: MAX_MANIFEST,
        etag: None,
        modified: None,
        json: None,
    };
    let reply = client.send(&request, |body| {
        Ok(serde_json::from_reader::<_, Value>(BufReader::new(body))?)
    })?;
    let json = reply.value.ok_or(net::Error::Invalid)?;
    if json["name"].as_str() != Some(name.as_str()) {
        return Err(net::Error::Invalid);
    }
    let repository = &json["repository"];
    let homepage = json["homepage"].as_str().and_then(clean);
    let (forge, site) = match homepage {
        Some(url) if is_forge(&url) => (Some(url), None),
        url => (
            None,
            url.filter(|url| host(url).as_deref() != Some("npmjs.com")),
        ),
    };
    Ok(Sources {
        repo: repository
            .as_str()
            .or_else(|| repository["url"].as_str())
            .and_then(repo)
            .or_else(|| forge.as_deref().and_then(repo)),
        mono: repository["directory"]
            .as_str()
            .is_some_and(|directory| !directory.is_empty()),
        site,
        feed: None,
    })
}

/// The feed and the news pages a homepage links to on its own site.
pub fn site(client: &net::Client, url: &str) -> Result<Site, net::Error> {
    let reply = page(client, url, None, None)?;
    let html = reply.value.ok_or(net::Error::Invalid)?;
    let base = reply.url.to_string();
    let home = host(&base);
    // a homepage that redirects to a forge or npm has no news of its own
    if is_forge(&base) || home.as_deref() == Some("npmjs.com") {
        return Ok(Site::default());
    }
    let resolve = |raw: &str| {
        let href = markup::attr(raw, "href")?;
        let link = clean(&net::join(&reply.url, href.trim())?.to_string())?;
        same_site(&link, &base).then_some(link)
    };
    let mut feed = None;
    let mut pages = Vec::new();
    for token in markup::tokens(&html) {
        let Token::Open(name, raw) = token else {
            continue;
        };
        if name == "link" && feed.is_none() {
            let kind = markup::attr(raw, "type").unwrap_or_default();
            if ["application/rss+xml", "application/atom+xml"]
                .iter()
                .any(|feed| kind.eq_ignore_ascii_case(feed))
            {
                feed = resolve(raw);
            }
        } else if name == "a"
            && let Some(link) = resolve(raw)
            && let Some(rank) = rank(&link)
        {
            pages.push((rank, host(&link) != home, link.len(), link));
        }
    }
    pages.sort();
    pages.dedup();
    Ok(Site {
        pages: pages
            .into_iter()
            .filter(|&(rank, ..)| feed.is_none() || rank < BLOG)
            .map(|(.., link)| link)
            .take(2)
            .collect(),
        feed,
    })
}

/// A crawled page, cut at MAX_PAGE.
pub(crate) fn page(
    client: &net::Client,
    url: &str,
    etag: Option<&str>,
    modified: Option<&str>,
) -> Result<net::Reply<String>, net::Error> {
    let request = Request {
        url,
        access: Access::Crawl,
        accept: "text/html, application/atom+xml, application/rss+xml, */*;q=0.1",
        limit: u64::MAX,
        etag,
        modified,
        json: None,
    };
    client.send(&request, |body| {
        let mut bytes = Vec::new();
        body.take(MAX_PAGE).read_to_end(&mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    })
}

/// An https URL on a named public-looking host, without query or fragment; else None.
pub(crate) fn clean(url: &str) -> Option<String> {
    if !url.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let rest = &rest[..rest.find(['?', '#']).unwrap_or(rest.len())];
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    // '@', '[' and any port but 443 fail the host characters below
    let host = authority
        .strip_suffix(":443")
        .unwrap_or(authority)
        .to_ascii_lowercase();
    let label = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    // a top-level label starting with a letter rules out every spelling of an IP
    let named = host
        .rsplit_once('.')
        .is_some_and(|(_, top)| top.starts_with(|c: char| c.is_ascii_alphabetic()));
    let dots = path.split('/').any(|segment| {
        matches!(
            segment.to_ascii_lowercase().replace("%2e", ".").as_str(),
            "." | ".."
        )
    });
    (named && host.split('.').all(label) && !dots).then(|| format!("https://{host}{path}"))
}

/// Lowercase host without "www.".
fn host(url: &str) -> Option<String> {
    let uri: Uri = url.parse().ok()?;
    let host = uri.host()?.to_ascii_lowercase();
    Some(host.strip_prefix("www.").unwrap_or(&host).to_owned())
}

fn is_forge(url: &str) -> bool {
    matches!(host(url).as_deref(), Some("github.com" | "gitlab.com"))
}

pub(crate) fn same_site(a: &str, b: &str) -> bool {
    let (Some(a), Some(b)) = (host(a), host(b)) else {
        return false;
    };
    let under = |sub: &str, of: &str| sub.strip_suffix(of).is_some_and(|rest| rest.ends_with('.'));
    a == b || under(&a, &b) || under(&b, &a)
}

/// Position of the link's last path segment in PAGES.
fn rank(link: &str) -> Option<usize> {
    let (_, path) = link.strip_prefix("https://")?.split_once('/')?;
    let last = path.trim_end_matches('/').rsplit('/').next()?;
    PAGES
        .iter()
        .position(|page| last.eq_ignore_ascii_case(page))
}

/// Any spelling of a GitHub or GitLab repository that package.json allows, made canonical.
fn repo(text: &str) -> Option<String> {
    let text = &text[..text.find(['?', '#']).unwrap_or(text.len())];
    let (host, path) = if let Some((scheme, rest)) = text.split_once("://") {
        if !["git+https", "git+ssh", "git", "ssh", "https", "http"]
            .iter()
            .any(|known| scheme.eq_ignore_ascii_case(known))
        {
            return None;
        }
        let (authority, path) = rest.split_once('/')?;
        let host = authority
            .rsplit_once('@')
            .map_or(authority, |(_, host)| host);
        (host, path)
    } else if let Some(rest) = text.strip_prefix("git@") {
        rest.split_once(':')?
    } else if let Some(path) = text.strip_prefix("github:") {
        ("github.com", path)
    } else if let Some(path) = text.strip_prefix("gitlab:") {
        ("gitlab.com", path)
    } else {
        ("github.com", text)
    };
    let host = host.to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    let github = match host {
        "github.com" => true,
        "gitlab.com" => false,
        _ => return None,
    };
    let mut segments: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    let cut = segments
        .iter()
        .enumerate()
        .position(|(at, &segment)| segment == "-" || (at >= 2 && segment == "tree"));
    segments.truncate(cut.unwrap_or(segments.len()));
    let last = segments.pop()?;
    segments.push(last.strip_suffix(".git").unwrap_or(last));
    let valid = |segment: &&str| {
        !matches!(*segment, "" | "." | "..")
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let count = if github {
        segments.len() == 2
    } else {
        segments.len() >= 2
    };
    (count && segments.iter().all(valid)).then(|| format!("https://{host}/{}", segments.join("/")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::testing::{self, Requests, listener, response, serve};

    const BASE: &str = "http://registry.test";

    /// `host` answers robots.txt with `robots`, everything else with `body`.
    fn server(host: &'static str, robots: &str, body: String) -> (net::Client, Requests) {
        let (l, addr) = listener();
        let robots = robots.to_owned();
        let requests = serve(l, move |request, _| {
            if request.starts_with("GET /robots.txt ") {
                response("200 OK", "", &robots)
            } else {
                response("200 OK", "", &body)
            }
        });
        (testing::client(&[(host, addr)]), requests)
    }

    fn links(hrefs: &[&str]) -> String {
        hrefs
            .iter()
            .map(|href| format!("<a href=\"{href}\">x</a>"))
            .collect()
    }

    fn crawl(body: String) -> Site {
        let (client, _) = server("site.test", "", body);
        site(&client, "http://site.test/").unwrap()
    }

    fn manifest_of(name: &str, body: &str) -> Result<Sources, net::Error> {
        let (client, _) = server("registry.test", "", body.to_owned());
        fetch_manifest(&client, BASE, &NpmName::for_test(name))
    }

    #[test]
    fn curated_urls_are_canonical() {
        let table: serde_json::Value = serde_json::from_str(include_str!("sources.json")).unwrap();
        let packages = table["packages"].as_object().unwrap();
        assert_eq!(table["version"], 1);
        assert_eq!(packages.len(), 16);
        for name in packages.keys() {
            let sources = curated(&NpmName::for_test(name)).unwrap();
            let url = sources.repo.unwrap();
            assert_eq!(repo(&url), Some(url.clone()), "{name}");
            assert_eq!(clean(&url), Some(url), "{name}");
            assert!(sources.feed.is_some() || sources.site.is_some(), "{name}");
            for url in [sources.feed, sources.site].into_iter().flatten() {
                assert_eq!(clean(&url), Some(url), "{name}");
            }
        }
        assert_eq!(curated(&NpmName::for_test("left-pad")), None);
    }

    #[test]
    fn repo_table() {
        for (input, expected) in [
            ("vercel/next.js", "github.com/vercel/next.js"),
            (
                "git+ssh://git@github.com/stevemao/left-pad.git",
                "github.com/stevemao/left-pad",
            ),
            ("github:moment/moment", "github.com/moment/moment"),
            (
                "https://github.com/o/r/tree/main/packages/a",
                "github.com/o/r",
            ),
            ("git+https://github.com/o/r.git#v1", "github.com/o/r"),
            ("git://github.com/o/r.git", "github.com/o/r"),
            ("http://www.GitHub.com/O/r/", "github.com/O/r"),
            ("git@github.com:o/r.git", "github.com/o/r"),
            ("gitlab:g/p", "gitlab.com/g/p"),
            (
                "https://gitlab.com/g/sub/p/-/tree/main",
                "gitlab.com/g/sub/p",
            ),
        ] {
            assert_eq!(repo(input), Some(format!("https://{expected}")), "{input}");
        }
        for input in [
            "../x",
            "o/..",
            "o/.git",
            "evil.com/o/r",
            "https://evil.com/o/r",
            "https://github.com@evil.com/o/r",
            "https://github.com/o",
            "https://github.com/o/r/issues",
            "https://github.com//r",
            "bitbucket:o/r",
            "o/r r",
            "",
        ] {
            assert_eq!(repo(input), None, "{input}");
        }
    }

    #[test]
    fn clean_table() {
        for (input, expected) in [
            ("http://A.test/x/?q#f", "https://a.test/x/"),
            ("https://a.test:443", "https://a.test"),
            ("HTTPS://a.test/", "https://a.test/"),
        ] {
            assert_eq!(clean(input).as_deref(), Some(expected), "{input}");
        }
        for input in [
            "javascript:alert(1)",
            "ftp://a.test/",
            "https://u:p@a.test/",
            "https://a.test:8443/",
            "http://a.test:80/",
            "https://127.0.0.1/",
            "https://127.1/",
            "https://[::1]/",
            "https://localhost/",
            "https://a.test./",
            "https://a..test/",
            "https://a.test/a/../b",
            "https://a.test/%2E%2e/b",
            "https://a.test/./b",
            "https://a.test/\r\nx",
            "https://a.test/a b",
            "https://a.test\\@b.test/",
            "https://é.test/",
        ] {
            assert_eq!(clean(input), None, "{input:?}");
        }
    }

    #[test]
    fn same_site_table() {
        for (a, b, expected) in [
            ("https://www.a.test/", "https://a.test/x", true),
            ("https://docs.a.test/", "https://a.test/", true),
            ("https://a.test/", "https://docs.a.test/", true),
            ("https://xa.test/", "https://a.test/", false),
            ("https://a.test.evil.test/", "https://a.test/", false),
        ] {
            assert_eq!(same_site(a, b), expected, "{a} {b}");
        }
    }

    #[test]
    fn site_finds_feed_and_changelog_and_ignores_off_site() {
        let mut body =
            r#"<link rel="alternate" type="application/atom+xml" href="https://other.test/a.xml">
            <link rel="alternate" type="application/rss+xml" href="/feed.xml">
            <link type="application/atom+xml" href="/second.xml">"#
                .to_owned();
        body += &links(&[
            "https://other.test/changelog",
            "mailto:a@site.test",
            "/../changelog",
            "/blog",
            "releases",
            "//docs.site.test/changelog",
            "/docs/changelog/?a#b",
            "/docs/changelog/",
            "/about",
        ]);
        let found = crawl(body);
        assert_eq!(found.feed.as_deref(), Some("https://site.test/feed.xml"));
        assert_eq!(
            found.pages,
            [
                "https://site.test/docs/changelog/",
                "https://docs.site.test/changelog"
            ]
        );
    }

    #[test]
    fn blog_and_news_kept_without_a_feed() {
        let found = crawl(links(&["/news", "/blog", "/news"]));
        assert_eq!(found.feed, None);
        assert_eq!(
            found.pages,
            ["https://site.test/blog", "https://site.test/news"]
        );
    }

    #[test]
    fn homepage_redirected_to_a_forge_is_empty() {
        for forge in ["github.com", "www.gitlab.com", "www.npmjs.com"] {
            let (a, a_addr) = listener();
            serve(a, move |request, _| {
                if request.starts_with("GET /robots.txt ") {
                    response("404 Not Found", "", "")
                } else {
                    response(
                        "302 Found",
                        &format!("Location: http://{forge}/o/r\r\n"),
                        "",
                    )
                }
            });
            let (b, b_addr) = listener();
            serve(b, |request, _| {
                if request.starts_with("GET /robots.txt ") {
                    response("404 Not Found", "", "")
                } else {
                    response("200 OK", "", &links(&["/o/r/releases"]))
                }
            });
            let client = testing::client(&[("site.test", a_addr), (forge, b_addr)]);
            let found = site(&client, "http://site.test/");
            assert_eq!(found, Ok(Site::default()), "{forge}");
        }
    }

    #[test]
    fn disallowed_page() {
        let (client, requests) = server("site.test", "User-agent: *\nDisallow: /\n", String::new());
        let result = site(&client, "http://site.test/");
        assert_eq!(result, Err(net::Error::Disallowed));
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn long_page_is_cut() {
        let body = "a".repeat(MAX_PAGE as usize) + &links(&["/changelog"]);
        let (client, _) = server("site.test", "", body);
        let reply = page(&client, "http://site.test/", None, None).unwrap();
        assert_eq!(reply.value.map(|text| text.len() as u64), Some(MAX_PAGE));
        assert_eq!(site(&client, "http://site.test/"), Ok(Site::default()));
    }

    #[test]
    fn manifest_reads_repository_and_homepage() {
        let body = r#"{"name":"@s/n","homepage":"http://n.test/docs#x",
            "repository":{"url":"git+https://github.com/o/r.git","directory":"packages/n"}}"#;
        let (client, requests) = server("registry.test", "", body.to_owned());
        let sources = fetch_manifest(&client, BASE, &NpmName::for_test("@s/n")).unwrap();
        let expected = Sources {
            repo: Some("https://github.com/o/r".to_owned()),
            mono: true,
            site: Some("https://n.test/docs".to_owned()),
            feed: None,
        };
        assert_eq!(sources, expected);
        let sent = requests.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].starts_with("GET /@s%2fn/latest HTTP/1.1\r\n"));
    }

    #[test]
    fn manifest_forge_homepage_and_wrong_types() {
        let body = r#"{"name":"a","homepage":"https://github.com/o/r#readme"}"#;
        let sources = manifest_of("a", body).unwrap();
        assert_eq!(sources.repo.as_deref(), Some("https://github.com/o/r"));
        assert_eq!(sources.site, None);
        for body in [
            r#"{"name":"a","repository":"x","homepage":"https://www.npmjs.com/package/a"}"#,
            r#"{"name":"a","repository":5,"homepage":["https://a.test"]}"#,
            r#"{"name":"a","repository":{"url":1,"directory":false},"homepage":"o/r"}"#,
        ] {
            assert_eq!(manifest_of("a", body), Ok(Sources::default()), "{body}");
        }
        for body in [r#"{"name":"b"}"#, "[]", "<html>"] {
            assert_eq!(manifest_of("a", body), Err(net::Error::Invalid), "{body}");
        }
        let huge = format!(r#"{{"name":"a","x":"{}"}}"#, "x".repeat(1 << 20));
        assert_eq!(manifest_of("a", &huge), Err(net::Error::Invalid));
    }
}
