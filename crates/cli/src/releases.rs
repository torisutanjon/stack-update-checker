//! The releases of a repository, and the one that matches a package version.

use crate::net::{self, Access, Request};
use crate::{pages, sources};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::io::BufReader;

const API: &str = "https://api.github.com";
const GITLAB: &str = "https://gitlab.com";
const MAX_BODY: u64 = 8 << 20;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Release {
    pub tag: String,
    pub date: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Releases {
    pub list: Vec<Release>,
    pub etag: Option<String>,
}

/// `repo` is a canonical https URL; `old` is revalidated: 304 returns it unchanged.
pub fn releases(
    client: &net::Client,
    repo: &str,
    old: Option<&Releases>,
) -> Result<Releases, net::Error> {
    fetch(client, API, GITLAB, repo, old)
}

fn fetch(
    client: &net::Client,
    api: &str,
    gitlab: &str,
    repo: &str,
    old: Option<&Releases>,
) -> Result<Releases, net::Error> {
    let etag = old.and_then(|old| old.etag.as_deref());
    let unchanged = || old.cloned().ok_or(net::Error::Invalid);
    let (mut list, headers) = if let Some(path) = repo.strip_prefix("https://github.com/") {
        let url = format!("{api}/repos/{path}/releases?per_page=100");
        let request = Request {
            url: &url,
            access: Access::Api,
            accept: "application/vnd.github+json",
            limit: MAX_BODY,
            etag,
            modified: None,
            json: None,
        };
        let reply = client.send(&request, |body| {
            Ok(serde_json::from_reader::<_, Vec<Wire>>(BufReader::new(
                body,
            ))?)
        })?;
        let Some(wire) = reply.value else {
            return unchanged();
        };
        let list: Vec<_> = wire
            .into_iter()
            .map(|wire| Release {
                tag: wire.tag_name,
                date: wire.published_at.as_deref().and_then(pages::day),
            })
            .collect();
        (list, reply.headers)
    } else if let Some(path) = repo.strip_prefix("https://gitlab.com/") {
        let url = format!("{gitlab}/{path}/-/releases.atom");
        let reply = sources::page(client, &url, etag, None)?;
        let Some(text) = reply.value else {
            return unchanged();
        };
        let list = pages::feed(&text, &reply.url.to_string())
            .into_iter()
            .filter_map(|item| {
                let (_, tag) = item.url.split_once("/-/releases/")?;
                let tag = [
                    ("%40", "@"),
                    ("%2F", "/"),
                    ("%2f", "/"),
                    ("%2B", "+"),
                    ("%2b", "+"),
                ]
                .iter()
                .fold(tag.to_owned(), |tag, (from, to)| tag.replace(from, to));
                Some(Release {
                    tag,
                    date: item.date,
                })
            })
            .collect();
        (list, reply.headers)
    } else {
        return Err(net::Error::Blocked);
    };
    // tags end up in printed URLs
    list.retain(|release| {
        (1..=200).contains(&release.tag.len())
            && release
                .tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._@/+-".contains(&b))
    });
    let etag = headers
        .get("etag")
        .and_then(|etag| etag.to_str().ok())
        .map(str::to_owned);
    Ok(Releases { list, etag })
}

#[derive(Deserialize)]
struct Wire {
    tag_name: String,
    published_at: Option<String>,
}

/// The release of exactly `version`. In a repository of many packages a plain tag is not enough.
pub fn find<'a>(
    list: &'a [Release],
    name: &str,
    repo: &str,
    mono: bool,
    version: &Version,
) -> Option<&'a Release> {
    let leaf = name.rsplit('/').next().unwrap_or(name);
    let tagged = |tag: String| list.iter().find(|release| release.tag == tag);
    let qualified = [name, leaf].into_iter().find_map(|name| {
        ["@", "@v", "-v", "/v", "/"]
            .iter()
            .find_map(|separator| tagged(format!("{name}{separator}{version}")))
    });
    qualified.or_else(|| {
        let repo = repo.rsplit('/').next().unwrap_or(repo);
        let plain = !mono
            || leaf == repo.strip_suffix(".js").unwrap_or(repo)
            || !list.iter().any(|release| release.tag.contains('@'));
        plain
            .then(|| tagged(format!("v{version}")).or_else(|| tagged(version.to_string())))
            .flatten()
    })
}

pub fn link(repo: &str, tag: &str) -> String {
    if repo.starts_with("https://github.com/") {
        format!("{repo}/releases/tag/{tag}")
    } else {
        format!("{repo}/-/releases/{}", tag.replace('/', "%2F"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::testing::{self, Requests, listener, response, serve};

    const API: &str = "http://api.test";
    const LAB: &str = "http://gitlab.test";

    fn server(
        host: &'static str,
        respond: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> (net::Client, Requests) {
        let (l, addr) = listener();
        let requests = serve(l, move |request, _| respond(request));
        (testing::client(&[(host, addr)]), requests)
    }

    fn github(client: &net::Client, old: Option<&Releases>) -> Result<Releases, net::Error> {
        fetch(client, API, LAB, "https://github.com/o/r", old)
    }

    fn release(tag: &str, date: Option<&str>) -> Release {
        Release {
            tag: tag.to_owned(),
            date: date.map(str::to_owned),
        }
    }

    fn found(tags: &[&str], name: &str, repo: &str, mono: bool, version: &str) -> Option<String> {
        let list: Vec<_> = tags.iter().map(|tag| release(tag, None)).collect();
        let version = Version::parse(version).unwrap();
        find(&list, name, repo, mono, &version).map(|release| release.tag.clone())
    }

    #[test]
    fn terminal_escapes_in_tags_are_dropped() {
        let body = r#"[{"tag_name":"v1\u001b[31m","published_at":"\u001b"},{"tag_name":"v2"}]"#;
        let (client, _) = server("api.test", move |_| response("200 OK", "", body));
        let found = github(&client, None).unwrap();
        assert_eq!(found.list, [release("v2", None)]);
    }

    #[test]
    fn find_table() {
        let vite = "https://github.com/vitejs/vite";
        let tags = [
            "plugin-legacy@8.2.7",
            "v8.4.6",
            "v8.2.7",
            "create-vite@8.4.0",
        ];
        assert_eq!(
            found(&tags, "vite", vite, true, "8.4.6").as_deref(),
            Some("v8.4.6")
        );
        assert_eq!(
            found(&tags, "@vitejs/plugin-legacy", vite, true, "8.2.7").as_deref(),
            Some("plugin-legacy@8.2.7")
        );
        let tags = ["plugin-legacy@8.2.7", "v8.4.2"];
        assert_eq!(found(&tags, "create-vite", vite, true, "8.4.2"), None);
        for (tags, name, repo, mono, version, expected) in [
            (
                &["svelte@5.63.0"][..],
                "svelte",
                "https://github.com/sveltejs/svelte",
                true,
                "5.63.0",
                "svelte@5.63.0",
            ),
            (
                &["0.45.4"],
                "drizzle-orm",
                "https://github.com/drizzle-team/drizzle-orm",
                false,
                "0.45.4",
                "0.45.4",
            ),
            (
                &["vsix-22.3.0", "v22.3.4"],
                "@angular/core",
                "https://github.com/angular/angular",
                true,
                "22.3.4",
                "v22.3.4",
            ),
            (
                &["a@1.0.0", "v16.0.0"],
                "next",
                "https://github.com/vercel/next.js",
                true,
                "16.0.0",
                "v16.0.0",
            ),
            (
                &["v1.0.0", "core/v1.0.0"],
                "@s/core",
                "https://github.com/o/r",
                true,
                "1.0.0",
                "core/v1.0.0",
            ),
        ] {
            let tag = found(tags, name, repo, mono, version);
            assert_eq!(tag.as_deref(), Some(expected), "{name}");
        }
        // exact version only
        assert_eq!(
            found(&["v1.0.0-rc.1", "v1.0.00"], "r", vite, false, "1.0.0"),
            None
        );
    }

    #[test]
    fn links() {
        assert_eq!(
            link("https://github.com/o/r", "a/v1"),
            "https://github.com/o/r/releases/tag/a/v1"
        );
        assert_eq!(
            link("https://gitlab.com/g/p", "a/v1"),
            "https://gitlab.com/g/p/-/releases/a%2Fv1"
        );
    }

    #[test]
    fn github_releases_after_a_same_host_redirect() {
        let body = r#"[{"tag_name":"v2","published_at":"2025-06-03T10:00:00Z","body":"x"},
            {"tag_name":"v1","published_at":null},
            {"tag_name":"v0\u001b[31m","published_at":null},
            {"tag_name":""}]"#;
        let (client, requests) = server("api.test", move |request| {
            if request.starts_with("GET /repos/o/r/releases?per_page=100 ") {
                response("301 Moved", "Location: /repositories/1/releases\r\n", "")
            } else {
                response("200 OK", "ETag: \"e\"\r\n", body)
            }
        });
        let expected = Releases {
            list: vec![release("v2", Some("2025-06-03")), release("v1", None)],
            etag: Some("\"e\"".to_owned()),
        };
        assert_eq!(github(&client, None), Ok(expected));
        let sent = requests.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert!(sent[0].contains("application/vnd.github+json"));
    }

    #[test]
    fn not_modified_keeps_the_old_list() {
        let (client, requests) = server("api.test", |_| response("304 Not Modified", "", ""));
        let old = Releases {
            list: vec![release("v1", None)],
            etag: Some("\"e\"".to_owned()),
        };
        assert_eq!(github(&client, Some(&old)), Ok(old.clone()));
        assert!(requests.lock().unwrap()[0].contains("if-none-match: \"e\""));
    }

    #[test]
    fn oversized_json_is_invalid() {
        let body = format!(r#"[{{"tag_name":"v1","body":"{}"}}]"#, "x".repeat(8 << 20));
        let (client, _) = server("api.test", move |_| response("200 OK", "", &body));
        assert_eq!(github(&client, None), Err(net::Error::Invalid));
    }

    fn gitlab(robots: &'static str) -> (Result<Releases, net::Error>, usize) {
        let atom = r#"<feed><entry><title>one</title>
            <link href="http://gitlab.test/g/p/-/releases/%40s%2Fa%401.0.0%2Bb"/>
            <updated>2025-06-03T10:00:00Z</updated></entry>
            <entry><link href="http://gitlab.test/g/p/-/releases/v1%1B"/></entry>
            <entry><link href="http://gitlab.test/g/p/-/tags/v2"/></entry></feed>"#;
        let (client, requests) = server("gitlab.test", move |request| {
            if request.starts_with("GET /robots.txt ") {
                response("200 OK", "", robots)
            } else if request.starts_with("GET /g/p/-/releases.atom ") {
                response("200 OK", "", atom)
            } else {
                response("404 Not Found", "", "")
            }
        });
        let found = fetch(&client, API, LAB, "https://gitlab.com/g/p", None);
        let sent = requests.lock().unwrap().len();
        (found, sent)
    }

    #[test]
    fn gitlab_atom() {
        let expected = Releases {
            list: vec![release("@s/a@1.0.0+b", Some("2025-06-03"))],
            etag: None,
        };
        assert_eq!(gitlab(""), (Ok(expected), 2));
    }

    #[test]
    fn gitlab_robots_disallow() {
        assert_eq!(
            gitlab("User-agent: *\nDisallow: /\n"),
            (Err(net::Error::Disallowed), 1)
        );
    }
}
