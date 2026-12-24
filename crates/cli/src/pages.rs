//! Items of a feed or a news page, and what their titles say about a package.

use crate::markup::{self, Token};
use crate::net;
use crate::sources::{self, clean, same_site};
use crate::version::{Change, Update};
use serde::{Deserialize, Serialize};
use ureq::http::Uri;

const MAX_ITEMS: usize = 100;
const MAX_TITLE: usize = 200; // characters
const MAX_HTML_ITEMS: usize = 200;
const PHRASES: [&[&str]; 6] = [
    &["end", "of", "life"],
    &["end-of-life"],
    &["eol"],
    &["end", "of", "support"],
    &["no", "longer", "supported"],
    &["no", "longer", "maintained"],
];
const PRERELEASE: [&str; 7] = [
    "beta",
    "rc",
    "candidate",
    "alpha",
    "canary",
    "preview",
    "next",
];
const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub title: String,
    pub url: String,
    pub date: Option<String>, // YYYY-MM-DD
}

/// What one crawled URL said.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    pub items: Vec<Item>,
    pub etag: Option<String>,
    pub modified: Option<String>,
}

/// A feed or a news page; `old` is revalidated: 304 returns it unchanged.
pub fn read(client: &net::Client, url: &str, old: Option<&Page>) -> Result<Page, net::Error> {
    let etag = old.and_then(|old| old.etag.as_deref());
    let modified = old.and_then(|old| old.modified.as_deref());
    let reply = sources::page(client, url, etag, modified)?;
    let Some(text) = reply.value else {
        return old.cloned().ok_or(net::Error::Invalid);
    };
    let base = reply.url.to_string();
    let is_feed = markup::tokens(&text)
        .find_map(|token| match token {
            Token::Open(name, _) => Some(matches!(name.as_str(), "rss" | "feed" | "rdf:rdf")),
            _ => None,
        })
        .unwrap_or(false);
    let header = |name: &str| {
        let value = reply.headers.get(name)?.to_str().ok()?;
        Some(value.to_owned())
    };
    Ok(Page {
        items: if is_feed {
            feed(&text, &base)
        } else {
            html(&text, &base)
        },
        etag: header("etag"),
        modified: header("last-modified"),
    })
}

/// A link on the site of `base`, canonical.
fn resolve(base_uri: &Uri, base: &str, href: &str) -> Option<String> {
    let link = clean(&net::join(base_uri, href.trim())?.to_string())?;
    same_site(&link, base).then_some(link)
}

/// One line, without control characters, bounded.
fn title(text: &str) -> String {
    let words: Vec<_> = text.split_whitespace().collect();
    let line = words.join(" ");
    line.chars()
        .filter(|c| !c.is_control())
        .take(MAX_TITLE)
        .collect()
}

/// The headings and same-site links of a page, in document order of their close tags.
pub(crate) fn html(text: &str, base: &str) -> Vec<Item> {
    let (Ok(base_uri), Some(page)) = (base.parse::<Uri>(), clean(base)) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    let mut heading: Option<(String, String, String)> = None; // tag, url, text
    let mut link: Option<(String, String)> = None; // url, text
    for token in markup::tokens(text) {
        let found = match token {
            Token::Open(name, raw) => {
                if matches!(name.as_str(), "h1" | "h2" | "h3") {
                    let id = markup::attr(raw, "id").filter(|id| {
                        !id.is_empty()
                            && id
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                    });
                    let url = id.map_or_else(|| page.clone(), |id| format!("{page}#{id}"));
                    heading = Some((name, url, String::new()));
                } else if name == "a" {
                    link = markup::attr(raw, "href")
                        .and_then(|href| resolve(&base_uri, base, &href))
                        .map(|url| (url, String::new()));
                }
                continue;
            }
            Token::Text(text) => {
                if let Some((.., content)) = &mut heading {
                    *content += &text;
                }
                if let Some((_, content)) = &mut link {
                    *content += &text;
                }
                continue;
            }
            Token::Close(name) if name == "a" => link.take(),
            Token::Close(name) => heading
                .take_if(|(open, ..)| *open == name)
                .map(|(_, url, content)| (url, content)),
        };
        let Some((url, content)) = found else {
            continue;
        };
        let title = title(&content);
        if !title.is_empty() {
            items.push(Item {
                title,
                url,
                date: None,
            });
            if items.len() == MAX_HTML_ITEMS {
                break;
            }
        }
    }
    items
}

/// Lowercase letters and digits only.
fn squash(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// What titles call a package.
pub fn names(name: &str, repo: Option<&str>, mono: bool) -> Vec<String> {
    let (scope, leaf) = name
        .strip_prefix('@')
        .and_then(|name| name.split_once('/'))
        .map_or((None, name), |(scope, leaf)| (Some(scope), leaf));
    let repo = repo
        .filter(|_| !mono)
        .and_then(|repo| repo.rsplit('/').next());
    [Some(leaf), scope.filter(|_| leaf == "core"), repo]
        .into_iter()
        .flatten()
        .map(squash)
        .filter(|name| !name.is_empty())
        .collect()
}

fn words(title: &str) -> Vec<&str> {
    const PUNCTUATION: &str = "():,;!?\"'";
    title
        .split_whitespace()
        .map(|word| {
            word.trim_start_matches(|c| PUNCTUATION.contains(c))
                .trim_end_matches(|c| c == '.' || PUNCTUATION.contains(c))
        })
        .collect()
}

/// Every place one of `names` stands: its first word, the word after it, and that word.
fn after<'a>(title: &'a str, names: &[String]) -> Vec<(usize, usize, &'a str)> {
    let words = words(title);
    let mut found = Vec::new();
    for start in 0..words.len() {
        for end in start + 1..=words.len().min(start + 3) {
            if squash(words[start]).is_empty() || squash(words[end - 1]).is_empty() {
                continue;
            }
            let joined = squash(&words[start..end].concat());
            let short = joined.strip_suffix("js");
            if names
                .iter()
                .any(|name| *name == joined || Some(name.as_str()) == short)
            {
                found.push((start, end, words.get(end).copied().unwrap_or_default()));
            }
        }
    }
    found
}

fn unprefixed(word: &str) -> &str {
    word.strip_prefix(['v', 'V']).unwrap_or(word)
}

/// Does the title say that `update` is out?
pub fn announces(
    page_url: &str,
    item: &Item,
    names: &[String],
    mono: bool,
    update: &Update,
) -> bool {
    let version = &update.version;
    let full = version.to_string();
    let short =
        (update.change != Change::Patch).then(|| format!("{}.{}", version.major, version.minor));
    let found = after(&item.title, names);
    let words = words(&item.title);
    let named = found.iter().any(|&(.., next)| {
        let next = unprefixed(next);
        next == full || short.as_deref() == Some(next)
    });
    // a heading is its page or an anchor in it; links never keep a fragment
    let heading = !mono
        && page_url
            .split_once("://")
            .and_then(|(_, rest)| rest.split_once('/'))
            .is_some_and(|(_, path)| path.to_ascii_lowercase().contains("changelog"))
        && (item.url == page_url || item.url.contains('#'))
        && words.first().is_some_and(|word| unprefixed(word) == full);
    let prerelease = words.iter().enumerate().any(|(at, word)| {
        let word = word.to_ascii_lowercase();
        let word = word.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
        PRERELEASE.contains(&word)
            && !found
                .iter()
                .any(|&(start, end, _)| (start..end).contains(&at))
    });
    (named || heading) && !prerelease
}

/// Does the title say that `major` is no longer supported?
pub fn ends(item: &Item, names: &[String], major: u64) -> bool {
    let words: Vec<_> = words(&item.title)
        .iter()
        .map(|word| word.to_lowercase())
        .collect();
    let words: Vec<_> = words.iter().map(String::as_str).collect();
    let major = major.to_string();
    let is_major = |word: &str| {
        let word = word.to_ascii_lowercase();
        unprefixed(&word).strip_prefix(&major).is_some_and(|rest| {
            rest.is_empty()
                || rest.strip_prefix('.').is_some_and(|rest| {
                    rest.split('.').all(|part| {
                        part == "x"
                            || (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                    })
                })
        })
    };
    // another version must not borrow the phrase
    let versionish = |word: &str| unprefixed(word).starts_with(|c: char| c.is_ascii_digit());
    after(&item.title, names)
        .into_iter()
        .filter(|&(.., next)| is_major(next))
        .any(|(start, end, _)| {
            // ponytail: any distance after the version; bound it if unrelated phrases match
            let stop = (end + 1..words.len())
                .find(|&at| versionish(words[at]) && !is_major(words[at]))
                .unwrap_or(words.len());
            let follows = (end + 1..stop).any(|at| {
                PHRASES.iter().any(|phrase| {
                    words[at..].starts_with(phrase)
                        && !matches!(words.get(at + phrase.len()), Some(&("for" | "of")))
                })
            });
            let joined = start > 0 && matches!(words[start - 1], "for" | "of");
            let before = &words[..start - usize::from(joined)];
            follows
                || PHRASES.iter().any(|phrase| {
                    before
                        .strip_suffix(*phrase)
                        .is_some_and(|head| !head.iter().any(|word| versionish(word)))
                })
        })
}

/// Items on the feed's own site; one cut off before its close tag is dropped.
pub fn feed(text: &str, base: &str) -> Vec<Item> {
    let Ok(base_uri) = base.parse::<Uri>() else {
        return Vec::new();
    };
    let resolve = |href: &str| resolve(&base_uri, base, href);
    let mut items = Vec::new();
    let mut draft: Option<Draft> = None;
    let mut open: Vec<String> = Vec::new(); // inside the item
    let mut content = String::new(); // of the direct child that is open
    for token in markup::tokens(text) {
        let Some(item) = draft.as_mut() else {
            if let Token::Open(name, _) = token
                && (name == "item" || name == "entry")
            {
                draft = Some(Draft::default());
                open.clear();
            }
            continue;
        };
        match token {
            Token::Open(name, raw) => {
                if open.is_empty() {
                    content.clear();
                    let alternate = markup::attr(raw, "rel")
                        .is_none_or(|rel| rel.eq_ignore_ascii_case("alternate"));
                    if name == "link" && alternate && item.url.is_none() {
                        item.url = markup::attr(raw, "href").and_then(|href| resolve(&href));
                    }
                }
                // bounded, so the close-tag search is too
                if open.len() < 256 {
                    open.push(name);
                }
            }
            Token::Text(text) if !open.is_empty() => content += &text,
            Token::Text(_) => {}
            Token::Close(name) => {
                if let Some(at) = open.iter().rposition(|open| *open == name) {
                    open.truncate(at);
                    if at > 0 {
                        continue;
                    }
                    match name.as_str() {
                        "title" if item.title.is_empty() => {
                            item.title = title(&content);
                        }
                        "link" if item.url.is_none() && !content.trim().is_empty() => {
                            item.url = resolve(&content);
                        }
                        "pubdate" | "published" => item.published = day(&content),
                        "updated" => item.updated = day(&content),
                        _ => {}
                    }
                } else if (name == "item" || name == "entry")
                    && let Some(item) = draft.take()
                    && let Some(url) = item.url
                {
                    items.push(Item {
                        title: item.title,
                        url,
                        date: item.published.or(item.updated),
                    });
                    if items.len() == MAX_ITEMS {
                        break;
                    }
                }
            }
        }
    }
    items
}

#[derive(Default)]
struct Draft {
    title: String,
    url: Option<String>,
    published: Option<String>,
    updated: Option<String>,
}

/// The day of an ISO 8601 or RFC 822 date.
pub(crate) fn day(text: &str) -> Option<String> {
    let text = text.trim();
    let number = |part: &str, len: usize| {
        (part.len() <= len && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse::<u32>().ok())
            .flatten()
    };
    let iso = text.get(..10).and_then(|date| {
        let mut parts = date.split('-');
        let (year, month, day) = (parts.next()?, parts.next()?, parts.next()?);
        (year.len() == 4 && month.len() == 2 && day.len() == 2).then_some(())?;
        Some((number(year, 4)?, number(month, 2)?, number(day, 2)?))
    });
    let (year, month, day) = iso.or_else(|| {
        let mut words = text
            .split_whitespace()
            .skip_while(|word| word.ends_with(','));
        let (day, month, year) = (words.next()?, words.next()?, words.next()?);
        let month = MONTHS
            .iter()
            .position(|name| month.eq_ignore_ascii_case(name))?;
        (year.len() == 4).then_some(())?;
        Some((number(year, 4)?, month as u32 + 1, number(day, 2)?))
    })?;
    ((1..=12).contains(&month) && (1..=31).contains(&day))
        .then(|| format!("{year:04}-{month:02}-{day:02}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::testing::{self, Requests, listener, response, serve};
    use semver::Version;

    fn item(title: &str, url: &str, date: Option<&str>) -> Item {
        Item {
            title: title.to_owned(),
            url: url.to_owned(),
            date: date.map(str::to_owned),
        }
    }

    #[test]
    fn rss() {
        let text = r#"<rss><channel><title>Site</title><link>https://a.test/</link>
            <item><title> one
              <![CDATA[two]]> </title><link> /a?x#y </link><pubDate>Tue, 03 Jun 2025 10:00:00 GMT</pubDate></item>
            <item><source><title>no</title><link>/no</link></source><title>b</title><link>https://www.a.test/b</link></item>
            <item><title>off site</title><link>https://other.test/x</link></item>
            <item><title>no link</title></item>
            <item><title>cut</title><link>/cut</link>"#;
        assert_eq!(
            feed(text, "https://a.test/feed.xml"),
            [
                item("one two", "https://a.test/a", Some("2025-06-03")),
                item("b", "https://www.a.test/b", None),
            ]
        );
    }

    #[test]
    fn atom() {
        let text = r#"<feed><entry><title type="html">v1</title>
            <link rel="self" href="/self"/><link rel="alternate" href="/r/v1"/><link href="/second"/>
            <content type="xhtml"><div><title>no</title></div></content>
            <updated>2025-01-02T00:00:00Z</updated><published>2025-01-01T00:00:00Z</published></entry>
            <entry><link href="r/v2"/><updated>2025-02-02T00:00:00Z</updated></entry></feed>"#;
        assert_eq!(
            feed(text, "https://a.test/feed/atom"),
            [
                item("v1", "https://a.test/r/v1", Some("2025-01-01")),
                item("", "https://a.test/feed/r/v2", Some("2025-02-02")),
            ]
        );
    }

    #[test]
    fn limits() {
        let one = format!(
            "<item><title>{}</title><link>/a</link></item>",
            "é".repeat(300)
        );
        let found = feed(&one.repeat(101), "https://a.test/");
        assert_eq!(found.len(), 100);
        assert_eq!(found[0].title, "é".repeat(200));
    }

    #[test]
    fn days() {
        for (input, expected) in [
            ("2025-06-03", "2025-06-03"),
            ("2025-06-03T10:00:00+02:00", "2025-06-03"),
            ("Tue, 3 Jun 2025 10:00:00 GMT", "2025-06-03"),
            (" 31 dec 2025", "2025-12-31"),
        ] {
            assert_eq!(day(input).as_deref(), Some(expected), "{input}");
        }
        for input in [
            "2025-13-01",
            "2025-00-01",
            "2025-01-32",
            "2025-01-00",
            "2025/01/01",
            "3 Foo 2025",
            "32 Jun 2025",
            "3 Jun 25",
            "é025-01-01",
            "",
        ] {
            assert_eq!(day(input), None, "{input}");
        }
    }

    fn update(version: &str, change: Change) -> Update {
        Update {
            version: Version::parse(version).unwrap(),
            change,
        }
    }

    fn titled(title: &str) -> Item {
        item(title, "https://a.test/post", None)
    }

    #[test]
    fn announcement_table() {
        let announced = |title: &str, name: &str, version: &str, change| {
            let names = names(name, None, false);
            let update = update(version, change);
            announces(
                "https://a.test/blog",
                &titled(title),
                &names,
                false,
                &update,
            )
        };
        let typescript = "Announcing TypeScript 7.1";
        assert!(announced(typescript, "typescript", "7.1.0", Change::Minor));
        assert!(!announced(typescript, "typescript", "7.1.2", Change::Patch));
        for suffix in ["RC", "Beta", "rc.1", "Release Candidate", "Preview"] {
            let title = format!("{typescript} {suffix}");
            assert!(
                !announced(&title, "typescript", "7.1.0", Change::Minor),
                "{title}"
            );
        }
        for title in [
            "Beta of TypeScript 7.1",
            "TypeScript 7.1.0-rc.1",
            "TypeScript 17.1",
        ] {
            assert!(
                !announced(title, "typescript", "7.1.0", Change::Minor),
                "{title}"
            );
        }
        let tailwind = "Tailwind CSS v4.3: Scrollbars, new colors, and more";
        assert!(announced(tailwind, "tailwindcss", "4.3.0", Change::Minor));
        assert!(announced(
            "(Next.js 16.0.1).",
            "next",
            "16.0.1",
            Change::Patch
        ));
        assert!(announced(
            "NestJS 12.0",
            "@nestjs/core",
            "12.0.0",
            Change::Major
        ));
        assert!(!announced(
            "SvelteKit 3 is here",
            "svelte",
            "3.0.0",
            Change::Major
        ));
    }

    #[test]
    fn changelog_heading_needs_the_exact_version() {
        let page = "https://a.test/changelog";
        let update = update("2.0.0", Change::Major);
        let at = |page: &str, url: &str, title: &str, mono| {
            announces(
                page,
                &item(title, url, None),
                &names("a", None, mono),
                mono,
                &update,
            )
        };
        let heading = "https://a.test/changelog#v2";
        assert!(at(page, heading, "v2.0.0 (today)", false));
        assert!(at(page, page, "2.0.0", false));
        assert!(!at(page, heading, "2.0", false));
        assert!(!at(page, heading, "2.0.0 beta", false));
        assert!(!at(page, heading, "2.0.0", true));
        assert!(!at(page, "https://a.test/other", "2.0.0", false));
        assert!(!at(
            "https://a.test/blog",
            "https://a.test/blog#v2",
            "2.0.0",
            false
        ));
    }

    #[test]
    fn end_of_life_table() {
        let ended =
            |title: &str, name: &str, major| ends(&titled(title), &names(name, None, false), major);
        let express = "Express 4.x End-of-Life: Timeline and Migration";
        assert!(ended(express, "express", 4));
        assert!(!ended(express, "express", 5));
        assert!(ended("Vue 2 is Approaching End Of Life", "vue", 2));
        assert!(ended("End of support for Express v4", "express", 4));
        assert!(ended("EOL: Vue 2.7", "vue", 2));
        for (title, name, major) in [
            ("Next.js 16: end of support for Node 18", "next", 16),
            (
                "Deprecating webpack support as Next.js moves to Turbopack",
                "next",
                16,
            ),
            ("Sunsetting Create React App", "react", 18),
            ("Vue 20 end of life", "vue", 2),
            ("End of life for Node 18 in Vue 2", "vue", 2),
            ("Vue 3.5 out as Vue 2 reaches end of life", "vue", 3),
            ("Next.js 16: Node 18 no longer supported", "next", 16),
            ("Vue 2 end of life: Vue 3 is next", "vue", 3),
        ] {
            assert!(!ended(title, name, major), "{title}");
        }
    }

    #[test]
    fn unmatched_close_tags_are_linear() {
        let text = format!(
            "<rss><item>{}{}",
            "<a>".repeat(87_000),
            "</b>".repeat(65_000)
        );
        let start = std::time::Instant::now();
        assert_eq!(feed(&text, "https://a.test/"), []);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn names_of_a_package() {
        let repo = Some("https://github.com/o/next.js");
        assert_eq!(names("next", repo, false), ["next", "nextjs"]);
        assert_eq!(names("@angular/core", repo, true), ["core", "angular"]);
        assert_eq!(names("@s/a-b", None, false), ["ab"]);
    }

    #[test]
    fn html_headings_and_links() {
        let text =
            "<h1 id=\"v2.0_a-b\">Vite\u{1b}[31m <b>2</b></h1><h2 id=\"a b\">two</h2><h3></h3>
            <h4>no</h4><a href=\"/x?y#z\">link</a><a href=\"https://other.test/x\">off</a>
            <a href=\"javascript:alert(1)\">js</a><a>bare</a><h2>cut";
        assert_eq!(
            html(text, "https://a.test/changelog"),
            [
                item("Vite[31m 2", "https://a.test/changelog#v2.0_a-b", None),
                item("two", "https://a.test/changelog", None),
                item("link", "https://a.test/x", None),
            ]
        );
        for broken in ["<", "<h1", "</h1></a>x", "<a href='/x>y</a>", "<h1>a</h2>"] {
            assert_eq!(html(broken, "https://a.test/"), [], "{broken}");
        }
        assert_eq!(
            html(&"<h1>a</h1>".repeat(201), "https://a.test/").len(),
            200
        );
    }

    fn served(respond: impl Fn(&str) -> String + Send + Sync + 'static) -> (net::Client, Requests) {
        let (l, addr) = listener();
        let requests = serve(l, move |request, _| {
            if request.starts_with("GET /robots.txt ") {
                response("404 Not Found", "", "")
            } else {
                respond(request)
            }
        });
        (testing::client(&[("site.test", addr)]), requests)
    }

    #[test]
    fn read_picks_the_parser() {
        for (body, title) in [
            (
                "<?xml version=\"1.0\"?><rss><item><title>a\u{7}b</title><link>/p</link></item><item><ti",
                "ab",
            ),
            (
                "<feed><entry><title>atom</title><link href=\"/p\"/></entry>",
                "atom",
            ),
            (
                "<rdf:RDF><item><title>rdf</title><link>/p</link></item>",
                "rdf",
            ),
            ("<!DOCTYPE html><html><a href=\"/p\">html</a>", "html"),
        ] {
            let (client, _) =
                served(move |_| response("200 OK", "ETag: \"e\"\r\nLast-Modified: then\r\n", body));
            let expected = Page {
                items: vec![item(title, "https://site.test/p", None)],
                etag: Some("\"e\"".to_owned()),
                modified: Some("then".to_owned()),
            };
            assert_eq!(
                read(&client, "http://site.test/", None),
                Ok(expected),
                "{body}"
            );
        }
    }

    #[test]
    fn not_modified_keeps_the_old_page() {
        let (client, requests) = served(|_| response("304 Not Modified", "", ""));
        let old = Page {
            items: vec![titled("old")],
            etag: Some("\"e\"".to_owned()),
            modified: Some("then".to_owned()),
        };
        assert_eq!(
            read(&client, "http://site.test/", Some(&old)),
            Ok(old.clone())
        );
        let sent = requests.lock().unwrap();
        let request = sent.last().unwrap();
        assert!(request.contains("if-none-match: \"e\""), "{request}");
        assert!(request.contains("if-modified-since: then"), "{request}");
    }
}
