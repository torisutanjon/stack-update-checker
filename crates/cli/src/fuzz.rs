//! Hostile input for every parser: none may panic or stall.
// ponytail: blind mutation, not coverage-guided; move to cargo-fuzz if a parser bug escapes

use crate::cache::Cache;
use crate::npm::{self, Declared, Kind};
use crate::privacy::NpmName;
use crate::registry::Packument;
use crate::robots::Robots;
use crate::{github, kev, lockfiles, markup, net, osv, pages, sources};
use std::fs;
use std::time::{Duration, Instant};
use ureq::http::Uri;

const CAP: usize = 64 * 1024;
const TOKENS: [&str; 40] = [
    "\"",
    "'",
    "{",
    "}",
    "[",
    "]",
    ",",
    ":",
    ": ",
    "\n",
    "  ",
    "    ",
    "\r\n",
    "@",
    "/",
    "..",
    "%",
    "%2F",
    "#",
    "*",
    "$",
    "\\",
    "://",
    "<",
    ">",
    "</",
    "<!",
    "<![CDATA[",
    "-->",
    "&",
    "&#x1b;",
    "\u{1b}[31m",
    "\0",
    "é",
    "node_modules/",
    "npm:",
    "workspace:",
    "---\n",
    "99999999999999999999",
    "null",
];

struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit.max(1) as u64) as usize
    }
}

fn mutate(input: &mut Vec<u8>, random: &mut Random) {
    let at = random.below(input.len() + 1);
    let end = at + random.below(input.len() - at + 1);
    match random.below(5) {
        0 => {
            if let Some(byte) = input.get_mut(at) {
                *byte ^= 1 << random.below(8);
            }
        }
        1 => drop(input.drain(at..end.min(at + 1 + random.below(64)))),
        2 => {
            let slice = input[at..end].to_vec();
            let to = random.below(input.len() + 1);
            input.splice(to..to, slice);
        }
        3 => {
            let token = TOKENS[random.below(TOKENS.len())];
            input.splice(at..at, token.bytes());
        }
        _ => input.truncate(at),
    }
    input.truncate(CAP);
}

fn fuzz(name: &str, seeds: &[&str], mut call: impl FnMut(&[u8])) {
    let iterations: u64 = std::env::var("STACK_CHECK_FUZZ_ITERS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(2000);
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for iteration in 0..iterations {
        let mut input = seeds[random.below(seeds.len())].as_bytes().to_vec();
        for _ in 0..=random.below(8) {
            mutate(&mut input, &mut random);
        }
        let start = Instant::now();
        // only to say which input it was: the panic goes on
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| call(&input)));
        let slow = start.elapsed() > Duration::from_secs(2);
        if outcome.is_err() || slow {
            eprintln!("{name}, iteration {iteration}: {}", input.escape_ascii());
        }
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
        assert!(!slow, "{name} took over 2 s");
    }
}

fn text(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(bytes)
}

const NPM_V3: &str = r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"a":"^1"}},"packages/w":{"name":"w","dependencies":{"a":"^1"}},"node_modules/w":{"link":true,"resolved":"packages/w"},"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","dev":true}}}"#;
const NPM_V1: &str = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","dependencies":{"b":{"version":"npm:@s/c@2.0.0"}}}}}"#;
const CLASSIC: &str = "# yarn lockfile v1\n\n\"@s/b@^1\", b@npm:@s/b@^1:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/@s/b/-/b-1.0.0.tgz#abc\"\n\na@^1.0.0:\n  version \"1.2.3\"\n";
const BERRY: &str = "__metadata:\n  version: 8\n\n\"a@npm:^1.0.0\":\n  version: 1.2.3\n  resolution: \"a@npm:1.2.3\"\n\n\"w@workspace:packages/w\":\n  version: 0.0.0-use.local\n  resolution: \"w@workspace:packages/w\"\n  dependencies:\n    a: \"npm:^1.0.0\"\n";
const PNPM: &str = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        specifier: ^1.0.0\n        version: 1.2.3(b@1.0.0)\n\n  packages/w:\n    devDependencies:\n      l:\n        specifier: link:../l\n        version: link:../l\n\npackages:\n\n  a@1.2.3:\n    resolution: {integrity: sha512-x, tarball: https://registry.npmjs.org/a/-/a-1.2.3.tgz}\n";
const BUN: &str = r#"{"lockfileVersion":1,"workspaces":{"":{"name":"r","dependencies":{"a":"^1",},},"packages/w":{"name":"w","dependencies":{"a":"^2"}}},"packages":{"a":["a@1.2.3","",{},"sha512-x"],"w":["w@workspace:packages/w"],"w/a":["a@2.0.0","",{},"x"],},}"#;

fn declared() -> Declared {
    [("a", "^1.0.0"), ("b", "npm:@s/b@^1"), ("@s/b", "^1")]
        .map(|(key, spec)| (key.to_owned(), (Kind::Prod, spec.to_owned())))
        .into()
}

#[test]
fn npm_lock() {
    fuzz("npm_lock", &[NPM_V3, NPM_V1], |bytes| {
        let _ = npm::parse_lock(bytes);
    });
}

#[test]
fn yarn() {
    let declared = declared();
    fuzz("yarn", &[CLASSIC, BERRY], |bytes| {
        let _ = lockfiles::yarn(bytes, &declared);
    });
}

#[test]
fn pnpm() {
    fuzz("pnpm", &[PNPM], |bytes| {
        let _ = lockfiles::pnpm(bytes);
    });
}

#[test]
fn bun() {
    fuzz("bun", &[BUN], |bytes| {
        let _ = lockfiles::bun(bytes);
    });
}

#[test]
fn workspace_readers() {
    let files = [
        ("package-lock.json", NPM_V3),
        ("yarn.lock", CLASSIC),
        ("yarn.lock", BERRY),
        ("pnpm-lock.yaml", PNPM),
        ("bun.lock", BUN),
    ];
    for (file, seed) in files {
        fuzz(file, &[seed], |bytes| {
            let _ = lockfiles::names_member(file, bytes, "packages/w");
        });
    }
}

#[test]
fn robots() {
    let seed = "User-agent: *\nDisallow: /a*/b$\nAllow: /a%2f\nCrawl-delay: 1.5\n\nUser-agent: stack-update-checker\nDisallow: /é*";
    fuzz("robots", &[seed], |bytes| {
        let text = text(bytes);
        let robots = Robots::parse(&text);
        robots.allows("/a/x/b?q=%2F");
        // the same text as a path, against its own rules
        robots.allows(&text);
    });
}

const HTML: &str = "<!DOCTYPE html [<!ENTITY a \"b\">]><!-- c --><h2 id=v1.0>a 1.0 &amp; &#x41;</h2><a href='/changelog?x#y' title=\"a > b\">next</a><script>x</script><br/>";
const FEED: &str = "<?xml version=\"1.0\"?><rss><channel><item><title><![CDATA[a 2.0.0]]></title><link>/r</link><pubDate>Mon, 02 Jan 2026 00:00:00 GMT</pubDate></item></channel></rss>";
const ATOM: &str = "<feed><entry><title>a 3.0 &lt;b&gt;</title><link rel=alternate href=\"https://a.test/3\"/><updated>2026-01-02T00:00:00Z</updated></entry></feed>";

#[test]
fn markup_scanner() {
    fuzz("markup", &[HTML, FEED, ATOM], |bytes| {
        let text = text(bytes);
        for token in markup::tokens(&text) {
            if let markup::Token::Open(_, raw) = token {
                markup::attr(raw, "href");
            }
        }
        markup::attr(&text, "href");
        markup::decode(&text);
    });
}

#[test]
fn page_items() {
    fuzz("pages", &[HTML, FEED, ATOM], |bytes| {
        let text = text(bytes);
        let base = "https://a.test/news/";
        let (feed, html) = (pages::feed(&text, base), pages::html(&text, base));
        assert!(feed.len() <= 100 && html.len() <= 200);
        for item in feed.iter().chain(&html) {
            assert!(item.title.chars().count() <= 200);
            let mut kept = item.title.chars().chain(item.url.chars());
            assert!(!kept.any(char::is_control), "{item:?}");
        }
    });
}

#[test]
fn advisories() {
    let osv = r#"{"id":"GHSA-x","aliases":["CVE-2026-1"],"affected":[{"package":{"ecosystem":"npm","name":"a"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2"},{"introduced":"2.0.0"}],"database_specific":{"last_known_affected_version_range":"<= 3.0.0"}}],"versions":["4.0.0"]}],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"}],"database_specific":{"severity":"HIGH"}}"#;
    fuzz("osv", &[osv], |bytes| {
        osv::decode(bytes);
    });
    let github = r#"[{"ghsa_id":"GHSA-x","severity":"high","identifiers":[{"value":"CVE-2026-1"}],"vulnerabilities":[{"package":{"ecosystem":"npm","name":"a"},"vulnerable_version_range":">= 1.0.0, < 2.0.0"}],"cvss_severities":{"cvss_v3":{"vector_string":"CVSS:3.1/AV:N","score":8.1}}}]"#;
    fuzz("github", &[github], |bytes| {
        github::decode(bytes);
    });
    let kev = r#"{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-1"}]}"#;
    fuzz("kev", &[kev], |bytes| {
        kev::decode(bytes);
    });
    let ranges = ["< 1.2.3", ">= 1.0.0, <= 2.0.0-rc.1+b", "= 13", "> 0"];
    fuzz("bounds", &ranges, |bytes| {
        osv::bounds(&text(bytes));
    });
}

#[test]
fn urls() {
    let base: Uri = "https://a.test/b/c?d".parse().unwrap();
    let seeds = [
        "https://u:p@A.test:443/x/%2e%2E/?q#f",
        "//b.test/y",
        "../z?w",
        "http://[::1]:80/",
    ];
    fuzz("urls", &seeds, |bytes| {
        let text = text(bytes);
        let joined = net::join(&base, &text).map(|uri| uri.to_string());
        for url in [Some(text.into_owned()), joined].into_iter().flatten() {
            if let Some(clean) = sources::clean(&url) {
                assert!(clean.starts_with("https://"), "{clean}");
                assert!(clean.bytes().all(|b| b.is_ascii_graphic()), "{clean}");
            }
        }
    });
}

#[test]
fn records() {
    let dir = std::env::temp_dir().join(format!("suc-fuzz-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let cache = Cache::new(dir.join("cache"), &dir).unwrap();
    let name = NpmName::for_test("a");
    let packument = Packument {
        latest: "1.0.0".parse().ok(),
        versions: [("1.0.0".parse().unwrap(), false)].into(),
        etag: None,
    };
    cache.store(&name, &packument, 1).unwrap();
    let folder = dir.join("cache/packages");
    let file = fs::read_dir(folder)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let seed = fs::read_to_string(&file).unwrap();
    fuzz("records", &[&seed], |bytes| {
        fs::write(&file, bytes).unwrap();
        let found = cache.packument(&name);
        // IgnoredAny: as lenient as serde is with the fields a record does not have
        if serde_json::from_slice::<serde::de::IgnoredAny>(bytes).is_err() {
            assert_eq!(found, None);
        }
    });
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn terminal_escapes_in_advisory_and_page_text_are_dropped() {
    let evil = r#"\u001b[31m"#; // as JSON writes it
    let osv = format!(
        r#"{{"id":"GHSA-x","aliases":["CVE{evil}"],"severity":[{{"score":"CVSS:3.1/{evil}"}}],"database_specific":{{"severity":"{evil}"}}}}"#
    );
    let advisory = osv::decode(osv.as_bytes()).unwrap();
    assert!(advisory.aliases.is_empty() && advisory.cvss.is_empty());
    assert_eq!(advisory.severity, None);

    let github = format!(
        r#"[{{"ghsa_id":"GHSA-x","identifiers":[{{"value":"CVE{evil}"}}],"cvss_severities":{{"cvss_v3":{{"vector_string":"CVSS:3.1/{evil}","score":8.1}}}}}}]"#
    );
    let advisory = &github::decode(github.as_bytes()).unwrap()[0];
    assert!(advisory.aliases.is_empty() && advisory.cvss.is_empty());
    let github = format!(r#"[{{"ghsa_id":"GHSA{evil}"}}]"#);
    assert_eq!(github::decode(github.as_bytes()), None);

    let base = "https://a.test/";
    let feed = "<rss><item><title>a \u{1b}[31m&#x1b;&#x9b;2.0</title><link>/r\u{1b}</link></item><item><title>\u{7}b</title><link>/b</link></item></rss>";
    let html = "<h1 id='x\u{1b}'>a &#27;[2J</h1><a href='/c&#x1b;'>c</a>";
    let items: Vec<_> = pages::feed(feed, base)
        .into_iter()
        .chain(pages::html(html, base))
        .collect();
    assert!(!items.is_empty());
    for item in &items {
        let mut kept = item.title.chars().chain(item.url.chars());
        assert!(!kept.any(char::is_control), "{item:?}");
    }
}
