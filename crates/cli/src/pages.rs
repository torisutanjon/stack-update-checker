//! Items of an RSS or Atom feed.

use crate::markup::{self, Token};
use crate::net;
use crate::sources::{clean, same_site};
use serde::{Deserialize, Serialize};
use ureq::http::Uri;

const MAX_ITEMS: usize = 100;
const MAX_TITLE: usize = 200; // characters
const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub title: String,
    pub url: String,
    pub date: Option<String>, // YYYY-MM-DD
}

/// Items on the feed's own site; one cut off before its close tag is dropped.
pub fn feed(text: &str, base: &str) -> Vec<Item> {
    let Ok(base_uri) = base.parse::<Uri>() else {
        return Vec::new();
    };
    let resolve = |href: &str| {
        let link = clean(&net::join(&base_uri, href.trim())?.to_string())?;
        same_site(&link, base).then_some(link)
    };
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
                open.push(name);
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
                            let words: Vec<_> = content.split_whitespace().collect();
                            item.title = words.join(" ").chars().take(MAX_TITLE).collect();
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
}
