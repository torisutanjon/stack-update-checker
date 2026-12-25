//! Tolerant tag scanner for feeds and HTML. Runs nothing, expands no custom entities.

use std::borrow::Cow;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token<'a> {
    /// Lowercase name; raw attributes.
    Open(String, &'a str),
    Close(String),
    Text(Cow<'a, str>),
}

pub fn tokens(text: &str) -> impl Iterator<Item = Token<'_>> {
    let mut rest = text;
    let mut queued = None;
    std::iter::from_fn(move || {
        if queued.is_some() {
            return queued.take();
        }
        loop {
            if rest.is_empty() {
                return None;
            }
            if !starts_construct(rest) {
                let end = rest
                    .match_indices('<')
                    .map(|(at, _)| at)
                    .find(|&at| starts_construct(&rest[at..]))
                    .unwrap_or(rest.len());
                let (text, after) = rest.split_at(end);
                rest = after;
                return Some(Token::Text(decode(text)));
            }
            // every arm consumes its construct, or everything when it is unclosed
            let input = std::mem::take(&mut rest);
            if let Some(body) = input.strip_prefix("<!--") {
                rest = body.split_once("-->")?.1;
            } else if let Some(body) = input.strip_prefix("<![CDATA[") {
                let (data, after) = body.split_once("]]>")?;
                rest = after;
                return Some(Token::Text(Cow::Borrowed(data)));
            } else if let Some(body) = input.strip_prefix("<?") {
                rest = body.split_once("?>")?.1;
            } else if let Some(body) = input.strip_prefix("<!") {
                rest = &body[tag_end(body, true)? + 1..];
            } else if let Some(body) = input.strip_prefix("</") {
                let (inner, after) = body.split_once('>')?;
                rest = after;
                let name = &inner[..name_len(inner)];
                if name.starts_with(|c: char| c.is_ascii_alphabetic()) {
                    return Some(Token::Close(name.to_ascii_lowercase()));
                }
            } else {
                let body = &input[1..];
                let end = tag_end(body, false)?;
                rest = &body[end + 1..];
                let (name, mut raw) = body[..end].split_at(name_len(&body[..end]));
                let name = name.to_ascii_lowercase();
                // the '/' of an unquoted `href=/a/` belongs to the value
                let closed = raw.strip_suffix('/').filter(|before| {
                    before.is_empty()
                        || before
                            .ends_with(|c: char| c.is_ascii_whitespace() || c == '"' || c == '\'')
                });
                if let Some(before) = closed {
                    raw = before;
                    queued = Some(Token::Close(name.clone()));
                } else if name == "script" || name == "style" {
                    rest = &rest[close_at(rest, &name)..];
                }
                return Some(Token::Open(name, raw));
            }
        }
    })
}

fn starts_construct(text: &str) -> bool {
    matches!(text.as_bytes(), [b'<', next, ..] if next.is_ascii_alphabetic() || b"/!?".contains(next))
}

fn name_len(tag: &str) -> usize {
    tag.find(|c: char| c.is_ascii_whitespace() || c == '/')
        .unwrap_or(tag.len())
}

/// The '>' that ends a tag. In a declaration any quote and `[..]` hide it; in a tag only a quoted value does.
fn tag_end(body: &str, declaration: bool) -> Option<usize> {
    let (mut quote, mut depth, mut last) = (None, 0u32, 0);
    for (at, byte) in body.bytes().enumerate() {
        if let Some(open) = quote {
            if byte == open {
                (quote, last) = (None, byte);
            }
            continue;
        }
        match byte {
            b'"' | b'\'' if declaration || last == b'=' => quote = Some(byte),
            b'[' if declaration => depth += 1,
            b']' if declaration => depth = depth.saturating_sub(1),
            b'>' if depth == 0 => return Some(at),
            _ => {}
        }
        if !byte.is_ascii_whitespace() {
            last = byte;
        }
    }
    None
}

/// Where the close tag of a script or style element starts, else the end.
fn close_at(text: &str, name: &str) -> usize {
    let bytes = text.as_bytes();
    text.match_indices("</")
        .map(|(at, _)| at)
        .find(|&at| {
            let end = at + 2 + name.len();
            bytes
                .get(at + 2..end)
                .is_some_and(|found| found.eq_ignore_ascii_case(name.as_bytes()))
                && bytes
                    .get(end)
                    .is_none_or(|&b| b.is_ascii_whitespace() || b == b'/' || b == b'>')
        })
        .unwrap_or(text.len())
}

/// Quoted or unquoted value of the first attribute called `name` (any case), decoded.
pub fn attr(raw: &str, name: &str) -> Option<String> {
    let space = |c: char| c.is_ascii_whitespace() || c == '/';
    let mut rest = raw.trim_start_matches(space);
    while !rest.is_empty() {
        // from the second char, so that a stray '=' cannot stall the loop
        let end = rest
            .char_indices()
            .skip(1)
            .find(|&(_, c)| space(c) || c == '=')
            .map_or(rest.len(), |(at, _)| at);
        let (key, after) = rest.split_at(end);
        rest = after.trim_start_matches(space);
        let mut value = "";
        if let Some(after) = rest.strip_prefix('=') {
            let after = after.trim_start();
            (value, rest) = match after.chars().next() {
                Some(quote @ ('"' | '\'')) => {
                    after[1..].split_once(quote).unwrap_or((&after[1..], ""))
                }
                _ => after.split_at(
                    after
                        .find(|c: char| c.is_ascii_whitespace())
                        .unwrap_or(after.len()),
                ),
            };
            rest = rest.trim_start_matches(space);
        }
        if key.eq_ignore_ascii_case(name) {
            return Some(decode(value).into_owned());
        }
    }
    None
}

/// The five XML entities, nbsp and numeric references; anything else stays as written.
pub fn decode(text: &str) -> Cow<'_, str> {
    if !text.contains('&') {
        return Cow::Borrowed(text);
    }
    let mut parts = text.split('&');
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        // bounded: no reference is longer, and it keeps this linear
        let found = part.bytes().take(12).position(|b| b == b';');
        match found.and_then(|end| Some((entity(&part[..end])?, end))) {
            Some((c, end)) => {
                out.push(c);
                out += &part[end + 1..];
            }
            None => {
                out.push('&');
                out += part;
            }
        }
    }
    Cow::Owned(out)
}

fn entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{a0}'),
        _ => {
            let number = name.strip_prefix('#')?;
            let (digits, radix) = match number.strip_prefix(['x', 'X']) {
                Some(hex) => (hex, 16),
                None => (number, 10),
            };
            if digits.starts_with('+') {
                return None;
            }
            let code = u32::from_str_radix(digits, radix).ok()?;
            char::from_u32(code).filter(|&c| c != '\0')
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn all(text: &str) -> Vec<Token<'_>> {
        tokens(text).collect()
    }

    fn open<'a>(name: &str, raw: &'a str) -> Token<'a> {
        Token::Open(name.to_owned(), raw)
    }

    fn close<'a>(name: &str) -> Token<'a> {
        Token::Close(name.to_owned())
    }

    fn text(text: &str) -> Token<'_> {
        Token::Text(text.into())
    }

    #[test]
    fn cdata_is_not_decoded_and_text_is() {
        assert_eq!(
            all("<T><![CDATA[a &amp; <b>]]></T>x &lt; y < z"),
            [
                open("t", ""),
                text("a &amp; <b>"),
                close("t"),
                text("x < y < z")
            ]
        );
    }

    #[test]
    fn entities() {
        assert_eq!(decode("1 &#8211; 2"), "1 \u{2013} 2");
        assert_eq!(
            decode("&amp;&lt;&gt;&quot;&apos;&nbsp;&#x41;"),
            "&<>\"'\u{a0}A"
        );
        for same in [
            "&", "&x;", "&#;", "&#x;", "&#+1;", "&#0;", "&#xd800;", "&é;",
        ] {
            assert_eq!(decode(same), same);
        }
    }

    #[test]
    fn attributes() {
        let raw = " rel=alternate HREF=/blog/rss.xml title=\"a > b &amp; c\" x = 'é' async";
        assert_eq!(attr(raw, "href").as_deref(), Some("/blog/rss.xml"));
        assert_eq!(attr(raw, "title").as_deref(), Some("a > b & c"));
        assert_eq!(attr(raw, "X").as_deref(), Some("é"));
        assert_eq!(attr(raw, "async").as_deref(), Some(""));
        assert_eq!(attr(raw, "src"), None);
        assert_eq!(attr(" = é='1", "é").as_deref(), Some("1"));
    }

    #[test]
    fn quoted_gt_and_self_closing() {
        let found = all("<a t=\">\">x</a><br/><l h=\"/\"/><a href=/blog/>y<p title=don't>");
        assert_eq!(
            found,
            [
                open("a", " t=\">\""),
                text("x"),
                close("a"),
                open("br", ""),
                close("br"),
                open("l", " h=\"/\""),
                close("l"),
                open("a", " href=/blog/"),
                text("y"),
                open("p", " title=don't"),
            ]
        );
    }

    #[test]
    fn skipped_and_unclosed() {
        assert_eq!(
            all("a<!-- <b> -->c<?x >?>d"),
            [text("a"), text("c"), text("d")]
        );
        assert_eq!(all("a<!-- <b>"), [text("a")]);
        assert_eq!(all("a<b c='>"), [text("a")]);
        assert_eq!(all("a<![CDATA[x"), [text("a")]);
        assert_eq!(all("<script>if (a<b) '<a>'"), [open("script", "")]);
        assert_eq!(
            all("<STYLE>é</styles><i></Style >z"),
            [open("style", ""), close("style"), text("z")]
        );
    }

    #[test]
    fn custom_entities_are_not_expanded() {
        let found = all("<!DOCTYPE r [ <!ENTITY a \"]> boom\"> ]><r>&a;</r>");
        assert_eq!(found, [open("r", ""), text("&a;"), close("r")]);
    }

    #[test]
    fn hostile_input_is_linear() {
        let start = Instant::now();
        for unit in ["<", "<a", "</", "<!", "&", "<a x='", "<script>"] {
            tokens(&unit.repeat(512 * 1024 / unit.len())).count();
        }
        attr(&"é =".repeat(100_000), "x");
        assert!(start.elapsed() < Duration::from_secs(5));
    }
}
