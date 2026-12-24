//! robots.txt rules (RFC 9309). Pure: net.rs fetches the file.

use std::time::Duration;

const TOKEN: &str = "stack-update-checker";
const MAX_DELAY: Duration = Duration::from_secs(60);

#[derive(Debug, Default, Clone)]
pub struct Robots {
    rules: Vec<(bool /*allow*/, String /*normalized*/)>,
    pub delay: Duration,
}

impl Robots {
    /// The file is missing: everything is allowed.
    pub fn open() -> Self {
        Self::default()
    }

    /// The file is unreachable: nothing is allowed.
    pub fn closed() -> Self {
        Self {
            rules: vec![(false, "/".to_owned())],
            delay: Duration::ZERO,
        }
    }

    pub fn parse(text: &str) -> Self {
        let (mut mine, mut star): (Option<Self>, Option<Self>) = (None, None);
        let (mut in_mine, mut in_star, mut naming) = (false, false, false);
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for line in text.split(['\n', '\r']) {
            let line = line.split('#').next().unwrap_or_default();
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
            match key.as_str() {
                "user-agent" => {
                    if !naming {
                        (in_mine, in_star) = (false, false);
                    }
                    naming = true;
                    let token = value
                        .split(|c: char| !(c.is_ascii_alphabetic() || c == '_' || c == '-'))
                        .next()
                        .unwrap_or_default();
                    if token.eq_ignore_ascii_case(TOKEN) {
                        in_mine = true;
                        mine.get_or_insert_default();
                    } else if value == "*" {
                        in_star = true;
                        star.get_or_insert_default();
                    }
                }
                "allow" | "disallow" | "crawl-delay" => {
                    naming = false;
                    let active = [(in_mine, &mut mine), (in_star, &mut star)];
                    for (_, set) in active.into_iter().filter(|(on, _)| *on) {
                        let set = set.get_or_insert_default();
                        if key == "crawl-delay" {
                            let delay = value.parse().ok();
                            if let Some(delay) =
                                delay.and_then(|secs| Duration::try_from_secs_f64(secs).ok())
                            {
                                set.delay = delay.min(MAX_DELAY);
                            }
                        } else if !value.is_empty() {
                            set.rules.push((key == "allow", normalize(value)));
                        }
                    }
                }
                _ => {}
            }
        }
        mine.or(star).unwrap_or_default()
    }

    /// `path` includes the query.
    pub fn allows(&self, path: &str) -> bool {
        let path = normalize(path);
        self.rules
            .iter()
            .filter(|(_, pattern)| matches(pattern, &path))
            .max_by_key(|(allow, pattern)| (pattern.len(), *allow))
            .is_none_or(|(allow, _)| *allow)
    }
}

/// One spelling per path: unreserved characters decoded, other escapes uppercase.
fn normalize(path: &str) -> String {
    let bytes = path.as_bytes();
    let hex = |at: usize| bytes.get(at).and_then(|&b| char::from(b).to_digit(16));
    let mut out = String::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte == b'%'
            && let (Some(high), Some(low)) = (hex(at + 1), hex(at + 2))
        {
            let decoded = (high * 16 + low) as u8;
            if decoded.is_ascii_alphanumeric() || b"-._~".contains(&decoded) {
                out.push(char::from(decoded));
            } else {
                out += &format!("%{decoded:02X}");
            }
            at += 3;
            continue;
        }
        if byte.is_ascii_graphic() {
            out.push(char::from(byte));
        } else {
            out += &format!("%{byte:02X}");
        }
        at += 1;
    }
    out
}

/// '*' is anything, a trailing '$' anchors the end. No recursion.
fn matches(pattern: &str, path: &str) -> bool {
    let (pattern, anchored) = match pattern.strip_suffix('$') {
        Some(pattern) => (pattern, true),
        None => (pattern, false),
    };
    let mut pieces = pattern.split('*');
    let Some(mut rest) = path.strip_prefix(pieces.next().unwrap_or_default()) else {
        return false;
    };
    let mut pieces = pieces.peekable();
    if pieces.peek().is_none() {
        return !anchored || rest.is_empty();
    }
    while let Some(piece) = pieces.next() {
        if anchored && pieces.peek().is_none() {
            return rest.ends_with(piece);
        }
        let Some(at) = rest.find(piece) else {
            return false;
        };
        rest = &rest[at + piece.len()..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allows(robots: &str, path: &str) -> bool {
        Robots::parse(robots).allows(path)
    }

    fn group(rules: &str) -> Robots {
        Robots::parse(&format!("User-agent: *\n{rules}"))
    }

    #[test]
    fn longest_match_wins_and_ties_allow() {
        let robots = group("Disallow: /a\nAllow: /a/b\nDisallow: /c\nAllow: /c\n");
        assert!(!robots.allows("/a"));
        assert!(robots.allows("/a/b/c"));
        assert!(robots.allows("/c"));
        assert!(robots.allows("/other"));
        assert!(Robots::open().allows("/a"));
        assert!(!Robots::closed().allows("/a"));
    }

    #[test]
    fn wildcards_and_anchor() {
        let atom = group("Disallow: /*.atom$");
        assert!(!atom.allows("/o/r/releases.atom"));
        assert!(atom.allows("/x.atom?y"));
        let raw = group("Disallow: /*/raw/");
        assert!(!raw.allows("/o/raw/main"));
        assert!(raw.allows("/raw/main"));
        let open_end = group("Disallow: /a*$");
        assert!(!open_end.allows("/abc"));
        assert!(open_end.allows("/b"));
        let exact = group("Disallow: /a$");
        assert!(!exact.allows("/a"));
        assert!(exact.allows("/ab"));
        let middle = group("Disallow: /*a*b$");
        assert!(!middle.allows("/xaybzb"));
        assert!(middle.allows("/xbya"));
    }

    #[test]
    fn own_group_beats_star() {
        let star = "User-agent: *\nDisallow: /\n";
        for agent in [
            "stack-update-checker",
            "Stack-Update-CHECKER",
            "stack-update-checker/1.0",
        ] {
            let text = format!("{star}User-agent: {agent}\nDisallow: /mine\n");
            assert!(allows(&text, "/x"), "{agent}");
            assert!(!allows(&text, "/mine"), "{agent}");
        }
        let empty = format!("{star}User-agent: stack-update-checker\n");
        assert!(allows(&empty, "/x"));
        let other = format!("{star}User-agent: stack-update\nDisallow:\n");
        assert!(!allows(&other, "/x"));
        let repeated = "User-agent: stack-update-checker\nDisallow: /a\n\
                        User-agent: other\nDisallow: /o\n\
                        User-agent: stack-update-checker\nDisallow: /b\n";
        assert!(!allows(repeated, "/a"));
        assert!(!allows(repeated, "/b"));
        assert!(allows(repeated, "/o"));
        let shared =
            "User-agent: stack-update-checker\nSitemap: x\nUser-agent: other\nDisallow: /s\n";
        assert!(!allows(shared, "/s"));
    }

    #[test]
    fn encoding_is_normalized() {
        assert!(!group("Disallow: /%7ea").allows("/~a"));
        assert!(!group("Disallow: /~a").allows("/%7Ea"));
        assert!(!group("Disallow: /é").allows("/%C3%A9"));
        assert!(!group("Disallow: /%c3%a9").allows("/é"));
        assert!(!group("Disallow: /a%2fb").allows("/a%2Fb"));
        assert!(group("Disallow: /a%2fb").allows("/a/b"));
        assert!(group("Disallow: /a/b").allows("/a%2fb"));
        // a stray '%' is left alone
        assert!(!group("Disallow: /%").allows("/%zz"));
    }

    #[test]
    fn crawl_delay() {
        let delay = |value: &str| group(&format!("Crawl-delay: {value}")).delay;
        assert_eq!(delay("1"), Duration::from_secs(1));
        assert_eq!(delay("0.5"), Duration::from_millis(500));
        for value in ["NaN", "-1", "inf", "x"] {
            assert_eq!(delay(value), Duration::ZERO, "{value}");
        }
        assert_eq!(delay("9999"), Duration::from_secs(60));
    }

    #[test]
    fn garbage_and_bom_are_harmless() {
        let text = "\u{feff}USER-AGENT : * # all\r\nnonsense\r\n:\r\n\0\rDisallow: /a # why\r\nDisallow /b";
        assert!(!allows(text, "/a"));
        assert!(allows(text, "/b"));
        assert!(allows("Disallow: /\n", "/a"));
        assert!(allows("<html>", "/a"));
    }
}
