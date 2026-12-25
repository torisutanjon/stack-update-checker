//! What a scan found, and the block of text shown for it.

use crate::npm::Gap;
use crate::osv::Severity;
use crate::privacy::NpmName;
use crate::security::{self, Advice, Fix, Security};
use crate::version::{Assessment, Change, Update};
use semver::Version;
use std::collections::BTreeSet;
use std::ffi::OsString;

const SHOWN: usize = 20; // findings below HIGH without advisories
const PLACES: usize = 3; // per finding
const PACKAGE: usize = 32; // widest package column
const ISSUES: usize = 20; // narrowest wrapped issues column: a narrower terminal gets a wider table
const HEADINGS: [&str; 5] = ["package", "severity", "current", "latest", "issues"];

// SGR parameters: the only escape codes printed
const BOLD: &str = "1";
const DIM: &str = "2";
const RED: &str = "31";
const GREEN: &str = "32";
const YELLOW: &str = "33";
const ALARM: &str = "1;31"; // bold red

/// Words of a bullet, each with its style ("" is none). The first is the marker.
type Issue = Vec<(String, &'static str)>;

/// `text` in `style`: codes take no columns, so pad around this, never through it.
fn paint(text: &str, style: &str, color: bool) -> String {
    if color && !style.is_empty() && !text.is_empty() {
        format!("\x1b[{style}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

fn styled(mark: &str, text: &str, style: &'static str) -> Issue {
    let mut issue = vec![(mark.to_owned(), style)];
    issue.extend(text.split(' ').map(|word| (word.to_owned(), style)));
    issue
}

fn item(text: String) -> Issue {
    styled("•", &text, "")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Urgency {
    High,
    Mid,
    Low,
} // declaration order is print order

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub urgency: Urgency,
    pub name: NpmName,
    pub installed: Version,
    pub update: Option<Update>,    // latest, else compatible
    pub in_range: Option<Version>, // only when it differs from update
    pub deprecated: bool,
    pub notes: Option<(String /*url*/, Option<String> /*date*/)>, // release of `update`
    pub notice: Option<String>, // end of life of the installed major: URL only
    pub security: Option<Security>,
}

impl Finding {
    /// None when there is nothing to act on.
    pub fn new(name: NpmName, installed: Version, assessment: Assessment) -> Option<Self> {
        let deprecated = assessment.deprecated == Some(true);
        let compatible = assessment.compatible.as_ref().map(|c| c.version.clone());
        let update = assessment.latest.or(assessment.compatible);
        let by_change = update.as_ref().map(|update| match update.change {
            Change::Major | Change::Minor => Urgency::Mid,
            Change::Patch => Urgency::Low,
        });
        let by_deprecation = deprecated.then_some(Urgency::Mid);
        let urgency = by_change.into_iter().chain(by_deprecation).min()?;
        let in_range =
            compatible.filter(|version| update.as_ref().is_some_and(|u| u.version != *version));
        Some(Self {
            urgency,
            name,
            installed,
            update,
            in_range,
            deprecated,
            notes: None,
            notice: None,
            security: None,
        })
    }

    /// A finding for advisories alone: there is no update to suggest.
    pub fn advised(name: NpmName, installed: Version, security: Security) -> Self {
        let mut finding = Self {
            urgency: Urgency::Low,
            name,
            installed,
            update: None,
            in_range: None,
            deprecated: false,
            notes: None,
            notice: None,
            security: None,
        };
        finding.secure(security);
        finding
    }

    pub fn secure(&mut self, security: Security) {
        let urgency = security.advice.iter().map(security::urgency).min();
        let urgency = urgency.unwrap_or(Urgency::Mid);
        self.urgency = self.urgency.min(urgency);
        self.security = Some(security);
    }

    /// The bulleted list of the issues cell. `links`: release links.
    fn issues(&self, links: bool) -> Vec<Issue> {
        let mut issues = self.security.as_ref().map_or_else(Vec::new, details);
        if let Some(version) = &self.in_range {
            issues.push(item(format!("in range: {version}")));
        }
        if let Some(update) = &self.update {
            let change = match update.change {
                Change::Major => "major",
                Change::Minor => "minor",
                Change::Patch => "patch",
            };
            issues.push(item(format!("{change} release")));
        }
        if self.deprecated {
            issues.push(item("deprecated".to_owned()));
        }
        if let Some(url) = &self.notice {
            issues.push(item(format!("end of life notice: {url}")));
        }
        match &self.notes {
            Some((url, Some(date))) if links => issues.push(item(format!("released {date} {url}"))),
            Some((_, Some(date))) => issues.push(item(format!("released {date}"))),
            Some((url, None)) if links => issues.push(item(format!("release notes {url}"))),
            _ => {}
        }
        issues
    }
}

impl Urgency {
    /// The severity cell, and the style of its badge.
    fn badge(self) -> (&'static str, &'static str) {
        match self {
            Self::High => ("● HIGH", "1;97;41"), // bold white on red
            Self::Mid => ("● MID", "1;30;43"),   // bold black on yellow
            Self::Low => ("● LOW", "36"),
        }
    }
}

fn malware(advice: &Advice) -> Option<&String> {
    let id = advice.ids.iter().find(|id| id.starts_with("MAL-"));
    id.filter(|_| advice.malicious)
}

/// The bullets of a finding with advisories: every advisory, malware first.
fn details(security: &Security) -> Vec<Issue> {
    let advice = &security.advice;
    let mut lines: Vec<Issue> = advice
        .iter()
        .filter_map(malware)
        .map(|id| styled("✖", &format!("MALICIOUS {id} : remove this version"), ALARM))
        .collect();
    let others = advice.iter().filter(|a| malware(a).is_none());
    lines.extend(others.filter_map(advisory));
    lines.push(match &security.fix {
        Fix::Version {
            version,
            breaking,
            verified,
            others,
        } => {
            let mut notes = Vec::new();
            if *breaking {
                notes.push("breaking");
            }
            if *others {
                notes.push("has other advisories");
            } else if !verified {
                notes.push("may have other advisories");
            }
            let mut text = format!("fix: {version}");
            if !notes.is_empty() {
                text += &format!(" ({})", notes.join(", "));
            }
            styled("✔", &text, GREEN)
        }
        Fix::None => styled("✖", "no patched version", RED),
        Fix::Unknown => styled("·", "patch unknown", DIM),
    });
    let total = security.places.len();
    if total > 0 {
        // a place is a path from the lockfile: nothing that could drive the terminal
        let shown: Vec<&str> = security
            .places
            .iter()
            .filter(|place| place.bytes().all(|byte| byte.is_ascii_graphic()))
            .take(PLACES)
            .map(String::as_str)
            .collect();
        let line = if shown.is_empty() {
            format!("installed at: {}", count(total, "place"))
        } else {
            let mut line = format!("installed at: {}", shown.join(", "));
            if total > shown.len() {
                line += &format!(" (+{} more)", total - shown.len());
            }
            line
        };
        lines.push(styled("•", &line, DIM));
    }
    if security.dev {
        lines.push(item("dev only".to_owned()));
    }
    lines
}

/// "▲ GHSA-… high 8.1", and whether it is exploited or unconfirmed.
fn advisory(advice: &Advice) -> Option<Issue> {
    let id = advice.ids.first()?;
    let (mark, severity, style) = match advice.severity {
        None => ("·", "severity unknown", DIM),
        Some(Severity::Low) => ("·", "low", DIM),
        Some(Severity::Medium) => ("■", "medium", YELLOW),
        Some(Severity::High) => ("▲", "high", RED),
        Some(Severity::Critical) => ("▲", "critical", ALARM),
    };
    let mut issue = vec![(mark.to_owned(), style), (id.clone(), "")];
    let mut add = |text: &str, style| {
        issue.extend(text.split(' ').map(|word| (word.to_owned(), style)));
    };
    add(severity, style);
    if advice.severity.is_some()
        && let Some(tenths) = advice.cvss.as_ref().and_then(|cvss| cvss.tenths)
    {
        add(&format!("{}.{}", tenths / 10, tenths % 10), "");
    }
    if advice.exploited {
        add("exploited (KEV)", ALARM);
    }
    if !advice.sure {
        add("unconfirmed", "");
    }
    Some(issue)
}

/// The widest table wanted: COLUMNS when it is sensible, else no limit.
pub fn width(env: &[(OsString, OsString)]) -> Option<usize> {
    env.iter()
        .find(|(key, _)| key == "COLUMNS")
        .and_then(|(_, value)| value.to_str()?.parse().ok())
        .filter(|width| *width >= 60)
}

fn chars(text: &str) -> usize {
    text.chars().count()
}

/// A line of a cell: as printed, and the columns it takes.
type Line = (String, usize);

fn line(text: &str, style: &str, color: bool) -> Line {
    (paint(text, style, color), chars(text))
}

/// A bullet with a hanging indent. A word is never split: a long URL or id overflows.
fn wrap(issue: &[(String, &str)], width: usize, color: bool) -> Vec<Line> {
    let mut lines: Vec<Line> = Vec::new();
    for (word, style) in issue {
        let painted = paint(word, style, color);
        match lines.last_mut() {
            Some((text, used)) if *used <= 2 || *used + 1 + chars(word) <= width => {
                text.push(' ');
                text.push_str(&painted);
                *used += 1 + chars(word);
            }
            Some(_) => lines.push((format!("  {painted}"), 2 + chars(word))),
            None => lines.push((painted, chars(word))),
        }
    }
    lines
}

/// The rounded box above the table: how many findings of each urgency.
fn banner(findings: &[Finding], color: bool, width: usize) -> Vec<String> {
    let mut counts: Line = Default::default();
    for (urgency, style) in [
        (Urgency::High, ALARM),
        (Urgency::Mid, "1;33"),
        (Urgency::Low, "36"),
    ] {
        let n = findings.iter().filter(|f| f.urgency == urgency).count();
        if n > 0 {
            let text = format!("● {n} {}", &urgency.badge().0["● ".len()..]);
            let gap = if counts.1 > 0 { "   " } else { "" };
            counts.0 += &format!("{gap}{}", paint(&text, style, color));
            counts.1 += gap.len() + chars(&text);
        }
    }
    let inner = width - 2;
    let edge = "─".repeat(inner);
    let mut lines = vec![format!("╭{edge}╮")];
    let total = count(findings.len(), "actionable finding");
    for (text, used) in [
        line("stack-check", BOLD, color),
        counts,
        line(&total, "", color),
    ] {
        let pad = " ".repeat((inner - 2).saturating_sub(used));
        lines.push(format!("│ {text}{pad} │"));
    }
    lines.push(format!("╰{edge}╯"));
    lines
}

fn table(findings: &[&Finding], color: bool, links: bool, width: Option<usize>) -> Vec<String> {
    let mut widths = HEADINGS.map(chars);
    let mut unbreakable = ISSUES;
    let issues: Vec<Vec<Issue>> = findings.iter().map(|f| f.issues(links)).collect();
    for issue in issues.iter().flatten() {
        let words = issue.iter().map(|(word, _)| chars(word));
        widths[4] = widths[4].max(words.clone().sum::<usize>() + issue.len() - 1);
        // a word after the marker may start a line, behind the hanging indent
        unbreakable = words
            .skip(1)
            .fold(unbreakable, |max, word| max.max(word + 2));
    }
    for finding in findings {
        widths[0] = widths[0].max(chars(finding.name.as_str())).min(PACKAGE);
        widths[2] = widths[2].max(chars(&finding.installed.to_string()));
        if let Some(update) = &finding.update {
            widths[3] = widths[3].max(chars(&update.version.to_string()));
        }
    }
    // each column has a space on both sides and a border, and the table one border more
    let used = widths[..4].iter().sum::<usize>() + 3 * widths.len() + 1;
    if let Some(width) = width {
        widths[4] = widths[4].min(width.saturating_sub(used).max(unbreakable));
    }

    let rule = |left: &str, fill: &str, middle: &str, right: &str| {
        let cells = widths.map(|width| fill.repeat(width + 2));
        format!("{left}{}{right}", cells.join(middle))
    };
    let row = |cells: [Option<&Line>; 5]| {
        let mut out = "│".to_owned();
        for (cell, width) in cells.into_iter().zip(widths) {
            let (text, used) = cell.map_or(("", 0), |(text, used)| (text.as_str(), *used));
            out += &format!(" {text}{} │", " ".repeat(width.saturating_sub(used)));
        }
        out
    };

    let headings = HEADINGS.map(|heading| line(heading, "", color));
    let mut lines = vec![
        rule("┌", "─", "┬", "┐"),
        row(std::array::from_fn(|column| Some(&headings[column]))),
    ];
    let mut group = None;
    for (finding, issues) in findings.iter().zip(&issues) {
        lines.push(match group.replace(finding.urgency) {
            None => rule("┝", "━", "┿", "┥"),
            Some(urgency) if urgency != finding.urgency => rule("╞", "═", "╪", "╡"),
            Some(_) => rule("├", "─", "┼", "┤"),
        });
        let (word, style) = finding.urgency.badge();
        let name: Vec<char> = finding.name.as_str().chars().collect();
        let latest = finding.update.as_ref().map(|u| u.version.to_string());
        let columns: [Vec<Line>; 5] = [
            name.chunks(PACKAGE)
                .map(|c| line(&c.iter().collect::<String>(), BOLD, color))
                .collect(),
            vec![line(word, style, color)],
            vec![line(&finding.installed.to_string(), "", color)],
            vec![latest.map_or_else(|| line("-", "", color), |v| line(&v, GREEN, color))],
            issues
                .iter()
                .flat_map(|issue| wrap(issue, widths[4], color))
                .collect(),
        ];
        for i in 0..columns.iter().map(Vec::len).max().unwrap_or(0) {
            lines.push(row(std::array::from_fn(|column| columns[column].get(i))));
        }
    }
    lines.push(rule("└", "─", "┴", "┘"));
    lines
}

pub struct Report {
    pub findings: Vec<Finding>,
    pub checked: usize,     // compared with fresh registry data
    pub advised: usize,     // checked for known advisories
    pub sources: usize,     // repositories with current releases
    pub gaps: Vec<String>,  // fixed text and counts only, never file content
    pub retry: Option<u64>, // None: complete. Some: seconds until the next try
    pub ttl: Option<u64>,   // seconds until the next check; None: this run schedules none
    pub hidden: usize,      // findings left out by the settings
    pub links: bool,        // show release links
}

impl Report {
    /// Drops routine findings below `minimum` or ignored. HIGH and advisories always stay.
    pub fn hide(&mut self, minimum: Urgency, ignore: &BTreeSet<String>) {
        self.tidy();
        let total = self.findings.len();
        self.findings.retain(|f| {
            f.security.is_some()
                || f.urgency == Urgency::High
                || (f.urgency <= minimum && !ignore.contains(f.name.as_str()))
        });
        self.hidden += total - self.findings.len();
    }

    fn tidy(&mut self) {
        self.findings.sort_by(|a, b| {
            let key = |f: &Finding| (f.urgency, f.security.is_none());
            (key(a), a.name.as_str(), &a.installed).cmp(&(key(b), b.name.as_str(), &b.installed))
        });
        self.findings.dedup();
    }

    pub fn render(&mut self, color: bool, width: Option<usize>) -> String {
        self.tidy();
        let header = if self.checked == 0 && self.advised == 0 && !self.gaps.is_empty() {
            "Nothing was checked.".to_owned()
        } else {
            "No known actionable findings in checked sources.".to_owned()
        };
        let mut lines = Vec::new();
        if self.findings.is_empty() {
            lines.push(format!("[stack-check] {header}"));
        }
        let (mut others, mut hidden) = (0, 0);
        let mut shown = Vec::new();
        for finding in &self.findings {
            if finding.urgency != Urgency::High && finding.security.is_none() {
                others += 1;
                if others > SHOWN {
                    hidden += 1;
                    continue;
                }
            }
            shown.push(finding);
        }
        if !shown.is_empty() {
            let table = table(&shown, color, self.links, width);
            lines.extend(banner(&self.findings, color, chars(&table[0])));
            lines.extend(table);
        }
        if hidden > 0 {
            lines.push(format!("      {hidden} more not shown"));
        }
        if self.hidden > 0 {
            lines.push(format!("{} hidden by settings", self.hidden));
        }
        if !self.gaps.is_empty() {
            lines.push(format!("Partial coverage: {}.", self.gaps.join("; ")));
        }
        let sources = match self.sources {
            0 => String::new(),
            n => format!(" | {} checked", count(n, "official source")),
        };
        lines.push(format!(
            "{} checked on the npm registry{sources} | {} checked for known advisories",
            count(self.checked, "package version"),
            count(self.advised, "package version")
        ));
        let ids: Vec<&String> = shown
            .iter()
            .filter_map(|finding| finding.security.as_ref())
            .flat_map(|security| &security.advice)
            .filter_map(|advice| malware(advice).or(advice.ids.first()))
            .collect();
        if ids.iter().any(|id| id.starts_with("GHSA-")) {
            lines.push("Details: https://github.com/advisories/<GHSA id>".to_owned());
        }
        if ids.iter().any(|id| !id.starts_with("GHSA-")) {
            lines.push("Details: https://osv.dev/vulnerability/<id>".to_owned());
        }
        if self.findings.iter().any(|f| f.security.is_some()) {
            lines.push("Advisory data: OSV and GitHub Advisory Database (CC-BY 4.0)".to_owned());
        }
        if self.links && !shown.is_empty() {
            lines.push("Packages: https://www.npmjs.com/package/<name>".to_owned());
        }
        let next = self.ttl.map_or_else(String::new, |ttl| {
            let next = match self.retry {
                None => format!("{}h", ttl / 3600),
                Some(seconds) => format!("{}m", seconds.div_ceil(60)),
            };
            format!("Next check: {next} | ")
        });
        lines.push(format!("{next}No dependencies modified"));
        lines.join("\n") + "\n"
    }
}

pub fn describe(gap: &Gap) -> String {
    match gap {
        Gap::LockfileMissing => "no lockfile".to_owned(),
        Gap::LockfileUnusable(_) => "lockfile could not be used".to_owned(),
        Gap::LockfileVersionUnsupported => "lockfile version not supported".to_owned(),
        Gap::OtherLockfile(file) => format!("{file} not read"),
        Gap::Workspaces => "workspace packages not read".to_owned(),
        Gap::Drift(names) => format!(
            "package.json and lockfile disagree on {}",
            count(names.len(), "package")
        ),
        Gap::InstalledUnknown => "installed versions not verified".to_owned(),
        Gap::InstalledDiffers(differences) => format!(
            "node_modules and lockfile disagree on {}",
            count(*differences, "package")
        ),
    }
}

pub fn count(n: usize, noun: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} {noun}{s}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::{Cvss, Severity};
    use crate::security::{Advice, Fix};

    fn version(text: &str) -> Version {
        Version::parse(text).unwrap()
    }

    fn update(text: &str, change: Change) -> Option<Update> {
        Some(Update {
            version: version(text),
            change,
        })
    }

    fn finding(
        name: &str,
        latest: Option<Update>,
        compatible: Option<Update>,
        deprecated: bool,
    ) -> Finding {
        let assessment = Assessment {
            deprecated: Some(deprecated),
            latest,
            compatible,
        };
        Finding::new(NpmName::for_test(name), version("1.0.0"), assessment).unwrap()
    }

    fn patch(name: &str) -> Finding {
        finding(name, update("1.0.1", Change::Patch), None, false)
    }

    fn report(findings: Vec<Finding>) -> Report {
        Report {
            checked: findings.len(),
            findings,
            advised: 0,
            sources: 0,
            gaps: Vec::new(),
            retry: None,
            ttl: Some(6 * 60 * 60),
            hidden: 0,
            links: true,
        }
    }

    /// A table line for the widths of short names and versions.
    fn row(wide: usize, cells: [&str; 5]) -> String {
        let [name, severity, current, latest, issues] = cells;
        format!("│ {name:7} │ {severity:8} │ {current:7} │ {latest:6} │ {issues:wide$} │\n")
    }

    fn rule(wide: usize, left: &str, middle: &str, right: &str) -> String {
        let cells = [9, 10, 9, 8, wide + 2].map(|n| "─".repeat(n));
        format!("{left}{}{right}\n", cells.join(middle))
    }

    fn top(wide: usize) -> String {
        let headings = ["package", "severity", "current", "latest", "issues"];
        rule(wide, "┌", "┬", "┐") + &row(wide, headings)
    }

    fn heavy(wide: usize, left: &str, fill: &str, middle: &str, right: &str) -> String {
        let cells = [9, 10, 9, 8, wide + 2].map(|n| fill.repeat(n));
        format!("{left}{}{right}\n", cells.join(middle))
    }

    fn banner(wide: usize, counts: &str, total: &str) -> String {
        let line = "─".repeat(wide + 42);
        let inner = wide + 40;
        let mut text = format!("╭{line}╮\n");
        for content in ["stack-check", counts, total] {
            text += &format!("│ {content:inner$} │\n");
        }
        text + &format!("╰{line}╯\n")
    }

    fn render(report: &mut Report) -> String {
        report.render(false, None)
    }

    #[test]
    fn mixed_findings() {
        let mut report = report(vec![
            patch("c"),
            finding(
                "a",
                update("2.0.0", Change::Major),
                update("1.4.0", Change::Minor),
                true,
            ),
            finding(
                "b",
                update("1.1.0", Change::Minor),
                update("1.1.0", Change::Minor),
                false,
            ),
        ]);
        report.checked = 4;
        let split = rule(17, "├", "┼", "┤");
        let table = [
            top(17),
            heavy(17, "┝", "━", "┿", "┥"),
            row(17, ["a", "● MID", "1.0.0", "2.0.0", "• in range: 1.4.0"]),
            row(17, ["", "", "", "", "• major release"]),
            row(17, ["", "", "", "", "• deprecated"]),
            split.clone(),
            row(17, ["b", "● MID", "1.0.0", "1.1.0", "• minor release"]),
            heavy(17, "╞", "═", "╪", "╡"),
            row(17, ["c", "● LOW", "1.0.0", "1.0.1", "• patch release"]),
            rule(17, "└", "┴", "┘"),
        ]
        .concat();
        assert_eq!(
            render(&mut report),
            format!(
                "{}{table}\
                 4 package versions checked on the npm registry | 0 package versions checked for known advisories\n\
                 Packages: https://www.npmjs.com/package/<name>\n\
                 Next check: 6h | No dependencies modified\n",
                banner(17, "● 2 MID   ● 1 LOW", "3 actionable findings")
            )
        );
    }

    /// The text as the terminal shows it: without the colour codes.
    fn visible(text: &str) -> String {
        let mut parts = text.split('\x1b');
        let mut out = parts.next().unwrap_or_default().to_owned();
        for part in parts {
            out += part.split_once('m').expect("a colour code").1;
        }
        out
    }

    fn colourful() -> Report {
        let rated = |id: &str, severity| Advice {
            severity,
            ..advice(&[id], true, false)
        };
        let advisories = vec![
            advice(&["MAL-1"], true, true),
            Advice {
                exploited: true,
                ..rated("GHSA-c", Some(Severity::Critical))
            },
            rated("GHSA-h", Some(Severity::High)),
            rated("GHSA-m", Some(Severity::Medium)),
            rated("GHSA-l", Some(Severity::Low)),
            rated("GHSA-u", None),
        ];
        let places = ["node_modules/a"];
        report(vec![
            advised("a", security(advisories, fix(true, false), &places, false)),
            advised("n", security(Vec::new(), Fix::None, &[], false)),
            patch("c"),
        ])
    }

    #[test]
    fn colours_and_markers() {
        let coloured = colourful().render(true, None);
        let plain = colourful().render(false, None);
        assert!(!plain.contains('\x1b'), "{plain:?}");
        assert_eq!(visible(&coloured), plain);
        for (code, text) in [
            ("1;97;41", "● HIGH"),
            ("1;30;43", "● MID"),
            ("36", "● LOW"),
            ("1", "a"),
            ("1;31", "✖"),
            ("1;31", "MALICIOUS"),
            ("1;31", "▲"),
            ("1;31", "critical"),
            ("1;31", "(KEV)"),
            ("31", "high"),
            ("33", "■"),
            ("2", "·"),
            ("32", "✔"),
            ("31", "patched"),
            ("32", "1.0.1"),
            ("2", "installed"),
        ] {
            let painted = format!("\x1b[{code}m{text}\x1b[0m");
            assert!(coloured.contains(&painted), "{painted:?} in {coloured:?}");
        }
        for marked in [
            "✖ MALICIOUS MAL-1",
            "▲ GHSA-c critical exploited (KEV)",
            "▲ GHSA-h high",
            "■ GHSA-m medium",
            "· GHSA-l low",
            "· GHSA-u severity unknown",
            "✔ fix: 2.0.0",
            "✖ no patched version",
            "● 1 HIGH   ● 1 MID   ● 1 LOW",
        ] {
            assert!(plain.contains(marked), "{marked} in {plain}");
        }
    }

    #[test]
    fn every_box_line_has_the_same_visible_width() {
        for width in [None, Some(60), Some(100), Some(200)] {
            for color in [false, true] {
                let block = visible(&colourful().render(color, width));
                let lengths: BTreeSet<_> = block
                    .lines()
                    .filter(|line| line.starts_with(['╭', '╰', '┌', '│', '┝', '╞', '├', '└']))
                    .map(chars)
                    .collect();
                assert_eq!(lengths.len(), 1, "{block}"); // 60 columns get a wider table
            }
        }
    }

    /// The widths of the box lines; each must end in a border.
    fn box_widths(block: &str) -> BTreeSet<usize> {
        visible(block)
            .lines()
            .filter(|line| line.starts_with(['╭', '╰', '┌', '│', '┝', '╞', '├', '└']))
            .inspect(|line| assert!(line.ends_with(['╮', '╯', '┐', '│', '┥', '╡', '┤', '┘'])))
            .map(chars)
            .collect()
    }

    #[test]
    fn long_urls_stay_inside_the_borders() {
        let url = format!("https://a.test/releases/tag/{}", "v".repeat(120));
        let mut found = patch("a");
        found.notes = Some((url.clone(), Some("2025-06-03".to_owned())));
        let mut report = report(vec![found]);
        for color in [false, true] {
            let block = report.render(color, None);
            assert!(visible(&block).contains(&format!("• released 2025-06-03 {url} │")));
            assert_eq!(box_widths(&block).len(), 1, "{block}");
            // wrapped, but never narrower than the URL and its indent
            let block = report.render(color, Some(80));
            assert!(visible(&block).contains(&format!("│   {url} │")), "{block}");
            assert_eq!(box_widths(&block), BTreeSet::from([url.len() + 46]));
        }
    }

    #[test]
    fn columns_wrap_the_issues_text() {
        let places = ["node_modules/a", "node_modules/b", "node_modules/c"];
        let found = security(Vec::new(), Fix::None, &places, false);
        let mut report = report(vec![advised("a", found)]);
        for color in [false, true] {
            let block = report.render(color, Some(80));
            assert_eq!(box_widths(&block), BTreeSet::from([80]), "{block}");
            assert!(
                visible(&block).contains("│   node_modules/b, node_modules/c "),
                "{block}"
            );
        }
    }

    #[test]
    fn order_and_dedup() {
        let mut newer = patch("a");
        newer.installed = version("1.0.1");
        let block = render(&mut report(vec![
            patch("b"),
            newer,
            patch("a"),
            finding("z", update("2.0.0", Change::Major), None, false),
            patch("b"),
        ]));
        let rows: Vec<_> = cells(&block).iter().map(|c| c[..3].join(" ")).collect();
        assert_eq!(
            rows,
            [
                "z ● MID 1.0.0",
                "a ● LOW 1.0.0",
                "a ● LOW 1.0.1",
                "b ● LOW 1.0.0"
            ]
        );
        assert!(block.contains("│ 4 actionable findings "), "{block}");
    }

    /// The first line of each finding's row.
    fn cells(block: &str) -> Vec<Vec<&str>> {
        let lines: Vec<_> = block.lines().collect();
        lines
            .windows(2)
            .filter(|pair| pair[0].starts_with(['┝', '╞', '├']))
            .map(|pair| pair[1].split('│').skip(1).map(str::trim).collect())
            .collect()
    }

    #[test]
    fn every_high_and_twenty_others() {
        let mut findings = Vec::new();
        for i in 0..25 {
            findings.push(patch(&format!("low{i:02}")));
            let mut high = patch(&format!("high{i:02}"));
            high.urgency = Urgency::High;
            findings.push(high);
        }
        let block = render(&mut report(findings));
        assert_eq!(block.matches("│ ● HIGH ").count(), 25);
        assert_eq!(block.matches("│ ● LOW ").count(), 20);
        assert!(block.contains("\n      5 more not shown\n"), "{block}");
        assert!(block.contains("│ 50 actionable findings "), "{block}");
    }

    #[test]
    fn deprecated_without_update() {
        let finding = finding("a", None, None, true);
        assert_eq!(finding.urgency, Urgency::Mid);
        let block = render(&mut report(vec![finding]));
        let expected = row(12, ["a", "● MID", "1.0.0", "-", "• deprecated"]);
        assert!(block.contains(&expected), "{block}");
    }

    #[test]
    fn links_and_notices() {
        let url = "https://a.test/releases/tag/a-very-long-release-name-that-cannot-be-split-v1";
        let mut found = patch("a");
        found.notes = Some((url.to_owned(), Some("2025-06-03".to_owned())));
        found.notice = Some("https://a.test/eol".to_owned());
        let mut report = report(vec![found]);
        let block = report.render(false, Some(60));
        assert!(block.contains("• end of life notice: "), "{block}");
        assert!(block.contains("• released 2025-06-03 "), "{block}");
        assert!(block.contains(&format!("   {url} │\n")), "{block}");
        report.links = false;
        let block = report.render(false, None);
        assert!(block.contains("• released 2025-06-03 "), "{block}");
        assert!(
            !block.contains(url) && !block.contains("npmjs.com"),
            "{block}"
        );
        assert!(block.contains("https://a.test/eol"), "{block}");
    }

    #[test]
    fn long_names_wrap_and_narrow_widths_do_not_panic() {
        let name = "a".repeat(40);
        let mut report = report(vec![patch(&name)]);
        for width in [None, Some(0), Some(60), Some(200)] {
            let block = report.render(false, width);
            assert!(
                block.contains(&format!("│ {} │", "a".repeat(32))),
                "{block}"
            );
            assert!(
                block.contains(&format!("│ {:32} │", "a".repeat(8))),
                "{block}"
            );
        }
        let lengths: BTreeSet<_> = report
            .render(false, Some(60))
            .lines()
            .filter(|line| line.starts_with(['┌', '│', '┝', '├', '└']))
            .map(|line| line.chars().count())
            .collect();
        assert_eq!(lengths, BTreeSet::from([84])); // short text: no padding out to COLUMNS
    }

    #[test]
    fn width_from_columns() {
        for (columns, expected) in [
            ("60", Some(60)),
            ("201", Some(201)),
            ("59", None),
            ("wide", None),
        ] {
            assert_eq!(width(&[("COLUMNS".into(), columns.into())]), expected);
        }
        assert_eq!(width(&[]), None);
    }

    #[test]
    fn nothing_to_act_on() {
        let assessment = Assessment {
            deprecated: None,
            latest: None,
            compatible: None,
        };
        let name = NpmName::for_test("a");
        assert_eq!(Finding::new(name, version("1.0.0"), assessment), None);

        let mut report = report(Vec::new());
        report.checked = 1;
        assert_eq!(
            render(&mut report),
            "[stack-check] No known actionable findings in checked sources.\n\
             1 package version checked on the npm registry | 0 package versions checked for known advisories\n\
             Next check: 6h | No dependencies modified\n"
        );
    }

    #[test]
    fn nothing_checked_partial_and_incomplete() {
        let mut report = report(Vec::new());
        report.gaps = vec!["first".into(), "second".into()];
        report.retry = Some(900);
        assert_eq!(
            render(&mut report),
            "[stack-check] Nothing was checked.\n\
             Partial coverage: first; second.\n\
             0 package versions checked on the npm registry | 0 package versions checked for known advisories\n\
             Next check: 15m | No dependencies modified\n"
        );
    }

    fn advice(ids: &[&str], sure: bool, malicious: bool) -> Advice {
        Advice {
            ids: ids.iter().map(|id| (*id).to_owned()).collect(),
            sure,
            malicious,
            severity: Some(Severity::High),
            cvss: None,
            exploited: false,
        }
    }

    fn security(advice: Vec<Advice>, fix: Fix, places: &[&str], dev: bool) -> Security {
        Security {
            advice,
            fix,
            places: places.iter().map(|p| (*p).to_owned()).collect(),
            dev,
        }
    }

    fn advised(name: &str, security: Security) -> Finding {
        Finding::advised(NpmName::for_test(name), version("1.0.0"), security)
    }

    fn fix(verified: bool, breaking: bool) -> Fix {
        Fix::Version {
            version: version("2.0.0"),
            breaking,
            verified,
            others: false,
        }
    }

    #[test]
    fn security_lines() {
        let many = (0..7)
            .map(|i| advice(&[&format!("GHSA-{i}")], true, false))
            .collect();
        let mut first = patch("c");
        first.secure(security(many, Fix::None, &[], false));
        let mut report = report(vec![
            advised(
                "a",
                security(
                    vec![
                        advice(&["MAL-1"], true, true),
                        Advice {
                            cvss: Cvss::new("CVSS:3.1/AV:N".to_owned(), Some(81)),
                            exploited: true,
                            ..advice(&["GHSA-x", "CVE-1", "CVE-2"], true, false)
                        },
                        Advice {
                            severity: None,
                            ..advice(&["OSV-z"], false, false)
                        },
                    ],
                    fix(false, true),
                    &[
                        "node_modules/a",
                        "node_modules/b",
                        "node_modules/c",
                        "node_modules/d",
                        "node_modules/e",
                    ],
                    true,
                ),
            ),
            advised(
                "b",
                security(
                    vec![advice(&["GHSA-z"], false, false)],
                    Fix::Unknown,
                    &["node_modules/b"],
                    false,
                ),
            ),
            first,
        ]);
        report.checked = 1;
        report.advised = 3;
        let places = "• installed at: node_modules/a, node_modules/b, node_modules/c (+2 more)";
        let wide = chars(places);
        let split = rule(wide, "├", "┼", "┤");
        let issue = |text| row(wide, ["", "", "", "", text]);
        let table = [
            top(wide),
            heavy(wide, "┝", "━", "┿", "┥"),
            row(
                wide,
                [
                    "a",
                    "● HIGH",
                    "1.0.0",
                    "-",
                    "✖ MALICIOUS MAL-1 : remove this version",
                ],
            ),
            issue("▲ GHSA-x high 8.1 exploited (KEV)"),
            issue("· OSV-z severity unknown unconfirmed"),
            issue("✔ fix: 2.0.0 (breaking, may have other advisories)"),
            issue(places),
            issue("• dev only"),
            split.clone(),
            row(wide, ["c", "● HIGH", "1.0.0", "1.0.1", "▲ GHSA-0 high"]),
            issue("▲ GHSA-1 high"),
            issue("▲ GHSA-2 high"),
            issue("▲ GHSA-3 high"),
            issue("▲ GHSA-4 high"),
            issue("▲ GHSA-5 high"),
            issue("▲ GHSA-6 high"),
            issue("✖ no patched version"),
            issue("• patch release"),
            heavy(wide, "╞", "═", "╪", "╡"),
            row(
                wide,
                ["b", "● MID", "1.0.0", "-", "▲ GHSA-z high unconfirmed"],
            ),
            issue("· patch unknown"),
            issue("• installed at: node_modules/b"),
            rule(wide, "└", "┴", "┘"),
        ]
        .concat();
        assert_eq!(
            render(&mut report),
            format!(
                "{}{table}\
                 1 package version checked on the npm registry | 3 package versions checked for known advisories\n\
                 Details: https://github.com/advisories/<GHSA id>\n\
                 Details: https://osv.dev/vulnerability/<id>\n\
                 Advisory data: OSV and GitHub Advisory Database (CC-BY 4.0)\n\
                 Packages: https://www.npmjs.com/package/<name>\n\
                 Next check: 6h | No dependencies modified\n",
                banner(wide, "● 2 HIGH   ● 1 MID", "3 actionable findings")
            )
        );
    }

    #[test]
    fn every_advisory_is_listed() {
        let many = (0..40)
            .map(|i| advice(&[&format!("GHSA-{i:02}")], true, false))
            .collect();
        let found = security(many, Fix::None, &[], false);
        let block = render(&mut report(vec![advised("a", found)]));
        for i in 0..40 {
            assert!(block.contains(&format!("▲ GHSA-{i:02} high ")), "{block}");
        }
        assert!(!block.contains("more"), "{block}");
    }

    #[test]
    fn security_is_never_hidden_by_the_cap() {
        let mut findings: Vec<_> = (0..25).map(|i| patch(&format!("low{i:02}"))).collect();
        for i in 0..25 {
            let unsure = vec![advice(&["GHSA-z"], false, false)];
            findings.push(advised(
                &format!("zz{i:02}"),
                security(unsure, fix(true, false), &[], false),
            ));
        }
        let block = render(&mut report(findings));
        assert_eq!(block.matches("│ zz").count(), 25);
        assert_eq!(block.matches("✔ fix: 2.0.0 ").count(), 25);
        assert_eq!(block.matches("│ ● LOW ").count(), 20);
        assert!(block.contains("\n      5 more not shown\n"), "{block}");
    }

    #[test]
    fn control_characters_in_places_are_not_printed() {
        let places = ["node_modules/\x1b[2J", "node_modules/ok", "a b"];
        let found = security(Vec::new(), Fix::None, &places, false);
        let block = render(&mut report(vec![advised("a", found)]));
        assert!(
            block.contains("• installed at: node_modules/ok (+2 more) "),
            "{block}"
        );
        assert!(!block.contains('\x1b') && !block.contains("a b"), "{block}");
        let found = security(Vec::new(), Fix::None, &["a b"], false);
        let block = render(&mut report(vec![advised("a", found)]));
        assert!(block.contains("• installed at: 1 place "), "{block}");
    }

    #[test]
    fn drift_is_described_without_names() {
        let gap = Gap::Drift(vec!["secret-name".into()]);
        let text = describe(&gap);
        assert!(text.contains("1 package"), "{text}");
        assert!(!text.contains("secret"), "{text}");
    }
}
