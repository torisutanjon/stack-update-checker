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
const ISSUES: usize = 20; // narrowest issues column: a narrower terminal gets a wider table
const HEADINGS: [&str; 5] = ["package", "severity", "current", "latest", "issues"];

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

    fn word(&self) -> (&'static str, u8) {
        match self.urgency {
            Urgency::High => ("HIGH", 31),
            Urgency::Mid => ("MID", 33),
            Urgency::Low => ("LOW", 36),
        }
    }

    /// The bulleted list of the issues cell. `links`: release links.
    fn issues(&self, links: bool) -> Vec<String> {
        let mut issues = self.security.as_ref().map_or_else(Vec::new, details);
        if let Some(version) = &self.in_range {
            issues.push(format!("in range: {version}"));
        }
        if let Some(update) = &self.update {
            let change = match update.change {
                Change::Major => "major",
                Change::Minor => "minor",
                Change::Patch => "patch",
            };
            issues.push(format!("{change} release"));
        }
        if self.deprecated {
            issues.push("deprecated".to_owned());
        }
        if let Some(url) = &self.notice {
            issues.push(format!("end of life notice: {url}"));
        }
        match &self.notes {
            Some((url, Some(date))) if links => issues.push(format!("released {date} {url}")),
            Some((_, Some(date))) => issues.push(format!("released {date}")),
            Some((url, None)) if links => issues.push(format!("release notes {url}")),
            _ => {}
        }
        issues
    }
}

fn malware(advice: &Advice) -> Option<&String> {
    let id = advice.ids.iter().find(|id| id.starts_with("MAL-"));
    id.filter(|_| advice.malicious)
}

/// The bullets of a finding with advisories: every advisory, malware first.
fn details(security: &Security) -> Vec<String> {
    let advice = &security.advice;
    let mut lines: Vec<String> = advice
        .iter()
        .filter_map(malware)
        .map(|id| format!("MALICIOUS {id} : remove this version"))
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
            if notes.is_empty() {
                format!("fix: {version}")
            } else {
                format!("fix: {version} ({})", notes.join(", "))
            }
        }
        Fix::None => "no patched version".to_owned(),
        Fix::Unknown => "patch unknown".to_owned(),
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
        lines.push(if shown.is_empty() {
            format!("installed at: {}", count(total, "place"))
        } else {
            let mut line = format!("installed at: {}", shown.join(", "));
            if total > shown.len() {
                line += &format!(" (+{} more)", total - shown.len());
            }
            line
        });
    }
    if security.dev {
        lines.push("dev only".to_owned());
    }
    lines
}

/// "GHSA-… high 8.1", and whether it is exploited or unconfirmed.
fn advisory(advice: &Advice) -> Option<String> {
    let id = advice.ids.first()?;
    let severity = match advice.severity {
        None => "severity unknown",
        Some(Severity::Low) => "low",
        Some(Severity::Medium) => "medium",
        Some(Severity::High) => "high",
        Some(Severity::Critical) => "critical",
    };
    let mut text = format!("{id} {severity}");
    if advice.severity.is_some()
        && let Some(tenths) = advice.cvss.as_ref().and_then(|cvss| cvss.tenths)
    {
        text += &format!(" {}.{}", tenths / 10, tenths % 10);
    }
    if advice.exploited {
        text += " exploited (KEV)";
    }
    if !advice.sure {
        text += " unconfirmed";
    }
    Some(text)
}

/// The table width: COLUMNS when it is sensible, else 100.
pub fn width(env: &[(OsString, OsString)]) -> usize {
    env.iter()
        .find(|(key, _)| key == "COLUMNS")
        .and_then(|(_, value)| value.to_str()?.parse().ok())
        .filter(|width| (60..=200).contains(width))
        .unwrap_or(100)
}

fn chars(text: &str) -> usize {
    text.chars().count()
}

/// A bullet with a hanging indent. A word is never split: a long URL or id overflows.
fn wrap(issue: &str, width: usize) -> Vec<String> {
    let mut lines = vec!["•".to_owned()];
    for word in issue.split(' ') {
        match lines.last_mut() {
            Some(line) if chars(line) <= 2 || chars(line) + 1 + chars(word) <= width => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(format!("  {word}")),
        }
    }
    lines
}

fn table(findings: &[&Finding], color: bool, links: bool, width: usize) -> Vec<String> {
    let mut widths = HEADINGS.map(chars);
    for finding in findings {
        widths[0] = widths[0].max(chars(finding.name.as_str())).min(PACKAGE);
        widths[2] = widths[2].max(chars(&finding.installed.to_string()));
        if let Some(update) = &finding.update {
            widths[3] = widths[3].max(chars(&update.version.to_string()));
        }
    }
    // each column has a space on both sides and a border, and the table one border more
    let used = widths[..4].iter().sum::<usize>() + 3 * widths.len() + 1;
    widths[4] = width.saturating_sub(used).max(ISSUES);

    let rule = |left: &str, middle: &str, right: &str| {
        let cells = widths.map(|width| "─".repeat(width + 2));
        format!("{left}{}{right}", cells.join(middle))
    };
    let row = |cells: [&str; 5], code: Option<u8>| {
        let mut line = "│".to_owned();
        for (column, (text, width)) in cells.into_iter().zip(widths).enumerate() {
            let mut cell = format!("{text:<width$}");
            // after padding: escape codes take no columns
            if let Some(code) = code.filter(|_| column == 1 && !text.is_empty()) {
                cell = cell.replacen(text, &format!("\x1b[{code}m{text}\x1b[0m"), 1);
            }
            line += &format!(" {cell} │");
        }
        line
    };

    let mut lines = vec![rule("┌", "┬", "┐"), row(HEADINGS, None)];
    for finding in findings {
        lines.push(rule("├", "┼", "┤"));
        let (word, code) = finding.word();
        let name: Vec<char> = finding.name.as_str().chars().collect();
        let latest = finding.update.as_ref();
        let columns: [Vec<String>; 5] = [
            name.chunks(PACKAGE).map(|c| c.iter().collect()).collect(),
            vec![word.to_owned()],
            vec![finding.installed.to_string()],
            vec![latest.map_or_else(|| "-".to_owned(), |u| u.version.to_string())],
            finding
                .issues(links)
                .iter()
                .flat_map(|issue| wrap(issue, widths[4]))
                .collect(),
        ];
        for i in 0..columns.iter().map(Vec::len).max().unwrap_or(0) {
            let cells =
                std::array::from_fn(|column| columns[column].get(i).map_or("", String::as_str));
            lines.push(row(cells, color.then_some(code)));
        }
    }
    lines.push(rule("└", "┴", "┘"));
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

    pub fn render(&mut self, color: bool, width: usize) -> String {
        self.tidy();
        let total = self.findings.len();
        let header = if total > 0 {
            count(total, "actionable finding")
        } else if self.checked == 0 && self.advised == 0 && !self.gaps.is_empty() {
            "Nothing was checked.".to_owned()
        } else {
            "No known actionable findings in checked sources.".to_owned()
        };
        let mut lines = vec![format!("[stack-check] {header}")];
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
            lines.extend(table(&shown, color, self.links, width));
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

    /// A table line for the widths of short names and versions at 100 columns.
    fn row(cells: [&str; 5]) -> String {
        let [name, severity, current, latest, issues] = cells;
        format!("│ {name:7} │ {severity:8} │ {current:7} │ {latest:6} │ {issues:56} │\n")
    }

    fn rule(left: &str, middle: &str, right: &str) -> String {
        let cells = [9, 10, 9, 8, 58].map(|n| "─".repeat(n));
        format!("{left}{}{right}\n", cells.join(middle))
    }

    fn top() -> String {
        let headings = ["package", "severity", "current", "latest", "issues"];
        rule("┌", "┬", "┐") + &row(headings)
    }

    fn render(report: &mut Report) -> String {
        report.render(false, 100)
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
        let split = rule("├", "┼", "┤");
        let table = [
            top(),
            split.clone(),
            row(["a", "MID", "1.0.0", "2.0.0", "• in range: 1.4.0"]),
            row(["", "", "", "", "• major release"]),
            row(["", "", "", "", "• deprecated"]),
            split.clone(),
            row(["b", "MID", "1.0.0", "1.1.0", "• minor release"]),
            split,
            row(["c", "LOW", "1.0.0", "1.0.1", "• patch release"]),
            rule("└", "┴", "┘"),
        ]
        .concat();
        assert_eq!(
            render(&mut report),
            format!(
                "[stack-check] 3 actionable findings\n{table}\
                 4 package versions checked on the npm registry | 0 package versions checked for known advisories\n\
                 Packages: https://www.npmjs.com/package/<name>\n\
                 Next check: 6h | No dependencies modified\n"
            )
        );
    }

    #[test]
    fn color_is_on_the_urgency_word_only() {
        let block = report(vec![patch("a")]).render(true, 100);
        assert!(
            block.contains("│ a       │ \x1b[36mLOW\x1b[0m      │ 1.0.0   │"),
            "{block:?}"
        );
        assert_eq!(block.matches('\x1b').count(), 2);
        assert!(!render(&mut report(vec![patch("a")])).contains('\x1b'));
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
            ["z MID 1.0.0", "a LOW 1.0.0", "a LOW 1.0.1", "b LOW 1.0.0"]
        );
        assert!(block.starts_with("[stack-check] 4 actionable findings\n"));
    }

    /// The first line of each finding's row.
    fn cells(block: &str) -> Vec<Vec<&str>> {
        let lines: Vec<_> = block.lines().collect();
        lines
            .windows(2)
            .filter(|pair| pair[0].starts_with('├'))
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
        assert_eq!(block.matches("│ HIGH ").count(), 25);
        assert_eq!(block.matches("│ LOW ").count(), 20);
        assert!(block.contains("\n      5 more not shown\n"), "{block}");
        assert!(block.starts_with("[stack-check] 50 actionable findings\n"));
    }

    #[test]
    fn deprecated_without_update() {
        let finding = finding("a", None, None, true);
        assert_eq!(finding.urgency, Urgency::Mid);
        let block = render(&mut report(vec![finding]));
        let expected = row(["a", "MID", "1.0.0", "-", "• deprecated"]);
        assert!(block.contains(&expected), "{block}");
    }

    #[test]
    fn links_and_notices() {
        let url = "https://a.test/releases/tag/a-very-long-release-name-that-cannot-be-split-v1";
        let mut found = patch("a");
        found.notes = Some((url.to_owned(), Some("2025-06-03".to_owned())));
        found.notice = Some("https://a.test/eol".to_owned());
        let mut report = report(vec![found]);
        let block = report.render(false, 60);
        assert!(block.contains("• end of life "), "{block}");
        assert!(block.contains("  notice: "), "{block}");
        assert!(block.contains(&format!("   {url} │\n")), "{block}");
        report.links = false;
        let block = report.render(false, 100);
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
        for width in [0, 60, 200] {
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
            .render(false, 90)
            .lines()
            .filter(|line| line.starts_with(['┌', '│', '├', '└']))
            .map(|line| line.chars().count())
            .collect();
        assert_eq!(lengths, BTreeSet::from([90]));
    }

    #[test]
    fn width_from_columns() {
        for (columns, expected) in [
            ("60", 60),
            ("200", 200),
            ("59", 100),
            ("201", 100),
            ("wide", 100),
        ] {
            assert_eq!(width(&[("COLUMNS".into(), columns.into())]), expected);
        }
        assert_eq!(width(&[]), 100);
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
        let split = rule("├", "┼", "┤");
        let issue = |text| row(["", "", "", "", text]);
        let table = [
            top(),
            split.clone(),
            row([
                "a",
                "HIGH",
                "1.0.0",
                "-",
                "• MALICIOUS MAL-1 : remove this version",
            ]),
            issue("• GHSA-x high 8.1 exploited (KEV)"),
            issue("• OSV-z severity unknown unconfirmed"),
            issue("• fix: 2.0.0 (breaking, may have other advisories)"),
            issue("• installed at: node_modules/a, node_modules/b,"),
            issue("  node_modules/c (+2 more)"),
            issue("• dev only"),
            split.clone(),
            row(["c", "HIGH", "1.0.0", "1.0.1", "• GHSA-0 high"]),
            issue("• GHSA-1 high"),
            issue("• GHSA-2 high"),
            issue("• GHSA-3 high"),
            issue("• GHSA-4 high"),
            issue("• GHSA-5 high"),
            issue("• GHSA-6 high"),
            issue("• no patched version"),
            issue("• patch release"),
            split,
            row(["b", "MID", "1.0.0", "-", "• GHSA-z high unconfirmed"]),
            issue("• patch unknown"),
            issue("• installed at: node_modules/b"),
            rule("└", "┴", "┘"),
        ]
        .concat();
        assert_eq!(
            render(&mut report),
            format!(
                "[stack-check] 3 actionable findings\n{table}\
                 1 package version checked on the npm registry | 3 package versions checked for known advisories\n\
                 Details: https://github.com/advisories/<GHSA id>\n\
                 Details: https://osv.dev/vulnerability/<id>\n\
                 Advisory data: OSV and GitHub Advisory Database (CC-BY 4.0)\n\
                 Packages: https://www.npmjs.com/package/<name>\n\
                 Next check: 6h | No dependencies modified\n"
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
            assert!(block.contains(&format!("• GHSA-{i:02} high ")), "{block}");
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
        assert_eq!(block.matches("• fix: 2.0.0 ").count(), 25);
        assert_eq!(block.matches("│ LOW ").count(), 20);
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
