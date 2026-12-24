//! What a scan found, and the block of text shown for it.

use crate::npm::Gap;
use crate::osv::Severity;
use crate::privacy::NpmName;
use crate::security::{self, Advice, Fix, Security};
use crate::version::{Assessment, Change, Update};
use semver::Version;
use std::collections::BTreeSet;

const SHOWN: usize = 20; // findings below HIGH without advisories
const ADVISORIES: usize = 5; // per finding
const PLACES: usize = 3; // per finding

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

    /// `links`: release links. Advisory links are always shown.
    fn line(&self, color: bool, links: bool) -> String {
        let (word, code) = match self.urgency {
            Urgency::High => ("HIGH", 31),
            Urgency::Mid => ("MID", 33),
            Urgency::Low => ("LOW", 36),
        };
        let pad = " ".repeat(6 - word.len());
        let word = if color {
            format!("\x1b[{code}m{word}\x1b[0m")
        } else {
            word.to_owned()
        };
        let name = self.name.as_str();
        let mut line = format!("{word}{pad}{name} {}", self.installed);
        if let Some(update) = &self.update {
            let change = match update.change {
                Change::Major => "major",
                Change::Minor => "minor",
                Change::Patch => "patch",
            };
            line += &format!(" -> {} | {change} release", update.version);
        }
        if let Some(version) = &self.in_range {
            line += &format!(" | in range: {version}");
        }
        if self.deprecated {
            line += " | installed version deprecated";
        }
        if let Some((_, Some(date))) = &self.notes {
            line += &format!(" | released {date}");
        }
        if let Some(url) = &self.notice {
            line += &format!(" | end of life notice: {url}");
        }
        match &self.notes {
            _ if !links => {}
            Some((url, _)) => line += &format!(" | {url}"),
            None => line += &format!(" | https://www.npmjs.com/package/{name}"),
        }
        for detail in self.security.iter().flat_map(details) {
            line += &format!("\n      {detail}");
        }
        line
    }
}

/// The lines under a finding with advisories.
fn details(security: &Security) -> Vec<String> {
    let mut lines = Vec::new();
    for advice in security.advice.iter().take(ADVISORIES) {
        advisory(advice, &mut lines);
    }
    let more = security.advice.len().saturating_sub(ADVISORIES);
    if more > 0 {
        let noun = if more == 1 { "advisory" } else { "advisories" };
        lines.push(format!("{more} more {noun}"));
    }
    lines.push(match &security.fix {
        Fix::Version {
            version,
            breaking,
            verified,
            others,
        } => {
            let mut line = format!("Patched: {version}");
            if *breaking {
                line += " | breaking upgrade";
            }
            if *others {
                line += " | has other advisories";
            } else if !verified {
                line += " | may have other advisories";
            }
            line
        }
        Fix::None => "No patched version published | see the advisory".to_owned(),
        Fix::Unknown => "Patched version unknown | see the advisory".to_owned(),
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
        let mut line = if shown.is_empty() {
            format!("Installed at: {}", count(total, "place"))
        } else {
            let mut line = format!("Installed at: {}", shown.join(", "));
            if total > shown.len() {
                line += &format!(" (+{} more)", total - shown.len());
            }
            line
        };
        if security.dev {
            line += " | development only";
        }
        lines.push(line);
    }
    lines
}

fn advisory(advice: &Advice, lines: &mut Vec<String>) {
    if advice.malicious
        && let Some(id) = advice.ids.iter().find(|id| id.starts_with("MAL-"))
    {
        lines.push(format!(
            "Malicious package: {id} | https://osv.dev/vulnerability/{id}"
        ));
        lines.push("Action: remove this version".to_owned());
        return;
    }
    let Some((id, others)) = advice.ids.split_first() else {
        return;
    };
    let cves: Vec<&str> = others
        .iter()
        .filter(|other| other.starts_with("CVE-"))
        .map(String::as_str)
        .collect();
    let cves = if cves.is_empty() {
        String::new()
    } else {
        format!(" ({})", cves.join(", "))
    };
    let base = if id.starts_with("GHSA-") {
        "https://github.com/advisories"
    } else {
        "https://osv.dev/vulnerability"
    };
    let label = if advice.sure {
        "Advisory"
    } else {
        "May be affected, not confirmed"
    };
    let rating = rating(advice);
    lines.push(format!("{label}: {id}{cves} | {base}/{id} | {rating}"));
}

/// "high, CVSS 3.1: 8.1", and whether it is exploited.
fn rating(advice: &Advice) -> String {
    let mut text = match advice.severity {
        None => "severity unknown",
        Some(Severity::Low) => "low",
        Some(Severity::Medium) => "medium",
        Some(Severity::High) => "high",
        Some(Severity::Critical) => "critical",
    }
    .to_owned();
    if advice.severity.is_some()
        && let Some(cvss) = &advice.cvss
        && let Some(tenths) = cvss.tenths
        && let Some(version) = cvss.vector.strip_prefix("CVSS:")
        && let Some((version, _)) = version.split_once('/')
    {
        text += &format!(", CVSS {version}: {}.{}", tenths / 10, tenths % 10);
    }
    if advice.exploited {
        text += " | known exploited (CISA KEV)";
    }
    text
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

    pub fn render(&mut self, color: bool) -> String {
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
        for finding in &self.findings {
            if finding.urgency != Urgency::High && finding.security.is_none() {
                others += 1;
                if others > SHOWN {
                    hidden += 1;
                    continue;
                }
            }
            lines.push(finding.line(color, self.links));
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
        if self.findings.iter().any(|f| f.security.is_some()) {
            lines.push("Advisory data: OSV and GitHub Advisory Database (CC-BY 4.0)".to_owned());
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
        assert_eq!(
            report.render(false),
            "[stack-check] 3 actionable findings\n\
             MID   a 1.0.0 -> 2.0.0 | major release | in range: 1.4.0 | installed version deprecated | https://www.npmjs.com/package/a\n\
             MID   b 1.0.0 -> 1.1.0 | minor release | https://www.npmjs.com/package/b\n\
             LOW   c 1.0.0 -> 1.0.1 | patch release | https://www.npmjs.com/package/c\n\
             4 package versions checked on the npm registry | 0 package versions checked for known advisories\n\
             Next check: 6h | No dependencies modified\n"
        );
    }

    #[test]
    fn color_is_on_the_urgency_word_only() {
        let block = report(vec![patch("a")]).render(true);
        assert!(
            block.contains("\n\x1b[36mLOW\x1b[0m   a 1.0.0"),
            "{block:?}"
        );
        assert_eq!(block.matches('\x1b').count(), 2);
        assert!(!report(vec![patch("a")]).render(false).contains('\x1b'));
    }

    #[test]
    fn order_and_dedup() {
        let mut newer = patch("a");
        newer.installed = version("1.0.1");
        let block = report(vec![
            patch("b"),
            newer,
            patch("a"),
            finding("z", update("2.0.0", Change::Major), None, false),
            patch("b"),
        ])
        .render(false);
        let lines: Vec<_> = block
            .lines()
            .filter_map(|line| line.split_once(" -> ").map(|(start, _)| start))
            .collect();
        assert_eq!(
            lines,
            [
                "MID   z 1.0.0",
                "LOW   a 1.0.0",
                "LOW   a 1.0.1",
                "LOW   b 1.0.0"
            ]
        );
        assert!(block.starts_with("[stack-check] 4 actionable findings\n"));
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
        let block = report(findings).render(false);
        assert_eq!(block.matches("\nHIGH  ").count(), 25);
        assert_eq!(block.matches("\nLOW   ").count(), 20);
        assert!(block.contains("\n      5 more not shown\n"), "{block}");
        assert!(block.starts_with("[stack-check] 50 actionable findings\n"));
    }

    #[test]
    fn deprecated_without_update() {
        let finding = finding("a", None, None, true);
        assert_eq!(finding.urgency, Urgency::Mid);
        assert!(report(vec![finding]).render(false).contains(
            "\nMID   a 1.0.0 | installed version deprecated | https://www.npmjs.com/package/a\n"
        ));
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
            report.render(false),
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
            report.render(false),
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
        let mut capped = String::new();
        for i in 0..5 {
            capped += &format!(
                "      Advisory: GHSA-{i} | https://github.com/advisories/GHSA-{i} | high\n"
            );
        }
        assert_eq!(
            report.render(false),
            format!(
                "[stack-check] 3 actionable findings\n\
                 HIGH  a 1.0.0 | https://www.npmjs.com/package/a\n      \
                 Malicious package: MAL-1 | https://osv.dev/vulnerability/MAL-1\n      \
                 Action: remove this version\n      \
                 Advisory: GHSA-x (CVE-1, CVE-2) | https://github.com/advisories/GHSA-x | high, CVSS 3.1: 8.1 | known exploited (CISA KEV)\n      \
                 May be affected, not confirmed: OSV-z | https://osv.dev/vulnerability/OSV-z | severity unknown\n      \
                 Patched: 2.0.0 | breaking upgrade | may have other advisories\n      \
                 Installed at: node_modules/a, node_modules/b, node_modules/c (+2 more) | development only\n\
                 HIGH  c 1.0.0 -> 1.0.1 | patch release | https://www.npmjs.com/package/c\n\
                 {capped}      \
                 2 more advisories\n      \
                 No patched version published | see the advisory\n\
                 MID   b 1.0.0 | https://www.npmjs.com/package/b\n      \
                 May be affected, not confirmed: GHSA-z | https://github.com/advisories/GHSA-z | high\n      \
                 Patched version unknown | see the advisory\n      \
                 Installed at: node_modules/b\n\
                 1 package version checked on the npm registry | 3 package versions checked for known advisories\n\
                 Advisory data: OSV and GitHub Advisory Database (CC-BY 4.0)\n\
                 Next check: 6h | No dependencies modified\n"
            )
        );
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
        let block = report(findings).render(false);
        assert_eq!(block.matches("\nMID   zz").count(), 25);
        assert_eq!(block.matches("\n      Patched: 2.0.0\n").count(), 25);
        assert_eq!(block.matches("\nLOW   ").count(), 20);
        assert!(block.contains("\n      5 more not shown\n"), "{block}");
    }

    #[test]
    fn control_characters_in_places_are_not_printed() {
        let places = ["node_modules/\x1b[2J", "node_modules/ok", "a b"];
        let found = security(Vec::new(), Fix::None, &places, false);
        let block = report(vec![advised("a", found)]).render(false);
        assert!(
            block.contains("\n      Installed at: node_modules/ok (+2 more)\n"),
            "{block}"
        );
        assert!(!block.contains('\x1b') && !block.contains("a b"), "{block}");
        let found = security(Vec::new(), Fix::None, &["a b"], false);
        let block = report(vec![advised("a", found)]).render(false);
        assert!(block.contains("\n      Installed at: 1 place\n"), "{block}");
    }

    #[test]
    fn drift_is_described_without_names() {
        let gap = Gap::Drift(vec!["secret-name".into()]);
        let text = describe(&gap);
        assert!(text.contains("1 package"), "{text}");
        assert!(!text.contains("secret"), "{text}");
    }
}
