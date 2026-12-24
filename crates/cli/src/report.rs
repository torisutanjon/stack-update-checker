//! What a scan found, and the block of text shown for it.

use crate::npm::Gap;
use crate::privacy::NpmName;
use crate::version::{Assessment, Change, Update};
use semver::Version;

const SHOWN: usize = 20; // findings below HIGH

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
        })
    }

    fn line(&self, color: bool) -> String {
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
            Some((url, _)) => line + &format!(" | {url}"),
            None => line + &format!(" | https://www.npmjs.com/package/{name}"),
        }
    }
}

pub struct Report {
    pub findings: Vec<Finding>,
    pub checked: usize,     // compared with fresh registry data
    pub sources: usize,     // repositories with current releases
    pub gaps: Vec<String>,  // fixed text and counts only, never file content
    pub retry: Option<u64>, // None: complete. Some: seconds until the next try
}

impl Report {
    pub fn render(mut self, color: bool) -> String {
        self.findings.sort_by(|a, b| {
            (a.urgency, a.name.as_str(), &a.installed).cmp(&(
                b.urgency,
                b.name.as_str(),
                &b.installed,
            ))
        });
        self.findings.dedup();
        let total = self.findings.len();
        let header = if total > 0 {
            count(total, "actionable update")
        } else if self.checked == 0 && !self.gaps.is_empty() {
            "Nothing was checked.".to_owned()
        } else {
            "No known actionable findings in checked sources.".to_owned()
        };
        let mut lines = vec![format!("[stack-check] {header}")];
        let high = self.findings.iter().filter(|f| f.urgency == Urgency::High);
        let shown = high.count() + SHOWN;
        lines.extend(self.findings.iter().take(shown).map(|f| f.line(color)));
        if total > shown {
            lines.push(format!("      {} more not shown", total - shown));
        }
        if !self.gaps.is_empty() {
            lines.push(format!("Partial coverage: {}.", self.gaps.join("; ")));
        }
        let sources = match self.sources {
            0 => String::new(),
            n => format!(" | {} checked", count(n, "official source")),
        };
        lines.push(format!(
            "{} checked on the npm registry{sources} | Security advisories are not checked yet",
            count(self.checked, "package version")
        ));
        let next = match self.retry {
            None => "6h".to_owned(),
            Some(seconds) => format!("{}m", seconds.div_ceil(60)),
        };
        lines.push(format!("Next check: {next} | No dependencies modified"));
        lines.join("\n") + "\n"
    }
}

pub fn describe(gap: &Gap) -> String {
    match gap {
        Gap::LockfileMissing => "no npm lockfile".to_owned(),
        Gap::LockfileUnusable(_) => "npm lockfile could not be used".to_owned(),
        Gap::LockfileVersionUnsupported => "lockfile version not supported".to_owned(),
        Gap::OtherLockfile(file) => format!("{file} not read"),
        Gap::Workspaces => "workspaces not supported".to_owned(),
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
            sources: 0,
            gaps: Vec::new(),
            retry: None,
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
            "[stack-check] 3 actionable updates\n\
             MID   a 1.0.0 -> 2.0.0 | major release | in range: 1.4.0 | installed version deprecated | https://www.npmjs.com/package/a\n\
             MID   b 1.0.0 -> 1.1.0 | minor release | https://www.npmjs.com/package/b\n\
             LOW   c 1.0.0 -> 1.0.1 | patch release | https://www.npmjs.com/package/c\n\
             4 package versions checked on the npm registry | Security advisories are not checked yet\n\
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
        assert!(block.starts_with("[stack-check] 4 actionable updates\n"));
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
        assert!(block.starts_with("[stack-check] 50 actionable updates\n"));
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
             1 package version checked on the npm registry | Security advisories are not checked yet\n\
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
             0 package versions checked on the npm registry | Security advisories are not checked yet\n\
             Next check: 15m | No dependencies modified\n"
        );
    }

    #[test]
    fn drift_is_described_without_names() {
        let gap = Gap::Drift(vec!["secret-name".into()]);
        let text = describe(&gap);
        assert!(text.contains("1 package"), "{text}");
        assert!(!text.contains("secret"), "{text}");
    }
}
