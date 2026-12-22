# Stack Update Checker

**Technical Specification & Implementation Handover**  
Version: 1.0 | Status: Proposed | Target: Open-source developer tooling

## 1. Product overview

Stack Update Checker is an independent, lightweight development dependency that automatically checks a project's technology stack for new releases, known security vulnerabilities, deprecations, end-of-life notices, and important maintenance announcements when a developer starts their application locally. It discovers and queries package registries, official websites, repositories, changelogs, release feeds, and security advisory databases. Web crawling is a first-class capability, not merely a registry version lookup.

**One installation. Zero manual configuration wherever supported. Automatic dependency awareness.**

```bash
npm install -D stack-update-checker
# or
yarn add -D stack-update-checker
```

After activation, developers use their existing commands (`npm run dev`, `yarn dev`, `pnpm dev`, etc.). The application starts without waiting for network requests; the checker runs concurrently, prints actionable findings in the existing terminal, and exits. A six-hour cache prevents redundant checks on subsequent launches. No imports, production runtime integration, account, API key, or separate recurring command are required.

The project is completely standalone and has no dependency on any other workflow or orchestration framework.

The package name is a working name; availability and ownership must be verified before publication. This specification defines proposed requirements and engineering targets, not a claim that an implementation has already been built or benchmarked.

## 2. Goals and non-goals

### Goals

- Automatically discover direct, development, optional, peer, and transitive dependencies where resolvable.
- Identify exact installed or lockfile-resolved versions.
- Discover authoritative sources for each eligible dependency and prioritize primary stack components for deeper release/website coverage.
- Retrieve stable releases, security notices, changelogs, maintenance announcements, deprecations, and EOL information.
- Identify affected versions, known CVE/GHSA identifiers, and patched versions when available.
- Classify actionable findings into HIGH, MID, and LOW, independently of update magnitude.
- Cache successful checks for six hours (21,600 seconds), with zero outbound requests on an unchanged valid cache hit.
- Run independently of application startup; fail open on errors.
- Use minimal CPU, RAM, disk, and bandwidth; terminate the scan process promptly.
- Work out of the box on supported configurations; support an explicit setup fallback when package-manager policies prevent automatic activation.
- Support JavaScript/TypeScript initially, while retaining an extensible architecture for other ecosystems.

### Non-goals

No automatic dependency modifications or upgrades, pull requests, dashboard, GUI, hosted backend, database server, account, mandatory API keys, telemetry, headless browser, LLM, persistent scanning daemon, or production application instrumentation. Installation integration is the sole exception to the read-only project policy and must be transparent, reversible, and restricted to approved development scripts. The checker is not a replacement for CI security controls, dependency review, or incident response.

## 3. Developer experience

```text
$ yarn add -D stack-update-checker
✓ Package installed
✓ Development integration configured
✓ Stack Update Checker enabled

$ yarn dev
▲ Next.js
  Local: http://localhost:3000
✓ Ready

[stack-check] 3 actionable updates
HIGH  example-framework  4.2.0 -> 4.2.1 (patched)
      Critical security advisory; latest stable: 5.0.0
      Advisory: <verified source URL>
MID   example-tool       2.0.0 -> 2.1.0
      New feature release
LOW   example-library    1.0.0 -> 1.0.1
      Routine maintenance patch

128 dependency versions scanned | 24 official sources checked
Next check: 6h | No dependencies modified
```

All example versions, findings, timings and counts in this specification are illustrative. A valid cache hit is silent by default. Results must include verifiable source URLs rather than fabricated links or unsupported security claims. An optional status command exposes cached findings without fetching.

## 4. Installation and automatic activation

### 4.1 Fundamental limitation

An installed npm package cannot automatically execute on unrelated `dev` commands without some integration mechanism. Package managers can disable or restrict dependency lifecycle scripts (including modern Yarn, npm, pnpm, and Bun configurations). Therefore, universal install-only activation is not technically guaranteed. Never bypass security settings, modify global shells/package managers, or exploit runtime hooks to achieve it. Validate package-manager behavior in Phase 0.

### 4.2 Installation lifecycle

Where expressly permitted by package-manager policy and project authorization, use a small `postinstall` installer to:

1. Resolve the consuming project/workspace root using reliable package-manager context; refuse ambiguous or unsafe locations.
2. Detect package manager, OS, CPU architecture, libc when applicable, and bundled executable availability.
3. Detect existing local development scripts, defaulting to `dev`. Do not guess whether `start`, `serve`, or other scripts are intended for local development; allow explicit selection.
4. Preserve the original script exactly, configure a minimal concurrent launcher, and write the changes atomically. Clearly disclose any project modification; respect explicit opt-out. Do not silently edit dependency manifests in nested or transitive installs, CI, production, or immutable installs. If consent or safe root detection cannot be established, require explicit setup instead.
5. Verify and report activation status. Installation is idempotent and must not run an internet scan or download arbitrary executable code.

Example transformation (conceptual; exact shell-preserving encoding to be validated in Phase 0):

Before:
```json
{"scripts":{"dev":"next dev","build":"next build","start":"next start"}}
```
After:
```json
{"scripts":{"dev":"stack-check run -- next dev","build":"next build","start":"next start"}}
```

Do not mechanically append raw shell strings to a wrapper: shell operators, quotes, environment assignments, argument forwarding and package-manager execution semantics must survive exactly. Store the original command and use the correct package-manager shell or an equivalent tested mechanism. Avoid recursive invocation and double wrapping.

### 4.3 Fallback and cleanup

If automatic activation is unavailable, the project remains usable; provide a single explicit command using the already installed executable, e.g. `yarn stack-check init`, `npm exec -- stack-check init`, or `pnpm exec stack-check init`. An `npx stack-update-checker init` alias may be offered only if it resolves the intended local binary reliably. Do not ask users to globally enable all install scripts.

Provide `stack-check disable`, `enable`, `doctor`, and `remove`. Removal must restore original scripts without overwriting subsequent user changes. Because uninstall lifecycle hooks are not universally available, normal package removal may leave a wrapper; document this and validate a fail-open uninstall strategy in Phase 0. Run explicit cleanup before uninstall when required. Reinstalls and upgrades must not duplicate integration.

## 5. System architecture

```mermaid
flowchart TD
    A[Existing local development command] --> B[Minimal launcher]
    B --> C[Application starts immediately]
    B --> D[Short-lived native checker]
    D --> E{Cache valid and inventory unchanged?}
    E -->|Yes| F[Silent exit: zero network requests]
    E -->|No| G[Acquire scan lock and resolve dependencies]
    G --> H[Registry metadata]
    G --> I[Source discovery and bounded web crawler]
    G --> J[Security advisory providers]
    H --> K[Normalize, verify and deduplicate findings]
    I --> K
    J --> K
    K --> L[Classify urgency and determine remediation]
    L --> M[Atomically update cache and print report]
    M --> N[Release lock and exit]
```

| Component | Responsibility |
|---|---|
| Installer | Safe automatic activation and repair |
| Process launcher | Start app and scanner independently; preserve original execution |
| Dependency discovery | Manifest and lockfile parsing, exact identity and graph |
| Source discovery | Official source mappings and metadata-based discovery |
| Crawler | Bounded retrieval, parsing and HTTP cache validation |
| Registry client | Published stable versions, tags, metadata, deprecation |
| Security engine | Advisory retrieval, applicability, patched versions |
| Version engine | Ecosystem-correct comparisons and constraints |
| Urgency engine | Deterministic severity and release classification |
| Cache engine | Freshness, fingerprints, concurrency and persistence |
| Reporter | Compact, evidence-backed terminal output |

Components must be independently testable and replaceable. Network access and clock/filesystem dependencies should be injectable for deterministic tests.

## 6. Technology and distribution

### 6.1 Proposed stack

Rust native scanner plus a minimal JavaScript npm installer/launcher. Rust is selected for native execution, memory safety, low startup overhead, and cross-platform distribution. Compare a minimal Node.js prototype against Rust in Phase 0; retain Rust unless measured end-to-end performance or integration complexity justifies a different approach. C/Zig is not preferred merely for theoretical binary size; memory safety and maintenance matter for an internet-facing parser.

Candidate crates (validate current compatibility, maintenance and feature flags before pinning):

| Crate | Role |
|---|---|
| serde, serde_json | Serialization and JSON parsing |
| ureq, rustls | HTTP and TLS; choose a compatible configuration |
| semver | Basic semantic versions; add tested npm-specific range logic |
| quick-xml | RSS/Atom parsing with safe limits |
| scraper | Bounded HTML parsing |
| blake3 | Dependency fingerprints |
| url | URL parsing and validation |
| anstream | Cross-platform terminal colors |

Select dependencies based on measured size and security rather than adding frameworks by default. Use bounded worker threads initially; adopt async runtime only if benchmarks justify it. No embedded browser, external inference, or database engine.

### 6.2 Distribution

Publish a normal devDependency package with precompiled native executables delivered via platform-specific optional npm dependencies. No Rust toolchain, compiler, custom download server, or runtime executable download is required. Ensure optional packages match the main package version and verify platform/architecture; handle missing binaries without breaking application startup. Support platform-specific distribution requirements such as Windows executable shims and Linux libc variants.

Targets: Linux x64/ARM64, Windows x64/ARM64, macOS x64/ARM64; WSL uses the appropriate Linux target. Test actual supported combinations and document any limitations. Respect offline installs and package-manager integrity verification.

## 7. Dependency discovery

Initial ecosystem: JavaScript and TypeScript, including npm, Yarn Classic, Yarn Modern (including Plug'n'Play), pnpm, and Bun. Initial stable release should support common tested versions; unsupported formats produce explicit coverage warnings.

Recognize `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, and legacy `bun.lockb`. Binary lockfile support requires a tested parser or safe supported alternative; never execute dependency-provided code to resolve inventory. Recognize monorepos/workspaces, package aliases, scoped packages, multiple resolved versions, peer contexts, optional dependencies, workspace/local/git dependencies, and platform-specific resolutions. Distinguish installed inventory from lockfile-resolved inventory and mark uncertainty when they differ. Never infer exact versions from a range alone.

| Dependency type | Release checks | Security checks | Website crawling |
|---|---|---|---|
| Direct production | Yes | Yes | Yes, within budget |
| Direct development | Yes | Yes | Yes, within budget |
| Peer/optional | If resolved | If resolved | Selective |
| Transitive | No by default | Yes | When relevant to findings |

Prioritize primary frameworks, runtimes/tooling and core stack packages for release-source crawling, without limiting vulnerability coverage to popular packages. Examples: React, Next.js, Vue, Nuxt, Angular, Svelte, Vite, TypeScript, Express, NestJS, Fastify, Tailwind CSS, Prisma, Drizzle, Supabase JS. Preserve per-workspace and dependency-path attribution where available. Deduplicate public requests by ecosystem/name/version while retaining all local occurrences.

Illustrative normalized model (not a complete Rust API):

```rust
struct Dependency {
    name: String,
    ecosystem: String,
    declared_version: Option<String>,
    resolved_version: String,
    dependency_type: DependencyType,
    homepage: Option<String>,
    repository: Option<String>,
    is_direct: bool,
    is_private: bool,
}
```

Use an explicit public/private/unknown classification in implementation; `is_private: false` alone must not authorize transmission. Include source registry identity and dependency paths in the full model.

## 8. Intelligent internet crawling

### 8.1 Source hierarchy and authority

| Priority | Source | Purpose |
|---|---|---|
| 1 | Official security advisories | Affected versions, fixes, mitigation |
| 2 | Official package registries | Published/installable stable versions |
| 3 | Official repositories | Releases, tags, security notices |
| 4 | Official project websites | Announcements, migration guides, EOL |
| 5 | Official changelogs | Fixes and release details |
| 6 | RSS/Atom feeds | Recently published announcements |
| 7 | Trusted independent databases | Corroboration, vulnerability intelligence |
| 8 | Third-party articles | Discovery leads only, verify before classification |

Authority is contextual: registry publication determines installability; maintainer advisories determine project-specific security details; independent vulnerability sources can corroborate severity and exploitation. Preserve conflicting evidence and report uncertainty. Never silently treat third-party articles as proof of vulnerability. No general search engine scraping or whole-internet indexing; targeted retrieval is sufficient for lightweight default operation. Optional additional sources can be curated or user-configured.

### 8.2 Source discovery

Use public package registry metadata (`homepage`, `repository`, registry links), known project mappings and official page links. Identify relevant releases, security, blog, changelog, and feed URLs. Candidate paths such as `/blog`, `/releases`, `/changelog`, `/security`, `/feed.xml` are not guaranteed endpoints; prefer discovered links over blind probing. Identify monorepo package-specific releases and avoid attributing unrelated repository announcements to packages.

Curated mappings improve reliability and reduce requests. Example:

```json
{
  "package": "next",
  "sources": [
    {"type": "website", "url": "https://nextjs.org/blog"},
    {"type": "github_releases", "repository": "vercel/next.js"},
    {"type": "github_advisories", "repository": "vercel/next.js"}
  ]
}
```

Mappings are versioned, community-maintainable, validated, and bundled with releases. Unknown packages use generic discovery. Metadata and repository ownership may be wrong or compromised; treat them as candidate evidence, not automatic proof of authority.

### 8.3 Source adapters

```rust
trait SourceAdapter {
    fn supports(&self, source: &Source) -> bool;
    fn fetch(&self, source: &Source, cache: &SourceCache)
        -> Result<SourceResult, SourceError>;
}
```

Implement adapters for npm registry, GitHub releases, GitHub public advisories, GitLab releases, RSS, Atom, HTML changelog, official website, OSV, and CISA KEV. Select public endpoints that actually support unauthenticated access; if a provider requires credentials, use an alternative or report reduced coverage. No mandatory tokens. Treat HTTP and provider limits as dynamic and respect response headers.

### 8.4 Fetch and extraction pipeline

1. Resolve exact dependency identity and inventory.
2. Resolve and validate candidate authoritative source URLs.
3. Check source cache and HTTP validators; deduplicate across packages and projects.
4. Prefer structured API responses and feeds; use static HTML where necessary.
5. Extract version, publication date, advisory IDs, affected/fixed ranges, release type, EOL/deprecation status, and source references using deterministic parsers.
6. Verify package/version applicability; distinguish publication from announcement and prerelease from stable release.
7. Normalize and deduplicate results; retain evidence, fetch timestamp and confidence/coverage status.
8. Record unavailable, unsupported, skipped, or rate-limited sources instead of fabricating findings.

Do not execute JavaScript or render pages. If a site requires client-side rendering, fall back to other sources. Extract only relevant bounded text and metadata; do not archive whole websites. Respect robots.txt for crawling, site policies, rate limits and Retry-After. Use a descriptive user agent, ETag and Last-Modified; on HTTP 304 reuse validated cached content. Never make an external request on an unchanged valid project cache hit.

### 8.5 Resource budgets

| Setting | Default |
|---|---:|
| Crawl depth | 1 |
| HTML pages per eligible dependency | 3 |
| Global concurrent requests | 8 |
| Concurrent requests per host | 2 |
| Request deadline | 5 seconds |
| Decompressed HTML response limit | 512 KiB |
| Total requests per scan | 150 |
| Total scan duration | 60 seconds |
| Redirects per request | 3 |
| Retries per request | 1, within all budgets |
| Source discovery mapping TTL | 7 days |

All network operations, redirects, retries, discovery and robots requests count against limits. Structured endpoints may have separate bounded response caps. Enforce total timeouts, cancellation, bounded queues and decompression limits. Prioritize batched security queries, then primary stack release metadata, then website enrichment; fairly rotate unfinished work across future eligible launches. Do not let website crawling exhaust the security budget. Respect GitHub unauthenticated rate limits (commonly 60 REST requests/hour, verify current policy) and avoid redundant repo calls. If budgets prevent full coverage, save partial progress and resume after cooldown without falsely marking the scan complete.

## 9. Security intelligence

Use OSV batch queries for exact public package versions, GitHub public security advisories and official project security notices for corroboration, CISA Known Exploited Vulnerabilities (KEV) for exploitation signals mapped to applicable CVEs, and registry metadata for installable fixes and deprecation. Batch and deduplicate queries; retrieve detailed records only where needed. Paginate/chunk according to provider constraints. Never assume a CVE applies merely because a product name matches.

For each finding:

1. Resolve ecosystem, package identity and exact version.
2. Retrieve relevant advisories and evaluate affected version ranges using ecosystem semantics (including introduced/fixed/last-affected intervals, aliases and withdrawn advisories).
3. Establish applicability or explicitly record uncertainty. Distinguish known vulnerable from potentially affected/unknown.
4. Identify patched versions published and available for that package; prefer an applicable fix within the current major where appropriate, and flag breaking changes. Check candidate fixes against other known advisories where coverage permits. If no fix exists, report that and link official mitigation.
5. Deduplicate equivalent CVE/GHSA/OSV records while preserving source references and all affected local dependency paths. Do not conflate unrelated advisory records.
6. Record CVSS score/vector/version and source when available, severity, exploitation evidence, release magnitude, timestamps and remediation.

Do not assume older versions are vulnerable, latest versions are safe, major updates are urgent, every advisory has a fix, or every announcement applies. Distinguish development and production dependency context without downgrading an applicable high-severity finding solely because it is a devDependency. Confirmed malicious-package advisories require precise identity and affected versions. Do not execute package code, run exploit checks, or automatically install anything.

The checker cannot guarantee protection against undisclosed vulnerabilities, novel package compromises, zero-days, or advisories missing from its sources. Coverage is always best-effort and must be visible.

## 10. Urgency and normalized findings

Security urgency and update magnitude are separate fields. Use deterministic rules, not AI inference. Highest applicable urgency wins when combining related findings.

| Finding | Urgency |
|---|---|
| Confirmed active exploitation of applicable vulnerability | HIGH |
| Critical/high severity known applicable vulnerability | HIGH |
| Confirmed malicious package/version or verified urgent maintainer security notice | HIGH |
| Moderate severity vulnerability | MID |
| Applicable advisory without classified severity | MID (severity unknown) |
| Major stable release, notable minor release | MID |
| Deprecation or EOL notice | MID |
| Low severity vulnerability | LOW |
| Routine non-security patch or minor improvement | LOW |

Use published CVSS severity when trustworthy (e.g., CVSS v3.x/v4.0 high 7.0–8.9, critical 9.0–10.0, medium 4.0–6.9, low 0.1–3.9); do not fabricate CVSS scores from prose or apply v3/v4 thresholds blindly to older scoring systems. Unverified reports and unknown applicability must be clearly distinguished from confirmed security findings. HIGH: review/remediate promptly. MID: review and schedule maintenance. LOW: routine maintenance. A major release is not inherently a security emergency; a small patch can be critical.

```rust
enum FindingType {
    SecurityVulnerability,
    KnownExploitedVulnerability,
    ConfirmedMaliciousPackage,
    MajorUpdate,
    MinorUpdate,
    PatchUpdate,
    DeprecatedPackage,
    EndOfLife,
    BreakingChange,
    MaintenanceNotice,
}

struct Finding {
    id: String,
    package_name: String,
    installed_version: String,
    latest_version: Option<String>,
    patched_version: Option<String>,
    urgency: Urgency,
    finding_type: FindingType,
    title: String,
    summary: String,
    advisory_ids: Vec<String>,
    sources: Vec<SourceReference>,
    published_at: Option<u64>,
    discovered_at: u64,
    requires_breaking_upgrade: Option<bool>,
}
```

Extend these illustrative models with ecosystem, dependency paths, applicability, CVSS metadata, evidence confidence, independent source coverage, fixed version ranges and update magnitude. Only recommend verified stable versions, excluding prereleases unless enabled. Support npm version rules and tags, aliases, pre-release and build metadata; do not lexically compare version strings. Report latest stable separately from latest compatible and minimum patched release where ascertainable.

## 11. Six-hour cache

### 11.1 Semantics

TTL = 21,600 seconds from the last successful check, NOT the last application launch. A launch at 08:00 checks; launches at 10:00 and 12:00 skip; a launch at or after 14:00 checks again (assuming the 08:00 scan completed at 08:00). No recurring timer runs inside a long-lived application. Freshness is evaluated on a subsequent launch.

| Event | Behavior |
|---|---|
| First launch | Scan |
| Unchanged inventory; cache age < 6h | Silent exit; zero external requests |
| Cache age >= 6h | Refresh eligible sources |
| Manifest, lockfile or relevant configuration changed | Re-evaluate affected inventory; reuse still-fresh source records |
| Missing/corrupt cache or incompatible schema | Safely rebuild |
| Network unavailable | Preserve previous evidence; report stale/partial coverage when relevant |
| Concurrent scan in progress | Skip duplicate work; do not block app |
| Explicit forced refresh | Bypass freshness, not safety/rate limits |

Fingerprint dependency-relevant manifests, lockfiles, workspace inputs and scanner settings. Use cheap metadata checks and safe fingerprinting; do not recursively scan `node_modules` on the fast path. Do not let metadata-only shortcuts hide inventory changes. Handle file modifications during a scan by verifying the snapshot before marking it fresh. If the system clock moves backward or timestamp is implausible, invalidate safely, respecting retry backoff.

### 11.2 Cache layers

| Layer | Default |
|---|---|
| Project scan results | 6 hours |
| Package release metadata | 6 hours |
| Security advisory query results | 6 hours |
| Source discovery mappings | 7 days |
| HTTP response validators | Retain until invalidated |
| Failed attempt cooldown | 15 minutes (or longer Retry-After) |

Track successful/attempt timestamps independently by source and coverage class (release, security, website). Never mark an incomplete scan as completely successful. Preserve last known findings on provider failures and clearly identify staleness. Use backoff and resumable partial work to prevent repeated launch storms. Changed dependencies can invalidate project freshness early, but unchanged source records should still be reused. Cache only public metadata across projects; isolate private/custom provider scope.

### 11.3 Storage

Use OS-standard user cache locations: `$XDG_CACHE_HOME` or `~/.cache/stack-update-checker/` on Linux/WSL; `~/Library/Caches/stack-update-checker/` on macOS; `%LOCALAPPDATA%\stack-update-checker\` on Windows.

```text
stack-update-checker/
  projects/<project-hash>.json
  packages/<package-hash>.json
  sources/<source-hash>.json
  advisories/<advisory-id>.json
  locks/
```

```json
{
  "schema_version": 1,
  "dependency_fingerprint": "blake3-hash",
  "last_attempt_at": 1796745600,
  "last_successful_check": 1796745600,
  "expires_at": 1796767200,
  "status": "complete",
  "findings": []
}
```

Use atomic writes, restrictive permissions, safe filename encoding, bounded storage and eviction, OS-backed locks or robust equivalent, schema versioning, and automatic cleanup. Prevent cache poisoning across projects/providers, stale lock deadlocks, corruption from concurrent writes and symlink/path traversal. Use project locks plus shared per-source coordination where useful. A failed write must not break development.

## 12. Execution lifecycle and process requirements

```text
START existing development command
  ├── Start original app command immediately
  └── Start checker independently
       ├── Validate local environment and cache
       ├── Valid cache? -> EXIT silently
       ├── Acquire nonblocking scan lock
       ├── Resolve inventory and sources
       ├── Query registry and security providers; crawl official sources
       ├── Normalize, verify, deduplicate and classify
       ├── Atomically persist findings and coverage
       ├── Print compact report
       └── Release lock and EXIT
```

- Launch application without waiting for any scan, DNS, HTTP, lock contention or cache refresh. If native checker cannot start, app still starts.
- Preserve original shell semantics, arguments, working directory, environment, stdin/TTY and application stdout/stderr. Preserve exit code and signal handling (Ctrl+C, SIGTERM and Windows process semantics).
- Checker must not receive application stdin, interfere with prompts or watch/HMR processes, or modify application behavior.
- On application exit or cancellation, terminate the checker and its workers safely; no orphaned processes. Retain completed source cache records if possible. A partial scan is not fresh.
- Use one checker per eligible development invocation, never per reload; no polling or daemon.
- Only a minimal launcher may remain for child supervision; scanner exits promptly after work. Test whether a launcher can avoid residual supervision safely on each platform.
- Disable automatic integration/scanning in CI and production by default. Explicit manual CLI operation may be permitted under documented policy.

## 13. Terminal reporting

Output one compact, prefixed block, sorted HIGH → MID → LOW, then deterministic package order. Group duplicate findings by package and retain affected version distinctions. Provide installed version, latest stable version, patched version (if applicable), reason, advisory IDs, action, breaking-upgrade indicator when known and verified URLs. Report counts of dependency versions scanned, sources checked, coverage, and next eligible check. Use color only when supported; honor NO_COLOR and non-TTY output. Sanitize external strings and do not emit executable shell content. No automatic edits to dependency versions.

```text
[stack-check] Scan complete
HIGH  example-framework 4.2.0
      Patched: 4.2.1 | Latest: 5.0.0
      Reason: critical security advisory
      Action: review and upgrade to a patched version
      Source: <verified advisory URL>
MID   example-tool 2.0.0 -> 2.1.0 | new feature release
LOW   example-library 1.0.0 -> 1.0.1 | maintenance patch
128 dependency versions scanned | 24 official sources checked
Next check: 6h
```

Valid cache: silent by default. Complete scan with no findings: `[stack-check] No known actionable findings in checked sources. Next check in 6h.` Partial scan: `[stack-check] Partial coverage: registry complete; security complete; 3 website sources unavailable. Previous findings retained where applicable.` Never label an incomplete or unverified result as safe. Limit terminal output for very large inventories while always showing HIGH findings or a clear count and access path to all details. `status` exposes cached details. No findings should not imply absence of vulnerabilities.

## 14. Optional configuration

Zero configuration is the default. Advanced settings reside in the project's existing `package.json` (no separate required config file).

```json
{
  "stackUpdateChecker": {
    "enabled": true,
    "cacheHours": 6,
    "minimumUrgency": "low",
    "scan": {
      "directDependencies": true,
      "devDependencies": true,
      "transitiveSecurity": true,
      "prereleases": false,
      "websiteCrawling": true
    },
    "network": {
      "maxConcurrency": 8,
      "maxRequests": 150,
      "timeoutSeconds": 5,
      "maxScanSeconds": 60
    },
    "output": {
      "colors": true,
      "silentOnCacheHit": true,
      "showSources": true
    },
    "ignore": []
  }
}
```

Validate configuration with safe defaults and documented hard ceilings. Invalid config must not block app startup. Optional settings may select scripts, disable individual sources, add trusted mappings or configure approved private providers. Ignoring a package for routine releases must not hide HIGH security findings; advisory suppression must be explicit and preferably include a reason and expiration. No user secrets in package.json. No mandatory authentication.

## 15. Optional CLI

Executable name: `stack-check` (package name: `stack-update-checker`, provisional). Normal development requires no CLI commands beyond existing dev commands after activation.

| Command | Purpose |
|---|---|
| `stack-check init` | Activate/repair with explicit authorization |
| `stack-check run -- <command>` | Internal or explicit concurrent wrapper |
| `stack-check check` | Manual check honoring cache |
| `stack-check check --force` | Force refresh within safety budgets |
| `stack-check status` | Show cached findings and last-check coverage |
| `stack-check security` | Security-only scan |
| `stack-check sources` | Show resolved sources and coverage |
| `stack-check cache clear` | Invalidate cache safely |
| `stack-check doctor` | Diagnose install, config and executable availability |
| `stack-check disable` / `enable` | Toggle automatic checks |
| `stack-check remove` | Reversibly restore original scripts before uninstall |

Default automatic checks are fail-open and must never change application exit status. Manual CLI commands may return documented nonzero operational error codes; do not fail simply because updates exist unless a future explicit CI mode is designed.

## 16. Security and privacy requirements

The checker itself is supply-chain-sensitive software. Treat all external data as untrusted.

### 16.1 Data minimization

Only public package identities and resolved versions required for lookups may be sent to approved public providers. Never transmit source code, environment variables, credentials, private repo URLs, private package identities, local paths, workspace names or identifying telemetry. Document what requests reveal (including normal IP/user-agent exposure). Establish public package status from trusted registry provenance and policy before sending names; unknown/private/local/git dependencies are skipped unless explicitly authorized with a configured provider. Never probe public registries with potentially private names merely to determine whether they are public. Do not forward registry auth headers, proxy credentials or URL credentials to crawled sites. Strip sensitive query parameters; do not read application secrets or execute project config files. No telemetry by default.

### 16.2 Crawler hardening

- Restrict to validated HTTP(S) public destinations, prefer HTTPS, and enforce TLS verification. Reject userinfo, unsafe schemes, loopback, private, link-local, reserved and cloud metadata destinations, including IPv6 and IPv4-mapped variants.
- Validate DNS resolution and actual connection targets; revalidate each redirect. Prevent DNS rebinding and proxy bypass. Fail closed for unsupported networking configurations that cannot enforce the policy.
- Never execute HTML, JavaScript, shell commands, downloaded binaries, external entities or untrusted parser extensions. Protect against XXE, decompression bombs, oversized payloads, deeply nested data, pathological parsing and timeouts.
- Sanitize terminal control sequences (including OSC/ANSI injection), filenames and URLs before display or storage. Never open links automatically.
- Bound memory, concurrency, redirects, retries and disk usage. Respect source access policies; no auth bypass or anti-bot circumvention.

### 16.3 Distribution hardening

Use pinned build dependencies and lockfiles, audited releases, artifact checksums, signed artifacts where practical, SBOM, npm provenance where supported, protected CI publishing, least-privilege credentials, dependency auditing, and reproducible builds where practical. Do not download and execute arbitrary scripts during install. Document security reporting in SECURITY.md and test installer changes carefully. Do not modify global settings, install background services or require elevated permissions.

## 17. Performance requirements and benchmarking

| Metric | Target / requirement |
|---|---|
| Native cached execution | p95 <= 10 ms on documented reference system |
| Added app startup overhead, launcher included | p95 <= 50 ms on reference system |
| Cached native process peak RSS | <= 10 MB target |
| Active native scan peak RSS | <= 30 MB target |
| Optimized native executable | <= 5 MB per target (uncompressed target) |
| Network requests on valid unchanged cache | Exactly 0, mandatory |
| Default scan time budget | <= 60 sec, mandatory |
| App startup waiting for network | None, mandatory |
| Persistent scanner daemons | 0, mandatory |

These are proposed targets, not measured guarantees. Measure cold and warm startup independently, launcher and scanner memory separately and together, CPU time, peak RSS, binary size, disk IO, network bytes and request counts. Compare baseline application startup against integrated startup. Test Linux, Windows, macOS and WSL, small/large projects and workspaces, slow/offline connections. Report p50/p95 and machine/OS context. Any target miss requires a documented decision before stable release; prioritize correctness, safety and application non-blocking behavior over arbitrary binary size.

Candidate Rust release profile:

```toml
[profile.release]
opt-level = "z"
lto = true
codegen-units = 1
strip = true
panic = "abort"
```

Choose final optimization settings via measurement (size versus runtime). Ensure aborts cannot affect the application and that locks/cache writes recover safely. No persistent resource use after scanner completion except the minimum launcher if required.

## 18. Proposed repository layout

```text
stack-update-checker/
├── Cargo.toml
├── Cargo.lock
├── crates/
│   ├── cli/src/{main,commands,process}.rs
│   ├── core/src/{scanner,dependency,finding,urgency,config,version}.rs
│   ├── ecosystems/src/
│   │   ├── npm/
│   │   ├── yarn/
│   │   ├── pnpm/
│   │   └── bun/
│   ├── crawler/src/{discovery,scheduler,client,robots,html,feed,validation}.rs
│   ├── providers/src/{npm,github,gitlab,osv,cisa}.rs
│   ├── cache/src/{storage,fingerprint,locking,expiration}.rs
│   └── reporter/src/{terminal,formatting}.rs
├── packages/
│   ├── npm/{package.json,postinstall.js,launcher.js,installer.js}
│   └── platforms/
├── sources/{npm.json,schema.json}
├── tests/{integration,fixtures,security,installation}/
├── benchmarks/
├── docs/
├── .github/workflows/
├── SECURITY.md
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```

Start with a small workspace or modules; split crates only when useful. Avoid over-engineering abstractions for unimplemented ecosystems. License selection is a maintainer decision before publication.

## 19. Testing strategy

Use test-driven development for version semantics, cache, integration, security, and parsers. Mock clocks, HTTP responses and process boundaries where appropriate; live network tests are opt-in, not required for deterministic CI. Maintain representative fixtures and record expected coverage.

| Category | Required coverage |
|---|---|
| Unit | npm ranges, prereleases, advisory matching, urgency, expiration |
| Parser | Each supported lockfile format, aliases, duplicate versions, workspaces |
| Crawler | HTML/feed parsing, malformed content, source authority and conflicting evidence |
| Network | Timeouts, redirects, offline, rate limits, conditional requests, partial response |
| Security | SSRF/rebinding, malicious URLs, secret redaction, private packages, parser/terminal injection |
| Cache | Concurrent readers/writers, schema upgrades, corruption, clock shifts, invalidation, no-network cache hits |
| Installation | Fresh install, disabled scripts, immutable install, reinstall, upgrade, cleanup, transitive/CI installs |
| Process | Signals, TTY, quoting, environment, argument forwarding, exact exit codes, early application exit |
| Integration | Complete scan, partial scan, fail-open launch, deterministic output, cross-project cache reuse |
| Compatibility | Supported package managers, Windows/Linux/macOS/WSL, architecture variants |
| Performance | Cached and uncached startup, resource budgets, peak memory, artifact sizes |

Mandatory edge cases: zero dependencies; thousands of dependencies; multiple versions; scoped/private/local packages; workspace roots and nested packages; Yarn PnP; missing or corrupted lockfiles/cache; missing native binary; offline mode; simultaneous sessions; rate limiting; incorrect system clock; malicious URLs and content; no available fix; unsupported versions; blocked lifecycle hooks; complex custom dev commands; interrupted scan; provider budget exhaustion; changed inventory during scan; uninstall without cleanup. Never silently claim complete coverage when unsupported.

## 20. Implementation roadmap and phase gates

### Phase 0 — feasibility and integration proof of concept

- Validate actual installation-hook behavior for npm, Yarn Classic/Modern, pnpm and Bun; identify where automatic root modification is explicitly permitted and reliable. Document unsupported configurations and fallback.
- Prove original dev script semantics, reversibility, upgrade/uninstall behavior, native package distribution and fail-open launcher.
- Prove application and checker concurrent execution, signal handling and no startup dependency on network.
- Compare minimal Node and Rust cached execution plus end-to-end overhead. Set reference benchmark environments.
- Verify public API contracts, website crawl policies, privacy classification and safe HTTP destination enforcement before production network code.

**Gate:** Install-only activation works on at least one supported, authorized configuration without manual script edits; unsupported cases are clearly reported with a one-command fallback. Application launches correctly even when checker fails. Do not promise universal install-only activation. If automatic script modification proves unsafe or incompatible, stop and present the constraint to the maintainer rather than bypassing policy.

### Phase 1 — core checker

Rust CLI, npm package discovery and first lockfile parser, registry metadata, version comparison, cache, compact reporting, mock HTTP and clock fixtures. Implement zero-network fast path and lock behavior.

**Gate:** correct installed-to-stable comparisons and six-hour cache with deterministic tests; no network on valid unchanged cache.

### Phase 2 — internet crawling

Source registry, curated mappings, generic discovery, GitHub/GitLab adapters, RSS/Atom/static HTML extraction, robots/policy handling, conditional requests, bounded budgets and secure network client.

**Gate:** official release/changelog information discovered and extracted automatically for known and unknown fixture packages; malicious destinations and oversized responses safely rejected; partial coverage correctly reported.

### Phase 3 — security intelligence

OSV batch queries, advisory details, affected ranges, deduplication, CVSS, KEV mapping, patched versions, high/mid/low classification, transitive coverage, source-backed reporting and private dependency safeguards.

**Gate:** known affected and unaffected fixtures correctly distinguished; no unsupported claims; security queries receive scheduling priority; all privacy/security regression tests pass.

### Phase 4 — optimization and hardening

Expand tested lockfiles/package managers, workspaces, platforms and process semantics. Measure resource budgets; fuzz parsers and harden release and cache handling. Test failures, installer cleanup and compatibility.

**Gate:** mandatory performance and security constraints pass; all proposed target deviations and coverage limits documented and reviewed.

### Phase 5 — public stable release

Publish main and platform packages; complete README, examples, security/privacy docs, support matrix, configuration reference, benchmarks, provenance, contribution and release workflows. Confirm package name and license.

**Gate:** acceptance checklist satisfied. Both targeted internet crawling and security detection are mandatory for v1.0; registry-only prototype is not the final product.

### Phase 6 — optional future ecosystems

Python/PyPI, Rust/Cargo, Go, PHP/Composer, Java/Maven, .NET/NuGet, Docker base images and runtime versions. Add adapters only when exact version semantics, sources and security coverage are reliable. No persistent services or unrelated feature expansion.

## 21. Definition of done / acceptance checklist

- [ ] Publishable and installable as a regular npm development dependency with precompiled platform executable.
- [ ] Automatic activation works wherever installation policies and project authorization permit; unsupported cases have clear one-command fallback.
- [ ] Existing development command semantics and app exit status preserved; integration idempotent and reversible.
- [ ] Application and checker execute concurrently; no dependency on network for app startup.
- [ ] Scanner exits after work; no daemon, orphaned process or hot-reload rescan.
- [ ] Detect direct, dev and resolved transitive dependencies; document lockfile/platform coverage.
- [ ] Discover official websites, repositories, release feeds and changelogs automatically; generic and curated discovery both tested.
- [ ] Crawl and retrieve relevant announcements with enforced limits and source policies.
- [ ] Detect new stable versions and known applicable security vulnerabilities; no fabricated findings.
- [ ] Classify HIGH/MID/LOW independently of release magnitude; show patched versions and evidence links where available.
- [ ] Enforce six-hour freshness and zero requests on unchanged valid cache; invalidate affected inventory on change.
- [ ] Prevent duplicate concurrent scans; preserve stale/partial results without claiming completeness.
- [ ] Fail open on offline, rate-limited, corrupt-cache, unsupported and missing-binary scenarios.
- [ ] Protect private dependencies, local data, credentials and filesystem; enforce SSRF and parser hardening.
- [ ] No dependency upgrades, production instrumentation, mandatory backend, API key, dashboard or telemetry.
- [ ] Terminal-only compact output; silent valid cache hits; honest coverage reporting.
- [ ] Tested cross-platform compatibility and package-manager support matrix.
- [ ] Reversible project integration and documented uninstall behavior.
- [ ] Mandatory performance constraints pass; benchmark results and target deviations documented.
- [ ] Release integrity, provenance/SBOM where supported, security policy and contributor documentation ready.

## 22. Implementation handover instructions

Treat this document as the product baseline. Start with Phase 0, not the full crawler. Record technical decisions, tested package-manager behavior, measurable baselines, evidence and open blockers. Implement in small independently testable changes; use formatting, linting, unit/integration tests, security checks and benchmarks as verification gates. Never substitute a registry-only tool for the specified targeted website crawling feature. Do not add unrelated orchestration integrations. If a requirement conflicts with package-manager security policy, choose a transparent, safe fallback and document it instead of claiming that automatic activation succeeded. Do not publish any package or make irreversible release decisions without maintainer authorization.

### Reference documentation to verify during implementation

- npm registry: https://registry.npmjs.org/ and https://docs.npmjs.com/
- Yarn configuration: https://yarnpkg.com/configuration/yarnrc
- pnpm documentation: https://pnpm.io/
- Bun package manager documentation: https://bun.sh/docs/pm
- OSV documentation: https://google.github.io/osv.dev/
- GitHub REST API documentation: https://docs.github.com/en/rest
- GitLab API documentation: https://docs.gitlab.com/api/
- CISA KEV catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Robots Exclusion Protocol (RFC 9309): https://www.rfc-editor.org/rfc/rfc9309

These are starting references, not an assertion that all endpoint contracts, package names, limits or lifecycle defaults have been live-verified for this handover. Validate current documentation and real behavior during Phase 0.

---

**Install once. Develop normally. Stay updated.**
