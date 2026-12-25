# Network contracts

For maintainers implementing network code. All facts checked live on 2026-12-22, unauthenticated.

## A. APIs

| Source | Contract | Limits / paging | Conditional | Policy | Source URL |
|---|---|---|---|---|---|
| npm metadata `registry.npmjs.org/{name}` (scoped `@s%2fn`) | Full `react`: 7.2 MB (1.4 MB gzip). Abbreviated (`Accept: application/vnd.npm.install-v1+json`): 1.2 MB br; omits `time`, `homepage`, `repository`; has `deprecated` | No paging. Terms call 5M requests/month never reasonable | ETag, `max-age=300`, 304 observed | Public APIs allowed; automating the npm website is not | [terms](https://docs.npmjs.com/policies/open-source-terms), [crawlers](https://docs.npmjs.com/policies/crawlers), [metadata](https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md) |
| npm `/{name}/latest` (2 KB; has `homepage`, `repository`), `/-/package/{name}/dist-tags` (238 B) | Small lookups | - | No ETag or Last-Modified | As above | As above |
| npm `/-/npm/v1/security/advisories/bulk` | Works without auth. **NOT USED** | - | - | Terms restrict security data to personal/internal use | [terms](https://docs.npmjs.com/policies/open-source-terms) |
| GitHub releases `/repos/{o}/{r}/releases` | User-Agent required (empty UA: 403). Renamed repos 301 to `/repositories/{id}`. Tags without a release are not listed | 60/h per IP; `per_page` max 100; `Link` header | 304 works, but unauthenticated 304s still cost quota (one run) | API use is not scraping under the AUP; docs advise serial requests | [releases](https://docs.github.com/en/rest/releases/releases), [rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api), [best practices](https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api), [AUP](https://docs.github.com/en/site-policy/acceptable-use-policies/github-acceptable-use-policies) |
| GitHub `/advisories?ecosystem=npm&affects=n@v` | Default excludes malware (use `type=malware`) | `affects` max 1000; same 60/h pool; cursor via `Link` | ETag, Last-Modified | CC-BY 4.0: attribute | [global advisories](https://docs.github.com/en/rest/security-advisories/global-advisories) |
| GitHub `/repos/{o}/{r}/security-advisories` | Per-repo advisories | Same 60/h pool | ETag | As above | As above |
| GitLab `https://gitlab.com/{project}/-/releases.atom` | Use the feed: gitlab.com `robots.txt` disallows `/api/v*`. `/api/v4/projects/{id}/releases` works unauthenticated but is not used | API docs state 60/h and 500/min | - | Feed crawling follows section B | [releases API](https://docs.gitlab.com/api/releases/), [rate limits](https://docs.gitlab.com/user/gitlab_com/rate_limits/) |
| OSV `POST api.osv.dev/v1/querybatch`, `GET /v1/vulns/{id}` | Batch returns only `id` + `modified`, in input order | 1001 queries: 400. Pages above 1000 results per query or 3000 per batch via `next_page_token`. Docs state no rate limit. 32 MiB response cap on HTTP/1.1 | None: cache details by `id` + `modified` | GHSA data CC-BY 4.0; malicious-packages Apache 2.0 | [API](https://google.github.io/osv.dev/api/), [querybatch](https://google.github.io/osv.dev/post-v1-querybatch/), [data](https://google.github.io/osv.dev/data/) |
| CISA KEV JSON feed | 2.0 MB (218 KB gzip), 1861 entries; mirror `cisagov/kev-data` | - | `If-None-Match` gave 200; `If-Modified-Since` gave 304 | CC0; no CISA/DHS logo | [catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |

Observed:

- GitHub `affects`: about 230 names in one URL work, 280 gave 414; requests are kept to 7000 bytes. At most 10 requests and 3 pages each per scan.
- GitHub advisories include withdrawn ones, with `withdrawn_at` set. A missing CVSS score is `0.0` with a null vector.
- GitHub advisories page with a `Link` header whose `next` URL carries `after=`.
- GitHub advisory data is CC-BY 4.0: attribute it. Use stays within the AUP. Advisories and releases share the 60/h quota and one machine-wide pause.
- KEV: `If-Modified-Since` gives 304; the body has `count`, checked against the entries.
- OSV batch: a package without advisories is answered with `{}`.
- OSV `modified` differs in precision between the batch and the detail reply: compare neither with the other.
- OSV `severity[].score` is a CVSS vector, not a number; the label is in `database_specific.severity`.
- npm `dist-tags` without credentials: a public scoped name gives 200, a nonexistent scoped name 401.

## B. robots.txt ([RFC 9309](https://www.rfc-editor.org/rfc/rfc9309))

Applies to HTML and feed crawling, not to documented API hosts. Never run robots logic on API hosts (`registry.npmjs.org/robots.txt` is package metadata).

A crawled page or feed is cut at 512 KiB. At most 1 feed and 2 pages are read per package.

| Case | Rule |
|---|---|
| 4xx | May crawl |
| 5xx or unreachable | Full disallow |
| Redirects beyond our budget of 3 | Disallow. RFC 9309 says follow at least five; 3 is a deliberate deviation |
| Caching | At most 24 h; we keep it for one scan |
| Parsing | At least 500 KiB |
| Matching | Longest match wins; UA token is case-insensitive |
| `Crawl-delay` | Not in the RFC. github.com sets 1 s: honour it |
| github.com | Disallows `/*.atom$` and `/*/raw/`: use REST there |

## C. Privacy classes (lockfile)

First match wins.

| # | Condition | Class |
|---|---|---|
| 1 | Workspace, link, `file:`, git or non-registry tarball | private |
| 2 | Effective registry for the name (`@scope:registry`, else `registry`) is not `https://registry.npmjs.org/` | private |
| 3 | Resolved host is another registry | private |
| 4 | `resolved` missing, `inBundle`, unreadable config, `${VAR}` in registry, or tarball name mismatch | unknown |
| 5 | Unscoped; resolved and configured on npmjs | public |
| 6 | Scoped; same conditions | npm-only until npm shows the name without credentials (scoped-name proof, below) |

- Effective registry: CLI/env `npm_config_*`, then project, user, global `.npmrc`, then npm's builtin `npmrc`. An unreadable layer gives unknown.
- If `scope` is set, npm uses that scope's registry for unscoped names: treat as unknown.
- Config paths come from the variables npm sets for scripts. Outside `npm run` or `npm exec` everything is unknown.
- Keep only `registry` and `@scope:registry` keys. Discard other lines at parse time; never log them.
- Aliases use the real name.
- Scoped-name proof: a packument already fetched, or `GET /-/package/{name}/dist-tags` without credentials. 200 with at least one tag: public. 401/404: private. Anything else (403 too) is no answer: nothing is sent, and it is asked again. At most 50 names are asked per scan; an answer is kept 30 days.
- Only **public** goes to every provider. Private and unknown are skipped and counted; no names are sent.
- A `registry.npmjs.org` lockfile URL alone proves nothing: npm reads it as the configured registry.
- Yarn 1 and Bun name the download host: the exact public tarball is public unless any package manager's config names another registry (then unknown).
- Yarn 2+ and pnpm name no host for registry packages: unknown, so nothing is sent. A pnpm `tarball` on `registry.npmjs.org` counts as named.
- A scoped registry given only on the npm command line (`--@scope:registry=`) is not exported to scripts and cannot be detected.
- Version comparison does not consider `engines`.

## D. Safe destinations

| Rule | Detail |
|---|---|
| Scheme and port | HTTPS, port 443. The guard rejects any explicit port other than 443, on every hop; `https_only` supplies the default |
| Userinfo | Rejected |
| Addresses | Reject the host if **any** resolved address is non-public |
| Enforcement | `crates/cli/src/net.rs`: ureq `~3.6` custom resolver; redirects are followed by our own loop, so every hop is checked |
| Proxy | `proxy(None)` explicitly. If a proxy is configured, v1 skips the network and reports coverage |

API requests may redirect only within the same host. Crawl requests may go to any public host.

- `api.github.com`: one request at a time.
- After its rate limit, `api.github.com` is paused machine-wide (15 min to 6 h).

Non-public ranges, from `crates/cli/src/net.rs`:

| Family | Rule |
|---|---|
| IPv4 blocked | `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, `168.63.129.16/32` |
| IPv6 with embedded IPv4 (`::ffff:0:0/96`, `64:ff9b::/96`) | Judge the low 32 bits by the IPv4 rules |
| Other IPv6 | Allowed only inside `2000::/3` |
| IPv6 blocked inside `2000::/3` | `2001::/23`, `2001:db8::/32`, `2002::/16`, `3fff::/20` |

## E. Probe

```
node scripts/probe-api-contracts.mjs
```

Costs GitHub quota; not run in CI. Live result on 2026-12-22:

| Contract | Result |
|---|---|
| npm abbreviated, npm latest | ok |
| GitHub releases, GitHub advisories | ok |
| OSV querybatch, OSV 1001 queries gives 400 | ok |
| CISA KEV | ok |
| GitLab `releases.atom` | Failed once with a connect timeout in the full run; passed when retried alone. Cause unconfirmed |

## F. Unconfirmed

- GitHub 304 quota cost (one run).
- Exact OSV maximum (1001 fails; 1000 untried).
- KEV update cadence.
- GitLab limit enforcement.
- npm per-IP rate.
