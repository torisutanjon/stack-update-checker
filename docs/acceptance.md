# Acceptance checklist

Spec section 21, line by line. Rust names are test functions under `crates/cli`; quoted numbers
are `node --test` titles in `packages/npm/launcher.test.mjs`. Local evidence is Linux (WSL2) only.

| # | requirement | evidence or open |
| --- | --- | --- |
| 1 | Publishable and installable npm dev dependency with precompiled executable | open: nothing is published (name and license undecided, `private: true`). Installable from local tarballs: `built tarballs install and run the real checker` (`launcher.pm.test.mjs`), `packs every platform with notices and an executable binary` (`build-packages.test.mjs`) |
| 2 | Automatic activation where policy permits; one-command fallback otherwise | open: there is no `postinstall`; activation is `stack-check init` ([install-hook-matrix.md](install-hook-matrix.md)). The fallback is proven for npm, Yarn 1 and Bun, not pnpm or Yarn 2+ |
| 3 | Dev command semantics and exit status preserved; idempotent and reversible | `1 wrapPkg stores the command byte-exact`, `2 second init leaves bytes unchanged`, `3 init then remove is byte-identical`, `6 arguments arrive as with a plain script run`, `7 environment matches`, `8 exit code and signal match` |
| 4 | App and checker run concurrently; startup never depends on the network | `11 an absent or failing checker changes nothing`, `12 a slow checker is killed when the app exits`, `14 piped stdin reaches the app` |
| 5 | Scanner exits after work; no daemon, orphan or hot-reload rescan | `bare_run_exits_while_stdin_stays_open`, `12`, `13 checker sees EOF when the launcher is SIGKILLed`, `9 SIGTERM to the launcher reaches the app and nothing remains`. No rescan on hot reload by design (the checker starts once per launcher start); no test drives a hot reload |
| 6 | Direct, dev and transitive dependencies detected; coverage documented | `v3_direct_transitive_and_duplicate_versions`, `yarn_classic`, `yarn_berry`, `pnpm_9`, `bun_text_lockfile`, `npm_member_dependencies_are_direct`; [README, Support](../README.md#support) |
| 7 | Official sources discovered automatically; generic and curated tested | `manifest_reads_repository_and_homepage`, `site_finds_feed_and_changelog_and_ignores_off_site`, `curated_urls_are_canonical`, `release_link_for_curated_and_unknown_packages` |
| 8 | Announcements retrieved with limits and source policies | `announcement_table`, `changelog_heading_needs_the_exact_version`, `robots_checked_on_every_hop`, `budget_counts_redirects_retries_and_robots`, `long_page_is_cut` |
| 9 | New stable versions and applicable vulnerabilities; nothing fabricated | `latest_and_compatible_differ`, `prerelease_latest_tag_falls_back_to_stable`, `affects_table`, `server_match_local_no_is_unsure`, `withdrawn_is_dropped` |
| 10 | HIGH/MID/LOW independent of release size; patched versions and links shown | `urgency_table`, `security_lines`, `fix_without_a_clean_candidate`, `no_fix_versus_unknown` |
| 11 | Six-hour freshness, zero requests on unchanged cache, invalidation on change | `silent_until_the_ttl_passes`, `ttl_boundary`, `fingerprint_tracks_inputs`, `lockfile_change_fetches_only_the_new_dependency`, `changing_yarn_lock_rescans`; 0 network syscalls in [benchmark.md](benchmark.md) |
| 12 | No duplicate concurrent scans; stale and partial results preserved and labelled | `second_start_is_busy`, `check_says_when_another_one_is_running`, `failed_refresh_keeps_the_old_finding`, `partial_scan_resumes`, `partial_hits_are_kept` |
| 13 | Fail open: offline, rate limit, corrupt cache, unsupported, missing binary | `osv_failure_is_a_gap_and_retries`, `rate_limit_pauses_only_that_host`, `corrupt_or_old_schema_is_a_miss`, `pnpm_13_is_unsupported`, `11` |
| 14 | Private dependencies, data, credentials and filesystem protected; SSRF and parser hardening | `private_and_unproven_scoped_names_never_reach_osv`, `private_names_never_reach_github`, `url_with_credentials_is_not_kept`, `blocked_host_is_never_dialled`, `redirect_to_private_rejected`, `terminal_escapes_in_advisory_and_page_text_are_dropped`, `directories_are_private`, parser fuzzing in `src/fuzz.rs` |
| 15 | No upgrades, instrumentation, backend, API key, dashboard or telemetry | by design: the only network code is `src/net.rs` with the providers in [README, Privacy](../README.md#privacy); the only project writes are `package.json` scripts and `.stack-check/` (`3`) |
| 16 | Compact terminal output; silent cache hits; honest coverage | `second_run_is_silent`, `every_high_and_twenty_others`, `nothing_checked_partial_and_incomplete`, `unsendable_and_unpublished_names_are_counted_not_named` |
| 17 | Tested cross-platform and package-manager matrix | open: CI has never run, so only Linux x64 is proven for the checker (partial local launcher run on Windows, [test-matrix.md](test-matrix.md)). pnpm, Yarn 2+ and PnP launchers are untested |
| 18 | Reversible integration; uninstall documented | `3`, `4 user edits survive unwrap`, `5 uninstall, dev still works` (`launcher.pm.test.mjs`); [README, Uninstall](../README.md#uninstall) |
| 19 | Performance constraints pass; results and deviations documented | [benchmark.md](benchmark.md): all targets pass on Linux (WSL2); other platforms not measured |
| 20 | Release integrity, provenance/SBOM, security policy, contributor docs | `.github/workflows/release.yml`, [releasing.md](releasing.md), [SECURITY.md](../SECURITY.md), [CONTRIBUTING.md](../CONTRIBUTING.md). open: the workflow has never run and private vulnerability reporting is disabled |

## Waiting on the maintainer

- MAINTAINER: decide on automatic activation (line 2).
- MAINTAINER: run CI to get cross-platform proof (line 17).
- MAINTAINER: publishing is not authorized or done (line 1).
- MAINTAINER: choose a license (line 1).
- MAINTAINER: choose the final package and command name (line 1).
