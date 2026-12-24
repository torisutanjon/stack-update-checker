# Test matrix

Mandatory edge cases of spec section 19. Rust names are functions under `crates/cli`; launcher
names are `node --test` titles under `packages/npm`.

| edge case | covered by |
| --- | --- |
| zero dependencies | `bom_and_zero_dependencies` |
| thousands of dependencies | `five_thousand_dependencies_finish_bounded`, `v1_copied_locations_are_bounded` |
| multiple versions | `v3_direct_transitive_and_duplicate_versions` |
| scoped, private and local packages | `private_and_unproven_scoped_names_never_reach_osv`, `private_names_never_reach_github`, `links_and_workspaces_are_elsewhere` |
| workspace roots and nested packages | `member_folder_uses_the_workspace_root`, `nested_project_without_workspaces_stays_put` |
| Yarn PnP | gap: the launcher is not run under PnP (only Yarn 1 is exercised); `yarn_berry` reads the lockfile and `built tarballs install and run the real checker` asserts `preferUnplugged` |
| missing or corrupted lockfiles and cache | `lockfile_problems_keep_direct_dependencies`, `corrupt_or_old_schema_is_a_miss`, `records` |
| missing native binary | `11 an absent or failing checker changes nothing`, `30 a manual command without the checker says so` |
| offline mode | `failed_refresh_keeps_the_old_finding`, `osv_failure_is_a_gap_and_retries`, `failure_cools_down_then_retries` |
| simultaneous sessions | `second_start_is_busy`, `check_says_when_another_one_is_running` |
| rate limiting | `rate_limit_pauses_only_that_host`, `github_limit_holds_for_every_project` |
| incorrect system clock | `ttl_boundary` (a record from the future is not fresh) |
| malicious URLs and content | `clean_table`, `urls`, `custom_entities_are_not_expanded`, `terminal_escapes_in_versions_are_rejected`, `terminal_escapes_in_tags_are_dropped`, `terminal_escapes_in_advisory_and_page_text_are_dropped`, `control_characters_in_places_are_not_printed` |
| no available fix | `no_fix_versus_unknown` |
| unsupported versions | `pnpm_13_is_unsupported` |
| blocked lifecycle hooks | gap: the packages declare no lifecycle script and `init` is explicit, so there is no hook to block |
| complex custom dev commands | `1 wrapPkg stores the command byte-exact`, `6 arguments arrive as with a plain script run`, `9 SIGTERM to the launcher reaches the app and nothing remains` |
| interrupted scan | `status_survives_an_interrupted_scan`, `second_start_is_busy` (a lock dropped without `finish` scans again) |
| provider budget exhaustion | `spent_budget_leaves_the_rest_for_the_next_check` |
| changed inventory during scan | `change_during_scan_is_not_fresh` |
| uninstall without cleanup | `5 uninstall, dev still works` (skipped when the package manager is not on `PATH`) |

## Parser fuzzing

`crates/cli/src/fuzz.rs` mutates seeds for every parser of untrusted input, 2000 inputs each by
default. For a long run:

```sh
STACK_CHECK_FUZZ_ITERS=1000000 cargo test --locked --release --lib fuzz
```

## Windows

2026-12-24: `packages/npm` and `scripts` copied to a Windows temp folder, `node.exe --test`
(Node v24.21.0, no npm, cargo, yarn or bun on `PATH`): 57 tests, 31 pass, 20 fail, 6 skipped.

- `launcher.win.test.mjs` and both `scripts` test files pass.
- `launcher.pm.test.mjs`: its `before` hook fails spawning `npm` (`npm.cmd` on Windows) for
  `npm pack`, and all its tests are skipped.
- `launcher.test.mjs`: 20 tests fail. Its environment holds only POSIX variables
  (`spawn cmd.exe ENOENT`) and its fake checker is a shebang script, not an `.exe`.

These are limits of the test harness, so CI keeps Windows to `launcher.win.test.mjs`. It also
means the launcher's signal, checker and `doctor` behaviour is untested on Windows.
