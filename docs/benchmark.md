# Scanner benchmark

`benchmarks/scanner.mjs` measures the real scanner against the targets of spec section 17.
Linux only: needs Node, a Rust toolchain, `strace` and GNU `/usr/bin/time`.

```sh
cargo build --release --locked
node benchmarks/scanner.mjs          # about 1 minute, no network
node benchmarks/scanner.mjs --live   # real registry and advisory providers
```

The offline projects resolve from `https://npm.example.test/`, so every package is private and
nothing is sent. Each has a hidden lockfile and its own `XDG_CACHE_HOME`. The end-to-end rows use
the installed package layout (main and platform package under `node_modules`).

## Results (2026-12-24)

### Cached run (300 runs, 20 warmup)

| packages | lockfile bytes | p50 ms | p95 ms | peak RSS KB | network syscalls |
| --- | --- | --- | --- | --- | --- |
| 100 | 30465 | 1.49 | 1.87 | 4216 | 0 |
| 3000 | 928765 | 4.48 | 5.26 | 5560 | 0 |

### First scan, private packages (20 runs, empty cache)

Times come from `/usr/bin/time`, which has a 0.01 s step.

| packages | p50 s | p95 s | peak RSS KB | network syscalls |
| --- | --- | --- | --- | --- |
| 100 | < 0.01 | < 0.01 | 4772 | 0 |
| 3000 | 0.02 | 0.02 | 9808 | 0 |

### End to end through the installed launcher (300 runs, 20 warmup)

| packages | run | p50 ms | p95 ms | added p50 ms | added p95 ms |
| --- | --- | --- | --- | --- | --- |
| 100 | baseline `sh -c "node app.js"` | 23.09 | 37.99 | - | - |
| 100 | wrapped | 50.19 | 58.75 | 27.10 | 20.76 |
| 3000 | baseline `sh -c "node app.js"` | 22.86 | 27.71 | - | - |
| 3000 | wrapped | 49.77 | 58.26 | 26.90 | 30.55 |

### Live scan (15 public packages, empty cache, one run)

| wall s | peak RSS KB |
| --- | --- |
| 32.23 | 15660 |

15 findings; 14 official sources checked and 9 left for the next check, so this is a partial scan.

### Targets (worst case; MB = 1,000,000 bytes)

| target | measured | result |
| --- | --- | --- |
| cached p95 <= 10 ms | 5.26 ms | pass |
| added startup p95 <= 50 ms | 30.55 ms | pass |
| cached peak RSS <= 10 MB | 5560 KB | pass |
| active peak RSS <= 30 MB | 15660 KB (live) | pass |
| binary <= 5 MB | 3360592 B | pass |
| scan <= 60 s | 32.23 s (live) | pass |

### Environment

Ubuntu 26.04.1 LTS on WSL2 (kernel 6.18.58.1), i7-13700HX (24 logical cores), 15.5 GiB RAM,
tmpfs `/tmp`, Node v26.15.1, rustc 1.98.1.

### Limits

WSL2 only, warm page cache, one live run on one network.

---

# Historical: cached-path prototypes (2026-12-21)

The tables below chose the language before the scanner existed. They measure prototypes, not the
scanner. Their script, `bench.mjs`, became `benchmarks/scanner.mjs` and no longer runs them.

## Cached-path benchmark: Node vs Rust

Compares two prototypes of the check that runs on every dev start when the cache is still valid:
`benchmarks/cached-path/node/scan.mjs` (sha256) and `benchmarks/cached-path/rust` (blake3).
Both hash `package.json` and `package-lock.json`, compare with `.stack-check/cache.json`, and exit
0 on a hit or 3 on a miss. Neither writes or uses the network on that path.

## Reproduce

Needs Linux, Node, a Rust toolchain with a C compiler, `strace` and GNU `/usr/bin/time`.

```sh
cargo build --release --manifest-path benchmarks/cached-path/rust/Cargo.toml
node --test benchmarks/cached-path/
```

## Results

The tables are the first of two consecutive runs, followed by the reference environment.

### Cached path (300 runs, 20 warmup)

| impl | packages | lockfile bytes | p50 ms | p95 ms | peak RSS KB | network syscalls |
| --- | --- | --- | --- | --- | --- | --- |
| node | 100 | 30665 | 27.04 | 32.46 | 54212 | 6 |
| rust | 100 | 30665 | 1.15 | 1.34 | 2320 | 0 |
| node | 3000 | 934765 | 28.34 | 33.00 | 54992 | 6 |
| rust | 3000 | 934765 | 1.96 | 2.18 | 3468 | 0 |

### Artifact size

| impl | bytes | also needs |
| --- | --- | --- |
| node | 1079 | the Node.js runtime |
| rust | 420696 | system libc (dynamically linked) |

### End to end through the launcher (300 runs, 20 warmup)

| packages | run | p50 ms | p95 ms | added p50 ms | added p95 ms |
| --- | --- | --- | --- | --- | --- |
| 100 | baseline `sh -c "node app.js"` | 22.21 | 25.94 | - | - |
| 100 | wrapped, no checker on PATH | 122.27 | 192.51 | 100.06 | 166.57 |
| 100 | wrapped, Node prototype | 53.36 | 64.63 | 31.15 | 38.69 |
| 100 | wrapped, Rust prototype | 49.37 | 56.79 | 27.17 | 30.85 |
| 3000 | baseline `sh -c "node app.js"` | 23.93 | 29.07 | - | - |
| 3000 | wrapped, no checker on PATH | 138.67 | 194.17 | 114.73 | 165.10 |
| 3000 | wrapped, Node prototype | 57.61 | 68.90 | 33.67 | 39.84 |
| 3000 | wrapped, Rust prototype | 53.43 | 66.72 | 29.49 | 37.65 |

### Targets (worst case across sizes; MB = 1,000,000 bytes)

| target | node | rust |
| --- | --- | --- |
| cached p95 <= 10 ms | 33.00 ms: miss | 2.18 ms: pass |
| added startup p95 <= 50 ms | 39.84 ms: pass | 37.65 ms: pass |
| cached peak RSS <= 10 MB | 54992 KB: miss | 3468 KB: pass |
| binary <= 5 MB | n/a (needs the Node.js runtime) | 420696 B: pass |

The added startup row covers runs with a checker on `PATH`. With no `stack-check-scan` on `PATH`, added p95 was 163 to 221 ms across both runs, which misses the 50 ms target on this machine (see "Reading the numbers").

### Environment

| item | value |
| --- | --- |
| OS | Ubuntu 26.04.1 LTS |
| Kernel | Linux 6.18.58.1-microsoft-standard-WSL2 |
| WSL | yes |
| CPU | 13th Gen Intel(R) Core(TM) i7-13700HX |
| Cores (logical) | 24 |
| RAM | 15.5 GiB |
| tmpdir filesystem | tmpfs (/tmp/claude-1000/s/910804003320/scratchpad) |
| Node | v26.15.1 |
| rustc | rustc 1.98.1 (48a229cea 2026-09-01) |
| Date | 2026-12-21 |

## Run-to-run variation

| p95 ms | run 1 | run 2 |
| --- | --- | --- |
| cached, node (100 / 3000 packages) | 32.46 / 33.00 | 36.11 / 36.52 |
| cached, rust (100 / 3000 packages) | 1.34 / 2.18 | 1.53 / 2.45 |
| added, node (100 / 3000 packages) | 38.69 / 39.84 | 29.56 / 40.09 |
| added, rust (100 / 3000 packages) | 30.85 / 37.65 | 30.25 / 32.56 |
| added, no checker (100 / 3000 packages) | 166.57 / 165.10 | 220.90 / 163.14 |

No pass or miss changed between runs. Added p95 moves by up to about 9 ms for the prototypes,
so differences of that size between them are noise.

## Reading the numbers

- Node's 6 network-class syscalls are `getsockname`/`getsockopt` on its own stdio (AF_UNIX
  pipes). No connection is made.
- The end-to-end app exits at once and the launcher then kills the checker. The added time is
  therefore the concurrent cost, and the Node prototype (about 28 ms on its own) may not have
  finished. The sequential cost of a check is the cached-path table.
- "No checker on PATH" is slower than running a checker because the failed lookup walks the whole
  `PATH`, and this WSL `PATH` has 35 Windows entries under `/mnt/`. A separate 100-run check on the
  same machine gave p50/p95 of 107.68/188.42 ms with the full `PATH` and 50.28/58.57 ms with the
  `/mnt/` entries removed. This is a property of the launcher and this environment, not of either
  prototype. The prototype runs put their checker first on `PATH`, so they do not pay it.

## Recommendation

Keep Rust for the native scanner, on these two measurements:

- Cached p95: Rust 1.3 to 2.5 ms passes the 10 ms target; Node 32 to 37 ms misses it.
- Cached peak RSS: Rust 2.3 to 3.5 MB passes the 10 MB target; Node about 55 MB misses it.

Added startup time does not justify it: both pass the 50 ms target and the gap is within noise,
because the checker runs concurrently with the app. These results say nothing about the cost of
building and shipping per-platform binaries, or about a real scan.

## Limits

- WSL2 only. No Windows, macOS or native Linux.
- Temp projects were on tmpfs.
- Warm page cache only. Cold start was not measured (dropping the cache needs root).
- No real scanner: only the cache-hit path.
- The two prototypes use different hashes: sha256 in Node, blake3 in Rust.
