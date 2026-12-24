# Contributing

You need the Rust toolchain in `rust-toolchain.toml` (`rustup toolchain install`) and Node (CI uses 26).

## What CI runs

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked      # the binary must stay at most 5 MB
node --test packages/npm/*.test.mjs scripts/*.test.mjs
cargo install cargo-audit --locked --version 0.23.0 && cargo audit
```

The package manager tests skip a manager that is not on `PATH`. Which edge case each test covers: [docs/test-matrix.md](docs/test-matrix.md).

## Fuzzing

Every parser of untrusted input is mutated 2000 times by default. For a long run:

```sh
STACK_CHECK_FUZZ_ITERS=1000000 cargo test --locked --release --lib fuzz
```

## Benchmarks

Linux only; needs `strace` and GNU `/usr/bin/time`. Targets and last results: [docs/benchmark.md](docs/benchmark.md).

```sh
cargo build --release --locked
node benchmarks/scanner.mjs          # no network
node benchmarks/scanner.mjs --live   # real registry and advisory providers
```

## Security

Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in an issue or pull request.
