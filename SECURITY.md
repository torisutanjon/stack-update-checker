# Security

## Reporting a vulnerability

Report privately through GitHub: the repository's **Security** tab, **Report a vulnerability** (<https://github.com/torisutanjon/stack-update-checker/security/advisories/new>). Do not open a public issue for a vulnerability.

Include the version or commit, the platform, and steps to reproduce.

## Supported versions

Only the latest release gets fixes.

## Scope

All data fetched from registries, advisory providers and websites, and all project files, is treated as untrusted. Reports about private package names or credentials leaving the machine, requests to non-public addresses, terminal escape injection, parser crashes or writes outside the project and cache directories are in scope. What is sent where: [README, Privacy](README.md#privacy).

## Releases

How release artifacts are built, attested and verified: [docs/releasing.md](docs/releasing.md).
