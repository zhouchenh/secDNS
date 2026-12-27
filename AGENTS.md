# AGENTS.md — secDNS

`secDNS` (`github.com/zhouchenh/secDNS`) is a **public open-source project** licensed under GNU AGPLv3.
This file governs all AI coding agents and contributors working in this repository and **takes precedence over any parent-workspace or private-portfolio instructions**.

## Public Open-Source Hygiene (Mandatory)

Everything committed to this repository — source code, UI strings, tests, fixtures, scripts, docs, examples, branch names, commit messages, and PR titles/descriptions — is public.

### Never commit or reference
- **Private or real network addresses**: no RFC 6598 CGNAT ranges, RFC 1918 lab inventories, production IPv4/IPv6 prefixes, MAC-derived EUI-64 IPv6 addresses, or real BGP ASNs / peering inventories.
- **Real domains or hostnames**: no personal or production domains, internal hostnames, or deployment-specific node identifiers.
- **Deployment-specific glue**: no environment-specific SSH adapters, production config files, SSH key or `known_hosts` filenames, systemd unit names tied to a specific lab/deployment, or internal runbook labels.
- **Private external dependencies or local paths**: no imports, `replace` directives, relative worktree paths, local OS user paths, or commit SHAs pointing to private sibling repositories.
- **Private brand names**: no private SSO, reverse-proxy, or internal product branding hardcoded into UI strings, comments, docs, or tests.
- **Secrets**: no private keys, API tokens, passwords, or certificates (ephemeral self-signed test keys generated at runtime in unit tests are fine).

### Required defaults
- Use **RFC 5737** IPv4 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and **RFC 3849** IPv6 (`2001:db8::/32`) in all docs, examples, tests, and default fixtures.
- Use **RFC 2606** domains (`example.com`, `example.net`, `example.org`) and generic identifiers (`node-a`, `node-b`, `node-c`, `SSO`, `reverse proxy`).
- Keep deployment-specific adapters, host inventories, and operational runbooks outside this repository.
- Before pushing or opening a PR, inspect your diff, commit messages, branch name, and PR description to ensure no private data is present.
- Delete merged feature branches on `origin` after merging rather than leaving stale branches behind.

## Development & Verification

- Validate configuration changes: `go run . -test -config config.json`
- Build all packages: `go build ./...`
- Static analysis: `go vet ./...`
- Run unit tests (or CI/test-runner verification): `go test ./...`
- Keep changes modular, well-tested, and focused on general-purpose open-source functionality.
