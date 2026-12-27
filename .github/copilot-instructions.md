# GitHub Copilot Instructions — secDNS

Follow [AGENTS.md](../AGENTS.md) for all contributions to `secDNS`.

- `secDNS` is a public open-source project (GNU AGPLv3). Never introduce private/lab IPs (including RFC 6598 CGNAT or private inventories), personal/production domains, real hostnames or node inventories, deployment-specific SSH adapters/keys/systemd units, local OS user paths, private sibling repo references, private third-party brand names, or secrets.
- Always use RFC 5737 IPv4 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), RFC 3849 IPv6 (`2001:db8::/32`), RFC 2606 domains (`example.com`, `example.net`, `example.org`), and generic identifiers (`node-a`, `node-b`, `SSO`, `reverse proxy`).
- Keep changes modular, tested (`go build ./...`, `go vet ./...`, `go test ./...`), and deployment-agnostic.
