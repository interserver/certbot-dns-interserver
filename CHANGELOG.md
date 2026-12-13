# Changelog

All notable changes to this project are documented here. This project
adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-13

First public release.

### Added
- `dns-interserver` certbot plugin: completes ACME DNS-01 challenges by
  creating (and cleaning up) `_acme-challenge` TXT records through the
  InterServer DNS management API — no SSH, no manual copy-paste.
- Wildcard (`*.example.com`) and mixed multi-domain certificate support.
- Early-exit propagation polling bounded by
  `--dns-interserver-propagation-seconds` (default 30); challenge
  records are created with a short 120s TTL.
- Credentials-file auth (`--dns-interserver-credentials`) using the
  panel API key, revocable anytime in Account Security; optional
  `dns_interserver_api_url` override and testing-only
  `dns_interserver_allow_insecure_http` flag.
- `certbot-dns-interserver` package on PyPI, registered through the
  `certbot.plugins` entry point; fully unattended `certbot renew`.
- cert-manager ACME delegation guide (`docs/acme-delegation.md`).
- Publish-to-PyPI workflow with OIDC trusted publishing
  (`.github/workflows/publish.yml`, triggered by `v*` tags).
