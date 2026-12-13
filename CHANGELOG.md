# Changelog

All notable changes to this project are documented here. This project
adheres to [Semantic Versioning](https://semver.org/).

## [0.2.0] - 2026-12-13

### Added
- Scoped DNS API token support: an `isdt_...` token minted on the panel's
  "DNS API Tokens" page can now be used instead of the account API key,
  in the same `dns_interserver_api_key` option. The plugin dispatches the
  credential by its shape — a token rides the `X-DNS-TOKEN` header, a key
  rides `X-API-KEY` — and always sends exactly one credential header per
  request, mirroring the panel's own ambiguity rule.
- Config-time rejection of malformed `isdt_` values (wrong length, wrong
  alphabet, or a capitalised prefix): the run aborts with a clear message
  before any HTTP is attempted, so a typo'd token can never masquerade as
  an account key. The offending value is never echoed.

### Changed
- 401 errors now name the right page for the credential in use (DNS API
  Tokens for a token, Account Security for an API key).
- README and example credentials file recommend the scoped token as the
  day-to-day credential and frame the account key as the broad fallback.
- Version declared in both `pyproject.toml` and
  `certbot_dns_interserver/__init__.py` (kept in lockstep).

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
