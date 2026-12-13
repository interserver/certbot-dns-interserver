# certbot-dns-interserver

DNS Authenticator plugin for [Certbot](https://certbot.eff.org/) that
obtains Let's Encrypt (or any ACME) certificates by creating the required
`_acme-challenge` TXT records through the **InterServer DNS management
API** — no SSH, no manual copy-paste, and it works for wildcard
(`*.example.com`) certificates too.

Running Kubernetes and cert-manager instead of certbot? See
[docs/acme-delegation.md](docs/acme-delegation.md) for the supported ACME
DNS-01 recipes with InterServer-hosted DNS.

## How it works

For each certificate, Let's Encrypt asks you to publish a temporary TXT
record (`_acme-challenge.example.com`). This plugin:

1. finds the DNS zone for your domain on your Interserver account,
2. creates the `_acme-challenge` TXT record through the API,
3. waits for the record to become visible in DNS (it polls your local
   resolver and usually finishes well before the timeout),
4. lets the ACME server verify, then deletes the TXT record again.

Renewals are fully unattended: certbot stores the plugin options in the
certificate's renewal configuration and repeats this dance automatically.

## Requirements

- Certbot installed via `pip` (Certbot's OS packages often cannot load
  third-party plugins — see the
  [plugin installation guide](https://eff-certbot.readthedocs.io/en/stable/using.html#installation)
  for which install method supports plugins). Python 3.10+.
- Your domain's DNS hosted by Interserver on the **same account** whose
  credential you use.
- An Interserver credential: either a **scoped DNS API token**
  (recommended — see [Choosing your credential](#choosing-your-credential))
  or an account API key generated (or revoked anytime) on the
  [Account Security](https://my.interserver.net/account_security) page of
  the panel.

## Installation

```bash
pip install certbot-dns-interserver
```

From a git checkout (or to track unreleased fixes):

```bash
git clone https://github.com/interserver/certbot-dns-interserver.git
cd certbot-dns-interserver
pip install .
```

Verify certbot sees the plugin:

```bash
certbot plugins | grep interserver
```

## Choosing your credential

The plugin accepts either credential the Interserver panel supports and
picks the right authentication header from the value itself — there is
no extra option to set, and a request never presents both credentials at
once.

**Recommended: a scoped DNS API token.** Mint one on the panel's **DNS
API Tokens** page, granting only what certbot needs — write access to
the `_acme-challenge` TXT records of your zones. Tokens are
least-privilege (specific zones and operations, not your whole account),
always carry an expiry, and can be revoked without touching your account
key. A token is shown once, when it is created, and looks like:

```text
isdt_a2b3c4d5_A1b2C3d4...   # isdt_ + 8-character id + 40-character secret
```

Tokens granted the ACME challenge operation are capped by the panel at a
one-hour TTL on challenge records; this plugin creates them with a
120-second TTL, so renewals are unaffected.

Scoped tokens are available now for accounts where enabled and are
rolling out gradually — if your panel does not yet show the DNS API
Tokens page, keep using your account API key below, which remains fully
supported.

**Fallback: the account API key.** Generate (or revoke) one on the
[Account Security](https://my.interserver.net/account_security) page.
This is the broad credential: it authenticates your whole Interserver
account across every panel API, not just DNS.

Either value goes into the same INI option, `dns_interserver_api_key`
(the original name is kept for compatibility).

## Credentials file

Create a small INI file, for example
`~/.secrets/certbot/interserver.ini`:

```ini
dns_interserver_api_key = PASTE-YOUR-DNS-TOKEN-OR-API-KEY-HERE
```

and lock it down — certbot only warns about world-readable credentials
files (it does not refuse them), so keep this one private:

```bash
chmod 600 ~/.secrets/certbot/interserver.ini
```

A template lives in [`examples/credentials.ini`](examples/credentials.ini).
Optional keys: `dns_interserver_api_url` (API base URL override) and
`dns_interserver_allow_insecure_http` (testing only; see the template).

> **Security note:** an account API key identifies your whole Interserver
> account, not just DNS. Keep the credentials file out of your web root
> and version control, and revoke the key in the panel if it ever leaks —
> or use a scoped DNS token, whose leak exposes only the granted zones
> and operations and expires on its own.

## Issuing a certificate

Standalone mode (nothing listening on port 80):

```bash
sudo certbot certonly --standalone \
    -d example.com -d '*.example.com' \
    --dns-interserver-credentials ~/.secrets/certbot/interserver.ini
```

Works with `--webroot` / `--nginx` / `--apache` as well — the DNS
challenge runs alongside them:

```bash
sudo certbot certonly --webroot -w /var/www/html \
    -d example.com -d '*.example.com' \
    --dns-interserver-credentials ~/.secrets/certbot/interserver.ini
```

Options:

| Option | Default | Meaning |
|---|---|---|
| `--dns-interserver-credentials` | required | Path to the INI file above. |
| `--dns-interserver-propagation-seconds` | 30 | Maximum time to wait for the TXT records to become visible. The plugin polls every couple of seconds and continues early; raise this only if your network's resolvers are unusually slow. |

## Renewal

Nothing extra to do. The credentials path is saved with the certificate,
so `certbot renew` (or the systemd timer / cron certbot installed) keeps
working unattended. Each challenge costs the API only a handful of
requests (add + a few small queries + delete) — the panel's API rate
limit (~300 requests/minute/account) comfortably covers renewing many
certificates in one batch. If a TXT record ever resists deletion, the
run still succeeds with a warning: the leftover `_acme-challenge` TXT
record is harmless and you can remove it manually in the DNS zone.

Propagation detail: challenge records are created with a short (120s)
TTL, and Interserver's authoritative nameservers serve updated zones
within seconds, so the early-exit polling usually cuts the 30s default
down to a single poll. A brief delay between DNS software layers seeing
the change and the wider internet seeing it is normal; that window is
what `--dns-interserver-propagation-seconds` bounds.

## Troubleshooting

- **"Missing ... in credentials configuration file"** — the INI file
  lacks `dns_interserver_api_key` (note the full `dns_interserver_`
  prefix on every key).
- **HTTP 401** — wrong, expired or revoked credential. An account key is
  regenerated in [Account Security](https://my.interserver.net/account_security);
  a DNS token is re-minted on the DNS API Tokens page (tokens are shown
  once, so a lost token means a new mint, not a lookup). A malformed
  `isdt_` value is refused by the plugin before it contacts the API, with
  the shape it expected.
- **"Unable to find a DNS zone for …"** — that domain's DNS is not
  hosted by Interserver on that account (or, with a scoped token, the
  zone is not one of the token's grants). The API only sees the zones
  your credential covers; if a certificate mixes hosted and unhosted
  names, issue them separately (or move DNS).
- **Verification failures from Let's Encrypt** — retry with a larger
  `--dns-interserver-propagation-seconds` (e.g. 60) and check the record
  exists: `dig -t txt _acme-challenge.example.com`.

## Development

```bash
pip install -e '.[dev]'
pytest
```

All tests mock the HTTP layer (`responses`); they never call the live API
and contain no real credentials.

## Release process

Maintainers publish new versions to PyPI by tagging:

```bash
git tag v0.2.0   # bump the version first — in BOTH pyproject.toml and
                 # certbot_dns_interserver/__init__.py (they must agree)
git push origin v0.2.0
```

The tag triggers `.github/workflows/publish.yml`, which runs the test
suite, builds the sdist + wheel, checks them with `twine check`, and
publishes to PyPI through OIDC trusted publishing — no API token is
stored in the repository.

One-time owner setup (required before the first tagged publish):

1. On python.org, go to Account settings → Publishing → **Add a new
   publisher** and pre-register the project name
   `certbot-dns-interserver`.
2. Set Provider: GitHub · Repository name: `certbot-dns-interserver`
   (organization `interserver`) · Workflow name: `publish.yml`.
3. Environment name: `pypi` — then create the matching environment
   under this repo's Settings → Environments (no secrets needed).

## License

MIT — see [LICENSE](LICENSE).
