# ACME DNS-01 on Kubernetes with InterServer-hosted DNS

This plugin serves [Certbot](https://certbot.eff.org/). This page is for
the other common situation: you run Kubernetes, you issue certificates
with [cert-manager](https://cert-manager.io/), and your domains' DNS is
hosted by InterServer.

## The problem

cert-manager's DNS-01 solver needs to create and delete
`_acme-challenge` TXT records at certificate issuance and renewal time.
cert-manager ships providers for a number of DNS platforms — but not one
for InterServer, and InterServer does not expose the administrative API
of its DNS servers to customer accounts (InterServer's DNS runs on
PowerDNS; the supported programmatic interface for your zones is the
panel DNS API at `https://my.interserver.net/apiv2` — the one this
plugin uses — documented on the panel's API docs page). So out of the
box, cert-manager has no way to satisfy a DNS-01 challenge for a zone
that lives at InterServer.

There are two honest ways to run today; pick one:

| Shape | What you do | When it fits |
|---|---|---|
| **A. CNAME delegation** | cert-manager keeps running in your cluster; challenge TXT records go into a *child zone* hosted at a provider cert-manager does support, reached through one-time CNAME + NS records you add at InterServer | you want to stay fully on cert-manager / Issuer-driven certificates |
| **B. certbot at the cluster edge** | run this certbot plugin instead of cert-manager and sync the issued certificate into a Kubernetes TLS Secret | all your DNS stays at InterServer and you just need certs for your Ingress |

Both are described in full below, with an explicit list of which
combinations do **not** work at the end — read that list before
building anything.

## Option A — CNAME delegation (stock cert-manager)

### How it works

ACME DNS-01 validation follows CNAMEs. If the name
`_acme-challenge.yourdomain.com` is a CNAME pointing into a different
zone, Let's Encrypt looks for the TXT record at the CNAME target, and
cert-manager presents (writes) it there too — once its solver sets
`cnameStrategy: Follow` (it does not follow CNAMEs by default). So you
delegate *only the challenge* — the zone itself stays wherever it is:

```
yourdomain.com  (zone at InterServer — unchanged, normal records)
└── _acme-challenge  CNAME ──►  _acme-challenge.yourdomain.com.acme.yourdomain.com.
                                     └── TXT written by cert-manager
acme.yourdomain.com  (child zone at a provider cert-manager supports)
```

What this gives you:

- cert-manager never needs to talk to InterServer at all. The two
  InterServer-side records below are static — created once, by you.
- The dynamic, per-renewal TXT records live in a zone that cert-manager
  *can* manage (the child zone), so the stock solver flow is unmodified.
- Your InterServer API key does not need to exist inside the cluster.
  (If you add the records via the API instead of the panel UI, it is
  used once at setup time and can then be revoked — the records stay.)

### Step 1 — create the child zone at a cert-manager-supported provider

Pick a child zone name, e.g. `acme.yourdomain.com`, and create it as a
zone at a DNS provider cert-manager supports natively. Cloudflare and
Amazon Route 53 accept a zone whose name is a subdomain of a domain
hosted elsewhere ("partial" / subdomain zones); a self-hosted PowerDNS
instance reached through cert-manager's `powerdns` provider works the
same way. Whatever you choose, write down the nameservers that provider
delegates the zone to (e.g. `ns1.example.net`, `ns2.example.net`).

The child zone only ever holds ACME challenge records — it serves no
website, so there is nothing else to configure in it.

### Step 2 — add two kinds of records at InterServer (once)

You need these in the zone for `yourdomain.com`. The panel's DNS UI can
add all of them, and so can the panel DNS API — the same API and
account API key this plugin uses (generate a key at the panel's Account
Security page; see the [README](../README.md#credentials-file)).

First find the zone id:

```bash
curl -s https://my.interserver.net/apiv2/dns \
  -H "X-API-KEY: YOUR-API-KEY"
```

Then add one NS record per nameserver from step 1 (this is what makes
the child zone authoritative — a CNAME target is useless if the zone
behind it does not resolve), and the delegation CNAME:

```bash
curl -s -X POST https://my.interserver.net/apiv2/dns/ZONE-ID \
  -H "X-API-KEY: YOUR-API-KEY" -H "Content-Type: application/json" \
  -d '{"name": "acme.yourdomain.com", "type": "NS", "content": "ns1.example.net", "ttl": 86400, "prio": 0}'

curl -s -X POST https://my.interserver.net/apiv2/dns/ZONE-ID \
  -H "X-API-KEY: YOUR-API-KEY" -H "Content-Type: application/json" \
  -d '{"name": "_acme-challenge.yourdomain.com", "type": "CNAME", "content": "_acme-challenge.yourdomain.com.acme.yourdomain.com.", "ttl": 300, "prio": 0}'
```

Notes:

- The trailing dot in the CNAME content makes the target absolute; keep
  it.
- A short TTL (300) on the CNAME is polite while you test; raise it once
  things work.
- For a wildcard certificate, one CNAME is enough: `*.yourdomain.com`
  and `yourdomain.com` are both challenged at
  `_acme-challenge.yourdomain.com`. Every *extra* hostname you certify
  (e.g. `api.yourdomain.com`) needs its own CNAME
  (`_acme-challenge.api.yourdomain.com` → same pattern).
- If you own a second domain hosted **entirely** at the supported
  provider, you can point the CNAME at that instead — then no NS
  records are needed at InterServer at all.

### Step 3 — verify the delegation

```bash
dig +short CNAME _acme-challenge.yourdomain.com
# expect: _acme-challenge.yourdomain.com.acme.yourdomain.com.
dig +short NS acme.yourdomain.com
# expect: the child provider's nameservers
```

Allow the parent zone's previous TTL to pass before trusting results.

### Step 4 — point cert-manager at the child zone

Provider credentials for the child zone in a Secret (example: a Cloudflare
API token restricted to the `acme.yourdomain.com` zone):

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: child-zone-credentials
  namespace: cert-manager
type: Opaque
stringData:
  api-token: <child-provider-token>
```

A complete ClusterIssuer — after this, issuance is ordinary cert-manager
usage and nothing InterServer-specific remains:

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: letsencrypt-dns-delegated
spec:
  acme:
    server: https://acme-v02.api.letsencrypt.org/directory
    email: you@yourdomain.com
    privateKeySecretRef:
      name: letsencrypt-dns-delegated-account-key
    solvers:
      - dns01:
          cnameStrategy: Follow
          cloudflare:
            apiTokenSecretRef:
              name: child-zone-credentials
              key: api-token
```

Swap the block under `dns01:` for any other provider cert-manager
supports (route53, powerdns, …) — the delegation mechanism on the
InterServer side is identical; `cnameStrategy: Follow` must carry over
to the swapped provider (it sits beside the provider block under
`dns01:`, not inside it). A Certificate using it:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: yourdomain-com
  namespace: my-app
spec:
  secretName: yourdomain-com-tls
  dnsNames:
    - yourdomain.com
    - "*.yourdomain.com"
  issuerRef:
    name: letsencrypt-dns-delegated
    kind: ClusterIssuer
```

Reference `yourdomain-com-tls` from your Ingress `spec.tls` as usual.

## Option B — this certbot plugin at the cluster edge

If you would rather everything (including DNS) stay at InterServer and
cert-manager is not a hard requirement, run certbot with this plugin on
any persistent host that has `kubectl` access to the cluster — a
bastion, a control-plane node, or a CronJob with a persistent volume
holding certbot's `/etc/letsencrypt` state.

Issue once (see the [README](../README.md) for installing the plugin and
the credentials file):

```bash
certbot certonly --dns-interserver \
  --dns-interserver-credentials /etc/certbot/interserver.ini \
  -d yourdomain.com -d '*.yourdomain.com' \
  --deploy-hook /usr/local/bin/sync-tls-secret.sh
```

The deploy hook pushes the certificate into a TLS Secret the Ingress
already knows how to read:

```bash
#!/bin/sh
# /usr/local/bin/sync-tls-secret.sh
kubectl -n my-app create secret tls yourdomain-com-tls \
  --cert=/etc/letsencrypt/live/yourdomain.com/fullchain.pem \
  --key=/etc/letsencrypt/live/yourdomain.com/privkey.pem \
  --dry-run=client -o yaml | kubectl apply -f -
```

Renewals are unattended — certbot re-runs the hook on every successful
renewal:

```cron
# crontab -l   (many distros already ship a certbot timer; then skip this)
0 3 * * 1 certbot renew --quiet
```

This path needs the API key to persist on the certbot host, so follow
the credentials-file lockdown in the README.

## What works, what does not (please read)

- **Works today:** Option A (child zone at a cert-manager-supported
  provider + one-time CNAME/NS records at InterServer). cert-manager is
  used unmodified.
- **Works today:** Option B (certbot + this plugin anywhere, certs
  synced into the cluster).
- **Does not work:** pointing cert-manager at your InterServer zones.
  There is no cert-manager provider for InterServer, and there is no
  announced plan for one. If direct cert-manager support matters to
  you, tell InterServer support — demand is what currently decides
  whether that changes.
- **Does not work, despite looking close:** hosting the *child zone* at
  InterServer too. The delegation only helps when cert-manager can
  write into the child zone — if the child zone is at InterServer as
  well, cert-manager still has nothing to write through, and you are
  exactly where you started. That shape is what Option B is for.
- **Not available at all:** the PowerDNS server's own admin API is not
  exposed to customer accounts (it is not a workaround for the
  missing provider, and it is not planned to be).
- **Unrelated but sometimes enough:** if your Ingress is reachable on
  port 80/443 from the internet, cert-manager's `http01` solver works
  regardless of where DNS is hosted — no delegation involved. Wildcards
  are the usual reason people need DNS-01.

## Security notes

- The panel API key identifies your whole InterServer account, not just
  DNS (see the [README](../README.md)). In Option A it is touched only
  at setup time; revoke it in the panel afterwards if you like. The
  child-provider token should be scoped to the child zone only.
- Challenge TXT records are public anyway — Let's Encrypt publishes
  them in Certificate Transparency. Nothing secret is delegated.
