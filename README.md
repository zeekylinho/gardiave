# Gardiave

Vulnerability watch by technology, with **rare but accurate** alerts.

Gardiave watches the technologies you actually run (a language, a server, a client, a
library) and pings you only when a flaw is worth acting on: actively exploited (CISA
KEV), highly likely to be exploited (EPSS), freshly rated maximum severity, or flagged
by the vendor advisory itself.

The name is `gardiave`. Checked on 2026-12-13: 0 GitHub repositories, free on PyPI,
free on npm, repository `zeekylinho/gardiave` available.

Licence MIT. Code: <https://github.com/zeekylinho/gardiave>.

## The problem

Critical flaws arrive scattered, in English, and forty outlets relay the same news six
hours later. A tool that alerts on everything is a tool nobody reads. Gardiave bets on
the opposite: **one CVE produces at most one alert**, and only when it is actionable.

Case study: **CVE-2026-125690** (TeamViewer, published 2026-12-07, CVSS 10,
unauthenticated RCE, fixed in 15.84.7). Its EPSS is 0.0742, it is absent from KEV, and
it has **no NVD CPE at all**. Any version-matching tool misses it. Gardiave reports it
as P0.

## What works today

| Block | State |
|---|---|
| Ingestion: KEV, EPSS bulk, NVD annual gzip feed, CVE v5 enrichment | done |
| Technology catalogue derived from CPE (34,226 `vendor:product` pairs) | done |
| Scoring P0 / P1 / P2 | done |
| Novelty gate (30 days, recent KEV entries) and `notified` state | done |
| **Notification gateway**: Teams, Slack, Discord, mail, dryrun | done |
| **Grouping by technology** (7 PHP CVEs become one message) | done |
| **Fixed versions extracted** from `lessThan` ranges ("fixed in 15.84.7") | done |
| **OSV** for libraries (`npm:lodash@4.17.15`, `pypi:requests@2.2`) | done |
| **Incremental refresh** (NVD `recent` feed, GitHub advisories) | done |
| **Family grouping** for the picker (Microsoft Office ≠ Microsoft Windows) | done |
| API: inventory, notify channels, notify test, grouped alerts | done |
| React UI: alerts, inventory picker, run history | done |
| **Channel setup in the UI** (Teams, Slack, Discord, mail) with per-channel test | done |
| **Configurable cycle** (1 min → weekly) + "run now" button | done |
| **Alert tracking** (new / in progress / patched / ignored) | done |
| **Inventory detection** from `requirements.txt`, `package.json`, `composer.json`, `go.mod`, `Gemfile`, CSV | done |
| **Vendor advisories** (CERT-FR, oss-sec, Debian, Ubuntu, Red Hat, WordPress, Python) | done |
| **Export** to Markdown and PDF | done |
| **Multi-user** (accounts, roles, per-team scope) | done |
| **CVE detail page** | done |

## Quick start

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
cp .env.example .env                     # set ADMIN_PASSWORD at least
.venv/bin/python -m app.cli init
.venv/bin/python -m app.cli fetch --year 2026
.venv/bin/python -m app.cli ingest --all --year 2026
.venv/bin/python -m app.cli catalog
.venv/bin/python -m app.cli dry-run --technos teamviewer,php --since 2026-11-01
```

With Docker (port 8080, bound to localhost only: ports 8000 and 10000 are already in
use on this host):

```bash
sudo docker compose -p gardiave up -d --build
curl http://127.0.0.1:8080/health
```

The UI is served by the same container at `/`. The front end is compiled inside the
image (Node stage), so `ui/dist` stays out of git.

## CLI

| Command | Effect |
|---|---|
| `init` | create the SQLite database |
| `fetch` | download KEV, the year's NVD gzip feed, EPSS bulk |
| `ingest` | load local files (idempotent upsert) |
| `catalog` | rebuild the `vendor:product` catalogue |
| `dry-run --technos a,b --since YYYY-MM-DD` | replay history, writes nothing unless `--persist` (`--backfill` also stores historical CVEs) |
| `once --technos a,b` | one full cycle: score, persist, push |
| `serve` | FastAPI app plus the internal APScheduler |

## Scoring

| Priority | Rule |
|---|---|
| P0 | present in CISA KEV |
| P0 | EPSS >= 0.9 |
| P0 | CVSS 10 on a **mature** CVE (published >= 24 h ago **and** affected versions documented) |
| P0 | critical vendor advisory (vendor CNA, CVSS >= 9.5, versions documented) |
| P1 | CVSS >= 9 |
| P1 | EPSS >= 0.5 |
| P2 | everything else: stored and browsable, never pushed |

The "CVSS 10 + mature" rule exists because EPSS alone is blind to fresh maximum-severity
flaws: TeamViewer sat at 0.0742 on 2026-12-11. Thresholds are overridable in `.env`
(`EPSS_P0`, `EPSS_P1`, `CVSS_P0`, `CVSS_P1`, `CVE_MATURE_HOURS`).

## The novelty gate

Persisting and notifying are two different jobs. `persist()` stores every candidate
above threshold, but only **new** CVEs become alerts: published within
`NEW_WINDOW_HOURS` (default **720 h = 30 days**), or newly added to KEV within that
window. Everything older stays readable through `/cve/<id>` and the feed, and is never
pushed.

Thirty days, not seven, because a vendor patch wave is a monthly event: a 7-day window
silently drops an advisory three weeks old, which is exactly the case that motivates
the tool. The `notified` column makes sure an alert that went out never goes out twice.

Measured on the real database (`php` + `teamviewer`): **16 CVEs above threshold, 8 sent,
8 suppressed**. Sent: the TeamViewer advisory (2026-12-07) and the 7 PHP CVEs of
2026-11-19. Suppressed: `CVE-2012-1823`, `CVE-2019-11043`, `CVE-2024-4577`, PHP2Shell
(2026-10-21) and friends.

## Notification gateway

One contract, several interchangeable channels. A failing channel never blocks the
others, and the failure is returned as a `Receipt`, never swallowed.

```
AlertGroup (technology, day, priority, CVEs)
        |
        v
  Gateway.send(groups) --> Notifier.send(groups) -> Receipt
        |                       +-- TeamsNotifier   (Adaptive Card, Workflows)
        |                       +-- SlackNotifier   (Block Kit)
        |                       +-- DiscordNotifier (embeds)
        |                       +-- MailNotifier    (SMTP)
        |                       +-- DryRunNotifier  (logs, default)
```

`NOTIFY_CHANNELS=teams,slack,discord,mail` (comma separated). Default: `dryrun`.
Each channel has its own variable: `TEAMS_WEBHOOK_URL`, `SLACK_WEBHOOK_URL`,
`DISCORD_WEBHOOK_URL`, plus the SMTP block for mail. A channel without its URL is
skipped at startup with a warning, never an error.

Implementation notes:
- **Teams**: Office 365 Connectors (`webhook.office.com`) were retired in May 2026.
  Gardiave posts an **Adaptive Card** to the Workflows trigger "When a Teams webhook
  request is received". Retries on 429 and 5xx, no retry on 400/404.
- **Mail**: disabled while `SMTP_HOST` and `MAIL_TO` are empty. A bare VPS sending mail
  directly lands in spam: needs SPF, DKIM and DMARC on an owned domain, and preferably a
  transactional relay (Brevo, Resend). A `noreply@` that rejects replies makes
  deliverability worse.

### Grouping

One advisory wave is **one message, not N lines**:

```
P0 TEAMVIEWER : 1 faille critique — correctif 15.84.7, 15.64.12, 14.7.48883
P1 PHP : 7 failles critiques — correctif 8.5.13, 8.4.28, 8.3.37
```

Measured on the real database: 8 fresh alerts produce **2 messages**. Fixed versions
come from the `lessThan` ranges of the CVE v5 record; the version cited by the most
products wins, because TeamViewer also lists point builds like 15.84.3xx that are not
the general fix.

## Getting a Teams webhook (2 minutes)

1. In Teams, open the target channel.
2. Click `...` next to the channel name, then **Workflows**.
3. Search for the template **"Post to a channel when a webhook request is received"**
   (French: « Publier dans un canal lorsqu'une demande de webhook est reçue »).
4. Pick the channel, name it (for example `Gardiave`), then **Next** / **Add workflow**.
5. Teams shows a webhook URL (`https://prod-XX.westeurope.logic.azure.com/workflows/...`).
   Copy it immediately, it is not shown in full again.
6. Put it in `.env`:

```bash
TEAMS_WEBHOOK_URL=https://prod-XX.../workflows/...
NOTIFY_CHANNELS=teams
```

7. Restart and test:

```bash
sudo docker compose -p gardiave up -d
curl -X POST http://127.0.0.1:8080/notify/test -H "X-Admin-Token: $ADMIN_PASSWORD"
```

A `202` from the server means the card was accepted.

## Security

Public read, **protected write**: every mutating route requires the `X-Admin-Token`
header to equal `ADMIN_PASSWORD`. If `ADMIN_PASSWORD` is empty, writes return 503 instead
of opening up, and linking a webhook is refused outright rather than storing a secret
that cannot be decrypted later.

Webhook URLs are write access to your chat channel: Gardiave encrypts them in SQLite and
never returns them in API responses. Treat `ADMIN_PASSWORD` as the master key, because
losing it makes every stored webhook undecryptable.

The container binds to `127.0.0.1` only. Exposing it publicly should go through a reverse
proxy with TLS, never a direct port mapping. `/cve/{id}` serves the single-page app, so the
Vite build uses an absolute base (`/assets/…`).

## API

Read endpoints are public, writes require `X-Admin-Token`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | row counts, liveness |
| GET | `/technos?q=` | type-ahead search over the 34,226 `vendor:product` pairs |
| GET | `/categories`, `/categories/{key}` | families grouped by category, with counts |
| GET / PUT | `/inventory` | read / replace the watched families |
| POST | `/families/{key}` | toggle a single family |
| GET | `/alerts?grouped=1&limit=60` | grouped alert feed |
| GET | `/api/cve/{id}` | one CVE (the JSON route; `/cve/{id}` is the HTML page) |
| GET | `/channels`, POST `/channels/{key}`, DELETE `/channels/{key}` | list, link, unlink a channel |
| POST | `/channels/{key}/test` | send a real test message |
| GET | `/cycle`, POST `/cycle/schedule`, POST `/cycle/run` | schedule and trigger a cycle |
| GET | `/tracking`, POST `/alerts/{id}/status` | alert tracking |
| POST | `/inventory/detect`, `/inventory/import` | parse a manifest, then import it |
| GET | `/advisories`, POST `/advisories/refresh` | vendor advisory feed |
| GET | `/export.md`, `/export.pdf` | report export |
| GET | `/runs` | cycle history |

Interactive schema: `/docs`.

## The UI

Four sections, each with sub-tabs, because eight top-level tabs is unusable:

- **Alertes** – the grouped alert feed, severity-coloured, with fixed versions inline.
- **Périmètre** – *Familles* (checkbox grid, one box per family, not per version) and
  *Importer un manifeste* (`requirements.txt`, `package.json`, `composer.json`, `go.mod`,
  `Gemfile`, CSV).
- **Réglages** – *Canaux* (link, test, unlink Teams / Slack / Discord / mail, plus a
  step-by-step tutorial per channel) and *Fréquence* (1 min to weekly, applied live).
- **Journal** – *Suivi* (new / in progress / patched / ignored), *Avis éditeurs*
  (CERT-FR, oss-sec, Debian, Ubuntu, Red Hat, WordPress, Python) and *Historique*.

Webhooks are encrypted at rest with Fernet, using a key derived from `ADMIN_PASSWORD`
(PBKDF2, 200,000 iterations). Unlinking a channel clears both the database row and the
in-process config, so the UI state is correct immediately rather than after a restart.

### Responsive

Audited at 360, 390, 768, 1024, 1440 and 1600 px with a DOM overflow probe
(`scrollWidth` vs `clientWidth`): no horizontal overflow on any section, tables scroll
inside their own frame, touch targets are at least 38 px tall. The CSS ships a single
coherent breakpoint layer plus a print stylesheet.

## Data sources

All free, most without a key (verified 2026-12-13):

| Source | Role | Volume at check time |
|---|---|---|
| NVD `recent` feed | hourly refresh, 3 MB gzipped | 8,516 CVEs (2026-12-13) |
| GitHub advisories (GHSA) | package ecosystems, 60 req/h unauthenticated | 100 per page |
| NVD annual gzip feeds | catalogue, CVSS, CPE | 109,620 CVEs for 2026, 34,226 `vendor:product` pairs |
| CISA KEV (JSON) | active exploitation | 1,826 entries |
| FIRST EPSS (bulk + API) | exploitation probability | 425,631 scores |
| CVE v5 API | affected versions, vendor advisory | per CVE |
| OSV.dev | libraries by ecosystem and version | per package |

NVD API 2.0 rate limits are per rolling 30 s (5 requests without a key, 50 with a free
key); the gzipped feeds are not rate limited, so bulk stays on the feeds and the API is
used for single-CVE enrichment.

## Tests

```bash
.venv/bin/python -m pytest -q          # 314 tests
.venv/bin/python -m coverage run --source=app -m pytest -q
.venv/bin/python -m coverage report    # 90 %
```

| Suite | What it covers |
|---|---|
| `test_acceptance.py` | real CVE v5 records and real EPSS scores: TeamViewer in P0, the November PHP wave in P1, PHP2Shell in P0 via KEV, idempotence, novelty gate, FrankenPHP excluded from `php` |
| `test_scoring*.py` | every rule at its exact threshold (0.899 vs 0.9, CVSS 10 fresh vs mature), signal combinations, score ordering |
| `test_ingest.py` | NVD gzip and plain feeds, Rejected filtering, CPE extraction, KEV, CVE v5 enrichment, EPSS bulk, catalogue build |
| `test_notify*.py` | grouping, fixed versions, all four channels against a real local HTTP server, retries on 429/500, no retry on 404, one broken channel not blocking others, mail rendering |
| `test_api.py` | every route, auth (401/503/200), pagination, grouping, inventory replacement, OpenAPI |
| `test_osv_scheduler.py` | OSV parsing and normalisation, HIGH floor to P1, scheduler reading the inventory table with env fallback |
| `test_cli.py` | each subcommand, dry-run, persist, backfill |
| `test_util.py`, `test_db.py` | normalisation (including accents), CPE parsing, dates, schema, upserts, uniqueness |

## Screenshots

| Alerts | Inventory |
|---|---|
| ![Alerts](docs/alerts.png) | ![Inventory](docs/inventory.png) |

![Run history](docs/runs.png)

Responsive, audited at 360, 390, 768, 1024, 1440 and 1600 px: no horizontal overflow on
any section, the eight-tab bar collapsed into four sections with sub-tabs, tables scroll
inside their own frame, and touch targets are at least 38 px tall.

| Mobile 390 | Tablet 768 |
|---|---|
| ![Mobile](docs/resp-mobile.png) | ![Tablet](docs/resp-tablette.png) |

## Project layout

```
app/
  api.py        FastAPI routes and auth
  pipeline.py   matching, scoring, grouping, cycle
  scoring.py    P0/P1/P2 rules
  ingest.py     KEV, NVD, EPSS, CVE v5 loaders
  osv.py        library advisories
  scheduler.py  internal cron
  notify/       gateway and channels
  db.py         SQLite schema
ui/             React + Vite front end
tests/          pytest suite
```

## The picker: one checkbox per family, never per version

`Oracle` publishes 346 Vulners couples; `microsoft` carries 678 (Office, Windows,
Exchange, Copilot, Azure). A checkbox per raw vendor is unusable, and a checkbox per
version is bookkeeping nobody does.

Gardiave groups the catalogue into **families** (`app/families.py`): a curated table of
regexes maps `vendor + product` onto a readable name — *Microsoft Office*, *Microsoft
Windows*, *PHP*, *Apache HTTP Server* — and everything unmatched falls back to the
canonical vendor with corporate suffixes stripped (`microsoft_corporation` →
*microsoft*). Checking **PHP** writes **72 vendors** into the inventory at once, which is
what you actually want: `php`, `php_group`, FrankenPHP, PHPMailer, the SDKs publishing
under that name.

Measured on the real catalogue: **10,620 families** covering 34,226 couples; the 11
categories split them 1,070 clients / 2,607 web / 4,498 industrial-IoT and so on.

Performance note: computing families live took 38 s per request (34,226 classifications
plus 70 regexes). It is now cached by catalogue size and prewarmed in a background thread
at startup: **0.25 s** on the first request.

## Roadmap

Shipped since the first draft: vendor RSS advisories (8 feeds, CERT-FR included), alert
tracking, manifest import, multi-user accounts, Markdown/PDF export.

Next, roughly by value:

1. **User management screens.** `app/users.py` is complete (PBKDF2, admin/member roles,
   per-team inventory) but there is no page for it, so accounts are created via the API.
2. **Real session auth.** The UI still authenticates with a raw admin token in
   `sessionStorage`. Per-user sessions would make the multi-user model actually usable.
3. **Reverse proxy with TLS.** The container binds to localhost; a Caddy front with
   automatic certificates is the missing production piece.
4. **Ingest the 2025 NVD feed.** The catalogue only covers 2026, so a long-lived product
   with no recent CVE looks cleaner than it is.
5. **Persisted last-seen state** as a complement to the fixed novelty window, so a CVE
   that appears late in an old NVD feed is not silently dropped.
6. **Notifier for Matrix and ntfy**, both self-hostable, for teams that already run one.

Known limits worth stating plainly: no CVSS v4 vectoring on older records, no vendor
version-range parsing beyond CVE v5 `lessThan`, and SQLite is single-writer (fine for a
team, not for a centralised multi-site deployment).
