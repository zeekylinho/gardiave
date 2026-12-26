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
the opposite: **one CVE produces at most one alert**, and only when it is actionable. The
one exception is an alert that gets worse: when a P1 enters KEV it becomes P0 and goes
out again, marked as such.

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
| **Incremental refresh** (NVD `recent` feed, KEV, EPSS, vendor feeds), with the state of each source on screen | done |
| **Family grouping** for the picker (Microsoft Office ≠ Microsoft Windows), in 17 categories | done |
| API: inventory, notify channels, notify test, grouped alerts | done |
| **Installed version** per entry: flaws that do not affect it are dropped, the fix shown is the one for that branch | done |
| React UI: alert triage, inventory picker, settings, run history | done |
| **Channel setup in the UI** (Teams, Slack, Discord, mail) with per-channel test | done |
| **Configurable cycle** (1 min → weekly) + "run now" button | done |
| **Alert tracking** (new / in progress / patched / ignored) | done |
| **Inventory detection** from `requirements.txt`, `package.json`, `composer.json`, `go.mod`, `Gemfile`, CSV | done |
| **Vendor advisories** (CERT-FR, oss-sec, Debian, Ubuntu, Red Hat, WordPress, Python), matched to your scope, no push yet | done |
| **Export** to Markdown and PDF | done |
| **Accounts** (admin and member roles, sessions, who did what) | done |
| **Microsoft Entra ID and Google sign-in** (OpenID Connect) | done, not yet tried on a real tenant |
| **Account requests** from the sign-in screen, approved by an admin | done |
| **Kanban board** and assignment to a colleague | done |
| **Admin dashboard** and audit trail | done |
| **CVE detail page** | done |

## Quick start

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt -c requirements.lock
cp .env.example .env                     # set ADMIN_PASSWORD and SECRET_KEY
.venv/bin/python -m app.cli setup        # database, downloads, ingestion, catalogue
.venv/bin/python -m app.cli serve
```

With Docker (port 8080, bound to localhost only: ports 8000 and 10000 are already in
use on this host):

```bash
sudo docker compose -p gardiave up -d --build
sudo docker compose -p gardiave exec -u gardiave gardiave python -m app.cli setup
curl http://127.0.0.1:8080/health
```

The app process runs as the unprivileged `gardiave` user. The entrypoint starts as root
only to hand `/app/data` over to it.

### Upgrading from 0.2

1. Rebuild, then run `python -m app.cli setup` once in the container. Operating system
   CPEs (FortiOS, Cisco IOS XE, Windows Server) used to be dropped at ingestion, so the
   catalogue has to be rebuilt to contain them.
2. Open *Périmètre*. Families used to be stored as whole vendors. They still work, and a
   button converts them into families. Check the result: conversion is narrower by design.
3. Set `SECRET_KEY`, and `PUBLIC_READ=0` if anyone else can reach the app.

The UI is served by the same container at `/`. The front end is compiled inside the
image (Node stage), so `ui/dist` stays out of git.

## CLI

| Command | Effect |
|---|---|
| `setup` | `init`, `fetch`, `ingest` and `catalog` in a row |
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
flaws: TeamViewer sat at 0.0742 on 2026-12-11. Thresholds start from `.env`
(`EPSS_P0`, `EPSS_P1`, `CVSS_P0`, `CVSS_P1`, `CVE_MATURE_HOURS`) and can be changed in
*Admin > Seuils*, with a preview of how many alerts they would have produced.

CNAs that are not the vendor (GitHub, Patchstack, Wordfence, VulDB...) do not count as a
vendor advisory. The list is `THIRD_PARTY_CNAS` in `app/ingest.py`.

## The novelty gate

Persisting and notifying are two different jobs. `persist()` stores every candidate
above threshold, but only **new** CVEs become alerts: published within
`NEW_WINDOW_HOURS` (default **720 h = 30 days**), newly added to KEV within that window,
or whose EPSS crossed the P0 threshold within it. Everything older stays readable through `/cve/<id>` and the feed, and is never
pushed.

Thirty days, not seven, because a vendor patch wave is a monthly event: a 7-day window
silently drops an advisory three weeks old, which is exactly the case that motivates
the tool. The `deliveries` table keeps one row per alert, priority and channel, so an alert
never reaches the same channel twice at the same priority.

A dependency declared with its exact version is a special case: a known flaw that affects
it is stored and shown even if it is old, but it is never pushed.

Measured on the real database (`php` + `teamviewer`): **16 CVEs above threshold, 8 sent,
8 suppressed**. Sent: the TeamViewer advisory (2026-12-07) and the 7 PHP CVEs of
2026-11-19. Suppressed: `CVE-2012-1823`, `CVE-2019-11043`, `CVE-2024-4577`, PHP2Shell
(2026-10-21) and friends.

## Notification gateway

One contract, several interchangeable channels. A failing channel never blocks the
others. It keeps its own queue and is retried alone at the next cycle.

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

Every configured channel is active, whether it comes from `.env` (`TEAMS_WEBHOOK_URL`,
`SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, the SMTP block) or from the UI. Setting
`NOTIFY_CHANNELS=teams,mail` restricts the ones coming from `.env`. With no channel at all
the gateway falls back to `dryrun`, which logs and never marks an alert as sent. To mute
everything, use `DRY_RUN=1`.

Collection runs around the clock. P1 messages wait for `SCHEDULE_DAYS` / `SCHEDULE_HOURS`;
P0 messages leave immediately unless `PUSH_P0_ANYTIME=0`.

Implementation notes:
- **Same wording everywhere** (`notify/wording.py`): score first, then the technology, what to
  install, and the CVE. Colours follow the CVSS scale. Teams draws the score block, Slack and
  Discord use a coloured bar, mail is HTML with a plain-text version.
- **Teams**: Office 365 Connectors (`webhook.office.com`) were retired in May 2026.
  Gardiave posts an **Adaptive Card** to the Workflows trigger "When a Teams webhook
  request is received". Retries on 429 and 5xx, no retry on 400/404. Cards allow neither
  fonts nor free colours, so the score block is a small PNG (`tools/score_images.py`)
  embedded in the message; the CVSS is repeated as text in case a client hides the picture.
- **Splitting**: messages are cut to fit Slack (50 blocks), Discord (10 embeds, 6,000
  characters) and Teams (28 KB). If a later part fails, only that part is retried.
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
6. Paste it in *Admin > Canaux*, or put it in `.env`:

```bash
TEAMS_WEBHOOK_URL=https://prod-XX.../workflows/...
```

7. Restart and test:

```bash
sudo docker compose -p gardiave up -d
curl -X POST http://127.0.0.1:8080/channels/teams/test -H "X-Admin-Token: $ADMIN_PASSWORD"
```

A `202` from the server means the card was accepted.

## Security

Writes need an account. `admin` signs in with `ADMIN_PASSWORD`; other accounts are created
in *Admin > Comptes*, or requested from the sign-in screen. A request opens nothing until an
admin accepts it; requests share the login rate limit and at most 50 can wait. A member handles alerts and runs cycles, an admin also assigns them,
changes the scope, the channels and the thresholds, and manages accounts. Changing a role or a
password closes that account's sessions. Admin actions are kept in the `audit` table. Sessions live in an `HttpOnly` cookie, only their
hash is stored, and ten failed attempts from one address lock it out for five minutes.
Behind a reverse proxy every user shares the proxy's address, hence the same counter.
Scripts can keep using the `X-Admin-Token` header. If `ADMIN_PASSWORD` is empty, writes
return 503.

`PUBLIC_READ=0` closes reads as well: the inventory and the open alerts are a list of where
to hit. It is the default in `.env.example`; an existing `.env` without the variable keeps
public reads.

### Microsoft Entra ID (Azure AD)

Adds a "Se connecter avec Microsoft" button. Who gets in, and as what, is decided in Azure.

1. Entra admin centre > *App registrations* > *New registration*, accounts in this
   directory only. Redirect URI, type **Web**: `https://<gardiave>/auth/entra/callback`.
   Microsoft requires HTTPS, except for `http://localhost` when testing.
2. *App roles* > create two roles for users and groups, with the values `admin` and `member`.
3. *Certificates & secrets* > new client secret. Copy its **value**, and note when it expires.
4. *Enterprise applications* > the app > *Users and groups*: assign people or groups to a role.
5. In `.env`, then restart:

```bash
PUBLIC_BASE_URL=https://<gardiave>
ENTRA_TENANT_ID=...      # Directory (tenant) ID, the GUID
ENTRA_CLIENT_ID=...      # Application (client) ID
ENTRA_CLIENT_SECRET=...
```

Someone without a role is refused. The Gardiave account is created on first sign-in, and its
role is read again at every sign-in; to cut access at once, delete the account in
*Admin > Comptes* as well, since a session lasts `SESSION_HOURS`. Accounts are matched on the
Entra object ID, never on the e-mail address, so a local account with the same name is not
taken over. `admin` and its password keep working if Entra is down. When a sign-in fails, the
server log carries Microsoft's `AADSTS` code.

### Google

1. Google Cloud console > *APIs & Services* > *Credentials* > *Create OAuth client ID*, type
   **Web application**. Authorised redirect URI: `https://<gardiave>/auth/google/callback`
   (`http://localhost:8080/auth/google/callback` when testing).
2. In `.env`, then restart:

```bash
GOOGLE_CLIENT_ID=...
GOOGLE_CLIENT_SECRET=...
GOOGLE_DOMAIN=example.com   # optional: only this Google Workspace organisation
```

Google carries no role, so a new person lands in *Admin > Comptes* as a request. Without
`GOOGLE_DOMAIN` anyone with a Google account can send one: set it whenever you can. It is
checked against the signed `hd` claim, not the end of the e-mail address.

Webhook URLs and the SMTP password are encrypted in SQLite and never returned by the API.
The key derives from `SECRET_KEY`, or from `ADMIN_PASSWORD` when it is empty, in which case
changing the password unlinks the channels.

The container binds to `127.0.0.1` only. Exposing it publicly should go through a reverse
proxy with TLS, never a direct port mapping. `/cve/{id}` serves the single-page app, so the
Vite build uses an absolute base (`/assets/…`).

## API

Writes require a session or `X-Admin-Token`. Reads too when `PUBLIC_READ=0`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | liveness, and whether the data is fresh |
| GET | `/overview` | scope, sources, channels, last cycle |
| POST | `/login`, `/logout`; GET `/me` | session |
| POST | `/signup` | request an account, pending until an admin accepts |
| GET | `/auth/{entra,google}/login`, `/auth/{entra,google}/callback` | Microsoft and Google sign-in |
| GET | `/api/admin/overview` | admin dashboard: to-do, workload, channels, sources, activity |
| GET / POST | `/users`; PATCH / DELETE `/users/{username}` | accounts, role, password |
| GET / PUT | `/settings`; POST `/settings/preview` | thresholds, hours, SMTP (admin) |
| GET | `/technos?q=` | type-ahead search over the 34,226 `vendor:product` pairs |
| GET | `/categories`, `/categories/{key}` | families grouped by category, with counts |
| GET / PUT | `/inventory` | read / replace the watched families |
| POST | `/inventory/items`, `/inventory/remove`, `/inventory/version` | edit entries |
| POST | `/inventory/convert` | turn 0.2 vendor entries into families |
| POST | `/families/{key}` | toggle a single family |
| GET | `/alerts?grouped=1&status=open` | grouped alert feed |
| GET | `/api/cve/{id}` | one CVE (the JSON route; `/cve/{id}` is the HTML page) |
| GET | `/channels`, POST `/channels/{key}`, DELETE `/channels/{key}` | list, link, unlink a channel (admin) |
| POST | `/channels/{key}/test` | send a real test message |
| GET | `/cycle`, POST `/cycle/schedule`, POST `/cycle/run` | schedule and trigger a cycle |
| GET | `/tracking`, POST `/alerts/status`, `/alerts/{id}/status` | alert tracking, one or several |
| POST | `/alerts/assign` | hand alerts to an account (admin) |
| POST | `/inventory/detect`, `/inventory/import` | parse a manifest, then import it |
| GET | `/advisories`, POST `/advisories/refresh` | vendor advisory feed |
| GET | `/export.md`, `/export.pdf` | report export |
| GET | `/runs` | cycle history |

Interactive schema: `/docs`.

## The UI

Four sections, one URL per screen:

- **Alertes**: triage, most severe first. Take an alert, mark it patched, ignore it with a
  reason, reopen it; every action can be undone from the toast. Filters live in the URL. An empty screen says whether it means "nothing to do", "nothing
  watched" or "sources are stale".
- **Alertes > Kanban**: one card per CVE in four columns (to take, in progress, patched, ignored).
  Drag a card or use its menu; ignoring asks for a reason, and undo gives an alert back to its
  owner. Same URL scheme: `/alertes/kanban`.
- **Périmètre**: *Familles* (one box per family in 17 categories, optional installed version) and *Importer
  un fichier* (`requirements.txt`, `package.json`, `composer.json`, `go.mod`, `Gemfile`,
  or a CSV with `techno` and `version` columns).
- **Journal**: *Avis éditeurs*, flagged when they mention your scope, and *Cycles*.
- **Admin** (admins only): *Vue d'ensemble* (what needs fixing, open alerts by severity,
  workload per person, channels, sources, recent activity), *Comptes*, *Canaux*, *Cycle et
  horaires* (frequency, hours, source health), *Seuils*.

Navy by default, with a light theme one click away (kept per browser). Scores follow the CVSS
scale: red from 9, orange from 7, yellow from 4, light blue below. The alert list is one table
with aligned columns, not a stack of cards; only Kanban tickets are boxes, because they move. Montserrat (OFL) is bundled:
the UI makes no external request.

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
.venv/bin/python -m pytest -q          # 424 tests, no download needed
.venv/bin/python -m coverage run --source=app -m pytest -q
.venv/bin/python -m coverage report    # 85 %, CI fails under 80 %
```

| Suite | What it covers |
|---|---|
| `test_acceptance.py` | real CVE v5 records and real EPSS scores: TeamViewer in P0, the November PHP wave in P1, PHP2Shell in P0 via KEV, idempotence, novelty gate, FrankenPHP excluded from `php` |
| `test_fiabilite.py` | sources that no longer overwrite each other, per-channel delivery, P1 to P0 escalation, night and weekend, failing sources |
| `test_perimetre.py` | families, version verdicts, manifest import, advisories |
| `test_sso.py` | Microsoft and Google sign-in, forged or replayed tokens, account requests |
| `test_categories.py` | picker categories, vendor aliases |
| `test_acces.py` | sessions, roles, rate limit, private read, settings, triage |
| `test_scoring*.py` | every rule at its exact threshold (0.899 vs 0.9, CVSS 10 fresh vs mature), signal combinations, score ordering |
| `test_ingest.py` | NVD gzip and plain feeds, Rejected filtering, CPE extraction, KEV, CVE v5 enrichment, EPSS bulk, catalogue build |
| `test_notify*.py` | grouping, fixed versions, all four channels against a real local HTTP server, retries on 429/500, no retry on 404, one broken channel not blocking others, mail rendering |
| `test_api.py` | every route, auth (401/503/200), pagination, grouping, inventory replacement, OpenAPI |
| `test_osv_scheduler.py` | OSV parsing and normalisation, HIGH floor to P1, scheduler reading the inventory table with env fallback |
| `test_cli.py` | each subcommand, dry-run, persist, backfill |
| `test_util.py`, `test_db.py` | normalisation (including accents), CPE parsing, dates, schema, upserts, uniqueness |

## Screenshots

| Alerts | Scope |
|---|---|
| ![Alerts](docs/alerts.png) | ![Scope](docs/inventory.png) |

| One CVE | Cycles |
|---|---|
| ![CVE](docs/cve.png) | ![Cycles](docs/runs.png) |

![Kanban](docs/kanban.png)

| Slack message | Mail |
|---|---|
| ![Slack](docs/slack-message.png) | ![Mail](docs/mail.png) |

| Admin dashboard | Teams card (Adaptive Cards renderer) |
|---|---|
| ![Admin](docs/admin.png) | ![Teams card](docs/teams-card.png) |

![Light theme](docs/alerts-light.png)

Taken on 2026-12-25 with real KEV and CVE records. The Teams, Slack and mail pictures are local
renderings of the messages Gardiave sends.

Responsive, audited at 360, 390, 768, 1024, 1440 and 1600 px: no horizontal overflow on
any section, tables scroll
inside their own frame, and touch targets are at least 38 px tall.

![Mobile, 390 px](docs/resp-mobile.png)

## Project layout

```
app/
  api.py        FastAPI routes and auth
  pipeline.py   matching, scoring, grouping, cycle
  scoring.py    P0/P1/P2 rules
  ingest.py     KEV, NVD, EPSS, CVE v5 loaders
  osv.py        library advisories
  versions.py   installed version against affected ranges
  auth.py       sessions and roles
  sso.py        Microsoft Entra ID and Google sign-in
  families.py   catalogue grouped into families
  categories.py families grouped into categories
  admin.py      admin dashboard and audit trail
  settings.py   settings editable in the UI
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
Windows*, *PHP*, *Apache HTTP Server*, and everything unmatched falls back to the
canonical vendor with corporate suffixes stripped (`microsoft_corporation` →
*microsoft*).

The inventory stores the family itself (`family:php`), evaluated against each product at
every cycle. A product published next year joins its family on its own, and unchecking
*Microsoft Office* leaves *Microsoft Windows* alone. Families named after a common word are
tied to their vendor: `word_count_plugin` is not Office, Cisco IOS is not Apple iOS.

Families are filed under 17 **categories** (`app/categories.py`), which only organise the
screen and never decide an alert. A known vendor goes where an infrastructure team would look
for it. An unknown one is placed by what its CVE descriptions say ("plugin for WordPress",
"router", "npm package"). On the full 2026 catalogue (38,323 products, 11,458 families) this
takes *Autres éditeurs* from 95 % of the families down to 24 %, nearly all of them
single-product authors. Reading descriptions is approximate: a rare vendor can land in the
wrong category, so the search box looks at names across all of them.

Performance note: classifications are memoised per product and prewarmed in a background
thread at startup, so a refreshed catalogue only computes what is new.

## Roadmap

Shipped since the first draft: vendor RSS advisories (8 feeds, CERT-FR included), alert
tracking, manifest import, multi-user accounts, Markdown/PDF export.

Next, roughly by value:

1. **Push vendor advisories.** CERT-FR alerts that mention the scope are flagged in the UI
   but do not notify yet: alerts are keyed by CVE.
2. **SSVC and exposure in the score.** CISA publishes exploitation, automatability and
   impact in the CVE record; an "exposed to the internet" flag would complete it.
3. **CVE v5 list as the primary source.** Since April 2026 NVD only enriches part of the CVEs.
4. **A scope and channel per team.** `app/users.py` already stores
   per-team inventories, nothing uses them yet.
5. **Reverse proxy with TLS.** The container binds to localhost; a Caddy front with
   automatic certificates is the missing production piece.
6. **Ingest the 2025 NVD feed.** The catalogue only covers 2026, so a long-lived product
   with no recent CVE looks cleaner than it is.

Known limits worth stating plainly: no CVSS v4 vectoring on older records, version
verdicts only for numeric versions (anything else is reported as "to check"), and SQLite is single-writer (fine for a
team, not for a centralised multi-site deployment).
