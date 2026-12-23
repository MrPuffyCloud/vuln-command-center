# Vulnerability command center

A live, industry-wide vulnerability dashboard. Every 2 hours a GitHub Actions job pulls
official public feeds, cross-checks each record, ranks what to fix first, and publishes a
static page to GitHub Pages.

## Sources

| Source | What it adds |
|---|---|
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (via [cisagov/kev-data](https://github.com/cisagov/kev-data)) | Confirmed in-the-wild exploitation, CISA due dates, ransomware use |
| [CVE Program cvelistV5](https://github.com/CVEProject/cvelistV5) | Every new CVE record from every CNA (Microsoft, Linux kernel, Red Hat, Apple, Google, ...) |
| CISA Vulnrichment (ADP container in each CVE record) | Independent SSVC triage: exploitation, automatable, technical impact |
| [FIRST EPSS](https://www.first.org/epss/) | Probability of exploitation in the next 30 days |
| [NIST NVD](https://nvd.nist.gov/) | Scores for records published without one; third opinion for score disputes |
| [Metasploit](https://github.com/rapid7/metasploit-framework), [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates), [Exploit-DB](https://gitlab.com/exploit-database/exploitdb), [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub) | Whether working exploit code or detection templates exist |
| [Ubuntu](https://github.com/canonical/ubuntu-security-notices) and Debian (via [OSV.dev](https://osv.dev)) | Fixed package versions per distro release |
| National agency alerts: [Canadian Centre for Cyber Security](https://www.cyber.gc.ca/en/alerts-advisories), [NCSC (UK)](https://www.ncsc.gov.uk/), [CERT-EU](https://cert.europa.eu/publications/security-advisories), [BSI / CERT-Bund](https://wid.cert-bund.de/) (CSAF index), [CERT-FR](https://www.cert.ssi.gouv.fr/), [JPCERT/CC](https://www.jpcert.or.jp/at/) | Which agencies have warned about each exploited CVE, and how many days before or after CISA. Matched by CVE number from feed text or the alert page (pages cached, fetched once). Australia's ACSC is left out: cyber.gov.au does not answer requests from GitHub's runners |

Every enrichment source is fail-soft: if one is down, the run continues without that signal.

## Validation (per record)

Record exists in the official CVE List and is PUBLISHED (rejected/reserved IDs dropped) ·
assigned by a named CNA · CISA triage present · vendor advisory or patch referenced ·
CNA and CISA CVSS agree within 1.0 · KEV vendor matches the CVE record.
Confidence = share of applicable checks passed.

## Priority

- **P1 Patch now**: in CISA KEV, or CISA SSVC says exploitation is active
- **P2 This week**: CVSS 7+ with public exploit code, a CISA proof-of-concept rating, or EPSS >= 10%; or CVSS 9+ and automatable; or CVSS 9+ with public PoC repositories
- **P3 Plan**: CVSS 7+ with no exploitation signal
- **P4 Monitor**: everything else kept in view

Medium/low new CVEs are screened out unless exploited, weaponized, EPSS >= 10%, or on the watch list.

**Remediation deadlines:** CISA's due date for KEV entries; otherwise 3 / 7 / 30 / 90 days from
disclosure for P1 / P2 / P3 / P4.

## Layout

```
pipeline/vulnwatch_pipeline.py   collector, validator, prioritiser (Python stdlib only)
pipeline/enrich.py               enrichment: NVD, exploit sources, distro fixes
pipeline/state.py                change tracking, deadlines, daily history
pipeline/validate.py             publish gate (row counts, freshness, shape)
pipeline/learn.py                timelines, insights, briefs + archive, RSS, weakness library counts
pipeline/sitegen.py              summary.json for the home page, per-CVE and per-platform shards
pipeline/forecast.py             prediction ledger: logs every early call and grades it against CISA KEV
pipeline/vendors.py              vendor league table from the KEV catalog and CVE publication dates
pipeline/attackmap.py            global attack map data from Cloudflare Radar (needs CLOUDFLARE_RADAR_TOKEN)
pipeline/impact.py               Impact section: SEC 8-K Item 1.05 filings, HHS breach portal, security news and advisories
pipeline/knowledge/              hand-written explainer content
pipeline/watchlist.txt           vendor/product keywords to always keep in view
web/*.html                       nine static pages (see Pages); each loads data/*.json
web/assets/style.css             both looks: Console (default) and Matrix
web/assets/core.js               shared shell: sidebar, search, health pill, look switch, helpers, charts
web/assets/pages.js              one renderer per page, picked by <body data-page>
.github/workflows/refresh.yml    build + Pages deploy; hourly safety-net schedule
.github/workflows/heartbeat.yml  "Refresh timer": starts a refresh every 2 hours and keeps itself running
```

## Pages

| Page | What it holds |
|---|---|
| `index.html` | Dashboard: briefing banner, P1–P4 tiles with day-on-day change, escalations, top of the queue, KEV trend, "Where the risk is" (platforms, vendors, weaknesses), deadlines, data health, watch list, quick actions. Linked views: click a platform, vendor or weakness, or click or drag across KEV weeks, and every panel filters; filters live in the address (`?plat=`, `vendor=`, `cwe=`, `from=`/`to=`) so a view can be shared |
| `queue.html` | Full remediation queue. Filters live in the address (`?q=`, `pri=P1,P2`, `plat=`, `feed=kev`, `flag=overdue|weap|new|mine|inv|fix`, `sort=`), so any view can be shared |
| `cve.html?id=CVE-…` | One vulnerability: what to do, facts, validation, explainer, score decoder, timeline, distro fixes, which national agencies have warned. "Copy summary" puts a plain-text summary on the clipboard; "Copy link" gives the `c/CVE-….html` preview link |
| `attackmap.html` | Full-screen Global Attack Board: origin → target routes of attacks mitigated by Cloudflare, attack level, top origins/targets/routes, click a country to focus (`?layer=l3|l7&range=1d|7d|28d&focus=US`) |
| `threats.html` | Global attack traffic map; "How fast the world warns" (pick an exploited CVE: agencies light up as they publish alerts, replay, each agency's typical response time, most widely warned; `?alert=CVE-…`); ticker, insights, threat map (platform slices, distance = time to deadline, size = EPSS; hover, tap or arrow keys), 72-hour intake, KEV weeks, top vendors, daily trend |
| `impact.html` | Impact: official disclosures (SEC 8-K Item 1.05 filings; HHS healthcare breaches with people affected) and 30 days of headlines from reputable outlets and government advisories, grouped by event with outlet counts, linked to CVEs and vendors. Headlines and links only; no leak-site data; impact numbers only from regulators or quoted from the headline |
| `track.html` | Track record: every early (P1/P2 before KEV) call, logged at the time and graded when CISA confirms exploitation; hits, misses, warning time, better-than-chance check |
| `vendors.html` | Vendor league table: confirmed exploitation per vendor (24 months, all time), days from disclosure to exploitation, share exploited at disclosure, ransomware, repeat weaknesses |
| `platforms.html` / `platform.html?p=` | Blast-radius grid, and one page per platform |
| `briefings.html` | Today's brief, changes since the last sync (`#changes`), weekly archive (`#2026-W50`) |
| `learn.html` | Glossary and the weakness library (`#CWE-79`) |
| `about.html` | Sources, validation, priority and deadline rules, embeddable badge with copy-ready HTML and Markdown, limitations, privacy |

The look switch in the top bar flips between **Console** (default) and **Matrix** (the original control-room look); the choice is kept in the browser. Old single-page links (`index.html#cve-…`, `#platform-…`, `#learn-…`, `#brief-…`) redirect to the new pages.

## Sharing

- Every page carries Open Graph / Twitter tags, so links show a preview card in Slack, Teams, LinkedIn and chat apps. `%SITE%` and `%STAMP%` in the HTML are filled in when the site is assembled.
- `og.jpg` is redrawn every refresh with the headline numbers (Pillow; `web/assets/og-default.jpg` is used if it cannot be drawn).
- `c/CVE-….html`: one tiny page per CVE in view and per KEV entry, with its own title, description and (for P1/P2) its own preview image in `c/img/`; it forwards visitors to `cve.html?id=…`.
- `badge.svg`: "exploited now | N P1 · N overdue", for embedding.
- On phones and tablets, "Copy link" opens the system share sheet.

## Scoring rules are versioned

`priority_of()` in `pipeline/vulnwatch_pipeline.py` is the scoring logic. `pipeline/rules.json` lists every
version with its date, summary and a fingerprint of that function. If the function changes and no new
version is added, the run stops (and the last good data stays up), so every call in the track record
says which rules made it. To change the rules: edit `priority_of()`, then add a version to `rules.json`
with the new fingerprint (works on any Python 3.11+: `python -c "import sys; sys.path.insert(0,'pipeline'); import vulnwatch_pipeline as v; print(v.rules_fingerprint())"`).

## Prediction ledger

`ledger.json` is carried from run to run through the published site, like `history.json`. It can't be
rebuilt, so the validation gate refuses to publish a ledger that restarted or lost more than 20% of its
entries; the last good data stays up instead. Entries that never reach KEV are dropped after 400 days.

## Learning and engagement features

- **Today in 60 seconds** and a **weekly brief archive** (one entry per ISO week, kept for two years), written from each run's data.
- **Insights**: patterns computed each run (edge-device share of KEV, ransomware share, disclosure-to-exploitation time, weakness of the week, fastest public exploit, unscored share, busiest CVE assigner).
- **Learn**: an original, plain-language explainer library for 52 weakness types (`pipeline/knowledge/weaknesses.json`) plus a glossary (CVE, CNA, CVSS, KEV, EPSS, SSVC, PoC vs weaponized, P1-P4). Explainers are conceptual and defensive only.
- **In each queue row**: the weakness explainer, the severity score decoded into plain words, and a lifecycle timeline (ID reserved, disclosed, first public PoC, added to KEV, CISA triage, deadline).
- **Platform pages** and **deep links** to any CVE, weakness or brief, with copy-link buttons.
- **Since your last visit**: the browser remembers your last visit (localStorage) and highlights what appeared since.
- **RSS**: `feed.xml` with newly exploited vulnerabilities and weekly briefs.

To add or edit an explainer, edit `pipeline/knowledge/weaknesses.json`; the next run publishes it.

## Reliability

Each run downloads the previously published data from the live site. That gives change
tracking ("new since last sync"), first-seen dates and the daily history without committing
data to the repo. If a source breaks or the new build fails validation, the last good data is
republished marked as degraded and the run fails, so GitHub emails you.

## Operating it

- **Refresh now:** Actions tab -> "Refresh and deploy" -> Run workflow.
- **How refreshes are timed:** GitHub's own cron schedule is best effort and skipped most slots on
  this repo, so the "Refresh timer" workflow is the clock. One timer run lasts about 5h20m, starts
  "Refresh and deploy" at every odd UTC hour (even hour Eastern Standard Time), then starts the next
  timer run. The `cron` in `refresh.yml` is a safety net: twice an hour it restarts the timer if it
  has stopped, and refreshes only if the published data is more than 2h15m old. The timer also keeps
  the safety-net schedule from being disabled after 60 quiet days.
- **Start or restart the timer:** Actions tab -> "Refresh timer" -> Run workflow. To stop it, disable
  the "Refresh timer" workflow and cancel its running run.
- **Change the refresh interval:** edit the odd-hour rule in `.github/workflows/heartbeat.yml`.
- **Change the watch list:** edit `pipeline/watchlist.txt`. This repo is public, so the list is visible.
- **Better NVD coverage:** request a free key at https://nvd.nist.gov/developers/request-an-api-key and
  add it as a repository secret named `NVD_API_KEY` (Settings -> Secrets and variables -> Actions).
  Without it, only 25 unscored records are looked up per run.
- **Attack map:** needs a free Cloudflare API token with the "Read Cloudflare Radar data" policy, stored as the
  repository secret `CLOUDFLARE_RADAR_TOKEN`. Radar data is licensed CC BY-NC 4.0 (non-commercial).
  The map appears on the Threat intelligence page, full screen at `attackmap.html`, and as the backdrop of the
  homepage briefing banner (top 9 routes of the last 24 h). Without current data the banner shows as before.
- **SEC requests:** SEC asks automated tools to identify themselves. Optionally add a repository secret
  `SEC_USER_AGENT` such as `Your Name your@email.com`; without it a generic identifier is sent.
- **Failure emails:** GitHub sends them to whoever last edited the schedule; check
  Settings -> Notifications -> Actions on your GitHub account if you don't receive them.
- **"Affects us":** on the dashboard, load a CSV of `vendor,product[,version]`. It is matched in your
  browser and stored only there (localStorage); nothing is uploaded.
- **Ticket export:** "Export CSV for tickets" downloads the current filtered queue with Jira-friendly
  columns (Summary, Priority, Due date, Labels, Description).
- **Run locally:** `python3 pipeline/vulnwatch_pipeline.py site/data [previous_data_dir] && cp -r web/* site/ && mv site/data/feed.xml site/ && python3 -m http.server -d site`

The page shows the last sync time and a countdown to the next one, and flags itself as
stale if data is more than 6 hours old.

Informational only; verify against vendor advisories before acting.
