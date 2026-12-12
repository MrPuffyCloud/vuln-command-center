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
pipeline/knowledge/              hand-written explainer content
pipeline/watchlist.txt           vendor/product keywords to always keep in view
web/index.html                   the dashboard (static; loads data/*.json)
.github/workflows/refresh.yml    2-hourly build + Pages deploy + monthly keep-alive
```

## Learning and engagement features

- **Today in 60 seconds** and a **weekly brief archive** (one entry per ISO week, kept for two years), written from each run's data.
- **Insights**: patterns computed each run (edge-device share of KEV, ransomware share, disclosure-to-exploitation time, weakness of the week, fastest public exploit, unscored share, busiest CVE assigner).
- **Learn**: an original, plain-language explainer library for 52 weakness types (`pipeline/knowledge/weaknesses.json`) plus a glossary (CVE, CNA, CVSS, KEV, EPSS, SSVC, PoC vs weaponized, P1-P4). Explainers are conceptual and defensive only.
- **In each queue row**: the weakness explainer, the severity score decoded into plain words, and a lifecycle timeline (ID reserved, disclosed, first public PoC, added to KEV, CISA triage, deadline).
- **Platform pages** (`#platform-<name>`), **deep links** to any CVE (`#cve-CVE-…`), weakness (`#learn-CWE-…`) or brief (`#brief-2026-W50`) with copy-link buttons.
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
- **Change the schedule:** edit the first `cron` line in `.github/workflows/refresh.yml` (UTC).
- **Change the watch list:** edit `pipeline/watchlist.txt`. This repo is public, so the list is visible.
- **Better NVD coverage:** request a free key at https://nvd.nist.gov/developers/request-an-api-key and
  add it as a repository secret named `NVD_API_KEY` (Settings -> Secrets and variables -> Actions).
  Without it, only 25 unscored records are looked up per run.
- **Failure emails:** GitHub sends them to whoever last edited the schedule; check
  Settings -> Notifications -> Actions on your GitHub account if you don't receive them.
- **"Affects us":** on the dashboard, load a CSV of `vendor,product[,version]`. It is matched in your
  browser and stored only there (localStorage); nothing is uploaded.
- **Ticket export:** "Export CSV for tickets" downloads the current filtered queue with Jira-friendly
  columns (Summary, Priority, Due date, Labels, Description).
- **Run locally:** `python3 pipeline/vulnwatch_pipeline.py site/data [previous_data_dir] && cp web/index.html site/ && python3 -m http.server -d site`

The page shows the last sync time and a countdown to the next one, and flags itself as
stale if data is more than 6 hours old.

Informational only; verify against vendor advisories before acting.
