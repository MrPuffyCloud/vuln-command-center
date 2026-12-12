# Vulnerability command center

A live, industry-wide vulnerability dashboard. Every 3 hours a GitHub Actions job pulls
official public feeds, cross-checks each record, ranks what to fix first, and publishes a
static page to GitHub Pages.

## Sources

| Source | What it adds |
|---|---|
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (via [cisagov/kev-data](https://github.com/cisagov/kev-data)) | Confirmed in-the-wild exploitation, CISA due dates, ransomware use |
| [CVE Program cvelistV5](https://github.com/CVEProject/cvelistV5) | Every new CVE record from every CNA (Microsoft, Linux kernel, Red Hat, Apple, Google, ...) |
| CISA Vulnrichment (ADP container in each CVE record) | Independent SSVC triage: exploitation, automatable, technical impact |
| [FIRST EPSS](https://www.first.org/epss/) | Probability of exploitation in the next 30 days (skipped for a run if unreachable) |

## Validation (per record)

Record exists in the official CVE List and is PUBLISHED (rejected/reserved IDs dropped) ·
assigned by a named CNA · CISA triage present · vendor advisory or patch referenced ·
CNA and CISA CVSS agree within 1.0 · KEV vendor matches the CVE record.
Confidence = share of applicable checks passed.

## Priority

- **P1 Patch now**: in CISA KEV, or CISA SSVC says exploitation is active
- **P2 This week**: public PoC and CVSS 7+; CVSS 9+ and automatable; or EPSS >= 10% and CVSS 7+
- **P3 Plan**: CVSS 7+ with no exploitation signal
- **P4 Monitor**: everything else kept in view

Medium/low new CVEs are screened out unless exploited, EPSS >= 10%, or on the watch list.

## Layout

```
pipeline/vulnwatch_pipeline.py   collector + validator (Python stdlib only)
pipeline/watchlist.txt           vendor/product keywords to always keep in view
web/index.html                   the dashboard (static; loads data/*.json)
.github/workflows/refresh.yml    3-hourly build + Pages deploy + monthly keep-alive
```

## Operating it

- **Refresh now:** Actions tab -> "Refresh and deploy" -> Run workflow.
- **Change the schedule:** edit the first `cron` line in `.github/workflows/refresh.yml` (UTC).
- **Change the watch list:** edit `pipeline/watchlist.txt`. This repo is public, so the list is visible.
- **Run locally:** `python3 pipeline/vulnwatch_pipeline.py site/data && cp web/index.html site/ && python3 -m http.server -d site`

The page shows the last sync time and a countdown to the next one, and flags itself as
stale if data is more than 6 hours old.

Informational only; verify against vendor advisories before acting.
