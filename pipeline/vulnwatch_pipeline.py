#!/usr/bin/env python3
"""Vulnerability command center ingest + validation pipeline.

Sources (official, machine-readable):
  * CISA Known Exploited Vulnerabilities catalog  - github.com/cisagov/kev-data (CISA's own mirror)
  * CVE Program official CVE List (CVE JSON 5)      - github.com/CVEProject/cvelistV5
      - CNA container: the vendor/researcher-assigned record
      - CISA ADP container (Vulnrichment): independent SSVC + CVSS enrichment
Outputs (into OUT dir):
  vulns.json        one row per CVE: new CVE records (last WINDOW_H hours) + KEV adds (last KEV_DAYS days)
  kev_catalog.json  full KEV catalog, slim columns (trend + vendor views)
  feed_health.json  one row per source: records, freshness, validation pass rates
  intake.json       new CVE records per hour by severity (before screening)
Optional enrichment (fail-soft; skipped if the host is unreachable): see enrich.py
  FIRST EPSS, NIST NVD, Metasploit, Nuclei, Exploit-DB, PoC-in-GitHub, Ubuntu + Debian (OSV)
usage: vulnwatch_pipeline.py OUT_DIR [PREVIOUS_RUN_DIR]
Watch list: one vendor/product keyword per line in watchlist.txt next to this script
(or the WATCHLIST_FILE env var). Lines starting with # are ignored.
Each file is {"generated": <UTC ISO time>, "rows": [...]}.
"""
import json, os, re, sys, time, datetime as dt, urllib.request
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import enrich, state, learn, sitegen  # noqa: E402
import forecast, vendors, impact, attackmap, alerts
import share as sharegen

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
DELTA_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json"
RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{y}/{b}xxx/{id}.json"
WINDOW_H = int(os.environ.get("WINDOW_H", 72))
KEV_DAYS = int(os.environ.get("KEV_DAYS", 30))
OUT = sys.argv[1] if len(sys.argv) > 1 else "out"
PREV = sys.argv[2] if len(sys.argv) > 2 else ""
EPSS_API = "https://api.first.org/data/v1/epss?cve={ids}"

def load_watch():
    f = os.environ.get("WATCHLIST_FILE") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "watchlist.txt")
    try:
        return [l.strip().lower() for l in open(f) if l.strip() and not l.strip().startswith("#")]
    except OSError:
        return ["microsoft", "linux", "red hat", "apache", "openssl", "cisco", "fortinet", "palo alto", "vmware"]

WATCH = load_watch()

CWE_FIX = {
    "CWE-79": "Upgrade; meanwhile enforce output encoding/CSP and WAF XSS rules.",
    "CWE-89": "Upgrade; meanwhile apply WAF SQLi rules and restrict DB account privileges.",
    "CWE-22": "Upgrade; meanwhile block traversal sequences at the proxy/WAF and restrict file-system permissions.",
    "CWE-78": "Upgrade; meanwhile restrict access to the affected interface and monitor for spawned shells.",
    "CWE-77": "Upgrade; meanwhile restrict access to the affected interface and monitor for spawned processes.",
    "CWE-94": "Upgrade; meanwhile restrict network exposure of the component and monitor for code execution.",
    "CWE-287": "Upgrade; meanwhile remove management interfaces from the internet and enforce MFA/IP allow-lists.",
    "CWE-306": "Upgrade; meanwhile remove the interface from untrusted networks and require authentication at a proxy.",
    "CWE-862": "Upgrade; meanwhile restrict access to the affected endpoints and review access logs.",
    "CWE-863": "Upgrade; meanwhile restrict access to the affected endpoints and review access logs.",
    "CWE-502": "Upgrade; meanwhile block untrusted serialized input and restrict network exposure.",
    "CWE-918": "Upgrade; meanwhile restrict egress from the host and block metadata endpoints (169.254.169.254).",
    "CWE-434": "Upgrade; meanwhile restrict upload endpoints and block execution in upload directories.",
    "CWE-787": "Upgrade; memory corruption - prioritise internet-facing and multi-user hosts.",
    "CWE-416": "Upgrade; memory corruption - prioritise internet-facing and multi-user hosts.",
    "CWE-120": "Upgrade; memory corruption - prioritise internet-facing and multi-user hosts.",
    "CWE-352": "Upgrade; meanwhile enforce SameSite cookies and CSRF tokens at the proxy where possible.",
    "CWE-798": "Upgrade and rotate any hard-coded or default credentials immediately.",
    "CWE-200": "Upgrade; meanwhile restrict access and rotate any secrets that may have been exposed.",
    "CWE-400": "Upgrade; meanwhile apply rate limits and resource quotas in front of the service.",
}

PLATFORMS = [  # (platform, vendor/product keywords, CNA short names) - first match wins
    ("Browsers", ["chrome", "chromium", "firefox", "thunderbird", "safari", "webkit", "edge chromium"], ["Chrome", "mozilla"]),
    ("Windows & Microsoft", ["microsoft", "windows"], ["microsoft"]),
    ("Linux kernel", ["linux kernel"], ["Linux"]),
    ("Linux distributions", ["red hat", "redhat", "canonical", "ubuntu", "debian", "suse", "opensuse", "almalinux",
                             "rocky linux", "fedora", "amazon linux", "oracle linux", "gentoo", "alpine linux", "openshift"],
     ["redhat", "redhat-cnalr", "canonical", "debian", "suse", "fedora", "openEuler", "OpenAnolis"]),
    ("Apple", ["apple", "macos", "ios", "ipados"], ["apple"]),
    ("Android & mobile", ["android", "samsung", "qualcomm", "mediatek", "unisoc", "xiaomi", "huawei"],
     ["google_android", "qualcomm", "Samsung Mobile", "MediaTek", "Unisoc", "Xiaomi", "huawei"]),
    ("Network & edge devices", ["cisco", "fortinet", "fortios", "palo alto", "juniper", "sonicwall", "ivanti", "netscaler",
                                "citrix", "f5", "big-ip", "check point", "zyxel", "d-link", "tp-link", "netgear", "mikrotik",
                                "ubiquiti", "sophos", "watchguard", "arista", "tenda", "totolink", "draytek", "hpe", "aruba",
                                "session smart", "inhand", "adtran", "devolutions", "n able", "synology", "qnap", "router", "firewall", "vpn"],
     ["cisco", "fortinet", "palo_alto", "juniper", "sonicwall", "ivanti", "NetScaler", "citrix", "f5", "checkpoint",
      "Zyxel", "WatchGuard", "Arista", "synology", "qnap", "hpe", "Sophos", "TPLink"]),
    ("Virtualization, cloud & containers", ["vmware", "esxi", "vcenter", "kubernetes", "docker", "containerd", "hashicorp",
                                            "nutanix", "proxmox", "xen", "qemu", "openstack"], ["vmware", "kubernetes", "HashiCorp", "Docker", "XEN"]),
    ("Industrial & OT", ["siemens", "schneider", "rockwell", "abb", "danfoss", "hitachi energy", "mitsubishi electric",
                         "honeywell", "emerson", "yokogawa", "omron", "scada", "plc"],
     ["siemens", "schneider", "Rockwell", "ABB", "Hitachi Energy", "Mitsubishi", "icscert", "Nozomi", "CERTVDE"]),
    ("WordPress & web CMS", ["wordpress", "drupal", "joomla", "woocommerce", "elementor"], ["Wordfence", "Patchstack", "WPScan", "drupal", "Joomla"]),
    ("Enterprise software", ["oracle", "sap", "ibm", "adobe", "atlassian", "salesforce", "servicenow", "hitachi", "dell",
                             "hp ", "nvidia", "intel", "amd", "lenovo", "veeam", "solarwinds", "progress", "sitecore", "papercut", "openemr", "zimbra", "manageengine", "zoho"],
     ["oracle", "sap", "ibm", "adobe", "atlassian", "Hitachi", "dell", "hp", "nvidia", "intel", "AMD", "lenovo", "Veeam", "SolarWinds", "Progress"]),
    ("Open-source libraries", ["apache", "openssl", "nginx", "postgres", "mongodb", "node.js", "python", "golang", "rust",
                               "npm", "pypi", "maven", "jenkins", "gitlab", "grafana"],
     ["GitHub_M", "apache", "openssl", "PostgreSQL", "mongodb", "EEF", "CPANSec", "Go", "GitLab", "Grafana", "jenkins", "PSF"]),
]

def platform_of(vendor, product, assigner):
    t = " " + norm(f"{vendor} {product}") + " "
    for name, kws, cnas in PLATFORMS:
        if any((" " + norm(k).strip() + " ") in t or (len(k) > 4 and norm(k).strip() in t) for k in kws):
            return name
    for name, kws, cnas in PLATFORMS:
        if assigner in cnas:
            return name
    return "Other vendors"

def get(url, tries=3):
    for i in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                return json.loads(r.read())
        except Exception:
            if i == tries - 1:
                return None
            time.sleep(1 + i)

def epss_for(ids):
    """Return {cve: (score, percentile)} from FIRST EPSS; {} if unreachable."""
    out, ids = {}, sorted(ids)
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        j = get(EPSS_API.format(ids=",".join(chunk)) + "&limit=100", tries=2)
        if j is None:
            if i == 0:
                return {}
            continue
        for e in j.get("data", []) or []:
            try:
                out[e["cve"]] = (float(e["epss"]), float(e["percentile"]))
            except (KeyError, ValueError, TypeError):
                pass
    return out

def raw_url(cid):
    _, y, n = cid.split("-")
    return RAW.format(y=y, b=n[:-3] or "0", id=cid)

def cvss_of(metrics):
    best = None
    for m in metrics or []:
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            if k in m and isinstance(m[k], dict) and m[k].get("baseScore") is not None:
                s = float(m[k]["baseScore"])
                v = k.replace("cvssV", "").replace("_", ".")
                if best is None or k == "cvssV3_1" and best[1] != "3.1":
                    best = (s, v, m[k].get("vectorString", ""))
    return best

def sev(s):
    if s is None: return "Unscored"
    return "Critical" if s >= 9 else "High" if s >= 7 else "Medium" if s >= 4 else "Low"

def norm(s):
    return re.sub(r"[^a-z0-9 ]", " ", (s or "").lower())

def parse(rec, kev=None):
    meta = rec.get("cveMetadata", {})
    cna = rec.get("containers", {}).get("cna", {})
    adps = rec.get("containers", {}).get("adp", []) or []
    cisa = next((a for a in adps if a.get("providerMetadata", {}).get("shortName") == "CISA-ADP"), None)
    cid = meta.get("cveId")
    title = cna.get("title") or ""
    desc = next((d.get("value", "") for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), "")
    aff = cna.get("affected", []) or []
    vendor = (aff[0].get("vendor") if aff else "") or ""
    product = (aff[0].get("product") if aff else "") or ""
    fixed = ""
    for a in aff:
        for v in a.get("versions", []) or []:
            if v.get("status") == "affected" and v.get("lessThan") and v["lessThan"] not in ("*", "unspecified"):
                fixed = v["lessThan"]
        for v in a.get("versions", []) or []:
            if v.get("status") == "unaffected" and v.get("version") and not fixed and v["version"] not in ("0", "*"):
                fixed = v["version"]
    cwe = ""
    for p in cna.get("problemTypes", []) or []:
        for d in p.get("descriptions", []) or []:
            if d.get("cweId"): cwe = d["cweId"]; break
    if not cwe and cisa:
        for p in cisa.get("problemTypes", []) or []:
            for d in p.get("descriptions", []) or []:
                if d.get("cweId"): cwe = d["cweId"]; break
    c_cna = cvss_of(cna.get("metrics"))
    c_adp = cvss_of(cisa.get("metrics")) if cisa else None
    ssvc = {}
    if cisa:
        for m in cisa.get("metrics", []) or []:
            o = m.get("other", {})
            if o.get("type") == "ssvc":
                for opt in o.get("content", {}).get("options", []) or []:
                    for k, v in opt.items(): ssvc[k.lower()] = str(v).lower()
    refs = cna.get("references", []) or []
    adv = ""
    for r in refs:
        t = r.get("tags", []) or []
        if "vendor-advisory" in t or "patch" in t: adv = r.get("url", ""); break
    vtok = [w for w in norm(vendor).split() if len(w) > 2]
    if not adv:
        for r in refs:
            u = r.get("url", "").lower()
            if any(w in u for w in vtok): adv = r.get("url", ""); break
    if not adv and refs: adv = refs[0].get("url", "")
    score = (c_cna or c_adp or (None,))[0]

    # ---- validation (authenticity + accuracy) ----
    checks = {
        "chk_in_cve_list": True,  # record was retrieved from the official CVE List
        "chk_published": meta.get("state") == "PUBLISHED",
        "chk_named_cna": bool(meta.get("assignerShortName")),
        "chk_cisa_enriched": cisa is not None,
        "chk_vendor_ref": any(("vendor-advisory" in (r.get("tags") or []) or "patch" in (r.get("tags") or [])
                               or any(w in r.get("url", "").lower() for w in vtok)) for r in refs),
    }
    if c_cna and c_adp:
        checks["chk_score_agrees"] = abs(c_cna[0] - c_adp[0]) <= 1.0
    if kev:
        kv = set(w for w in norm(kev["vendorProject"]).split() if len(w) > 2)
        cv = set(w for a in aff for w in norm(a.get("vendor", "") + " " + a.get("product", "")).split() if len(w) > 2)
        checks["chk_kev_matches"] = bool(kv & cv) or not cv
    conf = round(100 * sum(checks.values()) / len(checks))
    if not checks["chk_published"]: conf = 0

    # ---- prioritisation ----
    expl = "active" if kev else ssvc.get("exploitation", "")
    auto = ssvc.get("automatable", "")
    s = score or 0
    if kev or expl == "active": pr = "P1"
    elif (expl == "poc" and s >= 7) or (s >= 9 and auto == "yes"): pr = "P2"
    elif s >= 7: pr = "P3"
    else: pr = "P4"
    pscore = min(100, round(s * 6 + (40 if expl == "active" else 15 if expl == "poc" else 0)
                            + (8 if auto == "yes" else 0) + (6 if ssvc.get("technical impact") == "total" else 0)))

    # ---- remediation ----
    if kev:
        due = kev["dueDate"]
        act = f"Actively exploited (CISA KEV). Patch or mitigate per vendor guidance by {due}"
        if kev.get("knownRansomwareCampaignUse") == "Known": act += "; used in ransomware campaigns"
        act += ". If no fix is available, isolate or discontinue the product."
    else:
        act = (f"Upgrade {product or 'the affected product'} to {fixed} or later." if fixed else
               "Apply the vendor fix referenced in the advisory.")
        tip = CWE_FIX.get(cwe, "").split("; ", 1)
        if len(tip) == 2: act += " " + tip[1][0].upper() + tip[1][1:]
        elif tip[0]: act += " " + tip[0].replace("Upgrade and ", "Also ")
        if pr == "P1": act = "Exploitation reported (CISA SSVC). " + act
    w = norm(f"{vendor} {product} {kev['vendorProject'] if kev else ''} {kev['product'] if kev else ''}")
    row = {
        "cve": cid,
        "feed": "CISA KEV" if kev else "CVE List",
        "title": (kev["vulnerabilityName"] if kev else title or desc[:110])[:140],
        "summary": (kev["shortDescription"] if kev else desc)[:160],
        "vendor": (kev["vendorProject"] if kev else vendor)[:60],
        "product": (kev["product"] if kev else product)[:60],
        "assigner": meta.get("assignerShortName", ""),
        "published": (meta.get("datePublished") or "")[:19] + ("Z" if meta.get("datePublished") else ""),
        "kev_added": kev["dateAdded"] if kev else "",
        "kev_due": kev["dueDate"] if kev else "",
        "ransomware": (kev or {}).get("knownRansomwareCampaignUse", ""),
        "cvss": score,
        "cvss_cna": c_cna[0] if c_cna else None,
        "cvss_cisa": c_adp[0] if c_adp else None,
        "cvss_version": (c_cna or c_adp or (None, ""))[1],
        "cvss_vector": (c_cna or c_adp or (None, "", ""))[2],
        "reserved": (meta.get("dateReserved") or "")[:10],
        "cisa_triaged": ((cisa or {}).get("providerMetadata", {}).get("dateUpdated") or "")[:10],
        "severity": sev(score),
        "cwe": cwe or ((kev or {}).get("cwes") or [""])[0],
        "exploitation": expl or "unknown",
        "automatable": auto or "unknown",
        "impact": ssvc.get("technical impact", "unknown"),
        "priority": pr,
        "priority_score": pscore,
        "confidence": conf,
        "checks_passed": sum(checks.values()),
        "checks_total": len(checks),
        "watchlist": any(k in w for k in WATCH),
        "platform": platform_of(kev["vendorProject"] if kev else vendor, kev["product"] if kev else product,
                                meta.get("assignerShortName", "")),
        "fix_version": fixed,
        "action": act,
        "advisory": adv,
    }
    for k in ("chk_in_cve_list", "chk_published", "chk_named_cna", "chk_cisa_enriched", "chk_vendor_ref",
              "chk_score_agrees", "chk_kev_matches"):
        row[k] = "pass" if checks.get(k) is True else "fail" if k in checks else "n/a"
    return row

def main():
    os.makedirs(OUT, exist_ok=True)
    rules = load_rules()
    rv = rules["versions"][-1]["version"]
    now = dt.datetime.now(dt.timezone.utc)
    kev = get(KEV_URL); delta = get(DELTA_URL)
    if not kev or not delta: sys.exit("source fetch failed")
    kev_by = {v["cveID"]: v for v in kev["vulnerabilities"]}
    cut = now - dt.timedelta(hours=WINDOW_H)
    new_ids = {}
    for d in delta:
        for n in d.get("new", []) or []:
            t = dt.datetime.fromisoformat(n["dateUpdated"].replace("Z", "+00:00"))
            if t >= cut: new_ids[n["cveId"]] = n["githubLink"]
    kcut = (now - dt.timedelta(days=KEV_DAYS)).date().isoformat()
    kev_recent = [v["cveID"] for v in kev["vulnerabilities"] if v["dateAdded"] >= kcut]
    ids = {i: new_ids.get(i) or raw_url(i) for i in set(new_ids) | set(kev_recent)}
    with ThreadPoolExecutor(32) as ex:
        recs = dict(zip(ids, ex.map(get, ids.values())))
    rows, missing = [], []
    for cid, rec in recs.items():
        k = kev_by.get(cid)
        if rec is None:
            missing.append(cid)
            if k:  # KEV entry with no retrievable CVE record: keep it, flag it
                rows.append({"cve": cid, "feed": "CISA KEV", "title": k["vulnerabilityName"], "summary": k["shortDescription"][:260],
                             "vendor": k["vendorProject"], "product": k["product"], "assigner": "", "published": "",
                             "kev_added": k["dateAdded"], "kev_due": k["dueDate"], "ransomware": k["knownRansomwareCampaignUse"],
                             "cvss": None, "cvss_cna": None, "cvss_cisa": None, "cvss_version": "", "cvss_vector": "", "reserved": "", "cisa_triaged": "", "severity": "Unscored",
                             "cwe": (k.get("cwes") or [""])[0], "exploitation": "active", "automatable": "unknown",
                             "impact": "unknown", "priority": "P1", "priority_score": 40, "confidence": 0,
                             "checks_passed": 0, "checks_total": 1, "watchlist": False,
                             "platform": platform_of(k["vendorProject"], k["product"], ""), "fix_version": "",
                             "action": f"Actively exploited (CISA KEV). Patch or mitigate by {k['dueDate']}. CVE record not yet retrievable - verify manually.",
                             "advisory": "",
                             "chk_in_cve_list": "fail", "chk_published": "n/a", "chk_named_cna": "n/a", "chk_cisa_enriched": "n/a",
                             "chk_vendor_ref": "n/a", "chk_score_agrees": "n/a", "chk_kev_matches": "n/a"})
            continue
        if rec.get("cveMetadata", {}).get("state") != "PUBLISHED": continue  # rejected/reserved: drop
        rows.append(parse(rec, k))
    # ---- enrichment (each source fail-soft) ----
    notes = []
    ep = epss_for([r["cve"] for r in rows if r.get("cve")])
    notes.append(f"FIRST EPSS: {len(ep)} CVEs scored" if ep else "FIRST EPSS: unreachable")
    msf, n1 = enrich.metasploit(); nuc, n2 = enrich.nuclei(); edb, n3 = enrich.exploitdb()
    notes += [n1, n2, n3]
    for r in rows:
        sc, pc = ep.get(r["cve"], (None, None))
        r["epss"] = round(sc, 4) if sc is not None else None
        r["epss_pct"] = round(pc, 4) if pc is not None else None
        r["msf_modules"] = len(msf.get(r["cve"], []))
        r["nuclei"] = r["cve"] in nuc
        r["exploitdb"] = edb.get(r["cve"], 0)
        r["weaponized"] = bool(r["msf_modules"] or r["nuclei"] or r["exploitdb"])
    # intake timeline over ALL new records (before filtering), per hour
    hrs = {}
    for r in rows:
        if r["feed"] != "CVE List" or not r["published"]: continue
        h = r["published"][:13] + ":00:00Z"
        e = hrs.setdefault(h, {"hour": h, "total": 0, "critical": 0, "high": 0, "medium_low": 0, "unscored": 0})
        e["total"] += 1
        e[{"Critical": "critical", "High": "high", "Unscored": "unscored"}.get(r["severity"], "medium_low")] += 1
    hcut = (now - dt.timedelta(hours=WINDOW_H)).isoformat()[:13]
    intake = sorted((v for k, v in hrs.items() if k >= hcut), key=lambda e: e["hour"])
    n_all = len(rows)
    # keep the actionable set
    rows = [r for r in rows if r["feed"] == "CISA KEV" or r["severity"] in ("Critical", "High", "Unscored")
            or r["exploitation"] in ("poc", "active") or r["watchlist"] or (r.get("epss") or 0) >= 0.10 or r["weaponized"]]
    # per-CVE lookups only for what is kept
    poc, n4 = enrich.poc_in_github([r["cve"] for r in rows]); notes.append(n4)
    unscored = sorted((r for r in rows if r["cvss"] is None), key=lambda r: (r["feed"] != "CISA KEV", r["cve"]))
    nvd, n5, nvd_cache = enrich.nvd_scores([r["cve"] for r in unscored], state.load_prev(PREV, "nvd_cache.json"), now.date().isoformat())
    notes.append(n5)
    linuxish = ("Linux kernel", "Linux distributions", "Open-source libraries")
    dids = [r["cve"] for r in rows if r.get("platform") in linuxish or r["feed"] == "CISA KEV"]
    dfx, n6 = enrich.distro_fixes(dids); notes.append(n6)
    for r in rows:
        pv = poc.get(r["cve"])
        r["poc_repos"], r["poc_first"] = (pv if isinstance(pv, tuple) else (0, None))
        if r["cve"] in nvd:
            r["cvss_nvd"], v = nvd[r["cve"]]
            if r["cvss"] is None:
                r["cvss"], r["cvss_version"], r["severity"] = r["cvss_nvd"], v, sev(r["cvss_nvd"])
        else:
            r["cvss_nvd"] = None
        r["distro_fixes"] = dfx.get(r["cve"], [])[:24]
        finalize(r)
    rows.sort(key=lambda r: (r["priority"], -r["priority_score"], r["kev_added"] and -int(r["kev_added"].replace("-", "")) or 0, r["cve"]))
    stamp = now.isoformat(timespec="seconds").replace("+00:00", "Z")
    # ---- run-to-run state ----
    prev_v = state.load_prev(PREV, "vulns.json")
    changes = state.apply_state(rows, prev_v, stamp)
    history = state.update_history(state.load_prev(PREV, "history.json"), rows, intake, stamp)
    dump = lambda name, obj: json.dump(obj, open(f"{OUT}/{name}", "w"), separators=(",", ":"))
    ledger = forecast.update(state.load_prev(PREV, "ledger.json"), rows, kev_by, stamp, rv)
    forecast.annotate(rows, ledger)
    vendor_names = {v["vendorProject"].strip() for v in kev["vulnerabilities"]} - {"Multiple", "Unknown", "Multiple Vendors"}
    imp, n8 = impact.build(lambda u, headers=None: enrich.fetch(u, tries=2, timeout=40, headers=headers),
                           lambda u: enrich.fetch(u, tries=2, timeout=40, headers=impact.BROWSER_UA, raw=True),
                           now, state.load_prev(PREV, "impact.json"), vendor_names)
    notes += n8
    impact.annotate_rows(rows, imp)
    track = forecast.metrics(ledger, stamp)
    learn.add_timelines(rows)
    dump("vulns.json", {"generated": stamp, "rows": rows})
    cat = [{"cve": v["cveID"], "vendor": v["vendorProject"], "product": v["product"], "added": v["dateAdded"],
            "due": v["dueDate"], "ransomware": v["knownRansomwareCampaignUse"], "cwe": (v.get("cwes") or [""])[0],
            "platform": platform_of(v["vendorProject"], v["product"], "")}
           for v in kev["vulnerabilities"]]
    dump("kev_catalog.json", {"generated": stamp, "rows": cat})
    pub, n7 = vendors.published_dates([k["cve"] for k in cat], state.load_prev(PREV, "kev_published.json"), rows, get, raw_url)
    notes.append(n7)
    dump("kev_published.json", {"generated": stamp, "map": pub})
    dump("nvd_cache.json", nvd_cache)
    lg = vendors.league(cat, pub, stamp)
    for v in lg["rows"]:
        hits = [st for st in imp["stories"] if v["vendor"] in st.get("vendors", [])]
        v["news"] = [{"title": st["title"], "link": st["articles"][0]["link"], "source": st["articles"][0]["source"],
                      "date": st["last"], "kind": st["kind"], "outlets": st["outlets"]} for st in hits[:4]]
        v["news_count"] = len(hits)
    dump("vendors.json", lg)
    dump("impact.json", imp)
    am, n9 = attackmap.build(stamp, state.load_prev(PREV, "attackmap.json"))
    notes.append(n9)
    dump("attackmap.json", am)
    al, al_state, n10 = alerts.build(lambda u: enrich.fetch(u, tries=2, timeout=40, headers=impact.BROWSER_UA, raw=True),
                                     state.load_prev(PREV, "alerts_state.json"), kev, stamp, now)
    notes.append(n10)
    dump("alerts.json", al)
    dump("alerts_state.json", al_state)
    dump("ledger.json", ledger)
    dump("track.json", track)
    dump("rules.json", {"generated": stamp, **rules})
    lib = sitegen.add_examples(learn.weakness_library(rows, cat, stamp), rows)
    ins = learn.insights(rows, cat, lib, stamp)
    br = learn.brief(rows, changes, ins, lib, stamp)
    archive = learn.update_archive(state.load_prev(PREV, "briefs.json"), br)
    dump("weaknesses.json", lib)
    dump("insights.json", ins)
    dump("brief.json", br)
    dump("briefs.json", archive)
    summ = sitegen.summary(rows, cat, history, changes, WATCH, stamp)
    summ["counts"]["new_72h"] = len(new_ids)
    summ["track"] = {"started": track["started"], **track["counts"], "recall": track["recall"], "lead_median": track["lead_median"]}
    dump("summary.json", summ)
    sitegen.shards(rows, cat, OUT, stamp, lib)
    site_url = os.environ.get("SITE_URL") or "https://mrpuffycloud.github.io/vuln-command-center/"
    open(f"{OUT}/feed.xml", "w").write(learn.rss(rows, archive, site_url, stamp))
    try:
        notes.append(sharegen.build(os.path.dirname(os.path.abspath(OUT)), rows, cat, summ["counts"], site_url, stamp))
    except Exception as e:  # previews are optional; never fail the refresh over them
        notes.append(f"Share: failed ({type(e).__name__}: {e})")
    cl = [r for r in rows if r["feed"] == "CVE List"]
    kv = [r for r in rows if r["feed"] == "CISA KEV"]
    pct = lambda xs, k: round(100 * sum(1 for r in xs if r[k] == "pass") / max(1, sum(1 for r in xs if r[k] != "n/a")))
    share = lambda f: round(100 * sum(1 for r in rows if f(r)) / max(1, len(rows)))
    health = [
        {"source": "CISA KEV catalog", "authority": "CISA (US gov)", "records": kev["count"],
         "source_updated": kev["dateReleased"][:19] + "Z", "in_view": len(kv), "validated_pct": pct(kv, "chk_in_cve_list"),
         "check": "Every KEV entry resolves to a published CVE record", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
        {"source": "CVE List (CNA records)", "authority": "CVE Program", "records": len(new_ids),
         "source_updated": max((d["fetchTime"] for d in delta), default="")[:19] + "Z", "in_view": len(cl),
         "validated_pct": pct(cl, "chk_named_cna"), "check": f"Named CNA, PUBLISHED state; {n_all - len(rows)} low-signal records screened out",
         "url": "https://github.com/CVEProject/cvelistV5"},
        {"source": "CISA Vulnrichment (ADP)", "authority": "CISA (US gov)", "records": sum(1 for r in rows if r["chk_cisa_enriched"] == "pass"),
         "source_updated": stamp, "in_view": sum(1 for r in rows if r["chk_cisa_enriched"] == "pass"),
         "validated_pct": share(lambda r: r["chk_cisa_enriched"] == "pass"), "check": "Records with an independent CISA SSVC decision",
         "url": "https://github.com/cisagov/vulnrichment"},
        {"source": "FIRST EPSS", "authority": "FIRST.org", "records": len(ep), "source_updated": stamp if ep else "",
         "in_view": sum(1 for r in rows if r.get("epss") is not None), "validated_pct": share(lambda r: r.get("epss") is not None),
         "check": "Records with a 30-day exploitation probability" if ep else "Unreachable this run", "url": "https://www.first.org/epss/"},
        {"source": "NIST NVD", "authority": "NIST (US gov)", "records": len(nvd), "source_updated": stamp if nvd else "",
         "in_view": sum(1 for r in rows if r.get("cvss_nvd") is not None), "validated_pct": share(lambda r: r["cvss"] is not None),
         "check": n5.replace("NVD: ", "Unscored records: "), "url": "https://nvd.nist.gov/"},
        {"source": "Exploit availability", "authority": "Metasploit, Nuclei, Exploit-DB, PoC-in-GitHub",
         "records": len(msf) + len(nuc) + len(edb), "source_updated": stamp, "in_view": sum(1 for r in rows if r["weaponized"] or r["poc_repos"]),
         "validated_pct": share(lambda r: r["weaponized"] or r["poc_repos"]), "check": "Records with public exploit code or detection templates",
         "url": "https://github.com/nomi-sec/PoC-in-GitHub"},
        {"source": "Distro advisories", "authority": "Ubuntu, Debian (via OSV)", "records": len(dfx), "source_updated": stamp if dfx else "",
         "in_view": len(dfx), "validated_pct": round(100 * len(dfx) / max(1, len(dids))),
         "check": "Linux/open-source/KEV records with distro fix versions", "url": "https://osv.dev/"},
    ]
    dump("feed_health.json", {"generated": stamp, "rows": health})
    dump("intake.json", {"generated": stamp, "rows": intake})
    dump("changes.json", changes)
    dump("history.json", history)
    dump("status.json", {"generated": stamp, "ok": True, "stale": False, "notes": notes,
                         "counts": {"in_view": len(rows), "new_records_72h": len(new_ids), "kev_recent": len(kev_recent), "missing": len(missing)},
                         "ledger": {"started": ledger["started"], "entries": len(ledger["rows"])}, "rules_version": rv})
    print(stamp, "rows", len(rows), "kev_recent", len(kev_recent), "new", len(new_ids), "missing", len(missing))
    for n in notes:
        print("  ", n)
    print("   changes:", changes["counts"])


def priority_of(r):
    """The scoring rules. Any change here must add a new version to pipeline/rules.json
    (the run stops if this function's fingerprint doesn't match the latest version), so the
    public track record always says which rules made each call."""
    s, expl, auto, epss = r["cvss"] or 0, r["exploitation"], r["automatable"], r.get("epss") or 0
    if r["feed"] == "CISA KEV" or expl == "active":
        return "P1"
    if (expl == "poc" and s >= 7) or (s >= 9 and auto == "yes") or (epss >= 0.10 and s >= 7) \
            or (r.get("weaponized") and s >= 7) or (r.get("poc_repos") and s >= 9):
        return "P2"
    if s >= 7:
        return "P3"
    return "P4"


def rules_fingerprint():
    """Hash of priority_of's code tokens. Comments, the docstring, blank lines and spacing
    don't count, and the result is the same on every Python version."""
    import hashlib, inspect, io, textwrap, tokenize
    src = textwrap.dedent(inspect.getsource(priority_of))
    skip = {tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER}
    toks = [t for t in tokenize.generate_tokens(io.StringIO(src).readline) if t.type not in skip]
    i = [t.string for t in toks].index(":") + 1  # end of the def line
    if i < len(toks) and toks[i].type == tokenize.STRING:
        del toks[i]  # docstring
    return hashlib.sha256(" ".join(t.string for t in toks).encode()).hexdigest()[:16]


def load_rules():
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules.json")) as f:
        rules = json.load(f)
    cur = rules["versions"][-1]
    fp = rules_fingerprint()
    if cur["fingerprint"] != fp:
        sys.exit(f"Scoring rules changed (fingerprint {fp}) but pipeline/rules.json still ends at version "
                 f"{cur['version']} ({cur['fingerprint']}). Add a new version with a changelog entry.")
    return rules


def finalize(r):
    """Re-derive validation, priority and remediation once every signal is in."""
    scores = [x for x in (r.get("cvss_cna"), r.get("cvss_cisa"), r.get("cvss_nvd")) if x is not None]
    if len(scores) >= 2:
        r["chk_score_agrees"] = "pass" if max(scores) - min(scores) <= 1.0 else "fail"
    r["score_dispute"] = len(scores) >= 2 and max(scores) - min(scores) > 1.5
    if r.get("distro_fixes"):
        r["chk_distro_ref"] = "pass"
    else:
        r["chk_distro_ref"] = "n/a"
    ck = [v for k, v in r.items() if k.startswith("chk_")]
    app = [v for v in ck if v != "n/a"]
    r["checks_passed"], r["checks_total"] = sum(v == "pass" for v in app), len(app)
    r["confidence"] = 0 if r.get("chk_published") == "fail" else round(100 * r["checks_passed"] / max(1, len(app)))
    r["corroboration"] = sum([r["feed"] == "CISA KEV", r.get("chk_cisa_enriched") == "pass", r.get("cvss_nvd") is not None,
                              r.get("chk_vendor_ref") == "pass", bool(r.get("distro_fixes")), bool(r.get("weaponized") or r.get("poc_repos")),
                              r.get("epss") is not None])
    # priority
    s, expl, auto = r["cvss"] or 0, r["exploitation"], r["automatable"]
    epss = r.get("epss") or 0
    pr = priority_of(r)
    r["priority"] = pr
    r["priority_score"] = min(100, round(s * 6 + (40 if expl == "active" or r["feed"] == "CISA KEV" else 15 if expl == "poc" else 0)
                                         + (8 if auto == "yes" else 0) + (6 if r.get("impact") == "total" else 0)
                                         + (10 if r.get("weaponized") else 0) + round(20 * epss)))
    # remediation text
    act = r["action"]
    if r["feed"] != "CISA KEV":
        if pr == "P1" and not act.startswith("Exploitation reported"):
            act = "Exploitation reported (CISA SSVC). " + act
        elif pr == "P2" and r.get("weaponized"):
            act = "Public exploit code available. " + act
        elif pr == "P2" and epss >= 0.10:
            act = f"High exploitation likelihood (EPSS {round(100 * epss)}%). " + act
    if r.get("distro_fixes"):
        fx = [f for f in r["distro_fixes"] if f["fixed"] != "not yet fixed"]
        if fx:
            act += f" Linux: patched packages available for {len({f['distro'] for f in fx})} distro release(s) - see details."
        else:
            act += " Linux: distro fixes not yet released - apply mitigations and monitor."
    r["action"] = act


if __name__ == "__main__":
    main()
