"""Enrichment sources for the vulnerability command center.

Every function here is fail-soft: if a source cannot be reached it returns an
empty result and a note, and the run carries on without that signal.
"""
import csv, io, json, os, re, time, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

UA = {"User-Agent": "vuln-command-center (+https://github.com/MrPuffyCloud/vuln-command-center)"}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")

MSF_URL = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
NUCLEI_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
POC_URL = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master/{y}/{id}.json"
EXPLOITDB_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
UBUNTU_URL = "https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/osv/cve/{y}/UBUNTU-CVE-{rest}.json"
OSV_URL = "https://api.osv.dev/v1/vulns/{id}"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={id}"


def fetch(url, tries=2, timeout=40, headers=None, raw=False):
    """GET a URL. Returns parsed JSON (or bytes if raw), None on 404/failure."""
    h = dict(UA, **(headers or {}))
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
                b = r.read()
                return b if raw else json.loads(b)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code in (403, 429) and i < tries - 1:
                time.sleep(6)
                continue
        except Exception:
            pass
        if i < tries - 1:
            time.sleep(1 + i)
    return None


def metasploit():
    """{cve: [module fullname, ...]} from Metasploit's module metadata."""
    d = fetch(MSF_URL, timeout=90)
    out = {}
    if not isinstance(d, dict):
        return out, "Metasploit: unreachable"
    for m in d.values():
        if m.get("type") not in ("exploit", "auxiliary"):
            continue
        for ref in m.get("references") or []:
            if isinstance(ref, str) and ref.startswith("CVE-"):
                out.setdefault(ref, []).append(m.get("fullname", ""))
    return out, f"Metasploit: {len(out)} CVEs with modules"


def nuclei():
    """set of CVEs that have a Nuclei detection template."""
    b = fetch(NUCLEI_URL, timeout=90, raw=True)
    out = set()
    if not b:
        return out, "Nuclei: unreachable"
    for line in b.decode("utf-8", "replace").splitlines():
        try:
            out.add(json.loads(line)["ID"])
        except Exception:
            continue
    return out, f"Nuclei: {len(out)} CVEs with templates"


def exploitdb():
    """{cve: count} from Exploit-DB's index (reachable from GitHub Actions)."""
    b = fetch(EXPLOITDB_URL, timeout=90, raw=True)
    out = {}
    if not b:
        return out, "Exploit-DB: unreachable"
    for row in csv.DictReader(io.StringIO(b.decode("utf-8", "replace"))):
        for c in CVE_RE.findall(row.get("codes") or ""):
            out[c] = out.get(c, 0) + 1
    return out, f"Exploit-DB: {len(out)} CVEs with public exploits"


def poc_in_github(ids):
    """{cve: (number of public PoC repositories, earliest repo creation date)} from nomi-sec/PoC-in-GitHub."""
    def one(cid):
        y = cid.split("-")[1]
        d = fetch(POC_URL.format(y=y, id=cid), tries=1, timeout=20)
        if not isinstance(d, list) or not d:
            return cid, 0
        dates = sorted(str(x.get("created_at", ""))[:10] for x in d if isinstance(x, dict) and x.get("created_at"))
        return cid, (len(d), dates[0] if dates else None)
    with ThreadPoolExecutor(16) as ex:
        res = dict(ex.map(one, ids))
    out = {k: v for k, v in res.items() if v}
    return out, f"PoC-in-GitHub: {len(out)} of {len(ids)} checked CVEs have public PoCs"


def _fixes_from_osv(d, label):
    fixes = []
    for a in (d or {}).get("affected") or []:
        pkg = a.get("package") or {}
        eco = pkg.get("ecosystem", "")
        fixed = ""
        for r in a.get("ranges") or []:
            for e in r.get("events") or []:
                if e.get("fixed"):
                    fixed = e["fixed"]
        distro = eco.replace(":LTS", " LTS").replace(":", " ") if eco else label
        fixes.append({"distro": distro, "pkg": pkg.get("name", ""), "fixed": fixed or "not yet fixed"})
    return fixes


def distro_fixes(ids):
    """{cve: [{distro, pkg, fixed}]} from Ubuntu (GitHub) and Debian (OSV.dev)."""
    def one(cid):
        _, y, n = cid.split("-")
        out = []
        u = fetch(UBUNTU_URL.format(y=y, rest=f"{y}-{n}"), tries=1, timeout=20)
        if u:
            out += _fixes_from_osv(u, "Ubuntu")
        d = fetch(OSV_URL.format(id=f"DEBIAN-{cid}"), tries=1, timeout=20)
        if d:
            out += _fixes_from_osv(d, "Debian")
        return cid, out
    with ThreadPoolExecutor(16) as ex:
        res = dict(ex.map(one, ids))
    out = {k: v for k, v in res.items() if v}
    nu = sum(1 for v in out.values() if any(f["distro"].startswith("Ubuntu") for f in v))
    nd = sum(1 for v in out.values() if any(f["distro"].startswith("Debian") for f in v))
    return out, f"Distro advisories: Ubuntu {nu}, Debian {nd} of {len(ids)} checked CVEs"


def nvd_scores(ids):
    """{cve: (score, version)} from NVD. Uses NVD_API_KEY if set; capped without one."""
    key = os.environ.get("NVD_API_KEY", "").strip()
    cap, gap = (400, 0.7) if key else (25, 6.2)
    hdr = {"apiKey": key} if key else {}
    out, tried, misses = {}, 0, 0
    for cid in ids[:cap]:
        tried += 1
        d = fetch(NVD_URL.format(id=cid), tries=2, timeout=30, headers=hdr)
        misses = misses + 1 if d is None else 0
        if misses >= 3 and not out:
            return out, "NVD: unreachable this run"
        try:
            m = d["vulnerabilities"][0]["cve"].get("metrics", {})
            for k, v in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
                if m.get(k):
                    out[cid] = (float(m[k][0]["cvssData"]["baseScore"]), v)
                    break
        except Exception:
            pass
        time.sleep(gap)
    mode = "with API key" if key else "no API key (capped)"
    return out, f"NVD: scored {len(out)} of {tried} queried ({mode}; {max(0, len(ids) - cap)} not queried)"
