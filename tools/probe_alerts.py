import re, urllib.request, xml.etree.ElementTree as ET, email.utils, sys
UA = {"User-Agent": "Mozilla/5.0 (vuln-command-center feed check)"}
CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
C = {
 "CISA": ["https://www.cisa.gov/cybersecurity-advisories/all.xml", "https://www.cisa.gov/cybersecurity-advisories/alerts.xml"],
 "CCCS": ["https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en"],
 "NCSC": ["https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml"],
 "CERT-EU": ["https://cert.europa.eu/publications/security-advisories-rss", "https://cert.europa.eu/publications/security-advisories/rss", "https://cert.europa.eu/rss/security-advisories.xml", "https://cert.europa.eu/publications/threat-intelligence-rss"],
 "BSI": ["https://wid.cert-bund.de/content/public/securityAdvisory/rss", "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed.xml", "https://www.bsi.bund.de/SiteGlobals/Functions/RSSFeed/RSSNewsfeed/RSSNewsfeed_WID.xml"],
 "CERT-FR": ["https://www.cert.ssi.gouv.fr/alerte/feed/", "https://www.cert.ssi.gouv.fr/avis/feed/", "https://www.cert.ssi.gouv.fr/actualite/feed/"],
 "JPCERT": ["https://www.jpcert.or.jp/rss/jpcert.rdf", "https://www.jpcert.or.jp/english/rss/jpcert-en.rdf", "https://jvn.jp/en/rss/jvn.rdf"],
 "ACSC": ["https://www.cyber.gov.au/rss/alerts", "https://www.cyber.gov.au/rss/advisories", "https://www.cyber.gov.au/rss/news", "https://www.cyber.gov.au/rss/alerts-and-advisories"],
}
def get(u):
    with urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=30) as r:
        return r.status, r.headers.get("content-type", ""), r.read()
def items(raw):
    root = ET.fromstring(raw)
    out = []
    for el in root.iter():
        tag = el.tag.split('}')[-1]
        if tag not in ("item", "entry"): continue
        d = {}
        for ch in el:
            t = ch.tag.split('}')[-1]
            txt = (ch.text or "") + "".join(ET.tostring(c, encoding="unicode") for c in ch)
            if t == "link" and not txt.strip(): txt = ch.get("href", "")
            d.setdefault(t, txt)
        out.append(d)
    return out
for ag, urls in C.items():
    for u in urls:
        try:
            st, ct, raw = get(u)
            it = items(raw)
            withc = [i for i in it if CVE.search(" ".join(i.values()))]
            dates = [i.get("pubDate") or i.get("date") or i.get("updated") or i.get("published") or "" for i in it]
            print(f"## {ag} OK {st} {ct[:40]} {u}\n   items={len(it)} with_cve_in_feed={len(withc)} keys={sorted(it[0].keys()) if it else []}\n   dates: {dates[0][:40] if dates else ''} .. {dates[-1][:40] if dates else ''}")
            for i in it[:3]: print("   -", (i.get("title") or "")[:110].replace("\n", " "), "|", (i.get("link") or "").strip()[:100])
            nocve = [i for i in it if not CVE.search(" ".join(i.values()))][:3]
            for i in nocve:
                l = (i.get("link") or "").strip()
                if not l: continue
                try:
                    s2, _, page = get(l); n = sorted(set(m.upper() for m in CVE.findall(page.decode("utf-8", "replace"))))
                    print(f"   page {s2} cves={len(n)} {n[:4]} <- {l[:90]}")
                except Exception as e: print("   page ERR", repr(e)[:100], l[:90])
        except Exception as e:
            print(f"## {ag} FAIL {u}: {repr(e)[:160]}")
    sys.stdout.flush()
