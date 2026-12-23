"""Shareability: link-preview images and pages, and an embeddable status badge.

Writes into the site root (the parent of the data folder):
  og.jpg                 site preview image with today's headline numbers (needs Pillow; skipped without it)
  c/<CVE>.html           one small page per CVE with its own preview title/description, redirecting to cve.html
  c/img/<CVE>.jpg        preview image for P1/P2 CVEs (Pillow)
  badge.svg              "exploited now | 45 P1 · 39 overdue" badge for embedding
"""
import datetime as dt
import html
import os

W, H = 1200, 630
FONT_DIRS = ["/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu", "/usr/share/fonts/TTF"]
PRI = {"P1": ("#f43f5e", "Patch now"), "P2": ("#f59e0b", "This week"), "P3": ("#38bdf8", "Plan"), "P4": ("#64748b", "Monitor")}


def _fonts():
    from PIL import ImageFont
    def f(name, size):
        for d in FONT_DIRS:
            p = os.path.join(d, name)
            if os.path.exists(p):
                return ImageFont.truetype(p, size)
        return ImageFont.load_default(size=size)
    return lambda bold, size: f("DejaVuSans-Bold.ttf" if bold else "DejaVuSans.ttf", size)


def _fit(draw, text, font, width):
    """Cut text with an ellipsis so it fits in width pixels."""
    if draw.textlength(text, font=font) <= width:
        return text
    while text and draw.textlength(text + "…", font=font) > width:
        text = text[:-1]
    return text.rstrip() + "…"


def _base(F):
    from PIL import Image, ImageDraw
    im = Image.new("RGB", (W, H), "#060c14")
    d = ImageDraw.Draw(im)
    for x in range(0, W, 40):                       # faint grid
        d.line([(x, 0), (x, H)], fill="#0b1724")
    for y in range(0, H, 40):
        d.line([(0, y), (W, y)], fill="#0b1724")
    d.rectangle([0, 0, W, 8], fill="#22d3ee")
    d.polygon([(64, 52), (82, 46), (100, 52), (100, 70), (82, 86), (64, 70)], fill="#22d3ee")   # shield mark
    d.text((116, 50), "VULNERABILITY COMMAND CENTER", font=F(True, 26), fill="#e2e8f0")
    return im, d


def _foot(d, F, text):
    d.line([(64, H - 92), (W - 64, H - 92)], fill="#1b2a3c", width=2)
    d.text((64, H - 70), text, font=F(False, 24), fill="#94a3b8")


def _pill(d, F, x, y, text, color, solid=False):
    f = F(True, 24)
    w = d.textlength(text, font=f) + 36
    d.rounded_rectangle([x, y, x + w, y + 46], radius=23, fill=color if solid else "#0d1926", outline=color, width=2)
    d.text((x + 18, y + 9), text, font=f, fill="#031018" if solid else color)
    return x + w + 14


def site_image(path, counts, stamp):
    F = _fonts()
    im, d = _base(F)
    d.text((64, 128), "Industry-wide vulnerability intelligence", font=F(True, 46), fill="#ffffff")
    d.text((64, 190), "What is being exploited right now, and what to patch first.", font=F(False, 28), fill="#94a3b8")
    if counts is None:   # generic fallback image, used if the live one cannot be drawn
        for i, t in enumerate(["Actively exploited vulnerabilities, ranked", "CISA deadlines and patch priorities", "Validated against official sources"]):
            d.ellipse([64, 300 + i * 62, 80, 316 + i * 62], fill="#22d3ee")
            d.text((100, 292 + i * 62), t, font=F(False, 32), fill="#e2e8f0")
        _foot(d, F, "Updated every 2 hours")
        im.save(path, "JPEG", quality=86)
        return
    tiles = [(counts.get("P1", 0), "exploited now", "#f43f5e"), (counts.get("overdue", 0), "past CISA deadline", "#f59e0b"),
             (counts.get("new_72h", 0), "new CVE records, 72 h", "#22d3ee")]
    x, tw = 64, (W - 128 - 2 * 28) // 3
    for v, label, col in tiles:
        d.rounded_rectangle([x, 270, x + tw, 470], radius=18, fill="#0a1420", outline="#1b2a3c", width=2)
        d.rectangle([x, 270, x + 8, 470], fill=col)
        d.text((x + 36, 298), f"{v:,}", font=F(True, 84), fill=col)
        d.text((x + 36, 410), label, font=F(False, 26), fill="#cbd5e1")
        x += tw + 28
    when = dt.datetime.fromisoformat(stamp.replace("Z", "+00:00")).strftime("%b %d, %Y · %H:%M UTC").replace(" 0", " ")
    _foot(d, F, f"Updated every 2 hours · as of {when}")
    im.save(path, "JPEG", quality=86)


def cve_image(path, r, stamp):
    F = _fonts()
    im, d = _base(F)
    col, word = PRI.get(r.get("priority"), PRI["P4"])
    d.text((64, 126), r["cve"], font=F(True, 76), fill="#ffffff")
    label = (r.get("vendor") or "") + " " + (r.get("product") or "")
    d.text((64, 222), _fit(d, label.strip() or (r.get("title") or ""), F(False, 38), W - 128), font=F(False, 38), fill="#cbd5e1")
    x = _pill(d, F, 64, 300, f"{r.get('priority', 'P4')} · {word}", col, solid=True)
    if r.get("kev") or r.get("kev_added"):
        x = _pill(d, F, x, 300, "Exploited (CISA KEV)", "#f43f5e")
    if r.get("cvss") is not None:
        x = _pill(d, F, x, 300, f"CVSS {r['cvss']}", "#e2e8f0")
    if r.get("epss") is not None and x < W - 260:
        _pill(d, F, x, 300, f"EPSS {round(100 * r['epss'])}%", "#a78bfa")
    act = r.get("action") or ""
    y = 386
    words, line = act.split(), ""
    for w in words:                                   # wrap the action text to two lines
        t = (line + " " + w).strip()
        if d.textlength(t, font=F(False, 30)) > W - 128:
            d.text((64, y), line, font=F(False, 30), fill="#e2e8f0"); y += 42; line = w
            if y > 428:
                break
        else:
            line = t
    if y <= 428 and line:
        d.text((64, y), _fit(d, line, F(False, 30), W - 128), font=F(False, 30), fill="#e2e8f0")
    due = r.get("kev_due") or r.get("sla_due")
    _foot(d, F, ("Fix by " + due + " · " if due else "") + "as of " + stamp[:10])
    im.save(path, "JPEG", quality=86)


def _desc(r):
    bits = [r.get("priority", "")]
    if r.get("kev") or r.get("kev_added"):
        bits.append("exploited in the wild (CISA KEV)")
    if r.get("cvss") is not None:
        bits.append(f"CVSS {r['cvss']}")
    if r.get("epss") is not None:
        bits.append(f"EPSS {round(100 * r['epss'])}%")
    due = r.get("kev_due") or r.get("sla_due")
    if due:
        bits.append("fix by " + due)
    s = " · ".join(b for b in bits if b)
    if r.get("action"):
        s += ". " + r["action"]
    return s[:280]


def cve_page(r, site_url, img):
    e = lambda s: html.escape(str(s or ""), quote=True)
    cid = r["cve"]
    label = ((r.get("vendor") or "") + " " + (r.get("product") or "")).strip()
    title = f"{cid} · {label}" if label else cid
    target = f"../cve.html?id={cid}"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{e(title)} · Vulnerability Command Center</title>
<meta name="description" content="{e(_desc(r))}">
<meta name="robots" content="noindex,follow">
<link rel="canonical" href="{e(site_url)}cve.html?id={e(cid)}">
<meta property="og:type" content="article">
<meta property="og:site_name" content="Vulnerability Command Center">
<meta property="og:title" content="{e(title)}">
<meta property="og:description" content="{e(_desc(r))}">
<meta property="og:url" content="{e(site_url)}c/{e(cid)}.html">
<meta property="og:image" content="{e(img)}">
<meta property="og:image:width" content="1200"><meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta http-equiv="refresh" content="0;url={e(target)}">
<script>location.replace({target!r} + location.hash);</script>
</head><body style="background:#060c14;color:#e2e8f0;font-family:sans-serif"><p><a style="color:#22d3ee" href="{e(target)}">Open {e(cid)}</a></p></body></html>
"""


def badge(counts):
    """Flat two-part SVG badge (Verdana 11 widths approximated)."""
    left, right = "exploited now", f"{counts.get('P1', 0)} P1 · {counts.get('overdue', 0)} overdue"
    tw = lambda s: int(len(s) * 6.6) + 12
    lw, rw = tw(left), tw(right)
    e = html.escape
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{lw + rw}" height="20" role="img" aria-label="{e(left)}: {e(right)}">
<title>{e(left)}: {e(right)} (Vulnerability Command Center)</title>
<linearGradient id="s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>
<clipPath id="r"><rect width="{lw + rw}" height="20" rx="3" fill="#fff"/></clipPath>
<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#0a1420"/><rect x="{lw}" width="{rw}" height="20" fill="#e11d48"/><rect width="{lw + rw}" height="20" fill="url(#s)"/></g>
<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">
<text x="{lw / 2}" y="15" fill="#010101" fill-opacity=".3">{e(left)}</text><text x="{lw / 2}" y="14" fill="#22d3ee">{e(left)}</text>
<text x="{lw + rw / 2}" y="15" fill="#010101" fill-opacity=".3">{e(right)}</text><text x="{lw + rw / 2}" y="14">{e(right)}</text></g></svg>
"""


def build(root, rows, kev_cat, counts, site_url, stamp):
    """root: the site folder. Returns a note for the run log."""
    os.makedirs(f"{root}/c/img", exist_ok=True)
    try:
        import PIL  # noqa: F401
        pil = True
    except ImportError:
        pil = False
    imgs = 0
    if pil:
        try:
            site_image(f"{root}/og.jpg", counts, stamp)
        except Exception as ex:
            print("share: site image failed:", ex)
    ver = stamp.replace("-", "").replace(":", "")[:13]
    by = {r["cve"]: r for r in rows}
    for k in kev_cat:   # KEV entries that are no longer in the live view still get a page
        by.setdefault(k["cve"], {"cve": k["cve"], "vendor": k["vendor"], "product": k["product"], "kev": True,
                                 "kev_due": k["due"], "priority": "P1"})
    for cid, r in by.items():
        img = f"{site_url}og.jpg?v={ver}"
        if pil and r.get("priority") in ("P1", "P2") and r.get("action"):
            try:
                cve_image(f"{root}/c/img/{cid}.jpg", r, stamp)
                img = f"{site_url}c/img/{cid}.jpg?v={ver}"
                imgs += 1
            except Exception as ex:
                print("share: image failed for", cid, ex)
        with open(f"{root}/c/{cid}.html", "w") as f:
            f.write(cve_page(r, site_url, img))
    with open(f"{root}/badge.svg", "w") as f:
        f.write(badge(counts))
    return f"Share: {len(by)} CVE preview pages, {imgs} preview images" + ("" if pil else " (Pillow not installed: no images)")
