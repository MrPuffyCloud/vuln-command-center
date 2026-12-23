/* Vulnerability command center: shared shell, state and building blocks. */
(function () {
'use strict';
const VC = window.VC = {};

/* ---------- small helpers ---------- */
const mk = VC.mk = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x != null) e.textContent = x; return e; };
const fmt = VC.fmt = (n) => (n == null || n === '' || isNaN(+n)) ? '—' : d3.format(',')(+n);
VC.fdt = (d) => d3.timeFormat('%b %-d, %-I:%M %p')(d instanceof Date ? d : new Date(d));
VC.dfmt = (s) => s ? d3.utcFormat('%b %-d, %Y')(new Date(String(s).length === 10 ? s + 'T00:00:00Z' : s)) : '—';
VC.pct = (v) => (v == null || v === '') ? '—' : ((v * 100 < 1 ? (v * 100).toFixed(2) : (v * 100).toFixed(0)) + '%');
VC.slug = (t) => String(t || '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
VC.isTrue = (v) => v === true || v === 'true';
VC.iso = (d) => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
VC.today = () => VC.iso(new Date());
VC.daysTo = (d) => Math.round((new Date(d + 'T00:00:00') - new Date(VC.today() + 'T00:00:00')) / 864e5);
VC.label = (r) => { const v = r.vendor || '', p = r.product || ''; return (p.toLowerCase().startsWith(v.toLowerCase()) ? p : (v + ' ' + p)).trim() || '—'; };
VC.safeUrl = (u) => /^https?:\/\//.test(u || '');
VC.link = (u, t) => { if (!VC.safeUrl(u)) return mk('span', '', t); const a = mk('a', '', t); a.href = u; a.target = '_blank'; a.rel = 'noopener'; return a; };
VC.cveUrl = (id) => 'cve.html?id=' + encodeURIComponent(id);
VC.qs = (k) => new URLSearchParams(location.search).get(k);
const store = VC.store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) {} },
  del(k) { try { localStorage.removeItem(k); } catch (e) {} },
};

/* ---------- icons ---------- */
const P = {
  dash: 'M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z', radar: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 12l6-6',
  wrench: 'M14 7a4 4 0 0 0 5 5l-8 8-3-3 8-8a4 4 0 0 0-2-2z', grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  doc: 'M6 3h9l4 4v14H6zM15 3v4h4M9 12h6M9 16h6', book: 'M4 5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2zM4 19V5', info: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v6M12 7.5v.5',
  alert: 'M12 3l10 18H2zM12 10v5M12 18v.5', shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6zM9 12l2 2 4-4', up: 'M12 19V5M5 12l7-7 7 7',
  trend: 'M3 17l6-6 4 4 8-8M15 7h6v6', layers: 'M12 3l9 5-9 5-9-5zM3 13l9 5 9-5', bug: 'M7 13a5 5 0 0 1 10 0v2a5 5 0 0 1-10 0zM12 8V5M4 12h3M17 12h3M5 18l3-2M19 18l-3-2M5 6l3 2M19 6l-3 2',
  code: 'M8 6l-6 6 6 6M16 6l6 6-6 6', check: 'M5 13l4 4L19 7', upload: 'M12 16V4M6 10l6-6 6 6M4 20h16', download: 'M12 4v12M6 10l6 6 6-6M4 20h16',
  link: 'M10 14a4 4 0 0 0 6 0l3-3a4 4 0 0 0-6-6l-1 1M14 10a4 4 0 0 0-6 0l-3 3a4 4 0 0 0 6 6l1-1', rss: 'M5 19h.01M4 11a9 9 0 0 1 9 9M4 4a16 16 0 0 1 16 16',
  bulb: 'M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10c1 1 1.5 2 1.5 3h5c0-1 .5-2 1.5-3a6 6 0 0 0-4-10z', pulse: 'M3 12h4l3-8 4 16 3-8h4',
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4', menu: 'M4 6h16M4 12h16M4 18h16', sun: 'M12 4V2M12 22v-2M4 12H2M22 12h-2M5 5l-1.5-1.5M20.5 20.5L19 19M5 19l-1.5 1.5M20.5 3.5L19 5M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z',
  moon: 'M20 14A8 8 0 1 1 10 4a7 7 0 0 0 10 10z', clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 3', fix: 'M5 13l4 4L19 7',
};
const icon = VC.icon = (k, s = 20) => { const ns = 'http://www.w3.org/2000/svg'; const v = document.createElementNS(ns, 'svg'); v.setAttribute('width', s); v.setAttribute('height', s); v.setAttribute('viewBox', '0 0 24 24'); v.setAttribute('fill', 'none'); v.setAttribute('stroke', 'currentColor'); v.setAttribute('stroke-width', '1.8'); v.setAttribute('stroke-linecap', 'round'); v.setAttribute('stroke-linejoin', 'round'); v.setAttribute('aria-hidden', 'true'); const p = document.createElementNS(ns, 'path'); p.setAttribute('d', P[k] || P.info); v.append(p); return v; };

/* ---------- data ---------- */
const cache = {};
VC.data = (name) => cache[name] || (cache[name] = fetch('data/' + name, { cache: 'no-cache' }).then(r => { if (!r.ok) throw new Error(name + ': ' + r.status); return r.json(); }));
VC.dataOr = (name, d = null) => VC.data(name).catch(() => d);

/* ---------- visitor state ---------- */
let base = null;
try { base = sessionStorage.getItem('vcBase'); if (base === null) { base = localStorage.getItem('vcLastVisit') || ''; sessionStorage.setItem('vcBase', base); } localStorage.setItem('vcLastVisit', new Date().toISOString()); } catch (e) { base = ''; }
VC.lastVisit = base || '';
VC.isMine = (firstSeen) => !!VC.lastVisit && !!firstSeen && firstSeen > VC.lastVisit;
VC.inv = () => store.get('vcInventory', []);
VC.invHit = (r, inv = VC.inv()) => { if (!inv.length) return false; const t = ((r.vendor || '') + ' ' + (r.product || '')).toLowerCase(); return inv.some(i => i.v && t.includes(i.v) && (!i.p || t.includes(i.p))); };
VC.loadInventory = (file) => file.text().then(txt => { const out = []; for (const line of txt.split(/\r?\n/)) { const c = line.split(/[,;\t]/).map(x => x.trim().replace(/^"|"$/g, '').toLowerCase()); if (!c[0] || c[0] === 'vendor') continue; out.push({ v: c[0], p: c[1] || '', ver: c[2] || '' }); } store.set('vcInventory', out); return out; });
VC.inventoryPicker = (onDone) => { const i = document.createElement('input'); i.type = 'file'; i.accept = '.csv,text/csv'; i.addEventListener('change', () => { if (i.files && i.files[0]) VC.loadInventory(i.files[0]).then(onDone); }); i.click(); };

/* ---------- theme ---------- */
VC.theme = () => document.documentElement.dataset.theme || 'console';
VC.setTheme = (t) => { document.documentElement.dataset.theme = t; store.set('vcTheme', t); document.querySelectorAll('.theme button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.t === t))); document.dispatchEvent(new CustomEvent('vc-theme')); };

/* ---------- shell ---------- */
const NAV = [['index.html', 'home', 'dash', 'Dashboard'], ['queue.html', 'queue', 'wrench', 'Remediation queue'], ['threats.html', 'threats', 'radar', 'Threat intelligence'], ['impact.html', 'impact', 'alert', 'Impact'], ['track.html', 'track', 'check', 'Track record'], ['vendors.html', 'vendors', 'trend', 'Vendor league'],
  ['platforms.html', 'platforms', 'grid', 'Platforms'], ['briefings.html', 'briefings', 'doc', 'Briefings'], ['learn.html', 'learn', 'book', 'Learn'], ['about.html', 'about', 'info', 'Sources & method']];
VC.shell = () => {
  const page = document.body.dataset.page;
  const app = document.getElementById('app');
  const shell = mk('div', 'shell');
  const side = mk('aside', 'side'); side.id = 'side';
  const brand = mk('a', 'brand'); brand.href = 'index.html'; brand.append(icon('shield', 32)); const bt = mk('div'); bt.append(mk('b', '', 'Vulnerability Command Center'), mk('small', '', 'Industry-wide intelligence & remediation')); brand.append(bt);
  const nav = mk('nav', 'nav'); nav.setAttribute('aria-label', 'Main');
  for (const [href, id, ic, label] of NAV) { const a = mk('a'); a.href = href; a.append(icon(ic), mk('span', '', label)); if (id === page || (page === 'cve' && id === 'queue') || (page === 'platform' && id === 'platforms')) a.setAttribute('aria-current', 'page'); a.dataset.id = id; nav.append(a); }
  const sc = mk('div', 'side-card'); sc.id = 'side-card'; sc.hidden = true;
  side.append(brand, nav, sc);
  const col = mk('div', 'col');
  const top = mk('header', 'top');
  const mb = mk('button', 'menu-btn'); mb.type = 'button'; mb.setAttribute('aria-label', 'Open menu'); mb.append(icon('menu')); mb.addEventListener('click', () => side.classList.toggle('open'));
  const sr = mk('div', 'srch'); sr.append(icon('search', 18)); const si = mk('input'); si.type = 'search'; si.placeholder = 'Search CVEs, vendors, products or weaknesses'; si.setAttribute('aria-label', 'Search'); si.id = 'vc-search'; sr.append(si); const sg = mk('div', 'sugg'); sg.hidden = true; sr.append(sg);
  const sp = mk('span', 'sp');
  const hp = mk('a', 'hp'); hp.href = 'about.html'; hp.id = 'vc-health'; hp.append(mk('i'), mk('span', '', 'Data: checking'));
  const ls = mk('span', 'ls'); ls.id = 'vc-sync';
  const th = mk('div', 'theme'); th.setAttribute('role', 'group'); th.setAttribute('aria-label', 'Look');
  for (const [t, l] of [['console', 'Console'], ['matrix', 'Matrix']]) { const b = mk('button', '', l); b.type = 'button'; b.dataset.t = t; b.title = t === 'console' ? 'Intelligence console look' : 'Original control-room look'; b.setAttribute('aria-pressed', String(VC.theme() === t)); b.addEventListener('click', () => VC.setTheme(t)); th.append(b); }
  top.append(mb, sr, hp, ls, th);
  const main = document.getElementById('main') || mk('main'); main.id = 'main'; main.replaceChildren();
  const foot = mk('footer'); foot.textContent = 'Data: CISA KEV, CVE Program (cvelistV5) with CISA Vulnrichment, FIRST EPSS, NIST NVD, Metasploit, Nuclei, Exploit-DB, PoC-in-GitHub, Ubuntu and Debian security trackers. Refreshed every 2 hours. Informational only; verify against vendor advisories before acting.';
  col.append(top, main, foot); shell.append(side, col);
  app.replaceChildren(shell);
  document.addEventListener('click', (e) => { if (side.classList.contains('open') && !side.contains(e.target) && !mb.contains(e.target)) side.classList.remove('open'); });
  VC.search(si, sg);
  VC.status();
  return main;
};

/* status pill + sync time + nav badge + sidebar card */
VC.status = () => {
  Promise.all([VC.dataOr('status.json'), VC.dataOr('summary.json'), VC.dataOr('insights.json')]).then(([st, sm, ins]) => {
    const hp = document.getElementById('vc-health'), ls = document.getElementById('vc-sync');
    const gen = st && st.generated ? new Date(st.generated) : null;
    const age = gen ? (Date.now() - gen) / 36e5 : 99;
    const bad = !st || st.stale || age > 6;
    hp.classList.toggle('bad', bad); hp.lastChild.textContent = bad ? (st && st.stale ? 'Data: degraded' : 'Data: stale') : 'Data: healthy';
    if (gen) {
      const ago = (ms) => { const m = Math.round(ms / 6e4); return m < 60 ? m + 'm ago' : Math.floor(m / 60) + 'h ' + (m % 60) + 'm ago'; };
      const tick = () => { const now = new Date(); const nx = new Date(now); nx.setUTCMinutes(0, 0, 0); do { nx.setUTCHours(nx.getUTCHours() + 1); } while (nx.getUTCHours() % 2 !== 1);
        const late = now - gen > 2.5 * 36e5; const left = Math.max(0, Math.round((nx - now) / 6e4));
        ls.replaceChildren(); const a = mk('span', '', 'Last refresh ' + VC.fdt(gen) + ' (' + ago(now - gen) + ')'); const b = mk('span', late ? 'late' : '', late ? ' · refresh overdue, next try ' + d3.timeFormat('%-I:%M %p')(nx) : ' · next in ' + (left >= 60 ? Math.floor(left / 60) + 'h ' : '') + (left % 60) + 'm (' + d3.timeFormat('%-I:%M %p')(nx) + ')'); ls.append(a, b); };
      tick(); setInterval(tick, 30000);
    }
    if (sm && VC.lastVisit) { const n = (sm.index || []).filter(x => VC.isMine(x[2])).length; if (n) { const a = document.querySelector('.nav a[data-id=queue]'); if (a && !a.querySelector('.bd')) { const b = mk('span', 'bd', n > 999 ? '999+' : String(n)); b.title = n + ' new since your last visit'; a.append(b); } } }
    const cw = ins && (ins.rows || []).find(i => i.id === 'cwe');
    const sc = document.getElementById('side-card');
    if (cw && sc) { sc.hidden = false; sc.replaceChildren(icon('bulb', 22), mk('h4', '', 'Weakness of the week'), mk('p', '', cw.value + '. ' + cw.text.split('.')[0] + '.')); const a = mk('a', '', 'Read the explainer →'); a.href = cw.link; sc.append(a); }
  });
};

/* search with suggestions: CVE IDs, platforms, weaknesses, vendors */
VC.search = (input, box) => {
  let idx = null, items = [], on = -1;
  const load = () => idx || (idx = Promise.all([VC.dataOr('summary.json'), VC.dataOr('weaknesses.json')]).then(([s, w]) => ({ s, w })));
  const go = (q) => { q = q.trim(); if (!q) return; const m = q.toUpperCase().match(/^CVE-\d{4}-\d{4,}$/); if (m) location.href = VC.cveUrl(m[0]); else if (/^CWE-\d+$/i.test(q)) location.href = 'learn.html#' + q.toUpperCase(); else location.href = 'queue.html?q=' + encodeURIComponent(q); };
  const render = () => { box.replaceChildren(); items.forEach((it, i) => { const a = mk('a', i === on ? 'on' : ''); a.href = it.href; a.append(mk('span', '', it.t), mk('small', '', it.k)); box.append(a); }); box.hidden = !items.length; };
  input.addEventListener('input', () => { const q = input.value.trim().toLowerCase(); if (q.length < 2) { items = []; render(); return; } load().then(({ s, w }) => {
    const out = [];
    if (s) { for (const r of s.index) { if (r[0].toLowerCase().includes(q)) out.push({ t: r[0], k: r[1] + ' · ' + (r[5] + ' ' + r[6]).slice(0, 40), href: VC.cveUrl(r[0]) }); if (out.length > 5) break; }
      for (const p of s.platforms) if (p.platform.toLowerCase().includes(q)) out.push({ t: p.platform, k: 'Platform', href: 'platform.html?p=' + p.slug });
      const vs = new Set(); for (const r of s.index) { const v = r[5]; if (v && v.toLowerCase().includes(q) && !vs.has(v)) { vs.add(v); out.push({ t: v, k: 'Vendor · search queue', href: 'queue.html?q=' + encodeURIComponent(v) }); if (vs.size > 3) break; } } }
    if (w) for (const it of w.items) if (it.name.toLowerCase().includes(q) || it.id.toLowerCase() === q) out.push({ t: it.name, k: it.id + ' · explainer', href: 'learn.html#' + it.id });
    items = out.slice(0, 10); on = -1; render(); }); });
  input.addEventListener('keydown', (e) => { if (e.key === 'ArrowDown') { on = Math.min(items.length - 1, on + 1); render(); e.preventDefault(); } else if (e.key === 'ArrowUp') { on = Math.max(-1, on - 1); render(); e.preventDefault(); } else if (e.key === 'Enter') { if (on >= 0 && items[on]) location.href = items[on].href; else go(input.value); } else if (e.key === 'Escape') { items = []; render(); } });
  input.addEventListener('blur', () => setTimeout(() => { box.hidden = true; }, 150));
  document.addEventListener('keydown', (e) => { if (e.key === '/' && !/input|textarea|select/i.test(document.activeElement.tagName)) { e.preventDefault(); input.focus(); } });
};

/* ---------- shared bits ---------- */
VC.card = (title, ic, opts = {}) => { const c = mk('section', 'card'); if (opts.id) c.id = opts.id; const h = mk('h2'); if (ic) { const s = icon(ic); s.style.color = opts.color || 'var(--c2)'; h.append(s); } h.append(document.createTextNode(title)); if (opts.more) { const a = mk('a', 'va', opts.more[0]); a.href = opts.more[1]; h.append(a); } c.append(h); if (opts.sub) c.append(mk('p', 'sub', opts.sub)); return c; };
VC.SITE = new URL('./', location.href).href;
/* copy a link; on phones and tablets open the system share sheet instead */
VC.share = (url, label = 'Copy link', title) => { const b = mk('button', 'share', label); b.type = 'button'; b.addEventListener('click', async (e) => { e.preventDefault(); e.stopPropagation(); const full = new URL(url, location.href).href;
  if (navigator.share && matchMedia('(pointer: coarse)').matches) { try { await navigator.share({ title: title || document.title, url: full }); return; } catch (err) { if (err && err.name === 'AbortError') return; } }
  try { await navigator.clipboard.writeText(full); b.textContent = 'Copied'; } catch (err) { b.textContent = full; } setTimeout(() => { b.textContent = label; }, 2000); }); return b; };
/* copy a plain-text summary (for chat, email or a ticket) */
VC.copyText = (getText, label = 'Copy summary') => { const b = mk('button', 'share', label); b.type = 'button'; b.title = 'Copy as plain text for chat, email or a ticket'; b.addEventListener('click', async (e) => { e.preventDefault(); e.stopPropagation(); const txt = getText();
  try { await navigator.clipboard.writeText(txt); b.textContent = 'Copied'; } catch (err) { const ta = mk('textarea'); ta.value = txt; ta.style.cssText = 'position:fixed;opacity:0'; document.body.append(ta); ta.select(); try { document.execCommand('copy'); b.textContent = 'Copied'; } catch (x) { b.textContent = 'Copy failed'; } ta.remove(); } setTimeout(() => { b.textContent = label; }, 2000); }); return b; };
VC.briefText = (b) => b ? [b.headline, '', ...(b.items || []).map(i => '• ' + i.tag + ': ' + i.text), '', 'Vulnerability Command Center · ' + VC.dfmt(b.date), VC.SITE + 'briefings.html'].join('\n') : '';
VC.gl = (text, tip) => { const s = mk('span', 'gl', text); s.tabIndex = 0; s.dataset.tip = tip; return s; };
VC.pill = (p) => mk('span', 'pill ' + p, p);
VC.slaText = (r) => { if (!r.sla_due || r.priority === 'P4') return null; const d = VC.daysTo(r.sla_due); return { cls: d < 0 ? 'od' : d <= 3 ? 'soon' : '', t: d < 0 ? 'Overdue ' + (-d) + 'd' : d === 0 ? 'Due today' : 'Due in ' + d + 'd' }; };
VC.EX = { active: 'Exploited', poc: 'Proof of concept', none: 'None reported', unknown: 'Not triaged' };
VC.GLOSS = {
  KEV: "CISA's Known Exploited Vulnerabilities catalog: flaws with reliable evidence of real-world attacks. US federal agencies must fix them by a due date; everyone else uses it as a 'patch this first' list.",
  EPSS: 'EPSS (from FIRST) estimates the probability a vulnerability will be exploited in the next 30 days, using real attack data. 10% is high: most CVEs score under 1%.',
  CVSS: 'The standard 0–10 severity score: 9+ critical, 7–8.9 high. It measures how bad exploitation would be, not how likely it is.',
  Weaponized: 'Ready-to-use attack code exists publicly (a Metasploit module, a Nuclei template or an Exploit-DB entry). Exploitation then needs little skill.',
  Confidence: 'Share of authenticity and accuracy checks the record passed: official CVE record, named assigner, CISA triage, vendor advisory, score agreement.',
};

/* ---------- severity score decoder ---------- */
VC.decode = (v) => { if (!v) return []; const m = {}; for (const p of String(v).split('/')) { const [k, x] = p.split(':'); m[k] = x; } const o = []; const v4 = String(v).startsWith('CVSS:4');
  const AV = { N: ['Reachable over the network, including the internet', 2], A: ['Attacker must be on the same local network', 1], L: ['Needs local access, or a user to open a malicious file', 1], P: ['Needs physical access to the device', 0] };
  if (AV[m.AV]) o.push(AV[m.AV]);
  if (m.AC) o.push(m.AC === 'L' ? ['No special conditions needed: works reliably', 2] : ['Only works under specific conditions', 0]);
  if (v4 && m.AT === 'P') o.push(['Depends on preconditions in the target environment', 0]);
  if (m.PR) o.push({ N: ['No login required', 2], L: ['Needs an ordinary user account', 1], H: ['Needs an administrator account', 0] }[m.PR]);
  if (m.UI) o.push(m.UI === 'N' ? ['No user action needed', 2] : (m.UI === 'P' ? ['A user must be passively involved, such as viewing content', 1] : ['A user must do something, like open a link or file', 1]));
  const imp = (k, n) => { const x = m[k]; if (x === 'H') o.push([n + ': complete', 2]); else if (x === 'L') o.push([n + ': partial', 1]); };
  if (v4) { imp('VC', 'Data exposure'); imp('VI', 'Ability to change data or systems'); imp('VA', 'Ability to disrupt service'); if (m.SC === 'H' || m.SI === 'H' || m.SA === 'H') o.push(['Can also harm other connected systems', 2]); }
  else { imp('C', 'Data exposure'); imp('I', 'Ability to change data or systems'); imp('A', 'Ability to disrupt service'); if (m.S === 'C') o.push(['Can break out to affect other components', 2]); }
  return o.filter(Boolean); };
VC.decodeBlock = (r) => { const d = mk('div'); d.append(mk('h3', '', 'Severity score in plain words')); const ds = VC.decode(r.cvss_vector); if (ds.length) { const ul = mk('ul', 'dec'); for (const [t, l] of ds) ul.append(mk('li', 'l' + l, t)); d.append(ul); const p = mk('p', 'sub mono', r.cvss_vector); p.style.overflowWrap = 'anywhere'; d.append(p); } else d.append(mk('p', 'sub', 'No severity vector has been published for this CVE yet.')); return d; };

/* ---------- lifecycle timeline ---------- */
const TLC = { reserved: 'var(--mute)', published: 'var(--c2)', triaged: 'var(--g)', poc: 'var(--a)', kev: 'var(--r)', due: 'var(--r)' };
VC.timeline = (r) => { const ev = Array.isArray(r.timeline) ? r.timeline : []; const d = mk('div'); d.append(mk('h3', '', 'Life of this vulnerability')); if (!ev.length) { d.append(mk('p', 'sub', 'No dated events yet.')); return d; } const pub = ev.find(e => e.k === 'published'); const p0 = pub ? new Date(pub.d + 'T00:00:00Z') : null; const box = mk('div', 'life'); for (const e of ev) { const row = mk('div', 'le'); const dot = mk('i'); dot.style.background = TLC[e.k] || 'var(--mute)'; const dt = new Date(e.d + 'T00:00:00Z'); const rel = p0 && e.k !== 'published' ? Math.round((dt - p0) / 864e5) : null; row.append(dot, mk('span', 'wd', d3.utcFormat('%b %-d, %Y')(dt) + (rel !== null ? ' · ' + (rel >= 0 ? '+' : '') + rel + ' days' : '')), mk('span', '', e.t)); box.append(row); } d.append(box); return d; };

/* ---------- validation, facts, explainer, fixes ---------- */
VC.CK = [['chk_in_cve_list', 'In the official CVE List'], ['chk_published', 'Record PUBLISHED, not rejected'], ['chk_named_cna', 'Assigned by a named CNA'], ['chk_cisa_enriched', 'Triaged by CISA (SSVC)'], ['chk_vendor_ref', 'Vendor advisory or patch referenced'], ['chk_score_agrees', 'CNA, CISA and NVD scores agree (±1.0)'], ['chk_kev_matches', 'KEV vendor matches CVE record'], ['chk_distro_ref', 'Ubuntu/Debian advisory found']];
VC.checks = (r) => { const d = mk('div'); d.append(mk('h3', '', 'Validation: ' + r.checks_passed + ' of ' + r.checks_total + ' checks passed')); const ul = mk('ul', 'ck'); for (const [k, l] of VC.CK) { const st = r[k] || 'n/a'; ul.append(mk('li', st === 'pass' ? 'pass' : st === 'fail' ? 'fail' : 'na', l + (st === 'n/a' ? ' (not applicable)' : ''))); } d.append(ul); return d; };
VC.facts = (r) => { const d = mk('div'); d.append(mk('h3', '', 'Facts')); const dl = mk('dl', 'kv'); const has = (v) => v != null && v !== ''; const ex = [+r.msf_modules ? r.msf_modules + ' Metasploit module(s)' : '', VC.isTrue(r.nuclei) ? 'Nuclei template' : '', +r.exploitdb ? r.exploitdb + ' Exploit-DB entr' + (+r.exploitdb > 1 ? 'ies' : 'y') : '', +r.poc_repos ? r.poc_repos + ' PoC repo(s) on GitHub' : ''].filter(Boolean).join(', ') || 'None found';
  const kv = [['Platform', r.platform || '—'], ['Vendor · product', VC.label(r)], ['Weakness', r.cwe || '—'], ['Assigned by', r.assigner || '—'], ['Published', VC.dfmt(r.published)], ['CVSS', (has(r.cvss_cna) ? 'CNA ' + r.cvss_cna : 'CNA —') + (has(r.cvss_cisa) ? ' · CISA ' + r.cvss_cisa : '') + (has(r.cvss_nvd) ? ' · NVD ' + r.cvss_nvd : '') + (r.cvss_version ? ' (v' + r.cvss_version + ')' : '')], ['EPSS', has(r.epss) ? VC.pct(+r.epss) + ' chance of exploitation in 30 days (' + Math.round(100 * (+r.epss_pct || 0)) + 'th percentile)' : 'Not scored'], ['Exploit code', ex], ['Automatable', r.automatable], ['Impact', r.impact], ['Fixed in', r.fix_version || 'See advisory'], ['Deadline', r.sla_due ? VC.dfmt(r.sla_due) + (r.kev_due ? ' (CISA)' : ' (' + r.priority + ' target)') : '—'], ['Corroboration', (r.corroboration ?? '—') + ' of 7 independent signals'], ['First seen here', r.first_seen ? VC.fdt(r.first_seen) : '—']];
  if (r.kev_added) kv.push(['Added to KEV', VC.dfmt(r.kev_added)], ['Ransomware use', r.ransomware]);
  for (const [k, v] of kv) dl.append(mk('dt', '', k), mk('dd', '', String(v))); d.append(dl); return d; };
VC.explainer = (r, W, full) => { const d = mk('div'); d.append(mk('h3', '', 'What is this weakness?')); const w = W && W[r.cwe]; if (!w) { d.append(mk('p', 'sub', r.cwe ? r.cwe + ' is not in the explainer library yet. MITRE describes it at cwe.mitre.org.' : 'No weakness type recorded for this CVE.')); return d; }
  d.append(mk('p', '', w.name + ' (' + w.id + '). ' + w.what)); const an = mk('p', 'sub', 'Think of it as: ' + w.analogy); d.append(an);
  if (full) { d.append(mk('p', '', 'Why it keeps happening: ' + w.why)); } d.append(mk('p', '', 'How it gets fixed: ' + w.fix)); if (full) d.append(mk('p', '', 'Until you can patch: ' + w.mitigate)); const a = mk('a', '', 'Full explainer →'); a.href = 'learn.html#' + w.id; d.append(a); return d; };
VC.fixes = (r) => { const fx = Array.isArray(r.distro_fixes) ? r.distro_fixes : []; if (!fx.length) return null; const d = mk('div'); d.append(mk('h3', '', 'Linux distribution fixes')); const t = mk('table', 'fx'); for (const f of fx) { const tr = mk('tr'); tr.append(mk('td', '', f.distro), mk('td', '', f.pkg), mk('td', f.fixed === 'not yet fixed' ? 'nf' : '', f.fixed)); t.append(tr); } d.append(t); return d; };
VC.weaknesses = () => VC.dataOr('weaknesses.json').then(w => { const W = {}; if (w) for (const it of w.items) W[it.id] = it; return W; });

/* ---------- charts ---------- */
VC.whenSized = (el, fn) => { let last = 0; const ro = new ResizeObserver(() => { const w = el.clientWidth; if (w && Math.abs(w - last) > 4) { last = w; fn(w); } }); ro.observe(el); };
VC.tip = (host) => { const t = mk('div', 'tip'); t.hidden = true; host.append(t); return { show(lines, x, y) { t.replaceChildren(mk('b', '', lines[0]), ...lines.slice(1).map(l => mk('div', '', l))); t.hidden = false; t.style.left = Math.max(0, Math.min(host.clientWidth - 200, x + 12)) + 'px'; t.style.top = Math.max(0, y) + 'px'; }, hide() { t.hidden = true; } }; };
VC.barChart = (host, data, opts) => {
  // data: [{x: Date, segs: [[value, color]], label, lines:[]}]
  host.classList.add('fig'); host.style.minHeight = (opts.h || 200) + 'px';
  VC.whenSized(host, (Wd) => { host.replaceChildren(); const H = opts.h || 200, m = { t: 10, r: 8, b: 24, l: 34 };
    const x = d3.scaleBand().domain(data.map((d, i) => i)).range([m.l, Math.min(Wd - m.r, m.l + Math.max(1, data.length) * 64)]).paddingInner(opts.pad ?? .25);
    const y = d3.scaleLinear().domain([0, d3.max(data, d => d3.sum(d.segs, s => s[0])) || 1]).nice().range([H - m.b, m.t]);
    const svg = d3.select(host).append('svg').attr('width', Wd).attr('height', H).attr('role', 'img').attr('aria-label', opts.aria || 'Chart');
    svg.append('g').selectAll('line').data(y.ticks(4)).join('line').attr('class', 'gline').attr('x1', m.l).attr('x2', Wd - m.r).attr('y1', d => y(d)).attr('y2', d => y(d));
    svg.append('g').attr('class', 'ax').selectAll('text').data(y.ticks(4)).join('text').attr('x', m.l - 6).attr('y', d => y(d) + 4).attr('text-anchor', 'end').text(d => d3.format('~s')(d));
    data.forEach((d, i) => { let acc = 0; for (const [v, c] of d.segs) { if (v > 0) svg.append('rect').attr('x', x(i)).attr('width', x.bandwidth()).attr('y', y(acc + v)).attr('height', y(acc) - y(acc + v)).attr('rx', VC.theme() === 'console' ? 2 : 0).style('fill', c); acc += v; } });
    const every = Math.max(1, Math.ceil(data.length / (Wd < 520 ? 4 : 8)));
    svg.append('g').attr('class', 'ax').selectAll('text').data(data.map((d, i) => [d, i]).filter(([d, i]) => d.label && i % every === 0)).join('text').attr('x', ([d, i]) => Math.min(Wd - m.r - 18, Math.max(m.l + 18, x(i) + x.bandwidth() / 2))).attr('y', H - 6).attr('text-anchor', 'middle').text(([d]) => d.label);
    const tip = VC.tip(host);
    svg.append('g').selectAll('rect').data(data).join('rect').attr('x', (d, i) => x(i)).attr('width', x.step()).attr('y', m.t).attr('height', H - m.t - m.b).style('fill', 'transparent').on('pointerenter pointermove', (e, d) => { const [px] = d3.pointer(e, host); tip.show(d.lines, px, 4); }).on('pointerleave', () => tip.hide());
  });
};
VC.lineChart = (host, series, opts) => {
  // series: [{name, color, pts:[{x:Date,y}]}]
  host.classList.add('fig'); host.style.minHeight = (opts.h || 200) + 'px';
  VC.whenSized(host, (Wd) => { host.replaceChildren(); const H = opts.h || 200, m = { t: 10, r: 10, b: 24, l: 34 }; const all = series.flatMap(s => s.pts);
    const x = d3.scaleTime().domain(d3.extent(all, p => p.x)).range([m.l, Wd - m.r]); const y = d3.scaleLinear().domain([0, d3.max(all, p => p.y) || 1]).nice().range([H - m.b, m.t]);
    const svg = d3.select(host).append('svg').attr('width', Wd).attr('height', H).attr('role', 'img').attr('aria-label', opts.aria || 'Chart');
    svg.append('g').selectAll('line').data(y.ticks(4)).join('line').attr('class', 'gline').attr('x1', m.l).attr('x2', Wd - m.r).attr('y1', d => y(d)).attr('y2', d => y(d));
    svg.append('g').attr('class', 'ax').selectAll('text').data(y.ticks(4)).join('text').attr('x', m.l - 6).attr('y', d => y(d) + 4).attr('text-anchor', 'end').text(d => d3.format('~s')(d));
    svg.append('g').attr('class', 'ax').selectAll('text').data(x.ticks(Wd < 520 ? 3 : 6)).join('text').attr('x', d => x(d)).attr('y', H - 6).attr('text-anchor', 'middle').text(d => d3.timeFormat('%b %-d')(d));
    for (const s of series) { if (opts.area) svg.append('path').datum(s.pts).attr('d', d3.area().x(p => x(p.x)).y0(y(0)).y1(p => y(p.y))).style('fill', s.color).style('opacity', .14); svg.append('path').datum(s.pts).attr('fill', 'none').style('stroke', s.color).attr('stroke-width', 2.2).attr('d', d3.line().x(p => x(p.x)).y(p => y(p.y))); svg.append('g').selectAll('circle').data(s.pts).join('circle').attr('cx', p => x(p.x)).attr('cy', p => y(p.y)).attr('r', 2.6).style('fill', s.color); }
    const tip = VC.tip(host); const bis = d3.bisector(p => p.x).center; const xs = series[0].pts;
    svg.append('rect').attr('x', m.l).attr('y', m.t).attr('width', Wd - m.l - m.r).attr('height', H - m.t - m.b).style('fill', 'transparent').on('pointermove', (e) => { const [px] = d3.pointer(e); const i = bis(xs, x.invert(px)); tip.show([opts.fmtX ? opts.fmtX(xs[i].x) : d3.timeFormat('%b %-d')(xs[i].x), ...series.map(s => s.name + ': ' + fmt(s.pts[i] && s.pts[i].y))], px, 4); }).on('pointerleave', () => tip.hide());
  });
};

/* ---------- code rain (matrix look only) ---------- */
VC.rain = (host) => { const cv = document.createElement('canvas'); host.prepend(cv); const ctx = cv.getContext('2d'); const glyphs = '0123456789ABCDEF<>/{}[]#$%*=+CVE'; const fs = 15; let cols = [], w = 0, h = 0, last = 0; const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const size = () => { const W = host.clientWidth, H = host.clientHeight; if (!W || !H || (W === w && H === h)) return; w = W; h = H; const dpr = Math.min(2, devicePixelRatio || 1); cv.width = W * dpr; cv.height = H * dpr; cv.style.width = W + 'px'; cv.style.height = H + 'px'; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); cols = Array.from({ length: Math.ceil(W / fs) }, () => Math.random() * H / fs); };
  const step = () => { size(); if (!w) return; ctx.fillStyle = 'rgba(2,8,6,0.12)'; ctx.fillRect(0, 0, w, h); ctx.font = fs + 'px JetBrains Mono, monospace'; for (let i = 0; i < cols.length; i++) { const y = cols[i] * fs; ctx.fillStyle = Math.random() < .04 ? '#e8fff1' : (i % 7 === 0 ? '#3ee0ff' : '#39ff88'); ctx.fillText(glyphs[(Math.random() * glyphs.length) | 0], i * fs, y); if (y > h && Math.random() > .972) cols[i] = 0; cols[i] += 1; } };
  const loop = (t) => { requestAnimationFrame(loop); if (VC.theme() !== 'matrix' || document.hidden || t - last < 60) return; last = t; step(); };
  if (still) { size(); for (let k = 0; k < 120; k++) step(); } else requestAnimationFrame(loop); };

/* ---------- old single-page links → new pages ---------- */
VC.legacyRedirect = () => { const h = decodeURIComponent(location.hash.slice(1)); if (!h) return false; let to = null;
  if (h.startsWith('cve-')) to = VC.cveUrl(h.slice(4)); else if (h.startsWith('platform-')) to = 'platform.html?p=' + h.slice(9); else if (h.startsWith('learn-')) to = 'learn.html#' + h.slice(6).replace(/^cve$/, 'cve'); else if (h.startsWith('brief-')) to = 'briefings.html#' + h.slice(6);
  else if (h === 'queue-card' || h === 'queue') to = 'queue.html'; else if (h === 'learn') to = 'learn.html'; else if (h === 'feeds' || h === 'sources') to = 'about.html'; else if (h === 'blast') to = 'platforms.html'; else if (h === 'brief' || h === 'changes') to = 'briefings.html'; else if (h === 'insights' || h === 'pulse-card') to = 'threats.html';
  if (to) { location.replace(to); return true; } return false; };

VC.boot = (render) => { if (document.body.dataset.page === 'home' && VC.legacyRedirect()) return; const main = document.body.dataset.page === 'attackmap' ? document.getElementById('main') : VC.shell(); Promise.resolve(render(main)).catch(e => { console.error(e); main.append(mk('p', 'err', 'Something went wrong loading this page: ' + e.message)); }); };
})();
