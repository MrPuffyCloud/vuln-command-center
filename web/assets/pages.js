/* Vulnerability command center: one renderer per page, chosen by <body data-page>. */
(function () {
'use strict';
const { mk, fmt, icon, card } = VC;
const PCOL = { P1: 'var(--r)', P2: 'var(--a)', P3: 'var(--c2)', P4: 'var(--mute)' };
const PNAME = { P1: 'Patch now', P2: 'This week', P3: 'Plan', P4: 'Monitor' };
const a = (href, text, cls) => { const e = mk('a', cls || '', text); e.href = href; return e; };
const cveA = (id) => a(VC.cveUrl(id), id, 'cve');
const header = (main, title, lede, actions) => { const h = mk('div', 'ph'); const t = mk('div'); t.append(mk('h1', '', title)); if (lede) t.append(mk('p', '', lede)); h.append(t); if (actions && actions.length) { const ac = mk('div', 'act'); ac.append(...actions); h.append(ac); } main.append(h); return h; };
const btn = (text, ic, onClick, cls) => { const b = mk('button', 'btn' + (cls ? ' ' + cls : '')); b.type = 'button'; if (ic) b.append(icon(ic, 16)); b.append(document.createTextNode(text)); if (onClick) b.addEventListener('click', onClick); return b; };
const lbtn = (text, ic, href, cls) => { const b = mk('a', 'btn' + (cls ? ' ' + cls : '')); b.href = href; if (ic) b.append(icon(ic, 16)); b.append(document.createTextNode(text)); return b; };
const exText = (r) => VC.isTrue(r.weaponized) ? 'Weaponized' : (VC.EX[r.exploitation] || r.exploitation || '—');

/* ---------- CSV export for ticket systems ---------- */
const csvq = (v) => { const s = String(v ?? ''); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
VC.exportCsv = (rows) => { const JP = { P1: 'Highest', P2: 'High', P3: 'Medium', P4: 'Low' }; const head = ['Summary', 'Priority', 'Due date', 'Labels', 'Description', 'CVE', 'CVSS', 'EPSS', 'Vendor', 'Product', 'Platform', 'Advisory']; const lines = [head.join(',')];
  for (const d of rows) { const fx = (Array.isArray(d.distro_fixes) ? d.distro_fixes : []).filter(f => f.fixed !== 'not yet fixed').map(f => f.distro + ' ' + f.pkg + ' >= ' + f.fixed).join('; '); const desc = d.action + (fx ? ' Fixed packages: ' + fx + '.' : '') + ' Advisory: ' + (d.advisory || 'n/a') + ' Record: https://www.cve.org/CVERecord?id=' + d.cve;
    lines.push(['[' + d.priority + '] ' + d.cve + ': ' + d.title, JP[d.priority], d.sla_due || '', ['vuln', d.priority, (d.platform || '').replace(/[^A-Za-z0-9]+/g, '-'), d.feed === 'CISA KEV' ? 'cisa-kev' : ''].filter(Boolean).join(' '), desc, d.cve, d.cvss ?? '', d.epss ?? '', d.vendor, d.product, d.platform, d.advisory].map(csvq).join(',')); }
  const blob = new Blob([lines.join('\n')], { type: 'text/csv' }); const l = document.createElement('a'); l.href = URL.createObjectURL(blob); l.download = 'vulnerabilities-' + VC.today() + '.csv'; document.body.append(l); l.click(); setTimeout(() => { URL.revokeObjectURL(l.href); l.remove(); }, 1000); };

/* ---------- shared pieces ---------- */
const kpi = (label, value, ic, color, href, delta, deltaGoodWhenDown = true) => { const t = mk('a', 'kt'); t.href = href; t.style.setProperty('--k', color); const r = mk('div', 'kr'); r.append(icon(ic, 22), mk('b', 'num', fmt(value))); if (delta != null) { const s = mk('span', 'dl ' + (delta > 0 ? (deltaGoodWhenDown ? 'up' : 'down') : delta < 0 ? (deltaGoodWhenDown ? 'down' : 'up') : ''), (delta > 0 ? '▲ ' : delta < 0 ? '▼ ' : '') + (delta === 0 ? 'no change' : Math.abs(delta)) + (delta !== 0 ? ' vs yesterday' : '')); t.append(r, mk('span', '', label), s); } else t.append(r, mk('span', '', label)); return t; };
const escRow = (cve, title, badge, color, ic) => { const r = mk('a', 'er'); r.href = VC.cveUrl(cve); r.style.setProperty('--k', color); const i = mk('span', 'ei'); i.append(icon(ic, 18)); const t = mk('span', 'et'); t.append(mk('b', '', cve), mk('span', '', title)); r.append(i, t, mk('span', 'eb', badge)); return r; };
const kevWeeks = (host, weeks) => VC.barChart(host, weeks.map(w => ({ segs: [[w.added - w.ransomware, 'var(--c2)'], [w.ransomware, 'var(--r)']], label: d3.timeFormat('%b %-d')(new Date(w.week + 'T00:00:00')), lines: ['Week of ' + VC.dfmt(w.week), w.added + ' added to KEV', w.ransomware + ' linked to ransomware'] })), { h: 190, aria: 'Vulnerabilities added to CISA KEV per week' });
const legend = (items) => { const l = mk('div', 'leg'); for (const [c, t] of items) { const s = mk('span'); const i = mk('i'); i.style.background = c; s.append(i, document.createTextNode(t)); l.append(s); } return l; };
const slaBars = (sla) => { const box = mk('div'); const C = [['overdue', 'Overdue', 'var(--r)'], ['d3', '≤ 3 days', 'var(--a)'], ['d7', '≤ 7 days', '#eab308'], ['d30', '≤ 30 days', 'var(--c2)'], ['later', 'Later', 'var(--un)']];
  for (const p of ['P1', 'P2', 'P3']) { const s = sla && sla[p]; if (!s) continue; const tot = d3.sum(C, c => s[c[0]] || 0); if (!tot) continue; const row = mk('div'); row.style.margin = '10px 0'; const hd = mk('div'); hd.style.cssText = 'display:flex;justify-content:space-between;font-size:12.5px'; hd.append(mk('span', '', p + ' · ' + PNAME[p]), mk('span', 'sub', fmt(tot))); const bar = mk('div', 'slabar'); for (const [k, l, c] of C) { if (!s[k]) continue; const i = mk('i'); i.style.cssText = 'display:block;background:' + c + ';flex:' + s[k]; i.title = l + ': ' + s[k]; bar.append(i); } row.append(hd, bar); box.append(row); }
  const lg = mk('div', 'slaleg'); for (const [k, l, c] of C) { const s = mk('span'); const i = mk('i'); i.style.background = c; s.append(i, document.createTextNode(l)); lg.append(s); } box.append(lg); return box; };

/* ====================== HOME ====================== */
function home(main) {
  return Promise.all([VC.data('summary.json'), VC.dataOr('brief.json'), VC.dataOr('insights.json'), VC.dataOr('feed_health.json'), VC.dataOr('status.json')]).then(([S, B, I, F, ST]) => {
    const c = S.counts, dl = S.deltas || {};
    /* banner */
    const ban = mk('section', 'ban'); const bi = mk('div', 'bin');
    bi.append(mk('small', '', 'Today\'s briefing · ' + (B ? VC.dfmt(B.date) : VC.dfmt(S.generated))));
    bi.append(mk('h2', '', B ? B.headline : c.P1 + ' vulnerabilities are being exploited; ' + c.overdue + ' are past their deadline.'));
    const ch = mk('div', 'chips');
    const chip = (cls, ic, t, href) => { const e = mk('a', 'bchip ' + cls); e.href = href; e.append(icon(ic, 15), document.createTextNode(t)); return e; };
    ch.append(chip('r', 'alert', fmt(c.P1) + ' exploited', 'queue.html?pri=P1'), chip('a', 'clock', fmt(c.overdue) + ' past deadline', 'queue.html?flag=overdue'), chip('a', 'code', fmt(c.weaponized) + ' weaponized', 'queue.html?flag=weap'), chip('g', 'fix', fmt(c.p1_fix_known) + ' of ' + fmt(c.P1) + ' P1 have a known fix', 'queue.html?pri=P1'));
    const more = lbtn('Read full briefing', 'doc', 'briefings.html', 'pri more'); ch.append(more);
    bi.append(ch); ban.append(bi); main.append(ban); VC.rain(ban);

    /* since your last visit / inventory */
    const mineRow = mk('div', 'mine'); mineRow.hidden = true; main.append(mineRow);
    const mineN = VC.lastVisit ? S.index.filter(x => VC.isMine(x[2])).length : 0;
    const inv = VC.inv();
    const fillMine = (invHits) => { mineRow.replaceChildren(); const parts = []; if (VC.lastVisit && mineN) { const s = mk('span'); s.append(mk('b', '', fmt(mineN)), document.createTextNode(' new since your last visit (' + VC.fdt(VC.lastVisit) + ')')); parts.push(s, a('queue.html?flag=mine', 'Show them')); }
      if (invHits != null) { const s = mk('span'); s.append(mk('b', '', fmt(invHits)), document.createTextNode(' affect your inventory')); parts.push(s, a('queue.html?flag=inv', 'Open')); }
      if (parts.length) { mineRow.append(icon('bulb', 18), ...parts); mineRow.hidden = false; } };
    fillMine(null);
    if (inv.length) VC.dataOr('vulns.json').then(v => { if (v) fillMine(v.rows.filter(r => VC.invHit(r, inv) && r.priority !== 'P4').length); });

    /* KPI tiles */
    const k = mk('div', 'kpis');
    k.append(kpi('Exploited · patch now (P1)', c.P1, 'alert', 'var(--r)', 'queue.html?pri=P1', dl.P1), kpi('Patch this week (P2)', c.P2, 'up', 'var(--a)', 'queue.html?pri=P2', dl.P2), kpi('Past remediation deadline', c.overdue, 'clock', 'var(--r)', 'queue.html?flag=overdue', dl.overdue),
      kpi('Added to KEV, last 7 days', c.kev_7d, 'shield', 'var(--v)', 'queue.html?feed=kev', null), kpi('Weaponized exploit code', c.weaponized, 'code', 'var(--c2)', 'queue.html?flag=weap', null), kpi('New CVE records, 72 hours', c.new_72h, 'layers', 'var(--g)', 'threats.html', null));
        main.append(k);

    /* main column + rail */
    const grid = mk('div', 'home'); const left = mk('div'); left.style.cssText = 'display:grid;gap:16px'; const rail = mk('div', 'rail'); grid.append(left, rail); main.append(grid);
    const g2 = mk('div', 'grid2'); left.append(g2);
    /* escalations */
    const esc = card('Threat escalations', 'trend', { color: 'var(--a)', more: ['All changes', 'briefings.html#changes'], sub: 'What got worse since the previous sync.' });
    const E = S.escalations || []; const KIND = { kev: ['var(--r)', 'shield'], priority: ['var(--a)', 'up'], epss: ['var(--v)', 'trend'], fix: ['var(--g)', 'fix'] };
    if (!E.length) esc.append(mk('p', 'empty', S.first_run ? 'Escalations appear from the second sync onwards.' : 'Nothing escalated since the previous sync.'));
    for (const e of E.slice(0, 6)) { const [col, ic] = KIND[e.kind] || KIND.priority; esc.append(escRow(e.cve, e.text, e.badge, col, ic)); }
    /* top queue */
    const tq = card('Remediation queue', 'wrench', { color: 'var(--r)', more: ['View full queue', 'queue.html'], sub: 'Highest-ranked items across all vendors and platforms.' });
    const tb = mk('table', 'tbl'); const th = mk('tr'); for (const h of ['', 'CVE', 'Affected', 'Deadline']) th.append(mk('th', '', h)); tb.append(th);
    for (const r of S.top || []) { const tr = mk('tr', 'lnk'); tr.addEventListener('click', () => { location.href = VC.cveUrl(r.cve); }); const s = VC.slaText(r); const tdP = mk('td'); tdP.append(VC.pill(r.priority)); const tdC = mk('td'); tdC.append(cveA(r.cve)); const tdA = mk('td'); tdA.append(mk('div', '', VC.label(r)), mk('div', 'sub', exText(r) + (r.cvss != null ? ' · CVSS ' + r.cvss : ''))); tr.append(tdP, tdC, tdA, mk('td', s ? s.cls : '', s ? s.t : '—')); tb.append(tr); }
    const sc = mk('div', 'scroll'); sc.append(tb); tq.append(sc);
    g2.append(esc, tq);
    /* trends + global activity */
    const g3 = mk('div', 'grid2'); left.append(g3);
    const kt = card('Confirmed exploitation trend', 'shield', { color: 'var(--v)', more: ['Threat intelligence', 'threats.html'], sub: 'Vulnerabilities CISA added to KEV each week, last 26 weeks.' }); const kh = mk('div'); kt.append(kh, legend([['var(--c2)', 'Added to KEV'], ['var(--r)', 'Linked to ransomware']])); kevWeeks(kh, S.kev_weeks || []);
    const ga = card('Global threat activity', 'radar', { more: ['Platforms', 'platforms.html'], sub: 'Where exploited and high-priority vulnerabilities sit right now.' });
    const gx = mk('div', 'ga'); for (const [v, l, col, ic] of [[c.kev_7d, 'confirmed exploited this week', 'var(--r)', 'alert'], [c.P1 + c.P2, 'need action within 7 days (P1 + P2)', 'var(--a)', 'clock'], [c.exploit_code, 'have public exploit code or PoC', 'var(--c2)', 'code']]) { const d = mk('div'); const b = mk('b', 'num'); b.style.color = col; b.append(icon(ic, 20), document.createTextNode(fmt(v))); d.append(b, mk('span', '', l)); gx.append(d); } ga.append(gx);
    const pl = (S.platforms || []).filter(p => p.P1 + p.P2 > 0).sort((x, y) => (y.P1 * 3 + y.P2) - (x.P1 * 3 + x.P2)).slice(0, 6); const mx = d3.max(pl, p => p.P1 + p.P2) || 1;
    const vr = mk('div', 'vr'); vr.style.marginTop = '14px'; for (const p of pl) { const n = a('platform.html?p=' + p.slug, p.platform, 'n'); n.title = p.platform; const b = mk('div', 'b'); const i1 = mk('i'); i1.style.width = (100 * p.P1 / mx) + '%'; const i2 = mk('i'); i2.style.cssText = 'left:' + (100 * p.P1 / mx) + '%;width:' + (100 * p.P2 / mx) + '%;background:var(--a)'; b.append(i1, i2); vr.append(n, b, mk('span', 'sub num', p.P1 + ' · ' + p.P2)); } ga.append(vr, legend([['var(--r)', 'P1 exploited'], ['var(--a)', 'P2 this week']]));
    g3.append(kt, ga);
    /* deadlines */
    const dd = card('Remediation deadlines', 'clock', { color: 'var(--a)', more: ['Past deadline', 'queue.html?flag=overdue'], sub: 'CISA due dates for KEV entries; 3, 7 and 30 days from disclosure for other P1–P3 items.' }); dd.append(slaBars(S.sla)); left.append(dd);

    /* rail: data health */
    const dh = card('Data health', 'pulse', { color: 'var(--g)', more: ['Details', 'about.html'] });
    const notes = (ST && ST.notes) || []; const bad = (src) => notes.some(n => n.toLowerCase().startsWith(src) && /unreachable|failed/.test(n.toLowerCase()));
    const SRC = [['CISA KEV', 'cisa kev'], ['CVE Program', 'cve'], ['FIRST EPSS', 'first epss'], ['Exploit feeds', 'exploit-db'], ['NIST NVD', 'nvd'], ['Distro advisories', 'distro']];
    const fh = (F && F.rows) || [];
    for (const [l, key] of SRC) { const isBad = bad(key); const row = mk('div', 'hr' + (isBad ? ' bad' : '')); const f = fh.find(x => x.source.toLowerCase().includes(key.split(' ')[0])); row.append(icon(isBad ? 'alert' : 'check', 16), mk('span', '', l), mk('small', '', isBad ? 'unreachable this run' : (f && f.source_updated ? 'updated ' + VC.fdt(f.source_updated) : 'ok'))); dh.append(row); }
    if (ST && ST.stale) dh.append(mk('p', 'err', 'The latest refresh failed; showing the last good data.'));
    /* watch list */
    const wl = card('Watch list', 'layers', { sub: 'Vendors and products always kept in view.' });
    for (const [n, v] of (S.watch || []).slice(0, 8)) { const r = mk('div', 'wl'); r.append(a('queue.html?q=' + encodeURIComponent(n), n.replace(/\b\w/g, x => x.toUpperCase())), mk('small', 'num', fmt(v) + ' in view')); wl.append(r); }
    /* quick actions */
    const qa = card('Quick actions', 'bulb');
    const q = (t, ic, href, fn) => { const e = href ? mk('a', 'qa') : mk('button', 'qa'); if (href) e.href = href; else { e.type = 'button'; e.addEventListener('click', fn); } e.append(icon(ic, 17), document.createTextNode(t)); return e; };
    qa.append(q(inv.length ? 'Replace inventory CSV (' + inv.length + ' entries)' : 'Load inventory CSV', 'upload', null, () => VC.inventoryPicker(() => location.reload())), q('Export P1 + P2 for tickets', 'download', null, () => VC.data('vulns.json').then(v => VC.exportCsv(v.rows.filter(r => r.priority === 'P1' || r.priority === 'P2')))), q('Subscribe via RSS', 'rss', 'feed.xml'), q('Learn the weakness types', 'book', 'learn.html'));
    /* insight */
    const ins = (I && I.rows) || []; const pick = ins.find(x => x.id === 'edge') || ins[0];
    const TR = S.track; const trc = card('Track record', 'check', { color: 'var(--g)', more: ['Details', 'track.html'] });
    if (TR) { const d = mk('div', 'in'); d.style.cssText = 'border:0;padding:0;background:none'; if (TR.graded) { d.append(mk('b', '', Math.round(100 * TR.recall) + '% flagged early'), mk('p', '', TR.called + ' of ' + TR.graded + ' newly exploited vulnerabilities were called before CISA confirmed them' + (TR.lead_median != null ? ', a median ' + TR.lead_median + ' days ahead.' : '.'))); } else { d.append(mk('b', '', fmt(TR.calls) + ' calls logged'), mk('p', '', 'Tracking since ' + VC.dfmt(TR.started) + '. Every early call is graded when CISA confirms exploitation; first results appear as that happens.')); } trc.append(d); }
    rail.append(trc, dh, wl, qa);
    if (pick) { const ic = card('Insight', 'bulb', { color: 'var(--a)', more: ['More', 'threats.html#insights'] }); const d = mk('div', 'in'); d.style.cssText = 'border:0;padding:0;background:none'; d.append(mk('h3', '', pick.title), mk('b', '', pick.value), mk('p', '', pick.text)); if (pick.link) d.append(a(pick.link, 'Explore →')); ic.append(d); rail.append(ic); }
  });
}

/* ====================== QUEUE ====================== */
function queue(main) {
  const url = new URLSearchParams(location.search);
  const S = { q: url.get('q') || '', pri: new Set((url.get('pri') || '').split(',').filter(Boolean)), plat: url.get('plat') || '', feed: url.get('feed') || '', flag: url.get('flag') || '', sort: url.get('sort') || 'rank', limit: 100 };
  const sync = () => { const p = new URLSearchParams(); if (S.q) p.set('q', S.q); if (S.pri.size) p.set('pri', [...S.pri].join(',')); if (S.plat) p.set('plat', S.plat); if (S.feed) p.set('feed', S.feed); if (S.flag) p.set('flag', S.flag); if (S.sort !== 'rank') p.set('sort', S.sort); history.replaceState(null, '', location.pathname + (p.toString() ? '?' + p : '')); };
  header(main, 'Remediation queue', 'Every vulnerability in view, ranked by exploitation evidence, exploit availability and severity. Click a row for the details, or open its full page.', [btn('Export CSV for tickets', 'download', () => VC.exportCsv(filtered())), btn('Load inventory', 'upload', () => VC.inventoryPicker(() => { inv = VC.inv(); renderBar(); render(); }))]);
  const c = card('Queue', 'wrench', { color: 'var(--r)' }); c.querySelector('h2').remove(); main.append(c);
  const bar = mk('div', 'bar'); const bar2 = mk('div', 'bar'); const cnt = mk('p', 'sub'); const head = mk('div', 'qcols'); for (const h of ['', 'CVE', 'Affected', 'CVSS', 'Exploitation', 'Confidence', 'What to do']) head.append(mk('span', '', h)); const list = mk('div', 'qlist'); const moreB = btn('Show 100 more', null, () => { S.limit += 100; render(); }); moreB.style.margin = '12px auto 0'; moreB.style.display = 'flex';
  c.append(bar, bar2, cnt, head, list, moreB); list.append(mk('p', 'load', 'Loading the queue…'));
  let rows = [], W = {}, inv = VC.inv();
  const today = VC.today();
  const FLAGS = { overdue: ['Past deadline', r => r.sla_due && r.sla_due < today && r.priority !== 'P4'], weap: ['Weaponized', r => VC.isTrue(r.weaponized)], new: ['New in 72h', r => VC.isTrue(r.is_new)], mine: ['New since last visit', r => VC.isMine(r.first_seen)], inv: ['Affects us', r => VC.invHit(r, inv)], fix: ['Fix known', r => !!r.fix_version || (Array.isArray(r.distro_fixes) && r.distro_fixes.some(f => f.fixed !== 'not yet fixed'))] };
  const filtered = () => { const q = S.q.toLowerCase(); let out = rows.filter(r => (!S.pri.size || S.pri.has(r.priority)) && (!S.plat || r.platform === S.plat) && (!S.feed || (S.feed === 'kev' ? r.feed === 'CISA KEV' : r.feed !== 'CISA KEV')) && (!S.flag || (FLAGS[S.flag] && FLAGS[S.flag][1](r))) && (!q || (r.cve + ' ' + r.title + ' ' + r.vendor + ' ' + r.product + ' ' + (r.cwe || '') + ' ' + (r.platform || '')).toLowerCase().includes(q)));
    const by = { rank: (x, y) => (+y.priority_score || 0) - (+x.priority_score || 0), newest: (x, y) => String(y.published || '').localeCompare(String(x.published || '')), deadline: (x, y) => String(x.sla_due || '9999').localeCompare(String(y.sla_due || '9999')), cvss: (x, y) => (+y.cvss || 0) - (+x.cvss || 0), epss: (x, y) => (+y.epss || 0) - (+x.epss || 0) }[S.sort] || ((x, y) => 0);
    return out.sort((x, y) => x.priority.localeCompare(y.priority) * (S.sort === 'rank' ? 1 : 0) || by(x, y)); };
  const chipB = (t, on, fn, dis) => { const b = mk('button', 'chip', t); b.type = 'button'; b.setAttribute('aria-pressed', String(!!on)); if (dis) b.disabled = true; b.addEventListener('click', fn); return b; };
  const renderBar = () => { bar.replaceChildren(); bar2.replaceChildren();
    const qi = mk('input', 'q'); qi.type = 'search'; qi.placeholder = 'Filter: CVE, vendor, product, CWE'; qi.value = S.q; qi.setAttribute('aria-label', 'Filter the queue'); let tm; qi.addEventListener('input', () => { clearTimeout(tm); tm = setTimeout(() => { S.q = qi.value.trim(); S.limit = 100; sync(); render(); }, 150); }); bar.append(qi);
    for (const p of ['P1', 'P2', 'P3', 'P4']) bar.append(chipB(p + ' ' + PNAME[p] + ' (' + fmt(rows.filter(r => r.priority === p).length) + ')', S.pri.has(p), () => { S.pri.has(p) ? S.pri.delete(p) : S.pri.add(p); S.limit = 100; sync(); renderBar(); render(); }));
    const ps = mk('select', 'sel'); ps.setAttribute('aria-label', 'Platform'); ps.append(new Option('All platforms', '')); for (const p of [...new Set(rows.map(r => r.platform).filter(Boolean))].sort()) ps.append(new Option(p, p)); ps.value = S.plat; ps.addEventListener('change', () => { S.plat = ps.value; S.limit = 100; sync(); render(); });
    const fs = mk('select', 'sel'); fs.setAttribute('aria-label', 'Source'); fs.append(new Option('All sources', ''), new Option('CISA KEV only', 'kev'), new Option('New CVE records only', 'new')); fs.value = S.feed; fs.addEventListener('change', () => { S.feed = fs.value; S.limit = 100; sync(); render(); });
    const so = mk('select', 'sel'); so.setAttribute('aria-label', 'Sort'); for (const [v, l] of [['rank', 'Sort: priority'], ['deadline', 'Sort: deadline'], ['newest', 'Sort: newest'], ['cvss', 'Sort: CVSS'], ['epss', 'Sort: EPSS']]) so.append(new Option(l, v)); so.value = S.sort; so.addEventListener('change', () => { S.sort = so.value; sync(); render(); });
    bar2.append(ps, fs, so);
    for (const [k, [l, f]] of Object.entries(FLAGS)) { if (k === 'mine' && !VC.lastVisit) continue; const dis = k === 'inv' && !inv.length; bar2.append(chipB(l + (dis ? '' : ' (' + fmt(rows.filter(f).length) + ')'), S.flag === k, () => { S.flag = S.flag === k ? '' : k; S.limit = 100; sync(); renderBar(); render(); }, dis)); }
    if (inv.length) { const cl = chipB('Clear inventory', false, () => { VC.store.del('vcInventory'); inv = []; if (S.flag === 'inv') S.flag = ''; sync(); renderBar(); render(); }); bar2.append(cl); }
  };
  const detail = (r) => { const g = mk('div', 'dg'); const d1 = mk('div'); d1.append(mk('h3', '', 'What to do'), mk('p', '', r.action)); if (r.summary) d1.append(mk('p', 'sub', r.summary)); const lk = mk('p'); lk.style.cssText = 'display:flex;gap:10px;flex-wrap:wrap;align-items:center'; lk.append(lbtn('Open full page', 'link', VC.cveUrl(r.cve), 'pri'), VC.share(VC.cveUrl(r.cve))); if (VC.safeUrl(r.advisory)) lk.append(VC.link(r.advisory, 'Vendor advisory ↗')); d1.append(lk); const f = VC.fixes(r); if (f) d1.append(f);
    g.append(d1, VC.facts(r), VC.explainer(r, W, false), VC.decodeBlock(r), VC.timeline(r), VC.checks(r)); return g; };
  const row = (r) => { const d = mk('details', 'qi ' + r.priority); d.id = r.cve; const s = mk('summary'); const p = mk('span'); p.append(VC.pill(r.priority)); const cv = mk('span'); cv.append(mk('span', 'cve', r.cve)); if (VC.isMine(r.first_seen)) { const t = mk('span', 'tag ok', 'New'); cv.append(document.createElement('br'), t); } if (r.feed === 'CISA KEV') cv.append(document.createElement('br'), mk('span', 'tag hot', 'KEV')); if (VC.invHit(r, inv)) cv.append(mk('span', 'tag warm', 'Affects us')); if (r.call && r.call.lead_days != null) { cv.append(document.createElement('br'), mk('span', 'tag ok', 'Called ' + r.call.lead_days + 'd early')); }
    const af = mk('span'); af.append(mk('b', '', VC.label(r)), mk('div', 'vp', r.title)); const cvss = mk('span', 'num', r.cvss != null && r.cvss !== '' ? String(r.cvss) : '—'); const ex = mk('span'); const ec = VC.isTrue(r.weaponized) ? 'ex active' : r.exploitation === 'active' ? 'ex active' : r.exploitation === 'poc' ? 'ex poc' : 'ex'; ex.append(mk('span', ec, r.exploitation === 'active' ? 'Exploited' : exText(r))); const sl = VC.slaText(r); if (sl) { const e = mk('span', 'sla ' + sl.cls, sl.t); ex.append(e); }
    const cf = mk('span', 'meter' + ((+r.confidence || 0) < 60 ? ' lo' : '')); const m = mk('span'); const mi = mk('i'); mi.style.width = (+r.confidence || 0) + '%'; m.append(mi); cf.append(m, document.createTextNode((+r.confidence || 0) + '%')); const ac = mk('span', 'act wide', r.action);
    s.append(p, cv, af, cvss, ex, cf, ac); d.append(s); d.addEventListener('toggle', () => { if (d.open && !d.dataset.f) { d.dataset.f = 1; d.append(detail(r)); } }); return d; };
  const render = () => { const f = filtered(); list.replaceChildren(); cnt.textContent = 'Showing ' + fmt(Math.min(S.limit, f.length)) + ' of ' + fmt(f.length) + ' matching vulnerabilities' + (S.flag && FLAGS[S.flag] ? ' · ' + FLAGS[S.flag][0].toLowerCase() : '') + (S.plat ? ' on ' + S.plat : '') + (S.q ? ' for “' + S.q + '”' : '') + '.'; if (!f.length) list.append(mk('p', 'empty', 'Nothing matches these filters.')); for (const r of f.slice(0, S.limit)) list.append(row(r)); moreB.hidden = f.length <= S.limit;
    const h = decodeURIComponent(location.hash.slice(1)); if (h) { const el = document.getElementById(h); if (el && !el.open) { el.open = true; el.scrollIntoView({ block: 'start' }); } } };
  return Promise.all([VC.data('vulns.json'), VC.weaknesses()]).then(([v, w]) => { rows = v.rows; W = w; renderBar(); render(); });
}

/* ====================== CVE PAGE ====================== */
function cve(main) {
  const id = (VC.qs('id') || '').toUpperCase().trim();
  if (!/^CVE-\d{4}-\d{4,}$/.test(id)) { header(main, 'Vulnerability not found', 'That address does not hold a valid CVE ID. Try the search box above.'); return; }
  document.title = id + ' · Vulnerability Command Center';
  const load = VC.data('cve/' + id + '.json').then(d => d.row).catch(() => VC.data('vulns.json').then(v => v.rows.find(r => r.cve === id)));
  return Promise.all([load, VC.weaknesses()]).then(([r, W]) => {
    if (!r) { header(main, id, 'This CVE is not in the current view. The dashboard keeps CISA KEV entries and notable records from the last 72 hours; older or lower-severity CVEs drop out.'); const p = mk('p'); p.append(VC.link('https://www.cve.org/CVERecord?id=' + id, 'Look it up on cve.org ↗')); main.append(p); return; }
    document.title = id + ' · ' + r.title;
    const hero = mk('section', 'hero'); const ids = mk('div', 'ids'); ids.append(VC.pill(r.priority), mk('span', 'cve', r.cve), mk('span', 'tag', PNAME[r.priority])); if (r.feed === 'CISA KEV') ids.append(mk('span', 'tag hot', 'CISA KEV')); if (r.ransomware === 'Known') ids.append(mk('span', 'tag hot', 'Ransomware')); if (VC.isTrue(r.weaponized)) ids.append(mk('span', 'tag hot', 'Weaponized')); if (VC.isMine(r.first_seen)) ids.append(mk('span', 'tag ok', 'New since your visit')); if (r.call && r.call.lead_days != null) ids.append(mk('span', 'tag ok', 'Called ' + r.call.lead_days + 'd early')); if (VC.invHit(r)) ids.append(mk('span', 'tag warm', 'Affects your inventory'));
    const sp = mk('span'); sp.style.flex = '1'; ids.append(sp, VC.share(VC.cveUrl(r.cve)), lbtn('Back to queue', null, 'queue.html'));
    hero.append(ids, mk('h1', '', r.title));
    const sub = mk('p', 'sub'); sub.append(document.createTextNode(VC.label(r) + ' · ')); sub.append(a('platform.html?p=' + VC.slug(r.platform), r.platform || '—')); sub.append(document.createTextNode(' · published ' + VC.dfmt(r.published))); hero.append(sub);
    const ac = mk('div', 'action ' + r.priority); ac.append(mk('b', '', 'What to do: '), document.createTextNode(r.action)); hero.append(ac);
    if (r.call) { const cl = mk('p', 'callit'); const l = a('track.html', 'Track record'); if (r.call.lead_days != null) cl.append(mk('b', '', 'Called it. '), document.createTextNode('Flagged as an early call on ' + VC.fdt(r.call.flagged) + ', ' + r.call.lead_days + ' day' + (r.call.lead_days === 1 ? '' : 's') + ' before CISA confirmed exploitation. '), l); else if (r.feed !== 'CISA KEV') cl.append(mk('b', '', 'Logged as an early call '), document.createTextNode('on ' + VC.fdt(r.call.flagged) + (r.call.reasons.length ? ' (' + r.call.reasons.map(x => (REASON[x] || x).toLowerCase()).join(', ') + ')' : '') + '. It will be graded if CISA confirms exploitation. '), l); if (cl.childNodes.length) hero.append(cl); }
    main.append(hero);
    const sl = VC.slaText(r);
    const fx = mk('div', 'facts'); const fct = (v, l, col) => { const d = mk('div'); const b = mk('b', 'num', v); if (col) b.style.color = col; d.append(b, mk('span', '', l)); return d; };
    fx.append(fct(r.cvss != null && r.cvss !== '' ? String(r.cvss) : '—', 'CVSS severity', (+r.cvss >= 9) ? 'var(--r)' : (+r.cvss >= 7 ? 'var(--a)' : null)), fct(VC.pct(r.epss === '' ? null : r.epss), 'EPSS: chance of exploitation in 30 days'), fct(exText(r), 'Exploitation', r.exploitation === 'active' ? 'var(--r)' : null), fct(sl ? sl.t : '—', 'Deadline ' + (r.sla_due ? VC.dfmt(r.sla_due) : ''), sl && sl.cls === 'od' ? 'var(--r)' : null), fct((+r.confidence || 0) + '%', 'Validation confidence'), fct((r.corroboration ?? '—') + ' / 7', 'Independent signals'));
    main.append(fx);
    if (r.summary) { const s = card('Description', 'doc'); s.append(mk('p', '', r.summary)); const lk = mk('p'); lk.style.cssText = 'display:flex;gap:14px;flex-wrap:wrap'; if (VC.safeUrl(r.advisory)) lk.append(VC.link(r.advisory, 'Vendor advisory ↗')); lk.append(VC.link('https://www.cve.org/CVERecord?id=' + r.cve, 'CVE record ↗'), VC.link('https://nvd.nist.gov/vuln/detail/' + r.cve, 'NVD ↗')); if (r.feed === 'CISA KEV') lk.append(VC.link('https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + r.cve, 'CISA KEV entry ↗')); s.append(lk); main.append(s); }
    const g = mk('div', 'grid2');
    const c1 = card('Facts and evidence', 'layers'); const d1 = mk('div', 'dg'); d1.style.padding = '0'; d1.append(VC.facts(r), VC.checks(r)); c1.append(d1);
    const c2 = card('Understand it', 'book', { color: 'var(--g)' }); const d2 = mk('div', 'dg'); d2.style.padding = '0'; d2.append(VC.explainer(r, W, true), VC.decodeBlock(r)); c2.append(d2);
    const c3 = card('Timeline', 'clock', { color: 'var(--a)' }); const d3b = mk('div', 'dg'); d3b.style.padding = '0'; d3b.append(VC.timeline(r)); const f = VC.fixes(r); if (f) d3b.append(f); c3.append(d3b);
    g.append(c1, c2, c3); main.append(g);
  });
}

/* ====================== THREATS ====================== */
function threats(main) {
  header(main, 'Threat intelligence', 'What attackers are using, who is being hit, and how fast the picture is changing.');
  return Promise.all([VC.data('summary.json'), VC.dataOr('insights.json'), VC.dataOr('intake.json'), VC.dataOr('history.json')]).then(([S, I, IN, H]) => {
    const T = S.ticker || []; if (T.length) { const tk = mk('div', 'tick'); tk.append(mk('span', 'tl', 'EXPLOITED')); const tv = mk('div', 'tv'); const tr = mk('div', 'tr'); for (let k = 0; k < 2; k++) for (const r of T) { const s = mk('a'); s.href = VC.cveUrl(r.cve); s.style.cssText = 'color:var(--ink);text-decoration:none'; s.append(mk('b', '', r.cve), document.createTextNode(VC.label(r))); tr.append(s); } tv.append(tr); tk.append(tv); main.append(tk); }
    const ins = card('Insights', 'bulb', { id: 'insights', color: 'var(--a)', sub: 'Patterns computed from the last 12 months of CISA KEV and the current view.' }); const ib = mk('div', 'ins'); for (const x of (I && I.rows) || []) { const d = mk('div', 'in'); d.append(mk('h3', '', x.title), mk('b', '', x.value), mk('p', '', x.text)); if (x.link) d.append(a(x.link, 'Explore →')); ib.append(d); } ins.append(ib); main.append(ins);
    const g = mk('div', 'grid2'); main.append(g);
    /* radar */
    const rc = card('Exploitation radar', 'radar', { color: 'var(--r)', sub: 'Each blip is a P1 (red) or P2 (amber) vulnerability, grouped by platform. Closer to the centre means higher CVSS.' }); const rd = mk('div', 'radar'); rc.append(rd); g.append(rc);
    const R = S.radar || []; const plats = [...new Set(R.map(r => r.platform))]; const ns = 'http://www.w3.org/2000/svg'; const sv = document.createElementNS(ns, 'svg'); sv.setAttribute('viewBox', '-110 -110 220 220'); sv.setAttribute('role', 'img'); sv.setAttribute('aria-label', 'Radar of P1 and P2 vulnerabilities'); const sww = mk('div', 'sweepw'); sww.append(mk('div', 'sweep')); rd.append(sww, sv); const tip = VC.tip(rd);
    const sel = d3.select(sv); for (const rr of [25, 50, 75, 100]) sel.append('circle').attr('class', 'rg').attr('r', rr); plats.forEach((p, i) => { const ang = 2 * Math.PI * i / plats.length - Math.PI / 2; sel.append('line').attr('class', 'rg').attr('x1', 0).attr('y1', 0).attr('x2', 100 * Math.cos(ang)).attr('y2', 100 * Math.sin(ang)); });
    const hsh = (s) => { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967295; };
    for (const r of R) { const i = plats.indexOf(r.platform); const span = 2 * Math.PI / Math.max(1, plats.length); const ang = -Math.PI / 2 + span * i + span * (.15 + .7 * hsh(r.cve)); const cv = +r.cvss || 0; const rad = cv ? Math.min(90, 12 + (10 - Math.min(10, cv)) * 22 + hsh(r.cve + 'r') * 10) : 85 + hsh(r.cve + 'r') * 8; const col = r.priority === 'P1' ? 'var(--r)' : 'var(--a)';
      sel.append('circle').attr('class', 'bp').attr('cx', rad * Math.cos(ang)).attr('cy', rad * Math.sin(ang)).attr('r', r.priority === 'P1' ? 3.6 : 2.8).style('fill', col).style('color', col).attr('tabindex', 0).on('pointerenter', (e) => { const [x, y] = d3.pointer(e, rd); tip.show([r.cve, r.title, r.platform + ' · CVSS ' + (r.cvss ?? '—')], x, y + 10); }).on('pointerleave', () => tip.hide()).on('click', () => { location.href = VC.cveUrl(r.cve); }); }
    rc.append(legend([['var(--r)', 'P1 exploited (' + R.filter(r => r.priority === 'P1').length + ')'], ['var(--a)', 'P2 this week (' + R.filter(r => r.priority === 'P2').length + ')']]));
    /* intake pulse */
    const pc = card('New CVE records, last 72 hours', 'pulse', { color: 'var(--g)', sub: 'Records published by every CNA, per hour, by severity.' }); const ph = mk('div'); pc.append(ph, legend([['var(--r)', 'Critical'], ['var(--a)', 'High'], ['var(--c2)', 'Medium/low'], ['var(--un)', 'Not scored']])); g.append(pc);
    const ir = (IN && IN.rows) || []; VC.barChart(ph, ir.map(h => { const d = new Date(h.hour); return { segs: [[h.critical, 'var(--r)'], [h.high, 'var(--a)'], [h.medium_low, 'var(--c2)'], [h.unscored, 'var(--un)']], label: d.getHours() === 0 ? d3.timeFormat('%b %-d')(d) : '', lines: [d3.timeFormat('%b %-d, %-I %p')(d), h.total + ' records', h.critical + ' critical · ' + h.high + ' high'] }; }), { h: 230, pad: .1, aria: 'New CVE records per hour' });
    /* KEV weeks */
    const kc = card('Added to CISA KEV per week', 'shield', { color: 'var(--v)', sub: 'Confirmed exploitation, last 26 weeks.' }); const kh = mk('div'); kc.append(kh, legend([['var(--c2)', 'Added'], ['var(--r)', 'Linked to ransomware']])); kevWeeks(kh, S.kev_weeks || []); g.append(kc);
    /* vendors */
    const vc = card('Most-exploited vendors, 12 months', 'alert', { color: 'var(--r)', sub: 'KEV additions per vendor; the darker share is linked to ransomware.' }); const vr = mk('div', 'vr'); const V = S.vendors || []; const mx = d3.max(V, v => v.added) || 1; for (const v of V) { const n = a('queue.html?q=' + encodeURIComponent(v.vendor), v.vendor, 'n'); const b = mk('div', 'b'); const i1 = mk('i'); i1.style.cssText = 'width:' + (100 * v.added / mx) + '%;background:var(--c2)'; const i2 = mk('i'); i2.style.cssText = 'width:' + (100 * v.ransomware / mx) + '%;background:var(--r)'; b.append(i1, i2); vr.append(n, b, mk('span', 'sub num', v.added + (v.ransomware ? ' · ' + v.ransomware + ' ransomware' : ''))); } vc.append(vr); g.append(vc);
    /* history */
    const hc = card('Daily trend', 'trend', { sub: 'One point per day since tracking began.' }); main.append(hc); const hr = (H && H.rows) || [];
    if (hr.length < 2) hc.append(mk('p', 'empty', 'Trend lines appear once there are two days of history. Today: ' + (hr[0] ? hr[0].p1 + ' P1 exploited, ' + hr[0].overdue + ' past deadline, ' + hr[0].weaponized + ' weaponized.' : 'no data yet.')));
    else { const hh = mk('div'); hc.append(hh, legend([['var(--r)', 'P1 exploited'], ['var(--a)', 'Past deadline'], ['var(--c2)', 'Weaponized']])); const pts = (k) => hr.map(d => ({ x: new Date(d.date + 'T12:00:00'), y: +d[k] || 0 })); VC.lineChart(hh, [{ name: 'P1', color: 'var(--r)', pts: pts('p1') }, { name: 'Past deadline', color: 'var(--a)', pts: pts('overdue') }, { name: 'Weaponized', color: 'var(--c2)', pts: pts('weaponized') }], { h: 220, aria: 'Daily P1, past-deadline and weaponized counts' }); }
  });
}

/* ====================== PLATFORMS ====================== */
function platforms(main) {
  header(main, 'Platforms', 'Blast radius by platform: how many vulnerabilities in view hit each part of the estate, by priority. Pick a platform for its own page.');
  return VC.data('summary.json').then(S => {
    const P = S.platforms || []; const c = card('Blast radius', 'grid', { sub: 'Cells are shaded by count. Sorted by exploited (P1) first.' }); main.append(c);
    const g = mk('div', 'blast'); const hd = mk('div', 'br hd'); for (const h of ['Platform', 'P1', 'P2', 'P3', 'P4', 'Total']) hd.append(mk('span', '', h)); g.append(hd);
    const mx = { P1: d3.max(P, p => p.P1) || 1, P2: d3.max(P, p => p.P2) || 1, P3: d3.max(P, p => p.P3) || 1, P4: d3.max(P, p => p.P4) || 1 };
    for (const p of [...P].sort((x, y) => y.P1 - x.P1 || y.P2 - x.P2 || y.total - x.total)) { const r = mk('a', 'br'); r.href = 'platform.html?p=' + p.slug; r.append(mk('span', 'nm', p.platform)); for (const k of ['P1', 'P2', 'P3', 'P4']) { const s = mk('span', 'c' + (p[k] ? '' : ' z'), fmt(p[k])); if (p[k]) s.style.background = 'color-mix(in srgb,' + PCOL[k] + ' ' + Math.round(8 + 42 * p[k] / mx[k]) + '%,transparent)'; r.append(s); } r.append(mk('span', 't num', fmt(p.total))); g.append(r); }
    c.append(g);
    const cards = mk('div', 'grid3'); main.append(cards);
    for (const p of P) { const k = mk('a', 'card'); k.href = 'platform.html?p=' + p.slug; k.style.cssText = 'text-decoration:none;color:inherit;display:block'; k.append(mk('h2', '', p.platform)); const b = mk('div', 'slabar'); for (const q of ['P1', 'P2', 'P3', 'P4']) { if (!p[q]) continue; const i = mk('i'); i.style.cssText = 'display:block;flex:' + p[q] + ';background:' + PCOL[q]; b.append(i); } k.append(b, mk('p', 'sub', fmt(p.P1) + ' exploited · ' + fmt(p.P2) + ' this week · ' + fmt(p.total) + ' in view')); cards.append(k); }
  });
}

/* ====================== ONE PLATFORM ====================== */
function platform(main) {
  const slug = VC.slug(VC.qs('p') || '');
  return VC.data('platform/' + slug + '.json').then(P => {
    document.title = P.platform + ' · Vulnerability Command Center';
    header(main, P.platform, 'Every vulnerability in view for this platform, plus its exploitation history in CISA KEV.', [lbtn('Open in queue', 'wrench', 'queue.html?plat=' + encodeURIComponent(P.platform)), VC.share('platform.html?p=' + slug), lbtn('All platforms', null, 'platforms.html')]);
    const k = mk('div', 'kpis'); const tile = (l, v, ic, col, href) => { return kpi(l, v, ic, col, href, null); };
    k.append(tile('Exploited · P1', P.counts.P1, 'alert', 'var(--r)', 'queue.html?pri=P1&plat=' + encodeURIComponent(P.platform)), tile('This week · P2', P.counts.P2, 'up', 'var(--a)', 'queue.html?pri=P2&plat=' + encodeURIComponent(P.platform)), tile('KEV entries, 12 months', P.kev_12m, 'shield', 'var(--v)', 'queue.html?feed=kev&plat=' + encodeURIComponent(P.platform)), tile('KEV entries, all time', P.kev_ever, 'layers', 'var(--c2)', '#'), tile('Linked to ransomware, all time', P.ransomware_ever, 'bug', 'var(--r)', '#'));
    k.querySelectorAll('a[href="#"]').forEach(x => x.removeAttribute('href')); main.append(k);
    const g = mk('div', 'grid2'); main.append(g);
    const mc = card('Added to KEV per month', 'shield', { color: 'var(--v)', sub: 'Last 12 months.' }); const mh = mk('div'); mc.append(mh); g.append(mc);
    VC.barChart(mh, (P.months || []).map(m => ({ segs: [[m.added, 'var(--c2)']], label: d3.timeFormat('%b')(new Date(m.month + '-15')), lines: [d3.timeFormat('%B %Y')(new Date(m.month + '-15')), m.added + ' added to KEV'] })), { h: 180, aria: 'KEV additions per month' });
    const wc = card('Most common weaknesses', 'book', { color: 'var(--g)', sub: 'Weakness types behind this platform\'s vulnerabilities in view.' }); const vr = mk('div', 'vr'); const W = P.weaknesses || []; const mx = d3.max(W, w => w.count) || 1; for (const w of W) { const n = a('learn.html#' + w.id, w.name, 'n'); n.title = w.id + ': ' + w.name; const b = mk('div', 'b'); const i = mk('i'); i.style.cssText = 'width:' + (100 * w.count / mx) + '%;background:var(--g)'; b.append(i); vr.append(n, b, mk('span', 'sub num', fmt(w.count))); } if (!W.length) wc.append(mk('p', 'empty', 'No weakness data.')); wc.append(vr);
    if ((P.vendors || []).length) { const vt = mk('p', 'sub'); vt.style.marginTop = '12px'; vt.textContent = 'Top vendors: ' + P.vendors.map(v => v[0] + ' (' + v[1] + ')').join(', '); wc.append(vt); } g.append(wc);
    const rc = card('Vulnerabilities in view', 'wrench', { color: 'var(--r)', more: ['Filter in queue', 'queue.html?plat=' + encodeURIComponent(P.platform)], sub: 'Up to 80, highest priority first.' }); const tb = mk('table', 'tbl'); const th = mk('tr'); for (const h of ['', 'CVE', 'Affected', 'CVSS', 'Exploitation', 'Deadline']) th.append(mk('th', '', h)); tb.append(th);
    for (const r of P.rows || []) { const tr = mk('tr', 'lnk'); tr.addEventListener('click', () => { location.href = VC.cveUrl(r.cve); }); const s = VC.slaText(r); const t1 = mk('td'); t1.append(VC.pill(r.priority)); const t2 = mk('td'); t2.append(cveA(r.cve)); const t3 = mk('td'); t3.append(mk('div', '', VC.label(r)), mk('div', 'sub', r.title)); tr.append(t1, t2, t3, mk('td', 'r', r.cvss ?? '—'), mk('td', '', exText(r)), mk('td', s ? s.cls : '', s ? s.t : '—')); tb.append(tr); }
    const sc = mk('div', 'scroll'); sc.append(tb); rc.append(sc); main.append(rc);
  }).catch(() => { header(main, 'Platform not found', 'Pick one from the platforms page.', [lbtn('All platforms', 'grid', 'platforms.html', 'pri')]); });
}

/* ====================== BRIEFINGS ====================== */
function briefings(main) {
  header(main, 'Briefings', 'The 60-second brief, what changed since the previous sync, and the weekly archive.', [lbtn('RSS feed', 'rss', 'feed.xml')]);
  return Promise.all([VC.dataOr('brief.json'), VC.dataOr('briefs.json'), VC.dataOr('changes.json')]).then(([B, BS, C]) => {
    const arch = (BS && BS.rows) || []; const bc = card('Brief', 'doc', { id: 'brief' }); main.append(bc); const wk = mk('div', 'wk'); const body = mk('div');
    const show = (w) => { const b = (w && arch.find(x => x.week === w)) || B || arch[0]; body.replaceChildren(); if (!b) { body.append(mk('p', 'empty', 'No brief yet.')); return; } wk.querySelectorAll('a').forEach(x => x.setAttribute('aria-current', String(x.dataset.w === b.week))); const hh = bc.querySelector('h2'); hh.lastChild.textContent = ''; hh.childNodes.forEach(n => { if (n.nodeType === 3) n.textContent = (b === B ? 'Today\'s brief · ' : 'Week ' + b.week.split('-W')[1] + ' brief · ') + VC.dfmt(b.date); });
      const hl = mk('p'); hl.style.cssText = 'font-size:17px;font-weight:700;margin:4px 0 14px'; hl.textContent = b.headline; body.append(hl); const ul = mk('ul', 'bi'); const TC = { 'Newly exploited': 't1', Deadlines: 't2', 'Exploit code': 't2', Learn: 't5' }; for (const it of b.items || []) { const li = mk('li'); li.append(mk('span', 'tg ' + (TC[it.tag] || ''), it.tag)); const t = it.link ? a(it.link, it.text) : mk('span', '', it.text); li.append(t); ul.append(li); } body.append(ul); };
    for (const r of arch) { const l = mk('a', '', 'W' + r.week.split('-W')[1] + ' · ' + d3.timeFormat('%b %-d')(new Date(r.date + 'T12:00:00'))); l.href = '#' + r.week; l.dataset.w = r.week; l.addEventListener('click', (e) => { e.preventDefault(); history.replaceState(null, '', '#' + r.week); show(r.week); }); wk.append(l); }
    bc.append(body); if (arch.length > 1) { const p = mk('p', 'sub', 'Weekly archive'); p.style.marginTop = '16px'; bc.append(p, wk); }
    show(location.hash.slice(1) || null);
    /* changes */
    const cc = card('Changes since the previous sync', 'trend', { id: 'changes', color: 'var(--a)', sub: C ? 'Compared with the sync at ' + VC.fdt(C.since) + '.' : '' }); main.append(cc);
    if (!C) { cc.append(mk('p', 'empty', 'Change tracking is unavailable.')); return; }
    if (C.first_run) { cc.append(mk('p', 'empty', 'Changes appear from the second sync onwards.')); return; }
    const SEC = [['new_kev', 'Newly confirmed exploited (added to KEV)', 'var(--r)', 'shield'], ['escalated', 'Escalated priority', 'var(--a)', 'up'], ['epss_jumps', 'EPSS jumped 10 points or more', 'var(--v)', 'trend'], ['new_fix', 'Fix now available', 'var(--g)', 'fix'], ['new', 'Newly in view', 'var(--c2)', 'layers']];
    const g = mk('div', 'grid2'); cc.append(g); let any = false;
    for (const [k, l, col, ic] of SEC) { const L = C[k] || []; const n = (C.counts && C.counts[k]) ?? L.length; const box = mk('div'); const h = mk('h3', 'ch'); h.style.cssText = 'font-size:14px;margin:4px 0'; const s = icon(ic, 18); s.style.color = col; h.append(s, document.createTextNode(l + ' · ' + fmt(n))); box.append(h); if (!L.length) box.append(mk('p', 'empty', 'None.')); else any = true; for (const r of L.slice(0, 12)) box.append(escRow(r.cve, r.title, k === 'escalated' && r.from ? r.from + ' → ' + r.priority : k === 'epss_jumps' && r.epss != null ? VC.pct(r.epss) : r.priority, col, ic)); if (L.length > 12) box.append(mk('p', 'sub', '+ ' + (L.length - 12) + ' more')); g.append(box); }
    if (C.counts && C.counts.aged_out) cc.append(mk('p', 'sub', fmt(C.counts.aged_out) + ' items aged out of view since the previous sync.'));
    if (location.hash === '#changes') cc.scrollIntoView();
  });
}

/* ====================== LEARN ====================== */
const GLOSSARY = [
  ['cve', 'CVE', 'A unique ID (CVE-YEAR-NUMBER) for one publicly known vulnerability, so everyone refers to the same flaw. The record says what\'s affected and links to advisories.'],
  ['cna', 'CNA', 'A CVE Numbering Authority: an organisation (usually the vendor, sometimes a research group) allowed to assign CVE IDs and publish records for its scope. The CNA\'s own score is the one most tools now use.'],
  ['scores', 'CVSS score', 'A 0–10 rating of how severe exploitation would be, built from factors like network reachability, login needed and impact. It doesn\'t say how likely an attack is; for that, look at KEV and EPSS. Since 2026 NIST\'s NVD no longer routinely adds its own scores.'],
  ['kev', 'CISA KEV', 'The US government\'s list of vulnerabilities with reliable evidence of exploitation in the wild. It\'s the strongest "patch this first" signal available, and the basis for P1 here.'],
  ['epss', 'EPSS', 'A daily probability (0–100%) that a CVE will be exploited in the next 30 days, from FIRST\'s model trained on real attack data. Useful for ranking the thousands of CVEs that aren\'t in KEV yet.'],
  ['ssvc', 'SSVC', 'CISA\'s decision model for each new CVE: is it exploited (none / proof of concept / active), can attacks be automated, and how much control does an attacker gain. It drives CISA\'s own response priority.'],
  ['poc', 'PoC vs weaponized', 'A proof of concept shows a flaw is real; weaponized code (Metasploit, Nuclei, Exploit-DB) is ready to aim at targets. The gap between disclosure and weaponization is often only days.'],
  ['priority', 'P1 to P4', 'This dashboard\'s ranking. P1: exploited now. P2: exploit code exists, high EPSS, or critical and automatable. P3: high severity, no exploitation signal. P4: keep an eye on it.'],
];
function learn(main) {
  header(main, 'Learn', 'Plain-language explainers for the terms and weakness types behind everything on this site. Conceptual and defensive: what each one is, why it keeps happening, and how it\'s fixed.');
  const gc = card('Glossary', 'info', { id: 'glossary' }); const gl = mk('div', 'gls'); for (const [id, t, d] of GLOSSARY) { const e = mk('div'); e.id = id; e.append(mk('b', '', t), document.createTextNode(d)); gl.append(e); } gc.append(gl); main.append(gc);
  return VC.data('weaknesses.json').then(w => {
    const lc = card('Weakness library', 'book', { id: 'library', color: 'var(--g)', sub: w.items.length + ' explainers covering ' + (w.coverage_pct ?? '—') + '% of the vulnerabilities in view. Numbers show how many are in view now and how many CISA has confirmed exploited all time.' }); main.append(lc);
    const fi = mk('input', 'q'); fi.type = 'search'; fi.placeholder = 'Filter explainers'; fi.setAttribute('aria-label', 'Filter explainers'); fi.style.maxWidth = '360px'; lc.append(fi);
    const fams = {}; for (const it of w.items) (fams[it.family] = fams[it.family] || []).push(it);
    const boxes = [];
    for (const [f, items] of Object.entries(fams)) { const sec = mk('div', 'fam'); sec.style.marginTop = '16px'; sec.append(mk('h2', '', (w.families && w.families[f]) || f)); const gr = mk('div', 'wlib'); for (const it of items.sort((x, y) => (y.in_view || 0) - (x.in_view || 0))) { const d = mk('details', 'w'); d.id = it.id; const s = mk('summary'); s.append(mk('b', '', it.name), (() => { const n = mk('span', 'n'); n.append(mk('strong', 'num', fmt(it.in_view || 0)), document.createTextNode('in view')); return n; })(), mk('small', '', it.id + ' · ' + fmt(it.kev_all_time || 0) + ' exploited all time')); d.append(s); const b = mk('div', 'wb'); const P = (lab, txt) => { const p = mk('p'); p.append(mk('em', '', lab), document.createTextNode(txt)); return p; }; b.append(P('What it is', it.what), P('Think of it as', it.analogy), P('Why it keeps happening', it.why), P('How it gets fixed', it.fix), P('Until you can patch', it.mitigate));
      if ((it.examples || []).length) { const ex = mk('div'); ex.append(mk('em', '', 'In view right now')); for (const e of it.examples) { const r = mk('div'); r.style.cssText = 'display:flex;gap:8px;align-items:center;margin-top:4px;font-size:12.5px'; const cl = cveA(e.cve); cl.style.flex = 'none'; const pl = VC.pill(e.priority); pl.style.flex = 'none'; const tt = mk('span', 'sub', e.title); tt.style.margin = '0'; r.append(pl, cl, tt); ex.append(r); } b.append(ex); }
      const l = mk('p', 'sub'); l.append(a('queue.html?q=' + it.id, 'All ' + it.id + ' in the queue'), document.createTextNode(' · '), VC.link('https://cwe.mitre.org/data/definitions/' + it.id.split('-')[1] + '.html', 'MITRE CWE ↗'), document.createTextNode(' · '), VC.share('learn.html#' + it.id)); b.append(l); d.append(b); gr.append(d); boxes.push([d, (it.id + ' ' + it.name + ' ' + it.what).toLowerCase(), sec]); } sec.append(gr); lc.append(sec); }
    fi.addEventListener('input', () => { const q = fi.value.toLowerCase().trim(); for (const [d, t] of boxes) d.hidden = q && !t.includes(q); lc.querySelectorAll('.fam').forEach(s => { s.hidden = ![...s.querySelectorAll('details')].some(d => !d.hidden); }); });
    const go = () => { const h = decodeURIComponent(location.hash.slice(1)); if (!h) return; const el = document.getElementById(h); if (!el) return; if (el.tagName === 'DETAILS') el.open = true; el.scrollIntoView({ block: 'start' }); };
    go(); addEventListener('hashchange', go);
  });
}

/* ====================== ABOUT ====================== */
function about(main) {
  header(main, 'Sources & method', 'Where the data comes from, how each record is checked, how priority and deadlines are set, and what this site cannot tell you.', [lbtn('RSS feed', 'rss', 'feed.xml')]);
  return Promise.all([VC.dataOr('feed_health.json'), VC.dataOr('status.json'), VC.dataOr('rules.json')]).then(([F, ST, RU]) => {
    const sc = card('Sources and validation', 'pulse', { id: 'sources', color: 'var(--g)', sub: 'Only official, machine-readable public feeds are ingested. Refreshed automatically every 2 hours by GitHub Actions.' + (ST ? ' Last run ' + VC.fdt(ST.generated) + '.' : '') }); main.append(sc);
    if (ST && ST.stale) sc.append(mk('p', 'err', 'The latest refresh failed; the site is showing the last good data.'));
    const t = mk('table', 'tbl'); const th = mk('tr'); for (const h of ['Source', 'Authority', 'Records', 'Source updated', 'In view', 'Check pass rate', 'Check applied']) th.append(mk('th', ['Records', 'In view', 'Check pass rate'].includes(h) ? 'r' : '', h)); t.append(th);
    for (const r of (F && F.rows) || []) { const tr = mk('tr'); const s = mk('td'); s.append(VC.link(r.url, r.source)); tr.append(s, mk('td', '', r.authority), mk('td', 'r', fmt(r.records)), mk('td', '', r.source_updated ? VC.fdt(r.source_updated) : '—'), mk('td', 'r', fmt(r.in_view)), mk('td', 'r', r.validated_pct != null && r.validated_pct !== '' ? r.validated_pct + '%' : '—'), mk('td', 'sub', r.check)); t.append(tr); }
    const w = mk('div', 'scroll'); w.append(t); sc.append(w);
    if (ST && (ST.notes || []).length) { const p = mk('p', 'sub'); p.style.marginTop = '10px'; p.textContent = 'This run: ' + ST.notes.join(' · ') + '.'; sc.append(p); }
    const g = mk('div', 'grid2'); main.append(g);
    const ck = card('Authenticity and accuracy checks', 'check', { color: 'var(--g)' }); const ul = mk('ul', 'ck'); for (const x of ['Record exists in the official CVE List and is PUBLISHED; rejected or reserved IDs are dropped', 'Assigned by a named CVE Numbering Authority', 'Independently triaged by CISA (Vulnrichment SSVC)', 'Vendor advisory or patch is referenced', 'CNA, CISA and NVD scores agree within 1.0 (a gap over 1.5 is flagged as a dispute)', 'For KEV entries, CISA\'s vendor matches the CVE record', 'Linux and open-source records: Ubuntu or Debian advisory found']) ul.append(mk('li', '', x)); ck.append(ul, mk('p', 'sub', 'Confidence is the share of applicable checks passed. Corroboration counts independent signals: KEV, CISA triage, NVD, vendor advisory, distro advisory, exploit data, EPSS. A run only publishes if it passes a gate: fresh timestamps, at least 1,000 KEV entries, every KEV entry from the last 30 days in view, new-CVE volume no lower than a quarter of the recent daily median (so quiet weekends and holidays pass but a broken feed doesn\'t), an intact prediction ledger, and scoring rules that match their published version. Otherwise the last good data stays up, marked stale.')); g.append(ck);
    const cur = RU && RU.versions ? RU.versions[RU.versions.length - 1] : null;
    const pr = card('Priority and deadlines', 'alert', { id: 'rules', color: 'var(--r)', sub: cur ? 'Scoring rules version ' + cur.version + ', in force since ' + VC.dfmt(cur.from) + '.' : '' });
    const DL = { P1: 'Deadline: CISA\'s due date, else 3 days.', P2: 'Deadline: 7 days.', P3: 'Deadline: 30 days.', P4: 'Target: 90 days.' }; const NM = { P1: 'P1 Patch now', P2: 'P2 This week', P3: 'P3 Plan', P4: 'P4 Monitor' };
    const dl = mk('dl', 'kv'); for (const p of ['P1', 'P2', 'P3', 'P4']) dl.append(mk('dt', '', NM[p]), mk('dd', '', ((cur && cur.rules && cur.rules[p]) || '') + ' ' + DL[p])); pr.append(dl, mk('p', 'sub', 'Deadlines count from first disclosure, not from when you first saw it. Medium and low new CVEs are screened out unless exploited, weaponized, EPSS ≥ 10%, or from a watch-list vendor. Platform comes from the affected vendor and product, then from the assigning CNA.'));
    if (RU && RU.versions) { const h = mk('h3', 'ch', 'Rule changes'); h.style.cssText = 'font-size:14px;margin:14px 0 6px'; pr.append(h); const ul = mk('ul'); ul.style.cssText = 'margin:0;padding-left:18px;font-size:13px;display:grid;gap:4px'; for (const v of [...RU.versions].reverse()) ul.append(mk('li', '', 'Version ' + v.version + ' (' + VC.dfmt(v.from) + '): ' + v.summary)); pr.append(ul, mk('p', 'sub', 'The rules are versioned so the track record can show which rules made each call. A change to the rules can\'t ship without a new version here.')); }
    g.append(pr);
    const lim = card('Limitations', 'info', { color: 'var(--a)' }); const ll = mk('ul'); ll.style.cssText = 'margin:0;padding-left:18px;font-size:13px;display:grid;gap:6px'; for (const x of ['The track record only grades calls made since tracking began (Dec 14, 2026); nothing is backdated. The vendor table counts confirmed exploitation, not patch speed, which is not published in a usable form.', 'This is an industry-wide view. It does not know what you run unless you load an inventory, and matching is by vendor and product name only, not version.', 'NIST NVD stopped routinely scoring new CVEs in 2026, so most scores come from the CNA or CISA.', 'EPSS and some exploit feeds can be briefly unreachable; the data health panel says when.', 'The view holds CISA KEV entries plus notable CVE records from the last 72 hours. Older non-KEV CVEs drop out.', 'Informational only. Verify against the vendor advisory before acting.']) ll.append(mk('li', '', x)); lim.append(ll); g.append(lim);
    const pv = card('Privacy', 'shield', { color: 'var(--c2)' }); pv.append(mk('p', '', 'There are no accounts, cookies or analytics. Your inventory CSV, look preference and last-visit time are kept in your own browser (local storage) and never uploaded. Clear them from the queue page or your browser settings.'), mk('p', 'sub', 'Explainers are original plain-language text. CWE identifiers refer to MITRE\'s Common Weakness Enumeration.')); g.append(pv);
  });
}


/* ====================== TRACK RECORD ====================== */
const REASON = { 'cisa-active': 'CISA: exploitation reported', 'cisa-poc': 'CISA: proof of concept', weaponized: 'Weaponized exploit code', epss: 'EPSS 10% or higher', 'critical-automatable': 'Critical and automatable', 'poc-repos': 'Public PoC repositories' };
VC.REASON = REASON;
const reasonTags = (rs) => { const w = mk('span'); for (const x of (Array.isArray(rs) ? rs : String(rs || '').split(',')).filter(Boolean)) w.append(mk('span', 'tag', REASON[x] || x)); return w; };
const plainDate = (s) => s ? VC.dfmt(String(s).slice(0, 10)) : '—';
function track(main) {
  header(main, 'Track record', 'Every early call this dashboard makes is logged when it is made and graded when CISA confirms exploitation. Nothing is backdated, edited or removed.');
  return VC.data('track.json').then(T => {
    const c = T.counts; const k = mk('div', 'kpis');
    const tile = (l, v, ic, col) => { const t = kpi(l, v, ic, col, '#how', null); t.removeAttribute('href'); return t; };
    k.append(tile('Early calls logged since ' + plainDate(T.started), c.calls, 'check', 'var(--c2)'),
      tile(c.graded ? 'Flagged early: ' + fmt(c.called) + ' of ' + fmt(c.graded) + ' newly exploited' : 'Share flagged early (none graded yet)', c.graded ? fmt(c.called) : '—', 'shield', 'var(--g)'),
      tile('Median warning before CISA, days', T.lead_median ?? '—', 'clock', 'var(--a)'),
      tile('Open calls awaiting an outcome', c.open_calls, 'layers', 'var(--v)'));
    const hit = k.children[1].querySelector('b'); if (c.graded) hit.textContent = Math.round(100 * T.recall) + '%';
    main.append(k);
    if (!c.graded) { const n = card('Early days', 'info', { color: 'var(--a)' }); n.append(mk('p', '', 'Tracking began on ' + plainDate(T.started) + '. A call is graded when CISA adds that CVE to its Known Exploited Vulnerabilities catalog, which usually takes days to weeks, and most CVEs never get there. Grades appear here automatically as that happens; until then, every call below is open.')); main.append(n); }
    const pr = T.precision || {};
    if (pr.lift) { const n = card('Are the calls better than chance?', 'trend', { color: 'var(--g)' }); n.append(mk('p', '', 'Of ' + fmt(pr.matured_calls) + ' calls at least 30 days old, ' + (100 * pr.rate).toFixed(1) + '% were confirmed exploited within 90 days, against ' + (100 * pr.baseline_rate).toFixed(1) + '% of the ' + fmt(pr.baseline_n) + ' vulnerabilities that were not called. Called items were ' + pr.lift + '× as likely to be exploited.')); main.append(n); }
    const g = mk('div', 'grid2'); main.append(g);
    const tbl = (rows, cols) => { const t = mk('table', 'tbl'); const th = mk('tr'); for (const [h] of cols) th.append(mk('th', '', h)); t.append(th); for (const r of rows) { const tr = mk('tr'); for (const [, f] of cols) { const td = mk('td'); const v = f(r); if (v instanceof Node) td.append(v); else td.textContent = v ?? '—'; tr.append(td); } t.append(tr); } const w = mk('div', 'scroll'); w.append(t); return w; };
    const aff = (r) => { const d = mk('div'); d.append(cveA(r.cve), mk('div', 'sub', VC.label(r))); return d; };
    const cc = card('Called it', 'check', { color: 'var(--g)', sub: 'Flagged P1 or P2 before CISA confirmed exploitation.' });
    if (!T.called.length) cc.append(mk('p', 'empty', 'None graded yet.')); else cc.append(tbl(T.called, [['Vulnerability', aff], ['Flagged', r => plainDate(r.flagged)], ['CISA confirmed', r => plainDate(r.kev_added)], ['Warning', r => r.lead_days + ' days'], ['Why', r => reasonTags(r.reasons)]]));
    const mc = card('Missed', 'alert', { color: 'var(--r)', sub: 'Confirmed exploited after disclosure, but not flagged in time. Listed so the misses are as visible as the hits.' });
    if (!T.missed.length) mc.append(mk('p', 'empty', 'None yet.')); else mc.append(tbl(T.missed, [['Vulnerability', aff], ['Our best rating', r => r.best ? r.best : 'Not in view (screened out)'], ['Disclosed', r => plainDate(r.published)], ['CISA confirmed', r => plainDate(r.kev_added)]]));
    g.append(cc, mc);
    const wk = T.weeks || []; if (wk.length) { const wc = card('Calls per week', 'trend', { sub: 'How many early calls were made each week, and how many of those CISA has since confirmed exploited.' }); const h = mk('div'); wc.append(h, legend([['var(--c2)', 'Still open'], ['var(--g)', 'Confirmed exploited']])); main.append(wc); VC.barChart(h, wk.map(w => ({ segs: [[w.reached_kev, 'var(--g)'], [w.calls - w.reached_kev, 'var(--c2)']], label: d3.timeFormat('%b %-d')(new Date(w.week + 'T12:00:00')), lines: ['Week of ' + VC.dfmt(w.week), w.calls + ' calls', w.reached_kev + ' confirmed exploited'] })), { h: 180, aria: 'Early calls per week' }); }
    const oc = card('Latest calls', 'layers', { color: 'var(--v)', sub: 'The most recent 60 calls and where each one stands.' });
    oc.append(tbl(T.recent_calls, [['Vulnerability', aff], ['Rating', r => VC.pill(r.best)], ['Flagged', r => VC.fdt(r.flagged)], ['Why', r => reasonTags(r.reasons)], ['Status', r => { const s = mk('span', 'tag ' + (r.status === 'open' ? '' : 'ok'), r.status === 'open' ? 'Open' : 'Confirmed exploited'); return s; }]]));
    main.append(oc);
    if ((T.no_window || []).length) { const nw = card('Exploited at disclosure', 'clock', { color: 'var(--a)', sub: c.no_window + ' vulnerabilities were confirmed exploited on the day they were disclosed. Nobody could have called these in advance, so they are left out of the grade.' }); nw.append(tbl(T.no_window.slice(0, 15), [['Vulnerability', aff], ['Disclosed', r => plainDate(r.published)], ['CISA confirmed', r => plainDate(r.kev_added)]])); main.append(nw); }
    const BR = T.by_rules || []; if (BR.length) { const vc = card('By rules version', 'info', { sub: BR.length > 1 ? 'Results for each version of the scoring rules, so a rule change never mixes with older results.' : 'All calls so far were made under scoring rules version ' + BR[0].version + '. If the rules change, results are reported per version here.', more: ['See the rules', 'about.html#rules'] }); if (BR.length > 1) vc.append(tbl(BR, [['Version', r => 'v' + r.version], ['Calls', r => fmt(r.calls)], ['Graded', r => fmt(r.graded)], ['Flagged early', r => r.graded ? Math.round(100 * r.recall) + '% (' + r.called + ')' : '—'], ['Median warning', r => r.lead_median != null ? r.lead_median + ' days' : '—']])); main.append(vc); }
    const how = card('How grading works', 'info', { id: 'how' }); const ul = mk('ul'); ul.style.cssText = 'margin:0;padding-left:18px;font-size:13px;display:grid;gap:6px';
    for (const x of ['Each refresh logs every vulnerability in view that is not yet in CISA KEV, with the highest priority it has had.', 'A call is the first time one of them is rated P1 or P2. The time and the signals behind it (exploit code, EPSS, CISA triage) are recorded then.', 'When CISA adds a logged CVE to KEV, it is graded: called if the call came on or before the day CISA added it, missed if not.', 'Vulnerabilities CISA added on the day they were disclosed had no window for an early call and are not graded.', 'The share flagged early counts every vulnerability disclosed after tracking began that CISA later confirmed exploited, including ones that never made it into view.', '"Better than chance" compares calls at least 30 days old with everything else in view over the same period.', 'Each call records the version of the scoring rules that made it. Results are split by version whenever the rules change.']) ul.append(mk('li', '', x));
    how.append(ul); main.append(how);
  });
}

/* ====================== VENDOR LEAGUE ====================== */
function vendorsPage(main) {
  header(main, 'Vendor league table', 'How often each vendor\'s products end up confirmed exploited, how fast that happens after disclosure, and how often ransomware is involved. Facts from the CISA KEV catalog and CVE records only.');
  return VC.data('vendors.json').then(V => {
    const o = V.overall; const k = mk('div', 'kpis');
    const tile = (l, v, ic, col) => { const t = kpi(l, v, ic, col, '#', null); t.removeAttribute('href'); return t; };
    k.append(tile('Vendors with confirmed exploitation', o.vendors, 'layers', 'var(--c2)'), tile('Median days, disclosure to confirmed exploitation', o.median_days, 'clock', 'var(--a)'), tile('Exploited at or before disclosure', o.at_disclosure, 'alert', 'var(--r)'), tile('Confirmed within 7 days of disclosure', o.within_7d, 'trend', 'var(--v)'));
    k.children[2].querySelector('span').textContent = 'Exploited at or before disclosure (' + Math.round(100 * o.at_disclosure / Math.max(1, o.timed)) + '%)';
    k.children[3].querySelector('span').textContent = 'Confirmed within 7 days of disclosure (' + Math.round(100 * o.within_7d / Math.max(1, o.timed)) + '%)';
    main.append(k);
    const c = card('League table', 'trend', { color: 'var(--a)', sub: 'Vendors with at least 2 confirmed exploited vulnerabilities. Click a column to sort and a row for the vendor\'s recent entries. Timing uses vulnerabilities disclosed since ' + VC.dfmt(V.timing_from) + '.' }); main.append(c);
    const bar = mk('div', 'bar'); const qi = mk('input', 'q'); qi.type = 'search'; qi.placeholder = 'Filter vendors'; qi.setAttribute('aria-label', 'Filter vendors');
    const ps = mk('select', 'sel'); ps.setAttribute('aria-label', 'Platform'); ps.append(new Option('All platforms', '')); for (const p of [...new Set(V.rows.map(r => r.platform).filter(Boolean))].sort()) ps.append(new Option(p, p));
    bar.append(qi, ps); c.append(bar);
    const COLS = [['vendor', 'Vendor', 0], ['kev_24m', 'Last 24 months', 1], ['kev_total', 'All time', 1], ['ransomware', 'Ransomware', 1], ['median_days', 'Median days to exploitation', 1], ['at_disclosure_pct', 'At disclosure', 1], ['products', 'Products', 1], ['top_cwe_n', 'Most repeated weakness', 1]];
    for (const r of V.rows) r.at_disclosure_pct = r.timed ? r.at_disclosure / r.timed : null;
    let sortK = 'kev_24m', dir = -1, open = null;
    const wrap = mk('div', 'scroll'); c.append(wrap);
    const render = () => { const q = qi.value.trim().toLowerCase(); const rows = V.rows.filter(r => (!q || r.vendor.toLowerCase().includes(q) || r.top_product.toLowerCase().includes(q)) && (!ps.value || r.platform === ps.value)).sort((a, b) => { const x = a[sortK], y = b[sortK]; if (x == null && y == null) return 0; if (x == null) return 1; if (y == null) return -1; return (typeof x === 'string' ? x.localeCompare(y) : x - y) * dir || b.kev_total - a.kev_total; });
      const t = mk('table', 'tbl'); const th = mk('tr');
      for (const [key, l, num] of COLS) { const h = mk('th', num ? 'r' : ''); const b = mk('button', 'sortb', l + (sortK === key ? (dir < 0 ? ' ▼' : ' ▲') : '')); b.type = 'button'; b.addEventListener('click', () => { if (sortK === key) dir = -dir; else { sortK = key; dir = key === 'vendor' || key === 'median_days' ? 1 : -1; } render(); }); h.append(b); h.setAttribute('aria-sort', sortK === key ? (dir < 0 ? 'descending' : 'ascending') : 'none'); th.append(h); }
      t.append(th); const mx = d3.max(V.rows, r => r.kev_24m) || 1;
      rows.slice(0, 150).forEach((r, i) => { const tr = mk('tr', 'lnk'); const v = mk('td'); v.append(mk('b', '', r.vendor), mk('div', 'sub', r.platform)); const k24 = mk('td', 'r'); const tr12 = r.kev_12m - r.kev_prior_12m; k24.append(mk('b', 'num', fmt(r.kev_24m))); const bb = mk('div'); bb.style.cssText = 'height:4px;border-radius:2px;margin-top:4px;background:var(--a);width:' + Math.max(2, 100 * r.kev_24m / mx) + '%;margin-left:auto'; k24.append(bb); if (r.kev_12m || r.kev_prior_12m) k24.append(mk('div', 'sub ' + (tr12 > 0 ? 'od' : ''), (tr12 > 0 ? '▲ ' : tr12 < 0 ? '▼ ' : '') + r.kev_12m + ' vs ' + r.kev_prior_12m + ' prior year'));
        const rw = mk('td', 'r', r.ransomware ? r.ransomware + ' (' + Math.round(100 * r.ransomware / r.kev_total) + '%)' : '0'); if (r.ransomware) rw.style.color = 'var(--r)';
        const md = mk('td', 'r', r.median_days == null ? '—' : (r.median_days <= 0 ? 'At disclosure' : Math.round(r.median_days) + ' days')); md.append(mk('div', 'sub', r.timed ? r.timed + ' timed' : 'no recent data'));
        const ad = mk('td', 'r', r.timed ? Math.round(100 * r.at_disclosure_pct) + '%' : '—');
        const pr = mk('td', 'r', fmt(r.products)); pr.title = 'Most often: ' + r.top_product;
        const cw = mk('td'); if (r.top_cwe) { cw.append(a('learn.html#' + r.top_cwe, r.top_cwe), mk('span', 'sub', ' × ' + r.top_cwe_n)); } else cw.textContent = '—';
        tr.append(v, k24, mk('td', 'r num', fmt(r.kev_total)), rw, md, ad, pr, cw); t.append(tr);
        const dr = mk('tr'); dr.hidden = open !== r.vendor; const dc = mk('td'); dc.colSpan = COLS.length; dc.style.background = 'rgba(56,189,248,.04)';
        tr.addEventListener('click', (e) => { if (e.target.closest('a')) return; open = open === r.vendor ? null : r.vendor; dr.hidden = open !== r.vendor; if (!dr.hidden && !dc.dataset.f) fill(); });
        const fill = () => { dc.dataset.f = 1; const p = mk('p', 'sub', 'In KEV since ' + VC.dfmt(r.first_added) + ' · latest ' + VC.dfmt(r.last_added) + ' · most often ' + r.top_product + (r.repeat_cwes ? ' · ' + r.repeat_cwes + ' weakness type(s) repeated 3+ times' : '')); dc.append(p);
          if (!r.recent.length) { dc.append(mk('p', 'empty', 'Nothing added in the last 24 months.')); return; }
          const it = mk('table', 'tbl'); const h = mk('tr'); for (const x of ['CVE', 'Product', 'Added to KEV', 'Days after disclosure', 'Weakness', '']) h.append(mk('th', '', x)); it.append(h);
          for (const [cv, prod, add, rans, cwe, days] of r.recent) { const rr = mk('tr'); const c1 = mk('td'); c1.append(cveA(cv)); rr.append(c1, mk('td', '', prod), mk('td', '', VC.dfmt(add)), mk('td', 'r', days == null ? '—' : days <= 0 ? 'At disclosure' : String(days))); const c5 = mk('td'); if (cwe) c5.append(a('learn.html#' + cwe, cwe)); rr.append(c5); const c6 = mk('td'); if (rans) c6.append(mk('span', 'tag hot', 'Ransomware')); rr.append(c6); it.append(rr); }
          dc.append(it); };
        if (!dr.hidden) fill(); dr.append(dc); t.append(dr); });
      if (!rows.length) { const tr = mk('tr'); const td = mk('td', 'empty', 'No vendors match.'); td.colSpan = COLS.length; tr.append(td); t.append(tr); }
      wrap.replaceChildren(t); };
    qi.addEventListener('input', render); ps.addEventListener('change', render); render();
    const n = card('How to read this', 'info'); const ul = mk('ul'); ul.style.cssText = 'margin:0;padding-left:18px;font-size:13px;display:grid;gap:6px';
    for (const x of ['Counts are vulnerabilities in CISA\'s Known Exploited Vulnerabilities catalog, grouped by the vendor name CISA uses.', 'Big vendors ship more products, so they appear more. Compare the timing and ransomware columns, and the trend, not just the totals.', 'Days to exploitation run from the CVE\'s public disclosure to CISA confirming exploitation. "At disclosure" means exploitation was confirmed on or before the day it was disclosed (a zero-day). Only vulnerabilities disclosed since ' + VC.dfmt(V.timing_from) + ' are timed, because CISA\'s catalog launched with a backlog of older ones.', 'Patch release dates are not published in a consistent, free, machine-readable form, so this table does not rank how fast vendors ship fixes.']) ul.append(mk('li', '', x));
    n.append(ul); main.append(n);
  });
}

const PAGES = { home, queue, cve, threats, track, vendors: vendorsPage, platforms, platform, briefings, learn, about };
VC.boot((main) => (PAGES[document.body.dataset.page] || home)(main));
})();
