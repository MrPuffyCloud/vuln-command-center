/* How fast the world warns: national cyber agency alerts about each exploited vulnerability.
   Data: data/alerts.json (CISA KEV date as the start, first public alert naming the CVE from each agency).
   Used on the Threat intelligence page (map card) and on each CVE page (list). */
(function () {
'use strict';
const { mk } = VC;
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
const EU = ['AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE'];
const PIN = { EU: 'BE' };   // CERT-EU is drawn at Brussels
let geo = null;
const loadGeo = () => geo || (geo = Promise.all([fetch('assets/countries.json').then(r => r.json()), fetch('assets/world-110m.json').then(r => r.json())])
  .then(([C, W]) => { const land = topojson.feature(W, W.objects.countries); land.features = land.features.filter(f => f.id !== '010'); const num = {}; for (const [k, v] of Object.entries(C)) num[v[3]] = k; return { C, land, num }; }));

const lagTxt = (l) => l == null ? 'no alert yet' : l === 0 ? 'same day' : l > 0 ? '+' + l + ' d' : Math.abs(l) + ' d before';
const lagLong = (l) => l == null ? 'No alert found yet' : l === 0 ? 'Same day as CISA' : l > 0 ? l + (l === 1 ? ' day' : ' days') + ' after CISA' : Math.abs(l) + (l === -1 ? ' day' : ' days') + ' before CISA';
const lagCol = (l) => l == null ? '#64748b' : l < 0 ? '#a78bfa' : d3.interpolateRgb('#22d3ee', '#f59e0b')(Math.min(1, l / 7));
const shortOf = (A, id) => (A.find(a => a.id === id) || {}).short || id;
const nameOf = (A, id) => (A.find(a => a.id === id) || {}).name || id;
const ccLabel = (cc) => cc === 'GB' ? 'UK' : cc;
const order = (A, cv) => A.map(a => ({ a, al: cv.alerts[a.id] })).sort((x, y) => (x.al ? x.al.lag : 1e6) - (y.al ? y.al.lag : 1e6) || (x.al && y.al ? x.al.date.localeCompare(y.al.date) : 0));
const nWarned = (cv) => Object.keys(cv.alerts).length - 1;
const sinceTxt = (al) => 'Our record starts ' + VC.dfmt(al.since) + '. Most agency feeds only reach back a few weeks, so CVEs added before then may be missing alerts that did happen.';

/* ---------- Threat intelligence card ---------- */
VC.alertSpread = function (host) {
  const c = VC.card('How fast the world warns', 'alert', { id: 'alert-spread', color: 'var(--c)', sub: 'From the day CISA confirms a vulnerability is being exploited, which national cyber agencies have published an alert about it, and how quickly. An alert means the agency warned, not that attacks happened in that country.' });
  host.append(c);
  const head = c.querySelector('h2'); const ctl = mk('div', 'am-ctl'); head.append(ctl);
  const pick = mk('div', 'sp-pick'); const wrap = mk('div', 'am-wrap'); const left = mk('div'); const map = mk('div', 'am-map sp-map'); const tl = mk('div', 'sp-tl'); left.append(map, tl);
  const side = mk('div', 'am-side'); wrap.append(left, side);
  const lower = mk('div', 'sp-two'); const foot = mk('div', 'am-foot'); c.append(pick, wrap, lower, foot);
  Promise.all([VC.data('alerts.json'), loadGeo()]).then(([al, G]) => {
    if (!al.cves || !al.cves.length) { wrap.replaceChildren(mk('p', 'empty', 'No agency alert data yet. It fills in on the next refresh.')); return; }
    const A = al.agencies; const byId = new Map(al.cves.map(x => [x.cve, x]));
    const q = (new URLSearchParams(location.search).get('alert') || '').toUpperCase();
    const first = byId.get(q) || al.cves.find(x => nWarned(x) >= 2 && VC.daysTo(x.added) > -21) || al.cves.find(x => nWarned(x) >= 1) || al.cves[0];
    let cur = first, anim = [];
    const sel = mk('select'); sel.setAttribute('aria-label', 'Choose an exploited vulnerability');
    for (const x of al.cves) { const o = mk('option', '', VC.dfmt(x.added).replace(/, \d{4}$/, '') + ' · ' + x.cve + ' · ' + VC.label(x) + ' (' + nWarned(x) + ' of ' + (A.length - 1) + ')'); o.value = x.cve; sel.append(o); }
    sel.addEventListener('change', () => { cur = byId.get(sel.value); paint(true); });
    const replay = mk('button', 'chip', '▶ Replay'); replay.type = 'button'; replay.setAttribute('aria-pressed', 'true'); replay.addEventListener('click', () => paint(true));
    ctl.append(replay);
    const paint = (play) => {
      for (const t of anim) clearTimeout(t); anim = [];
      const cv = cur; sel.value = cv.cve;
      const u = new URLSearchParams(location.search); u.set('alert', cv.cve); history.replaceState(null, '', location.pathname + '?' + u + '#alert-spread');
      pick.replaceChildren();
      const cveA = mk('a', 'sp-cve', cv.cve); cveA.href = VC.cveUrl(cv.cve);
      pick.append(cveA, mk('span', 'sp-nm', cv.name || VC.label(cv)), mk('span', 'pill P1', 'Exploited · added ' + VC.dfmt(cv.added)));
      if (cv.ransomware) pick.append(mk('span', 'tag warm', 'Used in ransomware'));
      pick.append(sel);
      /* map */
      map.replaceChildren(); tl.replaceChildren(); side.replaceChildren();
      const W = map.clientWidth || 760, H = Math.round(W * .5);
      const svg = d3.select(map).append('svg').attr('width', W).attr('height', H).attr('viewBox', [0, 0, W, H]).attr('role', 'img')
        .attr('aria-label', 'Map of national cyber agencies that have warned about ' + cv.cve);
      const proj = d3.geoEqualEarth().fitExtent([[4, 4], [W - 4, H - 4]], G.land); const path = d3.geoPath(proj);
      svg.append('path').datum({ type: 'Sphere' }).attr('d', path).attr('class', 'am-sphere');
      const rows = order(A, cv); const warnedBy = {}; for (const { a, al: x } of rows) if (x) warnedBy[a.country] = x.lag;
      const land = svg.append('g').selectAll('path').data(G.land.features).join('path').attr('d', path).attr('class', 'am-land sp-land');
      const fillOf = (f, upto) => { const cc = G.num[f.id]; const l = warnedBy[cc]; if (l != null && l <= upto) return lagCol(l); if (EU.includes(cc) && warnedBy.EU != null && warnedBy.EU <= upto) return lagCol(warnedBy.EU) + '40'; return null; };
      const g = svg.append('g'); const tip = VC.tip(map);
      const pt = (cc) => { const k = PIN[cc] || cc; return G.C[k] ? proj([G.C[k][1], G.C[k][2]]) : null; };
      const warned = rows.filter(r => r.al); const origin = warned[0];
      const steps = [];   // each step: lag value, draw fn
      const o = origin && pt(origin.a.country);
      for (const r of warned) {
        const p = pt(r.a.country); if (!p) continue;
        const col = lagCol(r.al.lag);
        let arc = null;
        if (o && r !== origin) { const d = Math.hypot(p[0] - o[0], p[1] - o[1]); arc = g.append('path').attr('d', `M${o[0]},${o[1]} Q${(o[0] + p[0]) / 2},${(o[1] + p[1]) / 2 - Math.min(W * .16, d * .38)} ${p[0]},${p[1]}`).attr('fill', 'none').attr('stroke', col).attr('stroke-width', 1.8).attr('stroke-linecap', 'round').attr('opacity', .9); }
        const ring = g.append('circle').attr('cx', p[0]).attr('cy', p[1]).attr('r', 9).attr('fill', 'none').attr('stroke', col).attr('stroke-opacity', .65);
        const dot = g.append('circle').attr('cx', p[0]).attr('cy', p[1]).attr('r', 4).attr('fill', '#fff').attr('stroke', col).attr('stroke-width', 1.5).style('cursor', 'pointer')
          .on('pointerenter pointermove', (e) => { const [x, y] = d3.pointer(e, map); tip.show([r.a.name, lagLong(r.al.lag), r.al.ref], x, y); }).on('pointerleave', () => tip.hide());
        const left = ['FR', 'GB', 'US', 'CA'].includes(r.a.country) || p[0] > W * .86;
        const lab = (W < 520 && r !== origin) ? null : g.append('text').attr('class', 'sp-lab').attr('x', p[0] + (left ? -10 : 10)).attr('y', p[1] + (r.a.country === 'EU' ? -10 : r.a.country === 'FR' ? 15 : r.a.country === 'GB' ? -8 : 4)).attr('text-anchor', left ? 'end' : 'start')
          .text(r.a.short + ' · ' + (r === origin && r.a.id === 'cisa' ? 'start' : lagTxt(r.al.lag)));
        steps.push({ lag: r.al.lag, els: [arc, ring, dot, lab].filter(Boolean), arc });
      }
      for (const r of rows.filter(r => !r.al)) { const p = pt(r.a.country); if (!p) continue; g.append('circle').attr('cx', p[0]).attr('cy', p[1]).attr('r', 3).attr('fill', '#64748b')
        .append('title').text(r.a.name + ': no alert found yet'); }
      const lagMin = Math.min(0, ...warned.map(r => r.al.lag)), lagMax = Math.max(7, ...warned.map(r => r.al.lag), Math.min(-VC.daysTo(cv.added), 21));
      /* timeline */
      const tw = tl.clientWidth || W, th = 64; const ts = d3.select(tl).append('svg').attr('width', tw).attr('height', th).attr('viewBox', [0, 0, tw, th]);
      const x = d3.scaleLinear([lagMin, lagMax], [14, tw - 14]);
      ts.append('line').attr('x1', x.range()[0]).attr('x2', x.range()[1]).attr('y1', 34).attr('y2', 34).attr('class', 'sp-axis');
      const ticks = x.ticks(Math.min(8, Math.floor(tw / 70))).filter(Number.isInteger);
      for (const t of ticks) { ts.append('line').attr('x1', x(t)).attr('x2', x(t)).attr('y1', 30).attr('y2', 38).attr('class', 'sp-axis'); ts.append('text').attr('class', 'sp-tick').attr('x', x(t)).attr('y', 56).attr('text-anchor', 'middle').text(t === 0 ? 'CISA' : (t > 0 ? '+' : '') + t + ' d'); }
      const now = -VC.daysTo(cv.added); if (now >= x.domain()[0] && now <= x.domain()[1]) { ts.append('line').attr('x1', x(now)).attr('x2', x(now)).attr('y1', 22).attr('y2', 44).attr('class', 'sp-now'); ts.append('text').attr('class', 'sp-tick').attr('x', x(now) - 4).attr('y', 16).attr('text-anchor', 'end').text('today'); }
      const tdots = []; const seenLag = {};
      for (const r of warned) { const k = r.al.lag; const n = seenLag[k] = (seenLag[k] || 0) + 1; const cx = x(Math.max(x.domain()[0], Math.min(x.domain()[1], k)));
        const d = ts.append('circle').attr('cx', cx).attr('cy', 34).attr('r', 5).attr('fill', lagCol(k)).attr('stroke', 'var(--panel)').attr('stroke-width', 2);
        const t = ts.append('text').attr('class', 'sp-tlab').attr('x', cx).attr('y', 22).attr('dy', n > 1 ? -(n - 1) * 11 : 0).attr('text-anchor', 'middle').text(ccLabel(r.a.country));
        tdots.push({ lag: k, els: [d, t] }); }
      /* side */
      const kp = mk('div', 'sp-kpis'); const lags = warned.filter(r => r.a.id !== 'cisa').map(r => r.al.lag).sort((a, b) => a - b);
      const med = lags.length ? lags[Math.floor((lags.length - 1) / 2)] : null;
      for (const [v, l] of [[lags.length + ' of ' + (A.length - 1), 'agencies warned'], [med == null ? '—' : lagTxt(med), 'median'], [lags.length ? (warned[0].a.id === 'cisa' ? 'CISA' : shortOf(A, warned[0].a.id)) : '—', 'first to warn']]) { const k = mk('div', 'sp-kpi'); k.append(mk('b', '', v), mk('span', '', l)); kp.append(k); }
      side.append(kp, mk('h3', '', 'Who has warned'));
      for (const { a, al: x } of rows) { const r = mk('div', 'sp-ag' + (x ? '' : ' no')); r.append(mk('span', 'cc', ccLabel(a.country)));
        const nm = mk('span', 'nm'); nm.append(mk('b', '', a.name)); nm.append(x ? VC.link(x.url, x.ref) : mk('small', '', 'No alert naming this CVE found yet'));
        const e = mk('em', '', a.id === 'cisa' ? 'start' : lagTxt(x ? x.lag : null)); e.style.color = lagCol(x ? x.lag : null); r.append(nm, e); side.append(r); }
      /* animation: reveal by lag order */
      const reveal = (upto) => { land.style('fill', f => fillOf(f, upto)); for (const s of steps) for (const e of s.els) e.style('opacity', s.lag <= upto ? null : 0); for (const s of tdots) for (const e of s.els) e.style('opacity', s.lag <= upto ? null : .15); };
      if (!play || still || steps.length < 2) { reveal(1e6); return; }
      const lagsU = [...new Set(steps.map(s => s.lag))].sort((a, b) => a - b); reveal(lagsU[0]);
      lagsU.slice(1).forEach((l, i) => anim.push(setTimeout(() => { reveal(l); for (const s of steps) if (s.lag === l && s.arc) { const n = s.arc.node(), L = n.getTotalLength(); s.arc.attr('stroke-dasharray', L).attr('stroke-dashoffset', L).transition().duration(700).attr('stroke-dashoffset', 0); } }, 700 * (i + 1))));
    };
    /* lower: typical response + most widely warned */
    lower.replaceChildren();
    const st = mk('div'); st.append(mk('h3', 'sp-h3', 'Typical response · last ' + al.stats_days + ' days'));
    const stats = al.stats.slice().sort((a, b) => (a.median_lag ?? 1e6) - (b.median_lag ?? 1e6));
    for (const s of stats) { const r = mk('div', 'sp-row'); r.append(mk('span', '', nameOf(A, s.id)), mk('em', '', s.median_lag == null ? '—' : lagTxt(Math.round(s.median_lag))), mk('span', 'sp-d', s.warned + '/' + s.of));
      const b = mk('span', 'sp-bar'); const i = mk('i'); i.style.width = (s.of ? 100 * s.warned / s.of : 0) + '%'; i.style.background = lagCol(s.median_lag == null ? null : Math.round(s.median_lag)); b.append(i); r.append(b); r.title = nameOf(A, s.id) + ': warned about ' + s.warned + ' of ' + s.of + ' exploited CVEs; median ' + lagLong(s.median_lag == null ? null : Math.round(s.median_lag)).toLowerCase() + (s.before ? '; ' + s.before + ' before CISA' : ''); st.append(r); }
    st.append(mk('p', 'sub', 'Median time from the CISA date to the agency\u2019s first alert; the bar shows how many of the exploited vulnerabilities it warned about.'));
    const wd = mk('div'); wd.append(mk('h3', 'sp-h3', 'Most widely warned · last 30 days'));
    const recent = al.cves.filter(x => VC.daysTo(x.added) >= -30).sort((a, b) => nWarned(b) - nWarned(a) || b.added.localeCompare(a.added)).slice(0, 6);
    for (const x of recent) { const r = mk('button', 'sp-row sp-btn'); r.type = 'button'; const t = mk('span'); t.append(mk('b', 'mono', x.cve + ' '), document.createTextNode(VC.label(x))); r.append(t, mk('em', '', nWarned(x) + '/' + (A.length - 1)), mk('span', 'sp-d', ''));
      const b = mk('span', 'sp-bar'); const i = mk('i'); i.style.width = (100 * nWarned(x) / (A.length - 1)) + '%'; i.style.background = 'var(--c)'; b.append(i); r.append(b); r.addEventListener('click', () => { cur = x; paint(true); c.scrollIntoView({ block: 'start', behavior: still ? 'auto' : 'smooth' }); }); wd.append(r); }
    if (!recent.length) wd.append(mk('p', 'empty', 'No exploited vulnerabilities added in the last 30 days.'));
    lower.append(st, wd);
    const bad = A.filter(a => a.id !== 'cisa' && al.health && al.health[a.id] && al.health[a.id] !== 'ok');
    foot.append(mk('p', 'sub', 'Sources: CISA Known Exploited Vulnerabilities catalog (start), and the public alert feeds of ' + A.filter(a => a.id !== 'cisa').map(a => a.name).join(', ') + ', matched by CVE number. Australia\u2019s ACSC is not included because its site does not answer automated requests from GitHub. Dates are days in UTC. ' + sinceTxt(al)));
    if (bad.length) foot.append(mk('p', 'sub warnline', 'Not reachable on the last refresh: ' + bad.map(a => a.name).join(', ') + '. Their earlier alerts are kept.'));
    VC.whenSized(map, () => paint(false));
    if ('IntersectionObserver' in window && !still) { const io = new IntersectionObserver((es) => { if (es[0].isIntersecting) { io.disconnect(); paint(true); } }, { threshold: .35 }); io.observe(c); }
  }).catch(() => { wrap.replaceChildren(mk('p', 'empty', 'Agency alert data is not available right now.')); });
};

/* ---------- CVE page: compact list ---------- */
VC.alertList = function (cveId) {
  const d = mk('div', 'sp-cvebox'); d.hidden = true;
  VC.dataOr('alerts.json').then(al => {
    const cv = al && al.cves && al.cves.find(x => x.cve === cveId); if (!cv) return;
    d.hidden = false; d.append(mk('h3', '', 'Which national agencies have warned'));
    for (const { a, al: x } of order(al.agencies, cv)) { const r = mk('div', 'sp-ag' + (x ? '' : ' no')); r.append(mk('span', 'cc', ccLabel(a.country)));
      const nm = mk('span', 'nm'); nm.append(mk('b', '', a.name)); nm.append(x ? VC.link(x.url, x.ref) : mk('small', '', 'No alert found yet'));
      const e = mk('em', '', a.id === 'cisa' ? 'start' : lagTxt(x ? x.lag : null)); e.style.color = lagCol(x ? x.lag : null); r.append(nm, e); d.append(r); }
    const more = mk('a', 'btn', 'See it spread on the map →'); more.href = 'threats.html?alert=' + encodeURIComponent(cveId) + '#alert-spread'; d.append(more);
  });
  return d;
};
})();
