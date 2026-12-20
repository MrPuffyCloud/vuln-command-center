/* Global attack map: the in-site card (Threat intelligence) and the full-screen board (attackmap.html).
   Data: data/attackmap.json from Cloudflare Radar (country-level shares of mitigated attacks).
   The moving dots are illustrative animation along each route; they are not individual attacks. */
(function () {
'use strict';
const { mk, fmt, icon } = VC;
const RANGE_LBL = { '1d': '24 h', '7d': '7 d', '28d': '4 w' };
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
let base = null;
const load = () => base || (base = Promise.all([VC.data('attackmap.json'), fetch('assets/countries.json').then(r => r.json()), fetch('assets/world-110m.json').then(r => r.json())])
  .then(([M, C, W]) => { const land = topojson.feature(W, W.objects.countries); land.features = land.features.filter(f => f.id !== '010'); const byNum = new Map(land.features.map(f => [f.id, f])); return { M, C, land, byNum }; }));
const nameOf = (D, c) => (D.M.names && D.M.names[c]) || (D.C[c] && D.C[c][0]) || c;
const ll = (D, c) => D.C[c] ? [D.C[c][1], D.C[c][2]] : null;
const pct = (v) => (v == null ? '—' : (v >= 10 ? v.toFixed(1) : v.toFixed(2).replace(/0$/, '')) + '%');
const trendTxt = (d) => d == null ? 'new in the top routes' : (d > 0 ? '▲ ' : d < 0 ? '▼ ' : '') + Math.abs(d).toFixed(2) + ' pts vs previous period';
const state = () => { const q = new URLSearchParams(location.search); return { layer: q.get('layer') === 'l7' ? 'l7' : 'l3', range: ['1d', '7d', '28d'].includes(q.get('range')) ? q.get('range') : '1d', focus: (q.get('focus') || '').toUpperCase() }; };
const sync = (S, extra) => { const q = new URLSearchParams(location.search); q.set('layer', S.layer); q.set('range', S.range); if (S.focus) q.set('focus', S.focus); else q.delete('focus'); history.replaceState(null, '', location.pathname + '?' + q + (extra || location.hash)); };
const unavailable = (D) => D.M.status === 'no_token' ? 'Waiting for data: the Cloudflare Radar token has not been added to the repository yet. The map fills in on the next refresh after it is.'
  : D.M.status === 'error' ? 'Cloudflare Radar could not be reached on the last refresh (' + (D.M.error || 'unknown error') + '). The map will retry every 2 hours.' : '';

/* arcs and animated dots on an SVG group; returns {paths, stop} */
function drawRoutes(g, D, proj, pairs, opt) {
  const mx = d3.max(pairs, p => p[2]) || 1; const items = [];
  for (const p of pairs) {
    const [o, t, v] = p; if (o === t) continue; const A = ll(D, o), B = ll(D, t); if (!A || !B) continue; const a = proj(A), b = proj(B); if (!a || !b) continue;
    const d = Math.hypot(b[0] - a[0], b[1] - a[1]); const lift = Math.min(opt.maxLift, d * opt.liftK);
    const path = `M${a[0]},${a[1]} Q${(a[0] + b[0]) / 2},${(a[1] + b[1]) / 2 - lift} ${b[0]},${b[1]}`;
    const role = !opt.focus ? 'all' : t === opt.focus ? 'in' : o === opt.focus ? 'out' : 'dim'; const col = opt.color(role, v / mx, p);
    const w = (role === 'dim' ? .5 : 1) * (opt.w0 + opt.w1 * v / mx);
    if (opt.glow && role !== 'dim') g.append('path').attr('d', path).attr('fill', 'none').attr('stroke', col).attr('stroke-width', w + 3).attr('opacity', .22).attr('filter', 'url(#am-blur)').attr('pointer-events', 'none');
    const el = g.append('path').attr('class', 'am-arc am-' + role).attr('d', path).attr('fill', 'none').attr('stroke', col).attr('stroke-width', w).attr('stroke-linecap', 'round').attr('opacity', role === 'dim' ? .35 : .9);
    const hit = g.append('path').attr('d', path).attr('fill', 'none').attr('stroke', 'transparent').attr('stroke-width', Math.max(10, w + 8)).style('cursor', 'pointer');
    items.push({ p, el, hit, role, col, v: v / mx, len: el.node().getTotalLength(), off: Math.random() });
  }
  const dots = items.filter(i => i.role !== 'dim').map(i => ({ i, c: g.append('circle').attr('r', opt.dotR(i.v)).attr('fill', opt.dotColor(i)).attr('pointer-events', 'none').attr('filter', opt.glow ? 'url(#am-glow)' : null) }));
  let raf = 0, t0 = performance.now();
  const place = (now) => { for (const { i, c } of dots) { const f = still ? .62 : ((now - t0) / (opt.period / (0.6 + i.v)) + i.off) % 1; const pt = i.el.node().getPointAtLength(i.len * f); c.attr('cx', pt.x).attr('cy', pt.y); } };
  const loop = (now) => { place(now); raf = requestAnimationFrame(loop); };
  if (still) place(t0); else raf = requestAnimationFrame(loop);
  return { items, stop: () => cancelAnimationFrame(raf) };
}

/* ====================== IN-SITE CARD ====================== */
/* homepage briefing banner: dim live map behind the headline, top routes, caption + link to the board.
   Draws nothing (banner stays as it was) if the data is missing or not current. */
VC.attackBanner = function (ban) {
  if (typeof topojson === 'undefined' || typeof d3 === 'undefined') return;
  load().then((D) => {
    if (!['ok', 'stale'].includes(D.M.status) || !D.M.layers || !D.M.layers.l3) return;
    const R = D.M.layers.l3.ranges && D.M.layers.l3.ranges['1d']; if (!R || !(R.pairs || []).length) return;
    const routes = R.pairs.filter(p => p[0] !== p[1] && ll(D, p[0]) && ll(D, p[1]));
    if (!routes.length) return;
    const host = mk('div', 'banmap'); host.setAttribute('aria-hidden', 'true'); ban.prepend(host); ban.classList.add('has-map');
    const top = routes[0]; const cap = mk('div', 'bancap');
    const dot = mk('span', 'dot'); const b = mk('b', '', nameOf(D, top[0]) + ' → ' + nameOf(D, top[1]));
    const go = mk('a', 'btn', 'Live attack board ⤢'); go.href = 'attackmap.html';
    cap.append(dot, document.createTextNode('Top attack route, last 24 h: '), b, document.createTextNode(' · ' + pct(top[2]) + ' of attacks' + (D.M.status === 'stale' ? ' (last available)' : '') + ' '), go);
    ban.querySelector('.bin').after(cap);
    let cur = null, shown = true;
    const draw = () => {
      if (cur) cur.stop(); host.replaceChildren(); cur = null;
      const matrix = document.documentElement.dataset.theme === 'matrix';
      const w = ban.clientWidth, h = ban.clientHeight; if (!w || !h) return;
      const phone = w < 700, rad = Math.PI / 180, N = 83.5, S = -56;
      const boxH = phone ? 150 : h * 1.08, boxW = phone ? w - 16 : Math.min(w * .58, boxH * 2.58);
      const sc = Math.min(boxW / (2 * Math.PI), boxH / ((N - S) * rad));
      const cx = phone ? w / 2 : w - 18 - sc * Math.PI;
      const cy = (phone ? 8 : (h - sc * (N - S) * rad) / 2 + 6) + sc * N * rad;
      const proj = d3.geoEquirectangular().scale(sc).translate([cx, cy]); const path = d3.geoPath(proj);
      const coast = matrix ? '#39ff88' : '#38bdf8', hot = matrix ? '#ff3b5c' : '#f43f5e', mid = '#f59e0b';
      const svg = d3.select(host).append('svg').attr('width', w).attr('height', h);
      const defs = svg.append('defs');
      const f = defs.append('filter').attr('id', 'bn-glow').attr('x', '-50%').attr('y', '-50%').attr('width', '200%').attr('height', '200%');
      f.append('feGaussianBlur').attr('stdDeviation', 2).attr('result', 'b'); const mg = f.append('feMerge'); mg.append('feMergeNode').attr('in', 'b'); mg.append('feMergeNode').attr('in', 'SourceGraphic');
      const lg = defs.append('linearGradient').attr('id', 'bn-fade');
      const stop = (o, a) => lg.append('stop').attr('offset', o).attr('stop-color', '#fff').attr('stop-opacity', a);
      if (phone) { lg.attr('x1', 0).attr('x2', 0).attr('y1', 0).attr('y2', 1); stop(0, 1); stop(.28, .9); stop(.45, 0); ban.style.removeProperty('--ml'); }
      else { const ml = (cx - sc * Math.PI) / w; lg.attr('x1', 0).attr('x2', 1); stop(Math.max(0, ml - .08), 0); stop(Math.min(1, ml + .03), 1); ban.style.setProperty('--ml', (ml * 100).toFixed(1) + '%'); }
      defs.append('mask').attr('id', 'bn-mask').append('rect').attr('width', w).attr('height', h).attr('fill', 'url(#bn-fade)');
      const g = svg.append('g').attr('mask', 'url(#bn-mask)');
      g.append('g').attr('filter', 'url(#bn-glow)').selectAll('path').data(D.land.features).join('path').attr('d', path)
        .attr('fill', matrix ? 'rgba(57,255,136,.04)' : 'rgba(56,189,248,.05)').attr('stroke', coast).attr('stroke-opacity', .45).attr('stroke-width', .7);
      const rg = g.append('g').attr('filter', 'url(#bn-glow)').style('pointer-events', 'none');
      cur = drawRoutes(rg, D, proj, routes.slice(0, 9), { maxLift: sc * 1.1, liftK: .4, w0: .8, w1: 2, glow: false, period: 5200,
        color: (role, v, p) => p === top ? '#fff' : v > .55 ? hot : mid, dotR: () => 2.2, dotColor: () => '#fff' });
      for (const [c] of (R.targets || []).slice(0, 4)) { const A = ll(D, c); if (!A) continue; const p = proj(A);
        for (const r of [6, 12]) rg.append('circle').attr('class', still ? null : 'bn-ring').attr('cx', p[0]).attr('cy', p[1]).attr('r', r).attr('fill', 'none').attr('stroke', hot).attr('stroke-opacity', .6 - r / 30);
        rg.append('circle').attr('cx', p[0]).attr('cy', p[1]).attr('r', 2.6).attr('fill', hot); }
      if (!shown && cur) cur.stop();
    };
    requestAnimationFrame(draw);
    let tm = 0, lastW = ban.clientWidth;
    new ResizeObserver(() => { if (Math.abs(ban.clientWidth - lastW) < 2 && host.firstChild) return; lastW = ban.clientWidth; clearTimeout(tm); tm = setTimeout(draw, 150); }).observe(ban);
    document.addEventListener('vc-theme', draw);
    if ('IntersectionObserver' in window) new IntersectionObserver((es) => { const v = es[0].isIntersecting; if (v === shown) return; shown = v; if (v) draw(); else if (cur) cur.stop(); }).observe(ban);
  }).catch(() => {});
};

VC.attackCard = function (host) {
  const c = VC.card('Global attack traffic', 'radar', { id: 'attack-map', color: 'var(--r)', sub: 'Where attacks blocked by Cloudflare came from and which countries they targeted. Line thickness is the share of all attacks. Click a country or a route to focus it.' });
  host.append(c);
  const head = c.querySelector('h2'); const ctl = mk('div', 'am-ctl'); head.append(ctl);
  const fbar = mk('div', 'am-f'); const wrap = mk('div', 'am-wrap'); const map = mk('div', 'am-map'); const side = mk('div', 'am-side'); wrap.append(map, side);
  const foot = mk('div', 'am-foot'); c.append(fbar, wrap, foot);
  const S = state(); let D = null, cur = null;
  const chip = (txt, on, fn) => { const b = mk('button', 'chip', txt); b.type = 'button'; b.setAttribute('aria-pressed', String(on)); b.addEventListener('click', fn); return b; };
  const paintCtl = () => { ctl.replaceChildren(); for (const [k, l] of [['l3', 'Network (DDoS)'], ['l7', 'Web application']]) ctl.append(chip(l, S.layer === k, () => { S.layer = k; go(); })); const sep = mk('span'); sep.style.width = '8px'; ctl.append(sep); for (const r of ['1d', '7d', '28d']) ctl.append(chip(RANGE_LBL[r], S.range === r, () => { S.range = r; go(); }));
    const full = mk('a', 'btn', 'Open full screen ⤢'); full.href = 'attackmap.html?layer=' + S.layer + '&range=' + S.range + (S.focus ? '&focus=' + S.focus : ''); ctl.append(full); };
  const setFocus = (cc) => { S.focus = S.focus === cc ? '' : cc; go(); };
  const go = () => { sync(S, '#attack-map'); paintCtl(); paint(); };
  const paint = () => {
    if (cur) cur.stop(); map.replaceChildren(); side.replaceChildren(); fbar.replaceChildren(); foot.replaceChildren();
    const msg = unavailable(D); if (msg) { map.append(mk('p', 'empty', msg)); return; }
    const L = D.M.layers[S.layer]; const R = L && L.ranges[S.range]; if (!R) { map.append(mk('p', 'empty', 'No data for this view.')); return; }
    if (D.M.status === 'stale') fbar.append(mk('span', 'tag warm', 'Cloudflare Radar unavailable on the last refresh; showing data from ' + VC.fdt(D.M.generated)));
    if (S.focus) { const b = mk('button', 'fchip'); b.type = 'button'; b.append(document.createTextNode(nameOf(D, S.focus)), mk('span', 'x', '×')); b.addEventListener('click', () => setFocus(S.focus)); fbar.append(mk('span', 'sub', 'Focused:'), b, mk('span', 'sub', 'routes into it in red, out of it in cyan, others dimmed')); }
    const W = map.clientWidth || 760, H = Math.round(W * .52); const svg = d3.select(map).append('svg').attr('width', W).attr('height', H).attr('viewBox', [0, 0, W, H]).attr('role', 'img').attr('aria-label', 'Map of attack routes between countries');
    const proj = d3.geoEqualEarth().fitExtent([[4, 4], [W - 4, H - 4]], D.land); const path = d3.geoPath(proj);
    svg.append('path').datum({ type: 'Sphere' }).attr('d', path).attr('class', 'am-sphere');
    const fnum = S.focus && D.C[S.focus] ? D.C[S.focus][3] : '';
    svg.append('g').selectAll('path').data(D.land.features).join('path').attr('d', path).attr('class', f => 'am-land' + (f.id === fnum ? ' on' : '')).on('click', (e, f) => { const cc = Object.keys(D.C).find(k => D.C[k][3] === f.id); if (cc) setFocus(cc); }).append('title').text(f => (Object.entries(D.C).find(([, v]) => v[3] === f.id) || [, ['']])[1][0]);
    const g = svg.append('g'); const tip = VC.tip(map);
    const theme = () => getComputedStyle(document.documentElement);
    const css = theme(); const R1 = css.getPropertyValue('--r').trim(), CY = css.getPropertyValue('--c').trim(), AM = css.getPropertyValue('--a').trim(), SL = '#334155';
    cur = drawRoutes(g, D, proj, R.pairs, { focus: S.focus, maxLift: 140, liftK: .33, w0: .8, w1: 3.4, glow: false, period: 4200,
      color: (role, v) => role === 'in' ? R1 : role === 'out' ? CY : role === 'dim' ? SL : d3.interpolateRgb(AM, R1)(Math.min(1, v * 1.4)), dotR: v => 2.2 + 1.6 * v, dotColor: () => '#fff' });
    for (const it of cur.items) { it.hit.on('pointerenter pointermove', (e) => { const [x, y] = d3.pointer(e, map); tip.show([nameOf(D, it.p[0]) + ' → ' + nameOf(D, it.p[1]), pct(it.p[2]) + ' of attacks', trendTxt(it.p[3]), 'Click to focus ' + nameOf(D, it.p[0])], x, y + 12); it.el.attr('stroke-width', +it.el.attr('stroke-width') + 1.5); })
      .on('pointerleave', () => { tip.hide(); it.el.attr('stroke-width', +it.el.attr('stroke-width') - 1.5); }).on('click', () => setFocus(it.p[0])); }
    const pts = new Set(R.pairs.flatMap(p => [p[0], p[1]])); for (const cc of pts) { const a = ll(D, cc); if (!a) continue; const p = proj(a); g.append('circle').attr('cx', p[0]).attr('cy', p[1]).attr('r', cc === S.focus ? 5.5 : 2.8).attr('class', 'am-pt' + (cc === S.focus ? ' on' : '')).style('cursor', 'pointer').on('click', () => setFocus(cc)).append('title').text(nameOf(D, cc)); }
    /* side panel */
    const list = (title, rows, col, click) => { const box = mk('div'); box.append(mk('h3', '', title)); if (!rows.length) box.append(mk('p', 'empty', 'Not among the top routes.')); const mx = d3.max(rows, r => r[1]) || 1; for (const [cc, v] of rows.slice(0, 6)) { const b = mk('button', 'bk'); b.type = 'button'; const bar = mk('span', 'b'); const i = mk('i'); i.style.cssText = 'width:' + (100 * v / mx) + '%;background:' + col; bar.append(i); b.append(mk('span', 'n', nameOf(D, cc)), bar, mk('span', 'c num', pct(v))); b.addEventListener('click', () => click(cc)); box.append(b); } return box; };
    if (!S.focus) {
      const lv = L.level; if (lv && lv.value) { const d = mk('div', 'am-lv'); d.append(mk('b', '', 'Attack level ' + lv.value + ' of 5'), mk('span', 'sub', 'Yesterday\'s ' + L.label.toLowerCase() + ' attack volume was ' + lv.ratio + '× the 28-day median.')); side.append(d); }
      side.append(list('Top origins', R.origins, R1, setFocus), list('Top targets', R.targets, CY, setFocus));
    } else {
      const f = S.focus; const tv = (R.targets.find(r => r[0] === f) || [])[1], ov = (R.origins.find(r => r[0] === f) || [])[1];
      const big = (v, l) => { const d = mk('div', 'am-big'); d.append(mk('b', 'num', pct(v)), mk('span', '', l)); return d; };
      side.append(big(tv, 'of attacks targeted ' + nameOf(D, f)), big(ov, 'came from ' + nameOf(D, f)));
      side.append(list('Biggest sources of attacks on ' + nameOf(D, f), R.pairs.filter(p => p[1] === f && p[0] !== f).map(p => [p[0], p[2]]), R1, setFocus), list('Where attacks from ' + nameOf(D, f) + ' went', R.pairs.filter(p => p[0] === f && p[1] !== f).map(p => [p[1], p[2]]), CY, setFocus));
      side.append(mk('p', 'sub', 'Among the top ' + R.pairs.length + ' routes for this period.'));
    }
    const src = mk('p', 'sub'); src.append(document.createTextNode('Source: '), VC.link(D.M.source_url, 'Cloudflare Radar'), document.createTextNode(' (' + D.M.license + '), updated ' + VC.fdt(D.M.generated) + '. Origin is where the attack traffic came from, not who is behind it; attackers route through machines in other countries. Moving dots are illustrative.')); foot.append(src);
  };
  addEventListener('keydown', (e) => { if (e.key === 'Escape' && S.focus) setFocus(S.focus); });
  return load().then(d => { D = d; paintCtl(); paint(); let lw = map.clientWidth; new ResizeObserver(() => { if (Math.abs(map.clientWidth - lw) > 8) { lw = map.clientWidth; paint(); } }).observe(map); document.addEventListener('vc-theme', paint); if (location.hash === '#attack-map') c.scrollIntoView(); })
    .catch(e => { console.error(e); map.append(mk('p', 'empty', 'The attack map is not available yet.')); });
};

/* ====================== FULL-SCREEN BOARD ====================== */
VC.attackBoard = function (main) {
  document.body.classList.add('am-board');
  main.replaceChildren();
  const top = mk('header', 'ab-top'); const tl = mk('div'); tl.append(mk('b', 'ab-t1', 'GLOBAL ATTACK BOARD'), mk('span', 'ab-t2', 'ORIGIN → TARGET · ATTACK TRAFFIC MITIGATED WORLDWIDE'));
  const lv = mk('div', 'ab-lv'); const clk = mk('div', 'ab-clk'); const back = mk('a', 'ab-back', '← Back'); back.href = 'threats.html#attack-map';
  const sp = mk('span'); sp.style.flex = '1'; top.append(back, tl, sp, lv, clk);
  const ctl = mk('div', 'ab-ctl'); const stage = mk('div', 'ab-stage'); const panel = mk('div', 'ab-panel'); const tick = mk('div', 'ab-tick'); const note = mk('div', 'ab-note');
  main.append(top, ctl, stage, note, panel, tick);
  const tickClock = () => { clk.textContent = new Date().toISOString().slice(11, 19) + ' UTC'; }; tickClock(); setInterval(tickClock, 1000);
  const S = state(); let D = null, cur = null, zt = null, zsize = '', forced = null;
  const btn = (t, on, fn) => { const b = mk('button', on ? 'on' : '', t); b.type = 'button'; b.setAttribute('aria-pressed', String(on)); b.addEventListener('click', fn); return b; };
  const setFocus = (cc) => { S.focus = S.focus === cc ? '' : cc; sync(S, ''); paint(); };
  const paint = () => {
    if (cur) cur.stop(); stage.replaceChildren(); panel.replaceChildren(); tick.replaceChildren(); ctl.replaceChildren(); lv.replaceChildren(); note.replaceChildren();
    for (const [k, l] of [['l3', 'NETWORK (DDoS)'], ['l7', 'WEB APPLICATION']]) ctl.append(btn(l, S.layer === k, () => { S.layer = k; sync(S, ''); paint(); }));
    const gap = mk('span'); gap.style.width = '14px'; ctl.append(gap); for (const r of ['1d', '7d', '28d']) ctl.append(btn(RANGE_LBL[r].toUpperCase(), S.range === r, () => { S.range = r; sync(S, ''); paint(); }));
    if (S.focus) { const f = btn('FOCUS: ' + nameOf(D, S.focus).toUpperCase() + ' ×', true, () => setFocus(S.focus)); f.classList.add('ab-focus'); ctl.append(f); }
    const msg = unavailable(D); if (msg) { stage.append(mk('p', 'ab-msg', msg)); return; }
    const L = D.M.layers[S.layer], R = L && L.ranges[S.range]; if (!R) { stage.append(mk('p', 'ab-msg', 'No data for this view.')); return; }
    lv.append(document.createTextNode('ATTACK LEVEL ')); const val = L.level && L.level.value; for (let i = 5; i >= 1; i--) lv.append(mk('i', i === val ? 'on l' + i : '', String(i))); if (L.level) lv.title = 'Yesterday\'s volume was ' + L.level.ratio + '× the 28-day median';
    const W = forced ? forced[0] : (stage.clientWidth || 1200), H = forced ? forced[1] : (stage.clientHeight || 560); const svg = d3.select(stage).append('svg').attr('width', W).attr('height', H).attr('viewBox', [0, 0, W, H]).attr('role', 'img').attr('aria-label', 'Global attack board');
    const defs = svg.append('defs'); const gl = defs.append('filter').attr('id', 'am-glow').attr('x', '-50%').attr('y', '-50%').attr('width', '200%').attr('height', '200%'); gl.append('feGaussianBlur').attr('stdDeviation', 2.5).attr('result', 'b'); const mg = gl.append('feMerge'); mg.append('feMergeNode').attr('in', 'b'); mg.append('feMergeNode').attr('in', 'SourceGraphic');
    defs.append('filter').attr('id', 'am-blur').attr('x', '-50%').attr('y', '-50%').attr('width', '200%').attr('height', '200%').append('feGaussianBlur').attr('stdDeviation', 5);
    const rad = Math.PI / 180, N = 83.5, Sth = -56, sc = Math.min((W - 32) / (2 * Math.PI), (H - 16) / ((N - Sth) * rad)); const spare = (H - 16) - sc * (N - Sth) * rad; const proj = d3.geoEquirectangular().scale(sc).translate([W / 2, 8 + spare / 2 + sc * N * rad]); const path = d3.geoPath(proj);
    const zg = svg.append('g').attr('class', 'ab-zoom');
    const grid = zg.append('g').attr('class', 'ab-grid'); for (let x = -180; x <= 180; x += 15) grid.append('path').attr('d', path({ type: 'LineString', coordinates: [[x, -60], [x, 85]] })); for (let y = -60; y <= 75; y += 15) grid.append('path').attr('d', path({ type: 'LineString', coordinates: d3.range(-180, 181, 5).map(x => [x, y]) }));
    const fnum = S.focus && D.C[S.focus] ? D.C[S.focus][3] : '';
    zg.append('g').selectAll('path').data(D.land.features).join('path').attr('d', path).attr('class', f => 'ab-land' + (f.id === fnum ? ' on' : '')).attr('filter', 'url(#am-glow)').on('click', (e, f) => { const cc = Object.keys(D.C).find(k => D.C[k][3] === f.id); if (cc) setFocus(cc); });
    const css = getComputedStyle(document.body); const HOT = css.getPropertyValue('--ab-hot').trim(), MID = css.getPropertyValue('--ab-mid').trim(), LOW = css.getPropertyValue('--ab-low').trim(), OUT = css.getPropertyValue('--ab-out').trim(), DIM = css.getPropertyValue('--ab-dim').trim();
    const g = zg.append('g'); const tip = VC.tip(stage);
    cur = drawRoutes(g, D, proj, R.pairs, { focus: S.focus, maxLift: H * .32, liftK: .42, w0: .9, w1: 3, glow: true, period: 3600,
      color: (role, v) => role === 'in' ? HOT : role === 'out' ? OUT : role === 'dim' ? DIM : v > .55 ? HOT : v > .25 ? MID : LOW, dotR: v => 2.4 + 2 * v, dotColor: () => '#fff' });
    for (const it of cur.items) it.hit.on('pointerenter pointermove', (e) => { const [x, y] = d3.pointer(e, stage); tip.show([nameOf(D, it.p[0]).toUpperCase() + ' → ' + nameOf(D, it.p[1]).toUpperCase(), 'Share of attacks ' + pct(it.p[2]), 'Rank #' + (R.pairs.indexOf(it.p) + 1) + ' of ' + R.pairs.length, trendTxt(it.p[3]), 'Click to focus ' + nameOf(D, it.p[0])], x, y + 14); }).on('pointerleave', () => tip.hide()).on('click', () => setFocus(it.p[0]));
    const placed = []; const tg = (S.focus ? [[S.focus, 1]] : R.targets.slice(0, 8));
    for (const [cc, v] of tg) { const a = ll(D, cc); if (!a) continue; const p = proj(a); const k = .6 + Math.min(1.4, (v || 1) / 6); g.append('circle').attr('class', 'ab-ring').attr('cx', p[0]).attr('cy', p[1]).attr('r', 10 * k); g.append('circle').attr('class', 'ab-ring r2').attr('cx', p[0]).attr('cy', p[1]).attr('r', 10 * k); g.append('circle').attr('cx', p[0]).attr('cy', p[1]).attr('r', 3.5).attr('class', 'ab-tg').style('cursor', 'pointer').on('click', () => setFocus(cc));
      if (placed.some(q => Math.abs(q[0] - p[0]) < 120 && Math.abs(q[1] - p[1]) < 22)) continue; placed.push(p); g.append('text').attr('class', 'ab-lbl').attr('x', p[0] + 10).attr('y', p[1] + 16).text(nameOf(D, cc).toUpperCase()); }
    for (const [cc] of R.origins) { const a = ll(D, cc); if (!a) continue; const p = proj(a); g.append('rect').attr('class', 'ab-or').attr('x', p[0] - 3).attr('y', p[1] - 3).attr('width', 6).attr('height', 6).style('cursor', 'pointer').on('click', () => setFocus(cc)).append('title').text(nameOf(D, cc)); }
    /* zoom: wheel, pinch (two fingers) or the buttons; markers, labels and lines keep their on-screen size */
    const marks = zg.selectAll('circle,rect,text').nodes().map((n) => n.tagName === 'circle' ? { n, t: 'c', r: +n.getAttribute('r') }
      : n.tagName === 'rect' ? { n, t: 'r', cx: +n.getAttribute('x') + 3, cy: +n.getAttribute('y') + 3 } : { n, t: 't', ax: +n.getAttribute('x') - 10, ay: +n.getAttribute('y') - 16 });
    const fitMarks = (k) => { for (const m of marks) {
      if (m.t === 'c') m.n.setAttribute('r', m.r / k);
      else if (m.t === 'r') { const h = 3 / k; m.n.setAttribute('x', m.cx - h); m.n.setAttribute('y', m.cy - h); m.n.setAttribute('width', 2 * h); m.n.setAttribute('height', 2 * h); }
      else { m.n.setAttribute('x', m.ax + 10 / k); m.n.setAttribute('y', m.ay + 16 / k); m.n.style.fontSize = (11 / k) + 'px'; } } };
    const zbox = mk('div', 'ab-zoombox'); const zb = {};
    const zoom = d3.zoom().scaleExtent([1, 8]).translateExtent([[0, 0], [W, H]]).extent([[0, 0], [W, H]])
      .filter((e) => (e.type === 'wheel' || !e.button) && (e.type !== 'touchstart' || e.touches.length > 1) && e.type !== 'dblclick')
      .on('zoom', (e) => { zt = e.transform; zg.attr('transform', zt); fitMarks(zt.k); tip.hide(); zb.reset.disabled = zb.out.disabled = zt.k <= 1.001; zb.in.disabled = zt.k >= 7.99; stage.classList.toggle('zoomed', zt.k > 1.001); });
    svg.call(zoom).on('dblclick.zoom', null);
    for (const [k, t, lbl, fn] of [['in', '+', 'Zoom in', () => svg.transition().duration(250).call(zoom.scaleBy, 1.6)], ['out', '−', 'Zoom out', () => svg.transition().duration(250).call(zoom.scaleBy, 1 / 1.6)], ['reset', '⟲', 'Show the whole world', () => svg.transition().duration(300).call(zoom.transform, d3.zoomIdentity)]]) { const b = mk('button', '', t); b.type = 'button'; b.title = lbl; b.setAttribute('aria-label', lbl); b.addEventListener('click', fn); zb[k] = b; zbox.append(b); }
    stage.append(zbox);
    const size = W + 'x' + H; if (zsize !== size) { zt = null; zsize = size; }
    svg.call(zoom.transform, zt || d3.zoomIdentity);
    note.textContent = 'SOURCE: CLOUDFLARE RADAR (' + D.M.license + ') · UPDATED ' + VC.fdt(D.M.generated).toUpperCase() + ' · ORIGIN = WHERE TRAFFIC CAME FROM, NOT WHO IS BEHIND IT · MOVING DOTS ARE ILLUSTRATIVE' + (D.M.status === 'stale' ? ' · SOURCE UNAVAILABLE ON LAST REFRESH' : '');
    const col = (h, rows) => { const d = mk('div', 'ab-col'); d.append(mk('h3', '', h)); const mx = d3.max(rows, r => r[1]) || 1; rows.slice(0, 5).forEach(([l, v, cc], i) => { const r = mk('button', 'ab-r'); r.type = 'button'; r.append(mk('span', 'ab-n', String(i + 1).padStart(2, '0')), mk('b', '', l), mk('em', '', pct(v))); const bar = mk('span', 'ab-bar'); const b = mk('i'); b.style.width = (100 * v / mx) + '%'; bar.append(b); r.append(bar); if (cc) r.addEventListener('click', () => setFocus(cc)); d.append(r); }); if (!rows.length) d.append(mk('p', 'ab-msg', 'NONE AMONG THE TOP ROUTES')); panel.append(d); };
    if (S.focus) { col('ATTACKS ON ' + nameOf(D, S.focus).toUpperCase() + ' FROM', R.pairs.filter(p => p[1] === S.focus && p[0] !== S.focus).map(p => [nameOf(D, p[0]), p[2], p[0]])); col('ATTACKS FROM ' + nameOf(D, S.focus).toUpperCase() + ' TO', R.pairs.filter(p => p[0] === S.focus && p[1] !== S.focus).map(p => [nameOf(D, p[1]), p[2], p[1]])); }
    else { col('TOP ORIGINS', R.origins.map(([c, v]) => [nameOf(D, c), v, c])); col('TOP TARGETS', R.targets.map(([c, v]) => [nameOf(D, c), v, c])); }
    col('TOP ROUTES', R.pairs.filter(p => p[0] !== p[1]).map(p => [nameOf(D, p[0]) + ' → ' + nameOf(D, p[1]), p[2], p[0]]));
    if (!forced && (Math.abs(stage.clientWidth - W) > 4 || Math.abs(stage.clientHeight - H) > 4)) { forced = [stage.clientWidth, stage.clientHeight]; try { return paint(); } finally { forced = null; } }
    tick.append(mk('span', 'ab-tl', 'ROUTES')); const tv = mk('div', 'ab-tv'); const tr = mk('div', 'ab-tr'); for (let k = 0; k < 2; k++) for (const p of R.pairs.slice(0, 14)) { const s = mk('span'); s.append(mk('b', '', pct(p[2])), document.createTextNode(nameOf(D, p[0]).toUpperCase() + ' → ' + nameOf(D, p[1]).toUpperCase())); tr.append(s); } tv.append(tr); tick.append(tv);
  };
  addEventListener('keydown', (e) => { if (e.key === 'Escape' && S.focus) setFocus(S.focus); });
  return load().then(d => { D = d; paint(); let lw = stage.clientWidth, lh = stage.clientHeight; new ResizeObserver(() => { if (Math.abs(stage.clientWidth - lw) > 8 || Math.abs(stage.clientHeight - lh) > 8) { lw = stage.clientWidth; lh = stage.clientHeight; paint(); } }).observe(stage); document.addEventListener('vc-theme', paint); })
    .catch(e => { console.error(e); stage.append(mk('p', 'ab-msg', 'The attack board is not available yet.')); });
};
})();
