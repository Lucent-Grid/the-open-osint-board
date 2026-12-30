'use strict';
// ══════════════════════════════════════════════════════════════
// INTERFACE: globe, headline, command bar, and motion that reports change
// ══════════════════════════════════════════════════════════════
const uiCalm = matchMedia('(prefers-reduced-motion: reduce)');
const uiNum = n => Number(n || 0).toLocaleString();

// ── Globe ─────────────────────────────────────────────────────
// Land comes from TOOB's embedded map; points are real source countries.
const uiLand = (() => {
  let pts = null;
  return () => {
    if (pts) return pts;
    const W = 720, H = 360, c = document.createElement('canvas');
    c.width = W; c.height = H;
    const x = c.getContext('2d', { willReadFrequently: true });
    WORLD_RINGS.forEach(r => { x.beginPath(); r.forEach(([lo, la], i) => x[i ? 'lineTo' : 'moveTo']((lo + 180) * 2, (90 - la) * 2)); x.fill(); });
    const px = x.getImageData(0, 0, W, H).data, N = 5200;
    pts = [];
    for (let i = 0; i < N; i++) {                             // even spacing on a sphere
      const y = 1 - 2 * (i + .5) / N, lon = (i * 137.508) % 360 - 180, lat = Math.asin(y) * 180 / Math.PI;
      const k = (Math.min(H - 1, (90 - lat) * 2 | 0) * W + Math.min(W - 1, (lon + 180) * 2 | 0)) * 4 + 3;
      if (px[k] > 100) pts.push(uiVec(lon, lat));
    }
    return pts;
  };
})();
function uiVec(lon, lat) {
  const a = lon * Math.PI / 180, b = lat * Math.PI / 180;
  return [Math.cos(b) * Math.sin(a), Math.sin(b), Math.cos(b) * Math.cos(a)];
}

class Globe {
  constructor(canvas, { tip, onPick } = {}) {
    Object.assign(this, { canvas, tip, onPick, spin: -.35, tilt: .32, v: 0, marks: [], drag: null, hover: null, raf: 0 });
    this.tick = this.tick.bind(this);
    if (onPick) {
      canvas.addEventListener('pointerdown', e => { this.drag = { x: e.clientX, y: e.clientY, moved: 0 }; canvas.setPointerCapture(e.pointerId); });
      canvas.addEventListener('pointermove', e => this.move(e));
      canvas.addEventListener('pointerup', () => { if (this.drag && this.drag.moved < 5 && this.hover) onPick(this.hover); this.drag = null; });
      canvas.addEventListener('pointercancel', () => { this.drag = null; });
      canvas.addEventListener('pointerleave', () => { if (!this.drag) this.setHover(null); });
      canvas.addEventListener('keydown', e => {
        const d = { ArrowLeft: -.2, ArrowRight: .2 }[e.key];
        if (d) { this.spin += d; e.preventDefault(); this.draw(); }
      });
    }
  }
  start() { if (!this.raf) this.raf = requestAnimationFrame(this.tick); }
  stop() { cancelAnimationFrame(this.raf); this.raf = 0; }
  tick(t) {
    this.raf = 0;
    if (!this.canvas.offsetParent || document.hidden) { this.wait = setTimeout(() => this.start(), 500); return; }
    if (!this.drag) {
      if (!uiCalm.matches && !this.hover) this.spin += .0016;
      this.spin += this.v; this.v *= .95;
    }
    this.draw(t);
    if (!uiCalm.matches || this.drag || Math.abs(this.v) > .0004) this.start();
    else this.wait = setTimeout(() => this.start(), 250);
  }
  move(e) {
    if (this.drag) {
      const dx = e.clientX - this.drag.x, dy = e.clientY - this.drag.y;
      this.v = dx * .0052; this.spin += this.v; this.tilt = Math.max(-1, Math.min(1, this.tilt + dy * .004));
      this.drag = { x: e.clientX, y: e.clientY, moved: this.drag.moved + Math.abs(dx) + Math.abs(dy) };
      this.setHover(null);
      return;
    }
    const r = this.canvas.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top;
    this.setHover(this.marks.filter(m => m.at && Math.hypot(m.at[0] - x, m.at[1] - y) < Math.max(12, m.at[2] + 5)).sort((a, b) => b.n - a.n)[0] || null);
  }
  setHover(m) {
    this.hover = m;
    if (!this.tip) return;
    this.tip.hidden = !m;
    if (m) {
      this.tip.innerHTML = `<b>${escText(m.name)}</b>${uiNum(m.n)} attack source${m.n === 1 ? '' : 's'}`;
      this.tip.style.left = m.at[0] + 'px'; this.tip.style.top = m.at[1] + 'px';
    }
  }
  draw(t = 0) {
    const w = this.canvas.clientWidth, dpr = Math.min(devicePixelRatio || 1, 2);
    if (!w) return;
    if (this.canvas.width !== Math.round(w * dpr)) this.canvas.width = this.canvas.height = Math.round(w * dpr);
    const x = this.canvas.getContext('2d'), c = w / 2, R = w * .43;
    const cs = Math.cos(this.spin), sn = Math.sin(this.spin), ct = Math.cos(this.tilt), st = Math.sin(this.tilt);
    const at = ([a, b, d]) => { const X = a * cs + d * sn, z = d * cs - a * sn; return [c + X * R, c - (b * ct - z * st) * R, z * ct + b * st]; };
    x.setTransform(dpr, 0, 0, dpr, 0, 0);
    x.clearRect(0, 0, w, w);
    x.fillStyle = 'rgba(12,24,130,.34)';
    x.beginPath(); x.arc(c, c, R, 0, 7); x.fill();
    const s = Math.max(1.5, R / 122);
    for (let layer = 0; layer < 3; layer++) {                 // dimmer towards the edge
      x.fillStyle = `rgba(222,230,255,${[.3, .58, .9][layer]})`;
      x.beginPath();
      for (const p of uiLand()) {
        const q = at(p);
        if (q[2] > 0 && (q[2] > .66 ? 2 : q[2] > .3 ? 1 : 0) === layer) x.rect(q[0] - s / 2, q[1] - s / 2, s, s);
      }
      x.fill();
    }
    const max = Math.max(1, ...this.marks.map(m => m.n));
    this.marks.forEach((m, i) => {
      const q = at(m.v);
      if (q[2] < .08) { m.at = null; return; }
      const r = 2.5 + 6 * Math.sqrt(m.n / max);
      m.at = [q[0], q[1], r];
      if (!uiCalm.matches && i < 8) {                         // only the busiest sources pulse
        const k = ((t / 2200) + i * .37) % 1;
        x.strokeStyle = `rgba(255,205,96,${(1 - k) * .85})`; x.lineWidth = 1.5;
        x.beginPath(); x.arc(q[0], q[1], r + k * 17, 0, 7); x.stroke();
      }
      x.fillStyle = m === this.hover ? '#fff' : '#ffcd60';
      x.beginPath(); x.arc(q[0], q[1], m === this.hover ? r + 2 : r, 0, 7); x.fill();
    });
    if (this.hover) { if (this.hover.at) this.setHover(this.hover); else this.setHover(null); }
  }
}

let uiGlobe = null, uiAuthGlobe = null;
async function uiLoadSources() {
  await loadSummary();
  if (!LIB.sum) return;
  const by = {};
  let names;
  try { names = new Intl.DisplayNames(['en'], { type: 'region' }); } catch {}
  Object.entries(LIB.sum.countries).forEach(([c, n]) => { if (COUNTRY_COORDS[c]) by[c] = n; });
  uiGlobe.marks = Object.entries(by).map(([c, n]) => {
    let name = c; try { name = names?.of(c) || c; } catch {}
    return { name, n, v: uiVec(...COUNTRY_COORDS[c]) };
  }).sort((a, b) => b.n - a.n).slice(0, 40);
  uiHero();
}

// The login page reuses the globe in place of the old star field
window.startAuthWarp = function () {
  const c = document.getElementById('auth-warp-canvas');
  if (c) { uiAuthGlobe ||= new Globe(c); uiAuthGlobe.start(); }
};
// Sun and moon sit opposite each other on a wheel around the Earth. Changing the theme turns it
// half a round, always the same way, so one sets while the other rises.
(function () {
  const wheel = document.querySelector('.auth-wheel'), light = () => document.documentElement.getAttribute('data-theme') === 'light';
  let day = light(), turn = day ? 0 : 180;
  const set = () => wheel.style.setProperty('--turn', turn + 'deg');
  set();
  new MutationObserver(() => { if (light() !== day) { day = !day; turn += 180; set(); } }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
})();
window.stopAuthWarp = function () { uiAuthGlobe?.stop(); };

// ── Headline: what matters right now, in words ────────────────
function uiHero() {
  const line = document.getElementById('hero-line');
  if (!line) return;
  const n = NP.summary, dev = k => `${uiNum(k)} device${k === 1 ? '' : 's'}`;
  const top = uiGlobe?.marks[0];
  let h, facts = [];
  if (!n) h = 'Checking your network…';
  else if (!n.total) { h = 'Your network has not been scanned yet'; facts.push({ t: npOp() ? 'Set up a scan' : 'Open network assets', go: 'network', hot: 1 }); }
  else if (n.at_risk) h = `${dev(n.at_risk)} need${n.at_risk === 1 ? 's' : ''} your attention`;
  else h = `No high-risk devices among the ${uiNum(n.total)} on your network`;
  if (n?.total) {
    if (n.at_risk) facts.push({ n: n.at_risk, t: 'high risk', go: 'network', f: 'risk', hot: 1 });
    if (n.kev) facts.push({ n: n.kev, t: 'actively exploited', go: 'network', f: 'kev' });
    if (n.eol) facts.push({ n: n.eol, t: 'end-of-life software', go: 'network', f: 'eol' });
    if (n.new) facts.push({ n: n.new, t: 'not reviewed yet', go: 'network', f: 'new' });
  }
  const unread = DB.alerts.filter(a => !a.read).length;
  if (unread) facts.push({ n: unread, t: 'watchlist alert' + (unread === 1 ? '' : 's'), go: 'watchlist' });
  const html = facts.map(f => `<button class="fact${f.hot ? ' hot' : ''}" data-go="${f.go}" data-f="${f.f || ''}">${f.n ? `<b>${uiNum(f.n)}</b>` : ''}${f.t}</button>`).join('');
  if (line.textContent !== h) line.textContent = h;
  document.getElementById('hero-sub').textContent = top
    ? `${top.name} is the largest source of attacks in your feeds right now, with ${uiNum(top.n)} addresses.${innerWidth > 900 ? ' Drag the globe to look around.' : ''}` : '';
  const el = document.getElementById('hero-facts');
  if (el.dataset.sig !== html) { el.innerHTML = html; el.dataset.sig = html; }
}

// ── Numbers roll from their old value to the new one ──────────
const uiSeen = {};
function uiRoll(root = document) {
  root.querySelectorAll('[data-roll]').forEach(el => {
    const to = Number(el.textContent.replace(/,/g, '')), k = el.dataset.roll, from = uiSeen[k] ?? 0;
    if (!Number.isFinite(to)) return;
    uiSeen[k] = to;
    if (from === to || uiCalm.matches) { el.textContent = uiNum(to); return; }
    const t0 = performance.now();
    (function step(t) {
      const p = Math.min(1, (t - t0) / 700);
      el.textContent = uiNum(Math.round(from + (to - from) * (1 - (1 - p) ** 4)));
      if (p < 1 && el.isConnected) requestAnimationFrame(step);
    })(t0);
  });
}
function uiRing(id, v) {
  const el = document.getElementById('np-ring');
  if (NP.ring?.id !== id) uiSeen.risk = 0;
  requestAnimationFrame(() => requestAnimationFrame(() => el?.style.setProperty('--v', v)));
  NP.ring = { id, v };
}

function uiScanPill(d) {
  const pill = document.getElementById('scan-pill'), job = d.jobs.find(j => j.status === 'Running');
  pill.hidden = !job;
  if (job) pill.querySelector('span').textContent = job.detail || 'Scanning';
}

// ── Sliding markers behind the active menu item and tab ───────
function uiMarks() {
  const side = document.querySelector('.sidebar'), on = side?.querySelector('.nav-item.active');
  let m = side?.querySelector('.nav-mark');
  if (side && !m) { m = document.createElement('div'); m.className = 'nav-mark'; side.prepend(m); }
  if (m) { m.style.opacity = on ? 1 : 0; if (on) { on.scrollIntoView({ block: 'nearest' }); m.style.height = on.offsetHeight + 'px'; m.style.transform = `translateY(${on.offsetTop}px)`; } }
  for (const tabs of document.querySelectorAll('.np-tabs')) {
    const tab = tabs.querySelector('.np-tab.active');
    if (!tab?.offsetWidth) continue;
    let k = tabs.querySelector('.np-tab-mark');
    if (!k) { k = document.createElement('div'); k.className = 'np-tab-mark'; tabs.prepend(k); }
    k.style.width = tab.offsetWidth + 'px'; k.style.transform = `translateX(${tab.offsetLeft}px)`;
  }
}

// ── Command bar ───────────────────────────────────────────────
const uiCmd = { items: [], at: 0 };
function uiCmdOpen(text = '') {
  document.getElementById('cmd').classList.add('open');
  const i = document.getElementById('cmd-input');
  i.value = text; i.focus(); uiCmdFill();
}
function uiCmdClose() { document.getElementById('cmd').classList.remove('open'); }
function uiCmdFill() {
  const raw = document.getElementById('cmd-input').value.trim(), q = raw.toLowerCase();
  const hit = (...t) => !q || q.split(/\s+/).every(w => t.join(' ').toLowerCase().includes(w));
  const out = [], add = (g, l) => l.forEach(x => out.push({ g, ...x }));
  const search = [{ t: `Search all feeds for “${raw}”`, s: 'IOC pivot', run: () => { navTo('pivot'); document.getElementById('pivot-input').value = raw; runPivot(); } }];
  const ioc = /\d.*\.|\.\w{2,}|^[a-f0-9]{8,}$|^cve-/i.test(raw);      // looks like an indicator: offer the search first
  if (q && ioc) add('Search', search);
  if (q) add('Devices', (NP.devices || []).filter(d => hit(npName(d), d.current_ip || '', d.vendor || '', d.os_guess || '', d.category || '')).slice(0, 6)
    .map(d => ({ t: npName(d), s: `Risk ${d.risk_score}`, run: () => npOpenDevice(d.id) })));
  if (q) add('Cases', DB.cases.filter(c => hit(c.title, ...(c.tags || []))).slice(0, 4).map(c => ({ t: c.title, s: c.status, run: () => { navTo('cases'); viewCase(c.id); } })));
  if (q.length > 1) {
    add('Threats and indicators', (uiCmd.kg?.q === q ? uiCmd.kg.data : []).filter(x => !['device', 'case', 'cve'].includes(x.kind)).slice(0, 7).map(x => ({ t: x.label, s: KG_KIND[x.kind][0], run: () => kgProfile(x.id) })));
    if (uiCmd.kg?.q !== q) {
      clearTimeout(uiCmd.kt);
      uiCmd.kt = setTimeout(async () => {
        const d = await apiFetch('/api/graph/search?q=' + encodeURIComponent(raw));
        if (!d || document.getElementById('cmd-input').value.trim() !== raw) return;
        uiCmd.kg = { q, data: d.data };
        const at = uiCmd.at; uiCmdFill(); if (at) uiCmdMove(at);
      }, 180);
    }
  }
  if (q.length > 3) {
    add('Vulnerabilities', (uiCmd.cves?.q === q ? uiCmd.cves.data : []).map(v => ({ t: v.cve_id, s: v.exploited ? `Exploited. ${v.title}` : v.title, run: () => openCve(v.cve_id) })));
    if (uiCmd.cves?.q !== q) {
      clearTimeout(uiCmd.t);
      uiCmd.t = setTimeout(async () => {
        // "log4j" should list the exploited ones first, a CVE number the exact one
        const d = await apiFetch('/api/library/cves?' + new URLSearchParams({ q: raw, size: 5, sort: 'exploited' }));
        if (!d || document.getElementById('cmd-input').value.trim() !== raw) return;
        uiCmd.cves = { q, data: d.data };
        const at = uiCmd.at; uiCmdFill(); if (at) uiCmdMove(at);
      }, 200);
    }
  }
  add('Go to', [...document.querySelectorAll('.nav-item[data-page]')].map(n => {
    const c = n.cloneNode(true); c.querySelectorAll('svg,.nav-badge').forEach(x => x.remove());
    return { t: c.textContent.trim(), icon: n.querySelector('svg')?.outerHTML, run: () => navTo(n.dataset.page) };
  }).filter(x => hit(x.t)));
  add('Do', [
    npOp() && { t: 'Scan my network', s: 'Full scan', run: () => { navTo('network'); document.getElementById('np-target').value = ''; document.getElementById('np-kind').value = 'full'; npStartScan(); } },
    { t: 'New case', run: () => { navTo('cases'); openAddCaseModal(); } },
    { t: 'Watch an indicator', run: () => { navTo('watchlist'); document.getElementById('wl-add-value')?.focus(); } },
    { t: 'Refresh all feeds', run: refreshAll },
    { t: 'Switch between light and dark', run: () => setTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light') },
    { t: 'Log out', run: authDoLogout },
  ].filter(x => x && hit(x.t)));
  if (q && !ioc) add('Search', search);
  uiCmd.items = out; uiCmd.at = 0;
  let g = '';
  document.getElementById('cmd-list').innerHTML = out.map((x, i) => {
    const head = x.g !== g ? `<div class="cmd-group">${g = x.g}</div>` : '';
    return `${head}<div class="cmd-item${i ? '' : ' on'}" id="cmd-${i}" data-i="${i}" role="option">${x.icon || ''}<span>${escText(x.t)}</span>${x.s ? `<small>${escText(x.s)}</small>` : ''}</div>`;
  }).join('');
}
function uiCmdMove(i) {
  const n = uiCmd.items.length;
  if (!n) return;
  uiCmd.at = (i + n) % n;
  document.querySelectorAll('.cmd-item').forEach((e, k) => e.classList.toggle('on', k === uiCmd.at));
  const on = document.getElementById('cmd-' + uiCmd.at);
  on.scrollIntoView({ block: 'nearest' });
  document.getElementById('cmd-input').setAttribute('aria-activedescendant', on.id);
}
function uiCmdRun() { const x = uiCmd.items[uiCmd.at]; uiCmdClose(); x?.run(); }

// ── Hooks into the existing app ───────────────────────────────
(function () {
  document.body.insertAdjacentHTML('beforeend', `<div class="cmd" id="cmd" role="dialog" aria-label="Search or jump to anything"><div class="cmd-box">
    <input id="cmd-input" placeholder="Search groups, malware, CVEs, devices, IPs, or type a command" autocomplete="off" spellcheck="false" role="combobox" aria-expanded="true" aria-controls="cmd-list" aria-label="Search or jump to anything">
    <div class="cmd-list" id="cmd-list" role="listbox"></div><div class="cmd-foot"><span><kbd>↑</kbd> <kbd>↓</kbd> to move</span><span><kbd>Enter</kbd> to open</span><span><kbd>Esc</kbd> to close</span></div></div></div>`);
  const cmd = document.getElementById('cmd'), input = document.getElementById('cmd-input'), list = document.getElementById('cmd-list');
  input.addEventListener('input', uiCmdFill);
  cmd.addEventListener('mousedown', e => { if (e.target === cmd) uiCmdClose(); });
  list.addEventListener('mousemove', e => { const i = e.target.closest('.cmd-item'); if (i && +i.dataset.i !== uiCmd.at) uiCmdMove(+i.dataset.i); });
  list.addEventListener('click', e => { const i = e.target.closest('.cmd-item'); if (i) { uiCmd.at = +i.dataset.i; uiCmdRun(); } });
  // Capture phase: keep the page's single-key shortcuts out while this is open
  document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && _auth.authenticated) { e.preventDefault(); e.stopPropagation(); cmd.classList.contains('open') ? uiCmdClose() : uiCmdOpen(); return; }
    if (cmd.classList.contains('open')) {
      const k = { ArrowDown: () => uiCmdMove(uiCmd.at + 1), ArrowUp: () => uiCmdMove(uiCmd.at - 1), Enter: uiCmdRun, Escape: uiCmdClose, Tab: () => {} }[e.key];
      if (k) { e.preventDefault(); k(); }
      e.stopPropagation();
    } else if (e.key === 'Enter' && e.target.classList?.contains('nav-item')) e.target.click();
  }, true);
  const gs = document.getElementById('global-search');
  gs.readOnly = true;
  gs.addEventListener('focus', () => { gs.blur(); uiCmdOpen(); });

  const wrap = (name, after) => { const f = window[name]; window[name] = function (...a) { const r = f.apply(this, a); after(...a); return r; }; };
  wrap('navTo', () => { document.body.classList.remove('nav-open'); window.scrollTo(0, 0); uiMarks(); });
  wrap('npTab', uiMarks); wrap('kgTab', uiMarks); wrap('pfTab', uiMarks); wrap('setTab', uiMarks);
  wrap('refreshAll', () => { const b = document.getElementById('refresh-btn'); b.classList.remove('spin'); void b.offsetWidth; b.classList.add('spin'); });
  wrap('updateBellBadge', () => {
    const n = DB.alerts.filter(a => !a.read).length, b = document.getElementById('alert-bell');
    if (n > (uiSeen.bell ?? n)) { b.classList.remove('ring'); void b.offsetWidth; b.classList.add('ring'); }
    uiSeen.bell = n; uiHero();
  });
  wrap('refreshDashCharts', () => uiRoll(document.getElementById('dash-grid')));
  wrap('renderDashGrid', () => {
    const g = document.getElementById('dash-grid');
    uiRoll(g);
    if (dashLoading) return;
    g.classList.add('drawn-in');                              // charts draw themselves once per layout change
    clearTimeout(uiSeen.draw); uiSeen.draw = setTimeout(() => g.classList.remove('drawn-in'), 1500);
  });
  let known = null;
  wrap('renderStream', () => {
    const rows = [...document.querySelectorAll('#activity-feed .timeline-item')], keys = new Set(rows.map(r => r.dataset.key));
    if (known) rows.forEach(r => { if (!known.has(r.dataset.key)) r.classList.add('is-new'); });
    if (keys.size) known = keys;
  });
  document.getElementById('nav-toggle').addEventListener('click', () => document.body.classList.toggle('nav-open'));
  document.querySelector('.main-content').addEventListener('click', () => document.body.classList.remove('nav-open'));
  document.getElementById('hero-facts').addEventListener('click', e => {
    const b = e.target.closest('.fact');
    if (!b) return;
    if (b.dataset.go === 'network') { const f = document.getElementById('np-f'); f.value = b.dataset.f; NP.tab = 'assets'; }
    navTo(b.dataset.go);
  });
  addEventListener('resize', uiMarks);
  document.fonts?.ready.then(uiMarks);
  uiMarks();
})();

function uiStart() {
  if (!uiGlobe) {
    uiGlobe = new Globe(document.getElementById('hero-canvas'), { tip: document.getElementById('globe-tip'), onPick: () => navTo('threatmap') });
    setInterval(() => { if (_auth.authenticated && !document.hidden) uiLoadSources(); }, 120000);
  }
  uiGlobe.start();
  uiHero(); uiMarks(); uiLoadSources();
}
