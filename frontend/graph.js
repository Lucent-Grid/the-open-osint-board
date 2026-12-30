// ══════════════════════════════════════════════════════════════
// KNOWLEDGE GRAPH: explorer, profiles, threat group lists, and the
// "connected to" sections on IOCs, CVEs and devices.
// ══════════════════════════════════════════════════════════════

const KG = { nodes: new Map(), edges: new Map(), sel: null, view: { x: 0, y: 0, k: 1 }, heat: 0, raf: 0, tab: 'intrusion-set', cache: new Map() };
const KG_KIND = {
  'intrusion-set': ['Threat group', '--c4'], malware: ['Malware', '--c3'], tool: ['Tool', '--c7'], campaign: ['Campaign', '--c6'], 'attack-pattern': ['Technique', '--c8'],
  'course-of-action': ['Mitigation', '--c2'], cve: ['CVE', '--c5'], ioc: ['Indicator', '--c1'], device: ['Your device', '--c2'], case: ['Case', '--c5'], actor: ['Your notes', '--c4'], camp: ['Your notes', '--c6'],
};
const kgColor = kind => getComputedStyle(document.documentElement).getPropertyValue(KG_KIND[kind]?.[1] || '--c8').trim() || '#8899ff';
const kgDot = kind => `<i class="kg-dot" style="background:var(${KG_KIND[kind]?.[1] || '--c8'})"></i>`;

async function kgFetch(id, limit = 12) {
  const key = id + '|' + limit, hit = KG.cache.get(key);
  if (hit && Date.now() - hit.t < 60000) return hit.d;
  const d = await apiFetch('/api/graph/node?' + new URLSearchParams({ id, limit }));
  if (d) { if (KG.cache.size > 200) KG.cache.clear(); KG.cache.set(key, { t: Date.now(), d }); }
  return d;
}

// ── A node's connections as a list; used on every page ────────
const kgChip = i => `<button class="kg-chip${i.hot ? ' hot' : ''}" data-kg="${libE(i.id)}" title="${libE([i.label, i.sub, i.why].filter(Boolean).join('\n'))}">${kgDot(i.kind)}<span>${libE(i.label)}</span></button>`;
function kgGroups(d, only) {
  return d.groups.filter(g => !only || only.includes(g.title)).map(g => `<div class="kg-group"><div class="form-label">${libE(g.title)} <span>${g.total.toLocaleString()}</span></div>
    <div class="kg-chips">${g.items.map(kgChip).join('')}${g.total > g.items.length ? (g.labels ? `<button class="kg-chip more" data-kg-iocs="${libE(g.labels.join('|'))}" data-label="${libE(d.node.label)}">See all in the IOC manager</button>`
      : `<button class="kg-chip more" data-kg-all="${libE(d.node.id)}" data-title="${libE(g.title)}">Show all</button>`) : ''}</div></div>`).join('');
}
// Adds a "connected to" block to another view, once the answer is there
async function kgAttach(el, id, only) {
  if (!el) return;
  el.dataset.want = id; el.innerHTML = '';
  const d = await kgFetch(id, 8);
  if (el.dataset.want !== id || !d) return;
  const body = kgGroups(d, only), n = d.detail.reports?.length;
  el.innerHTML = (n > 1 ? `<div class="kg-group"><div class="form-label">Reported by <span>${n} entries, combined score ${d.detail.score}</span></div>${kgReports(d.detail.reports)}</div>` : '') + body +
    (body ? `<button class="btn btn-sm" data-kg-graph="${libE(id)}">Show in graph</button>` : '');
}
const kgReports = r => `<table class="kg-reports">${r.map(x => `<tr><td>${libE(x.source)}</td><td>${libE(x.actor !== 'Unknown' ? x.actor : x.threat_type || '')}</td><td>${libE(x.firstSeen || '')}</td><td>${x.active ? `${+x.confidence}%` : 'Dropped'}</td></tr>`).join('')}</table>`;

// ── Profile window ────────────────────────────────────────────
async function kgProfile(id) {
  const [kind, key] = [id.slice(0, id.indexOf(':')), id.slice(id.indexOf(':') + 1)];
  if (kind === 'cve') return openCve(key);
  if (kind === 'device') { closeModal(); return npOpenDevice(+key); }
  if (kind === 'case') { closeModal(); navTo('cases'); return viewCase(key); }
  if (kind === 'actor') return viewActor(key);
  if (kind === 'camp') return viewCampaign(key);
  if (kind === 'ioc') {
    const d = await kgFetch(id);
    if (!d) return showToast('This indicator is not in the library', 'info');
    closeModal(); return openIOCPanel(d.detail.ioc);
  }
  const d = await kgFetch(id);
  if (!d) return showToast('Nothing is stored about this yet', 'info');
  const t = d.detail, url = /^https:/.test(t.url || '') ? t.url : '';
  openModal(d.node.label, `
    <div class="kg-head">${kgDot(d.node.kind)}<b>${libE(t.kind)}</b>${d.node.sub ? `<span class="tag">${libE(d.node.sub)}</span>` : ''}${t.tactics?.length ? `<span class="lib-soft">${libE(t.tactics.join(', '))}</span>` : ''}
      <span style="flex:1"></span><button class="btn btn-sm btn-primary" data-kg-graph="${libE(id)}">Show in graph</button><button class="btn btn-sm" data-kg-link="${libE(id)}">Link to…</button><button class="btn btn-sm" data-kg-stix="${libE(id)}">Export STIX</button></div>
    ${t.aliases?.length ? `<div class="kg-group"><div class="form-label">Also known as</div>${t.aliases.map(a => `<span class="tag">${libE(a)}</span>`).join('')}</div>` : ''}
    ${t.description ? `<div class="kg-text">${libE(t.description)}</div>` : t.source === 'Feeds' ? '<div class="kg-text">Reported by your feeds. MITRE ATT&amp;CK has no entry for it.</div>' : ''}
    ${t.platforms?.length ? `<div class="kg-group"><div class="form-label">Runs on</div>${t.platforms.map(a => `<span class="tag">${libE(a)}</span>`).join('')}</div>` : ''}
    <div id="kg-profile-groups">${kgGroups(d)}</div>
    <div class="lib-soft">Source: ${libE(t.source)}${url ? `. <a href="${libE(url)}" target="_blank" rel="noopener" style="color:var(--accent)">Read more ↗</a>` : ''}</div>`, 'xl');
}

async function kgShowAll(id, title) {
  const d = await kgFetch(id, 500), g = d?.groups.find(x => x.title === title);
  if (g) openModal(`${title}: ${d.node.label}`, `<div class="kg-list">${g.items.map(i => `<button data-kg="${libE(i.id)}">${kgDot(i.kind)}<b>${libE(i.label)}</b> <span class="lib-soft">${libE(i.sub || '')}</span>${i.why ? `<p>${libE(i.why)}</p>` : ''}</button>`).join('')}</div>`, 'xl');
}
async function kgStix(id) {
  try {
    const r = await fetch(`${API_BASE}/api/graph/bundle/${encodeURIComponent(id)}`, { headers: _authHeaders() });
    if (!r.ok) throw new Error(r.status);
    downloadBlob(await r.blob(), 'application/json', `toob-${id.split('--')[0]}-${new Date().toISOString().slice(0, 10)}.json`);
  } catch { showToast('The export failed. Try again.', 'error'); }
}

// Draw a link between two things yourself
async function kgLinkDialog(id) {
  const d = await kgFetch(id);
  if (!d) return;
  KG.link = { from: d.node, to: null };
  openModal(`Link ${d.node.label} to…`, `<input class="form-control" id="kg-link-q" placeholder="Search a group, malware, CVE, case, device or indicator" autocomplete="off">
    <div class="kg-list" id="kg-link-hits" style="margin:10px 0"></div>
    <div class="form-label">Why are they connected?</div><input class="form-control" id="kg-link-note" maxlength="300" placeholder="For example: same certificate on both servers">
    <button class="btn btn-primary" id="kg-link-save" style="margin-top:14px" disabled>Save link</button>`);
  const q = document.getElementById('kg-link-q'), hits = document.getElementById('kg-link-hits');
  q.focus();
  q.oninput = () => { clearTimeout(KG.lt); KG.lt = setTimeout(async () => {
    const r = await apiFetch('/api/graph/search?q=' + encodeURIComponent(q.value));
    hits.innerHTML = (r?.data || []).filter(x => x.id !== id).slice(0, 8).map(x => `<button data-pick="${libJson(x)}">${kgDot(x.kind)}<b>${libE(x.label)}</b> <span class="lib-soft">${libE(x.sub || KG_KIND[x.kind]?.[0] || '')}</span></button>`).join('') || '<div class="lib-soft">Nothing found</div>';
  }, 200); };
  hits.onclick = e => { const b = e.target.closest('[data-pick]'); if (!b) return;
    KG.link.to = JSON.parse(b.dataset.pick); hits.querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b)); document.getElementById('kg-link-save').disabled = false; };
  document.getElementById('kg-link-save').onclick = () => {
    const { from: a, to: b } = KG.link;
    DB.links.push({ id: 'lk' + Date.now(), src: a.id, src_kind: a.kind, src_label: a.label, dst: b.id, dst_kind: b.kind, dst_label: b.label, rel: 'related-to', note: document.getElementById('kg-link-note').value.trim(), created: new Date().toISOString() });
    saveDB(); KG.cache.clear(); closeModal(); showToast('Link saved for your team', 'success');
    if (libOn('graph')) setTimeout(() => { KG.cache.clear(); kgOpen(id); }, 1500);
  };
}
function kgUnlink(lid) { DB.links = DB.links.filter(l => l.id !== lid); saveDB(); KG.cache.clear(); showToast('Link removed', 'success'); }

document.addEventListener('click', e => {
  const t = s => e.target.closest(`[data-kg${s}]`);
  let b;
  if (b = t('-graph')) { closeModal(); closeIOCPanel(); navTo('graph'); kgOpen(b.dataset.kgGraph, true); }
  else if (b = t('-iocs')) { closeModal(); libJump('iocs', { actors: b.dataset.kgIocs, label: b.dataset.label }, { 'ioc-src-filter': 'all' }); }
  else if (b = t('-all')) kgShowAll(b.dataset.kgAll, b.dataset.title);
  else if (b = t('-stix')) kgStix(b.dataset.kgStix);
  else if (b = t('-link')) kgLinkDialog(b.dataset.kgLink);
  else if (b = t('-unlink')) kgUnlink(b.dataset.kgUnlink);
  else if (b = t('-profile')) kgProfile(b.dataset.kgProfile);
  else if (b = t('')) { if (b.closest('#kg-panel')) kgOpen(b.dataset.kg); else kgProfile(b.dataset.kg); }
});

// ── Threat groups page ────────────────────────────────────────
const KG_TABS = [['intrusion-set', 'Groups'], ['malware', 'Malware'], ['tool', 'Tools'], ['campaign', 'Campaigns'], ['mine', 'Your team’s notes']];
async function kgBadge() { const d = await apiFetch('/api/graph/entities/intrusion-set?size=1'); if (d) document.getElementById('actors-badge').textContent = d.total || ''; }
function kgTab(tab) {
  KG.tab = tab;
  document.querySelectorAll('#kg-tabs .np-tab').forEach(b => { b.classList.toggle('active', b.dataset.tab === tab); b.setAttribute('aria-selected', b.dataset.tab === tab); });
  document.getElementById('kg-entities').hidden = tab === 'mine';
  document.getElementById('kg-mine').hidden = tab !== 'mine';
  pgState.entities.page = 0;
  if (tab === 'mine') { renderActors(); kgSamples(); } else kgEntities();
}
function kgEntities() {
  const t = KG.tab, group = t === 'intrusion-set' || t === 'campaign';
  document.getElementById('kg-ent-head').innerHTML = `<th>Name</th><th>Also known as</th><th>${group ? 'Malware and tools' : 'Techniques'}</th>${group ? '<th>Techniques</th>' : ''}<th>CVEs</th><th>IOCs</th>`;
  libTable('entities', '../graph/entities/' + t, 'kg-ent-body', { q: libVal('kg-ent-q') }, x => `<tr tabindex="0" style="cursor:pointer" data-kg="${libE(x.id)}">
    <td><b>${libE(x.label)}</b><div class="lib-soft">${libE(x.sub)}</div></td><td class="lib-clip" style="max-width:340px" title="${libE(x.aliases.join(', '))}">${libE(x.aliases.join(', ') || '—')}</td>
    <td>${group ? x.software || '—' : x.techniques || '—'}</td>${group ? `<td>${x.techniques || '—'}</td>` : ''}<td>${x.cves || '—'}</td>
    <td>${x.iocs ? `<b style="color:var(--accent)">${x.iocs.toLocaleString()}</b>` : '—'}</td></tr>`, { empty: 'Nothing found. MITRE ATT&amp;CK is loaded a minute after the first start.' });
}
async function kgSamples() {
  const d = await apiFetch('/api/workspace/samples'), n = d?.count || 0;
  document.querySelectorAll('.kg-samples').forEach(el => { el.hidden = !n; el.innerHTML = `${n} of the actors, campaigns, cases and reports are invented samples that came with TOOB. They are left out of the graph. <button class="btn btn-sm" onclick="kgDropSamples()">Remove the samples</button>`; });
}
async function kgDropSamples() {
  if (!confirm('Remove the sample actors, campaigns, cases and reports? Samples you have edited are kept.')) return;
  const d = await apiFetch('/api/workspace/samples', { method: 'DELETE' });
  if (d) { showToast(`${d.removed} samples removed`, 'success'); setTimeout(() => location.reload(), 700); }
}

// ── Explorer ──────────────────────────────────────────────────
function initGraph() {
  const c = document.getElementById('kg-canvas');
  if (!c) return;
  kgSize();
  if (!KG.nodes.size) kgStart(); else kgWake();
}
async function kgStart() {
  const d = await apiFetch('/api/graph/exposure'), top = d?.data || [];
  const el = document.getElementById('kg-empty');
  if (top.length) { el.hidden = true; await kgOpen(top[0].id, true); for (const x of top.slice(1, 4)) kgMerge(await kgFetch(x.id, 6)); kgWake(); return; }
  el.hidden = false;
}
// Load a node, put it and its neighbours on the canvas, show it in the panel
async function kgOpen(id, fresh) {
  const d = await kgFetch(id, 6);
  if (!d) return showToast('Nothing is stored about this yet', 'info');
  if (fresh) { KG.nodes.clear(); KG.edges.clear(); KG.view = { x: 0, y: 0, k: 1 }; }
  document.getElementById('kg-empty').hidden = true;
  kgMerge(d); KG.sel = id; kgPanel(d); kgWake();
}
function kgMerge(d) {
  if (!d) return;
  const add = (n, near) => {
    if (KG.nodes.has(n.id)) return KG.nodes.get(n.id);
    const a = Math.random() * 6.28, o = { ...n, x: (near?.x || 0) + Math.cos(a) * 70, y: (near?.y || 0) + Math.sin(a) * 70, vx: 0, vy: 0 };
    KG.nodes.set(n.id, o); return o;
  };
  const me = add(d.node); me.open = true;
  // A device is linked to the CVE and the CVE to the group; drawing the shortcut as well would only add clutter
  d.groups.filter(g => !g.via && !g.title.startsWith('Your devices with')).forEach(g => g.items.slice(0, 6).forEach(i => {
    add(i, me);
    const [a, b] = g.dir === 'out' ? [me.id, i.id] : [i.id, me.id];
    KG.edges.set(a + '|' + b, { a, b, rel: i.rel || g.rel });
  }));
  if (KG.nodes.size > 220) {       // drop the oldest leaves, keep what was opened
    for (const [k, n] of KG.nodes) { if (KG.nodes.size <= 180) break; if (!n.open && k !== KG.sel) KG.nodes.delete(k); }
    for (const [k, e] of KG.edges) if (!KG.nodes.has(e.a) || !KG.nodes.has(e.b)) KG.edges.delete(k);
  }
}
function kgPanel(d) {
  const t = d.detail, link = d.groups.find(g => g.title === 'Linked by your team');
  document.getElementById('kg-panel').innerHTML = `<div class="kg-head">${kgDot(d.node.kind)}<span class="lib-soft">${libE(t.kind)}</span></div>
    <h2>${libE(d.node.label)}</h2><div class="kg-text">${libE((t.description || '').slice(0, 420))}${(t.description || '').length > 420 ? '…' : ''}</div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px"><button class="btn btn-sm btn-primary" data-kg-profile="${libE(d.node.id)}">Open</button><button class="btn btn-sm" data-kg-link="${libE(d.node.id)}">Link to…</button><button class="btn btn-sm" onclick="kgRemove()">Hide</button></div>
    ${kgGroups(d)}${link ? link.items.map(i => `<div class="lib-soft">${libE(i.label)}: ${libE(i.sub || 'no note')} <button class="linkish" data-kg-unlink="${libE(i.link)}">Remove link</button></div>`).join('') : ''}`;
}
function kgRemove() {
  const id = KG.sel;
  KG.nodes.delete(id);
  for (const [k, e] of KG.edges) if (e.a === id || e.b === id) KG.edges.delete(k);
  const linked = new Set([...KG.edges.values()].flatMap(e => [e.a, e.b]));
  for (const [k, n] of KG.nodes) if (!linked.has(k) && !n.open) KG.nodes.delete(k);
  KG.sel = null; document.getElementById('kg-panel').innerHTML = '<div class="lib-soft">Click a node to see what it is connected to.</div>'; kgWake();
}
function kgSize() {
  const c = document.getElementById('kg-canvas'), r = c.parentElement.getBoundingClientRect(), k = devicePixelRatio || 1;
  c.width = r.width * k; c.height = r.height * k; c.style.width = r.width + 'px'; c.style.height = r.height + 'px'; KG.dpr = k; KG.w = r.width; KG.h = r.height;
}
function kgStep() {
  const N = [...KG.nodes.values()], a = KG.heat;
  for (let i = 0; i < N.length; i++) for (let j = i + 1; j < N.length; j++) {
    const p = N[i], q = N[j]; let dx = p.x - q.x, dy = p.y - q.y, d2 = dx * dx + dy * dy;
    if (d2 > 90000) continue;
    if (d2 < 1) { dx = Math.random() - .5; dy = Math.random() - .5; d2 = 1; }
    const f = 2600 / d2 * a; dx *= f / Math.sqrt(d2) * 4; dy *= f / Math.sqrt(d2) * 4;
    p.vx += dx; p.vy += dy; q.vx -= dx; q.vy -= dy;
  }
  for (const e of KG.edges.values()) {
    const p = KG.nodes.get(e.a), q = KG.nodes.get(e.b); if (!p || !q) continue;
    const dx = q.x - p.x, dy = q.y - p.y, d = Math.hypot(dx, dy) || 1, f = (d - (p.open && q.open ? 190 : 95)) / d * .09 * a;
    p.vx += dx * f; p.vy += dy * f; q.vx -= dx * f; q.vy -= dy * f;
  }
  for (const n of N) {
    n.vx = (n.vx - n.x * .006 * a) * .78; n.vy = (n.vy - n.y * .009 * a) * .78;
    if (n !== KG.grab) { n.x += Math.max(-25, Math.min(25, n.vx)); n.y += Math.max(-25, Math.min(25, n.vy)); }
  }
  KG.heat *= .985;
}
function kgWake() {
  KG.heat = 1;
  if (uiCalm.matches) { for (let i = 0; i < 260; i++) kgStep(); KG.heat = 0; }
  if (!KG.raf) KG.raf = requestAnimationFrame(kgTick);
}
function kgTick() {
  KG.raf = 0;
  if (!libOn('graph')) return;
  if (KG.heat > .02) kgStep();
  kgDraw();
  if (KG.heat > .02 || KG.grab || KG.pan) KG.raf = requestAnimationFrame(kgTick);
}
function kgDraw() {
  const c = document.getElementById('kg-canvas'), g = c.getContext('2d'), v = KG.view, css = getComputedStyle(document.documentElement), C = n => css.getPropertyValue(n).trim();
  const text = C('--text-primary'), soft = C('--text-secondary'), bg = C('--bg-card'), colors = {};
  g.setTransform(KG.dpr, 0, 0, KG.dpr, 0, 0); g.clearRect(0, 0, KG.w, KG.h);
  g.translate(KG.w / 2 + v.x, KG.h / 2 + v.y); g.scale(v.k, v.k);
  const near = new Set([KG.sel, KG.hover?.id].filter(Boolean)), focus = KG.hover?.id || KG.sel;
  for (const e of KG.edges.values()) if (e.a === focus || e.b === focus) { near.add(e.a); near.add(e.b); }
  for (const e of KG.edges.values()) {
    const p = KG.nodes.get(e.a), q = KG.nodes.get(e.b); if (!p || !q) continue;
    const on = e.a === focus || e.b === focus;
    g.beginPath(); g.moveTo(p.x, p.y); g.lineTo(q.x, q.y); g.strokeStyle = soft; g.globalAlpha = on ? .75 : .22; g.lineWidth = on ? 1.6 : 1; g.stroke();
    if ((e.a === KG.hover?.id || e.b === KG.hover?.id || KG.nodes.size < 14 && on) && v.k > .7 && Math.hypot(p.x - q.x, p.y - q.y) > 120) { g.globalAlpha = .9; g.fillStyle = soft; g.font = '10.5px Archivo'; g.textAlign = 'center'; g.fillText(e.rel.replace(/-/g, ' '), (p.x + q.x) / 2, (p.y + q.y) / 2 - 4); }
  }
  for (const n of KG.nodes.values()) {
    const col = colors[n.kind] ||= kgColor(n.kind), r = n.r = n.open ? 15 : 8.5, on = near.has(n.id);
    g.globalAlpha = !focus || on ? 1 : .55;
    if (n.id === KG.sel) { g.beginPath(); g.arc(n.x, n.y, r + 6, 0, 6.3); g.fillStyle = col; g.globalAlpha = .25; g.fill(); g.globalAlpha = 1; }
    g.beginPath(); g.arc(n.x, n.y, r, 0, 6.3); g.fillStyle = col; g.fill(); g.lineWidth = 2; g.strokeStyle = bg; g.stroke();
    if (n.hot) { g.beginPath(); g.arc(n.x + r * .7, n.y - r * .7, 4, 0, 6.3); g.fillStyle = C('--accent2'); g.fill(); }
  }
  // Names, most important first; one that would cover another waits until you zoom in or hover
  const taken = [], rank = n => (n === KG.hover ? 8 : 0) + (n.id === KG.sel ? 4 : 0) + (n.open ? 2 : 0) + (near.has(n.id) ? 1 : 0);
  g.textAlign = 'center'; g.lineWidth = 4; g.strokeStyle = bg; g.lineJoin = 'round'; g.fillStyle = text;
  for (const n of [...KG.nodes.values()].sort((a, b) => rank(b) - rank(a))) {
    if (v.k <= .75 && !n.open && !near.has(n.id)) continue;
    const s = n.label.length > 26 ? n.label.slice(0, 25) + '…' : n.label;
    g.font = `${n.open ? 650 : 450} ${n.open ? 13.5 : 11.5}px Archivo`;
    const w = g.measureText(s).width / 2 + 3, y = n.y + n.r + 14, box = [n.x - w, y - 11, n.x + w, y + 4];
    if (n !== KG.hover && taken.some(t => box[0] < t[2] && box[2] > t[0] && box[1] < t[3] && box[3] > t[1])) continue;
    taken.push(box);
    g.globalAlpha = !focus || near.has(n.id) ? 1 : .55; g.strokeText(s, n.x, y); g.fillText(s, n.x, y);
  }
  g.globalAlpha = 1;
}
function kgAt(e) {
  const r = document.getElementById('kg-canvas').getBoundingClientRect(), v = KG.view, x = (e.clientX - r.left - KG.w / 2 - v.x) / v.k, y = (e.clientY - r.top - KG.h / 2 - v.y) / v.k;
  let best = null, bd = 1e9;
  for (const n of KG.nodes.values()) { const d = Math.hypot(n.x - x, n.y - y); if (d < (n.r || 9) + 7 && d < bd) { best = n; bd = d; } }
  return { n: best, x, y };
}
function kgZoom(f) { KG.view.k = Math.max(.3, Math.min(2.6, KG.view.k * f)); kgDraw(); }
function kgBind() {
  const c = document.getElementById('kg-canvas'), redraw = () => { if (!KG.raf) KG.raf = requestAnimationFrame(kgTick); };
  c.addEventListener('pointerdown', e => { const h = kgAt(e); c.setPointerCapture(e.pointerId); KG.moved = 0; KG.p = [e.clientX, e.clientY]; if (h.n) KG.grab = h.n; else KG.pan = true; redraw(); });
  c.addEventListener('pointermove', e => {
    if (KG.grab || KG.pan) {
      const dx = e.clientX - KG.p[0], dy = e.clientY - KG.p[1]; KG.moved += Math.abs(dx) + Math.abs(dy); KG.p = [e.clientX, e.clientY];
      if (KG.grab) { KG.grab.x += dx / KG.view.k; KG.grab.y += dy / KG.view.k; KG.grab.vx = KG.grab.vy = 0; if (KG.moved > 4) KG.heat = Math.max(KG.heat, .25); } else { KG.view.x += dx; KG.view.y += dy; }
      return;
    }
    const h = kgAt(e).n; if (h !== KG.hover) { KG.hover = h; c.style.cursor = h ? 'pointer' : 'grab'; redraw(); }
  });
  const up = () => { const n = KG.grab; KG.grab = null; KG.pan = false; if (n && KG.moved < 5) kgOpen(n.id); };
  c.addEventListener('pointerup', up); c.addEventListener('pointercancel', () => { KG.grab = null; KG.pan = false; });
  c.addEventListener('pointerleave', () => { if (KG.hover) { KG.hover = null; redraw(); } });
  c.addEventListener('wheel', e => { e.preventDefault(); kgZoom(e.deltaY < 0 ? 1.12 : .89); }, { passive: false });
  addEventListener('resize', () => { if (libOn('graph')) { kgSize(); kgDraw(); } });
  const q = document.getElementById('kg-q'), hits = document.getElementById('kg-hits');
  let timer, seq = 0;
  q.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(async () => {
    const my = ++seq, r = q.value.trim().length > 1 ? await apiFetch('/api/graph/search?q=' + encodeURIComponent(q.value.trim())) : null;
    if (my !== seq) return;
    hits.hidden = !r; if (r) hits.innerHTML = r.data.map(x => `<button data-go="${libE(x.id)}">${kgDot(x.kind)}<b>${libE(x.label)}</b> <span class="lib-soft">${libE(KG_KIND[x.kind]?.[0] || '')}</span></button>`).join('') || '<div class="lib-soft" style="padding:10px">Nothing found</div>';
  }, 180); });
  q.addEventListener('keydown', e => { if (e.key === 'Enter') hits.querySelector('button')?.click(); if (e.key === 'Escape') { hits.hidden = true; e.stopPropagation(); } });
  hits.addEventListener('click', e => { const b = e.target.closest('[data-go]'); if (b) { hits.hidden = true; q.value = ''; kgOpen(b.dataset.go, true); } });
}

// ── Pages ─────────────────────────────────────────────────────
(function () {
  document.getElementById('page-graph').innerHTML = `
    <div class="flex justify-between items-center"><div><h1 class="page-title">Knowledge graph</h1><div class="page-subtitle">Who uses what, and where it touches your network. Click a node to follow its connections.</div></div>
      <div class="flex gap-8"><button class="btn" onclick="kgZoom(1.25)" aria-label="Zoom in">+</button><button class="btn" onclick="kgZoom(.8)" aria-label="Zoom out">−</button><button class="btn" onclick="KG.nodes.clear();KG.edges.clear();KG.sel=null;kgStart()">Start over</button></div></div>
    <div class="kg-find"><input class="filter-input" id="kg-q" placeholder="Start from a group, malware, CVE, IP, domain, device or case…" autocomplete="off" aria-label="Search the graph"><div class="kg-list" id="kg-hits" hidden></div></div>
    <div class="kg-stage"><div class="kg-canvas"><canvas id="kg-canvas" aria-label="Graph. The panel beside it lists the same connections as buttons."></canvas>
      <div id="kg-empty" hidden><b>Pick a starting point</b><p>No known group is linked to a CVE on your devices right now. Search above, or start with one of these.</p>
        <div class="kg-chips">${['APT28', 'Lazarus Group', 'Cobalt Strike', 'CVE-2021-44228'].map(x => `<button class="kg-chip" onclick="kgSearchOpen('${x}')"><span>${x}</span></button>`).join('')}</div></div>
      <div class="kg-legend">${['intrusion-set', 'malware', 'campaign', 'attack-pattern', 'cve', 'ioc', 'device'].map(k => `<span>${kgDot(k)}${KG_KIND[k][0]}</span>`).join('')}</div></div>
      <div class="card" id="kg-panel"><div class="lib-soft">Click a node to see what it is connected to.</div></div></div>`;
  const a = document.getElementById('page-actors'), bar = a.querySelector('.filter-bar'), card = a.querySelector('.card'), acts = a.querySelector('.flex.gap-8');
  a.querySelector('.page-title').textContent = 'Threat groups';
  a.querySelector('.page-subtitle').textContent = 'Every group, malware family and campaign MITRE ATT&CK describes, tied to the IOCs in your library.';
  bar.insertAdjacentHTML('beforebegin', `<div class="np-tabs" id="kg-tabs" role="tablist">${KG_TABS.map(([k, t]) => `<button class="np-tab" role="tab" data-tab="${k}">${t}</button>`).join('')}</div>
    <div id="kg-entities"><div class="filter-bar"><input class="filter-input" id="kg-ent-q" placeholder="Search by name, alias or ATT&amp;CK number…" style="flex:1"></div>
      <div class="card np-table-wrap" style="padding:0"><table class="data-table"><thead><tr id="kg-ent-head"></tr></thead><tbody id="kg-ent-body"></tbody></table><div id="pg-entities"></div></div></div>
    <div id="kg-mine" hidden><div class="np-note kg-samples" hidden></div></div>`);
  const mine = document.getElementById('kg-mine');
  acts.style.justifyContent = 'flex-end'; mine.append(acts, bar, card);
  document.getElementById('page-campaigns').querySelector('.grid-3').insertAdjacentHTML('beforebegin', '<div class="np-note kg-samples" hidden></div>');
  document.getElementById('kg-tabs').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b) { document.getElementById('kg-ent-q').value = ''; kgTab(b.dataset.tab); } });
  document.getElementById('kg-ent-q').addEventListener('input', () => { pgState.entities.page = 0; kgEntities(); });
  document.addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.matches?.('tr[data-kg]')) kgProfile(e.target.dataset.kg); });
  kgBind();
})();
async function kgSearchProfile(q) { const r = await apiFetch('/api/graph/search?q=' + encodeURIComponent(q)); if (r?.data[0]) kgProfile(r.data[0].id); }
async function kgSearchOpen(q) { const r = await apiFetch('/api/graph/search?q=' + encodeURIComponent(q)); if (r?.data[0]) kgOpen(r.data[0].id, true); }
