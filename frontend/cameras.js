// ══════════════════════════════════════════════════════════════
// EYES ON THE GROUND: public traffic cameras. Server side: cameras.py
// ══════════════════════════════════════════════════════════════

const CAM = { map: null, layer: null, all: [], keys: [], src: [], open: null, view: 0, hls: null, pins: [], timer: null, wall: [], size: 'm', wallSize: 'm' };
const camId = c => `${CAM.keys[c[1]]}:${c[0]}`;                 // rows are [id, source, lat, lon, name, has video]
const camImg = (id, v = 0) => `${API_BASE}/api/cameras/image/${encodeURIComponent(id)}?v=${v}&t=${Date.now()}`;
try { CAM.pins = JSON.parse(localStorage.getItem('toob_camera_wall') || '[]').filter(p => p && typeof p.id === 'string').slice(0, 24); } catch {}

// ── Sizes, remembered in this browser ─────────────────────────
const CAM_SIZES = [['s', 'Small'], ['m', 'Medium'], ['l', 'Large']];
try { const z = JSON.parse(localStorage.getItem('toob_camera_sizes') || '{}'); if ('sml'.includes(z.size || '-')) CAM.size = z.size; if ('smlx'.includes(z.wallSize || '-')) CAM.wallSize = z.wallSize; } catch {}
const camSizeBar = (what, list, extra) => `<div class="cam-sizes" role="group" aria-label="Size">${list.map(([k, t]) => `<button data-size="${k}" aria-pressed="${CAM[what] === k}" onclick="camSize('${what}','${k}')">${t}</button>`).join('')}${extra}</div>`;
function camSize(what, k) {
  if (k) { CAM[what] = k; try { localStorage.setItem('toob_camera_sizes', JSON.stringify({ size: CAM.size, wallSize: CAM.wallSize })); } catch {} }
  const stage = document.querySelector('.cam-stage'), wall = document.getElementById('cam-wall');
  stage.dataset.size = CAM.open ? CAM.size : 's'; wall.dataset.size = CAM.wallSize;
  document.querySelectorAll('#cam-panel [data-size]').forEach(b => b.setAttribute('aria-pressed', b.dataset.size === CAM.size));
  document.querySelectorAll('#cam-wall-sizes [data-size]').forEach(b => b.setAttribute('aria-pressed', b.dataset.size === CAM.wallSize));
  CAM.map?.invalidateSize();
  if (what === 'size' && k === 'l') camToScreen();
}
const camToScreen = () => document.getElementById('cam-panel').scrollIntoView({ block: 'start', behavior: uiCalm.matches ? 'auto' : 'smooth' });
function camFull(el) {
  if (document.fullscreenElement) document.exitFullscreen();
  else if (el.requestFullscreen) el.requestFullscreen().catch(() => showToast('This browser did not allow full screen', 'info'));
  else { const v = el.querySelector('video:not([hidden])'); if (v?.webkitEnterFullscreen) v.webkitEnterFullscreen(); else showToast('This browser has no full screen mode', 'info'); }      // iPhone
}

async function camOpenPage() {
  if (!CAM.map) camMapInit();
  setTimeout(() => CAM.map.invalidateSize(), 200);
  camWall();
  if (!CAM.all.length || Date.now() - CAM.at > 3600e3) camLoad(); else camSources();
  clearInterval(CAM.timer);
  CAM.timer = setInterval(camTick, 1000);
}

function camMapInit() {
  CAM.map = L.map('cam-map', { center: [39.5, -96], zoom: 4, minZoom: 2, maxZoom: 19, preferCanvas: true, worldCopyJump: true });
  camTiles();
  CAM.layer = L.markerClusterGroup({ maxClusterRadius: 46, showCoverageOnHover: false, chunkedLoading: true, disableClusteringAtZoom: 15, spiderfyOnMaxZoom: false,
    iconCreateFunction: c => { const n = c.getChildCount(), d = n > 999 ? 46 : n > 99 ? 40 : 34; return L.divIcon({ className: 'cam-cluster', iconSize: [d, d], html: `<span>${n > 9999 ? Math.round(n / 1000) + 'K' : n.toLocaleString()}</span>` }); } });
  CAM.map.addLayer(CAM.layer);
  CAM.layer.on('click', e => camShow(e.layer.camId));
  new MutationObserver(camTiles).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
}
// Background map: OpenFreeMap, which needs no key. Loaded on the first visit, because the map code is large.
// Without internet or WebGL, the country outlines that come with TOOB stand in.
const camScript = f => new Promise((ok, no) => { const e = document.createElement('script'); e.src = 'vendor/' + f; e.onload = ok; e.onerror = no; document.head.append(e); });
async function camTiles() {
  const light = document.documentElement.getAttribute('data-theme') === 'light';
  if (!CAM.map || CAM.light === light) return;
  CAM.light = light; CAM.tiles?.remove(); CAM.tiles = null;
  camOutline();
  try {
    await (CAM.lib ||= camScript('maplibre-gl.js').then(() => camScript('leaflet-maplibre-gl.js')));
    if (CAM.light !== light) return;
    const tiles = L.maplibreGL({ style: `https://tiles.openfreemap.org/styles/${light ? 'positron' : 'fiord'}`, attributionControl: { customAttribution: CAM_CREDIT } }).addTo(CAM.map);
    CAM.tiles = tiles;
    tiles.getMaplibreMap().once('idle', () => { if (CAM.tiles === tiles) CAM.outline.remove(); });
    tiles.getMaplibreMap().on('error', e => console.warn('[map]', e.error?.message));
  } catch (e) { CAM.lib = null; console.warn('[map] background not available:', e?.message || 'not loaded'); }
}
const CAM_CREDIT = '<a href="https://openfreemap.org" target="_blank">OpenFreeMap</a> © <a href="https://www.openmaptiles.org/" target="_blank">OpenMapTiles</a> Data from <a href="https://www.openstreetmap.org/copyright" target="_blank">OpenStreetMap</a>';
function camOutline() {
  const c = getComputedStyle(document.documentElement);
  CAM.outline?.remove();
  CAM.map.createPane('outline').style.zIndex = 150;               // below the real map
  CAM.outline = L.polygon(WORLD_RINGS.map(r => r.map(([x, y]) => [y, x])), { pane: 'outline', renderer: L.canvas({ pane: 'outline' }), interactive: false, weight: 1, color: c.getPropertyValue('--text-muted').trim(), fillColor: c.getPropertyValue('--bg-hover').trim(), fillOpacity: .7 }).addTo(CAM.map);
}

async function camLoad() {
  const d = await apiFetch('/api/cameras');
  CAM.at = Date.now();
  if (d) { CAM.all = d.cameras; CAM.keys = d.keys; camFilter(); }
  await camSources();
  // The first download takes a minute or so: keep filling the map meanwhile
  clearTimeout(CAM.wait);
  if (CAM.busy && libOn('cameras')) CAM.wait = setTimeout(camLoad, 5000);
}
function camPicked() {
  const at = libVal('cam-region'), q = libVal('cam-q').toLowerCase(), video = document.getElementById('cam-video').checked, words = q.split(/\s+/).filter(Boolean);
  return CAM.all.filter(c => (!at || CAM.keys[c[1]] === at) && (!video || c[5]) && words.every(w => c[4].toLowerCase().includes(w)));
}
function camFilter(move) {
  const at = libVal('cam-q').match(/^(-?\d{1,2}(?:\.\d+)?)[,\s]+(-?\d{1,3}(?:\.\d+)?)$/);         // coordinates: go there
  if (at) { if (move && Math.abs(at[1]) <= 90) CAM.map.setView([+at[1], +at[2]], 13); return; }
  const list = camPicked(), css = getComputedStyle(document.documentElement), blue = css.getPropertyValue('--accent').trim(), green = css.getPropertyValue('--accent4').trim();
  CAM.layer.clearLayers();
  CAM.layer.addLayers(list.map(c => {
    const m = L.circleMarker([c[2], c[3]], { radius: 7, weight: 2, color: '#fff', opacity: .85, fillColor: c[5] ? green : blue, fillOpacity: 1 });
    m.camId = camId(c); m.bindTooltip(libE(c[4])); return m;
  }));
  document.getElementById('cam-count').textContent = CAM.all.length ? `${list.length.toLocaleString()} cameras` : CAM.busy ? 'Loading cameras…' : 'No cameras yet';
  if (move && list.length) CAM.map.fitBounds(L.latLngBounds(list.map(c => [c[2], c[3]])), { maxZoom: 14, padding: [30, 30] });
}

// ── One camera ────────────────────────────────────────────────
async function camShow(id) {
  const d = await apiFetch('/api/cameras/one/' + encodeURIComponent(id)), el = document.getElementById('cam-panel');
  if (!d) return showToast('This camera is no longer listed', 'error');
  camStop();
  CAM.open = d; CAM.view = 0;
  const video = d.hls || d.clip, pinned = CAM.pins.some(p => p.id === id);
  el.innerHTML = `<div class="cam-screen" ondblclick="camFull(this)"><img id="cam-img" alt="Picture from ${libE(d.name)}"><video id="cam-video-el" muted playsinline autoplay loop hidden></video><div class="cam-msg" id="cam-msg" hidden></div></div>
    ${camSizeBar('size', CAM_SIZES, `<button onclick="camFull(document.querySelector('.cam-screen'))">Full screen</button>`)}
    <h2>${libE(d.name)}</h2><div class="lib-soft">${libE(d.region)}${d.facing ? `, facing ${d.facing}` : ''}. <span id="cam-when"></span></div>
    ${d.views > 1 ? `<div class="kg-chips" id="cam-views">${Array.from({ length: d.views }, (_, i) => `<button class="kg-chip${i ? '' : ' on'}" onclick="camView(${i})">View ${i + 1}</button>`).join('')}</div>` : ''}
    <div class="pf-row">${video && d.views ? `<button class="btn btn-sm" id="cam-mode" onclick="camVideo()">${d.hls ? 'Play live video' : 'Play latest clip'}</button>` : ''}
      <button class="btn btn-sm" id="cam-pin" onclick="camPin()">${pinned ? 'Remove from wall' : 'Add to wall'}</button>${d.views ? '<button class="btn btn-sm" onclick="camSave()">Save picture</button>' : ''}</div>
    <div class="np-help">${d.lat}, ${d.lon} <button class="linkish" onclick="navigator.clipboard?.writeText('${d.lat}, ${d.lon}').then(()=>showToast('Copied','success'))">Copy</button><br>Source: <a href="${libE(d.url)}" target="_blank" rel="noopener">${libE(d.credit)}</a></div>`;
  camSize();
  if (CAM.size === 'l') camToScreen();
  if (d.views) camPicture(); else camVideo();
}
function camPicture() {
  const d = CAM.open, img = document.getElementById('cam-img');
  if (!d || !img) return;
  const next = new Image(), v = CAM.view;
  CAM.next = Date.now() + 5000;
  next.onload = () => { if (CAM.open !== d || CAM.view !== v) return; img.src = next.src; img.hidden = CAM.mode === 'video'; camMsg(''); document.getElementById('cam-when').textContent = `Picture loaded ${new Date().toLocaleTimeString()}`; };
  next.onerror = () => { if (CAM.open !== d) return; CAM.next = Date.now() + 30000; if (!img.src) camMsg('This camera is not sending a picture right now. TOOB tries again every 30 seconds.'); };
  next.src = camImg(d.id, v);
}
function camMsg(t) { const m = document.getElementById('cam-msg'); if (m) { m.hidden = !t; m.textContent = t; } }
function camView(i) {
  if (CAM.mode === 'video') camVideo();
  CAM.view = i; document.querySelectorAll('#cam-views .kg-chip').forEach((b, n) => b.classList.toggle('on', n === i)); camPicture();
}
// Plays a camera's stream or clip in a <video>; returns a function that stops it
function camPlay(v, d, ready, fail) {
  let hls = null, done = false;
  const stop = () => { if (done) return; done = true; v.onerror = v.onplaying = null; hls?.destroy(); v.pause(); v.removeAttribute('src'); v.load(); };
  const bad = () => { if (!done) { stop(); fail(); } };
  v.onplaying = ready;
  if (d.hls && window.Hls?.isSupported()) {
    hls = new Hls({ maxBufferLength: 12, capLevelToPlayerSize: true });
    hls.on(Hls.Events.ERROR, (_, e) => { if (e.fatal) bad(); });
    hls.loadSource(d.hls); hls.attachMedia(v);
  } else { v.onerror = bad; v.src = d.hls || d.clip; }
  v.play?.().catch(() => {});
  return stop;
}
function camVideo() {
  const d = CAM.open, v = document.getElementById('cam-video-el'), img = document.getElementById('cam-img'), btn = document.getElementById('cam-mode');
  if (CAM.mode === 'video') { camStop(); v.hidden = true; img.hidden = false; btn.textContent = d.hls ? 'Play live video' : 'Play latest clip'; camPicture(); return; }
  CAM.mode = 'video';
  camMsg('Loading video…');
  if (btn) btn.textContent = 'Show pictures';
  CAM.stop = camPlay(v, d, () => { camMsg(''); v.hidden = false; img.hidden = true; document.getElementById('cam-when').textContent = d.hls ? 'Live video' : 'Latest clip, a few minutes old'; }, () => {
    if (CAM.open !== d) return;
    camStop(); v.hidden = true;
    if (!d.views) return camMsg('The live video is not available right now.');
    img.hidden = false; btn.textContent = 'Try video again'; showToast('The video is not available right now, so you see pictures instead', 'info'); camPicture();
  });
}
function camStop() { CAM.stop?.(); CAM.stop = null; CAM.mode = ''; }
async function camSave() {
  const d = CAM.open, r = await fetch(camImg(d.id, CAM.view)).catch(() => null);
  if (!r?.ok) return showToast('The camera did not send a picture', 'error');
  const b = await r.blob(), at = new Date().toISOString().slice(0, 19).replace(/:/g, '-');
  downloadBlob(b, b.type, `${d.name.replace(/[^\w]+/g, '_').slice(0, 60)}_${at}Z.${b.type.split('/')[1].replace('jpeg', 'jpg')}`);
}

// ── Wall: pinned cameras, remembered in this browser ──────────
function camPin(id) {
  const d = CAM.open, key = id || d.id, at = CAM.pins.findIndex(p => p.id === key);
  if (at >= 0) CAM.pins.splice(at, 1);
  else if (CAM.pins.length >= 24) return showToast('The wall holds up to 24 cameras', 'info');
  else CAM.pins.push({ id: d.id, name: d.name, region: d.region, view: CAM.view, video: CAM.mode === 'video' });
  try { localStorage.setItem('toob_camera_wall', JSON.stringify(CAM.pins)); } catch {}
  const b = document.getElementById('cam-pin'); if (b && d) b.textContent = CAM.pins.some(p => p.id === d.id) ? 'Remove from wall' : 'Add to wall';
  camWall();
}
const CAM_WALL_VIDEOS = 9;                                      // more at once would overload most computers
function camWallStop() { CAM.wall.forEach(f => f()); CAM.wall = []; }
function camWall() {
  camWallStop();
  document.getElementById('cam-wall').innerHTML = CAM.pins.map((p, i) => `<div class="cam-tile"><div class="cam-tile-pic" ondblclick="camFull(this)"><img data-cam="${i}" alt="Picture from ${libE(p.name)}"><video muted playsinline autoplay loop hidden></video><span class="cam-msg" hidden></span></div>
    <div class="cam-tile-name"><b>${libE(p.name)}</b><span class="lib-soft">${libE(p.region)}</span></div>
    <div class="cam-tile-do"><button class="linkish" onclick="camFull(this.closest('.cam-tile').firstElementChild)">Full screen</button><button class="linkish" onclick="camGo(${i})">Open</button><button class="linkish" data-mode="${i}" hidden onclick="camPinMode(${i})"></button><button class="linkish" onclick="camPin(CAM.pins[${i}].id)">Remove</button></div></div>`).join('') || '<div class="lib-soft">Open a camera on the map and choose “Add to wall” to watch several at once.</div>';
  document.getElementById('cam-wall-sizes').hidden = !CAM.pins.length;
  let playing = 0;
  document.querySelectorAll('#cam-wall .cam-tile').forEach(async (tile, i) => {
    const p = CAM.pins[i], [img, v, msg] = tile.firstElementChild.children, d = await apiFetch('/api/cameras/one/' + encodeURIComponent(p.id));
    if (!tile.isConnected || !libOn('cameras')) return;
    const say = t => { msg.textContent = t; msg.hidden = !t; }, mode = tile.querySelector('[data-mode]');
    if (!d) return say('This camera is no longer listed');
    const can = d.hls || d.clip, want = can && (p.video || !d.views);
    if (can && d.views) { mode.hidden = false; mode.textContent = p.video ? 'Pictures' : 'Video'; }
    if (!want) return;
    if (++playing > CAM_WALL_VIDEOS) { if (!d.views) say(`Up to ${CAM_WALL_VIDEOS} videos play at once`); return; }
    img.dataset.off = 1; say('Loading video…');
    CAM.wall.push(camPlay(v, d, () => { say(''); v.hidden = false; img.hidden = true; }, () => { v.hidden = true; img.hidden = false; delete img.dataset.off; say(d.views ? '' : 'The live video is not available right now'); if (!d.views) img.dataset.off = 1; CAM.wallAt = 0; }));
  });
  CAM.wallAt = 0; camSize();
}
function camPinMode(i) { CAM.pins[i].video = !CAM.pins[i].video; try { localStorage.setItem('toob_camera_wall', JSON.stringify(CAM.pins)); } catch {} camWall(); }
function camGo(i) {
  const p = CAM.pins[i], c = CAM.all.find(x => camId(x) === p.id);
  if (c) CAM.map.setView([c[2], c[3]], 15);
  camShow(p.id); if (CAM.size !== 'l') document.querySelector('.cam-stage').scrollIntoView({ block: 'nearest' });
}
function camTick() {
  if (!libOn('cameras')) { clearInterval(CAM.timer); clearTimeout(CAM.wait); camWallStop(); if (CAM.mode === 'video' && CAM.open?.views) camVideo(); else camStop(); return; }
  if (document.hidden) return;
  if (CAM.open?.views && CAM.mode !== 'video' && Date.now() > (CAM.next || 0)) camPicture();
  if (Date.now() < (CAM.wallAt || 0)) return;
  CAM.wallAt = Date.now() + 10000;
  document.querySelectorAll('#cam-wall img:not([data-off])').forEach((img, i) => setTimeout(() => {
    const p = CAM.pins[img.dataset.cam], n = new Image(); if (!p || !img.isConnected) return;
    const msg = img.parentElement.lastElementChild;
    n.onload = () => { if (img.dataset.off) return; img.src = n.src; msg.hidden = true; }; n.onerror = () => { if (!img.src && !img.dataset.off) { msg.textContent = 'No picture right now'; msg.hidden = false; } };
    n.src = camImg(p.id, p.view || 0);
  }, i * 150));
}

// ── Sources: on the camera page and on Feed status ────────────
async function camSources() {
  const d = await apiFetch('/api/cameras/sources');
  if (!d) return;
  CAM.src = d.data; CAM.busy = d.busy;
  const on = d.data.filter(s => s.active), sel = document.getElementById('cam-region'), was = sel.value;
  sel.innerHTML = '<option value="">Everywhere</option>' + on.filter(s => s.count).sort((a, b) => a.name.localeCompare(b.name)).map(s => `<option value="${s.id}">${libE(s.name)} (${s.count.toLocaleString()})</option>`).join('');
  sel.value = was;
  if (sel.selectedIndex < 0) sel.value = '';
  const row = s => `<div class="feed-source-row"><div style="display:flex;align-items:center;gap:10px"><div class="feed-source-dot" style="background:var(--accent${s.error ? (s.count ? 5 : 2) : s.updated ? 4 : 5})"></div>
    <div><a href="${libE(s.url)}" target="_blank" rel="noopener">${libE(s.name)}</a><div class="lib-soft">${libE(s.credit)}</div>${s.error ? `<div style="color:var(--accent${s.count ? 5 : 2});font-size:13px">${libE(s.error)}${s.count ? '. The last known list is still in use' : ''}</div>` : ''}</div></div>
    <div style="text-align:right">${s.count.toLocaleString()} cameras<div class="lib-soft">${s.updated ? `List checked ${pfWhen(s.updated)}` : s.error ? '' : 'Loading…'}</div></div></div>`;
  const list = on.map(row).join(''), broken = on.filter(s => s.error).length;
  document.getElementById('cam-src').innerHTML = list;
  document.getElementById('cam-src-title').textContent = `Sources: ${on.length - broken} of ${on.length} working`;
  document.getElementById('cam-feed-list').innerHTML = `<p class="pf-p">${d.total.toLocaleString()} public cameras from ${on.length} road agencies. The lists are checked twice a day, and pictures come live when you open a camera.</p>${list}`;
  const more = d.data.filter(s => s.needs_key);
  document.getElementById('cam-more').innerHTML = `<p class="pf-p">These states ask for a key. It is free, but you have to register at their site.</p>` + more.map(s => `<div class="pf-item"><div><b>${libE(s.name)}</b> ${s.has_key ? `<span class="tag">${s.error ? 'Problem' : 'On'}</span>` : ''}<div class="lib-soft"><a href="${libE(s.url)}" target="_blank" rel="noopener">Get a key from ${libE(s.credit)}</a></div></div>
    ${npOp() ? `<div class="pf-btns">${s.has_key ? `<button class="btn btn-sm btn-danger" onclick="camKey('${s.id}',1)">Remove key</button>` : `<input class="form-control" type="password" autocomplete="new-password" id="cam-key-${s.id}" placeholder="Key" aria-label="Key for ${libE(s.name)}"><button class="btn btn-sm" onclick="camKey('${s.id}')">Add</button>`}</div>` : ''}</div>`).join('');
  if (!CAM.all.length) document.getElementById('cam-count').textContent = CAM.busy ? 'Loading cameras…' : 'No cameras yet';
}
async function camKey(id, off) {
  const d = await pfDo(pfPost('/api/cameras/keys/' + id, off ? undefined : { key: libVal('cam-key-' + id) }, off ? 'DELETE' : 'POST'));
  if (d) { showToast(off ? 'Key removed' : d.error ? libE(d.error) : `${d.count.toLocaleString()} cameras added`, d.error ? 'error' : 'success'); camLoad(); }
}
async function camRefresh() { if (await pfDo(pfPost('/api/cameras/refresh'), 'Checking every source')) { CAM.busy = true; setTimeout(camLoad, 3000); } }

(function () {
  document.getElementById('page-cameras').innerHTML = `
    <div class="flex justify-between items-center"><div><h1 class="page-title">Eyes on the ground</h1><div class="page-subtitle">Live public traffic cameras, straight from the road agencies.</div></div>
      <button class="btn np-op" onclick="camRefresh()">Check sources</button></div>
    <div class="filter-bar"><select class="filter-select" id="cam-region" aria-label="Region"><option value="">Everywhere</option></select>
      <input class="filter-input" id="cam-q" placeholder="Search a road, street or town, or enter coordinates…" style="flex:1"><label class="np-check"><input type="checkbox" id="cam-video"> With video only</label><span class="lib-soft" id="cam-count"></span></div>
    <div class="cam-stage"><div id="cam-map" aria-label="Map of cameras"></div><div class="card" id="cam-panel"><div class="lib-soft">Click a camera on the map to see it here.</div><div class="kg-legend cam-legend"><span><i class="kg-dot" style="background:var(--accent)"></i>Pictures</span><span><i class="kg-dot" style="background:var(--accent4)"></i>Pictures or video</span></div></div></div>
    <div class="card" id="cam-wall-card"><div class="card-title">Wall <div id="cam-wall-sizes" hidden>${camSizeBar('wallSize', [...CAM_SIZES, ['x', 'One per row']], `<button onclick="camFull(document.getElementById('cam-wall'))">Full screen</button>`)}</div></div><div id="cam-wall"></div></div>
    <details class="card cam-more"><summary id="cam-src-title">Sources</summary><div id="cam-src"></div></details>
    <details class="card cam-more"><summary>Add more states</summary><div id="cam-more"></div></details>`;
  document.getElementById('coverage-list').closest('.grid-2').insertAdjacentHTML('beforebegin', '<div class="card"><div class="card-title">Traffic Cameras (Eyes on the Ground) <button class="btn btn-sm" onclick="navTo(\'cameras\')">Open</button></div><div id="cam-feed-list">Loading…</div></div>');
  let t;
  document.getElementById('cam-q').addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => camFilter(true), 350); });
  ['cam-region', 'cam-video'].forEach(id => document.getElementById(id).addEventListener('change', () => camFilter(true)));
})();
