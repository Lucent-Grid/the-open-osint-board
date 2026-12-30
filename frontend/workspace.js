'use strict';
// ══════════════════════════════════════════════════════════════
// SHARED WORKSPACE SYNC
// Cases, reports, watchlist, actors, campaigns and custom IOCs live in the
// server database. The page keeps working on the in-memory DB object exactly
// as before; saveDB() calls wsOnSave(), which sends only what changed.
// Alerts and watchlist hit counters stay per browser.
// ══════════════════════════════════════════════════════════════
const WS_COLLECTIONS = ['actors', 'campaigns', 'cases', 'reports', 'customIOCs', 'watchlist', 'links'];
const WS_LOCAL_FIELDS = { watchlist: ['hits', 'lastHit', 'seen'] };
const WS_SYNCED_KEY  = 'toob_ws_synced';     // this browser has joined the shared workspace
const WS_PENDING_KEY = 'toob_ws_pending';    // edits the server has not confirmed yet
const WS_BACKUP_KEY  = 'toob_db_v1_backup';  // local data from before joining

const WS = { ready: false, busy: false, again: false, rev: 0, base: new Map(), timer: null, poll: null };
const wsKey  = (c, id) => c + '/' + id;
const wsJson = v => JSON.stringify(v);

// Always deep copies: DB, WS.base and in-flight changes must never share
// nested arrays, or an edit to one silently changes the others.
function wsStrip(coll, item) {
  const o = JSON.parse(wsJson(item));
  (WS_LOCAL_FIELDS[coll] || []).forEach(f => delete o[f]);
  return o;
}
// Compare regardless of key order (the server may return keys in another order)
function wsSame(a, b) {
  const norm = v => Array.isArray(v) ? v.map(norm)
    : v && typeof v === 'object' ? Object.keys(v).sort().reduce((o, k) => { if (v[k] !== undefined) o[k] = norm(v[k]); return o; }, {}) : v;
  return wsJson(norm(a)) === wsJson(norm(b));
}

function wsDiff() {
  const out = [], seen = new Set();
  WS_COLLECTIONS.forEach(coll => (DB[coll] || []).forEach(item => {
    if (!item.id) item.id = coll.slice(0, 2) + Date.now() + Math.random().toString(36).slice(2, 7);
    const k = wsKey(coll, item.id), b = WS.base.get(k), data = wsStrip(coll, item);
    seen.add(k);
    if (!b || !wsSame(b.data, data)) out.push({ collection: coll, id: item.id, base_version: b ? b.version : 0, data, base: b ? b.data : null });
  }));
  WS.base.forEach((b, k) => {
    if (!seen.has(k)) out.push({ collection: b.collection, id: b.id, base_version: b.version, data: null, base: b.data });
  });
  return out;
}

// Three-way merge: keep both people's edits when they touched different things
function wsMerge(base, mine, theirs) {
  base = base || {};
  const out = {};
  const idOf = x => x && typeof x === 'object' ? (x.value ?? wsJson(x)) : x;
  new Set([...Object.keys(theirs), ...Object.keys(mine)]).forEach(k => {
    const b = base[k], m = mine[k], t = theirs[k];
    let v;
    if (wsSame(m, b)) v = t;
    else if (wsSame(t, b)) v = m;
    else if (Array.isArray(m) && Array.isArray(t)) {
      const had = new Set((b || []).map(idOf)), keep = new Set(m.map(idOf)), has = new Set(t.map(idOf));
      v = [...t.filter(x => !had.has(idOf(x)) || keep.has(idOf(x))), ...m.filter(x => !had.has(idOf(x)) && !has.has(idOf(x)))];
    } else v = m;
    if (v !== undefined) out[k] = v;
  });
  if (Array.isArray(out.linkedIOCs)) out.iocs = out.linkedIOCs.length;
  return out;
}

function wsSetItem(coll, id, data) {
  const list = DB[coll], i = list.findIndex(x => x.id === id);
  if (data === null) { if (i >= 0) list.splice(i, 1); return; }
  const item = JSON.parse(wsJson(data));
  (WS_LOCAL_FIELDS[coll] || []).forEach(f => { if (i >= 0 && list[i][f] !== undefined) item[f] = list[i][f]; });
  if (coll === 'cases') { item.linkedIOCs = item.linkedIOCs || []; item.tasks = item.tasks || []; }
  if (i >= 0) list[i] = item;
  else if (coll === 'cases' || coll === 'reports') list.unshift(item);     // newest first
  else list.push(item);
}
function wsSetBase(it) {
  const k = wsKey(it.collection, it.id);
  if (it.deleted) WS.base.delete(k);
  else WS.base.set(k, { collection: it.collection, id: it.id, version: it.version, data: it.data });
}
// Fold a server record into DB, preserving an unsent local edit to it
function wsAdopt(it) {
  const old = WS.base.get(wsKey(it.collection, it.id));
  const cur = (DB[it.collection] || []).find(x => x.id === it.id);
  const mine = cur ? wsStrip(it.collection, cur) : null;
  const edited = old && mine ? !wsSame(old.data, mine) : false;
  wsSetBase(it);
  if (old && !mine) return;                                   // deleted here, not sent yet
  if (it.deleted) { if (!edited) wsSetItem(it.collection, it.id, null); return; }
  wsSetItem(it.collection, it.id, edited ? wsMerge(old.data, mine, it.data) : it.data);
}

function wsPersist() {
  try {
    localStorage.setItem(DB_KEY, wsJson(DB));
    if (!localStorage.getItem(WS_SYNCED_KEY)) return;
    const p = wsDiff();
    if (p.length) localStorage.setItem(WS_PENDING_KEY, wsJson(p));
    else localStorage.removeItem(WS_PENDING_KEY);
  } catch (e) { console.warn('[workspace] local save failed:', e); }
}

function wsOnSave() {
  wsPersist();
  if (!WS.ready) return;
  clearTimeout(WS.timer);
  WS.timer = setTimeout(wsPush, 250);
}

async function wsPush() {
  if (WS.busy) { WS.again = true; return; }
  WS.busy = true;
  try {
    for (let round = 0; round < 4; round++) {
      const changes = wsDiff();
      if (!changes.length) break;
      const r = await fetch(API_BASE + '/api/workspace/sync', {
        method: 'POST', headers: { 'Content-Type': 'application/json', ..._authHeaders() },
        body: wsJson({ changes: changes.map(({ base, ...c }) => c) }), signal: AbortSignal.timeout(20000),
      });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) {
        if (r.status === 400) showToast('⚠ Shared save rejected: ' + escText(d.error || 'invalid data'), 'error');
        break;                                                // stays pending, retried on the next poll
      }
      let changed = false;
      d.results.forEach((res, i) => {
        const sent = changes[i], k = wsKey(sent.collection, sent.id);
        if (res.ok) {
          if (sent.data === null) { WS.base.delete(k); return; }
          // Apply the server's cleaned copy unless the user kept typing meanwhile
          const cur = DB[sent.collection].find(x => x.id === sent.id);
          const untouched = cur && wsSame(wsStrip(sent.collection, cur), sent.data);
          wsSetBase(res.item);
          if (untouched && !wsSame(res.item.data, sent.data)) { wsSetItem(sent.collection, sent.id, res.item.data); changed = true; }
          return;
        }
        changed = true;
        const theirs = res.item && !res.item.deleted ? res.item.data : null;
        if (sent.data === null) {
          // We deleted it, someone else edited it: their edit wins
          if (res.item) wsSetBase(res.item); else WS.base.delete(k);
          if (theirs && !wsSame(theirs, sent.base)) wsSetItem(sent.collection, sent.id, theirs);
        } else {
          WS.base.set(k, { collection: sent.collection, id: sent.id, version: res.item ? res.item.version : 0, data: theirs || {} });
          wsSetItem(sent.collection, sent.id, theirs ? wsMerge(sent.base, sent.data, theirs) : sent.data);
        }
      });
      if (changed) wsRender();
    }
  } catch (e) { console.warn('[workspace] push failed:', e.message); }
  WS.busy = false;
  wsPersist();
  if (WS.again) { WS.again = false; wsPush(); }
}

async function wsPull() {
  if (!WS.ready || WS.busy || !_auth.authenticated) return;
  const d = await apiFetch('/api/workspace?since=' + WS.rev);
  if (!d || WS.busy) return;
  // Our own writes come back too; skip those we already have
  const news = d.items.filter(it => {
    const b = WS.base.get(wsKey(it.collection, it.id));
    return it.deleted ? !!b : !b || b.version < it.version;
  });
  WS.rev = d.rev;
  if (news.length) { news.forEach(wsAdopt); wsPersist(); wsRender(); }
  if (wsDiff().length) wsPush();
}

function wsRender() {
  renderActors(); renderCampaigns(); renderCases(); renderReports();
  updateWatchlistBadge(); renderWatchlistPage(); renderIOCsLive(); wsUpdateBadges();
  if (document.getElementById('page-dashboard')?.classList.contains('active')) refreshDashCharts();
}
function wsUpdateBadges() {
  const b = document.getElementById('cases-badge');
  if (b) b.textContent = DB.cases.filter(c => c.status !== 'Closed').length;
  document.getElementById('campaigns-badge').textContent = DB.campaigns.length;
}

// Called after every successful login
async function wsStart() {
  if (WS.starting) return;
  WS.starting = true;
  try {
    if (WS.ready) { await wsPull(); return; }
    let snap = await apiFetch('/api/workspace');
    if (!snap) return;                                        // retried by the poll timer below

    if (!localStorage.getItem(WS_SYNCED_KEY)) {
      const seeds = { actors: _defaultActors(), campaigns: _defaultCampaigns(), cases: _defaultCases(), reports: _defaultReports() };
      const items = [];
      WS_COLLECTIONS.forEach(coll => {
        const list = (DB[coll] || []).map(x => ({ collection: coll, data: wsStrip(coll, x), seed: (seeds[coll] || []).some(s => wsSame(s, x)) }));
        items.push(...(coll === 'cases' || coll === 'reports' ? list.reverse() : list));
      });
      const own = items.filter(i => !i.seed);
      let send = snap.initialized ? own : items;
      if (own.length && !confirm(`This browser holds ${own.length} of your own case, report, watchlist or other record(s).\n\n` +
          `Copy them into the shared TOOB workspace? Everyone with a login will be able to see and edit them.\n\n` +
          `Choose Cancel to keep them out of the shared workspace (a backup stays in this browser).`)) send = send.filter(i => i.seed);
      if (send.length || !snap.initialized) {
        const r = await apiFetch('/api/workspace/import', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: wsJson({ items: send }) });
        if (!r) { showToast('⚠ Could not copy your saved records to the server. They are still in this browser.', 'error'); return; }
        if (r.imported) showToast(`✅ ${r.imported} record(s) copied to the shared workspace`, 'success');
        snap = await apiFetch('/api/workspace');
        if (!snap) return;
      }
      localStorage.setItem(WS_BACKUP_KEY, localStorage.getItem(DB_KEY) || '');
      localStorage.setItem(WS_SYNCED_KEY, '1');
    }

    const pending = JSON.parse(localStorage.getItem(WS_PENDING_KEY) || '[]');
    const localWatch = new Map((DB.watchlist || []).map(w => [w.id, w]));
    WS.base.clear();
    WS_COLLECTIONS.forEach(c => { DB[c] = []; });
    snap.items.forEach(it => { if (!it.deleted) { wsSetBase(it); wsSetItem(it.collection, it.id, it.data); } });
    DB.watchlist.forEach(w => { const l = localWatch.get(w.id); if (l) { w.hits = l.hits; w.lastHit = l.lastHit; w.seen = l.seen; } });
    WS.rev = snap.rev;
    pending.forEach(p => {                                    // edits made while offline
      const b = WS.base.get(wsKey(p.collection, p.id));
      if (p.data === null) { if (b && wsSame(b.data, p.base)) wsSetItem(p.collection, p.id, null); }
      else wsSetItem(p.collection, p.id, b ? wsMerge(p.base, p.data, b.data) : p.data);
    });
    WS.ready = true;
    wsPersist();
    wsRender();
    if (wsDiff().length) wsPush();
    if (location.protocol === 'file:') showToast('✅ Your records are on the server. From now on open <strong>' + escText(API_BASE) + '</strong> instead of this file.', 'success');
  } catch (e) { console.warn('[workspace] start failed:', e); }
  finally {
    WS.starting = false;
    if (!WS.poll) WS.poll = setInterval(() => { if (_auth.authenticated) (WS.ready ? wsPull() : wsStart()); }, 15000);
  }
}
