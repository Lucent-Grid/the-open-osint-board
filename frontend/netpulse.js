'use strict';
// ══════════════════════════════════════════════════════════════
// NETPULSE — network assets, device profiles, scans, configuration
// Everything shown here (hostnames, banners, …) comes from the network and
// is untrusted: it always goes through npE() before reaching innerHTML.
// ══════════════════════════════════════════════════════════════
const NP = { devices: null, summary: null, scans: null, tab: 'assets', device: null, configDirty: false, timer: null };
const npE = v => escAttr(v ?? '').replace(/'/g, '&#39;');
const npOp = () => _auth.role === 'admin';
const npTime = t => t ? new Date(t).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
const npRiskCls = r => r >= 85 ? 'np-r-crit' : r >= 60 ? 'np-r-high' : r >= 30 ? 'np-r-med' : 'np-r-low';
const npRisk = r => `<span class="np-risk ${npRiskCls(r)}">${Number(r) || 0}</span>`;
const npName = d => d.hostname || d.current_ip || d.mac_address || 'Device ' + d.id;
const npActive = p => document.getElementById('page-' + p)?.classList.contains('active');

// Like apiFetch, but hands back the server's error text
async function npApi(path, method = 'GET', body) {
  const token = _authToken();
  try {
    const r = await fetch(API_BASE + path, {
      method, headers: { ..._authHeaders(), ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.timeout(30000),
    });
    if (r.status === 401) authExpired(token);
    const d = await r.json();
    return r.ok ? d : { error: d.error || `Request failed (${r.status})` };
  } catch (e) { return { error: 'Cannot reach the TOOB server' }; }
}
async function npDo(path, method, body, okText) {
  const d = await npApi(path, method, body);
  if (d.error) showToast('⚠ ' + npE(d.error), 'error');
  else showToast('✅ ' + npE(okText || d.message || 'Saved'), 'success');
  return d.error ? null : d;
}

// ── Page shell ────────────────────────────────────────────────
function npBuildPages() {
  const main = document.querySelector('.main-content');
  main.insertAdjacentHTML('beforeend', `
  <div class="page" id="page-network">
    <div style="display:flex;align-items:flex-start;gap:10px;flex-wrap:wrap">
      <div><h1 class="page-title">Network assets</h1>
        <div class="page-subtitle">Every device on your network, and what an attacker could use against it.</div></div>
      <div class="np-toolbar np-op" style="margin-left:auto">
        <input class="filter-input" id="np-target" placeholder="IP or CIDR (blank = all targets)" aria-label="Scan target" style="width:240px">
        <select class="filter-select" id="np-kind" aria-label="Scan type">
          <option value="full">Full scan</option><option value="deep">Deep scan (all ports, slow)</option><option value="discovery">Find hosts only</option></select>
        <button class="btn btn-primary btn-sm" id="np-scan">Start scan</button>
      </div>
    </div>
    <div class="np-stats" id="np-stats"></div>
    <div class="np-tabs" role="tablist">
      <button class="np-tab active" data-tab="assets" role="tab">Assets</button>
      <button class="np-tab" data-tab="scans" role="tab">Scans</button>
      <button class="np-tab" data-tab="passive" role="tab">Passive log</button>
      <button class="np-tab np-op" data-tab="config" role="tab">Configuration</button>
    </div>
    <div class="np-panel active" data-panel="assets">
      <div class="np-toolbar">
        <input class="filter-input" id="np-q" placeholder="Search IP, hostname, MAC, vendor, OS…" aria-label="Search devices" style="min-width:260px">
        <select class="filter-select" id="np-f" aria-label="Filter devices">
          <option value="">All devices</option><option value="online">Online</option><option value="new">New / unreviewed</option>
          <option value="risk">Risk 60 and above</option><option value="kev">Has a KEV vulnerability</option>
          <option value="eol">Has end-of-life software</option><option value="weak">Has a weak configuration</option></select>
      </div>
      <div class="card np-table-wrap" id="np-assets"></div>
    </div>
    <div class="np-panel" data-panel="scans"><div id="np-sched" class="np-note"></div><div class="card np-table-wrap" id="np-scans"></div></div>
    <div class="np-panel" data-panel="passive"><div id="np-listener" class="np-note"></div><div class="card np-table-wrap" id="np-passive"></div></div>
    <div class="np-panel" data-panel="config"><div id="np-config"></div></div>
  </div>
  <div class="page" id="page-device"></div>`);

  const page = document.getElementById('page-network');
  page.querySelectorAll('.np-tab').forEach(t => t.addEventListener('click', () => npTab(t.dataset.tab)));
  document.getElementById('np-q').addEventListener('input', npRenderAssets);
  document.getElementById('np-f').addEventListener('change', npRenderAssets);
  document.getElementById('np-scan').addEventListener('click', npStartScan);
  document.getElementById('np-target').addEventListener('keydown', e => { if (e.key === 'Enter') npStartScan(); });
  document.addEventListener('click', npClick);
  document.addEventListener('keydown', e => {
    const row = e.key === 'Enter' && e.target.closest?.('.np-row');
    if (row) npOpenDevice(+row.dataset.id);
  });
}

// One delegated handler: no untrusted text ever ends up inside an onclick
function npClick(e) {
  const b = e.target.closest('[data-np]');
  if (b) {
    const id = +b.dataset.id, a = b.dataset.np;
    if (a === 'cve') npOpenCve(b.dataset.cve);
    else if (a === 'back') navTo('network');
    else if (a === 'goto-config') npTab('config');
    else if (a === 'cancel') npDo(`/api/network/scans/${id}/cancel`, 'POST', {}).then(npRefresh);
    else if (a === 'rescan') npDo('/api/network/scans/trigger', 'POST', { target: b.dataset.ip, scan_type: b.dataset.kind }).then(npRefresh);
    else if (a === 'ack') npDo(`/api/network/devices/${id}`, 'PATCH', { acknowledged: b.dataset.v === '1' }, 'Device updated').then(npRefresh);
    else if (a === 'export') npExport(id, b.dataset.fmt);
    else if (a === 'escalate') npEscalate(id);
    else if (a === 'delete') npDelete(id);
    else if (a === 'open') npOpenDevice(id);
    else if (a === 'setos') npSetOs(id);
    else if (a === 'saveos') npSaveOs(id);
    return;
  }
  const row = e.target.closest('.np-row');
  if (row) npOpenDevice(+row.dataset.id);
}

function npApplyRole() {
  document.querySelectorAll('.np-op').forEach(el => { el.style.display = npOp() ? '' : 'none'; });
  if (!npOp() && NP.tab === 'config') npTab('assets');
}

function npTab(tab) {
  NP.tab = tab;
  document.querySelectorAll('.np-tab').forEach(t => { t.classList.toggle('active', t.dataset.tab === tab); t.setAttribute('aria-selected', t.dataset.tab === tab); });
  document.querySelectorAll('.np-panel').forEach(p => p.classList.toggle('active', p.dataset.panel === tab));
  if (tab === 'config') npLoadConfig();
  npRefresh();
}

function npShowNetwork() { npApplyRole(); npTab(NP.tab); }

async function npRefresh() {
  if (!_auth.authenticated) return;
  await Promise.all([npLoadDevices(), npLoadScans(), NP.tab === 'passive' && npActive('network') ? npLoadPassive() : null]);
  if (npActive('device') && NP.device) npLoadDevice(NP.device, true);
}

// ── Assets ────────────────────────────────────────────────────
async function npLoadDevices() {
  const d = await npApi('/api/network/devices');
  if (d.error) {
    if (!NP.devices) document.getElementById('np-assets').innerHTML = `<div class="np-empty">${npE(d.error)}</div>`;
    return;
  }
  NP.devices = d.data; NP.summary = d.summary;
  uiHero();
  const badge = document.getElementById('np-badge');
  if (badge) { badge.textContent = d.summary.new; badge.style.display = d.summary.new ? '' : 'none'; }
  if (npActive('network')) { npRenderStats(); npRenderAssets(); }
  document.querySelectorAll('.dash-widget').forEach(w => {
    const l = dashLayout.find(x => x.id === w.dataset.wid);
    if (l && l.type === 'network_assets' && !dashLoading) renderW_NetworkAssets(w.querySelector('.widget-content'));
  });
}

function npRenderStats() {
  const s = NP.summary;
  document.getElementById('np-stats').innerHTML = [
    ['Online now', `${s.online}<span class="np-muted"> / ${s.total}</span>`, 'var(--accent)'],
    ['New / unreviewed', s.new, s.new ? 'var(--accent5)' : 'var(--accent4)'],
    ['Risk 60 and above', s.at_risk, s.at_risk ? 'var(--accent2)' : 'var(--accent4)'],
    ['With KEV vulnerability', s.kev, s.kev ? 'var(--accent2)' : 'var(--accent4)'],
    ['With end-of-life software', s.eol, s.eol ? 'var(--accent5)' : 'var(--accent4)'],
  ].map(([l, v, c]) => `<div class="card np-stat"><div class="np-muted">${l}</div><b style="color:${c}">${v}</b></div>`).join('');
}

function npRenderAssets() {
  const el = document.getElementById('np-assets');
  if (!NP.devices) return;
  if (!NP.devices.length) {
    el.innerHTML = `<div class="np-empty">No devices yet.<br>${npOp()
      ? 'Add your network range in Configuration, then start a scan.<br><br><button class="btn btn-primary btn-sm" data-np="goto-config">Open configuration</button>'
      : 'An operator needs to set the network range and run the first scan.'}</div>`;
    return;
  }
  const q = document.getElementById('np-q').value.trim().toLowerCase(), f = document.getElementById('np-f').value;
  const rows = NP.devices.filter(d =>
    (!q || [d.current_ip, d.hostname, d.mac_address, d.vendor, d.os_guess, d.category].some(x => (x || '').toLowerCase().includes(q))) &&
    (!f || (f === 'online' && d.online) || (f === 'new' && !d.acknowledged) || (f === 'risk' && d.risk_score >= 60) || (f === 'kev' && d.kev_cves) || (f === 'eol' && d.eol) || (f === 'weak' && d.weaknesses)));
  el.innerHTML = `<table class="data-table"><thead><tr><th>Risk</th><th>Device</th><th>MAC / Vendor</th><th>OS</th><th>Type</th><th>Open ports</th><th>Open CVEs</th><th>Other issues</th><th>Last seen</th></tr></thead><tbody>` +
    (rows.map(d => `<tr class="np-row" data-id="${d.id}" tabindex="0">
      <td>${npRisk(d.risk_score)}</td>
      <td><span class="np-dot ${d.online ? 'on' : ''}" title="${d.online ? 'Online' : 'Offline'}"></span><strong>${npE(npName(d))}</strong>
        ${d.acknowledged ? '' : '<span class="badge badge-high" style="margin-left:6px">New</span>'}
        ${d.hostname ? `<div class="np-mono np-muted">${npE(d.current_ip || 'no current IP')}</div>` : ''}</td>
      <td><span class="np-mono">${npE(d.mac_address || '—')}</span><div class="np-muted">${npE(d.vendor)}</div></td>
      <td style="max-width:200px">${npE(d.os_guess || '—')}</td><td>${npE(d.category || '—')}</td>
      <td class="np-mono">${d.last_scanned ? d.open_ports : '<span title="Not scanned yet">—</span>'}</td>
      <td class="np-mono">${d.last_scanned ? d.open_cves : '—'} ${d.kev_cves ? `<span class="badge badge-critical">${d.kev_cves} KEV</span>` : ''}</td>
      <td>${d.eol ? `<span class="badge badge-high">${d.eol} end of life</span> ` : ''}${d.weaknesses ? `<span class="badge badge-medium">${d.weaknesses} weak</span>` : ''}${d.eol || d.weaknesses ? '' : '—'}</td>
      <td class="np-mono">${npTime(d.last_seen)}</td></tr>`).join('')
      || '<tr><td colspan="9"><div class="np-empty">No devices match these filters.</div></td></tr>') + '</tbody></table>';
}

// ── Scans ─────────────────────────────────────────────────────
async function npStartScan() {
  const target = document.getElementById('np-target').value.trim(), kind = document.getElementById('np-kind').value;
  const d = await npDo('/api/network/scans/trigger', 'POST', { target, scan_type: kind });
  if (d) npTab('scans');
}
async function npLoadScans() {
  const d = await npApi('/api/network/scans/status');
  if (d.error) return;
  NP.scans = d;
  uiScanPill(d);
  if (!npActive('network')) return;
  const L = { discovery: 'Find hosts', full: 'Full scan', host: 'Selected hosts', deep: 'Deep scan' };
  const C = { Completed: 'low', Running: 'info', Queued: 'medium', Failed: 'critical', Cancelled: 'unknown' };
  document.getElementById('np-sched').innerHTML = (d.schedule_enabled
    ? `Schedule is on. Next host check: <strong>${npTime(d.next.sweep)}</strong> · next full scan: <strong>${npTime(d.next.full)}</strong>${d.next.deep ? ` · next deep scan: <strong>${npTime(d.next.deep)}</strong>` : ''}`
    : 'Schedule is off. Scans only run when an operator starts one.') + (d.nvd_error ? `<br>⚠ ${npE(d.nvd_error)}. CVE results may be incomplete until NVD can be reached.` : '');
  document.getElementById('np-scans').innerHTML = d.jobs.length ? `<table class="data-table"><thead><tr><th>#</th><th>Status</th><th>Type</th><th>Target</th><th>Started by</th><th>Started</th><th>Finished</th><th>Result</th><th></th></tr></thead><tbody>` +
    d.jobs.map(j => `<tr><td class="np-mono">${j.id}</td><td><span class="badge badge-${C[j.status] || 'unknown'}">${npE(j.status)}</span></td>
      <td>${L[j.scan_type] || npE(j.scan_type)}</td><td class="np-mono" style="max-width:220px;word-break:break-word">${npE(j.target_cidr)}</td><td>${npE(j.triggered_by)}</td>
      <td class="np-mono">${npTime(j.started_at)}</td><td class="np-mono">${npTime(j.completed_at)}</td><td>${npE(j.detail)}</td>
      <td>${npOp() && (j.status === 'Running' || j.status === 'Queued') ? `<button class="btn btn-sm" data-np="cancel" data-id="${j.id}">Cancel</button>` : ''}</td></tr>`).join('') + '</tbody></table>'
    : '<div class="np-empty">No scans have run yet.</div>';
}

// ── Passive log ───────────────────────────────────────────────
function npListenerText(l) {
  return l.running ? `<span class="np-dot on"></span>Listening on <strong>${npE(l.interface)}</strong> · ${l.packets.toLocaleString()} packets seen${l.dropped ? ` · ${l.dropped.toLocaleString()} skipped (too busy)` : ''}`
    : `<span class="np-dot"></span>Passive listener is not running.${l.error ? ' ' + npE(l.error) : ' An operator can turn it on in Configuration.'}`;
}
async function npLoadPassive() {
  const d = await npApi('/api/network/passive?limit=200');
  if (d.error) return;
  document.getElementById('np-listener').innerHTML = npListenerText(d.listener);
  document.getElementById('np-passive').innerHTML = d.data.length ? `<table class="data-table"><thead><tr><th>Time</th><th>Protocol</th><th>IP</th><th>MAC</th><th>Observed</th></tr></thead><tbody>` +
    d.data.map(r => `<tr ${r.device_id ? `class="np-row" data-id="${r.device_id}" tabindex="0"` : ''}><td class="np-mono">${npTime(r.timestamp)}</td><td><span class="tag">${npE(r.kind)}</span></td>
      <td class="np-mono">${npE(r.ip || '—')}</td><td class="np-mono">${npE(r.mac || '—')}</td><td style="word-break:break-word">${npE(r.detail)}</td></tr>`).join('') + '</tbody></table>'
    : '<div class="np-empty">Nothing observed yet.</div>';
}

// Support status from endoflife.date
function npLife(list) {
  return (list || []).map(x => `<div style="font-size:12px;margin:2px 0">${x.eol ? '<span class="badge badge-high">End of life</span>' : '<span class="badge badge-low">Supported</span>'}
    <a href="${npE(x.url)}" target="_blank" rel="noopener" style="color:var(--accent)">${npE(x.product)} ${npE(x.release)}</a>
    <div class="np-muted">${x.date ? (x.eol ? 'Ended ' : 'Until ') + npE(x.date) : ''}${x.latest && x.latest !== x.version ? `${x.date ? ' · ' : ''}latest ${npE(x.latest)}` : ''}</div></div>`).join('');
}

// ── Device profile ────────────────────────────────────────────
function npOpenDevice(id) {
  NP.device = id;
  closeModal();
  document.getElementById('page-device').innerHTML = '<div class="np-empty">Loading device…</div>';
  navTo('device');
  document.querySelector('.nav-item[data-page="network"]')?.classList.add('active');
  uiMarks();
  window.scrollTo(0, 0);
  npLoadDevice(id);
}

async function npLoadDevice(id, quiet) {
  const p = await npApi('/api/network/devices/' + id);
  if (NP.device !== id) return;
  const el = document.getElementById('page-device');
  if (p.error) {
    if (!quiet) el.innerHTML = `<div class="np-empty">${npE(p.error)}<br><br><button class="btn btn-sm" data-np="back">Back to assets</button></div>`;
    return;
  }
  // Don't rebuild under an open dropdown or when nothing changed
  const sig = JSON.stringify(p) + _auth.role;
  if (quiet && (sig === NP.sig || el.contains(document.activeElement) && document.activeElement.tagName === 'SELECT')) return;
  const scroll = el.querySelector('.np-timeline')?.scrollTop || 0;
  NP.sig = sig; NP.profile = p;
  const d = p.device, open = p.services.filter(s => s.state === 'open'), closed = p.services.filter(s => s.state !== 'open');
  const live = p.vulnerabilities.filter(v => v.status === 'Open');
  const finds = p.findings.filter(f => f.status === 'Open');
  const kv = (k, v) => `<div><dt>${k}</dt><dd>${v}</dd></div>`;
  el.innerHTML = `
    <div style="display:flex;gap:14px;align-items:center;flex-wrap:wrap">
      <button class="btn btn-sm" data-np="back">All devices</button>
      <div class="np-ring ${npRiskCls(d.risk_score)}" id="np-ring" style="--v:${NP.ring?.id === d.id ? NP.ring.v : 0}" role="img" aria-label="Risk score ${d.risk_score} of 100"><b data-roll="risk">${d.risk_score}</b></div>
      <div><div class="page-title">${npE(npName(d))} ${d.acknowledged ? '' : '<span class="badge badge-high">New</span>'}</div>
        <div class="page-subtitle"><span class="np-dot ${d.online ? 'on' : ''}"></span>${d.online ? 'Online' : 'Offline'} · risk ${d.risk_score}/100 · ${new Set(live.map(v => v.cve_id)).size} open CVE(s)</div></div>
      <div class="np-toolbar" style="margin-left:auto">
        ${npOp() ? `${d.current_ip ? `<button class="btn btn-sm" data-np="rescan" data-ip="${npE(d.current_ip)}" data-kind="host">Scan now</button> <button class="btn btn-sm" data-np="rescan" data-ip="${npE(d.current_ip)}" data-kind="deep" title="All ports, more thorough. Can take an hour or more.">Deep scan</button>` : ''}
          <button class="btn btn-sm" data-np="ack" data-id="${d.id}" data-v="${d.acknowledged ? 0 : 1}">${d.acknowledged ? 'Mark as new' : 'Mark as known'}</button>` : ''}
        <button class="btn btn-sm" data-np="export" data-id="${d.id}" data-fmt="md">Markdown</button>
        <button class="btn btn-sm" data-np="export" data-id="${d.id}" data-fmt="json">JSON</button>
        <button class="btn btn-sm" data-np="export" data-id="${d.id}" data-fmt="stix">STIX 2.1</button>
        <button class="btn btn-primary btn-sm" data-np="escalate" data-id="${d.id}">Create case</button>
      </div>
    </div>
    <div class="card"><div class="card-title">Host Identity</div><dl class="np-kv">
      ${kv('IP address', `<span class="np-mono">${npE(d.current_ip || '—')}</span>`)}${kv('MAC address', `<span class="np-mono">${npE(d.mac_address || 'Unknown (routed network or this server)')}</span>`)}
      ${kv('Vendor', npE(d.vendor || '—'))}${kv('Hostname', npE(d.hostname || '—'))}
      ${kv('Operating system', npE(d.os_guess || '—') + (d.os_guess ? ` <span class="np-muted">(${d.os_accuracy}% confidence)</span>` : '') + (d.os_manual ? '<div class="np-muted">Support status below: set by an operator</div>' : '') + npLife(p.os_lifecycle) + (npOp() ? `<button class="btn btn-sm" style="margin-top:4px" data-np="setos" data-id="${d.id}">Set OS</button>` : ''))}${kv('Type', npE(d.category || '—'))}
      ${kv('First seen', npTime(d.first_seen))}${kv('Last seen', npTime(d.last_seen))}
      ${kv('Discovered by', { Passive: 'Passive listening', Active: 'Active scan', Both: 'Passive listening and active scan' }[d.discovery_source] || '—')}${kv('Last service scan', npTime(d.last_scanned))}
    </dl></div>
    <div class="card np-table-wrap"><div class="card-title">Open Ports &amp; Services (${open.length})</div>
      ${p.services.length ? `<table class="data-table"><thead><tr><th>Port</th><th>State</th><th>Service</th><th>Product / Version</th><th>Support</th><th>CPE</th><th>Banner</th><th>Verified</th></tr></thead><tbody>
      ${[...open, ...closed].map(s => `<tr style="${s.state === 'open' ? '' : 'opacity:.55'}"><td class="np-mono">${s.port}/${npE(s.protocol)}</td><td>${npE(s.state)}</td><td>${npE(s.service_name || '—')}</td>
        <td>${npE([s.product, s.version].filter(Boolean).join(' ') || '—')}</td><td>${npLife(s.lifecycle) || '<span class="np-muted">Unknown</span>'}</td><td class="np-mono" style="word-break:break-all;max-width:240px">${npE(s.cpe || '—')}</td>
        <td><div class="np-banner-text">${npE(s.banner || '—')}</div></td><td class="np-mono">${npTime(s.last_verified)}</td></tr>`).join('')}</tbody></table>`
      : `<div class="np-empty">${d.last_scanned ? 'No open ports were found in the scanned range.' : 'This device has not had a service scan yet.'}</div>`}</div>
    <div class="card np-table-wrap"><div class="card-title">End-of-Life Software &amp; Weaknesses (${finds.length} open)</div>
      ${p.findings.length ? `<table class="data-table"><thead><tr><th>Severity</th><th>Finding</th><th>Where</th><th>What to do</th><th>Status</th></tr></thead><tbody>
      ${p.findings.map(f => `<tr style="${f.status === 'Open' ? '' : 'opacity:.55'}"><td><span class="badge badge-${npE(f.severity.toLowerCase())}">${npE(f.severity)}</span></td>
        <td style="max-width:420px"><strong>${npE(f.title)}</strong> ${f.kind === 'Confirmed' ? '<span class="badge badge-critical">Confirmed</span>' : ''}<div class="np-muted">${npE(f.detail)}</div></td>
        <td class="np-mono">${f.port ? `${f.port}/${npE(f.protocol)}` : 'Device'}</td><td style="max-width:280px">${npE(f.fix)}</td>
        <td><select class="filter-select" data-finding="${f.id}" aria-label="Status of ${npE(f.title)}">${['Open', 'Mitigated', 'False Positive'].map(s => `<option${s === f.status ? ' selected' : ''}>${s}</option>`).join('')}</select>
          ${f.auto_closed ? '<div class="np-muted">closed by rescan</div>' : f.updated_by ? `<div class="np-muted">by ${npE(f.updated_by)}</div>` : ''}</td></tr>`).join('')}</tbody></table>`
      : `<div class="np-empty">${d.last_scanned ? 'Nothing found.' : 'Run a service scan to check for these.'}</div>`}</div>
    <div class="card np-table-wrap"><div class="card-title">Vulnerability Ledger (${live.length} open)</div>
      ${p.vulnerabilities.length ? `<table class="data-table"><thead><tr><th>CVE</th><th>CVSS</th><th>Flags</th><th>Service</th><th>Detected</th><th>Status</th></tr></thead><tbody>
      ${p.vulnerabilities.map(v => `<tr style="${v.status === 'Open' ? '' : 'opacity:.55'}"><td><a href="#" class="np-mono" style="color:var(--accent)" data-np="cve" data-cve="${npE(v.cve_id)}">${npE(v.cve_id)}</a>
          ${v.note ? `<div class="np-muted">${npE(v.note)}</div>` : ''}</td>
        <td><span class="badge badge-${npE((v.severity || 'unknown').toLowerCase())}">${v.cvss_score ?? '—'} ${npE(v.severity)}</span></td>
        <td>${v.is_kev ? '<span class="badge badge-critical">CISA KEV</span> ' : ''}${v.has_exploit ? '<span class="badge badge-high">Exploit public</span>' : ''}</td>
        <td>${v.port}/${npE(v.protocol)} ${npE([v.product, v.version].filter(Boolean).join(' '))}</td><td class="np-mono">${npTime(v.detected_at)}</td>
        <td><select class="filter-select" data-triage="${npE(v.cve_id)}" aria-label="Status of ${npE(v.cve_id)}">${['Open', 'Mitigated', 'False Positive'].map(s => `<option${s === v.status ? ' selected' : ''}>${s}</option>`).join('')}</select>
          ${v.auto_closed ? '<div class="np-muted">closed by rescan</div>' : v.updated_by ? `<div class="np-muted">by ${npE(v.updated_by)}</div>` : ''}</td></tr>`).join('')}</tbody></table>
        <p class="np-help">CVEs are matched on the version a service advertises. Linux distributions often fix bugs without changing that version, so confirm a finding before acting on it.</p>`
      : `<div class="np-empty">${d.last_scanned ? 'No matching CVEs. See “What This Scan Could Not See” below for what may be missing.' : 'Run a service scan to check for known vulnerabilities.'}</div>`}</div>
    <div class="card" id="np-kg-card" hidden><div class="card-title">Who attacks this</div><div id="np-kg"></div></div>
    <div class="card"><div class="card-title">What This Scan Could Not See</div><ul class="np-gaps">
      ${p.gaps.map(g => `<li>${npE(g.text)} <span class="np-muted">${npE(g.fix)}</span></li>`).join('')}</ul></div>
    <div class="card"><div class="card-title">Change Timeline</div><ul class="np-timeline">
      ${p.events.map(e => `<li><span class="np-mono np-muted">${npTime(e.timestamp)}</span><span><span class="tag">${npE(e.event_type)}</span></span><span>${npE(e.description)}</span></li>`).join('')}</ul></div>
    ${npOp() ? `<div style="text-align:right"><button class="btn btn-sm btn-danger" data-np="delete" data-id="${d.id}">Remove from inventory</button></div>` : ''}`;
  uiRing(d.id, d.risk_score); uiRoll(el);
  const tl = el.querySelector('.np-timeline');
  if (tl) tl.scrollTop = scroll;
  el.querySelectorAll('[data-finding]').forEach(s => s.addEventListener('change', async () => {
    s.blur();
    await npDo('/api/network/findings/' + s.dataset.finding, 'PATCH', { status: s.value }, 'Status saved');
    NP.sig = null;
    npLoadDevice(id); npLoadDevices();
  }));
  el.querySelectorAll('[data-triage]').forEach(s => s.addEventListener('change', async () => {
    s.blur();
    await npDo(`/api/network/devices/${id}/vulns/${encodeURIComponent(s.dataset.triage)}`, 'PATCH', { status: s.value }, `${s.dataset.triage}: ${s.value}`);
    NP.sig = null;
    npLoadDevice(id); npLoadDevices();
  }));
  kgAttach(document.getElementById('np-kg'), 'device:' + id, ['Groups that exploit CVEs found here', 'Linked by your team']).then(() => { const k = document.getElementById('np-kg'); if (k) k.closest('.card').hidden = !k.innerHTML; });
}

// Opens the CVE window with everything the library knows about it
function npOpenCve(id) { openCve(id, NP.profile?.vulnerabilities.find(x => x.cve_id === id)); }

// For devices that do not reveal their exact OS release
async function npSetOs(id) {
  const d = await npApi('/api/network/os-options');
  if (d.error || !d.data.length) { showToast('⚠ ' + npE(d.error || 'End-of-life data has not been downloaded yet'), 'error'); return; }
  const cur = NP.profile?.device.os_manual || '';
  openModal('Set Operating System', `<p style="font-size:13px;color:var(--text-secondary);margin-bottom:12px">On Windows, run <strong>winver</strong> on the device to see its version. For Windows, (W) means Home or Pro and (E) means Enterprise or Education.</p>
    <select class="form-control" id="np-os" aria-label="Operating system"><option value="">Detect automatically</option>${d.data.map(p => `<optgroup label="${npE(p.product)}">${p.releases.map(r =>
      `<option value="${npE(r.value)}"${r.value === cur ? ' selected' : ''}>${npE(r.label.startsWith(p.product) ? r.label : p.product + ' ' + r.label)}${r.eol ? ' — end of life' : ''}</option>`).join('')}</optgroup>`).join('')}</select>
    <div style="margin-top:14px"><button class="btn btn-primary" data-np="saveos" data-id="${id}">Save</button></div>`);
}
async function npSaveOs(id) {
  const v = document.getElementById('np-os').value;
  if (await npDo('/api/network/devices/' + id, 'PATCH', { os_manual: v }, 'Operating system saved')) { closeModal(); NP.sig = null; npLoadDevice(id); npLoadDevices(); }
}

async function npExport(id, fmt) {
  try {
    const r = await fetch(`${API_BASE}/api/network/devices/${id}/export?format=${fmt}`, { headers: _authHeaders() });
    if (!r.ok) throw new Error((await r.json()).error || r.status);
    const name = (r.headers.get('Content-Disposition') || '').match(/filename="([^"]+)"/)?.[1] || `toob-device-${id}.${fmt === 'stix' ? 'stix.json' : fmt}`;
    downloadBlob(await r.text(), r.headers.get('Content-Type'), name);
  } catch (e) { showToast('⚠ Export failed: ' + npE(e.message), 'error'); }
}
async function npEscalate(id) {
  const d = await npDo(`/api/network/devices/${id}/escalate`, 'POST', {}, 'Case opened');
  if (!d) return;
  await wsPull();
  navTo('cases');
  viewCase(d.case_id);
}
async function npDelete(id) {
  if (!confirm('Remove this device and its history from the inventory?\n\nIt will come back as a new device if it is seen again.')) return;
  if (await npDo('/api/network/devices/' + id, 'DELETE')) { NP.device = null; navTo('network'); }
}

// ── Configuration ─────────────────────────────────────────────
async function npLoadConfig() {
  const el = document.getElementById('np-config');
  if (!npOp() || NP.configDirty) return;
  const d = await npApi('/api/network/config');
  if (d.error) { el.innerHTML = `<div class="np-note warn">${npE(d.error)}</div>`; return; }
  const c = d.config;
  const opt = (v, cur, t) => `<option value="${npE(v)}"${String(v) === String(cur) ? ' selected' : ''}>${npE(t)}</option>`;
  const area = (k, label, help, ph) => `<div><label class="form-label" for="npc-${k}">${label}</label><textarea class="form-control" id="npc-${k}" placeholder="${ph}">${npE(c[k].join('\n'))}</textarea><div class="np-help">${help}</div></div>`;
  const num = (k, label, help, lo, hi) => `<div><label class="form-label" for="npc-${k}">${label}</label><input class="form-control" type="number" min="${lo}" max="${hi}" id="npc-${k}" value="${c[k]}"><div class="np-help">${help}</div></div>`;
  const chk = (k, label) => `<label class="np-check"><input type="checkbox" id="npc-${k}"${c[k] ? ' checked' : ''}><span>${label}</span></label>`;
  const nets = [...new Set(d.interfaces.map(i => i.ip).filter(ip => /^(10|192\.168|172\.(1[6-9]|2\d|3[01]))\./.test(ip)).map(ip => ip.replace(/\.\d+$/, '.0/24')))];
  const known = d.interfaces.some(i => i.name === c.passive_interface);
  el.innerHTML = `
    <div class="card" style="margin-bottom:16px"><div class="card-title">Server Health</div>
      ${d.health.map(h => `<div style="display:flex;gap:10px;padding:6px 0;font-size:13px"><span style="color:${h.ok ? 'var(--accent4)' : 'var(--accent5)'};width:70px;flex-shrink:0" class="np-mono">${h.ok ? 'OK' : 'Check'}</span><span><strong>${npE(h.name)}</strong> <span class="np-muted">${npE(h.detail)}</span></span></div>`).join('')}
      <div style="padding-top:8px;font-size:13px">${npListenerText(d.listener)}</div></div>
    <div class="np-note warn" style="margin-bottom:16px">Only scan networks you own or have written permission to test.</div>
    <div class="card" style="margin-bottom:16px"><div class="card-title">Scope</div><div class="np-form">
      ${area('target_cidrs', 'Target ranges', 'One range per line, /16 or smaller.' + (nets.length ? ` This server appears to be on ${npE(nets.join(', '))}.` : ''), '192.168.1.0/24')}
      ${area('exclusions', 'Never scan', 'Printers, medical or industrial devices. IPs or ranges, one per line.', '192.168.1.50')}
      ${area('public_whitelist', 'Allowed public ranges', 'Public addresses are blocked unless they are listed here.', 'Usually empty')}
    </div></div>
    <div class="card" style="margin-bottom:16px"><div class="card-title">Active Scanning</div><div class="np-form">
      <div><label class="form-label" for="npc-port_profile">Ports</label><select class="form-control" id="npc-port_profile">${opt('top100', c.port_profile, 'Top 100 (fast)')}${opt('top1000', c.port_profile, 'Top 1000')}${opt('full', c.port_profile, 'All 65,535 (slow)')}</select></div>
      <div><label class="form-label" for="npc-timing">Speed</label><select class="form-control" id="npc-timing">${opt(1, c.timing, 'T1: very slow')}${opt(2, c.timing, 'T2: polite')}${opt(3, c.timing, 'T3: normal (recommended)')}${opt(4, c.timing, 'T4: fast')}</select></div>
      ${num('max_rate', 'Maximum packets per second', '0 removes the limit.', 0, 10000)}
      ${num('sweep_minutes', 'Check for hosts every (minutes)', '5 to 1440', 5, 1440)}
      ${num('service_hours', 'Full scan every (hours)', '1 to 720', 1, 720)}
      ${num('deep_days', 'Deep scan every (days)', 'Checks all 65,535 ports. 0 turns it off.', 0, 365)}
      <div style="display:flex;flex-direction:column;gap:10px">
        ${chk('schedule_enabled', 'Run scans on this schedule')}
        ${chk('os_detection', 'Detect operating systems (needs administrator/root)')}
        ${chk('weakness_checks', 'Check for weak configuration: old TLS, SMBv1, databases without a password. Reads settings only; may appear in security logs')}
        ${chk('udp_scan', 'Check common UDP services such as SNMP (needs administrator/root)')}
        ${chk('nvd_lookup', 'While the CVE library is still filling, look CVEs up at NVD. Sends product names and versions, never addresses or hostnames')}
      </div></div></div>
    <div class="card" style="margin-bottom:16px"><div class="card-title">Passive Listener</div><div class="np-form">
      <div><label class="form-label" for="npc-passive_interface">Network interface</label><select class="form-control" id="npc-passive_interface">${opt('', c.passive_interface, 'Choose…')}
        ${c.passive_interface && !known ? opt(c.passive_interface, c.passive_interface, c.passive_interface + ' (not found)') : ''}
        ${d.interfaces.map(i => opt(i.name, c.passive_interface, `${i.description}${i.ip ? ' (' + i.ip + ')' : ''}`)).join('')}</select>
        <div class="np-help">A normal connection only hears broadcasts and this server's own traffic. Use a switch mirror (SPAN) port to see the whole network.</div></div>
      <div style="display:flex;flex-direction:column;gap:10px">${chk('passive_enabled', 'Listen for devices on this interface')}${chk('auto_scan_new', 'Scan new devices automatically when they appear inside a target range')}</div>
    </div></div>
    <button class="btn btn-primary" id="npc-save">Save configuration</button>`;
  el.oninput = () => { NP.configDirty = true; };
  document.getElementById('npc-save').addEventListener('click', npSaveConfig);
}

async function npSaveConfig() {
  const v = k => document.getElementById('npc-' + k), out = {};
  ['target_cidrs', 'exclusions', 'public_whitelist'].forEach(k => { out[k] = v(k).value.split(/[\s,]+/).filter(Boolean); });
  ['timing', 'max_rate', 'sweep_minutes', 'service_hours', 'deep_days'].forEach(k => { out[k] = v(k).value; });
  ['schedule_enabled', 'os_detection', 'nvd_lookup', 'passive_enabled', 'auto_scan_new', 'udp_scan', 'weakness_checks'].forEach(k => { out[k] = v(k).checked; });
  out.port_profile = v('port_profile').value; out.passive_interface = v('passive_interface').value;
  const b = v('save');
  b.disabled = true; b.textContent = 'Saving…';
  const d = await npDo('/api/network/config', 'POST', out, 'Configuration saved');
  b.disabled = false; b.textContent = 'Save configuration';
  if (d) { NP.configDirty = false; npLoadConfig(); npRefresh(); }
}

// ── Dashboard widget ──────────────────────────────────────────
function renderW_NetworkAssets(el) {
  if (!NP.summary) { el.innerHTML = '<div class="np-muted">Waiting for network data…</div>'; return; }
  const s = NP.summary, top = NP.devices.filter(d => d.risk_score > 0).slice(0, 5);
  const cell = (v, l, c) => `<div style="background:var(--bg-secondary);padding:6px 10px;border-radius:4px;flex:1"><div style="color:${c};font-size:20px;font-weight:700">${v}</div><div class="np-muted">${l}</div></div>`;
  el.innerHTML = `<div style="height:100%;display:flex;flex-direction:column;gap:8px">
    <div style="display:flex;flex-wrap:wrap;gap:6px">${cell(s.online, 'Active hosts', 'var(--accent)')}${cell(s.new, 'New devices', s.new ? 'var(--accent5)' : 'var(--accent4)')}${cell(s.at_risk, 'At risk', s.at_risk ? 'var(--accent2)' : 'var(--accent4)')}</div>
    <div class="scroll-area" style="flex:1;min-height:0">${top.map(d => `<div class="feed-item np-row" data-id="${d.id}" tabindex="0" style="display:flex;gap:10px;align-items:center;margin-bottom:5px">
      ${npRisk(d.risk_score)}<span style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${npE(npName(d))}</span><span class="np-muted">${d.open_cves} CVE${d.open_cves === 1 ? '' : 's'}</span></div>`).join('')
      || `<div class="np-muted" style="padding:8px 0">${s.total ? 'No vulnerable devices found.' : 'No devices yet. Run a scan from Network Assets.'}</div>`}</div>
    <div style="text-align:right"><a href="#" onclick="navTo('network');return false" style="color:var(--accent);font-size:12.5px">View Network Assets ↗</a></div></div>`;
}

// ── Start ─────────────────────────────────────────────────────
npBuildPages();
function npStart() {
  npApplyRole();
  uiStart();
  npRefresh();
  pfNotices(); pfSources(); kgBadge();
  if (!NP.timer) {
    let n = 0;
    NP.timer = setInterval(() => {
      if (document.hidden || !_auth.authenticated) return;
      n++;
      if (n % 12 === 0) pfNotices();
      const watching = npActive('network') || npActive('device');
      if (watching ? (NP.scans?.active || n % 4 === 0) : n % 12 === 0) npRefresh();
    }, 5000);
  }
}
