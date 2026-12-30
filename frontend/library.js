// ══════════════════════════════════════════════════════════════
// LIBRARY: every table, total and export reads the full data set on
// the server. The browser only ever holds the page being looked at.
// ══════════════════════════════════════════════════════════════

const LIB = { sum: null, feeds: {}, lib: null, at: 0, seq: {}, timer: {}, extra: {} };
const libE = s => escAttr(s ?? '').replace(/'/g, '&#39;');
const libShort = n => n >= 1000 ? new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 }).format(n) : String(n || '');
const libVal = id => document.getElementById(id)?.value.trim() || '';
const libOn = page => document.getElementById('page-' + page)?.classList.contains('active');
const libJson = o => libE(JSON.stringify(o));

// ── Totals ────────────────────────────────────────────────────
async function loadSummary() {
  if (LIB.busy) return LIB.busy;
  if (Date.now() - LIB.at < 5000) return;
  LIB.busy = apiFetch('/api/library/summary');
  const d = await LIB.busy;
  LIB.busy = null;
  if (!d) return;
  LIB.sum = d; LIB.lib = d.library; LIB.at = Date.now();
  const set = (id, v) => { const e = document.getElementById(id); if (e) e.textContent = v; };
  set('kev-total', d.cves.exploited.toLocaleString());
  set('nvd-total', d.cves.critical_30d.toLocaleString());
  set('ransom-total', d.cves.ransomware.toLocaleString());
  set('kev-updated', d.cves.kev_latest || '–');
  set('ioc-count-badge', libShort(d.iocs.total));
  set('vuln-count-badge', libShort(d.cves.total));
  libBanner();
}

// While the CVE library fills for the first time, or catches up after a break
function libBanner() {
  const p = LIB.lib?.progress;
  document.querySelectorAll('.lib-banner').forEach(el => {
    el.hidden = !p;
    if (p) el.innerHTML = `<div><b>${libE(p.text)}</b> ${p.done.toLocaleString()} of ${p.total.toLocaleString()}. You can already use what is there.</div>
      <div class="progress-bar"><div class="progress-fill" style="width:${p.total ? Math.round(p.done / p.total * 100) : 0}%"></div></div>`;
  });
  clearTimeout(LIB.poll);
  if (p) LIB.poll = setTimeout(async () => {
    const d = await apiFetch('/api/status');
    if (d?.library) LIB.lib = d.library;
    if (!d?.library?.progress) { LIB.at = 0; await loadVulns(); }
    libBanner();
  }, 3000);
}

function libFeedsCard() {
  const el = document.getElementById('lib-card'), s = LIB.sum;
  if (!el || !s) return;
  const n = (v, t) => `<div><b>${v.toLocaleString()}</b><span>${t}</span></div>`;
  const through = s.cves.through && new Date(s.cves.through);
  el.innerHTML = `<div class="lib-totals">${n(s.cves.total, 'CVEs')}${n(s.cves.exploited, 'exploited CVEs')}${n(s.iocs.total, 'IOCs')}${n(s.malware.total, 'malware samples')}${n(s.phishing.total, 'phishing links')}${n(s.ips.total, 'reported IP addresses')}</div>
    <p>${s.library.ready ? `CVEs are current as of ${through.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })}.` : 'The CVE library is still being filled.'}
    Stored on the TOOB server, ${(s.library.bytes / 1048576).toFixed(0)} MB. TOOB asks each source only for what is new or changed.${s.library.nvd_error ? ' <b>The last CVE update failed. TOOB tries again within two hours.</b>' : ''}</p>`;
}

// ── Loading: recent slices for the dashboard, graph and timeline ─
async function libLoad(path, key) {
  const [d] = await Promise.all([apiFetch(path), loadSummary()]);
  if (d?.data) liveData[key] = d.data;
  refreshDashCharts();
  return d;
}
async function loadIOCs() {
  await libLoad('/api/iocs?limit=500', 'iocs');
  if (libOn('iocs')) renderIOCsLive();
  if (libOn('actors')) renderActors();
  scanWatchlist();
}
async function loadMalware() {
  const d = await libLoad('/api/malware?limit=300', 'malware');
  if (document.getElementById('dash-malware-list')) renderDashMalwareList();
  if (libOn('malware')) renderMalware();
  ageLabel('mb-age', d?.updated);
}
async function loadVulns() {
  await libLoad('/api/vulns?limit=300', 'vulns');
  if (libOn('vulns')) renderVulnsLive();
}
async function loadPhishing() {
  await libLoad('/api/phishing?limit=100', 'phishing');
  if (libOn('phishing')) renderPhishing();
}

// ── One page of a table ───────────────────────────────────────
// Typing waits a moment before asking; a late answer to an old question is dropped.
function libTable(key, path, tbody, params, row, opts = {}) {
  if (!document.getElementById(tbody)) return;
  clearTimeout(LIB.timer[key]);
  const typing = window.event?.type === 'input' && window.event.target?.matches?.('input[type=text],input:not([type])');
  LIB.timer[key] = setTimeout(async () => {
    const seq = LIB.seq[key] = (LIB.seq[key] || 0) + 1, st = pgState[key], el = document.getElementById(tbody);
    const cols = el.closest('table').querySelectorAll('thead th').length;
    const say = t => { el.innerHTML = `<tr><td colspan="${cols}" class="lib-empty">${t}</td></tr>`; renderPagination(key, 0, 0); };
    const mine = opts.own || [], start = st.page * st.size, own = mine.slice(start, start + st.size);
    const q = new URLSearchParams({ offset: Math.max(0, start - mine.length), size: Math.max(1, st.size - own.length) });
    Object.entries(params).forEach(([k, v]) => { if (v !== '' && v != null && v !== false) q.set(k, v === true ? 1 : v); });
    el.closest('table').classList.add('lib-busy');
    const d = opts.skip ? { total: 0, data: [] } : await apiFetch(`/api/library/${path}?${q}`);
    if (seq !== LIB.seq[key]) return;
    el.closest('table').classList.remove('lib-busy');
    if (!d) return say('The server did not answer. Try again in a moment.');
    const total = d.total + mine.length;
    if (st.page && start >= total) { st.page = 0; return libTable(key, path, tbody, params, row, opts); }
    if (!total) return say(opts.empty || 'Nothing matches these filters');
    LIB[key + 'Total'] = d.total;
    el.innerHTML = [...own, ...d.data.slice(0, st.size - own.length)].map(row).join('');
    renderPagination(key, total, st.page);
  }, typing ? 250 : 0);
}

// Filters set by clicking a chart, shown as a chip that can be removed
function libChip(key, label) {
  const el = document.getElementById(key + '-chip');
  if (!el) return;
  el.hidden = !LIB.extra[key];
  if (LIB.extra[key]) el.innerHTML = `${libE(label ?? LIB.extra[key].label)} <button aria-label="Remove this filter">✕</button>`;
  el.onclick = () => { delete LIB.extra[key]; pgState[key].page = 0; ({ iocs: renderIOCsLive, vulns: renderVulnsLive })[key](); };
}
function libJump(key, extra, fields = {}) {
  const blank = { iocs: ['ioc-type-filter', 'ioc-sev-filter', 'ioc-src-filter', 'ioc-tlp-filter', 'ioc-search'], vulns: ['vuln-sev-filter', 'vuln-src-filter', 'vuln-days-filter', 'vuln-search'], malware: ['mb-search'] }[key];
  blank.forEach(id => { const e = document.getElementById(id); if (e) e.value = fields[id] ?? ''; });
  if (extra) LIB.extra[key] = extra; else delete LIB.extra[key];
  pgState[key].page = 0;
  navTo(key);
}
// "12 new today" / "40 updated today", for one or more feeds
function libToday(...feeds) {
  const t = feeds.map(f => LIB.sum?.today[f]).filter(Boolean), sum = k => t.reduce((n, x) => n + x[k], 0);
  return sum('added') ? `${sum('added').toLocaleString()} new today` : sum('updated') ? `${sum('updated').toLocaleString()} updated today` : '';
}
const iocAllFeeds = () => Object.keys(SOURCE_TLP).filter(s => !['CISA KEV', 'NVD/NIST', 'MITRE ATT&CK', 'Custom'].includes(s)).join('|');
const libDay = n => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);

// ── IOCs ──────────────────────────────────────────────────────
function iocParams() {
  const src = libVal('ioc-src-filter'), tlp = libVal('ioc-tlp-filter').toUpperCase();
  const scope = src === 'all' ? iocAllFeeds().split('|')
    : src === 'Custom' ? [] : src ? [src] : ['ThreatFox', 'Feodo Tracker', 'URLhaus', 'Imported', ...(PF.feeds || []).map(f => f.name)];
  const { label, ...extra } = LIB.extra.iocs || {};
  return { type: libVal('ioc-type-filter'), severity: libVal('ioc-sev-filter'), q: libVal('ioc-search'),
    sources: scope.filter(s => !tlp || SOURCE_TLP[s] === tlp).join('|'), ...extra };
}
function iocCustom() {
  const src = libVal('ioc-src-filter'), tlp = libVal('ioc-tlp-filter').toUpperCase(), type = libVal('ioc-type-filter'), sev = libVal('ioc-sev-filter'), q = libVal('ioc-search').toLowerCase();
  if ((src && !['all', 'Custom'].includes(src)) || LIB.extra.iocs) return [];
  return (DB.customIOCs || []).filter(i => (!type || i.type === type) && (!sev || i.severity === sev) && (!tlp || iocTLP(i).toUpperCase() === tlp) &&
    (!q || [i.value, i.actor, i.threat_type].some(t => (t || '').toLowerCase().includes(q))));
}
function renderIOCsLive() {
  libChip('iocs');
  const p = iocParams();
  libTable('iocs', 'iocs', 'iocs-live-tbody', p, ioc => {
    const on = isWatched(ioc.value), c = ioc.score ?? ioc.confidence ?? 0;
    return `<tr onclick="viewLiveIOC(this)" data-ioc="${libJson(ioc)}" style="cursor:pointer">
      <td><span class="badge badge-info">${libE(ioc.type || '?')}</span></td>
      <td class="lib-value"><span class="ioc-value" title="${libE(ioc.value)}">${libE((ioc.value || '').slice(0, 52))}${(ioc.value || '').length > 52 ? '…' : ''}</span></td>
      <td><span class="badge badge-${libE((ioc.severity || '').toLowerCase())}">${libE(ioc.severity || '?')}</span></td>
      <td class="lib-soft">${libE(ioc.actor || ioc.threat_type || '—')}</td>
      <td class="lib-date">${libE(ioc.firstSeen || '—')}${ioc.active === false ? '<div title="The source no longer lists it">Dropped</div>' : ''}</td>
      <td><div class="lib-conf"><div class="progress-bar"><div class="progress-fill ${c > 85 ? 'red' : c > 65 ? 'yellow' : 'green'}" style="width:${+c}%"></div></div><span>${+c}%</span></div></td>
      <td>${tlpBadge(iocTLP(ioc))}</td>
      <td>${(s => `<span class="tag" title="${libE(s.join(', '))}">${libE(s[0])}${s.length > 1 ? ` +${s.length - 1}` : ''}</span>`)(ioc.sources?.length ? ioc.sources : [ioc.source || '?'])}</td>
      <td>${(ioc.tags || []).slice(0, 3).map(t => `<span class="tag">${libE(t)}</span>`).join('')}</td>
      <td onclick="event.stopPropagation()"><button class="watch-btn${on ? ' watching' : ''}" onclick="libWatch(this)">${on ? 'Watching' : 'Watch'}</button></td>
      <td onclick="event.stopPropagation()"><button class="watch-btn" onclick="openLinkIOCToCaseModal(JSON.parse(this.closest('tr').dataset.ioc))" title="Link to a case">Add</button></td>
    </tr>`;
  }, { own: iocCustom(), skip: !p.sources, empty: 'No IOCs match these filters' });
}
function libWatch(btn) {
  const i = JSON.parse(btn.closest('tr').dataset.ioc);
  toggleWatchFromTable(i.value || '', i.type || '', btn);
}

// ── Malware ───────────────────────────────────────────────────
function renderMalware() {
  libTable('malware', 'malware', 'malware-tbody', { q: libVal('mb-search') }, s => `
    <tr style="cursor:pointer" onclick="viewMalwareSample(this)" data-sample="${libJson({ sha256: s.sha256, md5: s.md5, sig: s.signature, type: s.file_type, name: s.file_name, size: s.file_size, seen: s.first_seen, reporter: s.reporter, tags: s.tags, comment: s.comment })}">
      <td style="font-weight:600;color:${s.signature && s.signature !== 'Unknown' ? 'var(--accent2)' : 'var(--text-muted)'}">${libE(s.signature || 'Unknown')}</td>
      <td><span class="tag">${libE(s.file_type || '?')}</span></td>
      <td class="lib-clip" title="${libE(s.file_name)}">${libE(s.file_name || '—')}</td>
      <td><span class="ioc-value">${libE((s.sha256 || '').slice(0, 20))}…</span></td>
      <td class="lib-soft">${s.file_size ? (s.file_size / 1024).toFixed(1) + ' KB' : '—'}</td>
      <td class="lib-date">${libE(s.first_seen || '—')}</td>
      <td>${(s.tags || []).slice(0, 3).map(t => `<span class="tag">${libE(t)}</span>`).join('')}</td>
      <td class="lib-soft">${libE(s.reporter || '—')}</td>
    </tr>`, { empty: LIB.sum?.malware.total ? 'No samples match this search' : 'No samples yet. MalwareBazaar needs a free API key, which you can add in Settings.' });
}
function viewMalwareSample(row) {
  const s = JSON.parse(row.getAttribute('data-sample')), f = (l, v) => `<div><div class="form-label">${l}</div><div style="word-break:break-all">${libE(v || '—')}</div></div>`;
  const code = v => `<div class="ioc-value" style="background:var(--bg-secondary);padding:8px;border-radius:4px;margin-bottom:10px">${libE(v || '—')}</div>`;
  openModal('Malware sample: ' + (s.sig || 'Unknown'), `
    <div class="grid-2" style="gap:12px;margin-bottom:12px">${f('Family', s.sig)}${f('File type', s.type)}${f('File name', s.name)}${f('File size', s.size && (s.size / 1024).toFixed(2) + ' KB')}${f('First seen', s.seen)}${f('Reporter', s.reporter)}</div>
    <div class="form-label">SHA256</div>${code(s.sha256)}<div class="form-label">MD5</div>${code(s.md5)}
    ${s.comment ? `<div class="form-label">Comment</div><div style="font-size:13px;margin-bottom:10px">${libE(s.comment)}</div>` : ''}
    ${(s.tags || []).length ? `<div class="form-label">Tags</div><div>${s.tags.map(t => `<span class="tag">${libE(t)}</span>`).join('')}</div>` : ''}`);
}

// ── Phishing ──────────────────────────────────────────────────
function phishParams() { return { q: libVal('phish-search'), active: libVal('phish-active-filter') }; }
function renderPhishing() {
  libTable('phishing', 'phishing', 'phish-tbody', phishParams(), p => `
    <tr><td class="ioc-value lib-clip" style="max-width:520px" title="${libE(p.url)}">${libE(p.url || '—')}</td>
      <td class="lib-soft">${libE(p.host || '—')}</td>
      <td>${p.active ? '<span style="color:var(--accent2)">Listed now</span>' : '<span class="lib-soft">No longer listed</span>'}</td>
      <td class="lib-date">${libE((p.added || '').slice(0, 10))}</td></tr>`,
    { empty: LIB.sum?.phishing.total ? 'No links match these filters' : 'No phishing links yet. OpenPhish is checked every 12 hours.' });
}

// ── CVEs ──────────────────────────────────────────────────────
let vulnSort = { key: 'published', dir: 'desc' };
const VULN_SORT_KEYS = ['cve_id', 'title', 'cvss', 'severity', 'exploited', 'ransomware', 'product', 'published', 'last_modified'];
function sortVulns(key) {
  vulnSort = vulnSort.key === key ? { key, dir: vulnSort.dir === 'asc' ? 'desc' : 'asc' }
    : { key, dir: ['title', 'product'].includes(key) ? 'asc' : 'desc' };
  pgState.vulns.page = 0;
  renderVulnsLive();
}
function vulnParams() {
  const { label, ...extra } = LIB.extra.vulns || {};
  return { q: libVal('vuln-search'), severity: libVal('vuln-sev-filter'), days: libVal('vuln-days-filter'),
    exploited: libVal('vuln-src-filter') === 'CISA KEV', ...extra };
}
function renderVulnsLive() {
  libChip('vulns');
  VULN_SORT_KEYS.forEach(k => {
    const a = document.getElementById('sort-arrow-' + k), on = vulnSort.key === k;
    if (!a) return;
    a.textContent = on ? (vulnSort.dir === 'asc' ? '▲' : '▼') : '↕';
    a.closest('th').classList.toggle('sort-active', on);
  });
  libTable('vulns', 'cves', 'vulns-live-tbody', { ...vulnParams(), sort: vulnSort.key, dir: vulnSort.dir }, v => {
    const sev = v.severity.toLowerCase();
    return `<tr style="cursor:pointer" onclick="openCve('${libE(v.cve_id)}')">
      <td class="text-mono" style="white-space:nowrap"><a href="https://nvd.nist.gov/vuln/detail/${libE(v.cve_id)}" target="_blank" rel="noopener" onclick="event.stopPropagation()" style="color:var(--accent)" title="Open at NVD">${libE(v.cve_id)} ↗</a></td>
      <td class="lib-title"><div title="${libE(v.title)}">${libE(v.title || '—')}</div></td>
      <td>${v.cvss != null ? `<span style="font-weight:650;color:${v.cvss >= 9 ? 'var(--accent2)' : v.cvss >= 7 ? 'var(--accent5)' : 'var(--accent3)'}">${v.cvss}</span>` : '<span class="lib-soft" title="Not scored yet">—</span>'}</td>
      <td><span class="badge badge-${sev === 'unknown' ? 'info' : sev}">${sev === 'unknown' ? 'Not scored' : v.severity}</span></td>
      <td style="text-align:center">${v.exploited ? '<span style="color:var(--accent2)">Yes</span>' : '<span class="lib-soft">—</span>'}</td>
      <td style="color:${v.ransomware === 'Known' ? 'var(--accent2)' : 'var(--text-muted)'}">${v.ransomware || '—'}</td>
      <td class="lib-clip" title="${libE(v.vendor + ' ' + v.product)}">${libE(v.product || v.vendor || '—')}</td>
      <td class="lib-date">${libE(v.published)}</td><td class="lib-date">${libE(v.last_modified)}</td></tr>`;
  }, { empty: LIB.lib?.progress ? 'Nothing here yet. The library is still filling.' : 'No CVEs match these filters' });
}

// Full details of one CVE. `found` adds what a device scan knows about it.
async function openCve(id, found) {
  const v = await apiFetch('/api/library/cves/' + encodeURIComponent(id)) ||
    { cve_id: id, title: id, description: found?.description, cvss: found?.cvss_score, severity: found?.severity || 'Unknown', exploited: !!found?.is_kev, source: 'NVD' };
  const f = (l, t, wide) => t ? `<div${wide ? ' style="grid-column:1/-1"' : ''}><div class="form-label">${l}</div><div>${t}</div></div>` : '';
  const sev = (v.severity || '').toLowerCase(), url = r => /^https?:/i.test(r);
  openModal(libE(v.cve_id), `
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
      <span class="badge badge-${sev === 'unknown' ? 'info' : libE(sev)}">${sev === 'unknown' ? 'Not scored yet' : libE(v.severity)}</span>
      ${v.exploited ? '<span class="badge badge-critical">Actively exploited</span>' : ''}${v.has_exploit ? '<span class="badge badge-high">Exploit published</span>' : ''}
      <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cve_id)}" target="_blank" rel="noopener" class="btn btn-sm" style="margin-left:auto;text-decoration:none">NVD ↗</a>
      ${v.exploited ? '<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener" class="btn btn-sm btn-danger" style="text-decoration:none">CISA ↗</a>' : ''}
    </div>
    ${v.title !== v.cve_id ? `<div style="font-size:15px;font-weight:700;margin-bottom:10px">${libE(v.title)}</div>` : ''}
    <div style="font-size:14px;color:var(--text-secondary);line-height:1.6;margin-bottom:14px;white-space:pre-line;overflow-wrap:anywhere">${libE(v.description || 'No description yet.')}</div>
    <div class="grid-2" style="gap:12px;margin-bottom:12px">
      ${f('CVSS', `<span style="font-size:26px;font-weight:800" class="${v.cvss >= 9 ? 'text-danger' : v.cvss >= 7 ? 'text-warn' : 'text-accent'}">${v.cvss ?? 'Not scored'}</span>`)}
      ${f('Published', libE(v.published || '') + (v.last_modified && v.last_modified !== v.published ? `<div class="lib-soft">Changed ${libE(v.last_modified)}</div>` : ''))}
      ${f('Used by ransomware', v.exploited && (v.ransomware === 'Known' ? '<span class="text-danger">Yes</span>' : 'Not known'))}
      ${f('CISA deadline', libE(v.due_date || ''))}
      ${f('What to do', libE(v.action || ''), 1)}
      ${f('Affected products', (v.products || []).slice(0, 15).map(p => `<span class="tag">${libE(p)}</span>`).join('') + ((v.products || []).length > 15 ? ` and ${v.products.length - 15} more` : ''), 1)}
      ${f('Weakness', (v.weaknesses || []).map(w => `<span class="tag">${libE(w)}</span>`).join(''), 1)}
      ${f('Vector', v.vector && `<span class="text-mono" style="font-size:12.5px;overflow-wrap:anywhere">${libE(v.vector)}</span>`, 1)}
    </div>
    ${(v.references || []).some(url) ? `<div class="form-label">References</div>${v.references.filter(url).map(r => `<div><a href="${libE(r)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent);font-size:13.5px;word-break:break-all">${libE(r)}</a></div>`).join('')}` : ''}`);
  document.getElementById('modal-body').insertAdjacentHTML('beforeend', '<div id="cve-kg" style="margin-top:16px"></div>');
  kgAttach(document.getElementById('cve-kg'), 'cve:' + v.cve_id);
}

// ── Threat actors: stored IOCs that belong to their malware ───
function _actorLiveMatch(a) {
  const fam = (a.malwareFamilies || []).map(f => f.toLowerCase()), names = [a.name, ...(a.aliases || [])].map(s => s.toLowerCase());
  const hit = Object.entries(LIB.sum?.iocs.families || {}).filter(([k]) => {
    const n = k.toLowerCase();
    return fam.includes(n) || fam.some(f => f.length > 4 && n.includes(f)) || names.some(t => t.length > 4 && n.includes(t));
  });
  return { count: hit.reduce((s, [, n]) => s + n, 0), families: hit.map(([k]) => k) };
}
async function libActorIOCs(families) {
  const el = document.getElementById('actor-iocs');
  if (!el || !families.length) return;
  const d = await apiFetch('/api/library/iocs?' + new URLSearchParams({ actors: families.slice(0, 200).join('|'), size: 20 }));
  if (d) el.innerHTML = d.data.map(i => `<div style="display:flex;justify-content:space-between;font-size:12.5px;padding:4px 0;border-bottom:1px solid var(--border)">
      <span class="ioc-value">${libE(i.value)}</span><span class="lib-soft" style="margin-left:8px;white-space:nowrap">${libE(i.type)}, ${libE(i.actor)}</span></div>`).join('') +
    (d.total > d.data.length ? `<button class="btn btn-sm" style="margin-top:8px" id="actor-all">Show all ${d.total.toLocaleString()} in the IOC manager</button>` : '');
  document.getElementById('actor-all')?.addEventListener('click', () => { closeModal(); libJump('iocs', { actors: families.slice(0, 200).join('|'), label: families.slice(0, 3).join(', ') }); });
}

// ── Chart clicks land on the matching page, filtered ──────────
function handleChartClick(el) {
  const kind = el.dataset.clickKind, key = el.dataset.clickKey;
  if (!kind || key === undefined) return;
  const range = { 'Today': [0, -1], 'Yesterday': [1, 0], 'This Week': [6, 1], 'This Month': [29, 6], 'Older': [null, 29] }[key];
  const score = { '0-3': [0, 4], '4-6': [4, 7], '7-8': [7, 9], '9-10': [9, 11] }[key];
  ({
    ioc_type: () => libJump('iocs', null, { 'ioc-type-filter': key }),
    ioc_source: () => libJump('iocs', null, { 'ioc-src-filter': key }),
    cve_severity: () => libJump('vulns', null, { 'vuln-sev-filter': key }),
    malware_family: () => libJump('malware', null, { 'mb-search': key }),
    kev_vendor: () => libJump('vulns', { vendor: key, label: `Exploited, ${key}` }),
    ioc_timeline: () => libJump('iocs', { since: key, until: key + '~', label: `First seen ${key}` }),
    cvss_bucket: () => libJump('vulns', { min: score[0], below: score[1], label: `CVSS ${key}` }),
    attack_country: () => libJump('iocs', { country: key, sources: iocAllSources(), label: `From ${key}` }),
    ioc_age: () => libJump('iocs', { since: range[0] == null ? '' : libDay(range[0]), until: range[1] < 0 ? '' : libDay(range[1]), label: `First seen: ${key.toLowerCase()}` }),
  })[kind]?.();
}
const iocAllSources = () => ['ThreatFox', 'Feodo Tracker', 'URLhaus', 'DShield/SANS', 'AbuseIPDB'].join('|');

// ── Watchlist: checked against everything stored ──────────────
let _wlBusy = false;
async function scanWatchlist() {
  if (_wlBusy || !DB.watchlist.length) return;
  _wlBusy = true;
  try {
    const d = await apiFetch('/api/library/check', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ values: DB.watchlist.map(w => w.value) }) });
    if (!d) return;
    const fresh = [];
    d.data.forEach(hit => {
      const w = getWatchEntry(hit.watched);
      if (!w) return;
      // One alert per source and value; another only if it left the source and came back
      const k = `${hit.source} ${hit.value}`;
      w.seen ||= {};
      if (w.seen[k] >= hit.appeared) return;
      w.seen[k] = hit.appeared;
      const a = { id: 'al' + Date.now() + Math.random().toString(36).slice(2, 6), value: w.value, type: hit.type || w.type, severity: hit.severity || 'Unknown',
        source: hit.source, actor: hit.actor || '', label: w.label || '', ts: new Date().toISOString(), read: false };
      fresh.push(a);
      w.hits = (w.hits || 0) + 1;
      w.lastHit = a.ts;
    });
    if (fresh.length) wlAlert(fresh);
  } finally { _wlBusy = false; }
}

// ── Downloads: written by the server from the full data set ───
async function libDownload(set, fmt, params = {}) {
  const q = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => { if (v !== '' && v != null && v !== false) q.set(k, v === true ? 1 : v); });
  const r = await fetch(`${API_BASE}/api/library/export/${set}.${fmt}?${q}`, { headers: _authHeaders() });
  if (!r.ok) throw new Error(`the server answered ${r.status}`);
  return r.blob();
}
const libMB = b => (b.size / 1048576).toFixed(1) + ' MB';
const LIB_EXPORT = {
  iocs: { set: 'iocs', params: iocParams, all: () => ({ sources: '' }), total: s => s.iocs.total },
  malware: { set: 'malware', params: () => ({ q: libVal('mb-search') }), total: s => s.malware.total },
  vulns: { set: 'cves', params: vulnParams, total: s => s.cves.total },
  phishing: { set: 'phishing', params: phishParams, total: s => s.phishing.total },
  mitre: { set: 'mitre', params: () => ({}), total: s => s.techniques },
};
async function libRunExport(type, fmt, label) {
  const x = LIB_EXPORT[type], every = document.getElementById('export-every')?.checked ?? true;
  closeExportModal();
  showToast('Preparing the download…', 'info');
  try {
    const b = await libDownload(x.set, { plaintext: 'txt' }[fmt] || fmt, every ? (x.all?.() || {}) : x.params());
    downloadBlob(b, b.type, `toob-${type}-${new Date().toISOString().slice(0, 10)}.${{ plaintext: 'txt', stix: 'json' }[fmt] || fmt}`);
    showToast(`Exported ${label} (${libMB(b)})`, 'success');
  } catch (e) { showToast(`Export failed: ${libE(e.message)}`, 'error'); }
}
async function runGlobalExport() {
  const fmt = globalExportFormat, every = document.getElementById('global-all-cves')?.checked, kev = every ? {} : { exploited: 1 };
  showToast('Preparing the download…', 'info');
  try {
    let b;
    if (fmt === 'csv') b = await libDownload('iocs', 'csv');
    else if (fmt === 'stix') {
      const [i, v] = [await libDownload('iocs', 'stix'), await libDownload('cves', 'stix', kev)];
      // Both are bundles: drop the first one's "]}" and the second one's opening
      const head = (await v.slice(0, 200).text()).indexOf('"objects":[') + 11, none = s => s.size < 120;
      b = new Blob([i.slice(0, i.size - 2), none(i) || none(v) ? '' : ',', v.slice(head)], { type: 'application/json' });
    } else {
      const parts = ['{"exported_at":', JSON.stringify(new Date().toISOString()), ',"source":"The Open OSINT Board"'];
      for (const [name, set, p] of [['iocs', 'iocs', {}], ['malware', 'malware', {}], ['vulnerabilities', 'cves', kev], ['phishing', 'phishing', {}], ['mitre_attack', 'mitre', {}]])
        parts.push(`,"${name}":`, await libDownload(set, 'json', p));
      for (const [name, k] of [['threat_actors', 'actors'], ['campaigns', 'campaigns'], ['cases', 'cases'], ['reports', 'reports'], ['custom_iocs', 'customIOCs']])
        parts.push(`,"${name}":`, JSON.stringify(DB[k] || []));
      b = new Blob([...parts, '}'], { type: 'application/json' });
    }
    downloadBlob(b, b.type, `toob-everything-${new Date().toISOString().slice(0, 10)}.${fmt === 'csv' ? 'csv' : 'json'}`);
    showToast(`Export ready (${libMB(b)})`, 'success');
  } catch (e) { showToast(`Export failed: ${libE(e.message)}`, 'error'); }
}
function updateGlobalExportStats() {
  const el = document.getElementById('global-export-stats'), s = LIB.sum;
  if (!el) return;
  if (!s) { loadSummary().then(() => LIB.sum && updateGlobalExportStats()); return; }
  el.innerHTML = [['IOCs', s.iocs.total], ['Malware samples', s.malware.total], ['Exploited CVEs', s.cves.exploited], ['All CVEs', s.cves.total], ['Phishing links', s.phishing.total],
    ['ATT&amp;CK techniques', s.techniques], ['Threat actors', DB.actors.length], ['Cases', DB.cases.length], ['Reports', DB.reports.length]]
    .map(([l, n]) => `<div>${l}: <strong style="color:var(--accent)">${n.toLocaleString()}</strong></div>`).join('');
}
