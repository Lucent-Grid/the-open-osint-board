// ══════════════════════════════════════════════════════════════
// PLATFORM: integrations, automation, audit log, two-factor login,
// single sign-on. Server side: exchange.py and governance.py.
// ══════════════════════════════════════════════════════════════

const PF = { tab: 'out', editing: null, rules: null };
const pfPost = (url, body, method = 'POST') => fetch(API_BASE + url, { method, headers: { 'Content-Type': 'application/json', ..._authHeaders() }, body: body === undefined ? undefined : JSON.stringify(body) })
  .then(async r => { const d = await r.json().catch(() => ({})); if (!r.ok) throw new Error(d.error || `The server answered ${r.status}`); return d; });
// Runs an action, shows the outcome, returns the answer or null
async function pfDo(p, ok) {
  try { const d = await p; if (ok) showToast(ok, 'success'); return d; } catch (e) { showToast(libE(e.message), 'error'); return null; }
}
const pfWhen = t => t ? new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : 'never';
const pfOpt = (list, on) => list.map(([v, t]) => `<option value="${libE(v)}"${v === on ? ' selected' : ''}>${libE(t)}</option>`).join('');
const pfField = (label, html, help = '') => `<label class="pf-field"><span class="form-label">${label}</span>${html}${help ? `<span class="np-help">${help}</span>` : ''}</label>`;
const pfForm = id => Object.fromEntries([...document.querySelectorAll(`#${id} [name]`)].map(e => [e.name, e.type === 'checkbox' ? e.checked : e.value.trim()]));
const PF_SEV = [['Low', 'Low'], ['Medium', 'Medium'], ['High', 'High'], ['Critical', 'Critical']];

function pfCopy(btn) {
  const t = btn.previousElementSibling.textContent;
  (navigator.clipboard ? navigator.clipboard.writeText(t) : Promise.reject()).then(() => showToast('Copied', 'success'),
    () => { const s = getSelection(); s.selectAllChildren(btn.previousElementSibling); showToast('Press Ctrl+C to copy', 'info'); });
}
const pfAddr = (label, path, help) => `<div class="pf-addr"><div><b>${label}</b><div class="np-help">${help}</div></div><code>${libE(location.origin + path)}</code><button class="btn btn-sm" onclick="pfCopy(this)">Copy</button></div>`;

// ── Integrations ──────────────────────────────────────────────
function pfTab(t) {
  PF.tab = t;
  document.querySelectorAll('#pf-tabs .np-tab').forEach(b => { b.classList.toggle('active', b.dataset.tab === t); b.setAttribute('aria-selected', b.dataset.tab === t); });
  ({ out: pfOut, in: pfIn, tokens: pfTokens, hooks: pfHooks })[t]();
}
const pfBody = html => { document.getElementById('pf-body').innerHTML = html; };

async function pfOut() {
  const d = await apiFetch('/api/exchange/allowlist'), c = d?.counts || {}, n = k => (c[k] || 0).toLocaleString();
  if (PF.tab !== 'out') return;
  const local = ['localhost', '127.0.0.1'].includes(location.hostname);
  pfBody(`${local ? '<div class="np-note">These addresses work on this computer only. To let other machines use them, set TOOB up for your network as described in the README, then open this page through that address.</div>' : ''}
    <div class="card"><div class="card-title">TAXII 2.1 server</div>
      <p class="pf-p">For Splunk, Microsoft Sentinel, OpenCTI, Elastic and most other security platforms. Use any user name, and an API token as the password.</p>
      ${pfAddr('Discovery address', '/taxii2/', 'Most tools find everything else from here')}${pfAddr('API root', '/taxii2/toob/', 'If the tool asks for it separately')}
      <div class="np-help">Collections: indicators, malware samples, phishing links, attacking IP addresses, exploited CVEs, and ATT&amp;CK threat knowledge. Indicators a source withdraws are sent as revoked.</div></div>
    <div class="card"><div class="card-title">Block lists</div>
      <p class="pf-p">For firewalls, Pi-hole and AdGuard. Add <code>?key=</code> and an API token to the address. You can also add <code>&amp;severity=Critical</code>, <code>&amp;days=7</code> or <code>&amp;limit=10000</code>.</p>
      ${pfAddr('IP addresses', '/blocklist/ips.txt', n('ips') + ' entries')}${pfAddr('Domains', '/blocklist/domains.txt', n('domains') + ' entries')}${pfAddr('Domains, hosts format', '/blocklist/hosts.txt', 'For Pi-hole and hosts files')}
      ${pfAddr('URLs', '/blocklist/urls.txt', n('urls') + ' entries')}${pfAddr('SHA-256 hashes', '/blocklist/sha256.txt', n('sha256') + ' entries')}
      <div class="pf-field" style="margin-top:14px"><span class="form-label">Never block</span><textarea class="form-control" id="pf-allow" rows="3" spellcheck="false" placeholder="203.0.113.0/24&#10;partner.example.com">${libE(d?.text || '')}</textarea>
        <span class="np-help">Your own addresses, ranges and domains, one per line. Private addresses and big services such as Google, Microsoft and GitHub are always left out.</span></div>
      ${npOp() ? '<button class="btn btn-sm" onclick="pfAllow()">Save</button>' : ''}</div>
    <div class="card"><div class="card-title">MISP feed</div><p class="pf-p">In MISP, add a feed with the format “MISP Feed” and this address, and an API token as the Basic auth password. It covers the last 30 days.</p>${pfAddr('Feed address', '/misp/', 'One event per source and day')}</div>
    <div class="card"><div class="card-title">API</div><p class="pf-p">Send a token as <code>Authorization: Bearer toob_…</code>. The routes are listed in backend/README.md.</p>${pfAddr('Example', '/api/library/cves?q=openssl&exploited=1', 'Search all CVEs')}</div>`);
}
const pfAllow = () => pfDo(pfPost('/api/exchange/allowlist', { text: libVal('pf-allow') }), 'Saved').then(d => d && pfOut());

async function pfIn() {
  const d = await apiFetch('/api/feeds/custom');
  if (PF.tab !== 'in') return;
  pfBody(`<div class="card"><div class="card-title">Import indicators</div>
      <p class="pf-p">Paste text or choose a file: STIX, MISP, CSV, JSON, or any text such as a report or an email. TOOB recognises the format and finds the indicators.</p>
      <textarea class="form-control" id="pf-imp" rows="5" spellcheck="false" placeholder="hxxps://bad[.]example/login   198.51.100.7   …"></textarea>
      <div class="pf-row"><input type="file" id="pf-file" onchange="pfFile(this)" aria-label="Choose a file"><input class="form-control" id="pf-imp-label" placeholder="Where is it from? (optional)" maxlength="80" style="flex:1;min-width:180px">
        <select class="filter-select" id="pf-imp-sev" aria-label="Severity">${pfOpt(PF_SEV, 'Medium')}</select><button class="btn btn-primary" onclick="pfImport(true)">Check</button></div><div id="pf-imp-out"></div></div>
    <div class="card"><div class="card-title">Your own feeds ${npOp() ? '<button class="btn btn-sm" onclick="pfFeedForm()">+ Add a feed</button>' : ''}</div>
      <p class="pf-p">Any list on the web or in your network: plain text, CSV, JSON, STIX, a MISP feed (address ending in manifest.json) or a TAXII collection (address ending in /objects/).</p>
      <div id="pf-feeds">${(d?.data || []).map(f => `<div class="pf-item"><div><b>${libE(f.name)}</b>${f.enabled ? '' : ' <span class="tag">Paused</span>'}${f.share ? ' <span class="tag">Shared</span>' : ''}
        <div class="lib-soft" style="overflow-wrap:anywhere">${libE(f.url)}</div><div class="lib-soft">${f.stored.toLocaleString()} stored. Every ${f.hours} h. Last success: ${pfWhen(f.ok_at)}.</div>${f.error ? `<div style="color:var(--accent2);font-size:13.5px">${libE(f.error)}</div>` : ''}</div>
        ${npOp() ? `<div class="pf-btns"><button class="btn btn-sm" onclick="pfFeedDo(${f.id},'POST')">Fetch now</button><button class="btn btn-sm" onclick="pfFeedForm(${f.id})">Edit</button><button class="btn btn-sm btn-danger" onclick="pfFeedDo(${f.id},'DELETE')">Remove</button></div>` : ''}</div>`).join('') || '<div class="lib-soft">None yet.</div>'}</div></div>`);
  PF.feeds = d?.data || [];
  PF.feeds.forEach(f => { SOURCE_TLP[f.name] = 'TLP:AMBER'; });
  pfSources();
}
function pfFile(inp) {
  const f = inp.files[0]; if (!f) return;
  if (f.size > 25e6) { showToast('Files up to 25 MB can be imported here', 'error'); inp.value = ''; return; }
  f.text().then(t => { PF.file = t; document.getElementById('pf-imp').value = t.length > 20000 ? t.slice(0, 2000) + '\n… (the whole file will be imported)' : t; const l = document.getElementById('pf-imp-label'); l.value ||= f.name.slice(0, 80); });
}
async function pfImport(preview) {
  const box = libVal('pf-imp'), text = PF.file && (box.endsWith('(the whole file will be imported)') || box === PF.file.trim()) ? PF.file : box;
  const d = await pfDo(pfPost('/api/import', { text, label: libVal('pf-imp-label'), severity: libVal('pf-imp-sev'), preview }));
  const out = document.getElementById('pf-imp-out');
  if (!d) return;
  if (!preview) { out.innerHTML = `<div class="np-note" style="margin-top:12px">${d.added.toLocaleString()} new indicators added, ${d.updated.toLocaleString()} updated. <button class="btn btn-sm" onclick="libJump('iocs',null,{'ioc-src-filter':'Imported'})">Show them</button></div>`; PF.file = null; document.getElementById('pf-imp').value = ''; LIB.at = 0; return; }
  out.innerHTML = d.found ? `<div class="np-note" style="margin-top:12px"><b>${d.found.toLocaleString()} indicators found</b> (read as ${libE(d.format)}): ${Object.entries(d.types).map(([k, v]) => `${v.toLocaleString()} ${libE(k)}`).join(', ')}
      <div class="pf-sample">${d.sample.map(s => `<code>${libE(s.value.slice(0, 90))}</code>`).join('')}${d.found > d.sample.length ? '…' : ''}</div><button class="btn btn-primary btn-sm" onclick="pfImport(false)">Add to the library</button></div>` : '<div class="np-note" style="margin-top:12px">No indicators found. Private addresses such as 192.168.x.x are ignored on purpose.</div>';
}
function pfFeedForm(id) {
  const f = PF.feeds.find(x => x.id === id) || { hours: 12, severity: 'Medium', confidence: 60, snapshot: 1, enabled: 1 };
  PF.editing = id;
  openModal(id ? 'Edit feed' : 'Add a feed', `<div id="pf-feed-form" class="np-form">
    ${pfField('Name', `<input class="form-control" name="name" maxlength="60" value="${libE(f.name)}">`)}${pfField('Address', `<input class="form-control" name="url" placeholder="https://" value="${libE(f.url)}">`)}
    ${pfField('Check every (hours)', `<input class="form-control" name="hours" type="number" min="1" max="168" value="${f.hours}">`)}${pfField('Malware or actor', `<input class="form-control" name="label" maxlength="80" value="${libE(f.label)}">`, 'Used when the feed does not name one')}
    ${pfField('Severity', `<select class="form-control" name="severity">${pfOpt(PF_SEV, f.severity)}</select>`)}${pfField('Confidence (1 to 100)', `<input class="form-control" name="confidence" type="number" min="1" max="100" value="${f.confidence}">`)}
    ${pfField('Header name', `<input class="form-control" name="header_name" placeholder="Authorization" value="${libE(f.header_name)}">`, 'Only if the source needs a key')}${pfField('Header value', `<input class="form-control" name="header_value" type="password" autocomplete="new-password" placeholder="${f.has_header ? 'Saved. Leave empty to keep it' : ''}">`)}
    </div>${[['snapshot', 'Each download is the complete list, so mark missing entries as dropped'], ['share', 'Include it in TAXII, MISP and block lists for other tools'], ['enabled', 'Check automatically']].map(([k, t]) => `<label class="np-check" style="margin-top:8px"><input type="checkbox" form="x" data-k="${k}" ${f[k] ? 'checked' : ''}> ${t}</label>`).join('')}
    <button class="btn btn-primary" style="margin-top:16px" onclick="pfFeedSave(this)">${id ? 'Save' : 'Add and fetch'}</button>`, 'xl');
}
async function pfFeedSave(btn) {
  const b = pfForm('pf-feed-form');
  document.querySelectorAll('#modal-body [data-k]').forEach(c => { b[c.dataset.k] = c.checked; });
  btn.disabled = true;
  const d = await pfDo(PF.editing ? pfPost(`/api/feeds/custom/${PF.editing}`, b, 'PATCH') : pfPost('/api/feeds/custom', b));
  btn.disabled = false;
  if (!d) return;
  closeModal(); showToast(d.error ? `Feed added, but the first download failed: ${libE(d.error)}` : d.found ? `${d.found.toLocaleString()} indicators loaded` : 'Saved', d.error ? 'error' : 'success'); pfIn();
}
async function pfFeedDo(id, method) {
  if (method === 'DELETE' && !confirm('Remove this feed and every indicator that came from it?')) return;
  const d = await pfDo(pfPost(`/api/feeds/custom/${id}`, undefined, method));
  if (d) showToast(d.error ? libE(d.error) : d.message || `${d.found.toLocaleString()} indicators loaded`, d.error ? 'error' : 'success');
  pfIn();
}
// Own feeds appear in the IOC manager's source filter
async function pfSources() {
  const sel = document.getElementById('ioc-src-filter');
  if (!PF.feeds) PF.feeds = (await apiFetch('/api/feeds/custom'))?.data || [];
  sel.querySelectorAll('[data-own]').forEach(o => o.remove());
  [{ name: 'Imported' }, ...PF.feeds].forEach(f => { SOURCE_TLP[f.name] = 'TLP:AMBER'; const o = new Option(f.name, f.name); o.dataset.own = 1; sel.add(o, sel.querySelector('option[value="Custom"]') || [...sel.options].find(x => x.text === 'Custom')); });
}

async function pfTokens() {
  if (!npOp()) return pfBody('<div class="np-note">Operators manage API tokens.</div>');
  const d = await apiFetch('/api/tokens');
  if (PF.tab !== 'tokens') return;
  pfBody(`<div class="card"><div class="card-title">New token</div><p class="pf-p">One token per tool, so you can switch a single one off. Tokens can never change settings, see your network inventory or manage accounts.</p>
      <div class="pf-row" id="pf-token-form"><input class="form-control" name="name" placeholder="Name, for example Splunk" maxlength="60" style="flex:1;min-width:180px">
        <select class="filter-select" name="scope" aria-label="Permission"><option value="read">Read threat data</option><option value="write">Read, and import indicators</option></select>
        <select class="filter-select" name="days" aria-label="Lifetime"><option value="365">Valid for a year</option><option value="90">Valid for 90 days</option><option value="0">Never expires</option></select><button class="btn btn-primary" onclick="pfTokenNew()">Create</button></div><div id="pf-token-out"></div></div>
    <div class="card"><div class="card-title">Tokens</div>${(d?.data || []).map(t => `<div class="pf-item"><div><b>${libE(t.name)}</b> <span class="tag">${t.scope === 'write' ? 'Read and import' : 'Read'}</span> <span class="lib-soft">ends in ${libE(t.hint)}</span>
      <div class="lib-soft">Created ${pfWhen(t.created_at)} by ${libE(t.created_by)}. Last used: ${t.last_used ? `${pfWhen(t.last_used)} from ${libE(t.last_ip)}` : 'never'}. ${t.expires_at ? `Expires ${pfWhen(t.expires_at)}` : 'Never expires'}.</div></div>
      <div class="pf-btns"><button class="btn btn-sm btn-danger" onclick="pfTokenDrop(${t.id})">Revoke</button></div></div>`).join('') || '<div class="lib-soft">None yet.</div>'}</div>`);
}
async function pfTokenNew() {
  const d = await pfDo(pfPost('/api/tokens', pfForm('pf-token-form')));
  if (!d) return;
  await pfTokens();
  document.getElementById('pf-token-out').innerHTML = `<div class="np-note" style="margin-top:12px"><b>Copy it now. It is not shown again.</b><div class="pf-addr"><code>${libE(d.token)}</code><button class="btn btn-sm" onclick="pfCopy(this)">Copy</button></div></div>`;
}
const pfTokenDrop = id => confirm('Revoke this token? Tools that use it stop working at once.') && pfDo(pfPost(`/api/tokens/${id}`, undefined, 'DELETE'), 'Token revoked').then(pfTokens);

const PF_HOOKS = [['json', 'JSON (SIEM, SOAR, n8n, Zapier)'], ['slack', 'Slack'], ['discord', 'Discord'], ['teams', 'Microsoft Teams'], ['ntfy', 'ntfy (phone notifications)']];
async function pfHooks() {
  if (!npOp()) return pfBody('<div class="np-note">Operators manage webhooks.</div>');
  const d = await apiFetch('/api/webhooks');
  if (PF.tab !== 'hooks') return;
  pfBody(`<div class="card"><div class="card-title">New webhook</div><p class="pf-p">TOOB sends a message here when a rule runs. Set up the rules on the Automation page.</p>
      <div class="np-form" id="pf-hook-form">${pfField('Name', '<input class="form-control" name="name" maxlength="60">')}${pfField('Type', `<select class="form-control" name="kind">${pfOpt(PF_HOOKS)}</select>`)}
        ${pfField('Address', '<input class="form-control" name="url" placeholder="https://" autocomplete="off">')}${pfField('Signing secret (optional)', '<input class="form-control" name="secret" type="password" autocomplete="new-password">', 'Adds an X-TOOB-Signature header, so the receiver can check the message')}</div>
      <button class="btn btn-primary" style="margin-top:14px" onclick="pfHookNew()">Add</button></div>
    <div class="card"><div class="card-title">Webhooks</div>${(d?.data || []).map(h => `<div class="pf-item"><div><b>${libE(h.name)}</b> <span class="tag">${libE(PF_HOOKS.find(k => k[0] === h.kind)?.[1] || h.kind)}</span>
      <div class="lib-soft">${libE(h.host)}. ${h.last_at ? `Last message ${pfWhen(h.last_at)}: ${libE(h.last_result)}` : 'Not used yet'}</div></div>
      <div class="pf-btns"><button class="btn btn-sm" onclick="pfHookDo(${h.id},'POST',this)">Send a test</button><button class="btn btn-sm btn-danger" onclick="pfHookDo(${h.id},'DELETE',this)">Remove</button></div></div>`).join('') || '<div class="lib-soft">None yet.</div>'}</div>`);
}
const pfHookNew = () => pfDo(pfPost('/api/webhooks', pfForm('pf-hook-form')), 'Webhook added').then(d => d && pfHooks());
async function pfHookDo(id, method, btn) {
  if (method === 'DELETE' && !confirm('Remove this webhook?')) return;
  btn.disabled = true;
  const d = await pfDo(pfPost(`/api/webhooks/${id}`, undefined, method));
  if (d) showToast(d.result ? (d.result === 'OK' ? 'Delivered' : `Not delivered: ${libE(d.result)}`) : 'Webhook removed', d.result && d.result !== 'OK' ? 'error' : 'success');
  pfHooks();
}

// ── Automation ────────────────────────────────────────────────
const PF_DO = { notify: 'Alert in TOOB', case: 'Open a case', watch: 'Add to the watchlist', webhook: 'Send to' };
async function pfRules() {
  const [d, n] = await Promise.all([apiFetch('/api/rules'), apiFetch('/api/notices')]), el = document.getElementById('pf-rules');
  if (!d) return;
  PF.rules = d;
  const hook = id => d.webhooks.find(h => h.id === id)?.name || 'a removed webhook';
  el.innerHTML = `<div class="card">${d.data.map(r => `<div class="pf-item"><div><b>${libE(r.name)}</b><div>${libE(d.events[r.event])}${Object.keys(r.filter).length ? `, only ${libE(Object.entries(r.filter).map(([k, v]) => k === 'severity' ? `${v} or higher` : k === 'text' ? `containing “${v}”` : v).join(', '))}` : ''}</div>
      <div class="lib-soft">Then: ${libE(r.actions.map(a => a.do === 'webhook' ? `send to ${hook(a.id)}` : PF_DO[a.do].replace(/^./, c => c.toLowerCase())).join(', '))}. ${r.fired ? `Ran ${r.fired} times, last ${pfWhen(r.last_fired)}` : 'Has not run yet'}.</div></div>
      <div class="pf-btns"><label class="toggle-switch" title="On or off"><input type="checkbox" ${r.enabled ? 'checked' : ''} aria-label="Rule on or off" onchange="pfRuleSet(${r.id},this.checked)"><span class="toggle-slider"></span></label>
        <button class="btn btn-sm" onclick="pfRuleForm(${r.id})">Edit</button><button class="btn btn-sm btn-danger" onclick="pfRuleDrop(${r.id})">Remove</button></div></div>`).join('') || `<div class="lib-soft">No rules yet. Good ones to start with:</div>
      <div class="kg-chips" style="margin-top:12px">${PF_IDEAS.map((x, i) => `<button class="kg-chip" onclick="pfRuleForm(null,${i})"><span>${libE(x.name)}</span></button>`).join('')}</div>`}</div>
    <div class="card"><div class="card-title">Recent alerts from rules</div>${(n?.data || []).slice(0, 30).map(x => `<div class="pf-item"><div><b>${libE(x.title)}</b><div class="lib-soft" style="white-space:pre-line">${libE(x.body.slice(0, 400))}</div><div class="lib-soft">${pfWhen(x.ts)}, rule “${libE(x.rule)}”</div></div>
      <div class="pf-btns">${x.link ? `<button class="btn btn-sm" data-kg="${libE(x.link)}">Open</button>` : ''}</div></div>`).join('') || '<div class="lib-soft">None yet.</div>'}</div>`;
}
const PF_IDEAS = [
  { name: 'Exploited CVE found on my network', event: 'device_kev', filter: {}, actions: [{ do: 'notify' }, { do: 'case' }] }, { name: 'New device on my network', event: 'device_new', filter: {}, actions: [{ do: 'notify' }] },
  { name: 'Watched indicator is reported', event: 'watchlist', filter: {}, actions: [{ do: 'notify' }] }, { name: 'New CVE on CISA’s exploited list', event: 'kev', filter: {}, actions: [{ do: 'notify' }] }, { name: 'A feed stopped updating', event: 'feed_down', filter: {}, actions: [{ do: 'notify' }] }];
function pfRuleForm(id, idea) {
  const d = PF.rules, r = d.data.find(x => x.id === id) || PF_IDEAS[idea] || { name: '', event: 'kev', filter: {}, actions: [{ do: 'notify' }] }, has = (k, h) => r.actions.some(a => a.do === k && (h === undefined || a.id === h));
  PF.editing = id;
  openModal(id ? 'Edit rule' : 'New rule', `<div id="pf-rule-form" class="np-form">${pfField('Name', `<input class="form-control" name="name" maxlength="80" value="${libE(r.name)}">`)}
      ${pfField('When', `<select class="form-control" name="event" onchange="pfRuleShape()">${pfOpt(Object.entries(d.events), r.event)}</select>`)}
      ${pfField('Contains (optional)', `<input class="form-control" name="text" maxlength="200" value="${libE(r.filter.text)}" placeholder="For example a malware, vendor or product name">`)}
      ${pfField('Severity at least', `<select class="form-control" name="severity">${pfOpt([['', 'Any'], ...PF_SEV], r.filter.severity || '')}</select>`)}
      <div data-ioc-only>${pfField('Indicator type', `<select class="form-control" name="type">${pfOpt([['', 'Any'], ...['IP', 'Domain', 'URL', 'Hash-MD5', 'Hash-SHA1', 'Hash-SHA256', 'Email'].map(x => [x, x])], r.filter.type || '')}</select>`)}</div></div>
    <div class="form-label" style="margin:16px 0 6px">Then</div>${[['notify', PF_DO.notify], ['case', PF_DO.case], ['watch', PF_DO.watch]].map(([k, t]) => `<label class="np-check" ${k === 'watch' ? 'data-ioc-only' : ''}><input type="checkbox" data-do="${k}" ${has(k) ? 'checked' : ''}> ${t}</label>`).join('')}
    ${d.webhooks.map(h => `<label class="np-check"><input type="checkbox" data-do="webhook" data-id="${h.id}" ${has('webhook', h.id) ? 'checked' : ''}> Send to ${libE(h.name)}</label>`).join('') || '<div class="np-help">To send messages to Slack, Teams, your phone or another tool, add a webhook on the Integrations page.</div>'}
    <button class="btn btn-primary" style="margin-top:16px" onclick="pfRuleSave()">Save rule</button>`);
  pfRuleShape();
}
function pfRuleShape() { const on = document.querySelector('#pf-rule-form [name=event]').value === 'ioc'; document.querySelectorAll('#modal-body [data-ioc-only]').forEach(e => { e.hidden = !on; e.style.display = on ? '' : 'none'; }); }
async function pfRuleSave() {
  const f = pfForm('pf-rule-form'), ioc = f.event === 'ioc';
  const actions = [...document.querySelectorAll('#modal-body [data-do]:checked')].filter(c => ioc || c.dataset.do !== 'watch').map(c => ({ do: c.dataset.do, ...(c.dataset.id ? { id: +c.dataset.id } : {}) }));
  const b = { name: f.name, event: f.event, filter: { text: f.text, severity: f.severity, ...(ioc ? { type: f.type } : {}) }, actions };
  if (await pfDo(PF.editing ? pfPost(`/api/rules/${PF.editing}`, b, 'PATCH') : pfPost('/api/rules', b), 'Rule saved')) { closeModal(); pfRules(); }
}
const pfRuleSet = (id, on) => pfDo(pfPost(`/api/rules/${id}`, { enabled: on }, 'PATCH'), on ? 'Rule on' : 'Rule off');
const pfRuleDrop = id => confirm('Remove this rule?') && pfDo(pfPost(`/api/rules/${id}`, undefined, 'DELETE'), 'Rule removed').then(pfRules);

// Alerts from rules also ring the bell
async function pfNotices() {
  const key = 'toob_notice_seen'; let seen = null;
  try { seen = localStorage.getItem(key); } catch {}
  const d = await apiFetch('/api/notices?since=' + (seen || 0));
  if (!d?.data.length) { if (seen === null && d) try { localStorage.setItem(key, 0); } catch {} return; }
  try { localStorage.setItem(key, d.data[0].id); } catch {}
  if (seen === null) return;                    // first visit in this browser: no flood of old alerts
  d.data.reverse().forEach(n => { DB.alerts.unshift({ id: 'n' + n.id, value: n.title.replace(/</g, '‹'), type: 'Rule', severity: SEV_OK.includes(n.severity) ? n.severity : 'Medium', source: 'Automation', actor: '', label: n.rule.replace(/</g, '‹'), ts: n.ts, read: false }); });
  DB.alerts.length = Math.min(DB.alerts.length, 200);
  saveDB(); updateBellBadge(); renderAlertDrawer();
  showToast(libE(d.data.length === 1 ? d.data[0].title : `${d.data.length} new alerts from your rules`), 'info');
}
const SEV_OK = ['Low', 'Medium', 'High', 'Critical'];

// ── Audit log ─────────────────────────────────────────────────
function pfAudit() {
  libTable('audit', '../audit', 'pf-audit-body', { q: libVal('pf-audit-q'), user: libVal('pf-audit-user'), days: libVal('pf-audit-days') }, r => `<tr><td class="lib-date">${pfWhen(r.ts)}</td><td>${libE(r.user || '—')}</td>
    <td>${libE(r.action)}${r.result !== 'ok' ? ` <span class="badge badge-high">${libE(r.result)}</span>` : ''}</td><td style="overflow-wrap:anywhere">${libE(r.target)}</td><td class="lib-soft">${libE(r.ip)}</td></tr>`, { empty: 'Nothing recorded for these filters' });
}
async function pfAuditOpen() {
  const d = await apiFetch('/api/audit?size=1'), s = document.getElementById('pf-audit-user'), on = s.value;
  if (d) s.innerHTML = '<option value="">Everyone</option>' + pfOpt(d.users.filter(Boolean).map(u => [u, u]), on);
  pfAudit();
}
async function pfAuditCheck() {
  const d = await pfDo(pfPost('/api/audit/verify', undefined, 'GET'));
  if (d) showToast(d.ok ? `Unchanged: all ${d.checked.toLocaleString()} entries match their checksums` : `Entry ${d.broken_at} (${pfWhen(d.time)}) was changed, or one before it was removed`, d.ok ? 'success' : 'error');
}
async function pfAuditCsv() {
  const r = await fetch(API_BASE + '/api/audit.csv?' + new URLSearchParams({ q: libVal('pf-audit-q'), user: libVal('pf-audit-user'), days: libVal('pf-audit-days') }), { headers: _authHeaders() });
  if (r.ok) downloadBlob(await r.blob(), 'text/csv', `toob-audit-${libDay(0)}.csv`); else showToast('The export failed', 'error');
}

// ── Settings: two-factor login and single sign-on ─────────────
async function pfSettings() {
  setTab('general');
  document.getElementById('about-browser').hidden = !window.pywebview;
  const tf = document.getElementById('pf-2fa'), ss = document.getElementById('pf-sso');
  const d = _auth.username ? await apiFetch('/api/auth/2fa') : null;
  document.getElementById('pf-2fa-card').hidden = !d?.possible;
  if (d?.possible) tf.innerHTML = d.on ? `<p class="pf-p"><b style="color:var(--accent4)">On.</b> ${d.recovery_left} recovery codes left.</p><div class="pf-row"><input class="form-control" type="password" id="pf-2fa-pass" placeholder="Your password" autocomplete="current-password"><button class="btn btn-danger" onclick="pf2faOff()">Turn off</button></div>`
    : '<p class="pf-p">Asks for a code from an app on your phone when you log in, so a stolen password alone is not enough.</p><button class="btn btn-primary" onclick="pf2faStart()">Set up</button>';
  document.getElementById('pf-sso-card').hidden = !npOp() || !_auth.username;
  if (!npOp() || !_auth.username) return;
  const c = await apiFetch('/api/auth/sso/config');
  if (!c) return;
  const f = (k, l, h, ph = '') => pfField(l, `<input class="form-control" name="${k}" value="${libE(c[k])}" placeholder="${ph}">`, h);
  ss.innerHTML = `<p class="pf-p">Let your team sign in with Microsoft Entra ID, Google Workspace, Okta, Keycloak, Authentik or any other OpenID Connect provider. ${c.on ? '<b style="color:var(--accent4)">On.</b>' : ''}</p>
    <div class="pf-addr"><div><b>Redirect address</b><div class="np-help">Enter this at your provider when you register TOOB</div></div><code>${libE(c.redirect_uri)}</code><button class="btn btn-sm" onclick="pfCopy(this)">Copy</button></div>
    <div class="np-form" id="pf-sso-form">${f('OIDC_NAME', 'Name on the button', '', 'Microsoft')}${f('OIDC_ISSUER', 'Issuer address', 'The part before /.well-known/openid-configuration', 'https://login.microsoftonline.com/…/v2.0')}${f('OIDC_CLIENT_ID', 'Client ID')}
      ${pfField('Client secret', `<input class="form-control" name="OIDC_CLIENT_SECRET" type="password" autocomplete="new-password" placeholder="${c.has_secret ? 'Saved. Leave empty to keep it' : ''}">`)}${f('OIDC_ALLOWED', 'Who may sign in', 'Email addresses or whole domains, separated by commas', 'example.com')}
      ${f('OIDC_OPERATORS', 'Who becomes an Operator', 'Email addresses or group names. Everyone else is an Analyst')}${f('OIDC_URL', 'Public address of this server', 'Only if the redirect address above is wrong', 'https://toob.example.com')}</div>
    <div class="pf-row" style="margin-top:14px"><button class="btn btn-primary" onclick="pfSsoSave()">Save</button>${c.on ? '<button class="btn btn-danger" onclick="pfSsoSave(true)">Turn off</button>' : ''}</div>`;
}
const pfSsoSave = off => pfDo(pfPost('/api/auth/sso/config', off ? { off: true } : pfForm('pf-sso-form')), off ? 'Single sign-on is off' : 'Saved').then(d => { if (d) { if (!off && !d.on) showToast('Fill in the issuer, client ID and who may sign in to turn it on', 'info'); pfSettings(); } });
async function pf2faStart() {
  const d = await pfDo(pfPost('/api/auth/2fa/setup', {}));
  if (!d) return;
  openModal('Set up two-factor login', `<ol class="pf-steps"><li>Open an authenticator app on your phone, such as Google Authenticator, Microsoft Authenticator, Aegis or 1Password.</li>
    <li>Scan this code${d.qr ? '' : ' (not available)'}, or type in the key.<div class="pf-qr">${d.qr}</div><code>${libE(d.secret.match(/.{1,4}/g).join(' '))}</code></li>
    <li>Enter the six digits the app shows.<div class="pf-row"><input class="form-control" id="pf-2fa-code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" style="max-width:160px"><button class="btn btn-primary" onclick="pf2faOn()">Turn on</button></div></li></ol>`);
  document.getElementById('pf-2fa-code').focus();
}
async function pf2faOn() {
  const d = await pfDo(pfPost('/api/auth/2fa/enable', { code: libVal('pf-2fa-code') }));
  if (!d) return;
  openModal('Save your recovery codes', `<p class="pf-p">Two-factor login is on. If you lose your phone, each of these codes lets you in once. Store them somewhere safe. They are not shown again.</p><pre class="pf-codes">${d.recovery.join('\n')}</pre>
    <button class="btn" onclick="downloadBlob(new Blob([document.querySelector('.pf-codes').textContent]),'text/plain','toob-recovery-codes.txt')">Download</button> <button class="btn btn-primary" onclick="closeModal()">I saved them</button>`);
  pfSettings();
}
const pf2faOff = () => pfDo(pfPost('/api/auth/2fa/disable', { password: libVal('pf-2fa-pass') }), 'Two-factor login is off').then(d => d && pfSettings());

const pf2faReset = u => confirm(`Let ${u} sign in with the password alone until two-factor login is set up again?`) && pfDo(pfPost(`/api/auth/users/${encodeURIComponent(u)}/reset-2fa`, {}), 'Two-factor login reset').then(() => _authRefreshUserViews());

// ── Settings: server log ──────────────────────────────────────
const LOG = { lines: [], timer: null };
function setTab(t) {
  document.getElementById('page-settings').classList.toggle('show-log', t === 'log');
  document.querySelectorAll('#set-tabs .np-tab').forEach(b => { b.classList.toggle('active', b.dataset.tab === t); b.setAttribute('aria-selected', b.dataset.tab === t); });
  clearInterval(LOG.timer);
  if (t === 'log') { logLoad(); LOG.timer = setInterval(() => { if (!libOn('settings')) clearInterval(LOG.timer); else if (!document.hidden) logLoad(); }, 2000); }
}
async function logLoad() {
  if (LOG.busy) return;
  LOG.busy = true;
  const d = await apiFetch('/api/log?after=' + (LOG.lines.at(-1)?.[0] || 0));
  LOG.busy = false;
  if (!d) return;
  document.getElementById('log-file').textContent = `Newest messages since TOOB was started. Older ones are in ${d.file}`;
  if (d.lines.length || !document.getElementById('log-lines').childElementCount) { LOG.lines = [...LOG.lines, ...d.lines].slice(-4000); logDraw(); }
}
const logPicked = () => { const w = libVal('log-level'), q = libVal('log-q').toLowerCase(); return LOG.lines.filter(l => (!w || !['INFO', 'DEBUG'].includes(l[2])) && (!q || l[3].toLowerCase().includes(q))); };
const logTime = t => new Date(t * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
function logDraw() {
  const el = document.getElementById('log-lines');
  el.innerHTML = logPicked().slice(-1500).map(l => `<div class="log-${l[2] === 'INFO' ? 'info' : l[2] === 'WARNING' ? 'warn' : 'error'}"><time>${logTime(l[1])}</time><span>${libE(l[3])}</span></div>`).join('') || '<div>No messages</div>';
  if (document.getElementById('log-follow').checked) el.scrollTop = el.scrollHeight;
}
const logText = () => logPicked().map(l => `${new Date(l[1] * 1000).toISOString()} [${l[2]}] ${l[3]}`).join('\n');
const logCopy = () => (navigator.clipboard ? navigator.clipboard.writeText(logText()) : Promise.reject()).then(() => showToast('Log copied', 'success'), () => showToast('Copying is not allowed here. Use Save instead', 'error'));
const logSave = () => downloadBlob(new Blob([logText()]), 'text/plain', `toob-log-${libDay(0)}.txt`);
document.getElementById('set-tabs').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b) setTab(b.dataset.tab); });
document.getElementById('log-level').addEventListener('change', logDraw);
document.getElementById('log-q').addEventListener('input', logDraw);
// Scrolling up stops following, scrolling back down resumes it
document.getElementById('log-lines').addEventListener('scroll', e => { const el = e.target; document.getElementById('log-follow').checked = el.scrollHeight - el.scrollTop - el.clientHeight < 40; });
// In the TOOB window, full screen has to take the window along
document.addEventListener('fullscreenchange', () => window.pywebview?.api?.fullscreen?.(!!document.fullscreenElement));

// ── Login page additions ──────────────────────────────────────
function pfLoginSso(name) {
  const b = document.getElementById('auth-sso');
  b.hidden = !name; b.querySelector('a').textContent = `Sign in with ${name}`;
}
async function pfSsoReturn() {
  const m = location.hash.match(/^#sso(-error)?=(.+)$/);
  if (!m) return false;
  history.replaceState(null, '', location.pathname);
  const fail = t => { const e = document.getElementById('auth-login-err'); e.textContent = t; e.classList.add('show'); return false; };
  if (m[1]) return fail(decodeURIComponent(m[2]));
  try {
    const d = await pfPost('/api/auth/sso/finish', { ticket: m[2] });
    localStorage.setItem('toob_token', d.token);
    return true;
  } catch (e) { return fail(e.message); }
}

// ── Pages and menu ────────────────────────────────────────────
(function () {
  const main = document.querySelector('.main-content');
  main.insertAdjacentHTML('beforeend', `
    <div class="page" id="page-integrations"><div><h1 class="page-title">Integrations</h1><div class="page-subtitle">Connect TOOB to your firewall, SIEM and other tools, and bring in your own data.</div></div>
      <div class="np-tabs" id="pf-tabs" role="tablist">${[['out', 'Send data out'], ['in', 'Bring data in'], ['tokens', 'API tokens'], ['hooks', 'Webhooks']].map(([k, t]) => `<button class="np-tab" role="tab" data-tab="${k}">${t}</button>`).join('')}</div><div id="pf-body" class="pf-body"></div></div>
    <div class="page" id="page-automation"><div class="flex justify-between items-center"><div><h1 class="page-title">Automation</h1><div class="page-subtitle">When something happens, TOOB acts on it, day and night, even with no browser open.</div></div><button class="btn btn-primary" onclick="PF.rules&&pfRuleForm()">+ New rule</button></div><div id="pf-rules" class="pf-body">Loading…</div></div>
    <div class="page" id="page-audit"><div class="flex justify-between items-center"><div><h1 class="page-title">Audit log</h1><div class="page-subtitle">Who did what, and when. Kept for one year.</div></div><div class="flex gap-8"><button class="btn" onclick="pfAuditCheck()">Check for tampering</button><button class="btn" onclick="pfAuditCsv()">Export</button></div></div>
      <div class="filter-bar"><select class="filter-select" id="pf-audit-user" aria-label="Person"></select><select class="filter-select" id="pf-audit-days" aria-label="Period"><option value="">Any time</option><option value="1">Last day</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option></select><input class="filter-input" id="pf-audit-q" placeholder="Search actions, names, addresses…" style="flex:1"></div>
      <div class="card np-table-wrap" style="padding:0"><table class="data-table"><thead><tr><th>When</th><th>Who</th><th>What</th><th>Details</th><th>From</th></tr></thead><tbody id="pf-audit-body"></tbody></table><div id="pg-audit"></div></div></div>`);
  document.getElementById('pf-tabs').addEventListener('click', e => { const b = e.target.closest('[data-tab]'); if (b) pfTab(b.dataset.tab); });
  ['pf-audit-user', 'pf-audit-days', 'pf-audit-q'].forEach(id => document.getElementById(id).addEventListener(id.endsWith('q') ? 'input' : 'change', () => { pgState.audit.page = 0; pfAudit(); }));
  const nav = (p, t, svg, op) => `<div tabindex="0" role="link" class="nav-item${op ? ' np-op' : ''}" onclick="navTo('${p}')" data-page="${p}"><svg class="ic" viewBox="0 0 24 24" aria-hidden="true">${svg}</svg>${t}</div>`;
  document.querySelector('.nav-item[data-page="settings"]').insertAdjacentHTML('beforebegin',
    nav('integrations', 'Integrations', '<path d="M12 22v-5"/><path d="M15 8V2"/><path d="M17 8a1 1 0 0 1 1 1v4a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V9a1 1 0 0 1 1-1z"/><path d="M9 8V2"/>') +
    nav('automation', 'Automation', '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>', 1) +
    nav('audit', 'Audit Log', '<path d="M15 12h-5"/><path d="M15 8h-5"/><path d="M19 17V5a2 2 0 0 0-2-2H4"/><path d="M8 21h12a2 2 0 0 0 2-2v-1a1 1 0 0 0-1-1H11a1 1 0 0 0-1 1v1a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v2a1 1 0 0 0 1 1h3"/>', 1));
  document.querySelector('#page-settings .grid-2').insertAdjacentHTML('beforebegin', '<div class="grid-2 pf-top"><div class="card" id="pf-2fa-card" hidden><div class="card-title">Two-factor login</div><div id="pf-2fa"></div></div><div class="card" id="pf-sso-card" hidden style="grid-column:1/-1"><div class="card-title">Single sign-on</div><div id="pf-sso"></div></div></div>');
  document.querySelector('#auth-panel-login .form-group:nth-of-type(3)').insertAdjacentHTML('afterend', '<div class="form-group" id="auth-code-row" hidden style="margin-bottom:20px"><div class="form-label">Code from your app, or a recovery code</div><input class="form-control" id="auth-code" autocomplete="one-time-code" maxlength="12" onkeydown="if(event.key===\'Enter\')authDoLogin()"></div>');
  document.querySelector('#auth-panel-login .btn-primary').insertAdjacentHTML('afterend', '<div id="auth-sso" hidden><div class="pf-or">or</div><a class="btn" href="/api/auth/sso/start"></a></div>');
})();
