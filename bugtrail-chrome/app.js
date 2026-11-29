import { api, send } from './shared/ext.js';
import { maskId } from './core/redact.js';
import { templatePath } from './core/endpoints.js';
import { SEVERITIES, STATUSES, severityRank, owaspFor, findingSource } from './core/findings.js';

const PAGES = ['Overview', 'Capture', 'Tests', 'Findings', 'Reports', 'Settings'];
const $ = (s, r = document) => r.querySelector(s);
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const when = (t) => (t ? new Date(t).toLocaleTimeString() : '—');
let S = null, EP = [], REL = [], DBG = false, ui = { filter: {}, sel: null, plan: null, runResult: null, credPreview: null, report: '', maPlan: null, maResult: null, priv: null, pvRows: [{ label: '', tabId: '' }, { label: '', tabId: '' }], capTab: 'Traffic', testTab: 'two-account' };

async function call(type, payload) { const r = await send(type, payload); if (r?.error) throw new Error(r.error); return r; }
function toast(msg, kind = 'ok') { const t = $('#toast'); t.innerHTML = `<div class="toast ${kind}" role="status">${esc(msg)}</div>`; setTimeout(() => (t.innerHTML = ''), 4500); }
async function load() { const r = await call('GET_STATE'); S = r.state; EP = r.endpoints; REL = r.relationships ?? []; DBG = Boolean(r.debuggerAvailable); document.documentElement.dataset.theme = S.settings.theme; document.documentElement.dataset.density = S.settings.density; }
async function inScopeTabs() { const tabs = await api.tabs.query({}); const hosts = S.settings.scopes.filter((x) => x.enabled).map((x) => x.hostname); return tabs.filter((t) => { try { return hosts.includes(new URL(t.url).hostname); } catch { return false; } }); }
const page = () => decodeURIComponent(location.hash.slice(2)) || 'Overview';
const badge = (t, k = '') => `<span class="badge ${k}">${esc(t)}</span>`;
const statusBadge = (s) => (s == null ? badge('—') : badge(s, s >= 500 ? 'bad' : s >= 400 ? 'warn' : s >= 300 ? 'warn' : 'ok'));
const empty = (m) => `<div class="empty">${esc(m)}</div>`;
function table(cols, rows, { onclick } = {}) { if (!rows.length) return empty('No data yet.'); return `<table><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${rows.map((r, i) => `<tr class="${onclick ? 'click' : ''}" data-i="${i}">${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table>`; }
const search = (key, ph = 'Search…') => `<input type="search" data-f="${key}" placeholder="${ph}" value="${esc(ui.filter[key] ?? '')}" aria-label="${ph}">`;
const match = (obj, q) => !q || JSON.stringify(obj).toLowerCase().includes(q.toLowerCase());
const needs = () => S.findings.filter((f) => ['Potential', 'Needs Verification'].includes(f.status));

function banner() {
  const a = S.capture.active;
  const dbg = S.capture.debuggingTabId != null;
  // Live, not just "the setting is on": this only lights up for the seconds chrome.debugger is
  // actually attached during an approved Enhanced-inspection capture — the same window Chrome's
  // own "started debugging this browser" infobar is showing. It clears itself the moment detach
  // completes (including if the tester dismisses Chrome's own banner first).
  const dbgBadge = dbg ? `<span class="banner debugging" role="status" title="chrome.debugger is attached to tab ${S.capture.debuggingTabId} right now (Settings → Enhanced redirect inspection). Chrome is showing its own debugging notice on that tab."><span class="dot bad"></span>Debugging active</span>` : '';
  return `<div class="banner" role="status"><span class="dot ${a ? 'on' : ''}"></span>${a ? `Capture active · ${esc(S.capture.activeIdentity ?? 'no identity')}` : 'Capture stopped'}</div>${dbgBadge}`;
}
const sevBadge = (s) => badge(s ?? '—', s === 'critical' || s === 'high' ? 'bad' : s === 'medium' ? 'warn' : '');
// Single source of truth for the Findings table AND its row-click mapping (same order in both).
const findingList = () => S.findings
  .filter((f) => (!ui.filter.fst || f.status === ui.filter.fst) && (!ui.filter.fcat || f.category === ui.filter.fcat) && match([f.title, f.endpoint, f.category], ui.filter.fq))
  .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || (b.createdAt ?? 0) - (a.createdAt ?? 0));

// ---------- Suggested tests ----------
// Builds ready-made Auto Review plans from what was already captured: one per endpoint template
// whose GET URL carries an identifier, paired with OTHER identifiers of the same kind that were
// actually observed (same type + same field/resource). Nothing is sent from here — a suggestion
// only fills in the preview; the tester still picks the tab, ticks approval and runs it.
const ARW_TYPES = ['uuid', 'numeric', 'slug', 'objectid', 'opaque'];
function suggestions() {
  const tested = new Set(S.reviews.map((r) => r.endpoint));
  const limit = Math.min(Number(S.settings.autoReview.maxPerRun) || 5, 5);
  const seen = new Set(); const out = [];
  for (const r of S.requests) { // newest first
    if (r.method !== 'GET') continue;
    const ident = S.identifiers.find((i) => r.identifiers.some((x) => x.id === i.id) && /^(query\.|path\[)/.test(i.location));
    if (!ident || !ARW_TYPES.includes(ident.type)) continue;
    const key = `${r.host}${templatePath(r.path)}|${ident.location}`; if (seen.has(key)) continue; seen.add(key);
    const related = (i) => i.value !== ident.value && i.type === ident.type && ((i.field ?? '') === (ident.field ?? '') || (ident.resource && i.resource === ident.resource));
    // Identifiers seen under a different identity than the baseline first: those are the pairs
    // most likely to belong to another account.
    const cands = S.identifiers.filter(related).sort((a, b) => Number((b.identity ?? null) !== (r.identity ?? null)) - Number((a.identity ?? null) !== (r.identity ?? null))).slice(0, limit);
    if (!cands.length) continue;
    const crossIdentity = cands.some((c) => c.identity && r.identity && c.identity !== r.identity);
    out.push({ req: r, ident, cands, tested: tested.has(r.path), why: crossIdentity ? 'IDs seen under another identity' : `same ${ident.resource ?? ident.field ?? ident.type} identifier type` });
  }
  return out.sort((a, b) => Number(a.tested) - Number(b.tested)).slice(0, 8);
}
function suggestionsTable(list) {
  if (!list.length) return empty('No suggestions yet: browse pages that load the same resource with different IDs (e.g. two users or two orders).');
  return `<table><thead><tr><th>Endpoint</th><th>Baseline</th><th>Compare with</th><th>Why</th><th></th></tr></thead><tbody>${list.map((s, i) => `<tr><td class="mono">GET ${esc(templatePath(s.req.path))}</td><td class="mono">${esc(s.ident.masked)}</td><td class="mono">${s.cands.map((c) => esc(c.masked)).join(', ')}</td><td>${esc(s.why)} ${s.tested ? badge('tested before') : badge('new', 'ok')}</td><td><button class="sugprev" data-i="${i}">Preview</button></td></tr>`).join('')}</tbody></table>`;
}

// ---------- Check without login (missing authentication) ----------
// Candidates: successful GETs, one per endpoint template, API/JSON or ID-bearing first, never a URL
// whose credential parameter was redacted (it could not be replayed faithfully anyway).
function authCandidates() {
  const checked = new Set(S.reviews.filter((r) => r.kind === 'auth-check').flatMap((r) => r.endpoints ?? []));
  const seen = new Set(); const out = [];
  for (const r of S.requests) {
    if (r.method !== 'GET' || !(r.status >= 200 && r.status < 300) || /\[redacted\]|%5Bredacted%5D/i.test(r.url)) continue;
    const key = `${r.host}${templatePath(r.path)}`; if (seen.has(key)) continue; seen.add(key);
    const isApi = /json/i.test(r.contentType ?? '') || /\/api\//i.test(r.path);
    if (!isApi && !r.identifiers?.length) continue; // static pages are rarely worth checking
    const sensitive = S.signals.some((g) => g.endpoint === r.path);
    out.push({ req: r, score: (sensitive ? 4 : 0) + (r.identifiers?.length ? 2 : 0) + (isApi ? 1 : 0) - (checked.has(r.path) ? 10 : 0), sensitive, checked: checked.has(r.path) });
  }
  return out.sort((a, b) => b.score - a.score).slice(0, 15);
}
function authSection() {
  const c = ui.acands = authCandidates(); const res = ui.acResult;
  const label = { open: badge('responds without login', 'bad'), protected: badge('login required', 'ok'), 'baseline-failed': badge('could not test', 'warn'), inconclusive: badge('inconclusive', 'warn'), skipped: badge('skipped', 'warn'), error: badge('error', 'bad') };
  return `<h3>Check without login</h3><p class="pill">Sends each selected GET twice from your logged-in tab: once normally, once with no cookies. If private data still comes back, authentication is missing. Max 5 per run; nothing is sent before you approve.</p>` +
    (c.length ? `<div class="panel">${c.map((x, i) => `<label style="display:block"><input type="checkbox" class="acid" value="${x.req.id}" ${i < 5 && !x.checked ? 'checked' : ''}> <span class="mono">GET ${esc(templatePath(x.req.path))}</span> ${x.sensitive ? badge('sensitive data seen', 'bad') : ''} ${x.req.identifiers?.length ? badge('has IDs') : ''} ${x.checked ? badge('checked before') : ''}</label>`).join('')}<div class="row" style="margin-top:8px"><label><input type="checkbox" id="acok"> I approve sending these GET requests with and without cookies</label><select id="actab"></select><button class="primary" id="acrun">Approve &amp; check</button></div></div>` : empty('Capture some successful API GET requests first.')) +
    (res ? `<div class="panel">${res.results.map((x) => `<div class="row"><span class="mono">GET ${esc(x.endpoint)}</span> ${label[x.outcome] ?? ''} ${x.withStatus != null ? `<span class="pill">with session ${esc(x.withStatus)} · without ${esc(x.anonStatus ?? '—')}</span>` : ''}</div><div class="pill">${esc(x.note ?? '')}${x.findingId ? ' → finding created' : ''}</div>`).join('')}</div>` : '');
}

// ---------- Two-account IDOR test ----------
// Candidate baselines: GETs whose URL carries an identifier (so there is an object to try to reach
// across accounts), newest first, one per endpoint template. These are account A's own requests.
function crossCandidates() {
  const seen = new Set(); const out = [];
  for (const r of S.requests) {
    if (r.method !== 'GET' || /\[redacted\]|%5Bredacted%5D/i.test(r.url)) continue;
    const ident = S.identifiers.find((i) => r.identifiers?.some((x) => x.id === i.id) && /^(query\.|path\[)/.test(i.location));
    if (!ident) continue;
    const key = `${r.host}${templatePath(r.path)}`; if (seen.has(key)) continue; seen.add(key);
    out.push({ req: r, ident });
  }
  return out.slice(0, 15);
}
function crossSection() {
  const c = ui.xcands = crossCandidates(); const res = ui.xcResult;
  const label = { idor: badge('reached owner object', 'bad'), protected: badge('blocked (safe)', 'ok'), differs: badge('different data', 'warn'), 'baseline-failed': badge('owner request failed', 'warn'), inconclusive: badge('inconclusive', 'warn'), skipped: badge('skipped', 'warn'), error: badge('error', 'bad') };
  return `<h3>Two-account IDOR test</h3><p class="pill">Replays account A's own URLs (which contain A's IDs) from account B's session. If B gets back A's object, object-level authorization is missing. Sign in as account A in one tab and account B in another tab, <b>both while capturing</b> — BugTrail replays each tab with the cookies and session token it saw that tab use. GET only, max 5 per run, nothing sent before you approve.</p>` +
    (c.length ? `<div class="panel"><b>1. Pick account A's requests (the owner)</b>${c.map((x, i) => `<label style="display:block"><input type="checkbox" class="xcid" value="${x.req.id}" ${i < 3 ? 'checked' : ''}> <span class="mono">GET ${esc(templatePath(x.req.path))}</span> ${badge('id ' + x.ident.masked)} ${x.req.identity ? badge(x.req.identity) : ''}</label>`).join('')}
      <div class="row" style="margin-top:10px"><label>Owner tab (A) <select id="xcowner"></select></label><label>Attacker tab (B) <select id="xcattacker"></select></label></div>
      <div class="row"><label><input type="checkbox" id="xcok"> I approve sending account A's URLs from both sessions</label><button class="primary" id="xcrun">Approve &amp; test</button></div>
      <div class="pill">Label each session in Identities and pick the matching tab. The owner tab should be signed in as the account that owns these objects.</div></div>` : empty('Capture some GET requests that contain an identifier (e.g. open a user or order) while signed in as account A.')) +
    (res ? `<div class="panel"><b>${esc(res.owner)} (owner) → ${esc(res.attacker)} (attacker)</b>${res.results.map((x) => `<div class="row" style="margin-top:6px"><span class="mono">GET ${esc(x.endpoint)}</span> ${x.identifier ? badge('id ' + x.identifier) : ''} ${label[x.outcome] ?? ''} ${x.ownerStatus != null ? `<span class="pill">owner ${esc(x.ownerStatus)} · attacker ${esc(x.attackerStatus ?? '—')}</span>` : ''}</div><div class="pill">${esc(x.note ?? '')}${x.findingId ? ' → finding created' : ''}</div>`).join('')}</div>` : '');
}

// ---------- Getting-started checklist (Overview) ----------
function guideSteps() {
  const scoped = S.settings.scopes.some((x) => x.enabled);
  const since = S.capture.startedAt ?? 0;
  const capturedNow = S.requests.some((r) => (r.timestamp ?? 0) >= since);
  const open = S.findings.filter((f) => ['Potential', 'Needs Verification'].includes(f.status)).length;
  const sugN = suggestions().length;
  return [
    { done: scoped, title: 'Set scope', hint: 'Only in-scope hosts are captured.', action: `<select id="gs-host"><option value="">Pick host…</option></select><button id="gs-add">Add</button>` },
    { done: S.capture.active, title: 'Start capture', hint: 'Records in-scope tabs only.', action: `<button id="gs-start" class="primary" ${scoped ? '' : 'disabled'}>Start</button>` },
    { done: S.capture.active && capturedNow, title: 'Reload the target tab', hint: 'Reload any tab opened before capture.', action: `<button id="gs-reload" ${S.capture.active ? '' : 'disabled'}>Reload tabs</button>` },
    { done: S.identifiers.length >= 2, title: 'Browse the app', hint: 'Open a few records as each test account.', action: `<a href="#/Capture">Capture →</a>` },
    { done: S.reviews.length > 0, title: 'Run a test', hint: 'Review and approve a suggestion.', action: `<a href="#/Tests">Tests${sugN ? ` (${sugN})` : ''} →</a>` },
    { done: S.findings.length > 0 && !open, title: 'Verify findings', hint: 'Confirm each one, then set its status.', action: `<a href="#/Findings">Findings${open ? ` (${open})` : ''} →</a>` },
    { done: S.audit.some((a) => a.action === 'report-exported'), title: 'Export report', hint: 'HTML, Markdown or JSON — secrets redacted.', action: `<a href="#/Reports">Reports →</a>` },
  ];
}
function guidePanel() {
  if (S.settings.guideHidden) return `<div class="row"><button id="gs-show">Show quick start</button></div>`;
  const steps = guideSteps(); const done = steps.filter((s) => s.done).length; const next = steps.findIndex((s) => !s.done);
  const pct = Math.round((done / steps.length) * 100);
  return `<div class="panel guide">` +
    `<div class="guide-head"><b>Quick start</b><span class="sp"></span><span class="pill">${done}/${steps.length}</span><button id="gs-hide">Hide</button></div>` +
    `<div class="bar"><i style="width:${pct}%"></i></div>` +
    steps.map((s, i) => { const st = s.done ? 'done' : i === next ? 'active' : ''; return `<div class="step ${st}"><span class="n">${s.done ? '✓' : i + 1}</span><div><div class="t">${esc(s.title)}</div>${!s.done && i === next ? `<div class="h">${esc(s.hint)}</div>` : ''}</div><div class="act">${s.done ? '' : s.action}</div></div>`; }).join('') +
    `</div>`;
}

function header(title, extra = '') { return `<header class="top"><h2>${esc(title)}</h2><div class="row">${extra}${banner()}</div></header>`; }

function massAssignSection() {
  const writes = S.requests.filter((r) => ['POST', 'PUT', 'PATCH'].includes(r.method));
  const testers = S.identities.filter((i) => i.isTestAccount);
  const p = ui.maPlan, r = ui.maResult;
  return `<h3>Mass Assignment Review</h3><div class="panel pill">Sends real POST/PUT/PATCH requests — only to endpoints in scope, only with an identity explicitly marked "dedicated test account", and only after you tick approval. Never runs automatically.</div>` +
    (testers.length ? '' : `<div class="panel warnc">No identity is marked as a dedicated test account yet. Add one in Identities before running a test.</div>`) +
    `<div class="panel"><div class="row">${writes.length ? `<select id="mawreq"><option value="">Pick a captured request to prefill…</option>${writes.slice(0, 50).map((x) => `<option value="${x.id}">${esc(x.method)} ${esc(x.path)}</option>`).join('')}</select>` : ''}</div>` +
    `<div class="row"><input id="maurl" placeholder="https://target/api/profile" style="flex:2" value="${esc(p?.url ?? '')}"><select id="mamethod"><option ${p?.method === 'PUT' ? 'selected' : ''}>PUT</option><option ${!p || p.method === 'POST' ? 'selected' : ''}>POST</option><option ${p?.method === 'PATCH' ? 'selected' : ''}>PATCH</option></select></div>` +
    `<div class="row"><textarea id="mabase" placeholder='Base body you normally send, e.g. {"email":"user@example.com"}' style="flex:1">${esc(p ? JSON.stringify(p.baseBody) : '')}</textarea></div>` +
    `<div class="row"><input id="mafield2" placeholder="field e.g. roleid" value="${esc(p?.field ?? '')}" size="14"><input id="maval2" placeholder="value e.g. 2" value="${esc(p?.submittedValue ?? '')}" size="10"><select id="maidsel2"><option value="">Test identity…</option>${testers.map((t) => `<option value="${t.id}" ${p?.identity === t.label ? 'selected' : ''}>${esc(t.label)}</option>`).join('')}</select><button id="maprev2">Preview</button></div></div>` +
    (p ? `<div class="drawer"><b>Preview</b><dl><dt>Request</dt><dd class="mono">${esc(p.method)} ${esc(p.url)}</dd><dt>Base body</dt><dd><pre>${esc(JSON.stringify(p.baseBody, null, 2))}</pre></dd><dt>Added/changed property</dt><dd><span class="mono">${esc(p.field)}</span> = <span class="mono">${esc(JSON.stringify(p.submittedValue))}</span> ${typeof p.submittedValue !== 'string' ? `<span class="pill">(typed as ${typeof p.submittedValue}, from "${esc(p.submittedRaw)}")</span>` : ''} ${p.flaggedPrivilegeField ? badge('privilege-related field', 'warn') : ''}</dd><dt>Modified body (to be sent)</dt><dd><pre>${esc(JSON.stringify(p.modifiedBody, null, 2))}</pre></dd><dt>Scope</dt><dd>${p.inScope ? badge('in scope', 'ok') : badge('OUT OF SCOPE', 'bad')}</dd><dt>Identity</dt><dd>${esc(p.identity)}</dd></dl><div class="row"><label><input type="checkbox" id="maok1"> I confirm this is a dedicated test account</label><label><input type="checkbox" id="maok2"> I approve sending this exact request</label><select id="matab"></select><button class="primary danger" id="marun2" ${p.inScope ? '' : 'disabled'}>Send approved test request</button></div></div>` : '') +
    (r ? `<div class="panel"><b>Result</b> ${statusBadge(r.status)} ${r.accepted ? badge('accepted', 'warn') : badge('not accepted', 'ok')}<div class="pill">Returned value for "${esc(ui.maPlan?.field ?? '')}": <span class="mono">${esc(String(r.responseValueRedacted ?? '—'))}</span></div><div class="row"><input id="maverify" placeholder="GET url to verify persistence (optional)" style="flex:1"><select id="matab2"></select><button id="maverifybtn">Verify persistence</button></div>${ui.maVerify ? `<div class="pill">Persistence: ${ui.maVerify.persisted ? badge('confirmed persisted', 'bad') : badge('not persisted', 'ok')} (current value: <span class="mono">${esc(String(ui.maVerify.currentValueRedacted ?? '—'))}</span>)</div>` : ''}</div>` : '');
}
function privilegeSection() {
  const gets = S.requests.filter((r) => r.method === 'GET');
  const r = ui.priv;
  const kind = ui.pvKind ?? 'vertical';
  const rowHtml = (row, i) => `<div class="row"><input class="pvlabel" data-i="${i}" placeholder="${kind === 'vertical' ? `Identity ${i + 1} (ordered low → high)` : `Identity ${i + 1}`}" value="${esc(row.label)}" size="22"><select class="pvtab" data-i="${i}"></select>${ui.pvRows.length > 2 ? `<button class="danger" data-pvdel="${i}">Remove</button>` : ''}</div>`;
  return `<h3>Privilege Escalation Review</h3><div class="panel pill">Requests the SAME endpoint from every tab listed below, each already signed in as a different identity, then compares every ${kind === 'vertical' ? 'CONSECUTIVE pair in the order listed (regular → admin → super-admin, ...)' : 'pair (same nominal rank, different accounts)'}. Status code alone never produces a "Verified" finding. Up to 5 identities per run. <b>Tabs share one cookie jar per browser profile</b> — for a cookie-authenticated app, each identity needs its own browser profile or window, not just its own tab (see Settings → About).</div>` +
    `<div class="panel"><div class="row">${gets.length ? `<select id="pvreq"><option value="">Pick a captured GET to prefill the URL…</option>${gets.slice(0, 50).map((x) => `<option value="${esc(x.url)}">${esc(x.path)}</option>`).join('')}</select>` : ''}<select id="pvkind"><option value="vertical" ${kind === 'vertical' ? 'selected' : ''}>Vertical (ordered low → high privilege)</option><option value="horizontal" ${kind === 'horizontal' ? 'selected' : ''}>Horizontal (same-rank, different accounts)</option></select></div>` +
    `<div class="row"><input id="pvurl" placeholder="https://target/api/admin/users" style="flex:1" value="${esc(ui.pvUrl ?? '')}"></div>` +
    ui.pvRows.map(rowHtml).join('') +
    `<div class="row">${ui.pvRows.length < 5 ? '<button id="pvadd">+ Add identity</button>' : ''}</div>` +
    `<div class="row"><label><input type="checkbox" id="pvok"> I approve requesting this endpoint from every tab listed</label><button class="primary" id="pvrun">Compare</button></div></div>` +
    (r ? `<div class="panel"><b>Participants</b>: ${r.participants.map((p) => `${esc(p.label)} ${statusBadge(p.status)}`).join(' &nbsp;·&nbsp; ')}</div>` + r.results.map((x) => `<div class="panel"><b>${esc(x.lowIdentity)}</b> ${statusBadge(x.lowStatus)} vs <b>${esc(x.highIdentity)}</b> ${statusBadge(x.highStatus)}<div class="pill">${esc(x.finding.title)} — ${badge(x.finding.status, 'warn')}</div><div class="pill">${esc(x.finding.impact)}</div></div>`).join('') : '');
}

// ---------- Sub-tab navigation (used inside Capture and Tests) ----------
function subtabs(tabs, cur, attr) {
  return `<div class="subtabs">${tabs.map(([key, label]) => `<a class="${key === cur ? 'on' : ''}" data-${attr}="${key}">${esc(label)}</a>`).join('')}</div>`;
}

// ---------- Capture sub-pages: Traffic / Endpoints / Identifiers (bodies only, no page header) ----------
function trafficBody() {
  const q = ui.filter.traffic ?? '', m = ui.filter.method ?? '';
  const list = S.requests.filter((r) => (!m || r.method === m) && match([r.url, r.status, r.method, r.identity], q));
  const methods = [...new Set(S.requests.map((r) => r.method))];
  const d = ui.sel && S.requests.find((r) => r.id === ui.sel);
  return `<div class="row">${search('traffic', 'Search URL, status…')}<select data-f="method"><option value="">All methods</option>${methods.map((x) => `<option ${x === m ? 'selected' : ''}>${x}</option>`).join('')}</select></div>` +
    table(['Time', 'Method', 'URL', 'Status', 'Redirect', 'IDs'], list.slice(0, 300).map((r) => [when(r.timestamp), esc(r.method), `<span class="mono">${esc(r.path)}</span>`, statusBadge(r.status), r.redirect ? badge(`${r.redirect.originalStatus} → ${esc(r.redirect.location ?? '?')}`, 'warn') : '—', r.identifiers.length]), { onclick: true }) +
    (d ? `<div class="drawer"><b>${esc(d.method)} ${esc(d.url)}</b><dl><dt>Status</dt><dd>${d.status}</dd><dt>Content-Type</dt><dd>${esc(d.contentType ?? '—')}</dd><dt>Duration</dt><dd>${d.durationMs ?? '—'} ms</dd><dt>Identity</dt><dd>${esc(d.identity ?? '—')}</dd><dt>Query keys</dt><dd>${esc(d.queryKeys.join(', ') || '—')}</dd><dt>Body keys</dt><dd>${esc(d.bodyKeys.join(', ') || '—')}</dd>${d.redirect ? `<dt>Redirect (original)</dt><dd>${d.redirect.originalStatus} → ${esc(d.redirect.location)} · body: ${esc(d.redirect.inspectionStatus)}</dd>` : ''}<dt>Response headers (sanitized)</dt><dd><pre>${esc(JSON.stringify(d.responseHeaders, null, 2))}</pre></dd></dl></div>` : '');
}
function endpointsBody() {
  const list = EP.filter((e) => match([e.template, e.methods], ui.filter.ep));
  return `<div class="row">${search('ep', 'Search templates…')}</div>` + table(['Template', 'Methods', 'Requests', 'Statuses', 'Identifiers', 'Identities', 'Findings'], list.map((e) => [`<span class="mono">${esc(e.host)}${esc(e.template)}</span>`, esc(e.methods.join(', ')), e.observations, esc(e.statuses.join(', ')), e.identifiers.length, esc(e.identities.join(', ') || '—'), e.findingIds.length]));
}
function identifiersBody() {
  const t = ui.filter.idtype ?? '';
  const list = S.identifiers.filter((i) => (!t || i.type === t) && match([i.masked, i.field, i.endpoint, i.context], ui.filter.ids));
  const d = ui.sel && S.identifiers.find((i) => i.id === ui.sel);
  return `<div class="row">${search('ids', 'Search…')}<select data-f="idtype"><option value="">All types</option>${['uuid', 'numeric', 'objectid', 'opaque', 'slug'].map((x) => `<option ${x === t ? 'selected' : ''}>${x}</option>`).join('')}</select></div>` +
    table(['Value', 'Type', 'Field', 'Location', 'Endpoint', 'Method', 'Confidence', 'Resource'], list.slice(0, 300).map((i) => [`<span class="mono">${esc(i.masked)}</span>`, badge(i.type, i.type === 'uuid' ? 'ok' : ''), esc(i.field ?? '—'), esc(i.location), `<span class="mono">${esc(i.endpoint)}</span>`, esc(i.discoveryMethod), esc(i.confidence), i.resource ? badge(`${i.resource} · ${i.relationship}`, 'warn') : '—']), { onclick: true }) +
    (d ? (() => { const rels = REL.filter((r) => r.parentValue === d.value || r.childValue === d.value); return `<div class="drawer"><b>Provenance</b><dl><dt>Resource relationship</dt><dd>${esc(d.resource ?? 'unknown')} (${esc(d.relationship)}) ${esc(d.relationshipEvidence ?? '')}</dd><dt>Seen</dt><dd>${d.seen}×</dd>${d.sources.slice(0, 8).map((s) => `<dt>${when(s.t)}</dt><dd>${esc(s.method)} @ ${esc(s.location)} on <span class="mono">${esc(s.endpoint)}</span>${s.context ? ` — ${esc(s.context)}` : ''}${s.identity ? ` · ${esc(s.identity)}` : ''}</dd>`).join('')}</dl>${rels.length ? `<b>Ownership mapping</b><dl>${rels.map((r) => `<dt>${badge(r.status, r.status === 'observed' ? 'ok' : 'warn')}</dt><dd>${esc(r.parentType)} <span class="mono">${esc(maskId(r.parentValue ?? '—'))}</span> → ${esc(r.childType)} <span class="mono">${esc(maskId(r.childValue))}</span><br><span class="pill">${esc(r.evidence)}</span></dd>`).join('')}</dl>` : '<p class="pill">No relationship evidence yet (status is never auto-confirmed — only observed co-occurrence or an inferred context hint).</p>'}</div>`; })() : '');
}

// ---------- Test identities + credentials (shown inside Settings) ----------
function identitiesSection() {
  const c = ui.credPreview;
  return `<h3>Test identities</h3><div class="grid2"><div class="panel"><b>Add test identity</b><div class="row" style="margin-top:8px"><input type="text" id="idl" placeholder="Label (Account A)"><input type="text" id="idr" placeholder="Role (regular, admin)"></div><div class="row"><input type="text" id="idn" placeholder="Notes" style="flex:1"></div><div class="row"><label><input type="checkbox" id="idtest"> Dedicated test account <span class="pill">(required for Mass Assignment)</span></label><button class="primary" id="idsave">Save</button></div></div><div class="panel"><b>Active capture identity</b><div class="row" style="margin-top:8px"><select id="idactive"><option value="">None</option>${S.identities.map((i) => `<option ${S.capture.activeIdentity === i.label ? 'selected' : ''}>${esc(i.label)}</option>`).join('')}</select><span class="pill">New requests are tagged with this label.</span></div></div></div>` +
    (S.identities.length ? table(['Label', 'Role', 'Test account', 'Notes', 'Observed', ''], S.identities.map((i) => [esc(i.label), esc(i.role || '—'), i.isTestAccount ? badge('yes', 'ok') : '—', esc(i.notes || '—'), S.identifiers.filter((x) => x.identity === i.label).length, `<button class="danger" data-del="${i.id}">Delete</button>`])) : '') +
    `<h3>Credential Test Manager</h3><div class="panel"><p class="pill">Import authorized test accounts (CSV: label,username,password · TXT: username:password). Passwords are validated then discarded — never stored, shown or exported.</p><div class="row"><input type="file" id="credfile" accept=".csv,.txt"><button id="credprev">Preview</button><button class="primary" id="credcommit" ${c && c.valid ? '' : 'disabled'}>Import ${c ? c.valid : 0} valid</button></div><textarea id="credtext" placeholder="Or paste records here"></textarea>${c ? `<p>${c.valid} valid · ${c.invalid} invalid · ${c.duplicates} duplicate</p>` + table(['Line', 'Label', 'Username', 'Password', 'State'], c.preview.map((p) => [p.line, esc(p.label), esc(p.username), esc(p.password), badge(p.state, p.state === 'valid' ? 'ok' : 'warn')])) : ''}</div>` +
    (S.credentials.length ? table(['Label', 'Username', 'Password', ''], S.credentials.map((x) => [esc(x.label), esc(x.username), '••••••••', `<button class="danger" data-delcred="${x.id}">Remove</button>`])) : '');
}

// ---------- ID comparison (Auto Review) + passive mass-assignment observations ----------
function idComparisonSection() {
  const gets = S.requests.filter((r) => r.method === 'GET' && r.identifiers.some((i) => /^(query|path)/.test(i.location)));
  const sel = ui.sel && gets.find((r) => r.id === ui.sel);
  const selIdent = sel && S.identifiers.find((i) => sel.identifiers.some((x) => x.id === i.id) && /^(query|path)/.test(i.location));
  const cands = selIdent ? S.identifiers.filter((i) => i.value !== selIdent.value && ['uuid', 'numeric', 'slug', 'objectid', 'opaque'].includes(i.type)).slice(0, 40) : [];
  const p = ui.plan, r = ui.runResult;
  return `<h3>Suggested tests</h3><p class="pill">Built from identifiers already observed. "Preview" fills in steps 1–3; nothing is sent until you pick a tab, tick approval and run.</p>` + suggestionsTable(ui.sug = suggestions()) +
    `<h3>1. Choose baseline request</h3>` + (gets.length ? `<select id="rvreq" style="max-width:100%"><option value="">Select…</option>${gets.slice(0, 100).map((x) => `<option value="${x.id}" ${x.id === ui.sel ? 'selected' : ''}>${esc(x.path)} — ${esc(x.identifiers.map((i) => maskId(S.identifiers.find((z) => z.id === i.id)?.value ?? '')).join(', '))}</option>`).join('')}</select>` : empty('Capture GET requests that contain an identifier first.')) +
    (sel ? `<h3>2. Choose observed identifiers to compare (max ${S.settings.autoReview.maxPerRun})</h3><div class="panel">${cands.length ? cands.map((c) => `<label style="display:block"><input type="checkbox" class="rvid" value="${esc(c.value)}"> <span class="mono">${esc(c.masked)}</span> ${badge(c.type)} ${esc(c.field ?? '')} ${c.identity ? badge(c.identity) : ''}</label>`).join('') : '<span class="pill">No other observed identifiers.</span>'}</div><div class="row"><button id="rvprev">Preview comparison</button></div>` : '') +
    (p ? `<div class="drawer"><b>3. Review plan</b><dl><dt>Target endpoint</dt><dd class="mono">${esc(p.endpoint)}</dd><dt>Method</dt><dd>${p.method}</dd><dt>Original identifier</dt><dd class="mono">${esc(p.original.masked)} (${esc(p.original.identity ?? 'unknown identity')})</dd><dt>Proposed identifiers</dt><dd>${p.comparisons.map((c) => `<span class="mono">${esc(maskId(c.newValue))}</span> → ${esc(c.identity ?? 'owner not established')} ${c.scope ? badge('in scope', 'ok') : badge('OUT OF SCOPE', 'bad')}`).join('<br>')}</dd><dt>Comparisons</dt><dd>${p.count} · runs used ${p.runsInWindow}/${p.maxRuns}</dd><dt>Expected</dt><dd>${esc(p.expected)}</dd><dt>Potential impact</dt><dd>${esc(p.impact)}</dd></dl><div class="row"><label><input type="checkbox" id="rvok"> I approve this read-only comparison</label><select id="rvtab"></select><button class="primary" id="rvrun" ${p.allInScope ? '' : 'disabled'}>Approve &amp; run</button></div></div>` : '') +
    (r ? `<h3>Results</h3>` + r.results.map((x) => x.error ? `<div class="panel err">${esc(x.newValue)}: ${esc(x.error)}</div>` : `<div class="panel"><b class="mono">${esc(x.maskedNew)}</b> ${statusBadge(x.status)} · ${x.diff.changes.length} change(s) ${x.redirect ? badge(`redirect ${x.redirect.originalStatus} · ${x.redirect.inspectionStatus}`, 'warn') : ''}${x.diff.changes.slice(0, 8).map((c) => `<div class="pill">• ${esc(c.kind)} ${esc(c.field ?? c.detail ?? '')} — ${esc(c.matters)}</div>`).join('')}${x.notes.map((n) => `<div class="pill">ℹ ${esc(n)}</div>`).join('')}${x.findings.length ? `<div class="warnc">${x.findings.length} potential finding(s) created</div>` : ''}</div>`).join('') : '');
}
function massAssignPassive() {
  return `<h3>Passive observations</h3><p class="pill">Privilege-related fields seen in captured traffic (no requests sent).</p>` + table(['Time', 'Endpoint', 'Field', 'Sent by client', 'Returned', 'Value', 'Review'], S.privilege.map((o) => [when(o.t), `<span class="mono">${esc(o.method)} ${esc(o.endpoint)}</span>`, esc(o.field), o.submittedByClient ? badge('yes', 'warn') : 'no', o.returnedByServer ? 'yes' : 'no', esc(o.value ?? '—'), badge(o.reviewStatus, 'warn')])) +
    `<div class="panel"><b>Record a test result from outside the extension</b><p class="pill">If you ran a Mass Assignment test some other way you can still log the outcome here for reporting.</p><div class="row"><input id="maep" placeholder="/api/profile"><select id="mam"><option>POST</option><option>PUT</option><option>PATCH</option></select><input id="mafield" placeholder="roleid" size="10"><input id="maorig" placeholder="original" size="8"><input id="masub" placeholder="submitted" size="8"><input id="mares" placeholder="response value" size="10"></div><div class="row"><label><input type="checkbox" id="maacc"> server accepted</label><label><input type="checkbox" id="mapers"> persistence verified</label><input id="maid" placeholder="test identity"><button id="marec">Record result</button></div></div>`;
}

const views = {
  Overview() {
    const t = S.settings.scopes.filter((s) => s.enabled).map((s) => s.hostname + (s.includeSubdomains ? ' (+sub)' : ''));
    const rows = EP.slice().sort((a, b) => (b.last ?? 0) - (a.last ?? 0)).slice(0, 10);
    return header('Overview', `<button class="primary" id="toggle">${S.capture.active ? 'Stop capture' : 'Start capture'}</button>`) +
      guidePanel() +
      `<div class="cards"><div class="card"><b>${S.requests.length}</b><span>Observed requests</span></div><div class="card"><b>${EP.length}</b><span>Endpoint templates</span></div><div class="card"><b>${S.identifiers.length}</b><span>Candidate identifiers</span></div><div class="card"><b>${needs().length}</b><span>Findings needing review</span></div></div>` +
      `<div class="panel"><dl><dt>Current target</dt><dd>${esc(t[0] ?? 'Not configured')}</dd><dt>Current scope</dt><dd>${t.length ? esc(t.join(', ')) : `<span class="warnc">No scope — add one in Settings → Scope</span>`}</dd></dl></div><h3>Recent endpoints</h3>` +
      table(['Endpoint', 'Method', 'Last Status', 'Observations', 'Candidate IDs', 'Review Status'], rows.map((e) => [`<span class="mono">${esc(e.template)}</span>`, esc(e.methods.join(', ')), statusBadge(e.lastStatus), e.observations, e.identifiers.length, badge(e.reviewStatus, e.reviewStatus === 'needs-review' ? 'warn' : '')])) +
      `<h3>Sensitive data signals (${S.signals.length})</h3><p class="pill">Passwords, API keys, tokens and emails seen in responses during capture. Values are redacted. A signal is not a finding: confirm who the data belongs to (run a test) before reporting it.</p>` +
      (S.signals.length ? table(['Time', 'Endpoint', 'Category', 'Field', 'Value', 'Confidence', 'Identity'], S.signals.slice(0, 50).map((g) => [when(g.t), `<span class="mono">${esc(g.endpoint)}</span>`, badge(g.category, g.category === 'email' ? '' : 'bad'), `<span class="mono">${esc(g.field)}</span>`, `<span class="mono">${esc(g.fullValue ?? g.redacted)}</span>`, esc(g.confidence), esc(g.identity ?? '—')])) : empty('No sensitive values observed yet.'));
  },
  Capture() {
    const sub = ui.capTab ?? 'Traffic';
    const body = sub === 'Endpoints' ? endpointsBody() : sub === 'Identifiers' ? identifiersBody() : trafficBody();
    return header('Capture', `<button class="primary" id="toggle">${S.capture.active ? 'Stop capture' : 'Start capture'}</button>`) +
      subtabs([['Traffic', `Traffic (${S.requests.length})`], ['Endpoints', `Endpoints (${EP.length})`], ['Identifiers', `Identifiers (${S.identifiers.length})`]], sub, 'captab') +
      body;
  },
  Tests() {
    const sub = ui.testTab ?? 'two-account';
    const sugN = suggestions().length;
    const parts = { 'idor': idComparisonSection, 'two-account': crossSection, 'nologin': authSection, 'massassign': () => massAssignSection() + massAssignPassive(), 'privilege': privilegeSection };
    return header('Tests') +
      `<div class="panel pill">Every test needs your explicit approval and only touches in-scope hosts. GET comparisons: max ${S.settings.autoReview.maxPerRun} per run, ${S.settings.autoReview.maxRunsPer30m} runs / 30 min. No identifier is ever guessed.</div>` +
      subtabs([['two-account', 'Two-account IDOR'], ['idor', `ID comparison${sugN ? ` (${sugN})` : ''}`], ['nologin', 'Check without login'], ['massassign', 'Mass assignment'], ['privilege', 'Privilege']], sub, 'testtab') +
      (parts[sub] ?? parts['two-account'])();
  },
  Findings() {
    const st = ui.filter.fst ?? ''; const cat = ui.filter.fcat ?? '';
    const list = findingList();
    const d = ui.sel && S.findings.find((f) => f.id === ui.sel);
    const open = S.findings.filter((f) => ['Potential', 'Needs Verification', 'Verified'].includes(f.status));
    const counts = SEVERITIES.map((s) => [s, open.filter((f) => f.severity === s).length]).filter(([, n]) => n);
    const cats = [...new Set(S.findings.map((f) => f.category))].sort();
    return header('Findings', search('fq', 'Search findings…') + `<select data-f="fst"><option value="">All statuses</option>${STATUSES.map((x) => `<option ${x === st ? 'selected' : ''}>${x}</option>`).join('')}</select><select data-f="fcat"><option value="">All categories</option>${cats.map((x) => `<option ${x === cat ? 'selected' : ''}>${esc(x)}</option>`).join('')}</select>`) +
      (S.findings.length ? `<div class="panel"><div class="row" style="justify-content:space-between"><div class="row">${counts.length ? counts.map(([s, n]) => `${sevBadge(s)} <b>${n}</b>`).join(' &nbsp; ') : '<span class="pill">No open findings.</span>'}</div><div class="row"><a href="#/Reports">📄 Create report</a><button id="export-findings-btn">📥 Export (JSON)</button></div></div><div class="pill">Sorted by severity. Every finding starts as <b>Potential</b>: confirm it, then set Verified or False Positive. Passive checks only observe traffic; Auto Review, Check without login and Mass Assignment results come from requests you approved.</div></div>` : '') +
      table(['Severity', 'Title', 'Category', 'Endpoint', 'Source', 'Status'], list.map((f) => [sevBadge(f.severity), esc(f.title) + (f.occurrences > 1 ? ` <span class="pill">×${f.occurrences}</span>` : ''), esc(f.category), `<span class="mono">${esc(f.method ?? '')} ${esc(f.endpoint ?? '')}</span>`, badge(findingSource(f)), badge(f.status, f.status === 'Verified' ? 'bad' : ['False Positive', 'Fixed', 'Accepted Risk'].includes(f.status) ? 'ok' : 'warn')]), { onclick: true }) +
      (d ? `<div class="drawer"><b>${esc(d.title)}</b><dl><dt>Severity / confidence</dt><dd>${sevBadge(d.severity)} confidence ${esc(d.confidence ?? '—')}</dd><dt>Source</dt><dd>${esc(findingSource(d))}${d.occurrences > 1 ? ` · seen ${d.occurrences} times` : ''}</dd><dt>OWASP</dt><dd>${owaspFor(d.category).map(esc).join('<br>') || '—'}</dd><dt>Identities</dt><dd>${esc(d.sourceIdentity ?? '—')} → ${esc(d.targetIdentity ?? '—')}</dd><dt>Identifier</dt><dd class="mono">${esc(maskId(d.originalIdentifier ?? ''))} → ${esc(maskId(d.modifiedIdentifier ?? ''))}</dd>${d.redirect ? `<dt>Redirect</dt><dd>original ${d.redirect.originalStatus}, Location ${esc(d.redirect.location)}, body ${esc(d.redirect.inspectionStatus)}</dd>` : ''}<dt>Impact</dt><dd>${esc(d.impact)}</dd><dt>Sensitive values found <span class="pill">shown here, redacted in reports</span></dt><dd>${(d.sensitiveSignals ?? []).map((s) => `${esc(s.category)} @ ${esc(s.field)} (${esc(s.where)}): <span class="mono">${esc(s.fullValue ?? s.redacted)}</span>`).join('<br>') || '—'}</dd><dt>Semantic diff</dt><dd>${(d.semanticDiff ?? []).slice(0, 10).map((c) => `${esc(c.kind)} ${esc(c.field ?? c.detail ?? '')} — ${esc(c.matters)}`).join('<br>') || '—'}</dd>${d.evidence ? `<dt>Evidence</dt><dd><pre>${esc(JSON.stringify(d.evidence, null, 2))}</pre></dd>` : ''}<dt>Reproduction</dt><dd>${(d.reproduction ?? []).map((x, i) => `${i + 1}. ${esc(x)}`).join('<br>')}</dd><dt>Remediation</dt><dd>${esc(d.remediation ?? '')}</dd></dl><div class="row"><label>Status <select id="fstatus">${['Potential', 'Needs Verification', 'Verified', 'False Positive', 'Accepted Risk', 'Fixed'].map((x) => `<option ${x === d.status ? 'selected' : ''}>${x}</option>`).join('')}</select></label>${d.requestRefs?.baselineRequestId ? `<button class="primary" id="retest-finding">🔁 Re-test in Auto Review</button>` : ''}</div></div>` : '');
  },
  Reports() {
    const fmt = ui.rfmt ?? 'html';
    const list = [...S.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
    return header('Reports') + (S.findings.length ? `<div class="panel"><div class="row"><select id="rfmt">${[['html', 'HTML report (print to PDF)'], ['md', 'Markdown'], ['json', 'JSON (for tools)']].map(([v, l]) => `<option value="${v}" ${v === fmt ? 'selected' : ''}>${l}</option>`).join('')}</select><button id="rprev">Preview</button><button class="primary" id="rdl">Download</button><button id="rall">Select all</button><button id="rnone">Select none</button></div>
      <p class="pill">The report includes an executive summary, a severity overview, OWASP mapping and steps to reproduce for each finding. False positives are unticked by default.</p>${list.map((f) => `<label style="display:block"><input type="checkbox" class="rsel" value="${f.id}" ${f.status === 'False Positive' ? '' : 'checked'}> ${sevBadge(f.severity)} ${esc(f.title)} ${badge(f.status, f.status === 'Verified' ? 'bad' : 'warn')}</label>`).join('')}</div>${ui.report ? (ui.reportFmt === 'html' ? `<iframe id="rframe" sandbox="" style="width:100%;height:70vh;border:1px solid var(--line,#2f343c);border-radius:6px;background:#fff"></iframe>` : `<pre>${esc(ui.report)}</pre>`) : ''}<p class="pill">Exports redact passwords, API keys, tokens, cookies and authorization headers. Potential findings are labelled as unverified.</p>` : empty('No findings to report yet.'));
  },
  Settings() {
    const se = S.settings;
    return header('Settings') + `<h3>Scope</h3><div class="panel"><div class="row"><input id="sc" type="text" placeholder="host e.g. lab.example.com" value="${esc(se.scopes[0]?.hostname ?? '')}"><label><input type="checkbox" id="scsub" ${se.scopes[0]?.includeSubdomains ? 'checked' : ''}> include subdomains</label><input id="scex" type="text" placeholder="excluded host (optional)" value="${esc(se.excluded[0]?.hostname ?? '')}"><button class="primary" id="scsave">Save scope</button></div><div class="pill">Requests outside scope are never recorded or sent; unparsable URLs are treated as out of scope.</div></div>` +
      identitiesSection() +
      `<h3>Capture</h3><div class="panel"><div class="row"><label>Max stored requests <input type="number" id="smax" value="${se.maxRequests}" min="100" max="10000"></label><label>Data retention (days, 0 = keep forever) <input type="number" id="sret" value="${se.retentionDays}" min="0" max="365"></label></div><div class="pill">Request/response metadata and audit history older than the retention window is pruned automatically. Findings, identities and identifiers are curated results and are never auto-deleted.</div><div class="row" style="margin-top:10px"><label><input type="checkbox" id="spassive" ${se.passiveChecks !== false ? 'checked' : ''}> Passive security checks</label></div><div class="pill">While capturing, flags missing security headers (CSP, HSTS, anti-clickjacking, nosniff), weak cookie flags, risky CORS settings, tokens in URLs, verbose error messages and version banners. Observation only — no requests are sent. Each issue becomes one finding per host/endpoint.</div></div>` +
      `<h3>Response Inspection</h3><div class="panel"><div class="row"><label><input type="checkbox" id="shook" ${se.pageHookEnabled ? 'checked' : ''}> Passive response-body inspection</label></div><div class="pill">Reads the real body of the page's own same-origin fetch()/XHR calls (Chrome and Firefox) to find sensitive data, response-side privilege fields and response-JSON identifiers. It does not change what the page sends or receives, and it cannot see an original redirect response — browsers never expose that to page scripts.</div>` +
      `<div class="row" style="margin-top:10px"><label><input type="checkbox" id="sdbg" ${se.enhancedInspection ? 'checked' : ''} ${DBG || se.enhancedInspection ? '' : 'disabled'}> Enhanced redirect inspection ${DBG ? '' : badge('Chrome only — unavailable here', 'warn')}</label> ${!se.enhancedInspection ? '<button id="sdbgreq">Grant debugger permission</button>' : ''}</div><div class="pill">Uses Chrome's debugger API (CDP) during an explicitly-run Review action (never passively) to read a 3xx response's <b>real status code and Location header</b> — an improvement over the opaque result page scripts normally get. Tested and confirmed it <b>cannot</b> retrieve the original redirect's body: Chrome's network stack does not buffer it (see evidence/CDP-REDIRECT-BODY-FINDING.md). That body stays reported as "not inspected" either way. Chrome will show its own "started debugging this browser" notice while attached; that cannot be hidden. Firefox has no equivalent extension API, so this toggle is unavailable there.</div></div>` +
      `<h3>Auto Review</h3><div class="panel"><div class="row"><label>Comparisons per run <input type="number" id="sapr" value="${se.autoReview.maxPerRun}" min="1" max="5"></label><label>Runs per 30 min <input type="number" id="sapw" value="${se.autoReview.maxRunsPer30m}" min="1" max="10"></label></div><div class="pill">Allowed methods: GET only for ID comparison. Mass Assignment and Privilege Escalation Review send other methods only with explicit per-run approval. Explicit approval is always required; redirects are never auto-followed by the review engine.</div></div>` +
      `<h3>Export for proxy tools</h3><div class="panel"><div class="row"><button id="export-har" class="primary">📥 Export as HAR</button><button id="export-burp" class="primary">📥 Export to Burp</button><button id="export-postman" class="primary">📥 Export to Postman</button></div><div class="pill">Exports the captured traffic log: URLs, methods, status codes and (redacted) response headers. Request headers, cookies and bodies are never stored, so they are not in these files. To see full traffic in Burp/ZAP, set the browser's proxy to the tool (e.g. 127.0.0.1:8080) — an extension cannot route requests through a proxy by itself.</div></div>` +
      `<h3>Privacy</h3><div class="panel"><div class="pill">Local storage only (extension storage, never synced or sent anywhere). Discovered secrets (passwords, API keys, tokens) are shown in full in the workspace so you can verify and use them, and are stored locally. They are always <b>redacted in exported reports</b> (HTML, Markdown, JSON) and in the audit log, so a report is safe to share. Cookies and authorization headers are never stored.</div><div class="row" style="margin-top:8px"><button class="danger" id="clear">Delete all local data</button></div></div>` +
      `<h3>Interface</h3><div class="panel"><div class="row"><label>Theme <select id="sth"><option ${se.theme === 'dark' ? 'selected' : ''}>dark</option><option ${se.theme === 'light' ? 'selected' : ''}>light</option></select></label><label>Density <select id="sde"><option ${se.density === 'comfortable' ? 'selected' : ''}>comfortable</option><option ${se.density === 'compact' ? 'selected' : ''}>compact</option></select></label></div></div>` +
      `<h3>About</h3><div class="panel"><dl><dt>Version</dt><dd>${esc(api.runtime.getManifest().version)}</dd><dt>Browsers</dt><dd>Chrome/Edge (MV3). A Firefox build is not included in this package.</dd><dt>Debugger-based inspection</dt><dd>${DBG ? 'Available in this browser (Chrome/Chromium).' : 'Not available in this browser.'}</dd><dt>Limitations</dt><dd>webRequest-level passive capture never sees response bodies (Chrome or Firefox). The page-hook sees real fetch()/XHR bodies but, like any page script, cannot see an original 3xx body or follow-redirect decision — only the debugger-based Review action (Chrome-only, opt-in) can. Binary responses are recorded as metadata only (no text body to scan).</dd></dl></div><h3>Audit log</h3>` +
      table(['Time', 'Action', 'Detail', 'Allowed'], S.audit.slice(0, 50).map((a) => [when(a.t), esc(a.action), esc(a.detail), a.allowed ? badge('yes', 'ok') : badge('blocked', 'bad')]));
  },
};

function renderNav() { $('#nav').innerHTML = `<h1>BugTrail<small>Authorized testing</small></h1>` + PAGES.map((p) => `<a href="#/${encodeURIComponent(p)}" class="${p === page() ? 'on' : ''}">${p}${p === 'Findings' && needs().length ? `<span class="pill">${needs().length}</span>` : ''}</a>`).join(''); }
async function render() {
  const p = PAGES.includes(page()) ? page() : 'Overview';
  try { if (!S) await load(); $('#main').innerHTML = views[p](); renderNav(); wire(p); } catch (e) { $('#main').innerHTML = `<div class="empty err">Error: ${esc(e.message)}</div>`; }
}
async function act(fn, ok) { try { await fn(); if (ok) toast(ok); await load(); render(); } catch (e) { toast(e.message, 'err'); } }
function wire(p) {
  const main = $('#main');
  main.querySelectorAll('[data-f]').forEach((el) => el.addEventListener(el.tagName === 'SELECT' ? 'change' : 'input', () => { ui.filter[el.dataset.f] = el.value; const pos = el.selectionStart; render().then(() => { const n = $(`[data-f="${el.dataset.f}"]`); if (n && n.tagName === 'INPUT') { n.focus(); try { n.setSelectionRange(pos, pos); } catch { /* */ } } }); }));
  // Row-click → detail drawer. On Capture it depends on which sub-tab is showing.
  const capRows = () => ui.capTab === 'Identifiers'
    ? S.identifiers.filter((i) => (!ui.filter.idtype || i.type === ui.filter.idtype) && match([i.masked, i.field, i.endpoint, i.context], ui.filter.ids)).slice(0, 300)
    : ui.capTab === 'Endpoints' ? null
    : S.requests.filter((r) => (!ui.filter.method || r.method === ui.filter.method) && match([r.url, r.status, r.method, r.identity], ui.filter.traffic ?? '')).slice(0, 300);
  const rowsSrc = p === 'Capture' ? capRows : p === 'Findings' ? findingList : null;
  if (rowsSrc) main.querySelectorAll('tbody tr.click').forEach((tr) => tr.addEventListener('click', () => { ui.sel = rowsSrc()?.[+tr.dataset.i]?.id; render(); }));
  // Sub-tab switches
  main.querySelectorAll('[data-captab]').forEach((a) => a.addEventListener('click', (e) => { e.preventDefault(); ui.capTab = a.dataset.captab; ui.sel = null; render(); }));
  main.querySelectorAll('[data-testtab]').forEach((a) => a.addEventListener('click', (e) => { e.preventDefault(); ui.testTab = a.dataset.testtab; ui.sel = null; ui.plan = null; ui.runResult = null; render(); }));
  const on = (id, ev, fn) => { const n = $(id); if (n) n.addEventListener(ev, fn); };
  on('#toggle', 'click', () => act(() => call(S.capture.active ? 'STOP_CAPTURE' : 'START_CAPTURE'), S.capture.active ? 'Capture stopped' : 'Capture started'));
  on('#idsave', 'click', () => act(() => call('SAVE_IDENTITY', { identity: { label: $('#idl').value, role: $('#idr').value, notes: $('#idn').value, isTestAccount: $('#idtest').checked } }), 'Identity saved'));
  on('#idactive', 'change', (e) => act(() => call('SET_ACTIVE_IDENTITY', { label: e.target.value })));
  main.querySelectorAll('[data-del]').forEach((b) => b.addEventListener('click', () => act(() => call('DELETE_IDENTITY', { id: b.dataset.del }), 'Identity deleted')));
  main.querySelectorAll('[data-delcred]').forEach((b) => b.addEventListener('click', () => act(() => call('DELETE_CREDENTIAL', { id: b.dataset.delcred }), 'Removed')));
  const credText = async () => { const f = $('#credfile').files[0]; return f ? { text: await f.text(), filename: f.name } : { text: $('#credtext').value, filename: '' }; };
  on('#credprev', 'click', async () => { try { ui.credPreview = await call('IMPORT_CREDENTIALS', await credText()); render(); } catch (e) { toast(e.message, 'err'); } });
  on('#credcommit', 'click', () => act(async () => { await call('IMPORT_CREDENTIALS', { ...(await credText()), commit: true }); ui.credPreview = null; }, 'Imported (passwords discarded)'));
  main.querySelectorAll('.sugprev').forEach((b) => b.addEventListener('click', async () => {
    const s = ui.sug?.[+b.dataset.i]; if (!s) return;
    const ids = s.cands.map((c) => c.value);
    try { ui.sel = s.req.id; ui.runResult = null; ui.plan = await call('REVIEW_PREVIEW', { requestId: s.req.id, newIds: ids }); ui.plan._ids = ids; await render(); $('#rvok')?.scrollIntoView({ behavior: 'smooth', block: 'center' }); } catch (e) { toast(e.message, 'err'); }
  }));
  // Check without login
  if ($('#actab')) inScopeTabs().then((tabs) => { $('#actab').innerHTML = tabs.length ? tabs.map((t) => `<option value="${t.id}">${esc(new URL(t.url).host)} — ${esc((t.title ?? '').slice(0, 24))}</option>`).join('') : '<option value="">No in-scope tab open</option>'; });
  on('#acrun', 'click', () => {
    const ids = [...main.querySelectorAll('.acid:checked')].map((x) => x.value);
    if (!ids.length) return toast('Select at least one endpoint', 'err');
    if (ids.length > 5) return toast('Select at most 5 endpoints per run', 'err');
    if (!$('#acok').checked) return toast('Tick the approval box first', 'err');
    if (!$('#actab').value) return toast('Open the target site (logged in) in a tab first', 'err');
    act(async () => { ui.acResult = await call('AUTH_CHECK_RUN', { requestIds: ids, approved: true, tabId: Number($('#actab').value) }); }, 'Check finished');
  });
  // Two-account IDOR test
  if ($('#xcowner')) inScopeTabs().then((tabs) => {
    const opts = (sel) => tabs.length ? tabs.map((t, i) => `<option value="${t.id}" ${i === sel ? 'selected' : ''}>${esc(new URL(t.url).host)} — ${esc((t.title ?? '').slice(0, 28))}</option>`).join('') : '<option value="">No in-scope tab open</option>';
    $('#xcowner').innerHTML = opts(0); $('#xcattacker').innerHTML = opts(tabs.length > 1 ? 1 : 0);
  });
  on('#xcrun', 'click', () => {
    const ids = [...main.querySelectorAll('.xcid:checked')].map((x) => x.value);
    if (!ids.length) return toast('Select at least one of account A\'s requests', 'err');
    if (ids.length > 5) return toast('Select at most 5 requests per run', 'err');
    if (!$('#xcok').checked) return toast('Tick the approval box first', 'err');
    const ownerTabId = Number($('#xcowner').value); const attackerTabId = Number($('#xcattacker').value);
    if (!$('#xcowner').value || !$('#xcattacker').value) return toast('Open each account in a tab (separate browser profiles) and pick both', 'err');
    if (ownerTabId === attackerTabId) return toast('Pick two different tabs — one per account', 'err');
    const lbl = (sel) => sel.selectedOptions[0]?.text?.split(' — ')[0];
    act(async () => { ui.xcResult = await call('CROSS_ACCOUNT_RUN', { requestIds: ids, approved: true, ownerTabId, attackerTabId, ownerLabel: lbl($('#xcowner')), attackerLabel: lbl($('#xcattacker')) }); }, 'Two-account test finished');
  });
  // Getting-started checklist actions
  if ($('#gs-host')) api.tabs.query({}).then((tabs) => {
    const have = new Set(S.settings.scopes.map((x) => x.hostname));
    const hosts = [...new Set(tabs.map((t) => { try { const u = new URL(t.url); return /^https?:$/.test(u.protocol) ? u.hostname : null; } catch { return null; } }).filter((h) => h && !have.has(h)))];
    $('#gs-host').insertAdjacentHTML('beforeend', hosts.map((h) => `<option>${esc(h)}</option>`).join(''));
  });
  on('#gs-add', 'click', () => { const h = $('#gs-host').value; if (!h) return toast('Open the target site in a tab, then pick its host', 'err'); act(() => call('SAVE_SCOPE', { scopes: [...S.settings.scopes, { hostname: h, includeSubdomains: false, enabled: true }], excluded: S.settings.excluded }), `${h} added to scope`); });
  on('#gs-start', 'click', () => act(() => call('START_CAPTURE'), 'Capture started — now reload the target tab'));
  on('#gs-reload', 'click', async () => { const tabs = await inScopeTabs(); if (!tabs.length) return toast('No open tab matches the scope', 'err'); await Promise.all(tabs.map((t) => api.tabs.reload(t.id))); toast(`Reloaded ${tabs.length} tab(s)`); });
  on('#gs-hide', 'click', () => act(() => call('SET_SETTINGS', { patch: { guideHidden: true } })));
  on('#gs-show', 'click', () => act(() => call('SET_SETTINGS', { patch: { guideHidden: false } })));
  on('#rvreq', 'change', (e) => { ui.sel = e.target.value || null; ui.plan = null; ui.runResult = null; render(); });
  on('#rvprev', 'click', async () => { const ids = [...main.querySelectorAll('.rvid:checked')].map((x) => x.value); try { ui.plan = await call('REVIEW_PREVIEW', { requestId: ui.sel, newIds: ids }); ui.plan._ids = ids; render(); } catch (e) { toast(e.message, 'err'); } });
  const tabSel = $('#rvtab'); if (tabSel) api.tabs.query({}).then((tabs) => { const hosts = S.settings.scopes.map((s) => s.hostname); const ok = tabs.filter((t) => { try { return hosts.includes(new URL(t.url).hostname); } catch { return false; } }); tabSel.innerHTML = ok.length ? ok.map((t) => `<option value="${t.id}">${esc(new URL(t.url).host)} — ${esc((t.title ?? '').slice(0, 30))}</option>`).join('') : '<option value="">No in-scope tab open</option>'; });
  on('#rvrun', 'click', () => { if (!$('#rvok').checked) return toast('Tick the approval box first', 'err'); act(async () => { ui.runResult = await call('REVIEW_RUN', { requestId: ui.sel, newIds: ui.plan._ids, approved: true, tabId: Number($('#rvtab').value) }); ui.plan = null; }, 'Review finished'); });
  on('#marec', 'click', () => act(() => call('RECORD_MASS_ASSIGNMENT', { endpoint: $('#maep').value, method: $('#mam').value, field: $('#mafield').value, originalValue: $('#maorig').value, submittedValue: $('#masub').value, responseValue: $('#mares').value, accepted: $('#maacc').checked, persisted: $('#mapers').checked, identity: $('#maid').value }), 'Result recorded'));
  // ---- Mass Assignment Review (dedicated, write-capable workflow) ----
  on('#mawreq', 'change', (e) => { const req = S.requests.find((x) => x.id === e.target.value); if (req) { $('#maurl').value = req.url.includes('[redacted]') ? req.url.replace(/\[redacted\]/g, '') : req.url; $('#mamethod').value = req.method; $('#mabase').value = JSON.stringify(Object.fromEntries((req.bodyKeys ?? []).map((k) => [k, '']))); } });
  on('#maprev2', 'click', async () => { try { ui.maPlan = await call('MASS_ASSIGN_PREVIEW', { url: $('#maurl').value, method: $('#mamethod').value, baseBodyText: $('#mabase').value, field: $('#mafield2').value, value: $('#maval2').value, identityId: $('#maidsel2').value }); ui.maResult = null; render(); } catch (e) { toast(e.message, 'err'); } });
  const matabSel = $('#matab'); if (matabSel) inScopeTabs().then((tabs) => { matabSel.innerHTML = tabs.length ? tabs.map((t) => `<option value="${t.id}">${esc(new URL(t.url).host)} — ${esc((t.title ?? '').slice(0, 24))}</option>`).join('') : '<option value="">No in-scope tab open</option>'; });
  on('#marun2', 'click', () => { if (!$('#maok1').checked || !$('#maok2').checked) return toast('Both confirmations are required before sending a write request', 'err'); act(async () => { ui.maResult = await call('MASS_ASSIGN_RUN', { url: ui.maPlan.url, method: ui.maPlan.method, baseBodyText: $('#mabase').value, field: ui.maPlan.field, value: ui.maPlan.submittedValue, identityId: $('#maidsel2').value, approved: true, tabId: Number($('#matab').value) }); ui.maVerify = null; }, 'Test request sent'); });
  const matab2 = $('#matab2'); if (matab2) inScopeTabs().then((tabs) => { matab2.innerHTML = tabs.map((t) => `<option value="${t.id}">${esc(new URL(t.url).host)}</option>`).join(''); });
  on('#maverifybtn', 'click', () => act(async () => { ui.maVerify = await call('MASS_ASSIGN_VERIFY', { findingId: ui.maResult.findingId, verifyUrl: $('#maverify').value, tabId: Number($('#matab2').value) }); }, 'Persistence checked'));
  // ---- Privilege Escalation Review ----
  on('#pvreq', 'change', (e) => { if (e.target.value) { ui.pvUrl = e.target.value; $('#pvurl').value = e.target.value; } });
  on('#pvurl', 'input', (e) => { ui.pvUrl = e.target.value; });
  on('#pvkind', 'change', (e) => { ui.pvKind = e.target.value; render(); });
  const pvTabs = [...main.querySelectorAll('.pvtab')];
  if (pvTabs.length) inScopeTabs().then((tabs) => {
    const opts = tabs.length ? tabs.map((t) => `<option value="${t.id}">${esc(new URL(t.url).host)} — ${esc((t.title ?? '').slice(0, 20))}</option>`).join('') : '<option value="">No in-scope tab open</option>';
    pvTabs.forEach((sel) => { const keep = ui.pvRows[+sel.dataset.i]?.tabId; sel.innerHTML = opts; if (keep) sel.value = keep; });
  });
  main.querySelectorAll('.pvlabel').forEach((inp) => inp.addEventListener('input', () => { ui.pvRows[+inp.dataset.i].label = inp.value; }));
  main.querySelectorAll('.pvtab').forEach((sel) => sel.addEventListener('change', () => { ui.pvRows[+sel.dataset.i].tabId = sel.value; }));
  main.querySelectorAll('[data-pvdel]').forEach((b) => b.addEventListener('click', () => { ui.pvRows.splice(+b.dataset.pvdel, 1); render(); }));
  on('#pvadd', 'click', () => { if (ui.pvRows.length < 5) ui.pvRows.push({ label: '', tabId: '' }); render(); });
  on('#pvrun', 'click', () => {
    if (!$('#pvok').checked) return toast('Tick the approval box first', 'err');
    const participants = ui.pvRows.filter((r) => r.tabId).map((r) => ({ label: r.label, tabId: Number(r.tabId) }));
    if (participants.length < 2) return toast('Pick an open, in-scope tab for at least two identities', 'err');
    act(async () => { ui.priv = await call('PRIV_REVIEW_RUN', { url: $('#pvurl').value, kind: ui.pvKind ?? 'vertical', participants, approved: true }); }, 'Comparison finished');
  });
  on('#fstatus', 'change', (e) => act(() => call('UPDATE_FINDING', { id: ui.sel, status: e.target.value }), 'Status updated'));
  const ids = () => [...main.querySelectorAll('.rsel:checked')].map((x) => x.value);
  // Keep the ticked findings and chosen format across re-renders (preview re-renders the page).
  if (ui.rselIds) main.querySelectorAll('.rsel').forEach((x) => { x.checked = ui.rselIds.includes(x.value); });
  main.querySelectorAll('.rsel').forEach((x) => x.addEventListener('change', () => { ui.rselIds = ids(); }));
  on('#rfmt', 'change', (e) => { ui.rfmt = e.target.value; ui.report = ''; render(); });
  on('#rall', 'click', () => { main.querySelectorAll('.rsel').forEach((x) => { x.checked = true; }); ui.rselIds = ids(); });
  on('#rnone', 'click', () => { main.querySelectorAll('.rsel').forEach((x) => { x.checked = false; }); ui.rselIds = ids(); });
  if ($('#rframe')) $('#rframe').srcdoc = ui.report;
  on('#rprev', 'click', async () => { if (!ids().length) return toast('Tick at least one finding', 'err'); try { ui.rselIds = ids(); const r = await call('EXPORT', { format: $('#rfmt').value, ids: ids(), preview: true }); ui.report = r.text; ui.reportFmt = r.format; render(); } catch (e) { toast(e.message, 'err'); } });
  on('#rdl', 'click', async () => { if (!ids().length) return toast('Tick at least one finding', 'err'); try { const r = await call('EXPORT', { format: $('#rfmt').value, ids: ids() }); const ext = { json: 'json', html: 'html', md: 'md' }[r.format]; const type = { json: 'application/json', html: 'text/html', md: 'text/markdown' }[r.format]; const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([r.text], { type })); a.download = `bugtrail-report-${new Date().toISOString().slice(0, 10)}.${ext}`; a.click(); toast(`Exported ${r.count} finding(s)`); } catch (e) { toast(e.message, 'err'); } });
  on('#scsave', 'click', async () => { const h = $('#sc').value.trim(); if (h) { try { const host = new URL(h.includes('://') ? h : `https://${h}`).hostname; const origins = [`https://${host}/*`, `http://${host}/*`]; if (!(await api.permissions.request(api.runtime.getManifest().manifest_version === 3 ? { origins } : { origins }))) return toast('Browser host permission was not granted', 'err'); } catch (e) { return toast(`Invalid host: ${e.message}`, 'err'); } } act(() => call('SAVE_SCOPE', { scopes: $('#sc').value.trim() ? [{ hostname: $('#sc').value, includeSubdomains: $('#scsub').checked }] : [], excluded: $('#scex').value.trim() ? [{ hostname: $('#scex').value }] : [] }), 'Scope saved'); });
  on('#smax', 'change', (e) => act(() => call('SET_SETTINGS', { patch: { maxRequests: +e.target.value } })));
  on('#sret', 'change', (e) => act(() => call('SET_SETTINGS', { patch: { retentionDays: +e.target.value } })));
  on('#spassive', 'change', (e) => act(() => call('SET_SETTINGS', { patch: { passiveChecks: e.target.checked } })));
  on('#shook', 'change', (e) => act(() => call('SET_SETTINGS', { patch: { pageHookEnabled: e.target.checked } })));
  on('#sdbg', 'change', (e) => act(() => call('SET_SETTINGS', { patch: { enhancedInspection: e.target.checked } })));
  on('#sdbgreq', 'click', async () => { try { const granted = await api.permissions.request({ permissions: ['debugger'] }); if (!granted) return toast('Debugger permission was not granted', 'err'); await act(() => call('SET_SETTINGS', { patch: { enhancedInspection: true } }), 'Enhanced inspection enabled'); } catch (e) { toast(e.message, 'err'); } });
  on('#sapr', 'change', (e) => act(() => call('SET_SETTINGS', { patch: { autoReview: { maxPerRun: Math.min(5, +e.target.value) } } })));
  on('#sapw', 'change', (e) => act(() => call('SET_SETTINGS', { patch: { autoReview: { maxRunsPer30m: Math.min(10, +e.target.value) } } })));
  on('#sth', 'change', (e) => act(() => call('SET_SETTINGS', { patch: { theme: e.target.value } })));
  on('#sde', 'change', (e) => act(() => call('SET_SETTINGS', { patch: { density: e.target.value } })));
  on('#export-har', 'click', async () => { try { const r = await send('EXPORT_HAR'); if (r.data) { const blob = new Blob([r.data], { type: 'text/plain' }); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'export.har'; a.click(); toast('✅ HAR exported'); } else toast(r.error || 'Export failed', 'err'); } catch (e) { toast(e.message, 'err'); } });
  on('#export-burp', 'click', async () => { try { const r = await send('EXPORT_BURP'); if (r.data) { const blob = new Blob([r.data], { type: 'text/xml' }); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'burp-import.xml'; a.click(); toast('✅ Burp XML exported'); } else toast(r.error || 'Export failed', 'err'); } catch (e) { toast(e.message, 'err'); } });
  on('#export-postman', 'click', async () => { try { const r = await send('EXPORT_POSTMAN'); if (r.data) { const blob = new Blob([r.data], { type: 'text/plain' }); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'postman-collection.json'; a.click(); toast('✅ Postman collection exported'); } else toast(r.error || 'Export failed', 'err'); } catch (e) { toast(e.message, 'err'); } });
  // Re-testing a finding goes through the normal Auto Review flow (preview -> explicit approval ->
  // scope check -> max 5 observed identifiers -> audit log) instead of firing requests directly.
  on('#retest-finding', 'click', () => { const d = ui.sel && S.findings.find((f) => f.id === ui.sel); const rid = d?.requestRefs?.baselineRequestId; if (!rid || !S.requests.some((r) => r.id === rid)) return toast('The baseline request for this finding is no longer in the capture log', 'err'); ui.nextSel = rid; ui.testTab = 'idor'; location.hash = '#/Tests'; });
  on('#export-findings-btn', 'click', async () => { try { const r = await call('EXPORT', { format: 'json' }); const blob = new Blob([r.text], { type: 'application/json' }); const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'bugtrail-findings.json'; a.click(); toast(`✅ ${r.count} finding(s) exported`); } catch (e) { toast(e.message, 'err'); } });
  on('#clear', 'click', () => { if (confirm('Delete all local BugTrail data?')) act(() => call('CLEAR_DATA'), 'All data deleted'); });
}
addEventListener('hashchange', () => { ui.sel = ui.nextSel ?? null; ui.nextSel = null; ui.plan = null; ui.runResult = null; ui.maPlan = null; ui.maResult = null; ui.maVerify = null; ui.priv = null; ui.acResult = null; ui.xcResult = null; render(); });
api.storage.onChanged.addListener(() => { if (!document.activeElement || !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) load().then(render); });
load().then(render);
