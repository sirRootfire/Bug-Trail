// Report generation: Markdown, JSON and a self-contained HTML report (print it to PDF).
// Secrets are never present here: sensitive signals carry only redacted values, and `_value` keys
// are stripped defensively before anything is serialized.
import { owaspFor, severityRank, findingSource, SEVERITIES } from './findings.js';

// Reports never carry a full secret: drop both the internal `_value` and the workspace-only
// `fullValue`. The Markdown/HTML builders already print only `redacted`; this guards the JSON export.
const scrub = (v) => JSON.parse(JSON.stringify(v, (k, val) => (k === '_value' || k === 'fullValue' ? undefined : val)));
const OPEN = ['Potential', 'Needs Verification', 'Verified'];
const sorted = (findings) => [...findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || (a.createdAt ?? 0) - (b.createdAt ?? 0));
const ref = (i) => `F-${String(i + 1).padStart(2, '0')}`;
const date = () => new Date().toISOString().slice(0, 10);

function summarize(findings) {
  const open = findings.filter((f) => OPEN.includes(f.status));
  const bySev = Object.fromEntries(SEVERITIES.map((s) => [s, open.filter((f) => f.severity === s).length]));
  const verified = findings.filter((f) => f.status === 'Verified').length;
  const potential = findings.filter((f) => ['Potential', 'Needs Verification'].includes(f.status)).length;
  const fixed = findings.filter((f) => f.status === 'Fixed').length;
  const top = sorted(open).filter((f) => ['critical', 'high'].includes(f.severity)).slice(0, 5);
  const worst = SEVERITIES.find((s) => bySev[s]) ?? null;
  const overall = worst === 'critical' || worst === 'high' ? 'High' : worst === 'medium' ? 'Medium' : worst ? 'Low' : 'No open issues';
  return { open, bySev, verified, potential, fixed, top, overall };
}
function summaryText(sum) {
  if (!sum.open.length) return 'No open findings were recorded during this assessment.';
  return `The assessment recorded ${sum.open.length} open finding(s): ${sum.verified} verified and ${sum.potential} not yet verified. ` +
    `Overall risk is rated **${sum.overall}** based on the most severe open finding. ` +
    (sum.top.length ? 'The most important issues to address first are listed below.' : 'No critical or high severity issues are open.');
}
const METHOD = [
  'Traffic of the in-scope application was observed in the browser while testers used it (passive: no requests added).',
  'Access-control tests (identifier substitution, privilege comparison between accounts, requests without login, mass assignment on test accounts) were only sent after explicit per-run approval, limited in number and checked against the scope before every request.',
  'Findings marked "Potential" or "Needs Verification" are automated signals that still require manual confirmation; a status code or response difference alone is not proof of a vulnerability.',
];

export function toJson(findings, meta = {}) {
  const list = sorted(findings); const sum = summarize(list);
  return JSON.stringify({ tool: 'BugTrail', generatedAt: new Date().toISOString(), note: 'Secrets are redacted. Potential findings are unverified.', ...meta,
    summary: { overallRisk: sum.overall, openBySeverity: sum.bySev, verified: sum.verified, unverified: sum.potential, fixed: sum.fixed },
    findings: scrub(list.map((f, i) => ({ ref: ref(i), owasp: owaspFor(f.category), source: findingSource(f), ...f }))) }, null, 2);
}

export function toMarkdown(findings, meta = {}) {
  const list = sorted(findings); const sum = summarize(list);
  const L = [`# Security Assessment Report`, '', `- **Target:** ${meta.target || '—'}`, `- **Date:** ${date()}`, `- **Tool:** BugTrail (authorized access-control testing)`, '', '> Secrets are redacted. **Potential** findings are unverified signals.', '',
    '## Executive summary', '', summaryText(sum), '', '| Severity | Open findings |', '|---|---|', ...SEVERITIES.map((s) => `| ${s} | ${sum.bySev[s]} |`), ''];
  if (sum.top.length) { L.push('**Fix first:**', ''); sum.top.forEach((f) => L.push(`- ${ref(list.indexOf(f))} — ${f.title} (\`${f.method ?? ''} ${f.endpoint ?? ''}\`)`)); L.push(''); }
  L.push('## Findings overview', '', '| Ref | Severity | Title | OWASP | Status |', '|---|---|---|---|---|');
  list.forEach((f, i) => L.push(`| ${ref(i)} | ${f.severity} | ${String(f.title).replace(/\|/g, '\\|')} | ${owaspFor(f.category)[0] ?? '—'} | ${f.status} |`));
  L.push('', '## Detailed findings', '');
  list.forEach((f, i) => {
    L.push(`### ${ref(i)} — ${f.title}`, '', `- **Severity:** ${f.severity} · **Confidence:** ${f.confidence ?? '—'} · **Status:** ${f.status}`, `- **Category:** ${f.category}${owaspFor(f.category).length ? ` · **OWASP:** ${owaspFor(f.category).join('; ')}` : ''}`, `- **Endpoint:** \`${f.method ?? ''} ${f.endpoint ?? ''}\` · **Found by:** ${findingSource(f)}${f.occurrences > 1 ? ` (seen ${f.occurrences} times)` : ''}`);
    if (f.sourceIdentity || f.targetIdentity) L.push(`- **Identities:** ${f.sourceIdentity ?? '—'} → ${f.targetIdentity ?? '—'}`);
    if (f.originalIdentifier != null) L.push(`- **Identifier:** \`${f.originalIdentifier}\` → \`${f.modifiedIdentifier}\``);
    if (f.redirect) L.push(`- **Redirect:** original ${f.redirect.originalStatus}, Location \`${f.redirect.location}\`, body ${f.redirect.inspectionStatus}`);
    L.push('', `**Impact:** ${f.impact ?? ''}`, '');
    if (f.sensitiveSignals?.length) { L.push('**Sensitive data (redacted):**'); f.sensitiveSignals.forEach((s) => L.push(`- ${s.category} @ ${s.field} (${s.where}): ${s.redacted}`)); L.push(''); }
    if (f.evidence) L.push('**Evidence:**', '```json', JSON.stringify(scrub(f.evidence), null, 2), '```', '');
    if (f.semanticDiff?.length) { L.push('**Response differences:**'); f.semanticDiff.slice(0, 15).forEach((c) => L.push(`- ${c.kind}${c.field ? ` \`${c.field}\`` : ''}${c.detail ? `: ${c.detail}` : ''} — ${c.matters}`)); L.push(''); }
    if (f.reproduction?.length) { L.push('**Steps to reproduce:**'); f.reproduction.forEach((s, j) => L.push(`${j + 1}. ${s}`)); L.push(''); }
    if (f.remediation) L.push(`**Recommendation:** ${f.remediation}`, '');
  });
  L.push('## Methodology and limitations', '', ...METHOD.map((m) => `- ${m}`), '');
  return L.join('\n');
}

const h = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const SEV_COLOR = { critical: '#7a1020', high: '#c0392b', medium: '#d68910', low: '#2e86c1', info: '#7f8c8d' };
const sev = (s) => `<span class="sev" style="background:${SEV_COLOR[s] ?? '#7f8c8d'}">${h(s)}</span>`;

export function toHtml(findings, meta = {}) {
  const list = sorted(findings); const sum = summarize(list);
  const md = (t) => h(t).replace(/\*\*(.+?)\*\*/g, '<b>$1</b>');
  const detail = (f, i) => `<section class="finding"><h3>${ref(i)} — ${h(f.title)}</h3>
<table class="kv"><tr><th>Severity</th><td>${sev(f.severity)} confidence ${h(f.confidence ?? '—')}</td><th>Status</th><td>${h(f.status)}</td></tr>
<tr><th>Category</th><td>${h(f.category)}</td><th>OWASP</th><td>${owaspFor(f.category).map(h).join('<br>') || '—'}</td></tr>
<tr><th>Endpoint</th><td><code>${h(f.method ?? '')} ${h(f.endpoint ?? '')}</code></td><th>Found by</th><td>${h(findingSource(f))}${f.occurrences > 1 ? ` (×${f.occurrences})` : ''}</td></tr>
${f.sourceIdentity || f.targetIdentity ? `<tr><th>Identities</th><td colspan="3">${h(f.sourceIdentity ?? '—')} → ${h(f.targetIdentity ?? '—')}</td></tr>` : ''}
${f.originalIdentifier != null ? `<tr><th>Identifier</th><td colspan="3"><code>${h(f.originalIdentifier)}</code> → <code>${h(f.modifiedIdentifier)}</code></td></tr>` : ''}</table>
<h4>Impact</h4><p>${h(f.impact ?? '')}</p>
${f.sensitiveSignals?.length ? `<h4>Sensitive data (redacted)</h4><ul>${f.sensitiveSignals.map((s) => `<li>${h(s.category)} @ <code>${h(s.field)}</code> (${h(s.where)}): <code>${h(s.redacted)}</code></li>`).join('')}</ul>` : ''}
${f.evidence ? `<h4>Evidence</h4><pre>${h(JSON.stringify(scrub(f.evidence), null, 2))}</pre>` : ''}
${f.semanticDiff?.length ? `<h4>Response differences</h4><ul>${f.semanticDiff.slice(0, 15).map((c) => `<li>${h(c.kind)}${c.field ? ` <code>${h(c.field)}</code>` : ''}${c.detail ? `: ${h(c.detail)}` : ''} — ${h(c.matters)}</li>`).join('')}</ul>` : ''}
${f.reproduction?.length ? `<h4>Steps to reproduce</h4><ol>${f.reproduction.map((s) => `<li>${h(s)}</li>`).join('')}</ol>` : ''}
${f.remediation ? `<h4>Recommendation</h4><p>${h(f.remediation)}</p>` : ''}</section>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Security Assessment Report — ${h(meta.target || 'BugTrail')}</title>
<style>body{font:14px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;color:#1d2330;max-width:960px;margin:0 auto;padding:32px 20px;background:#fff}h1{margin:0 0 4px}h2{border-bottom:2px solid #e3e6ea;padding-bottom:4px;margin-top:36px}h3{margin:0 0 10px}h4{margin:14px 0 4px}
.meta{color:#5b6472}.note{background:#fff7e0;border:1px solid #f0d58a;padding:8px 12px;border-radius:6px}.sev{color:#fff;border-radius:4px;padding:1px 8px;font-size:12px;font-weight:600;text-transform:uppercase}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #e3e6ea;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f6f7f9;white-space:nowrap}.kv th{width:1%}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0}.card{border:1px solid #e3e6ea;border-radius:8px;padding:10px 14px;min-width:90px}.card b{display:block;font-size:22px}
.finding{border:1px solid #e3e6ea;border-radius:8px;padding:16px;margin:16px 0;page-break-inside:avoid}pre{background:#f6f7f9;padding:10px;border-radius:6px;overflow:auto;white-space:pre-wrap}code{background:#f1f2f4;padding:0 4px;border-radius:3px}
@media print{body{padding:0}.noprint{display:none}a{color:inherit}}</style></head><body>
<p class="noprint note">Tip: use your browser's <b>Print → Save as PDF</b> to produce a PDF.</p>
<h1>Security Assessment Report</h1><div class="meta">Target: <b>${h(meta.target || '—')}</b> · Date: ${date()} · Tool: BugTrail</div>
<h2>Executive summary</h2><p>${md(summaryText(sum))}</p>
<div class="cards"><div class="card"><b>${h(sum.overall)}</b>Overall risk</div>${SEVERITIES.map((s) => `<div class="card"><b>${sum.bySev[s]}</b>${sev(s)}</div>`).join('')}<div class="card"><b>${sum.verified}</b>Verified</div><div class="card"><b>${sum.fixed}</b>Fixed</div></div>
${sum.top.length ? `<h3>Fix first</h3><ol>${sum.top.map((f) => `<li><b>${ref(list.indexOf(f))}</b> ${h(f.title)} — <code>${h(f.method ?? '')} ${h(f.endpoint ?? '')}</code></li>`).join('')}</ol>` : ''}
<h2>Findings overview</h2>${list.length ? `<table><tr><th>Ref</th><th>Severity</th><th>Title</th><th>OWASP</th><th>Status</th></tr>${list.map((f, i) => `<tr><td>${ref(i)}</td><td>${sev(f.severity)}</td><td>${h(f.title)}</td><td>${h(owaspFor(f.category)[0] ?? '—')}</td><td>${h(f.status)}</td></tr>`).join('')}</table>` : '<p>No findings.</p>'}
<h2>Detailed findings</h2>${list.map(detail).join('')}
<h2>Methodology and limitations</h2><ul>${METHOD.map((m) => `<li>${h(m)}</li>`).join('')}</ul>
<p class="meta">Secrets are redacted in this report. "Potential" findings are unverified signals and must be confirmed before remediation is prioritised.</p></body></html>`;
}
