// Turns observed comparisons into findings. Confidence, severity and impact are kept separate.
import { compare } from './diff.js';
import { detectSensitive, stripValues } from './sensitive.js';

const isRedirect = (s, redirectDetected) => Boolean(redirectDetected) || [301, 302, 303, 307, 308].includes(s);
const uid = () => (globalThis.crypto?.randomUUID?.() ?? `f-${Date.now()}-${Math.random().toString(16).slice(2)}`);

export const CATEGORIES = ['IDOR', 'BOLA', 'Horizontal Privilege Escalation', 'Vertical Privilege Escalation', 'Mass Assignment', 'Sensitive Data Exposure', 'Redirect Data Leakage', 'Authorization Inconsistency', 'Missing Authentication', 'Security Misconfiguration', 'Information Disclosure'];
export const STATUSES = ['Potential', 'Needs Verification', 'Verified', 'False Positive', 'Accepted Risk', 'Fixed'];
export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const severityRank = (s) => { const i = SEVERITIES.indexOf(s); return i < 0 ? SEVERITIES.length : i; };

// Mapping used in the UI and reports so findings speak the language clients and auditors use.
// OWASP API Security Top 10 (2023) + OWASP Top 10 (2021).
const OWASP_MAP = {
  'IDOR': ['API1:2023 Broken Object Level Authorization', 'A01:2021 Broken Access Control'],
  'BOLA': ['API1:2023 Broken Object Level Authorization', 'A01:2021 Broken Access Control'],
  'Horizontal Privilege Escalation': ['API1:2023 Broken Object Level Authorization', 'A01:2021 Broken Access Control'],
  'Authorization Inconsistency': ['API1:2023 Broken Object Level Authorization', 'A01:2021 Broken Access Control'],
  'Vertical Privilege Escalation': ['API5:2023 Broken Function Level Authorization', 'A01:2021 Broken Access Control'],
  'Mass Assignment': ['API3:2023 Broken Object Property Level Authorization', 'A01:2021 Broken Access Control'],
  'Sensitive Data Exposure': ['API3:2023 Broken Object Property Level Authorization', 'A02:2021 Cryptographic Failures / data exposure'],
  'Redirect Data Leakage': ['API3:2023 Broken Object Property Level Authorization', 'A01:2021 Broken Access Control'],
  'Missing Authentication': ['API2:2023 Broken Authentication', 'A07:2021 Identification and Authentication Failures'],
  'Security Misconfiguration': ['API8:2023 Security Misconfiguration', 'A05:2021 Security Misconfiguration'],
  'Information Disclosure': ['API8:2023 Security Misconfiguration', 'A05:2021 Security Misconfiguration'],
};
export const owaspFor = (category) => OWASP_MAP[category] ?? [];

// Where a finding came from — shown as a badge so testers know how much was automated.
export function findingSource(f) {
  if (f.source) return f.source;
  if (f.category === 'Mass Assignment') return 'Mass Assignment test';
  if (f.requestRefs?.baselineRequestId) return 'Auto Review';
  if (f.requestRefs?.url) return 'Privilege Review';
  return 'Manual';
}

// Passive-check issue (core/passive.js) -> finding. Deduplicated by `passiveKey` in background.js.
export function passiveFinding(issue) {
  return { id: uid(), status: 'Potential', source: 'Passive check', passiveKey: issue.key, check: issue.check, title: issue.title, category: issue.category, severity: issue.severity, confidence: issue.confidence,
    endpoint: issue.endpoint, method: issue.method, host: issue.host, impact: issue.impact, remediation: issue.remediation, evidence: { observation: issue.detail, firstSeenAt: issue.endpoint },
    occurrences: 1, reproduction: [`Load ${issue.endpoint} on ${issue.host} with the browser's DevTools → Network tab open.`, `Inspect the response: ${issue.detail}`], createdAt: Date.now(), updatedAt: Date.now() };
}

// Unauthenticated access check: the same GET once with the tab's session cookies and once with
// none (fetch credentials: "omit"). Public endpoints legitimately answer both, so a match is only
// "Potential" until someone confirms the data is meant to be private.
const LOGIN_HINT = /login|sign[-_ ]?in|auth/i;
export function evaluateAuthCheck({ endpoint, url, withSession, anonymous }) {
  const okWith = withSession.status >= 200 && withSession.status < 300;
  const anonOk = anonymous.status >= 200 && anonymous.status < 300 && String(anonymous.body ?? '').trim().length > 2;
  const anonBlocked = anonymous.status === 401 || anonymous.status === 403 || anonymous.opaqueRedirect || ([301, 302, 303, 307, 308].includes(anonymous.status) && LOGIN_HINT.test(String(anonymous.location ?? '')));
  if (!okWith) return { outcome: 'baseline-failed', note: `The request failed even with the session (HTTP ${withSession.status ?? 'unknown'}). The app may authenticate with an Authorization header instead of cookies — this check only covers cookie sessions.` };
  if (anonBlocked) return { outcome: 'protected', note: `Without cookies the server answered ${anonymous.status ?? 'a redirect'} — authentication is enforced.` };
  if (!anonOk) return { outcome: 'inconclusive', note: `Without cookies the server answered HTTP ${anonymous.status}. Review manually.` };
  const d = compare(withSession, anonymous);
  const sameData = !d.changes.some((c) => /value-changed|field-added|field-removed|html-structure|size/.test(c.kind));
  const sig = detectSensitive(anonymous.body, anonymous.contentType, 'unauthenticated-response');
  const severity = sig.length ? 'high' : sameData ? 'medium' : 'low';
  const finding = { id: uid(), source: 'Auth check', title: sig.length ? 'Potential Missing Authentication — Sensitive Data Returned Without Login' : 'Potential Missing Authentication — Endpoint Responds Without Login', category: 'Missing Authentication', status: 'Potential',
    endpoint, method: 'GET', severity, confidence: sameData ? 'medium' : 'low', semanticDiff: d.changes, sensitiveSignals: stripValues(sig), requestRefs: { url },
    impact: sameData ? 'The endpoint returned the same data with and without session cookies. If this data is not meant to be public, anyone can read it without an account.' : 'The endpoint returned a successful (but different) response without session cookies. Check whether the anonymous response still contains private data.',
    reproduction: [`Open a private/incognito window (no login).`, `Request GET ${endpoint} directly.`, 'Compare with the response you get while logged in (see semantic diff).'],
    remediation: 'Require authentication on this endpoint (deny by default) unless the data is intentionally public.', createdAt: Date.now(), updatedAt: Date.now() };
  return { outcome: 'open', note: sameData ? 'Same response with and without cookies.' : 'Different response without cookies — review it.', finding };
}

export function evaluateComparison(input) {
  const { baseline, modified, baseId, modId, endpoint, method = 'GET', sourceIdentity = null, targetIdentity = null, requestRefs = {}, modifiedIdObserved = true } = input;
  const diff = compare(baseline, modified, { modifiedId: modId });
  const redirect = isRedirect(modified.status, modified.redirectDetected);
  const statusKnown = modified.status != null;
  const redirectInfo = redirect ? { originalStatus: statusKnown ? modified.status : 'unknown (3xx — exact code unavailable; enable Enhanced redirect inspection in Settings for the real code)', location: modified.location ?? null, originalBodyAvailable: modified.bodyAvailable !== false && modified.body !== undefined, inspectionStatus: modified.bodyAvailable === false || modified.body === undefined ? (statusKnown ? 'not-inspected (Chrome/Firefox do not buffer the original redirect body — confirmed by testing)' : 'not-inspected (redirect was opaque to page scripts; status/Location/body all unavailable without Enhanced redirect inspection)') : 'inspected', followed: Boolean(modified.followed), finalDestination: modified.finalUrl ?? null } : null;
  const where = redirect ? 'redirect-original-body' : 'response-body';
  const baseSig = redirectInfo || modified.body === undefined ? detectSensitive(baseline.body, baseline.contentType, 'baseline') : detectSensitive(baseline.body, baseline.contentType, 'baseline');
  const modSig = modified.body === undefined ? [] : detectSensitive(modified.body, modified.contentType, where);
  const baseKeys = new Set(baseSig.map((s) => `${s.category}|${s._value}`));
  const fresh = modSig.filter((s) => !baseKeys.has(`${s.category}|${s._value}`));
  const sameIdentity = sourceIdentity && targetIdentity && sourceIdentity === targetIdentity;
  const crossAccount = baseId != null && modId != null && String(baseId) !== String(modId) && modifiedIdObserved && !sameIdentity;
  const findings = []; const notes = [];
  const base = { endpoint, method, sourceIdentity, targetIdentity, originalIdentifier: baseId, modifiedIdentifier: modId, requestRefs, semanticDiff: diff.changes, redirect: redirectInfo, createdAt: Date.now(), updatedAt: Date.now() };
  const mk = (o) => findings.push({ id: uid(), status: 'Potential', ...base, ...o, sensitiveSignals: stripValues(o.signals ?? fresh), signals: undefined });

  if (redirect && !redirectInfo.originalBodyAvailable) notes.push('Original redirect body was not exposed by the browser; not marked as inspected.');
  const pwd = fresh.filter((s) => s.category === 'password' && s.htmlInput);
  const secrets = fresh.filter((s) => ['api-key', 'token'].includes(s.category));
  const otherPwd = fresh.filter((s) => s.category === 'password' && !s.htmlInput);

  if (crossAccount && pwd.length) {
    mk({ title: 'Potential IDOR — Cross-Account Password Disclosure', category: 'IDOR', severity: /admin/i.test(`${modId} ${targetIdentity}`) ? 'critical' : 'high', confidence: 'medium', signals: pwd,
      impact: 'A password value is present in the server response for a different account, inside an input masked by the browser UI. It must not be used to log in.',
      reproduction: [`Capture baseline ${method} ${endpoint} with identifier "${baseId}".`, `Replace the identifier with the observed value "${modId}" (approved comparison).`, 'Inspect the response HTML for <input type="password"> with a non-placeholder value attribute (value redacted here).'],
      remediation: 'Enforce object-level authorization on the account endpoint and never render stored passwords into HTML.' });
  }
  if (crossAccount && secrets.length && redirect && redirectInfo.originalBodyAvailable) {
    mk({ title: 'Potential IDOR — Sensitive Data Exposed in Redirect Response', category: 'Redirect Data Leakage', severity: 'high', confidence: 'medium', signals: secrets,
      impact: `The original ${modified.status} response (Location: ${modified.location ?? 'n/a'}) carries a credential-like value that is not in the baseline. The browser follows the redirect and hides it.`,
      reproduction: [`Capture baseline ${method} ${endpoint} with "${baseId}".`, `Send the approved comparison with "${modId}" without following redirects.`, 'Inspect the original 3xx response body (redacted extract in evidence).'],
      remediation: 'Authorize the object before responding, and do not include data in redirect response bodies.' });
  } else if (crossAccount && secrets.length) {
    mk({ title: 'Potential IDOR — Cross-Account Sensitive Data Exposure', category: 'Sensitive Data Exposure', severity: 'high', confidence: 'medium', signals: secrets,
      impact: 'A credential-like value appears for a different identifier than the baseline.', reproduction: [`Compare ${method} ${endpoint} for "${baseId}" and "${modId}".`], remediation: 'Enforce object-level authorization and avoid returning secrets.' });
  }
  if (crossAccount && otherPwd.length && !pwd.length) {
    mk({ title: 'Potential IDOR — Password Field Returned for Another Identifier', category: 'Sensitive Data Exposure', severity: 'high', confidence: 'low', signals: otherPwd, impact: 'A password-named field with a non-placeholder value was returned.', reproduction: [`Compare ${method} ${endpoint} for "${baseId}" and "${modId}".`], remediation: 'Never return password values.' });
  }
  const sensitiveFound = pwd.length || secrets.length || otherPwd.length;
  const okBoth = baseline.status >= 200 && baseline.status < 300 && modified.status >= 200 && modified.status < 300;
  if (crossAccount && !sensitiveFound && okBoth && diff.changes.some((c) => /value-changed|field-added|html-structure/.test(c.kind))) {
    mk({ title: 'Potential Horizontal Privilege Escalation / IDOR', category: 'Horizontal Privilege Escalation', severity: 'medium', confidence: 'low', signals: [],
      impact: 'Replacing the identifier returned a different successful representation; authorization is not proven missing.', reproduction: [`Compare ${method} ${endpoint} for "${baseId}" and "${modId}".`, 'Confirm the second object belongs to another account.'], remediation: 'Verify the session owns the requested object server-side.' });
  }
  if (sameIdentity && fresh.length) notes.push('Sensitive value belongs to the same authorized identity: signal recorded, no cross-account classification.');
  if (redirect && !fresh.length && redirectInfo.originalBodyAvailable) notes.push('Redirect recorded; no sensitive data in original body.');
  return { diff, redirect: redirectInfo, signals: stripValues(modSig), newSignals: stripValues(fresh), findings, notes };
}

export function evaluateMassAssignment({ endpoint, method, identity, field, submittedValue, originalValue, responseValue, accepted, persisted }) {
  const verified = Boolean(accepted && persisted && String(responseValue) === String(submittedValue) && String(originalValue) !== String(submittedValue));
  return { id: uid(), title: verified ? 'Verified Mass Assignment / Privilege Escalation' : 'Potential Mass Assignment — User-Controlled Privilege Property', category: 'Mass Assignment', status: verified ? 'Verified' : 'Potential', endpoint, method, sourceIdentity: identity, severity: verified ? 'high' : 'medium', confidence: verified ? 'high' : (accepted ? 'medium' : 'low'), impact: 'A privilege-related property may be user-controllable.', evidence: { addedProperty: field, originalValue, submittedValue, responseValue, serverAccepted: accepted ?? null, persistenceVerified: Boolean(persisted) }, remediation: 'Use an allow-list of writable properties.', reproduction: [`Send approved ${method} ${endpoint} on a dedicated test account with additional property ${field}.`], createdAt: Date.now(), updatedAt: Date.now() };
}
export function evaluateVertical({ endpoint, method = 'GET', lowIdentity, highIdentity, lowResponse, highResponse }) {
  if (!(lowResponse.status >= 200 && lowResponse.status < 300 && highResponse.status >= 200 && highResponse.status < 300)) return null;
  const d = compare(highResponse, lowResponse);
  return { id: uid(), title: 'Potential Vertical Privilege Escalation', category: 'Vertical Privilege Escalation', status: 'Potential', endpoint, method, sourceIdentity: lowIdentity, targetIdentity: highIdentity, severity: 'medium', confidence: d.identical ? 'medium' : 'low', semanticDiff: d.changes, impact: 'A lower-privileged identity received a successful response from a function used by a higher-privileged identity.', remediation: 'Enforce role checks server-side.', reproduction: [`Request ${method} ${endpoint} as ${lowIdentity} and as ${highIdentity}; compare.`], createdAt: Date.now(), updatedAt: Date.now() };
}

// Privilege Escalation Review: same URL requested from two authenticated tabs (two identities).
// No identifier is substituted here — this compares access, not ownership of a specific object.
// "Verified" only when the lower-privileged side was clearly denied (401/403, or redirected to a
// login/denied page) AND the higher-privileged side succeeded AND the bodies are not just two
// copies of a generic error page. Everything else is "Potential" — a status-code difference alone
// never produces a verified finding.
const DENIAL_HINT = /login|sign[-_ ]?in|denied|forbidden|unauthoriz/i;

// Two-account IDOR / BOLA. The URL was captured while account A (the owner) was browsing, so it
// carries A's identifier. We re-send that exact URL from account B's live session (the attacker).
//  - ownerResponse  : A fetching A's own URL (the expected, authorized view).
//  - attackerResponse: B fetching A's URL.
// If B is blocked, the object is protected. If B gets a successful response whose body matches what
// A sees, B is reading A's resource across accounts — a horizontal IDOR. If B succeeds but the body
// differs, it is only an inconsistency to review (B may just be seeing their own empty view).
// A match is "Needs Verification", never auto-"Verified": the tester still confirms the data is A's.
export function evaluateCrossAccount({ endpoint, method = 'GET', ownerIdentity, attackerIdentity, identifier, ownerResponse, attackerResponse, requestRefs = {} }) {
  const d = compare(ownerResponse, attackerResponse, { modifiedId: identifier });
  const ownerOk = ownerResponse.status >= 200 && ownerResponse.status < 300;
  const attackerOk = attackerResponse.status >= 200 && attackerResponse.status < 300 && (attackerResponse.body ?? '').length > 2;
  const attackerDenied = attackerResponse.status === 401 || attackerResponse.status === 403 || Boolean(attackerResponse.opaqueRedirect) || (isRedirect(attackerResponse.status) && DENIAL_HINT.test(String(attackerResponse.location ?? '')));
  // "Reached A's object" = B got a 2xx whose body is essentially A's (no meaningful differences, and
  // if A's identifier appears literally it also appears in B's body).
  const bodiesMatch = ownerOk && attackerOk && !d.changes.some((c) => /value-changed|field-added|field-removed|html-structure|size/.test(c.kind));
  const idReflected = identifier != null && String(attackerResponse.body ?? '').includes(String(identifier));
  const reachedOwnerObject = bodiesMatch && (identifier == null || idReflected);
  const sig = detectSensitive(attackerResponse.body, attackerResponse.contentType, 'cross-account-response');

  let outcome, title, status, severity, confidence, impact;
  if (!ownerOk) { outcome = 'baseline-failed'; }
  else if (attackerDenied) { outcome = 'protected'; }
  else if (reachedOwnerObject) {
    outcome = 'idor'; title = 'Potential IDOR / BOLA — Cross-Account Object Access'; status = 'Needs Verification';
    severity = sig.length ? 'high' : 'high'; confidence = 'medium';
    impact = `Account "${attackerIdentity}" received the same object that owner "${ownerIdentity}" sees at ${method} ${endpoint}${identifier != null ? ` (identifier "${identifier}")` : ''}. If that object belongs to "${ownerIdentity}", object-level authorization is missing. Confirm the data is the owner's before rating it Verified.`;
  } else if (attackerOk) {
    outcome = 'differs'; title = 'Potential Authorization Inconsistency — Cross-Account'; status = 'Potential';
    severity = 'low'; confidence = 'low';
    impact = `Account "${attackerIdentity}" also got a successful response at ${method} ${endpoint}, but its content differs from the owner's. This is often each account seeing its own data; review the differences to be sure "${attackerIdentity}" is not partially reading "${ownerIdentity}"'s object.`;
  } else { outcome = 'inconclusive'; }

  if (!title) return { outcome, note: outcome === 'protected' ? `"${attackerIdentity}" was blocked (${attackerResponse.status ?? 'redirect'}) — object-level authorization held.` : outcome === 'baseline-failed' ? `The owner request failed (${ownerResponse.status ?? 'unknown'}); nothing to compare. The app may use an Authorization header rather than cookies.` : `"${attackerIdentity}" returned HTTP ${attackerResponse.status}. Review manually.` };
  const finding = { id: uid(), source: 'Cross-account test', title, category: 'IDOR', status, endpoint, method, sourceIdentity: ownerIdentity, targetIdentity: attackerIdentity, originalIdentifier: identifier ?? null, modifiedIdentifier: identifier ?? null,
    severity, confidence, semanticDiff: d.changes, requestRefs, sensitiveSignals: stripValues(sig),
    impact, remediation: 'Enforce object-level authorization: check that the session owns the requested object before returning it.',
    reproduction: [`Sign in as "${ownerIdentity}" and open ${method} ${endpoint}.`, `In a separate session signed in as "${attackerIdentity}", request the same URL.`, `Compare the two responses (see semantic diff). Confirm the returned object belongs to "${ownerIdentity}".`],
    createdAt: Date.now(), updatedAt: Date.now() };
  return { outcome, note: impact, finding };
}

export function evaluatePrivilegeReview({ endpoint, method = 'GET', kind, lowIdentity, highIdentity, lowResponse, highResponse, requestRefs = {} }) {
  const d = compare(lowResponse, highResponse);
  const lowDenied = lowResponse.status === 401 || lowResponse.status === 403 || (isRedirect(lowResponse.status) && DENIAL_HINT.test(String(lowResponse.location ?? '')));
  const highOk = highResponse.status >= 200 && highResponse.status < 300 && (highResponse.body ?? '').length > 20;
  const lowOk = lowResponse.status >= 200 && lowResponse.status < 300;
  const bodiesDiffer = d.changes.some((c) => /value-changed|field-added|field-removed|html-structure/.test(c.kind));
  const title = kind === 'vertical' ? (lowDenied && highOk ? 'Potential Vertical Privilege Escalation — Needs Verification' : 'Potential Vertical Privilege Escalation') : (lowOk && highOk && bodiesDiffer ? 'Potential Horizontal Privilege Escalation / IDOR' : 'Potential Authorization Inconsistency');
  const status = lowDenied && highOk && kind === 'vertical' ? 'Needs Verification' : 'Potential';
  const confidence = lowDenied && highOk ? 'medium' : (lowOk && highOk ? 'low' : 'low');
  const sig = detectSensitive(highResponse.body, highResponse.contentType, 'privilege-review');
  return { id: uid(), title, category: kind === 'vertical' ? 'Vertical Privilege Escalation' : 'Horizontal Privilege Escalation', status, endpoint, method, sourceIdentity: lowIdentity, targetIdentity: highIdentity, severity: lowDenied && highOk ? 'high' : 'medium', confidence, semanticDiff: d.changes, requestRefs, sensitiveSignals: stripValues(sig), impact: lowDenied && highOk ? `"${lowIdentity}" was denied (${lowResponse.status}) while "${highIdentity}" succeeded on the same endpoint. Confirm manually that this is an authorization gap, not an expected role difference.` : `Both identities received a response; comparing for inconsistency. Status alone is not treated as proof.`, remediation: 'Enforce server-side role checks for this endpoint and verify they cannot be bypassed.', reproduction: [`Request ${method} ${endpoint} while authenticated as "${lowIdentity}".`, `Request ${method} ${endpoint} while authenticated as "${highIdentity}".`, 'Compare status, body and sensitive fields (see semantic diff).'], createdAt: Date.now(), updatedAt: Date.now() };
}
