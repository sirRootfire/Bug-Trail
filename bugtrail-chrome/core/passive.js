// Passive checks: run on traffic the browser already received for in-scope pages. They NEVER send
// a request. Each issue carries a stable `key` so the same problem seen on 200 responses becomes
// one finding with an occurrence count, not 200 findings.
//
// Input headers are the RAW webRequest array ([{ name, value }]) because cookie flags live in the
// Set-Cookie value, which is redacted before storage. Only cookie NAMES and flags leave this module
// — never cookie values, token values or full bodies.
import { SENSITIVE_KEY } from './redact.js';

const SESSION_COOKIE = /sess|sid|auth|token|jwt|login|remember|connect\.sid|csrf|xsrf/i;
const ERROR_PATTERNS = [
  { re: /You have an error in your SQL syntax|SQLSTATE\[|ORA-\d{5}|PG::[A-Za-z]+Error|SQLite3?::|Unclosed quotation mark after the character string|Microsoft OLE DB Provider/i, label: 'database error message', severity: 'medium' },
  { re: /Traceback \(most recent call last\)/, label: 'Python stack trace', severity: 'low' },
  { re: /\bat [\w$.<>]+ \((?:\/|[A-Za-z]:\\|file:|webpack:|node:)[^)]*:\d+:\d+\)/, label: 'JavaScript/Node.js stack trace', severity: 'low' },
  { re: /Exception in thread "|\bat (?:java|javax|org\.springframework|com\.sun)\.[\w.$]+\(/, label: 'Java stack trace', severity: 'low' },
  { re: /System\.[A-Za-z]+Exception:|   at [\w.]+\(.*\) in .*:line \d+/, label: '.NET stack trace', severity: 'low' },
  { re: /<b>(?:Fatal error|Warning|Parse error)<\/b>:.* on line <b>\d+<\/b>|PHP (?:Fatal error|Warning|Notice):/i, label: 'PHP error message', severity: 'low' },
];

const hostOf = (u) => u.host;
const mk = (o) => ({ confidence: 'medium', ...o });

function headerMap(raw) {
  const map = new Map(); const cookies = [];
  for (const h of raw ?? []) {
    const n = String(h.name ?? '').toLowerCase();
    if (n === 'set-cookie') String(h.value ?? '').split(/\n/).forEach((c) => c.trim() && cookies.push(c.trim()));
    else map.set(n, String(h.value ?? ''));
  }
  return { get: (n) => map.get(n), has: (n) => map.has(n), cookies };
}

// `type` is the webRequest resource type ("main_frame", "xmlhttprequest", …).
export function analyzeResponse({ url, method = 'GET', type, status, headers }) {
  let u; try { u = new URL(url); } catch { return []; }
  const h = headerMap(headers); const host = hostOf(u); const out = [];
  const ct = h.get('content-type') ?? '';
  const isPage = type === 'main_frame' && /html/i.test(ct);
  const https = u.protocol === 'https:';

  // --- Sensitive values in the URL (query string ends up in logs, history, Referer headers)
  for (const k of new Set(u.searchParams.keys())) {
    if (SENSITIVE_KEY.test(k) && u.searchParams.get(k)) out.push(mk({ check: 'token-in-url', key: `token-in-url|${host}${u.pathname}|${k}`, host, endpoint: u.pathname, method,
      title: `Sensitive parameter "${k}" sent in the URL`, category: 'Information Disclosure', severity: 'medium',
      detail: `Query parameter "${k}" carries a credential-like value (value not stored).`,
      impact: 'URLs are written to browser history, server/proxy logs and Referer headers, so the value can leak to third parties.',
      remediation: 'Send tokens in an Authorization header or a POST body, never in the query string; make one-time tokens expire quickly.' }));
  }

  if (status && status >= 200 && status < 400) {
    // --- Security headers on HTML documents
    if (isPage) {
      const csp = h.get('content-security-policy') ?? '';
      if (!csp) out.push(mk({ check: 'csp-missing', key: `csp-missing|${host}`, host, endpoint: u.pathname, method, title: 'Content-Security-Policy header missing', category: 'Security Misconfiguration', severity: 'low',
        detail: 'HTML responses have no Content-Security-Policy.', impact: 'No second line of defence if an XSS bug exists.', remediation: 'Add a Content-Security-Policy (start with default-src \'self\' and tighten).' }));
      if (!h.has('x-frame-options') && !/frame-ancestors/i.test(csp)) out.push(mk({ check: 'clickjacking', key: `clickjacking|${host}`, host, endpoint: u.pathname, method, title: 'Page can be framed by other sites (no anti-clickjacking header)', category: 'Security Misconfiguration', severity: 'low',
        detail: 'Neither X-Frame-Options nor CSP frame-ancestors is set.', impact: 'Sensitive actions could be triggered through a hidden frame (clickjacking). Confirm a state-changing action exists on the page before rating higher.', remediation: 'Send CSP frame-ancestors \'self\' (or X-Frame-Options: DENY).' }));
      if (https && !h.has('strict-transport-security')) out.push(mk({ check: 'hsts-missing', key: `hsts-missing|${host}`, host, endpoint: u.pathname, method, title: 'Strict-Transport-Security header missing', category: 'Security Misconfiguration', severity: 'low',
        detail: 'HTTPS pages do not send HSTS.', impact: 'First visits can be downgraded to HTTP on hostile networks.', remediation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains.' }));
    }
    if (!h.has('x-content-type-options') && (isPage || /json/i.test(ct))) out.push(mk({ check: 'nosniff-missing', key: `nosniff-missing|${host}`, host, endpoint: u.pathname, method, title: 'X-Content-Type-Options: nosniff missing', category: 'Security Misconfiguration', severity: 'info', confidence: 'high',
      detail: 'Responses do not send X-Content-Type-Options: nosniff.', impact: 'Browsers may MIME-sniff responses into an executable type.', remediation: 'Send X-Content-Type-Options: nosniff on every response.' }));
  }

  // --- CORS policy
  const acao = h.get('access-control-allow-origin'); const acac = /^true$/i.test(h.get('access-control-allow-credentials') ?? '');
  if (acao === 'null') out.push(mk({ check: 'cors-null', key: `cors-null|${host}`, host, endpoint: u.pathname, method, title: 'CORS trusts the "null" origin', category: 'Security Misconfiguration', severity: acac ? 'high' : 'medium',
    detail: `Access-Control-Allow-Origin: null${acac ? ' with Allow-Credentials: true' : ''}.`, impact: 'Sandboxed iframes and local files send Origin: null, so any website can obtain that origin and read these responses.', remediation: 'Never allow the "null" origin; use an explicit allow-list.' }));
  else if (acao === '*' && acac) out.push(mk({ check: 'cors-wildcard-credentials', key: `cors-wildcard-credentials|${host}`, host, endpoint: u.pathname, method, title: 'CORS wildcard combined with credentials', category: 'Security Misconfiguration', severity: 'medium',
    detail: 'Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.', impact: 'Browsers reject this combination, which usually means the server is configured to reflect origins elsewhere — check whether it echoes an arbitrary Origin header.', remediation: 'Use an explicit origin allow-list for credentialed requests.' }));
  else if (acao === '*' && /json/i.test(ct)) out.push(mk({ check: 'cors-wildcard', key: `cors-wildcard|${host}`, host, endpoint: u.pathname, method, title: 'API allows any origin (CORS *)', category: 'Security Misconfiguration', severity: 'info', confidence: 'low',
    detail: 'JSON responses send Access-Control-Allow-Origin: *.', impact: 'Fine for public data. A problem only if responses are user-specific and readable without cookies (e.g. token in URL or IP-based trust).', remediation: 'Restrict CORS to the origins that need it.' }));

  // --- Cookie flags (names only)
  for (const c of h.cookies) {
    const name = c.split('=')[0].trim(); if (!name) continue;
    const attrs = c.split(';').slice(1).map((a) => a.trim().toLowerCase());
    const has = (a) => attrs.some((x) => x === a || x.startsWith(`${a}=`));
    const missing = [];
    if (!has('httponly') && SESSION_COOKIE.test(name)) missing.push('HttpOnly');
    if (https && !has('secure')) missing.push('Secure');
    if (!has('samesite')) missing.push('SameSite');
    if (!missing.length) continue;
    const session = SESSION_COOKIE.test(name);
    out.push(mk({ check: 'cookie-flags', key: `cookie-flags|${host}|${name}`, host, endpoint: u.pathname, method, title: `Cookie "${name}" is missing ${missing.join(', ')}`, category: 'Security Misconfiguration',
      severity: session && missing.includes('HttpOnly') ? 'medium' : 'low', confidence: session ? 'medium' : 'low',
      detail: `Set-Cookie for "${name}" has no ${missing.join(' / ')} attribute (cookie value not stored).`,
      impact: [missing.includes('HttpOnly') ? 'JavaScript (and therefore any XSS) can read it.' : '', missing.includes('Secure') ? 'It can be sent over plain HTTP.' : '', missing.includes('SameSite') ? 'Browser default applies; explicit SameSite gives clearer CSRF protection.' : ''].filter(Boolean).join(' '),
      remediation: `Set ${missing.join('; ')} on the "${name}" cookie${session ? ' (it looks like a session cookie)' : ''}.` }));
  }

  // --- Version disclosure
  const server = h.get('server') ?? ''; const powered = h.get('x-powered-by') ?? '';
  const banner = [/\d/.test(server) ? `Server: ${server}` : '', powered ? `X-Powered-By: ${powered}` : ''].filter(Boolean);
  if (banner.length) out.push(mk({ check: 'version-banner', key: `version-banner|${host}`, host, endpoint: u.pathname, method, title: 'Server software version disclosed', category: 'Information Disclosure', severity: 'info', confidence: 'high',
    detail: banner.join(' · ').slice(0, 200), impact: 'Makes it easier to match the server to known vulnerabilities.', remediation: 'Remove X-Powered-By and version numbers from the Server header.' }));
  return out;
}

// Bodies come from page-hook (the page's own fetch/XHR) or from an approved review response.
export function analyzeBody({ url, method = 'GET', status, body }) {
  let u; try { u = new URL(url); } catch { return []; }
  const text = String(body ?? '').slice(0, 300000); if (!text) return [];
  const out = [];
  for (const p of ERROR_PATTERNS) {
    if (!p.re.test(text)) continue;
    out.push(mk({ check: 'error-disclosure', key: `error-disclosure|${u.host}${u.pathname}|${p.label}`, host: u.host, endpoint: u.pathname, method, title: `Verbose error: ${p.label} in response`, category: 'Information Disclosure', severity: p.severity,
      detail: `Response${status ? ` (HTTP ${status})` : ''} contains a ${p.label}.`, impact: 'Internal paths, library versions or query structure help an attacker plan further attacks; a database error can indicate injectable input.', remediation: 'Return a generic error to clients and log details server-side only.' }));
    break; // one error-type finding per response is enough
  }
  return out;
}
