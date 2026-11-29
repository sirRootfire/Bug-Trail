// Proxy Export Engine - تحويل الترافيك للـ Burp Suite أو OWASP ZAP
// يصدّر الطلبات في صيغة قابلة للاستيراد في أدوات الـ Proxy
//
// الصيغ المدعومة:
// - HAR (HTTP Archive) - معيار عام
// - Burp Suite XML - متخصص لـ Burp
// - OWASP ZAP JSON - متخصص لـ ZAP
// - Postman Collection - للاختبارات الموزعة
// - cURL Commands - للـ Terminal
// - SQLMap Commands - للاختبار المتقدم
//
// IMPORTANT — what a captured request record actually contains (see background.js recordDone):
// - url, method, status, contentType, durationMs, timestamp, queryKeys, bodyKeys
// - responseHeaders: a sanitized OBJECT { name: value } of the RESPONSE headers (secrets redacted)
// - NO request headers, NO cookies, NO request/response bodies (BugTrail never stores them)
// So every export here is metadata-only: request lines + URLs + response metadata. Request
// headers are never invented from response headers, and bodies are never faked.

const VERSION = '0.4.0';

// Accepts both shapes: the stored { name: value } object, or a [{ name, value }] array.
function parseHeaders(headers) {
  if (!headers) return [];
  if (Array.isArray(headers)) return headers.map((h) => ({ name: String(h.name ?? ''), value: String(h.value ?? '') }));
  if (typeof headers === 'object') return Object.entries(headers).map(([name, value]) => ({ name, value: String(value ?? '') }));
  return [];
}
const safeUrl = (s) => { try { return new URL(s); } catch { return null; } };
const valid = (requests) => (requests ?? []).filter((r) => r && safeUrl(r.url));

export function toHAR(requests = [], findings = [], metadata = {}) {
  const entries = valid(requests).map((req) => {
    const u = new URL(req.url);
    return {
      startedDateTime: new Date(req.timestamp ?? Date.now()).toISOString(),
      time: req.durationMs ?? 0,
      request: {
        method: req.method,
        url: req.url,
        httpVersion: 'HTTP/1.1',
        headers: [], // request headers are not captured
        queryString: [...u.searchParams.entries()].map(([name, value]) => ({ name, value })),
        cookies: [],
        headersSize: -1,
        bodySize: -1,
      },
      response: {
        status: req.status ?? 0,
        statusText: getStatusText(req.status),
        httpVersion: 'HTTP/1.1',
        headers: parseHeaders(req.responseHeaders),
        cookies: [],
        content: { size: -1, mimeType: req.contentType ?? '', comment: 'Body not captured by BugTrail' },
        redirectURL: req.redirect?.location ?? '',
        headersSize: -1,
        bodySize: -1,
      },
      cache: {},
      timings: { send: 0, wait: req.durationMs ?? 0, receive: 0 },
      comment: getCommentFromFindings(req, findings),
    };
  });

  return {
    log: {
      version: '1.2',
      creator: { name: 'BugTrail', version: VERSION, comment: 'Security Research Tool — metadata only, secrets redacted' },
      pages: [],
      entries,
      ...(metadata.comment ? { comment: metadata.comment } : {}),
    },
  };
}

export function toBurpSuite(requests = [], findings = []) {
  const items = valid(requests).map((req) => {
    const u = new URL(req.url);
    const https = u.protocol === 'https:';
    return `
  <item>
    <time>${escapeXml(new Date(req.timestamp ?? Date.now()).toUTCString())}</time>
    <url><![CDATA[${req.url}]]></url>
    <host ip="">${escapeXml(u.hostname)}</host>
    <port>${u.port || (https ? 443 : 80)}</port>
    <protocol>${https ? 'https' : 'http'}</protocol>
    <method><![CDATA[${req.method}]]></method>
    <path><![CDATA[${u.pathname}${u.search}]]></path>
    <extension>null</extension>
    <request base64="false"><![CDATA[${buildRawRequest(req)}]]></request>
    <status>${req.status ?? ''}</status>
    <responselength>0</responselength>
    <mimetype>${escapeXml((req.contentType ?? '').split(';')[0])}</mimetype>
    <response base64="false"></response>
    <comment>${escapeXml(getCommentFromFindings(req, findings))}</comment>
  </item>`;
  }).join('');
  return `<?xml version="1.0" encoding="UTF-8"?>
<items burpVersion="2024.1.1" exportTime="${escapeXml(new Date().toUTCString())}">${items}
</items>`;
}

export function toZAP(requests = [], findings = []) {
  return JSON.stringify({
    site: 'BugTrail Export',
    requests: valid(requests).map((req) => {
      const u = new URL(req.url);
      return {
        id: req.id,
        method: req.method,
        url: req.url,
        timestamp: req.timestamp,
        status: req.status ?? null,
        protocol: u.protocol.replace(':', ''),
        host: u.hostname,
        path: u.pathname,
        query: u.search,
        risk: getZAPRiskLevel(req, findings),
        comment: getCommentFromFindings(req, findings),
      };
    }),
  }, null, 2);
}

export function toPostman(requests = [], metadata = {}) {
  return {
    info: {
      name: 'BugTrail Export - ' + new Date().toLocaleDateString(),
      description: 'Requests captured by BugTrail (metadata only: no headers, cookies or bodies were stored). Add authentication yourself.',
      schema: 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json',
    },
    item: valid(requests).map((req) => {
      const u = new URL(req.url);
      return {
        name: `${req.method} ${req.path ?? u.pathname}`,
        request: {
          method: req.method,
          header: [],
          url: {
            raw: req.url,
            protocol: u.protocol.replace(':', ''),
            host: u.hostname.split('.'),
            ...(u.port ? { port: u.port } : {}),
            path: u.pathname.split('/').filter(Boolean),
            query: [...u.searchParams.entries()].map(([key, value]) => ({ key, value })),
          },
          // Only the observed top-level JSON keys are known — values are left empty on purpose.
          ...(req.bodyKeys?.length ? { body: { mode: 'raw', raw: JSON.stringify(Object.fromEntries(req.bodyKeys.map((k) => [k, ''])), null, 2), options: { raw: { language: 'json' } } } } : {}),
        },
        response: [],
      };
    }),
  };
}

export function toCURL(requests = []) {
  return valid(requests).map((req) => {
    let cmd = `curl -i -X ${req.method} '${String(req.url).replace(/'/g, "'\\''")}'`;
    if (req.bodyKeys?.length) {
      const skeleton = JSON.stringify(Object.fromEntries(req.bodyKeys.map((k) => [k, ''])));
      cmd += ` \\\n  -H 'Content-Type: application/json' \\\n  -d '${skeleton.replace(/'/g, "'\\''")}'`;
    }
    return cmd;
  }).join('\n\n');
}

export function toSQLMap(requests = []) {
  // Command skeletons only — run them solely against targets you are authorized to test.
  return valid(requests)
    .filter((r) => r.method === 'GET' || r.method === 'POST')
    .map((req) => {
      let cmd = `sqlmap -u "${req.url}"`;
      if (req.method === 'POST' && req.bodyKeys?.length) cmd += ` --data="${req.bodyKeys.map((k) => `${k}=`).join('&')}"`;
      return `${cmd} --batch --risk=1 --level=1`;
    });
}

// Helper functions
function getStatusText(code) {
  const statuses = {
    200: 'OK', 201: 'Created', 204: 'No Content', 301: 'Moved Permanently', 302: 'Found', 303: 'See Other',
    304: 'Not Modified', 307: 'Temporary Redirect', 308: 'Permanent Redirect', 400: 'Bad Request', 401: 'Unauthorized',
    403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed', 429: 'Too Many Requests',
    500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable',
  };
  return statuses[code] ?? '';
}

function escapeXml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

// Request line + Host only: request headers/bodies are not captured, so none are invented.
function buildRawRequest(req) {
  const u = new URL(req.url);
  return `${req.method} ${u.pathname}${u.search} HTTP/1.1\r\nHost: ${u.host}\r\nConnection: close\r\n\r\n`;
}

const relatedFindings = (req, findings = []) => (findings ?? []).filter((f) => f.endpoint === req.path);

function getCommentFromFindings(req, findings = []) {
  const related = relatedFindings(req, findings);
  if (!related.length) return '';
  return related.map((f) => `${f.category}: ${f.title}`).join(' | ').slice(0, 200);
}

function getZAPRiskLevel(req, findings = []) {
  const severities = relatedFindings(req, findings).map((f) => f.severity);
  if (!severities.length) return 'info';
  if (severities.includes('critical')) return 'critical';
  if (severities.includes('high')) return 'high';
  if (severities.includes('medium')) return 'medium';
  return 'low';
}

// Default listener addresses of common intercepting proxies (reference data for the UI/docs).
// Note: a browser extension cannot route its own fetch() through a proxy; configure the proxy in
// the browser/OS and import the exported files instead.
export function getProxyConfig(proxyType = 'burp') {
  const configs = {
    burp: { name: 'Burp Suite', host: '127.0.0.1', port: 8080, protocol: 'http' },
    zaproxy: { name: 'OWASP ZAP', host: '127.0.0.1', port: 8080, protocol: 'http' },
    mitmproxy: { name: 'mitmproxy', host: '127.0.0.1', port: 8080, protocol: 'http' },
  };
  return configs[proxyType] ?? configs.burp;
}
