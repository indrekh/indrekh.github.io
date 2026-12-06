/**
 * ssl.ee API - Cloudflare Worker
 *
 * Endpointid (töötavad nii /pem kui /api/pem prefixiga):
 *   GET /pem?d=domeen.ee       -> serveri serveeritud lehe-sertifikaadi PEM (text/plain)
 *   GET /chain?d=domeen.ee     -> täielik serveri serveeritud ahel PEM (text/plain)
 *   GET /history?d=domeen.ee   -> väljaandmise ajalugu crt.sh-st (JSON)
 *   GET /?d=domeen.ee          -> mõlemad JSON-ina
 *   GET /                      -> endpointide kirjeldus JSON-ina
 *   GET /health                -> tervisekontroll
 *
 * Lisa ?format=json, et saada PEM-i asemel struktureeritud JSON.
 *
 * Andmeallikad:
 *   Trustico SSL Tools - serveri reaalselt serveeritud sertifikaat/ahel (live)
 *   crt.sh - väljaandmise ajalugu (CT, CORS-i parandus brauserile)
 *
 * Juurutus: vaata api/wrangler.toml ja https://ssl.ee/api-docs.html
 */

const CHAIN_API = 'https://tools.trustico.com/api/chain/analyze-url';
const CRTSH_API = 'https://crt.sh/';
const UA = 'ssl.ee-api/1.1 (+https://ssl.ee)';
const TIMEOUT_MS = 12000;

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Access-Control-Allow-Headers': 'content-type',
};

addEventListener('fetch', (event) => {
  event.respondWith(handleRequest(event.request));
});

/* ---------- Päringu suunamine ---------- */

async function handleRequest(request) {
  const url = new URL(request.url);

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS });
  }
  if (request.method !== 'GET') {
    return fail(405, 'method_not_allowed', 'Only GET and OPTIONS are supported.');
  }

  // Worker võib olla juurutatud nii ssl.ee/pem kui ssl.ee/api/pem peal
  let path = url.pathname.replace(/\/+$/, '') || '/';
  if (path === '/api' || path.startsWith('/api/')) path = path.slice(4) || '/';

  try {
    if (path === '/health') {
      return json({ ok: true, service: 'ssl.ee-api', version: '1.1', time: new Date().toISOString() });
    }
    if (path === '/' && !url.searchParams.has('d')) {
      return json(apiDocs(url));
    }
    if (path === '/help') {
      return json(apiDocs(url));
    }

    // Tundmatu tee tuleb tagastada enne domeeni kontrolli
    if (path !== '/pem' && path !== '/chain' && path !== '/history') {
      return fail(404, 'unknown_endpoint', 'Unknown endpoint. Call GET / for documentation.');
    }

    const host = normalizeDomain(url.searchParams.get('d'));
    if (!host) {
      return fail(400, 'invalid_domain', 'Missing or invalid domain parameter. Use ?d=example.com');
    }

    const wantsJson = url.searchParams.get('format') === 'json';

    if (path === '/pem') {
      const pems = await getFullChain(host);
      const pem = pems ? pems[0] : null;
      if (!pem) {
        return fail(404, 'pem_not_found', 'No served certificate PEM found for this domain. Check that the domain serves HTTPS.');
      }
      return wantsJson
        ? json({ ok: true, host, type: 'pem', source: 'served certificate (Trustico SSL Tools)', certificate: pem })
        : text(pem);
    }

    if (path === '/chain') {
      const pems = await getFullChain(host);
      if (!pems) return fail(502, 'chain_unavailable', 'Could not retrieve the certificate chain served by the server.');
      return wantsJson
        ? json({ ok: true, host, type: 'chain', source: 'served chain (Trustico SSL Tools)', count: pems.length, chain: pems.join('\n') })
        : text(pems.join('\n'));
    }

    if (path === '/history') {
      try {
        const rows = await getCrtshHistory(host);
        return json({ ok: true, host, source: 'crt.sh (CT)', count: rows.length, rows });
      } catch (err) {
        return fail(502, 'crtsh_unavailable', 'Could not retrieve issuance history from crt.sh: ' + (err && err.message ? err.message : String(err)));
      }
    }


  } catch (err) {
    return fail(502, 'upstream_error', 'Upstream request failed: ' + (err && err.message ? err.message : String(err)));
  }
}

/* ---------- Vastuse abifunktsioonid ---------- */

function respond(body, status, contentType) {
  return new Response(body, {
    status,
    headers: Object.assign({}, CORS, {
      'Content-Type': contentType,
      'Cache-Control': 'public, max-age=3600',
    }),
  });
}

function text(pem, status) {
  // PEM lõppeb alati ühe reavahetusega - sobib otse opensslile ja faili salvestamiseks
  return respond(String(pem).replace(/\s+$/, '') + '\n', status || 200, 'text/plain; charset=utf-8');
}

function json(obj, status) {
  return respond(JSON.stringify(obj, null, 2), status || 200, 'application/json; charset=utf-8');
}

function fail(status, code, message) {
  return json({ ok: false, error: { code, message } }, status);
}

function apiDocs(url) {
  const prefix = url.pathname.replace(/\/[^/]*$/, '') || '';
  return {
    service: 'ssl.ee API',
    version: '1.1',
    documentation: 'https://ssl.ee/api-docs.html',
    baseUrl: url.origin + prefix,
    endpoints: [
      { method: 'GET', path: '/pem?d=<domain>', returns: 'text/plain', description: 'Served leaf certificate PEM (live)' },
      { method: 'GET', path: '/chain?d=<domain>', returns: 'text/plain', description: 'Full served chain PEM (live)' },
      { method: 'GET', path: '/history?d=<domain>', returns: 'application/json', description: 'Issuance history from crt.sh (CT, CORS-friendly)' },
      { method: 'GET', path: '/health', returns: 'application/json', description: 'Health check' },
    ],
    note: 'Add &format=json to /pem or /chain for a structured JSON response. /pem and /chain return the certificate actually served by the server; /history returns CT log issuance history.',
  };
}

/* ---------- Domeeni normaliseerimine ---------- */

function normalizeDomain(raw) {
  if (typeof raw !== 'string') return null;
  let s = raw.trim().toLowerCase();
  if (!s) return null;
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  s = s.split('/')[0].split('?')[0].split('#')[0];
  s = s.split(':')[0];
  s = s.replace(/\.+$/, '');
  if (!s || s.length > 253) return null;

  let host;
  try { host = new URL('https://' + s).hostname; } catch { return null; }
  if (!host || !host.includes('.') || host === 'localhost') return null;
  if (!/^[a-z0-9.-]+$/.test(host)) return null;
  if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)) return null;
  return host;
}

/* ---------- Täielik serveeritud ahel (Trustico SSL Tools) ---------- */

async function getFullChain(host) {
  const res = await fetch(CHAIN_API, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': UA,
      Accept: 'application/json',
    },
    body: JSON.stringify({ url: 'https://' + host }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error('Trustico HTTP ' + res.status);

  const data = await res.json();
  const chain = data && data.data && data.data.chain;
  if (!Array.isArray(chain)) return null;

  const pems = chain
    .map((x) => x && x.certificate)
    .filter((p) => typeof p === 'string' && p.indexOf('BEGIN CERTIFICATE') !== -1)
    .map((p) => p.trim());

  return pems.length ? pems : null;
}

/* ---------- Väljaandmise ajalugu (crt.sh, CORS-i parandus) ---------- */

async function getCrtshHistory(host) {
  const res = await fetch(CRTSH_API + '?q=' + encodeURIComponent(host) + '&output=json', {
    headers: { 'User-Agent': UA, Accept: 'application/json' },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error('crt.sh HTTP ' + res.status);
  const rows = await res.json();
  if (!Array.isArray(rows)) return [];

  // Tagastame ainult vajalikud väljad - crt.sh võib tagastada sadu ridu
  return rows.slice(0, 500).map((r) => ({
    not_before: r.not_before || null,
    not_after: r.not_after || null,
    name_value: typeof r.name_value === 'string' ? r.name_value : '',
    issuer_name: typeof r.issuer_name === 'string' ? r.issuer_name : '',
  }));
}
