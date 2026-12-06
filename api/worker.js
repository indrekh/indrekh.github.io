/**
 * ssl.ee API — Cloudflare Worker
 *
 * Endpointid (töötavad nii /pem kui /api/pem prefixiga):
 *   GET /pem?d=domeen.ee       -> ühe sertifikaadi PEM (text/plain)
 *   GET /chain?d=domeen.ee     -> täielik ahel PEM (text/plain)
 *   GET /history?d=domeen.ee   -> väljaandmise ajalugu crt.sh-st (JSON)
 *   GET /?d=domeen.ee          -> mõlemad JSON-ina
 *   GET /                      -> endpointide kirjeldus JSON-ina
 *   GET /health                -> tervisekontroll
 *
 * Lisa ?format=json, et saada PEM-i asemel struktureeritud JSON.
 *
 * Andmeallikad on samad mis veebilehel:
 *   Cert Spotter (https://api.certspotter.com) — viimane aktiivne sertifikaat
 *   Trustico SSL Tools — serveri reaalselt saadetud täielik ahel
 *   crt.sh — väljaandmise ajalugu (CORS-i parandus brauserile)
 *
 * Juurutus: vaata api/wrangler.toml ja https://ssl.ee/api-docs.html
 */

const CS_API = 'https://api.certspotter.com/v1/issuances';
const CHAIN_API = 'https://tools.trustico.com/api/chain/analyze-url';
const CRTSH_API = 'https://crt.sh/';
const UA = 'ssl.ee-api/1.0 (+https://ssl.ee)';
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
      return json({ ok: true, service: 'ssl.ee-api', version: '1.0', time: new Date().toISOString() });
    }
    if (path === '/' && !url.searchParams.has('d')) {
      return json(apiDocs(url));
    }
    if (path === '/help') {
      return json(apiDocs(url));
    }

    // Tundmatu tee tuleb tagastada enne domeeni kontrolli, muidu saaks 400 vigase domeeni koodi
    if (path !== '/' && path !== '/pem' && path !== '/chain' && path !== '/history') {
      return fail(404, 'unknown_endpoint', 'Unknown endpoint. Call GET / for documentation.');
    }

    const host = normalizeDomain(url.searchParams.get('d'));
    if (!host) {
      return fail(400, 'invalid_domain', 'Missing or invalid domain parameter. Use ?d=example.com');
    }

    const wantsJson = url.searchParams.get('format') === 'json';

    if (path === '/pem') {
      const result = await getSinglePem(host);
      if (!result.pem) {
        let message = 'No certificate PEM data found for this domain.';
        // Cert Spotter ei kata alati www- eesliidet — anna kasutajale konkreetne vihje
        if (host.startsWith('www.')) {
          message += ' Try without the www prefix: ' + host.slice(4) + '.';
        }
        return fail(404, 'pem_not_found', message);
      }
      return wantsJson
        ? json({ ok: true, host, type: 'pem', source: result.source, certificate: result.pem })
        : text(result.pem);
    }

    if (path === '/chain') {
      const pems = await getFullChain(host);
      if (!pems) return fail(502, 'chain_unavailable', 'Could not retrieve the certificate chain served by the server.');
      return wantsJson
        ? json({ ok: true, host, type: 'chain', source: 'Trustico SSL Tools', count: pems.length, chain: pems.join('\n') })
        : text(pems.join('\n'));
    }

    if (path === '/history') {
      try {
        const rows = await getCrtshHistory(host);
        return json({ ok: true, host, count: rows.length, rows });
      } catch (err) {
        return fail(502, 'crtsh_unavailable', 'Could not retrieve issuance history from crt.sh: ' + (err && err.message ? err.message : String(err)));
      }
    }

    if (path === '/') {
      const [single, chain] = await Promise.all([
        getSinglePem(host).catch(() => ({ pem: null, source: null })),
        getFullChain(host).catch(() => null),
      ]);
      return json({
        ok: true,
        host,
        certificate: single.pem,
        certificateSource: single.source,
        chain: chain ? chain.join('\n') : null,
        chainCount: chain ? chain.length : 0,
      });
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
  // PEM lõppeb alati ühe reavahetusega – sobib otse opensslile ja faili salvestamiseks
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
    version: '1.0',
    documentation: 'https://ssl.ee/api-docs.html',
    baseUrl: url.origin + prefix,
    endpoints: [
      { method: 'GET', path: '/pem?d=<domain>', returns: 'text/plain', description: 'Single leaf certificate PEM' },
      { method: 'GET', path: '/chain?d=<domain>', returns: 'text/plain', description: 'Full served chain PEM' },
      { method: 'GET', path: '/history?d=<domain>', returns: 'application/json', description: 'Issuance history from crt.sh (CORS-friendly)' },
      { method: 'GET', path: '/?d=<domain>', returns: 'application/json', description: 'Both certificate and chain with metadata' },
      { method: 'GET', path: '/health', returns: 'application/json', description: 'Health check' },
    ],
    note: 'Add &format=json to /pem or /chain for a structured JSON response.',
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

/* ---------- Ühe sertifikaadi PEM (Cert Spotter) ---------- */

async function fetchCertspotter(host, subdomains) {
  const params = new URLSearchParams({ domain: host, include_subdomains: subdomains ? 'true' : 'false' });
  // expand tuleb esitada korduvalt – komaeraldusega versioon jäetakse vaikselt tähelepanuta
  params.append('expand', 'dns_names');
  params.append('expand', 'issuer');
  params.append('expand', 'cert');

  const res = await fetch(CS_API + '?' + params.toString(), {
    headers: { 'User-Agent': UA, Accept: 'application/json' },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error('Cert Spotter HTTP ' + res.status);

  const rows = await res.json();
  if (!Array.isArray(rows)) return [];

  return rows.map((r) => ({
    notBefore: Date.parse(r.not_before),
    notAfter: Date.parse(r.not_after),
    dnsNames: Array.isArray(r.dns_names) ? r.dns_names.map((n) => String(n).toLowerCase()) : [],
    sha256: r.cert_sha256 || null,
    pemData: r.cert && typeof r.cert.data === 'string' ? r.cert.data : null,
  })).filter((c) => Number.isFinite(c.notBefore) && Number.isFinite(c.notAfter));
}

function hostMatches(name, host) {
  if (name === host) return true;
  if (name.startsWith('*.')) {
    const suffix = name.slice(1);
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return false;
}

function coversHost(entry, host) {
  return entry.dnsNames.some((n) => hostMatches(n, host));
}

function pickCert(entries) {
  const seen = new Set();
  const unique = entries.filter((e) => {
    const key = e.sha256 || (e.issuer + '|' + e.notBefore + '|' + e.notAfter);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });

  const now = Date.now();
  const active = unique.filter((e) => e.notAfter > now && e.notBefore <= now);
  const pool = active.length ? active : unique;
  pool.sort((a, b) => b.notBefore - a.notBefore);
  return pool[0] || null;
}

function toPem(b64) {
  const clean = String(b64).replace(/\s+/g, '');
  const lines = clean.match(/.{1,64}/g) || [];
  return '-----BEGIN CERTIFICATE-----\n' + lines.join('\n') + '\n-----END CERTIFICATE-----';
}

async function getSinglePem(host) {
  let entries = await fetchCertspotter(host, false).catch(() => []);
  if (!entries.length) {
    const subdomains = await fetchCertspotter(host, true).catch(() => []);
    entries = subdomains.filter((e) => coversHost(e, host));
  }
  const picked = pickCert(entries);
  return {
    source: 'Cert Spotter',
    pem: picked && picked.pemData ? toPem(picked.pemData) : null,
  };
}

/* ---------- Täielik ahel (Trustico SSL Tools) ---------- */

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

  // Tagastame ainult vajalikud väljad – crt.sh võib tagastada sadu ridu
  return rows.slice(0, 500).map((r) => ({
    not_before: r.not_before || null,
    not_after: r.not_after || null,
    name_value: typeof r.name_value === 'string' ? r.name_value : '',
    issuer_name: typeof r.issuer_name === 'string' ? r.issuer_name : '',
  }));
}
