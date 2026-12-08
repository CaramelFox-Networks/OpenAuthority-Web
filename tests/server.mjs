// Test server: serves the site with the headers from _headers (so the CSP is
// enforced in every test) and a mock of the OpenAuthority API.
//   node tests/server.mjs [port]
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import * as F from './fixtures.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.argv[2] || process.env.PORT || 4173);

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json',
  '.webmanifest': 'application/manifest+json', '.txt': 'text/plain', '.xml': 'application/xml' };

// Minimal _headers parser: "/path" or "/prefix/*" rules, each followed by indented "Name: value" lines
function loadHeaderRules() {
  const rules = [];
  let current = null;
  for (const line of fs.readFileSync(path.join(ROOT, '_headers'), 'utf8').split('\n')) {
    if (!line.trim() || line.trim().startsWith('#')) continue;
    if (!/^\s/.test(line)) { current = { pattern: line.trim(), headers: {} }; rules.push(current); continue; }
    const i = line.indexOf(':');
    if (current && i > 0) current.headers[line.slice(0, i).trim()] = line.slice(i + 1).trim();
  }
  return rules;
}
const RULES = loadHeaderRules();
const matches = (pattern, p) => pattern.endsWith('*') ? p.startsWith(pattern.slice(0, -1)) : p === pattern;
const headersFor = p => Object.assign({}, ...RULES.filter(r => matches(r.pattern, p)).map(r => r.headers));

const json = (res, body, status = 200, extra = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json', ...extra });
  res.end(JSON.stringify(body));
};

function exportSelection(q) {
  const ip = q.get('ip_scope') || 'bounded', dnssec = q.get('dnssec') || 'any', purpose = q.get('purpose') || 'any';
  if (!['bounded', 'any'].includes(ip) || !['proven', 'any'].includes(dnssec) || !['email', 'any'].includes(purpose)) return null;
  return F.RELEASE_CERTS.filter(c =>
    !(ip === 'bounded' && c.ip_scope === 'unconstrained') &&
    !(dnssec === 'proven' && c.dnssec.status !== 'proven') &&
    !(purpose === 'email' && !c.trust_purposes.includes('emailProtection')));
}

function api(req, res, url) {
  const q = url.searchParams;
  // /api/v2 serves the documented endpoints; map its names onto the handlers below
  let p = url.pathname.replace(/^\/api\/v2\//, '/api/');
  if (p === '/api/audit-log') p = '/api/audit';
  if (p === '/api/transparency/verify' && req.method === 'POST') p = '/api/audit/verify';
  if (p === '/api/public-key') return json(res, F.PUBLIC_KEY);
  if (p === '/api/health') return json(res, F.HEALTH);
  let m;
  if (p === '/api/certificates') {
    const s = q.get('search') || '';
    const list = F.LISTED.filter(c => !s || c.subject.includes(s) || c.fingerprint_sha512.includes(s) || c.fingerprint_sha256.includes(s));
    const limit = Math.min(100, Number(q.get('limit') || 10)), page = Number(q.get('page') || 1);
    return json(res, { certificates: list.slice((page - 1) * limit, page * limit),
      pagination: { page, limit, total: list.length, totalPages: Math.max(1, Math.ceil(list.length / limit)) } });
  }
  if (p === '/api/precheck' && req.method === 'POST') return json(res, F.PRECHECK);
  if (p === '/api/transparency/consistency') {
    const oldSize = Number(q.get('oldSize')), newSize = Number(q.get('newSize'));
    if (!(oldSize >= 1 && oldSize <= newSize)) return json(res, { error: 'Invalid tree sizes: need 1 <= oldSize <= newSize' }, 400);
    return json(res, { proof: { oldSize, newSize, oldRoot: 'aa'.repeat(32), newRoot: 'cd'.repeat(32), proof: ['11'.repeat(32), '22'.repeat(32), '33'.repeat(32)] } });
  }
  if ((m = /^\/api\/feeds\/domain\/(.+)\.(atom|json)$/.exec(p))) {
    return json(res, { version: 'https://jsonfeed.org/version/1.1', title: `OpenAuthority: CAs for ${decodeURIComponent(m[1])}`, items: [] });
  }
  if ((m = /^\/api\/certificate\/(\d+)$/.exec(p))) {
    const c = F.CAS.find(x => x.id === Number(m[1]));
    if (!c) return json(res, { error: 'Certificate not found' }, 404);
    // A re-enrolled CA's history includes the CAs it was re-enrolled from
    const history = c.id === 1 ? [1, 7] : [c.id];
    const log = F.LOG.filter(l => history.includes(l.ca_id));
    return json(res, {
      ...c, pem_data: F.PEM, audit_log: log, first_seen: c.created_at, last_verified: c.last_success_at,
      next_verification: new Date(Date.now() + 4 * 3600e3).toISOString(),
      total_successful_verifications: log.filter(l => l.success).length, total_failed_verifications: log.filter(l => !l.success).length,
      eligibility_status: { eligible_for_export: [1, 2, 6].includes(c.id) },
      inclusion_proof: { leafHash: 'ab', leafIndex: 3, siblings: [{ hash: '1', position: 'left' }], root: 'cd'.repeat(32), treeSize: 1234 },
      superseded_by: c.superseded_by ?? null, reenrolled_from: c.id === 1 ? 7 : null, history_ca_ids: history
    });
  }
  if (p === '/api/audit/verify') {
    return json(res, { valid: true, summary: `All entries verified ${F.XSS}`, localIntegrity: { valid: true, entriesVerified: 1234, totalEntries: 1234 },
      merkleTree: { currentTreeSize: 1234, computedRoot: 'cd'.repeat(32) },
      externalAnchors: { rekor: { verified: 1, total: 1, results: [{ uuid: F.XSS, valid: true, searchUrl: 'javascript:window.__xss=1' }] } } });
  }
  if (p === '/api/audit') {
    const caId = q.get('ca_id');
    const logs = caId ? F.LOG.filter(l => String(l.ca_id) === caId) : F.LOG;
    const limit = Number(q.get('limit') || 10), page = Number(q.get('page') || 1);
    return json(res, { logs: logs.slice((page - 1) * limit, page * limit), pagination: { page, limit, total: logs.length, totalPages: Math.max(1, Math.ceil(logs.length / limit)) } });
  }
  if ((m = /^\/api\/evidence\/([0-9a-f]{64})$/.exec(p))) {
    const file = path.join(ROOT, 'tests', 'evidence', `${m[1]}.json`);
    if (fs.existsSync(file)) {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=31536000, immutable' });
      return res.end(fs.readFileSync(file));
    }
    return F.EVIDENCE_DOCS[m[1]] ? json(res, F.EVIDENCE_DOCS[m[1]]) : json(res, { error: 'Evidence not found' }, 404);
  }
  if ((m = /^\/api\/transparency\/proof\/(\d+)$/.exec(p))) {
    const e = F.LOG.find(l => String(l.id) === m[1]);
    if (!e) return json(res, { error: 'Log entry not found' }, 404);
    return json(res, { entryId: e.id, proof: { leafHash: e.leaf_hash, leafIndex: e.tree_position, treeSize: 1234, root: 'cd'.repeat(32),
      siblings: [{ hash: '11'.repeat(32), position: 'left' }, { hash: '22'.repeat(32), position: 'right' }] } });
  }
  if (p === '/api/release/summary') {
    return json(res, {
      release: { id: F.RELEASE_ID, release_format: 4, generatedAt: '2026-12-05T00:00:00.000Z', contentHash: 'cc'.repeat(32), checkpoint: { id: 410, treeSize: 1150 } },
      certificates: F.RELEASE_CERTS.map(c => ({ ca_id: c.ca_id, fingerprint_sha256: c.fingerprint_sha256, subject: c.subject,
        ip_scope: c.ip_scope, trust_purposes: c.trust_purposes, dnssec: c.dnssec })),
      excluded: F.RELEASE_EXCLUDED
    });
  }
  if (p === '/api/transparency/tree-head') return json(res, F.TREE_HEAD);
  if (p === '/api/transparency/checkpoints') return json(res, { checkpoints: F.CHECKPOINTS, pagination: { page: 1, limit: 5, total: 12, totalPages: 3 } });
  if (p === '/api/validate-domain') {
    const d = q.get('domain') || '';
    return json(res, d.includes('..') ? { isValid: false, error: 'Domain has an empty label' } : { isValid: true, normalized: d });
  }
  if (p === '/api/reenroll' && req.method === 'POST') {
    return json(res, { message: 'Re-enrolled CA 2: the reissued certificate replaces it and keeps its standing',
      subject: F.CAS[1].subject, fingerprint: F.CAS[1].fingerprint_sha256,
      verifications: [{ domain: F.CAS[1].name_constraints_dns[0], success: true, dnssec: 'unsigned' }] });
  }
  if (p === '/api/upload' && req.method === 'POST') {
    return json(res, { error: 'DNS verification failed for lab.example: record not found',
      verifications: [{ domain: 'ok.example', success: true, dnssec: 'proven' }, { domain: 'lab.example', success: false, error: 'record not found' }] }, 400);
  }
  if (p === '/api/export') {
    const chosen = exportSelection(q);
    if (!chosen) return json(res, { error: 'Invalid filter' }, 400);
    const format = q.get('format') || 'json';
    const headers = {
      'X-Release-Id': String(F.RELEASE_ID), 'X-Checkpoint-Id': '410', 'X-Tree-Size': '1150', 'X-Tree-Root': 'cd'.repeat(32),
      'X-Export-Certificates': `${chosen.length} of ${F.RELEASE_CERTS.length}`
    };
    if (format === 'json') {
      return json(res, {
        manifest: { release_format: 4, certificates: F.RELEASE_CERTS, checkpoint: { id: 410 } },
        release: { id: F.RELEASE_ID }, certificates: chosen, _meta: { excluded: F.RELEASE_EXCLUDED },
        selection: { certificateCount: chosen.length, releaseCertificateCount: F.RELEASE_CERTS.length }
      }, 200, headers);
    }
    const body = chosen.map(c => `# Subject: ${c.subject}\n# Fingerprint: ${c.fingerprint_sha256}\n# Trust: ${c.trust_purposes.join(', ')}\n${F.PEM}`).join('\n');
    // contentHash covers the whole release
    const full = F.RELEASE_CERTS.map(c => `# Subject: ${c.subject}\n# Fingerprint: ${c.fingerprint_sha256}\n# Trust: ${c.trust_purposes.join(', ')}\n${F.PEM}`).join('\n');
    headers['X-Content-Hash'] = crypto.createHash('sha256').update(full).digest('hex');
    res.writeHead(200, { 'Content-Type': 'application/x-pem-file', ...headers });
    return res.end(body);
  }
  return json(res, { error: 'Not found' }, 404);
}

http.createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  if (url.pathname.startsWith('/api/')) return api(req, res, url);
  let file = decodeURIComponent(url.pathname);
  if (file === '/') file = '/index.html';
  // Like Cloudflare Pages: /partials/x.html redirects to /partials/x, which serves x.html
  if (/^\/partials\/[\w-]+\.html$/.test(file)) { res.writeHead(308, { Location: file.slice(0, -5) }); return res.end(); }
  if (/^\/partials\/[\w-]+$/.test(file)) file += '.html';
  const full = path.join(ROOT, path.normalize(file));
  // Like Cloudflare Pages: a path with no file gets 404.html, with status 404
  const notFound = () => {
    res.writeHead(404, { 'Content-Type': TYPES['.html'], ...headersFor(url.pathname) });
    res.end(fs.readFileSync(path.join(ROOT, '404.html')));
  };
  if (!full.startsWith(ROOT) || file.includes('/tests/') || file.includes('/node_modules/')) return notFound();
  fs.readFile(full, (err, data) => {
    if (err) return notFound();
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(full)] || 'application/octet-stream', ...headersFor(url.pathname) });
    res.end(data);
  });
}).listen(PORT, () => console.log(`Test server on http://localhost:${PORT}`));
