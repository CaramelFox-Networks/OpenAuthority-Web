// API contract checks shared by the mock test (tests/contract.spec.mjs) and the
// scheduled check against the live API (tests/contract-live.mjs).
//
// Each response is validated against the backend's published JSON Schema, and
// the fields and headers this website relies on are checked explicitly.
import Ajv2020 from 'ajv/dist/2020.js';
import addFormats from 'ajv-formats';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const SCHEMA_NAMES = ['certificate', 'checkpoint', 'error', 'evidence', 'log-entry', 'precheck', 'release', 'release-summary', 'tree-head'];
export const VENDORED_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'schemas');

export function vendoredSchemas() {
  return Object.fromEntries(SCHEMA_NAMES.map(n => [n, JSON.parse(fs.readFileSync(path.join(VENDORED_DIR, `${n}.schema.json`), 'utf8'))]));
}

export function makeValidator(schemas) {
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  addFormats(ajv);
  for (const schema of Object.values(schemas)) ajv.addSchema(schema);
  return (name, data) => {
    const validate = ajv.getSchema(schemas[name].$id);
    if (validate(data)) return [];
    return validate.errors.slice(0, 5).map(e => `${name}${e.instancePath || ''} ${e.message}${e.params?.allowedValues ? ` (${e.params.allowedValues.join(', ')})` : ''}`);
  };
}

// Fields the website reads, beyond what each schema requires
const SITE_FIELDS = {
  certificate: ['status', 'not_after', 'created_at', 'last_check_at', 'name_constraints_email', 'ip_scope', 'key', 'last_success_at', 'consecutive_failures', 'successful_verification_count'],
  detail: ['audit_log', 'eligibility_status', 'pem_data', 'superseded_by', 'reenrolled_from', 'history_ca_ids', 'next_verification'],
  treeHead: ['checkpointId', 'currentTreeSize', 'rootHash', 'timestamp'],
  health: ['status', 'timestamp', 'cron']
};
const missing = (obj, fields, label) => fields.filter(f => !(f in (obj || {}))).map(f => `${label}: missing field "${f}" used by the website`);

/**
 * Run every check. `get(path, init)` returns { status, headers: Headers-like with .get(), json() }.
 * `opts.full` adds the release, evidence, export-header and pre-check checks (live API only).
 * Returns a list of { check, problems: [] }.
 */
export async function runContract(get, validate, { full = false, precheckFile = null } = {}) {
  const results = [];
  const check = async (name, fn) => {
    try { results.push({ check: name, problems: (await fn()) || [] }); }
    catch (e) { results.push({ check: name, problems: [`request failed: ${e.message}`] }); }
  };

  let firstCa = null;
  await check('GET /certificates', async () => {
    const r = await get('/api/v2/certificates?limit=100');
    const d = await r.json();
    if (r.status !== 200) return [`status ${r.status}`];
    firstCa = d.certificates?.[0];
    return [
      ...(Array.isArray(d.certificates) ? [] : ['certificates is not an array']),
      ...missing(d.pagination, ['total', 'totalPages'], 'pagination'),
      ...(d.certificates || []).flatMap(c => [...validate('certificate', c), ...missing(c, SITE_FIELDS.certificate, `CA ${c.id}`)])
    ];
  });

  await check('GET /certificate/{id}', async () => {
    if (!firstCa) return ['no CA to fetch'];
    const r = await get(`/api/v2/certificate/${firstCa.id}`);
    const d = await r.json();
    return [...validate('certificate', d), ...missing(d, SITE_FIELDS.detail, `CA ${firstCa.id} detail`),
      ...(d.audit_log || []).slice(0, 20).flatMap(l => validate('log-entry', l))];
  });

  await check('GET /certificate/{missing} (error document)', async () => {
    const r = await get('/api/v2/certificate/999999999');
    return r.status === 404 ? validate('error', await r.json()) : [`expected 404, got ${r.status}`];
  });

  await check('GET /audit-log', async () => {
    const r = await get('/api/v2/audit-log?limit=20');
    const d = await r.json();
    return [...missing(d.pagination, ['total', 'totalPages'], 'pagination'), ...(d.logs || []).flatMap(l => validate('log-entry', l))];
  });

  await check('GET /transparency/tree-head', async () => {
    const d = await (await get('/api/v2/transparency/tree-head')).json();
    return [...validate('tree-head', d), ...missing(d, SITE_FIELDS.treeHead, 'tree head')];
  });

  await check('GET /transparency/checkpoints', async () => {
    const d = await (await get('/api/v2/transparency/checkpoints?limit=5')).json();
    return (d.checkpoints || []).flatMap(c => validate('checkpoint', c));
  });

  await check('GET /health', async () => {
    const d = await (await get('/api/v2/health')).json();
    return [...missing(d, SITE_FIELDS.health, 'health'),
      ...(d.cron || []).flatMap(s => missing(s, ['step', 'lastSuccessAt', 'consecutiveFailures'], `cron step ${s.step}`))];
  });

  await check('GET /release/summary', async () => {
    const r = await get('/api/v2/release/summary');
    if (r.status !== 200) return [`status ${r.status}`];
    return validate('release-summary', await r.json());
  });

  if (!full) return results;

  await check('release summary matches the signed release', async () => {
    const s = await (await get('/api/v2/release/summary')).json();
    const d = await (await get('/api/v2/export?format=json&ip_scope=any')).json();
    const ids = list => (list || []).map(c => c.ca_id).sort((a, b) => a - b).join(',');
    const problems = [];
    if (s.release?.id !== d.release?.id) problems.push(`release id ${s.release?.id} vs ${d.release?.id} (a release may have been published in between)`);
    if (s.release?.contentHash !== d.manifest?.contentHash) problems.push('contentHash differs from the signed manifest');
    if (ids(s.certificates) !== ids(d.manifest?.certificates)) problems.push(`CA ids ${ids(s.certificates)} vs ${ids(d.manifest?.certificates)}`);
    return problems;
  });

  await check('GET /export?format=json (release)', async () => {
    const d = await (await get('/api/v2/export?format=json&ip_scope=any')).json();
    return [...validate('release', d.release),
      ...(d.manifest?.certificates || []).flatMap(c => missing(c, ['ca_id', 'fingerprint_sha256', 'subject', 'dnssec', 'ip_scope', 'trust_purposes'], `release CA ${c.ca_id}`))];
  });

  await check('GET /export?format=pem headers', async () => {
    const r = await get('/api/v2/export?format=pem&ip_scope=any');
    return ['X-Export-Certificates', 'X-Content-Hash', 'X-Release-Id', 'X-Checkpoint-Id', 'X-Tree-Root']
      .filter(h => !r.headers.get(h)).map(h => `missing header ${h}`);
  });

  await check('GET /evidence/{sha256}', async () => {
    const d = await (await get('/api/v2/audit-log?limit=50')).json();
    const hash = (d.logs || []).map(l => /\[evidence sha256:([0-9a-f]{64})\]/.exec(l.details || '')?.[1]).find(Boolean);
    if (!hash) return ['no evidence reference in the latest log entries'];
    return validate('evidence', await (await get(`/api/v2/evidence/${hash}`)).json());
  });

  if (precheckFile) {
    await check('POST /precheck', async () => {
      const fd = new FormData();
      fd.append('certificate', new Blob([precheckFile]), 'ca.pem');
      const r = await get('/api/v2/precheck', { method: 'POST', body: fd });
      return r.status === 429 ? [] : validate('precheck', await r.json());
    });
  }
  return results;
}
