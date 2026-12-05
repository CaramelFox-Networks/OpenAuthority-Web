// Contract check against the live API (run on a schedule by .github/workflows/contract.yml):
//   node tests/contract-live.mjs [base-url]
//
// 1. Validates live responses against the schemas the live API publishes at /api/v2/schemas.
// 2. Checks the fields and headers the website relies on.
// 3. Fails if the vendored schemas in tests/schemas (used to keep the mock honest) are out of date.
import { SCHEMA_NAMES, makeValidator, runContract, vendoredSchemas } from './contract-lib.mjs';

const BASE = (process.argv[2] || process.env.OPENAUTHORITY_URL || 'https://openauthority.dev').replace(/\/$/, '');

const get = (path, init) => fetch(BASE + path, { ...init, headers: { 'User-Agent': 'openauthority-web-contract-check', ...(init?.headers || {}) } });

const canonical = v => JSON.stringify(v, (k, x) => (x && typeof x === 'object' && !Array.isArray(x)
  ? Object.fromEntries(Object.keys(x).sort().map(key => [key, x[key]])) : x));

async function main() {
  const live = {};
  for (const name of SCHEMA_NAMES) {
    const r = await get(`/api/v2/schemas/${name}.schema.json`);
    if (!r.ok) throw new Error(`schema ${name}: HTTP ${r.status}`);
    live[name] = await r.json();
  }

  const vendored = vendoredSchemas();
  const stale = SCHEMA_NAMES.filter(n => canonical(live[n]) !== canonical(vendored[n]));

  // A real certificate for the pre-check (nothing is stored; one of the 30 an hour)
  let pem = null;
  try {
    const list = await (await get('/api/v2/certificates?limit=1')).json();
    const id = list.certificates?.[0]?.id;
    if (id) pem = (await (await get(`/api/v2/certificate/${id}`)).json()).pem_data;
  } catch { /* the pre-check is skipped */ }

  const results = await runContract(get, makeValidator(live), { full: true, precheckFile: pem });
  if (stale.length) {
    results.push({ check: 'vendored schemas', problems: stale.map(n => `tests/schemas/${n}.schema.json differs from ${BASE}/api/v2/schemas/${n}.schema.json; update it`) });
  }

  let failed = 0;
  for (const r of results) {
    console.log(`${r.problems.length ? '✗' : '✓'} ${r.check}`);
    for (const p of r.problems) console.log(`    ${p}`);
    if (r.problems.length) failed++;
  }
  console.log(`\n${results.length - failed} of ${results.length} checks passed against ${BASE}`);
  process.exit(failed ? 1 : 0);
}

main().catch(e => { console.error(e); process.exit(1); });
