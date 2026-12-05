// The mock API (tests/server.mjs) must match the backend's published JSON
// Schemas (vendored in tests/schemas), so the site isn't tested against a mock
// that has drifted from the real API. The scheduled workflow checks the live API.
import { test, expect } from '@playwright/test';
import { makeValidator, runContract, vendoredSchemas } from './contract-lib.mjs';

test('the mock API matches the published JSON Schemas', async ({ request }) => {
  const validate = makeValidator(vendoredSchemas());
  const get = async (path, init) => {
    const r = init?.method === 'POST' ? await request.post(path, { multipart: {} }) : await request.get(path);
    return { status: r.status(), headers: { get: h => r.headers()[h.toLowerCase()] ?? null }, json: () => r.json() };
  };
  const results = await runContract(get, validate);
  const problems = results.flatMap(r => r.problems.map(p => `${r.check}: ${p}`));
  expect(problems).toEqual([]);

  // The pre-check report too
  const pre = await request.post('/api/v2/precheck', { multipart: { certificate: { name: 'ca.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from('x') } } });
  expect(validate('precheck', await pre.json())).toEqual([]);
});
