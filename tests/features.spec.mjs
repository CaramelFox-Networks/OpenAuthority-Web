// Tests for re-enrollment, the pre-check, feeds, service status, consistency
// proofs, Trust Store filters, FAQ links, the theme switch and the API page.
import { test, expect } from '@playwright/test';
import fs from 'node:fs';
import { LISTED } from './fixtures.mjs';

async function open(page, hash) {
  await page.goto('/#' + hash);
  await page.waitForLoadState('networkidle');
}

function watchErrors(page) {
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('console', m => { if (m.type() === 'error' || /Content Security Policy/.test(m.text())) errors.push(m.text()); });
  return errors;
}

test('re-enrollment: both certificates link to each other and history is marked', async ({ page }) => {
  await open(page, 'ca/1');
  await expect(page.locator('#caContent .message-info')).toContainText('Re-enrolled from CA #7');
  await expect(page.locator('#certAuditBody')).toContainText('Re-enrolled');
  await expect(page.locator('#certAuditBody tr.prev-cert').first()).toContainText('Previous certificate');

  await page.goto('/#ca/7');
  await expect(page.locator('#caContent .message-info')).toContainText('replaced');
  await expect(page.locator('#caContent .message-info a')).toHaveAttribute('href', '#ca/1');
  await expect(page.locator('#caStatus .status-badge')).toHaveText('Superseded');
  await expect(page.locator('#certAuditBody')).toContainText('Superseded by reissue');
});

test('CA page offers feeds for each permitted domain', async ({ page }) => {
  await open(page, 'ca/1');
  await expect(page.locator('#caContent a[href="/api/v2/feeds/domain/healthy.example.atom"]')).toBeVisible();
  await expect(page.locator('#caContent a[href="/api/v2/feeds/domain/healthy.example.json"]')).toBeVisible();
});

test('pre-check lists every check with its fix and the records to publish', async ({ page }) => {
  const errors = watchErrors(page);
  await open(page, 'upload');
  await page.setInputFiles('#certFile', { name: 'root.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from([0x30, 1, 2, 3]) });
  await page.click('#precheckBtn');
  const report = page.locator('#precheckResult');
  await expect(report).toContainText('Not ready: 1 check failed');
  await expect(report).toContainText('Publish the TXT record below');
  await expect(report.locator('.check-list li.warn')).toContainText('DNSSEC');
  await expect(report.locator('.precheck-record')).toContainText('_openauthority.new.example.');
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
  expect(errors).toEqual([]);
});

test('pre-check shows re-enrollment and rate limits', async ({ page }) => {
  let reply = { ok: true, outcome: 'reenrollment', reenrolls: 1, checks: [{ check: 'trust-store', status: 'pass', message: 'Re-enrolls CA 1.' }], dnsRecords: [] };
  await page.route('**/api/v2/precheck', route => route.fulfill({ status: 200, json: reply }));
  await open(page, 'upload');
  await page.setInputFiles('#certFile', { name: 'root.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from([0x30, 1, 2, 3]) });
  await page.click('#precheckBtn');
  await expect(page.locator('#precheckResult')).toContainText('this will re-enroll CA #1');

  reply = { ok: true, outcome: 'reinstatement', reinstates: 2, checks: [{ check: 'trust-store', status: 'pass', message: 'Re-verifies CA 2.' }], dnsRecords: [] };
  await page.click('#precheckBtn');
  await expect(page.locator('#precheckResult')).toContainText('CA #2 was revoked after failed checks');

  await page.unroute('**/api/v2/precheck');
  await page.route('**/api/v2/precheck', route => route.fulfill({ status: 429, headers: { 'Retry-After': '1200' }, json: { error: 'Rate limit' } }));
  await page.click('#precheckBtn');
  await expect(page.locator('#precheckResult')).toContainText('about 20 minutes');
});

test('transparency: service status, note key, signed notes and consistency proofs', async ({ page }) => {
  await open(page, 'audit');
  await expect(page.locator('#healthPanel')).toContainText('1 job needs attention');
  await expect(page.locator('#healthPanel li.tone-bad')).toContainText('2 failures in a row');
  await expect(page.locator('#noteKey')).toContainText('tlog.openauthority.dev+1808662d');
  await expect(page.locator('.checkpoint').first().locator('.cp-details')).toHaveCount(2);

  await expect(page.locator('#oldSize')).toHaveValue('1190');
  await expect(page.locator('#newSize')).toHaveValue('1230');
  await page.click('#consistencyForm button');
  await expect(page.locator('#consistencyResult')).toContainText('contains the tree at 1,190 entries');
  await page.fill('#oldSize', '2000');
  await page.click('#consistencyForm button');
  await expect(page.locator('#consistencyResult')).toContainText('no larger than the later size');
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
});

test('footer status dot summarises service health', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#statusLink')).toHaveClass(/tone-bad/, { timeout: 10_000 });
  await expect(page.locator('#statusText')).toHaveText('1 job needs attention');
});

test('watch a domain gives feed links, after validating the name', async ({ page }) => {
  await open(page, 'audit');
  await page.fill('#watchDomain', 'https://Example.COM/path');
  await page.click('#watchForm button');
  await expect(page.locator('#watchResult a').first()).toHaveAttribute('href', /\/api\/v2\/feeds\/domain\/example\.com\.atom$/);
  await page.fill('#watchDomain', 'bad..domain');
  await page.click('#watchForm button');
  await expect(page.locator('#watchResult')).toContainText('Domain has an empty label');
});

test('trust store: filters and sort, kept in the URL', async ({ page }) => {
  await open(page, 'certificates');
  const rows = page.locator('.cert-entry');
  await expect(rows).toHaveCount(LISTED.length);
  await page.selectOption('#certStatus', 'probationary');
  await expect(page).toHaveURL(/#certificates\?status=probationary$/);
  await expect(rows).toHaveCount(1);
  await expect(page.locator('#certSummary')).toContainText('probationary only');

  await page.selectOption('#certStatus', 'all');
  await page.selectOption('#certSort', 'expiry');
  await expect(rows.first()).toContainText('Weak Root');
  await page.selectOption('#certSort', 'name');
  await expect(rows.first()).toContainText('Evil');
  await page.selectOption('#certSort', 'newest');

  // IP scope, DNSSEC (from the signed release) and purpose
  await page.selectOption('#certIp', 'unconstrained');
  await expect(page).toHaveURL(/#certificates\?ip=unconstrained$/);
  await expect(rows).toHaveCount(LISTED.filter(c => c.ip_scope === 'unconstrained').length);
  await expect(page.locator('#certSummary')).toContainText('can sign for any IP');
  await page.selectOption('#certIp', 'all');
  await page.selectOption('#certPurpose', 'email');
  await expect(rows).toHaveCount(LISTED.filter(c => (c.name_constraints_email || []).length).length);
  await expect(rows.first()).toContainText('Healthy Root');
  await page.selectOption('#certPurpose', 'all');
  await page.selectOption('#certDnssec', 'proven');
  await expect(rows.first()).toContainText('Healthy Root');
  await expect(rows.filter({ hasText: 'Open Root' })).toHaveCount(0);

  await page.goto('/#certificates?status=active&sort=name');
  await page.reload();
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#certStatus')).toHaveValue('active');
  await expect(page.locator('#certSort')).toHaveValue('name');
});

test('CA lists follow pagination past 100 CAs', async ({ page }) => {
  const many = Array.from({ length: 250 }, (_, i) => ({ ...LISTED[0], id: 1000 + i, subject: `C=US, CN=Bulk Root ${String(i).padStart(3, '0')}` }));
  await page.route(/\/api\/v2\/certificates\?/, route => {
    const q = new URL(route.request().url()).searchParams;
    const limit = Math.min(100, Number(q.get('limit') || 10)), p = Number(q.get('page') || 1);
    route.fulfill({ json: { certificates: many.slice((p - 1) * limit, p * limit), pagination: { page: p, limit, total: many.length, totalPages: Math.ceil(many.length / limit) } } });
  });
  await open(page, 'audit');
  await expect(page.locator('#logCa option')).toHaveCount(251);
  await page.goto('/#certificates?sort=name');
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#certSummary')).toContainText('250 certificate authorities');
});

test('FAQ answers can be linked to', async ({ page }) => {
  await page.goto('/#faq?q=ip-addresses');
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#faq-ip-addresses')).toHaveClass(/open/);
  await expect(page.locator('#faq-ip-addresses .faq-question')).toHaveAttribute('aria-expanded', 'true');
  await page.click('#faq-feeds .faq-question');
  await expect(page).toHaveURL(/#faq\?q=feeds$/);

  // A link from a CA's details opens the right answer
  await page.goto('/#ca/2');
  await page.click('#caContent a[href="#faq?q=ip-addresses"]');
  await expect(page.locator('#faq-ip-addresses')).toHaveClass(/open/);
});

test('theme switch cycles system, light, dark and is remembered', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' });
  await page.goto('/');
  const bg = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  const light = await bg();
  await page.click('#themeToggle');            // system -> light
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  await page.click('#themeToggle');            // light -> dark
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  expect(await bg()).not.toBe(light);
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  await page.click('#themeToggle');            // dark -> system
  await expect(page.locator('html')).not.toHaveAttribute('data-theme', /./);
  expect(await bg()).toBe(light);
});

test('the Docs page links the protocol and the OpenAPI document and the site calls /api/v2', async ({ page }) => {
  const calls = [];
  page.on('request', r => { const u = new URL(r.url()); if (u.pathname.startsWith('/api/')) calls.push(u.pathname); });
  await open(page, 'developers');
  await expect(page.locator('a[href="/api/v2/openapi.json"]')).toBeVisible();
  await expect(page.locator('.doc-links a[href$="/docs/PROTOCOL.md"]')).toBeVisible();
  await expect(page.locator('.doc-links a[href$="/docs/runbooks/README.md"]')).toBeVisible();
  await expect(page.locator('.doc-links a[href$="/client/README.md"]')).toBeVisible();
  for (const view of ['', 'certificates', 'audit', 'install', 'upload']) await open(page, view);
  expect(calls.length).toBeGreaterThan(0);
  expect(calls.filter(p => !p.startsWith('/api/v2/'))).toEqual([]);
});

test('trust store badges come from the release summary, not the full signed release', async ({ page }) => {
  const calls = [];
  page.on('request', r => { if (r.url().includes('/api/')) calls.push(new URL(r.url()).pathname + new URL(r.url()).search); });
  await page.goto('/#certificates');
  await page.waitForLoadState('networkidle');
  await expect(page.locator('.cert-entry').first().locator('.ca-badge', { hasText: /^DNSSEC$/ })).toBeVisible();
  await expect(page.locator('.cert-entry', { hasText: 'Weak Root' }).locator('.ca-badge', { hasText: 'Not in release' })).toHaveAttribute('title', /Left out of trust store release #9/);
  expect(calls).toContain('/api/v2/release/summary');
  expect(calls.filter(c => c.startsWith('/api/v2/export'))).toEqual([]);
});

test('without the release summary, badges fall back to the full signed release', async ({ page }) => {
  await page.route('**/api/v2/release/summary', route => route.fulfill({ status: 404, contentType: 'application/json', body: '{"error":"Not found"}' }));
  const exportCalls = [];
  page.on('request', r => { if (r.url().includes('/api/v2/export?format=json')) exportCalls.push(r.url()); });
  await page.goto('/#certificates');
  await page.waitForLoadState('networkidle');
  await expect(page.locator('.cert-entry').first().locator('.ca-badge', { hasText: /^DNSSEC$/ })).toBeVisible();
  expect(exportCalls.length).toBe(1);
});

test('partials load without redirects and every module is preloaded', async ({ page }) => {
  const redirects = [];
  page.on('response', r => { if (r.status() >= 300 && r.status() < 400) redirects.push(r.url()); });
  await page.goto('/#faq');
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#faq .faq-question').first()).toBeVisible();
  expect(redirects).toEqual([]);
  const preloaded = await page.$$eval('link[rel="modulepreload"]', ls => ls.map(l => l.getAttribute('href')));
  const modules = fs.readdirSync(new URL('../js', import.meta.url)).filter(f => f.endsWith('.js') && f !== 'theme-init.js').map(f => `js/${f}`);
  expect(preloaded.sort()).toEqual(modules.sort());
});

test('an unknown address says so on the home page', async ({ page }) => {
  await page.goto('/#no-such-page');
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#notFound')).toBeVisible();
  await expect(page.locator('#notFound')).toContainText('There is no page at #no-such-page');
  await page.locator('.tab[data-tab="faq"]').click();
  await page.locator('.brand').click();
  await expect(page.locator('#notFound')).toBeHidden();
});

test('evidence opened from the log names its entry and inclusion proof', async ({ page }) => {
  await page.goto('/#audit');
  await page.waitForLoadState('networkidle');
  const link = page.locator('#auditLog a', { hasText: 'Evidence' }).first();
  await expect(link).toHaveAttribute('href', /^#evidence\/[0-9a-f]{64}\?entry=\d+&ca=\d+$/);
  await link.click();
  const box = page.locator('#evidenceEntry');
  await expect(box).toContainText(/Recorded as log entry \d+ for \w+ Root\./);
  await expect(box).toContainText('of the current 1,234-entry tree');
  await expect(box.locator('a[href^="/api/v2/transparency/proof/"]')).toBeVisible();
  await expect(box.locator('a[href^="#audit?ca="]')).toBeVisible();
});

test('enroll: a key shared by several CAs offers a choice and re-enrolls the chosen one', async ({ page }) => {
  await page.route('**/api/v2/upload', route => route.fulfill({ status: 409, contentType: 'application/json',
    body: JSON.stringify({ error: 'CAs 2, 6 all use this key, so it isn\'t clear which one this certificate replaces. Re-enroll one of them: POST /api/reenroll with certificate and ca_id.' }) }));
  let sent = null;
  page.on('request', r => { if (r.url().endsWith('/api/v2/reenroll')) sent = r.postData(); });
  await page.goto('/#upload');
  await page.waitForLoadState('networkidle');
  await page.setInputFiles('#certFile', { name: 'root.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from('-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n') });
  await page.locator('#submitBtn').click();
  await expect(page.locator('#message')).toContainText('More than one CA in the store uses this key');
  await expect(page.locator('[data-reenroll-ca]')).toHaveCount(2);
  await page.locator('[data-reenroll-ca="2"]').click();
  await expect(page.locator('#message .message-success')).toContainText('Re-enrolled CA 2');
  expect(sent).toContain('name="ca_id"');
  expect(sent).toMatch(/name="ca_id"\r\n\r\n2\r\n/);
});

// ------------------------------------------------------------------ OpenAuthority 3.0

test('weak DNSSEC: badge, CA page detail and weak links', async ({ page }) => {
  await page.goto('/#certificates');
  await page.waitForLoadState('networkidle');
  const evil = page.locator('.cert-entry', { hasText: 'Evil' }).locator('.cert-badges');
  await expect(evil.locator('.ca-badge', { hasText: 'DNSSEC · weak' })).toBeVisible();
  await expect(evil.locator('.ca-badge', { hasText: /^DNSSEC$/ })).toHaveCount(0);
  await page.goto('/#ca/1');
  await expect(page.locator('#ca .weak-links')).toContainText('RSA/SHA-1 (algorithm 7)');
  await page.goto('/#ca/6');
  await expect(page.locator('#ca')).toContainText('own zone signs with a weak algorithm');
  await expect(page.locator('#ca .event-badge', { hasText: 'weak algorithm' })).toBeVisible();
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
});

test('evidence viewer flags weak DNSSEC algorithms and weak links', async ({ page }) => {
  const hash = '388b5c578b33a0ca3509065a1eb5ea2d86389aa968ff754cec574bfb0c0b0142';
  await page.route(`**/api/v2/evidence/${hash}`, async route => {
    const doc = JSON.parse(fs.readFileSync(new URL(`./evidence/${hash}.json`, import.meta.url), 'utf8'));
    doc.dnssec = { status: 'weak', detail: 'weak', weak_links: [{ zone: 'com', problem: 'ECDSA P-256 (algorithm 13)' }] };
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(doc) });
  });
  await page.goto(`/#evidence/${hash}`);
  const view = page.locator('#evidenceView');
  await expect(view.locator('.event-badge', { hasText: 'weak algorithm' })).toBeVisible();
  const com = view.locator('.chain-zone').filter({ has: page.locator('.chain-zone-name', { hasText: /^\s*com\s*$/ }) });
  await expect(com.locator('.weak-links')).toContainText('ECDSA P-256');
  await expect(view.locator('.chain-list .weak-alg').first()).toContainText('ECDSAP256SHA256, weak');
});

test('transparency: hybrid signing keys and the key transition', async ({ page }) => {
  await page.goto('/#audit');
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#treeHead')).toContainText('Ed25519 + ML-DSA-65');
  await expect(page.locator('#noteKey')).toContainText('Since checkpoint #411, the key transition');
  await expect(page.locator('#noteKey')).toContainText('35'.repeat(32));
  await expect(page.locator('#noteKey')).toContainText('Note verifier key (Ed25519, from the transition)');
  const cps = page.locator('.checkpoint');
  await expect(cps.nth(0).locator('.anchor-badge', { hasText: 'Ed25519 + ML-DSA-65' })).toBeVisible();
  await expect(cps.nth(1).locator('.anchor-badge', { hasText: 'Key transition' })).toBeVisible();
  await expect(cps.nth(2).locator('.anchor-badge', { hasText: 'P-256' })).toBeVisible();
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
});

test('transparency: before the key transition the hybrid keys are shown as pending', async ({ page }) => {
  await page.route('**/api/v2/public-key', async route => {
    const r = await route.fetch(); const d = await r.json();
    route.fulfill({ response: r, body: JSON.stringify({ ...d, keyTransition: null }) });
  });
  await page.goto('/#audit');
  await expect(page.locator('#noteKey')).toContainText('The log signs with ECDSA P-256 today');
});

test('CA key policy: RSA >= 3072 or ECDSA P-384 only', async ({ page }) => {
  await page.goto('/');
  const r = await page.evaluate(async () => {
    const { weakKeyReason } = await import('/js/badges.js');
    return {
      rsa4096: weakKeyReason({ type: 'RSA', bits: 4096, signature_algorithm: 'sha256WithRSAEncryption' }),
      rsa2048: weakKeyReason({ type: 'RSA', bits: 2048, signature_algorithm: 'sha256WithRSAEncryption' }),
      rsaSha1: weakKeyReason({ type: 'RSA', bits: 4096, signature_algorithm: 'sha1WithRSAEncryption' }),
      p384: weakKeyReason({ type: 'EC', curve: 'P-384', signature_algorithm: 'ecdsa-with-SHA384' }),
      p256: weakKeyReason({ type: 'EC', curve: 'P-256', signature_algorithm: 'ecdsa-with-SHA256' }),
      ed25519: weakKeyReason({ type: 'Ed25519', signature_algorithm: 'Ed25519' })
    };
  });
  expect(r.rsa4096).toBe('');
  expect(r.p384).toBe('');
  expect(r.rsa2048).toContain('under 3072 bits');
  expect(r.rsaSha1).toContain('sha1WithRSAEncryption');
  expect(r.p256).toContain('only P-384 is allowed');
  expect(r.ed25519).toContain('only RSA and ECDSA P-384');
});

// ------------------------------------------------------------------ Release 4 layout

test('home: the live status panel summarises the trust store, release, log, keys and jobs', async ({ page }) => {
  await page.goto('/');
  const panel = page.locator('#statusPanel');
  await expect(panel.locator('[data-stat="cas"]')).toHaveText(`${LISTED.filter(c => c.status === 'active').length} active CAs`, { timeout: 10_000 });
  await expect(panel.locator('[data-stat="release"]')).toContainText('#9');
  await expect(panel.locator('[data-stat="entries"]')).toHaveText('1,234 entries');
  await expect(panel.locator('[data-stat="keys"]')).toHaveText('Ed25519 + ML-DSA-65');
  await expect(panel.locator('[data-stat="keysNote"]')).toContainText('since checkpoint #411');
  await expect(panel.locator('[data-stat="health"]')).toContainText('1 job needs attention');
  await page.click('.hero .btn-primary');
  await expect(page).toHaveURL(/#install$/);
});

test('transparency: the section menu scrolls to each section and marks it', async ({ page }) => {
  await open(page, 'audit');
  await page.click('.section-nav [data-jump="auditEntries"]');
  await expect(page).toHaveURL(/#audit$/);
  await expect(page.locator('#auditEntries')).toBeInViewport();
  await expect(page.locator('.section-nav [data-jump="auditEntries"]')).toHaveAttribute('aria-current', 'true');
});

test('evidence: a resolver answer that needed retries says how many queries it took', async ({ page }) => {
  const hash = '388b5c578b33a0ca3509065a1eb5ea2d86389aa968ff754cec574bfb0c0b0142';
  await page.route(`**/api/v2/evidence/${hash}`, async route => {
    const doc = JSON.parse(fs.readFileSync(new URL(`./evidence/${hash}.json`, import.meta.url), 'utf8'));
    doc.responses[0].attempts = 3;
    route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(doc) });
  });
  await page.goto(`/#evidence/${hash}`);
  await expect(page.locator('#evidenceView')).toContainText('after 3 queries');
});
