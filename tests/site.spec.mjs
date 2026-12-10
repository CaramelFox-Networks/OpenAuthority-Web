// End-to-end tests for the OpenAuthority website against the mock API in
// tests/server.mjs. The server applies _headers, so the Content-Security-Policy
// is enforced throughout.
import { test, expect } from '@playwright/test';
import fs from 'node:fs';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { LOG } from './fixtures.mjs';

const require = createRequire(import.meta.url);
const AXE = fs.readFileSync(require.resolve('axe-core/axe.min.js'), 'utf8');
const VIEWS = ['home', 'upload', 'certificates', 'certificates?view=cards', 'audit', 'install', 'faq', 'developers', 'about', 'ca/1', 'ca/7',
  'evidence/388b5c578b33a0ca3509065a1eb5ea2d86389aa968ff754cec574bfb0c0b0142',
  'evidence/94707cd79d1758d09dcdc9202c86a1dd774f3c7bd11b03c2cf7ff2b593d40fc5'];

// Collect page errors and CSP violations; fail the test if any appear
function watchErrors(page) {
  const errors = [];
  page.on('pageerror', e => errors.push(`pageerror: ${e.message}`));
  page.on('console', m => {
    if (m.type() === 'error' || /Content Security Policy|Refused to/.test(m.text())) errors.push(`console: ${m.text()}`);
  });
  return errors;
}

async function open(page, hash) {
  await page.goto('/#' + hash);
  await page.waitForLoadState('networkidle');
}

// ------------------------------------------------------------------ general

for (const width of [320, 375, 1280]) {
  test(`every view renders without errors, CSP violations or sideways scrolling at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 850 });
    const errors = watchErrors(page);
    for (const view of VIEWS) {
      await open(page, view);
      const scrollWidth = await page.evaluate(() => document.documentElement.scrollWidth);
      expect(scrollWidth, `${view} scroll width`).toBeLessThanOrEqual(width);
    }
    expect(await page.evaluate(() => window.__xss)).toBeUndefined();
    expect(errors).toEqual([]);
  });
}

for (const scheme of ['light', 'dark']) {
  test(`no WCAG A/AA accessibility violations (${scheme})`, async ({ page }) => {
    // Reduced motion: measure final colours, not tabs mid fade-in
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
    const failures = [];
    for (const view of VIEWS) {
      await open(page, view);
      if (view === 'faq') await page.locator('.faq-question').evaluateAll(qs => qs.forEach(q => q.click()));
      // Evaluated through the DevTools protocol: the page's CSP (correctly) blocks inline scripts
      await page.evaluate(AXE);
      const violations = await page.evaluate(async () =>
        (await window.axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'best-practice'] })).violations
          .map(v => `${v.id}: ${v.nodes.map(n => n.target.join(' ')).slice(0, 3).join(', ')}`));
      failures.push(...violations.map(v => `${view}: ${v}`));
    }
    expect(failures).toEqual([]);
  });
}

test('works without JavaScript: the notice links to the trust store', async ({ browser }) => {
  const context = await browser.newContext({ javaScriptEnabled: false });
  const page = await context.newPage();
  await page.goto('/');
  await expect(page.locator('.noscript')).toContainText('needs JavaScript');
  await expect(page.locator('.noscript a[href*="format=p11-kit"]')).toBeVisible();
  await context.close();
});

test('footer years follow the current date', async ({ page }) => {
  await page.clock.install({ time: new Date('2028-06-01T12:00:00Z') });
  await page.goto('/');
  await expect(page.locator('#copyrightYears')).toHaveText('2026–2028');
});

// ------------------------------------------------------------------ routing and dialog

test('CA page: opened from the list, Back returns to it, deep links and titles', async ({ page }) => {
  await open(page, 'certificates');
  await page.locator('.cert-entry .cert-link').first().click();
  await expect(page).toHaveURL(/#ca\/1$/);
  await expect(page.locator('#caTitle')).toHaveText('Healthy Root');
  await expect(page).toHaveTitle('Healthy Root | OpenAuthority');
  await expect(page.locator('.tab[data-tab="certificates"]')).toHaveAttribute('aria-current', 'page');
  expect(await page.evaluate(() => document.activeElement?.id)).toBe('caTitle');

  await page.goBack();
  await expect(page).toHaveURL(/#certificates$/);
  await expect(page.locator('#certificates')).toBeVisible();
  await expect(page.locator('#ca')).toBeHidden();

  // A click anywhere on a table row opens its CA; the page's Back link returns
  await page.locator('tr.cert-row', { hasText: 'Open Root' }).locator('td[data-label="Expires"]').click();
  await expect(page).toHaveURL(/#ca\/2$/);
  await expect(page.locator('#caTitle')).toHaveText('Open Root');
  await page.click('#caBack');
  await expect(page).toHaveURL(/#certificates$/);

  await page.goto('/#ca/999');
  await expect(page.locator('#caContent')).toContainText('This certificate was not found');
});

test('CA page: a re-enrollment says whether probation started over', async ({ page }) => {
  await page.goto('/#ca/1');
  await expect(page.locator('#ca')).toContainText('Its status, probation progress and history carried over');

  await page.route('**/api/v2/certificate/1', async route => {
    const body = await (await route.fetch()).json();
    body.audit_log = body.audit_log.map(l => l.check_type === 'certificate_reenrolled'
      ? { ...l, details: `${l.details}. It was still probationary, so probation starts over` } : l);
    await route.fulfill({ json: body });
  });
  await page.reload();
  await expect(page.locator('#ca')).toContainText('It was still probationary, so its probation started over');
});

test('CA page: probation days count from probation_started_at', async ({ page }) => {
  await page.goto('/#ca/5');
  await expect(page.locator('#caTitle')).toHaveText('Probe Root');
  await expect(page.locator('.eligibility-box')).toContainText('1/7 days');
  await expect(page.locator('.eligibility-box')).toContainText('12/28 passed');
});

// ------------------------------------------------------------------ trust store

test('trust store shows the right badges for each CA', async ({ page }) => {
  await open(page, 'certificates');
  const badges = name => page.locator('.cert-entry', { hasText: name }).locator('.cert-badges');
  await expect(badges('Healthy Root')).toContainText('DNSSEC');
  await expect(badges('Healthy Root')).toContainText('IP: RDAP-verified');
  await expect(badges('Open Root')).toContainText('No DNSSEC');
  await expect(badges('Open Root')).toContainText('IP: any');
  await expect(badges('Failing Root')).toContainText('Failing checks 2/3');
  await expect(badges('Failing Root')).toContainText('Stale');
  await expect(badges('Failing Root')).not.toContainText('Not in release');
  await expect(badges('Weak Root')).toContainText('Not in release');
  await expect(badges('Weak Root')).toContainText('Expires soon');
  await expect(badges('Weak Root')).toContainText('Weak key');
  await expect(badges('Probe Root')).toContainText('DNSSEC');
  await expect(badges('Probe Root')).not.toContainText('IP:');
  // The table shows two names and counts the rest; the cards show them all, with the key
  await expect(page.locator('.cert-row', { hasText: 'Healthy Root' })).toContainText('+1 more');
  await page.click('[data-cert-layout="cards"]');
  await expect(page.locator('.cert-item', { hasText: 'Healthy Root' })).toContainText('Email: healthy.example');
  await expect(page.locator('.cert-item', { hasText: 'Healthy Root' })).toContainText('RSA 4096 · SHA-512');
  await expect(page.locator('.cert-item', { hasText: 'Healthy Root' }).locator('.fingerprint .copy-btn')).toHaveAttribute('data-copy', '1'.repeat(64));
});

test('trust store: the table or cards choice is remembered', async ({ page }) => {
  await open(page, 'certificates');
  await expect(page.locator('.cert-table')).toBeVisible();
  await expect(page.locator('[data-cert-layout="table"]')).toHaveAttribute('aria-pressed', 'true');
  await page.click('[data-cert-layout="cards"]');
  await expect(page.locator('.cert-item')).toHaveCount(6);
  await page.reload();
  await page.waitForLoadState('networkidle');
  await expect(page.locator('[data-cert-layout="cards"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.locator('.cert-table')).toHaveCount(0);
});

// ------------------------------------------------------------------ transparency

test('transparency: tree head, checkpoints, labelled log entries', async ({ page }) => {
  await open(page, 'audit');
  await expect(page.locator('#treeHead')).toContainText('1,234');
  await expect(page.locator('.checkpoint').nth(1)).toContainText('Rekor');
  await expect(page.locator('#auditLog tbody tr')).toHaveCount(Math.min(LOG.length, 10)); // one page
  await expect(page.locator('#auditLog')).toContainText('Promoted to active');
  await expect(page.locator('#auditLog')).toContainText('TXT record not found');
  await page.click('#verifyAuditBtn');
  await expect(page.locator('#auditVerifyResult .entry-links a')).toHaveAttribute('href', '#');
});

test('transparency: log filters work and are kept in the URL', async ({ page }) => {
  await open(page, 'audit');
  await page.selectOption('#logType', 'failures');
  await expect(page).toHaveURL(/#audit\?type=failures$/);
  await expect(page.locator('#auditLog tbody tr')).toHaveCount(1);
  await expect(page.locator('#auditLog tbody tr')).toContainText('failing.example');
  await expect(page.locator('#logFilterNote')).toContainText('1 matching entry');

  await page.selectOption('#logType', 'all');
  await page.selectOption('#logCa', '1');
  await expect(page).toHaveURL(/#audit\?ca=1$/);
  await expect(page.locator('#auditLog tbody tr')).toHaveCount(LOG.filter(l => l.ca_id === 1).length);

  await page.goto('/#audit?ca=5&type=events');
  await page.reload();
  await page.waitForLoadState('networkidle');
  await expect(page.locator('#logCa')).toHaveValue('5');
  await expect(page.locator('#logType')).toHaveValue('events');
  await expect(page.locator('#auditLog tbody tr')).toHaveCount(1);
  await expect(page.locator('#auditLog tbody tr')).toContainText('Enrolled');
});

test('a failed load offers "Try again", which recovers', async ({ page }) => {
  let fail = true;
  await page.route('**/api/v2/transparency/tree-head', route => (fail ? route.fulfill({ status: 500, body: '{}' }) : route.fallback()));
  await open(page, 'audit');
  await expect(page.locator('#treeHead [data-retry="treeHead"]')).toBeVisible();
  fail = false;
  await page.click('#treeHead [data-retry="treeHead"]');
  await expect(page.locator('#treeHead')).toContainText('1,234');
});

test('relative times stay fresh while the page is open', async ({ page }) => {
  await page.clock.install();
  await open(page, 'audit');
  const latest = page.locator('#treeHead time').first();
  await expect(latest).toHaveText('20 min ago');
  await page.clock.fastForward(11 * 60 * 1000);
  await expect(latest).toHaveText('31 min ago');
});

// ------------------------------------------------------------------ install

test('install: strictness controls the selection, every link and the client command', async ({ page }) => {
  await open(page, 'install');
  const cmd = page.locator('.platform-group[data-group="client"] .platform-content.active [data-client-cmd]');
  await expect(cmd).toHaveText('sudo openauthority install');
  await expect(page.locator('#exportPreview')).toContainText('1 of 3');
  await expect(page.locator('#exportPreview')).toContainText('can sign for any IP address');
  await expect(page.locator('#dl-pem')).toHaveAttribute('href', /ip_scope=bounded/);
  await expect(page.locator('#releaseInfo')).toContainText('Matches the signed release');

  await page.click('.strict-option:has(input[value=relaxed]) .strict-title');
  await expect(page.locator('#exportPreview')).toContainText('3 of 3');
  await expect(page.locator('#dl-p11kit')).toHaveAttribute('href', /format=p11-kit&ip_scope=any/);
  await expect(page.locator('#exportCurl')).toContainText('ip_scope=any');
  await expect(cmd).toHaveText('sudo openauthority install --ip-scope any');

  await page.check('#exportEmailOnly');
  await expect(page.locator('#exportPreview')).toContainText('1 of 3');
  await expect(page.locator('#exportPreview')).toContainText('not trusted for email');
  await expect(cmd).toHaveText('sudo openauthority install --ip-scope any --purpose email');

  await page.reload();
  await page.waitForLoadState('networkidle');
  await expect(page.locator('input[value=relaxed]')).toBeChecked();
  await expect(page.locator('#exportEmailOnly')).toBeChecked();
});

test('install: Strictest asks the client for proven DNSSEC, and each system has its own steps', async ({ page }) => {
  await open(page, 'install');
  await page.click('.strict-option:has(input[value=strictest]) .strict-title');
  const client = page.locator('.platform-group[data-group="client"]');
  await client.locator('.platform-tab[data-platform="windows"]').click();
  await expect(client.locator('.platform-tab[data-platform="windows"]')).toHaveAttribute('aria-pressed', 'true');
  await expect(client.locator('.platform-content.active [data-client-cmd]')).toHaveText('& "C:\\Program Files\\OpenAuthority\\openauthority.exe" install --dnssec proven');
  // The manual instructions switch on their own
  const manual = page.locator('.platform-group[data-group="manual"]');
  await expect(manual.locator('.platform-tab[data-platform="windows"]')).toHaveAttribute('aria-pressed', 'false');
});

test('install: the old #export address still works', async ({ page }) => {
  await open(page, 'export');
  await expect(page).toHaveURL(/#install$/);
  await expect(page.locator('#install h1')).toHaveText('Install the trust store');
  await expect(page.locator('.tab[data-tab="install"]')).toHaveAttribute('aria-current', 'page');
});

test('install: an empty selection disables downloads and offers Relaxed', async ({ page }) => {
  await page.route(/\/api\/v2\/export\?format=pem&ip_scope=bounded/, route =>
    route.fulfill({ status: 200, headers: { 'X-Export-Certificates': '0 of 3' }, body: '' }));
  await open(page, 'install');
  await expect(page.locator('#exportPreview')).toContainText('0 of 3');
  await expect(page.locator('#dl-pem')).toHaveAttribute('aria-disabled', 'true');
  await page.click('[data-export-level="relaxed"]');
  await expect(page.locator('input[value=relaxed]')).toBeChecked();
  await expect(page.locator('#exportPreview')).toContainText('3 of 3');
  await expect(page.locator('#dl-pem')).not.toHaveAttribute('aria-disabled', 'true');
});

// ------------------------------------------------------------------ enroll

test('enroll: fingerprint in the browser, DNS check and upload results', async ({ page }) => {
  const der = Buffer.from([0x30, 0x82, 0x01, 0x0a, ...crypto.randomBytes(266)]);
  const pem = `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
  const fingerprint = crypto.createHash('sha512').update(der).digest('hex');
  let googleHasRecord = false;
  await page.route(/cloudflare-dns\.com|dns\.google/, route => {
    const name = new URL(route.request().url()).searchParams.get('name');
    const google = route.request().url().includes('dns.google');
    const hit = name.startsWith('_openauthority.') && (!google || googleHasRecord);
    route.fulfill({ status: 200, headers: { 'access-control-allow-origin': '*', 'content-type': 'application/json' },
      body: JSON.stringify({ Status: 0, AD: true, Answer: hit ? [{ name, type: 16, data: `"openauthority-ca-sha512=${fingerprint}"` }] : [] }) });
  });

  await open(page, 'upload');
  await page.setInputFiles('#certFile', { name: 'root.pem', mimeType: 'application/x-pem-file', buffer: Buffer.from(pem) });
  await expect(page.locator('.fp-value')).toHaveText(fingerprint);

  await page.fill('#dnsDomain', 'Example.COM.');
  await expect(page.locator('#dnsRecord')).toContainText('_openauthority.example.com.');
  await page.click('#dnsCheckBtn');
  await expect(page.locator('#dnsCheckResult')).toContainText("isn't visible to both resolvers");
  googleHasRecord = true;
  await page.click('#dnsCheckBtn');
  await expect(page.locator('#dnsCheckResult')).toContainText('Both resolvers see the record');
  await expect(page.locator('#dnsCheckResult')).toContainText('validated the answer with DNSSEC');
  await page.fill('#dnsDomain', 'bad..domain');
  await page.click('#dnsCheckBtn');
  await expect(page.locator('#dnsCheckResult')).toContainText('Domain has an empty label');

  await page.click('#submitBtn');
  await expect(page.locator('#message')).toContainText('lab.example');
  await expect(page.locator('#message')).toContainText('DNSSEC: proven');
});

test('enroll: the file picker works from the keyboard', async ({ page }) => {
  await open(page, 'upload');
  await page.focus('#certFile');
  expect(await page.evaluate(() => document.activeElement?.id)).toBe('certFile');
});

// ------------------------------------------------------------------ static files

test('an unknown path answers 404 with a page that leads back to the site', async ({ page }) => {
  // The page itself is a 404 (and the console says so); anything it loads must not be
  const errors = [];
  page.on('pageerror', e => errors.push(`pageerror: ${e.message}`));
  page.on('console', m => {
    if (/Content Security Policy|Refused to/.test(m.text()) || (m.type() === 'error' && !/status of 404/.test(m.text()))) errors.push(`console: ${m.text()}`);
  });
  page.on('response', r => { if (r.status() >= 400 && r.request().resourceType() !== 'document') errors.push(`${r.status()} ${r.url()}`); });
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
    for (const p of ['/no-such-page', '/deeper/no/such/page.html']) {
      const res = await page.goto(p);
      expect(res.status(), p).toBe(404);
      await page.waitForLoadState('networkidle');
      await expect(page.locator('h1')).toHaveText('Page not found');
      // The stylesheet loaded at any depth (absolute URLs), and there is no sideways scrolling on a phone
      expect(await page.evaluate(() => getComputedStyle(document.querySelector('.card')).borderTopStyle)).not.toBe('none');
      await page.setViewportSize({ width: 320, height: 700 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.evaluate(AXE);
      const violations = await page.evaluate(async () =>
        (await window.axe.run(document, { runOnly: ['wcag2a', 'wcag2aa', 'best-practice'] })).violations.map(v => v.id));
      expect(violations, `${p} (${scheme})`).toEqual([]);
      expect(errors, p).toEqual([]);
    }
  }
  await page.getByRole('link', { name: 'Trust store' }).click();
  await expect(page).toHaveURL(/\/#certificates$/);
  await expect(page.locator('#certificates')).toBeVisible();
});

test('security.txt is served and not about to expire (RFC 9116)', async ({ request }) => {
  const res = await request.get('/.well-known/security.txt');
  expect(res.status()).toBe(200);
  expect(res.headers()['content-type']).toMatch(/^text\/plain/);
  const text = await res.text();
  expect(text).toMatch(/^Contact: mailto:\S+@\S+$/m);
  expect(text).toMatch(/^Canonical: https:\/\/openauthority\.dev\/\.well-known\/security\.txt$/m);
  const expires = new Date(/^Expires: (\S+)$/m.exec(text)?.[1]);
  const daysLeft = (expires - Date.now()) / 86400e3;
  // RFC 9116 recommends less than a year ahead; renew it in .well-known/security.txt when this fails
  expect(daysLeft, 'days until security.txt expires').toBeGreaterThan(30);
  expect(daysLeft, 'days until security.txt expires').toBeLessThanOrEqual(366);
});
