// Tests for the readable evidence view (#evidence/<sha256>)
import { test, expect } from '@playwright/test';
import { EVIDENCE } from './fixtures.mjs';

const DNS = '388b5c578b33a0ca3509065a1eb5ea2d86389aa968ff754cec574bfb0c0b0142';   // k3jdg.com, saved from the live API
const RDAP = '94707cd79d1758d09dcdc9202c86a1dd774f3c7bd11b03c2cf7ff2b593d40fc5';  // synthetic, with hostile strings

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

test('DNS evidence: integrity, resolvers, decoded answers and the DNSSEC chain', async ({ page }) => {
  const errors = watchErrors(page);
  await open(page, `evidence/${DNS}`);
  const view = page.locator('#evidenceView');
  await expect(page).toHaveTitle('Evidence | OpenAuthority');
  await expect(page.locator('.tab[data-tab="audit"]')).toHaveAttribute('aria-current', 'page');
  await expect(view.locator('.integrity')).toContainText('SHA-256 matches');
  await expect(view.locator('.evidence-title')).toHaveText('k3jdg.com');
  await expect(view.locator('.evidence-verdict')).toContainText('The check passed');
  await expect(view.locator('.kv-value.big')).toHaveText('3 of 3');

  const rows = view.locator('.evidence-table tbody tr');
  await expect(rows).toHaveCount(4);
  await expect(view.locator('.evidence-table tr.witness')).toContainText('witness');
  await expect(view.locator('.txt-answer.match')).toHaveCount(4);
  await expect(rows.first()).toContainText('Validated');
  await expect(rows.first()).toContainText(/signed by k3jdg\.com\. key \d+/);

  const chain = view.locator('.chain-list > li');
  await expect(chain.first()).toContainText('Signed the TXT answer with key');
  await expect(chain.last()).toContainText('IANA trust anchor');
  await expect(chain.last()).toContainText('KSK 20326');
  await expect(view.locator('.chain-list .result-fail')).toHaveCount(0);
  await expect(view.locator('a[href="/api/v2/evidence/' + DNS + '"]')).toHaveText(/Raw JSON/);
  expect(errors).toEqual([]);
});

test('RDAP evidence: where the registry lists the fingerprint, with escaping', async ({ page }) => {
  const errors = watchErrors(page);
  await open(page, `evidence/${RDAP}`);
  const view = page.locator('#evidenceView');
  await expect(view.locator('.integrity')).toContainText('SHA-256 matches');
  await expect(view.locator('.evidence-title')).toHaveText('192.0.2.0/24');
  await expect(view).toContainText('NET-192-0-2-0-1');
  await expect(view.locator('.check-list li')).toHaveCount(1);
  await expect(view.locator('.check-list')).toContainText('remarks[0].description[0]');
  await view.locator('summary', { hasText: 'Full RDAP response' }).click();
  await expect(view).toContainText('<script>window.__xss=1</script>');
  expect(await page.evaluate(() => window.__xss)).toBeUndefined();
  expect(errors).toEqual([]);
});

test('evidence that does not match its address is flagged', async ({ page }) => {
  await open(page, `evidence/${EVIDENCE(1)}`);
  await expect(page.locator('#evidenceView .integrity.message-error')).toContainText('does not match');
});

test('unknown and malformed evidence addresses', async ({ page }) => {
  await open(page, `evidence/${'e'.repeat(64)}`);
  await expect(page.locator('#evidenceView')).toContainText('No evidence is stored under this hash');
  await open(page, 'evidence/not-a-hash');
  await expect(page.locator('#evidenceView')).toContainText('not an evidence address');
});

test('log Evidence links open the viewer in place, and Back returns', async ({ page }) => {
  await open(page, 'audit');
  const link = page.locator('#auditLog a', { hasText: 'Evidence' }).first();
  await expect(link).toHaveAttribute("href", /^#evidence\/[0-9a-f]{64}\?entry=\d+(&ca=\d+)?$/);
  await link.click();
  await expect(page).toHaveURL(/#evidence\/[0-9a-f]{64}\?entry=\d+/);
  await expect(page.locator('#evidence')).toHaveClass(/active/);
  await page.locator('#evidenceBack').click();
  await expect(page).toHaveURL(/#audit$/);
  await expect(page.locator('#audit')).toHaveClass(/active/);
});

test('a failed load offers retry', async ({ page }) => {
  let fail = true;
  await page.route(`**/api/v2/evidence/${DNS}`, route => fail ? route.fulfill({ status: 503, body: '' }) : route.continue());
  await open(page, `evidence/${DNS}`);
  await expect(page.locator('#evidenceView')).toContainText('Could not load this evidence (503)');
  fail = false;
  await page.locator('#evidenceView [data-retry]').click();
  await expect(page.locator('#evidenceView .integrity')).toContainText('SHA-256 matches');
});
