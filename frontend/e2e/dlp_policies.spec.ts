import { readFile } from 'node:fs/promises';
import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/gatekeeper');
  await page.getByRole('tab', { name: 'Sensitive data' }).click();
});

const dialog = (page: Page) => page.getByRole('dialog');

test('a rule of my own finds what I described', async ({ page }) => {
  const name = `e2e-${Date.now()}`;
  await page.getByRole('button', { name: 'New policy' }).click();
  await dialog(page).getByLabel('Name', { exact: true }).fill(name);
  await dialog(page).getByRole('button', { name: 'Add rule' }).click();
  const rule = dialog(page).getByRole('group', { name: 'Rule 1' });
  await rule.getByLabel('What it finds').fill('Cabinet docket');
  await rule.getByLabel('Pattern').fill('CAB-(');
  await dialog(page).getByRole('button', { name: 'Create policy' }).click();
  // A mistake is explained, and what was typed is still there.
  await expect(dialog(page).getByText(/its pattern is wrong.*unclosed group/)).toBeVisible();
  await expect(rule.getByLabel('Pattern')).toHaveAttribute('aria-invalid', 'true');
  await rule.getByLabel('Pattern').fill('CAB-\\d{4,6}');
  await dialog(page).getByRole('button', { name: 'Create policy' }).click();
  await expect(dialog(page)).toHaveCount(0);

  await expect(page.locator('#dlp-policy-select')).toHaveValue(name);
  await page.getByRole('textbox', { name: /text|sample/i }).last().fill('See docket CAB-20417.');
  await page.getByRole('button', { name: /^(Run|Scan)/ }).click();
  await expect(page.getByRole('cell', { name: 'Cabinet docket' })).toBeVisible();

  await page.getByRole('button', { name: `Delete ${name}` }).click();
  await dialog(page).getByRole('button', { name: 'Delete policy' }).click();
  await expect(page.locator('#dlp-policy-select')).toHaveValue('default');
});

test('a built-in policy can be changed and reset', async ({ page }) => {
  await page.locator('#dlp-policy-select').selectOption('strict');
  await page.getByRole('button', { name: 'Edit strict' }).click();
  await expect(dialog(page).getByLabel('Replace it with')).toHaveCount(0);
  await dialog(page).getByLabel('Personal data').selectOption('redact');
  await dialog(page).getByLabel('Replace it with').fill('[removed]');
  await dialog(page).getByRole('button', { name: 'Save' }).click();
  await expect(dialog(page)).toHaveCount(0);
  const strict = page.getByRole('row', { name: /^strict/ });
  await expect(strict.getByRole('cell', { name: 'Redact' })).toBeVisible();
  await page.getByRole('button', { name: 'Reset strict' }).click();
  await dialog(page).getByRole('button', { name: 'Reset policy' }).click();
  await expect(strict.getByRole('cell', { name: 'Redact' })).toHaveCount(0);
});

test('partial checks stay visible with zero findings and in the downloaded inventory', async ({ page }) => {
  // An interrupted upload with a ZIP header and no directory.
  const file = {
    name: 'shipping-records.zip',
    mimeType: 'application/zip',
    buffer: Buffer.from('PK\x03\x04incomplete archive'),
  };
  await page.getByRole('button', { name: 'Upload file' }).click();
  await page.getByLabel('Black out what is found').uncheck();
  await page.locator('input[type=file]').first().setInputFiles(file);
  await page.getByRole('button', { name: 'Scan', exact: true }).click();
  const partial = page.getByText('Partial search · 0 found in the part checked');
  await expect(partial).toBeVisible();
  await expect(page.getByText(/Nothing found|No sensitive DLP patterns/)).toHaveCount(0);
  if (process.env.GANTRY_SHOT_DIR) {
    await expect(page.getByText('Only part of the file was checked for sensitive data.')).toBeHidden();
    await partial.evaluate((el) => el.scrollIntoView({ block: 'center' }));
    await partial.locator('xpath=ancestor::section[1]').screenshot({ path: process.env.GANTRY_SHOT_DIR + '/21-partial-search.png' });
  }
  await page.goto('/gatekeeper?tab=sbom');
  await expect(page.getByRole('heading', { name: /List the packages/ })).toBeVisible();
  await page.locator('input[type=file]').first().setInputFiles(file);
  await expect(page.getByText(file.name)).toBeVisible();
  await page.getByRole('button', { name: 'Check file' }).click();
  const warning = page.getByText('Partial package check', { exact: true });
  await expect(warning).toBeVisible();
  await expect(page.getByText('The file lists no packages.')).toHaveCount(0);
  if (process.env.GANTRY_SHOT_DIR) {
    await expect(page.getByText(/The package check returned warnings/)).toBeHidden();
    await warning.locator('xpath=ancestor::section[1]').screenshot({ path: process.env.GANTRY_SHOT_DIR + '/22-package-check.png' });
  }
  const downloaded = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download as CycloneDX' }).click();
  const path = await (await downloaded).path();
  const inventory = JSON.parse(await readFile(path, 'utf8'));
  expect(inventory.metadata.properties).toContainEqual({ name: 'gantry:package_check', value: 'incomplete' });

  await page.goto('/gatekeeper');
  await page.getByRole('button', { name: 'Upload file' }).click();
  await page.locator('input[type=file]').first().setInputFiles(file);
  await page.getByRole('button', { name: 'Check file' }).click();
  const partialChecks = page.getByRole('row').filter({ hasText: 'Partial' });
  await expect(partialChecks.filter({ hasText: 'Sensitive data' })).toBeVisible();
  await expect(partialChecks.filter({ hasText: 'Vulnerabilities' })).toBeVisible();

  await page.goto('/transfers');
  await page.getByRole('tab', { name: 'Send a file' }).click();
  await page.getByLabel('Why the file is needed').fill('Check an interrupted upload');
  await page.getByLabel('Marking of the file').selectOption({ index: 1 });
  await page.getByRole('textbox', { name: 'To', exact: true }).fill('Harbour');
  await page.locator('input[type=file]').setInputFiles(file);
  await page.getByRole('button', { name: 'Send file' }).click();
  const outcome = page.getByRole('region', { name: 'Outcome' });
  await expect(outcome.getByText('Partial check', { exact: true })).toHaveCount(2);
  await expect(outcome.getByText('None found')).toHaveCount(0);
});

test('a requested but skipped policy leaves a gap in an allowed result', async ({ page }) => {
  // The profile list can be newer than the settings used for this decision.
  await page.route('**/api/v4/gatekeeper/profile', async route => {
    const response = await route.fetch();
    const json = await response.json();
    for (const profile of json.api_response.items) profile.dlp_mode = 'off';
    await route.fulfill({ response, json });
  });
  await page.route('**/api/v4/gatekeeper/evaluate?*', async route => {
    const response = await route.fetch();
    const json = await response.json();
    const result = json.api_response;
    expect(result.dlp_requested).toBe(true);
    const dlp = result.decision.stages.find((it: { stage: string }) => it.stage === 'proactive_dlp');
    Object.assign(dlp, { status: 'skipped', detail: "DLP policy 'default' is turned off" });
    await route.fulfill({ response, json });
  });
  await page.goto('/gatekeeper');
  await page.getByRole('button', { name: 'Upload file' }).click();
  await page.locator('input[type=file]').first().setInputFiles({ name: 'note.txt', mimeType: 'text/plain', buffer: Buffer.from('Lunch at noon.') });
  await page.getByRole('button', { name: 'Check file' }).click();
  await expect(page.getByText(/allows this file with gaps/)).toBeVisible();
  await expect(page.getByText(/Download clean output/)).toHaveCount(0);
  if (process.env.GANTRY_SHOT_DIR) {
    await page.getByText(/allows this file with gaps/).locator('xpath=ancestor::section[1]').screenshot({ path: process.env.GANTRY_SHOT_DIR + '/25-skipped-policy.png' });
  }
});
