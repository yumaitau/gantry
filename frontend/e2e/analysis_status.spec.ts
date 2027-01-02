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
});

const sid = 'case-0317';
const shots = process.env.GANTRY_SHOT_DIR;

async function watchAnalysis(page: Page, final: 'completed' | 'error', errors = 0, poll = false) {
  const sha256 = 'a'.repeat(64);
  const file = { sha256, name: 'invoice.pdf', size: 24576 };
  const submission = {
    sid, state: 'submitted', error_count: 0, max_score: 0, classification: 'UNRESTRICTED',
    files: [file], params: { submitter: 'analyst' }, times: { submitted: new Date().toISOString() },
  };
  await page.route('**/api/v4/submission/full/' + sid + '/', route => route.fulfill({
    json: { api_status_code: 200, api_response: {
      submission, files: { [sha256]: { ...file, file_type: 'document/pdf' } },
      file_tree: [], results: {}, errors: {},
    } },
  }));
  await page.routeWebSocket('**/ws/submission/' + sid, ws => {
    submission.state = final;
    submission.error_count = errors;
    if (!poll) {
      const frame = JSON.stringify({ type: 'completed', sid, submission });
      ws.send(frame);
      ws.send(frame);
    }
  });
  await page.goto('/submission/' + sid);
}

test('a failed analysis stays failed on screen and produces one error notice', async ({ page }) => {
  await watchAnalysis(page, 'error');
  await expect(page.getByText('Analysis failed for ' + sid, { exact: true })).toBeVisible();
  await expect(page.getByText(/Analysis completed/)).toHaveCount(0);
  await expect(page.getByRole('alert').filter({ hasText: /Scan the file again/ })).toBeVisible();
  await expect(page.getByText('Info', { exact: true })).toHaveCount(0);
  if (shots) await page.screenshot({ path: shots + '/23-analysis-failed.png' });
  await page.getByText('Export', { exact: true }).click();
  await expect(page.getByText('Threat intelligence (STIX 2.1)')).toHaveCount(0);
  const download = page.waitForEvent('download');
  await page.getByText('All results (JSON)', { exact: true }).click();
  const exported = JSON.parse(await readFile(await (await download).path(), 'utf8'));
  expect(exported.submission).toMatchObject({ sid, state: 'error' });

  await page.reload();
  await expect(page.getByText(/Scan the file again/)).toBeVisible();
  await expect(page.getByText('Analysis failed for ' + sid, { exact: true })).toHaveCount(0);
});

test('a duplicated success frame produces a single notice', async ({ page }) => {
  await watchAnalysis(page, 'completed');
  await expect(page.getByText('Analysis completed for ' + sid)).toBeVisible();
});

test('a finished analysis with service errors calls attention to partial results', async ({ page }) => {
  await watchAnalysis(page, 'completed', 1);
  await expect(page.getByText('Analysis incomplete for ' + sid)).toBeVisible();
  await expect(page.getByText(/Analysis completed/)).toHaveCount(0);
});

test('a successful analysis produces one notice even when polling catches the change', async ({ page }) => {
  await watchAnalysis(page, 'completed', 0, true);
  await expect(page.getByText('Analysis completed for ' + sid)).toBeVisible({ timeout: 8000 });
});

test('storage and disk measurements can be unavailable independently', async ({ page }) => {
  let storage: number | null = null;
  let disk: { free_bytes: number } | null = null;
  await page.route('**/api/v4/system/status/', async route => {
    const response = await route.fetch();
    const json = await response.json();
    Object.assign(json.api_response, { storage_bytes: storage, disk });
    await route.fulfill({ response, json });
  });
  await page.goto('/status');
  await expect(page.getByText('Storage used').locator('..')).toContainText('Unknown');
  await expect(page.getByText('Free disk space').locator('..')).toContainText('Unknown');
  if (shots) {
    await page.locator('dl').filter({ hasText: 'Storage used' }).screenshot({ path: shots + '/24-storage-unknown.png' });
  }
  storage = 0;
  await page.getByRole('button', { name: 'Refresh', exact: true }).first().click();
  await expect(page.getByText('Storage used').locator('..')).toContainText('0 B');
  await expect(page.getByText('Free disk space').locator('..')).toContainText('Unknown');
  storage = null;
  disk = { free_bytes: 4294967296 };
  await page.getByRole('button', { name: 'Refresh', exact: true }).first().click();
  await expect(page.getByText('Free disk space').locator('..')).toContainText('4.0 GB');
  await expect(page.getByText('Storage used').locator('..')).toContainText('Unknown');
  // An answer to an earlier request can have satisfied the lines above. The last one must not be cut off.
  await page.unrouteAll({ behavior: 'wait' });
});
