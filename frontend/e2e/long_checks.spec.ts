import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test('a file that takes long to check is followed, also after a reload', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);

  // The server checks the file, but nobody hears of the end until this says so.
  let isDone = false;
  let misses = 0;
  await page.route('**/api/v4/transfer/checks**', async (route) => {
    // The connection drops now and then.
    if (!isDone && (misses += 1) % 3 === 0) return route.abort();
    const reply = await route.fetch();
    const body = await reply.json();
    const hide = (check: { state: string; result?: unknown }) => {
      check.state = 'running';
      delete check.result;
    };
    if (!isDone && body.api_response.items) body.api_response.items.forEach(hide);
    else if (!isDone) hide(body.api_response);
    return route.fulfill({ response: reply, json: body });
  });

  await page.goto('/transfers?tab=send');
  const name = `inspection-${Date.now()}.txt`;
  await page.locator('input[type="file"]').setInputFiles({
    name,
    mimeType: 'text/plain',
    buffer: Buffer.from('Every site was looked at.'),
  });
  await page.getByLabel('Why the file is needed').fill('Browser test');
  await page.getByLabel('Marking of the file').selectOption('TLP:CLEAR');
  await page.getByLabel('To', { exact: true }).fill('Harbour Supplies');
  await page.getByRole('button', { name: 'Send file' }).click();
  const running = page.getByRole('region', { name: 'Being checked' });
  await expect(running.getByText(name)).toBeVisible();
  await expect(running.getByText(/^0:0[1-9]$/).first()).toBeVisible();
  await expect(page.getByRole('region', { name: 'Outcome' })).toHaveCount(0);

  await page.reload();
  await expect(running.getByText(name)).toBeVisible();

  // The list of files shows it too, and has the file as soon as the check ends.
  await page.getByRole('tab', { name: /^Quarantine/ }).click();
  await expect(running.getByText(name)).toBeVisible();
  isDone = true;
  await expect(running).toHaveCount(0, { timeout: 15_000 });
  await expect(page.getByRole('button', { name, exact: true })).toBeVisible();

  // Without a reload, the outcome is there as soon as there is one.
  isDone = false;
  await page.getByRole('tab', { name: 'Send a file' }).click();
  await page.locator('input[type="file"]').setInputFiles({
    name: `second-${name}`,
    mimeType: 'text/plain',
    buffer: Buffer.from('Every other site was looked at.'),
  });
  await page.getByLabel('Why the file is needed').fill('Browser test');
  await page.getByLabel('Marking of the file').selectOption('TLP:CLEAR');
  await page.getByLabel('To', { exact: true }).fill('Harbour Supplies');
  await page.getByRole('button', { name: 'Send file' }).click();
  await expect(running.getByText(`second-${name}`)).toBeVisible();
  isDone = true;
  const outcome = page.getByRole('region', { name: 'Outcome' });
  await expect(outcome.getByText('Released')).toBeVisible({ timeout: 15_000 });
  await expect(outcome.getByRole('link', { name: /^Download/ })).toHaveAttribute('href', /quarantine\/tx-.*\/download/);
});
