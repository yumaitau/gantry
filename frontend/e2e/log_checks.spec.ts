import { test, expect } from '@playwright/test';
import type { Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

async function signIn(page: Page, user: string, password: string) {
  await page.goto('/login');
  await page.locator('#login-username').fill(user);
  await page.locator('#login-password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
}

test('an auditor checks the log of transfers, but not what they sent', async ({ page, browser }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const headers = { 'X-XSRF-TOKEN': token };
  const auditor = `kim-${Date.now()}`;
  const password = 'green pumps run quietly';
  const made = await page.request.post(`/api/v4/user/${auditor}`, {
    headers,
    data: { name: 'Kim', password, roles: ['auditor'], classification: 'TLP:RED' },
  });
  expect(made.ok(), await made.text()).toBe(true);
  const name = `minutes-${Date.now()}.txt`;
  const sent = await page.request.post('/api/v4/transfer/submit', {
    headers,
    data: { policy: 'external-exchange', filename: name, content: 'Minutes', classification: 'TLP:CLEAR', target_classification: 'TLP:CLEAR' },
  });
  expect(sent.ok(), await sent.text()).toBe(true);

  // Whoever sent a file does not judge it.
  await page.goto('/transfers?tab=log');
  await page.getByLabel('All of them').check();
  await page.getByRole('button', { name: 'Start the check' }).click();
  await expect(page.getByText('The entries of the audit log fit together.')).toBeVisible({ timeout: 20_000 });
  const item = page.getByRole('listitem').filter({ hasText: name });
  await expect(item).toContainText('You sent it. Somebody else has to look at it.');
  await expect(page.getByRole('button', { name: 'Finish the check' })).toHaveCount(0);

  const context = await browser.newContext();
  const kim = await context.newPage();
  await signIn(kim, auditor, password);
  await kim.goto('/transfers?tab=log');
  const seen = kim.getByRole('listitem').filter({ hasText: name });
  // A misclick can be taken back.
  await seen.getByRole('button', { name: 'As it should be' }).click();
  await seen.getByRole('button', { name: 'Change' }).click();
  await seen.getByRole('button', { name: 'Not right' }).click();
  await kim.getByRole('dialog').getByLabel('What you found').fill('Nobody asked for these minutes');
  await kim.getByRole('dialog').getByRole('button', { name: 'Save' }).click();
  await expect(seen).toContainText('Nobody asked for these minutes');
  // Other tests sent files too.
  const right = kim.getByRole('button', { name: 'As it should be' });
  while ((await right.count()) > 0) {
    const before = await right.count();
    await right.first().click();
    await expect(right).toHaveCount(before - 1);
  }
  const finish = kim.getByRole('button', { name: 'Finish the check' });
  await finish.click();
  await expect(kim.getByRole('alert')).toContainText('Say what you do about what was wrong');
  await kim.getByLabel('What you found, and what you do about it').fill('Asked the sender');
  await finish.click();
  await expect(kim.getByText(`Finished by ${auditor}`).first()).toBeVisible();
  const download = kim.waitForEvent('download');
  await kim.getByRole('button', { name: 'Signed report' }).click();
  expect((await download).suggestedFilename()).toMatch(/^lc-[0-9a-f]{12}\.json$/);
  await expect(kim.getByRole('tab', { name: 'Log checks', exact: true })).toBeVisible();
  await kim.getByRole('button', { name: 'Close', exact: true }).click();
  await expect(kim.getByRole('button', { name: /1 not right/ })).toBeVisible();
  await context.close();
});
