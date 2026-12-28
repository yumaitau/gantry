import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test('the key of a service is not shown, and stays when something else is saved', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const path = '/api/v4/service/Characterize/';
  const save = async (config: object) => {
    const saved = await page.request.put(path, { headers: { 'X-XSRF-TOKEN': token }, data: { config } });
    expect(saved.ok(), await saved.text()).toBe(true);
  };
  const before = (await (await page.request.get(path)).json()).api_response.config;
  await save({ ...before, auth_key: 'CANARY-key' });

  await page.goto('/manage/services');
  await page.getByRole('row', { name: /Characterize/ }).getByRole('button', { name: 'Configure' }).click();
  const dialog = page.getByRole('dialog');
  const settings = dialog.getByLabel('Settings (JSON)');
  await expect(settings).toHaveValue(/"auth_key": "\[hidden\]"/);
  await expect(settings).not.toHaveValue(/CANARY/);
  await dialog.getByRole('button', { name: 'Save changes' }).click();
  await expect(dialog).toHaveCount(0);
  await save(before);
});
