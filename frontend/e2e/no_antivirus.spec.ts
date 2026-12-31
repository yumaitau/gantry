import { test, expect } from '@playwright/test';
import acceptNoAntivirus from './without-antivirus';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

// The other tests need files to go.
test.afterEach(acceptNoAntivirus);

test('without an antivirus, files are held until an administrator takes that upon themselves', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((it) => /xsrf/i.test(it.name))?.value ?? '';
  const isReleased = async (name: string) => {
    const query = new URLSearchParams({
      filename: name,
      policy: 'external-exchange',
      classification: 'TLP:CLEAR',
      target_classification: 'TLP:CLEAR',
    });
    const sent = await page.request.post(`/api/v4/transfer/submit?${query}`, {
      headers: { 'X-XSRF-TOKEN': token, 'Content-Type': 'application/octet-stream' },
      data: Buffer.from(`${name} ${Date.now()}\n`),
    });
    return (await sent.json()).api_response.released;
  };

  // It is on the first page too, with who accepted it, and why.
  await page.goto('/');
  await expect(page.getByText('Files go without an antivirus.')).toBeVisible();
  await expect(page.getByText('Browser tests')).toBeVisible();
  await page.goto('/status');
  await page.getByRole('button', { name: 'Hold files again that no antivirus has scanned' }).click();
  await expect(page.getByText('No antivirus is set up. Files and mail are held by default.')).toBeVisible();
  expect(await isReleased('held.txt')).toBe(false);

  await page.getByRole('button', { name: 'Let files go without an antivirus…' }).click();
  const confirm = page.getByRole('button', { name: 'Let files go without an antivirus', exact: true });
  await expect(confirm).toBeDisabled();
  await page.getByLabel('Why files may go without an antivirus').fill('Our mail filter scans everything');
  await confirm.click();
  await expect(page.getByText('Our mail filter scans everything')).toBeVisible();
  expect(await isReleased('goes.txt')).toBe(true);
});
