import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test('somebody stops a partner on Friday, and lets them back in on Monday', async ({ page, browser }) => {
  const partner = `Fairlight Pilots ${Date.now()}`;
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers?tab=shares');
  const cookies = await page.context().cookies();
  const made = await page.request.post('/api/v4/shares', {
    headers: { 'X-XSRF-TOKEN': cookies.find((it) => it.name === 'XSRF-TOKEN')?.value ?? '' },
    data: { entity_name: partner, mode: 'write_only', max_uses: 5, classification: 'TLP:CLEAR' },
  });
  expect(made.ok(), await made.text()).toBe(true);
  const { public_url: link } = ((await made.json()) as { api_response: { public_url: string } }).api_response;

  await page.reload();
  const stops = page.getByRole('region', { name: 'Stopped partners' });
  await stops.getByRole('button', { name: 'Stop a partner' }).click();
  await stops.getByLabel('Partner', { exact: true }).fill(partner);
  await stops.getByLabel('Their mail domains').fill('pilots.example');
  await expect(stops.getByText('This stops 1 link that would work now')).toBeVisible();
  await stops.getByLabel('Why').fill('Somebody else reads their mail');
  await stops.getByRole('button', { name: 'Stop everything now' }).click();
  await expect(stops.getByText(`${partner} is stopped`)).toBeVisible();
  await expect(page.getByText('Stopped with the partner').first()).toBeVisible();

  const outside = await (await browser.newContext()).newPage();
  await outside.goto(new URL(link, page.url()).pathname);
  await expect(outside.getByText('This link does not work at the moment')).toBeVisible();

  await stops.getByRole('button', { name: 'What they got' }).click();
  await expect(page.getByLabel('Partner', { exact: true })).toHaveValue(partner);
  await page.getByRole('tab', { name: 'External shares' }).click();

  await stops.getByRole('button', { name: 'Let them back in' }).click();
  await stops.getByLabel('Why they may come back').fill('New passwords, confirmed by telephone');
  await stops.getByLabel('End their links from before').uncheck();
  await stops.getByRole('button', { name: 'Let them back in' }).click();
  await expect(stops.getByText(`${partner} is stopped`)).toHaveCount(0);
  await outside.reload();
  await expect(outside.getByText('This link does not work at the moment')).toHaveCount(0);
});
