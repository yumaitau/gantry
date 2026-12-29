import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

const mail = { sender: 'sam@partner.example', recipients: ['pay@agency.example', 'lee@agency.example'], subject: 'Invoice for May' };
const at = '2026-12-29T04:00:00Z';
const item = (id: string, status: string, delivery?: object) => ({
  id,
  filename: `${id}.txt`,
  status,
  submitter: 'smtp:sam@partner.example',
  classification: 'TLP:CLEAR',
  target_classification: 'TLP:CLEAR',
  created_at: at,
  mail: { ...mail, delivery },
});
const items = [
  item('tx-waits', 'pending_review'),
  item('tx-sent', 'approved_released', { state: 'delivered', tries: 1, at }),
  item('tx-again', 'approved_released', { state: 'held_again', detail: 'tx-waits', tries: 1, at }),
  item('tx-later', 'approved_released', {
    state: 'waiting',
    detail: 'The mail server or a check does not answer',
    tries: 2,
    at,
  }),
  item('tx-no', 'approved_released', { state: 'failed', detail: 'The mail server refused it', tries: 1, at }),
  item('tx-rejected', 'rejected'),
];

test('reviewers see whose mail it is, and what became of it', async ({ page }) => {
  await page.route('**/api/v4/transfer/quarantine?*', async (route) => {
    const status = new URL(route.request().url()).searchParams.get('status');
    const matching = items.filter((it) => !status || it.status === status);
    await route.fulfill({ json: { api_status_code: 200, api_response: { items: matching, has_more: false } } });
  });
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers');

  const open = (id: string) => page.getByText(`${id}.txt`).first().click();
  await open('tx-waits');
  await expect(page.getByText('Subject: Invoice for May')).toBeVisible();
  await expect(page.getByText('From sam@partner.example to pay@agency.example, lee@agency.example')).toBeVisible();
  await expect(page.getByText('If you approve this part, Gantry checks the mail again and sends it on.')).toBeVisible();
  for (const [id, news] of [
    ['tx-sent', 'The mail was delivered, '],
    ['tx-later', 'The mail server or a check does not answer. Gantry tries again for up to five days.'],
    ['tx-no', 'Gantry does not try again. The mail server refused it.'],
    ['tx-rejected', 'The mail does not go to anybody.'],
  ]) {
    await open(id);
    await expect(page.getByText(news)).toBeVisible();
  }
  await open('tx-again');
  await page.getByRole('button', { name: 'open tx-waits' }).click();
  await expect(page.getByText('If you approve this part, Gantry checks the mail again and sends it on.')).toBeVisible();
});
