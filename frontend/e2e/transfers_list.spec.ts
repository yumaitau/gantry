import { test, expect } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

/** 250 transfers that wait for review, then 60 older ones that are done. */
const transfers = Array.from({ length: 310 }, (_, n) => ({
  id: `tx-${n}`,
  filename: `file-${n}.txt`,
  status: n < 250 ? 'pending_review' : 'approved_released',
  submitter: 'somebody',
  classification: 'TLP:CLEAR',
  target_classification: 'TLP:CLEAR',
  created_at: new Date(Date.UTC(2026, 0, 1) - n * 60_000).toISOString(),
}));

test('each click on Load older transfers adds some, until all are shown', async ({ page }) => {
  await page.route('**/api/v4/transfer/quarantine?*', async (route) => {
    const query = new URL(route.request().url()).searchParams;
    const status = query.get('status');
    const matching = transfers.filter((item) => !status || item.status === status);
    const from = Number(query.get('offset') ?? 0);
    const to = from + Number(query.get('limit') ?? 100);
    const items = matching.slice(from, to);
    const has_more = to < matching.length;
    await route.fulfill({ json: { api_status_code: 200, api_response: { items, has_more } } });
  });

  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers');

  // All that wait are shown, though they do not fit in one page.
  await expect(page.getByRole('button', { name: 'All 250' })).toBeVisible();
  const older = page.getByRole('button', { name: 'Load older transfers' });
  // The next page has only transfers that are shown already, so it goes on to the one after.
  await older.click();
  await expect(page.getByRole('button', { name: 'All 300' })).toBeVisible();
  await older.click();
  await expect(page.getByRole('button', { name: 'All 310' })).toBeVisible();
  await expect(older).toHaveCount(0);

  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByRole('button', { name: 'All 310' })).toBeVisible();
});

test('reviewers can reject a transfer that nobody can approve', async ({ page }) => {
  const item = { ...transfers[0], who_can_release: 'nobody', needs_administrator: true };
  await page.route('**/api/v4/transfer/quarantine?*', (route) =>
    route.fulfill({ json: { api_status_code: 200, api_response: { items: [item], has_more: false } } })
  );
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers');
  await page.getByText(item.filename).first().click();
  await expect(page.getByText('Nobody can approve this transfer.', { exact: false })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Approve and release' })).toBeDisabled();
  await expect(page.getByText('Urgent override')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Reject', exact: true })).toBeEnabled();
});

test('short searches, status-scoped server search, and 500-row caps are surfaced accurately', async ({ page }) => {
  const seenQueries: string[] = [];
  let failOnce = true;
  const pending502 = Array.from({ length: 502 }, (_, n) => ({
    id: `tx-p-${n}`,
    filename: n === 501 ? 'z-older-held.txt' : `held-${n}.txt`,
    status: 'pending_review',
    submitter: 'somebody',
    sponsor: n === 501 ? 'sponsor-dana' : null,
    classification: 'TLP:CLEAR',
    target_classification: 'TLP:CLEAR',
    created_at: new Date(Date.UTC(2026, 0, 1) - n * 60_000).toISOString(),
  }));

  await page.route('**/api/v4/transfer/quarantine?*', async (route) => {
    const url = new URL(route.request().url());
    const query = url.searchParams;
    const status = query.get('status');
    const q = (query.get('q') ?? '').trim().toLowerCase();
    const offset = Number(query.get('offset') ?? 0);
    const limit = Number(query.get('limit') ?? 100);
    if (q) seenQueries.push(`${status ?? 'all'}:${q}:${offset}`);

    if (q === 'flaky' && failOnce) {
      failOnce = false;
      await route.fulfill({
        status: 500,
        json: { api_status_code: 500, api_error_message: 'Temporary search error' },
      });
      return;
    }

    const matched = pending502.filter((item) => {
      if (status === 'undelivered') return false;
      if (status && status !== 'all' && item.status !== status) return false;
      if (
        q &&
        !item.filename.toLowerCase().includes(q) &&
        !(item.sponsor ?? '').toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
    const pageLimit = q ? 2 : limit;
    const items = matched.slice(offset, offset + pageLimit);
    const has_more = offset + items.length < matched.length;
    await route.fulfill({ json: { api_status_code: 200, api_response: { items, has_more } } });
  });

  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers');

  // 500-row pending cap is shown clearly on both the tab badge and filter pill.
  await expect(page.getByRole('tab', { name: 'Quarantine 500+' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Pending review 500+' })).toBeVisible();
  await expect(page.getByText('More than 500 transfers wait for review')).toBeVisible();

  // Scope to Pending review and enter a 1-character search ('z') for item #501.
  await page.getByRole('button', { name: 'Pending review 500+' }).click();
  const filter = page.getByLabel('Filter transfers');
  await filter.fill('z');
  await expect(page.getByText('z-older-held.txt').first()).toBeVisible();
  expect(seenQueries).toContain('pending_review:z:0');

  // Sponsor search matches in both server and client filters.
  await filter.fill('sponsor-dana');
  await expect(page.getByText('z-older-held.txt').first()).toBeVisible();

  // Failed search never says "No transfer matches." — it states that the search is incomplete and offers Try again.
  await filter.fill('flaky');
  await expect(page.getByText('Older transfers could not be looked through')).toBeVisible();
  await expect(page.getByText('Search is incomplete.')).toBeVisible();
  await expect(page.getByText('No transfer matches.')).toHaveCount(0);
  await page.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByText('Searched all pending transfers you may see.')).toBeVisible();

  // Multi-page search results offer Load more matches.
  await filter.fill('held');
  await expect(page.getByRole('button', { name: 'Load more matches' })).toBeVisible();
  await page.getByRole('button', { name: 'Load more matches' }).click();
  await expect.poll(() => seenQueries.includes('pending_review:held:2')).toBe(true);
});
