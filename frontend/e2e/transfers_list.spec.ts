import { test, expect, type Page } from '@playwright/test';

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
  let sponsorReleased = false;
  let extraOlderPageItem = false;

  const pendingItems = Array.from({ length: 507 }, (_, n) => {
    let filename = `held-${n}.txt`;
    let sponsor: string | null = null;
    if (n === 501) filename = 'z-older-held.txt';
    if (n === 502) {
      filename = 'sponsor-only-match.txt';
      sponsor = 'sponsor-dana';
    }
    if (n === 503) filename = 'older-page-1.txt';
    if (n === 504) filename = 'older-page-2.txt';
    if (n === 505) filename = 'older-page-3.txt';
    if (n === 506) filename = 'older-page-4.txt';
    return {
      id: `tx-p-${n}`,
      filename,
      status: 'pending_review',
      submitter: 'somebody',
      sponsor,
      classification: 'TLP:CLEAR',
      target_classification: 'TLP:CLEAR',
      created_at: new Date(Date.UTC(2026, 0, 1) - n * 60_000).toISOString(),
    };
  });

  await page.route('**/api/v4/transfer/quarantine/tx-p-502', async (route) => {
    await route.fulfill({
      json: {
        api_status_code: 200,
        api_response: {
          ...pendingItems[502],
          status: sponsorReleased ? 'approved_released' : 'pending_review',
          reviewed_by: sponsorReleased ? 'colleague' : null,
        },
      },
    });
  });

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

    const currentItems = [
      ...pendingItems.map((item) =>
        item.id === 'tx-p-502' && sponsorReleased
          ? { ...item, status: 'approved_released', reviewed_by: 'colleague' }
          : item
      ),
      ...(extraOlderPageItem
        ? [
            {
              id: 'tx-p-507',
              filename: 'older-page-5.txt',
              status: 'pending_review',
              submitter: 'somebody',
              sponsor: null,
              classification: 'TLP:CLEAR',
              target_classification: 'TLP:CLEAR',
              created_at: new Date(Date.UTC(2026, 0, 1) - 507 * 60_000).toISOString(),
            },
          ]
        : []),
    ];

    const matched = currentItems.filter((item) => {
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
    // A next page starts with the last match of the page before.
    const pageLimit = q ? (offset > 0 ? 3 : 2) : limit;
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

  // Scope to Pending review and enter a 1-character search ('z') for unloaded item #501.
  await page.getByRole('button', { name: 'Pending review 500+' }).click();
  const filter = page.getByLabel('Filter transfers');
  await filter.fill('z');
  await expect(page.getByText('z-older-held.txt').first()).toBeVisible();
  expect(seenQueries).toContain('pending_review:z:0');

  // Sponsor search loads a completely distinct unloaded fixture via a status-scoped server request.
  await expect(page.getByText('sponsor-only-match.txt')).toHaveCount(0);
  await filter.fill('sponsor-dana');
  await expect.poll(() => seenQueries.includes('pending_review:sponsor-dana:0')).toBe(true);
  await expect(page.getByText('sponsor-only-match.txt').first()).toBeVisible();

  // If another reviewer releases that auto-selected transfer, Refresh updates the detail panel.
  sponsorReleased = true;
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByText('colleague decided about this file while you had it open.')).toBeVisible();
  await expect(page.getByText('Released by colleague')).toBeVisible();

  // Failed search never says "No transfer matches." — it states that the search is incomplete and offers Try again.
  await filter.fill('flaky');
  await expect(page.getByText('Older transfers could not be looked through')).toBeVisible();
  await expect(page.getByText('Search is incomplete.')).toBeVisible();
  await expect(page.getByText('No transfer matches.')).toHaveCount(0);
  await page.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByText('Searched all pending transfers you may see.')).toBeVisible();

  // Multi-page search results load previously unseen rows, and a refresh updates `has_more` when new matches arrive.
  await expect(page.getByText('older-page-3.txt')).toHaveCount(0);
  await filter.fill('older-page-');
  await expect(page.getByText('older-page-1.txt').first()).toBeVisible();
  await expect(page.getByText('older-page-3.txt')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Load more matches' })).toBeVisible();
  await page.getByRole('button', { name: 'Load more matches' }).click();
  await expect.poll(() => seenQueries.includes('pending_review:older-page-:1')).toBe(true);
  await expect(page.getByText('older-page-3.txt').first()).toBeVisible();
  await expect(page.getByText('Searched all pending transfers you may see.')).toBeVisible();

  // A new matching transfer pushes another page onto the server; Refresh re-enables Load more matches.
  extraOlderPageItem = true;
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByRole('button', { name: 'Load more matches' })).toBeVisible();
  await page.getByRole('button', { name: 'Load more matches' }).click();
  await expect(page.getByText('older-page-5.txt').first()).toBeVisible();

  // The same words typed again are a new search: what the last refresh found says nothing about it yet.
  // The refresh has to be over, because it may still report about these words until then.
  const reloaded = page.waitForResponse((it) => it.url().includes('q=older-page-') && it.url().includes('offset=1'));
  await page.getByRole('button', { name: 'Refresh' }).click();
  await reloaded;
  await expect(page.getByRole('button', { name: 'Refresh' })).toBeEnabled();
  await expect(page.getByText('Searched all pending transfers you may see.')).toBeVisible();
  await filter.fill('something else');
  await filter.fill('older-page-');
  expect(await page.getByText('Searched all pending transfers you may see.').count()).toBe(0);
  await expect(page.getByRole('button', { name: 'Load more matches' })).toBeVisible();
});

/** Pending transfers whose names have `match` in them, of which the server gives two at a time. */
async function stubMatches(
  page: Page,
  names: () => string[],
  before: (path: URL) => Promise<void> = async () => {},
  others: () => string[] = () => ['newest']
) {
  const row = (name: string) => ({
    id: `tx-${name}`,
    filename: `${name}.txt`,
    status: 'pending_review',
    submitter: 'somebody',
    classification: 'TLP:CLEAR',
    target_classification: 'TLP:CLEAR',
    created_at: new Date(Date.UTC(2026, 0, 1)).toISOString(),
  });
  await page.route('**/api/v4/transfer/quarantine?*', async (route) => {
    const url = new URL(route.request().url());
    await before(url);
    const offset = Number(url.searchParams.get('offset') ?? 0);
    const all = url.searchParams.get('q') ? names() : others();
    const items = all.slice(offset, offset + 2).map(row);
    const has_more = !url.searchParams.get('q') || offset + items.length < all.length;
    await route.fulfill({ json: { api_status_code: 200, api_response: { items, has_more } } });
  });
}

async function openTransfers(page: Page) {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers');
}

test('a match is not left out when another one leaves the list between two pages', async ({ page }) => {
  let names = ['match-0', 'match-1', 'match-2', 'match-3'];
  await stubMatches(page, () => names);
  await openTransfers(page);
  await page.getByRole('button', { name: /^Pending review/ }).click();
  await page.getByLabel('Filter transfers').fill('match');
  await expect(page.getByText('match-1.txt').first()).toBeVisible();
  await expect(page.getByText('match-2.txt')).toHaveCount(0);

  // A colleague releases the first one, so all others move up by one.
  names = names.slice(1);
  await page.getByRole('button', { name: 'Load more matches' }).click();
  await expect(page.getByText('match-2.txt').first()).toBeVisible();
  await expect(page.getByText('match-3.txt').first()).toBeVisible();
  await expect(page.getByText('Searched all pending transfers you may see.')).toBeVisible();

  // The same when a refresh loads the pages again.
  let isFirst = true;
  await page.unrouteAll({ behavior: 'wait' });
  names = ['match-0', 'match-1', 'match-2', 'match-3', 'match-4'];
  await stubMatches(page, () => names, async (url) => {
    if (!url.searchParams.get('q') || url.searchParams.get('offset') === null || !isFirst) return;
    isFirst = false;
    names = names.slice(1);
  });
  const refresh = page.getByRole('button', { name: 'Refresh' });
  await refresh.click();
  await expect.poll(() => isFirst).toBe(false);
  await expect(refresh).toBeEnabled();
  for (const n of [1, 2, 3]) await expect(page.getByText(`match-${n}.txt`).first()).toBeVisible();
});

test('slow answers are shown although the page asks again every 20 seconds', async ({ page }) => {
  await page.clock.install();
  let isSlow = false;
  let asked = 0;
  let answer = () => {};
  const names = ['match-0'];
  await stubMatches(page, () => names, async (url) => {
    if (!isSlow || url.searchParams.get('status') !== 'undelivered') return;
    asked += 1;
    await new Promise<void>((resolve) => {
      answer = resolve;
    });
  });
  await openTransfers(page);
  const refresh = page.getByRole('button', { name: 'Refresh' });
  await expect(refresh).toBeEnabled();

  isSlow = true;
  await refresh.click();
  await expect.poll(() => asked).toBe(1);
  // Longer than the page waits between two refreshes.
  await page.clock.runFor(45_000);
  expect(asked).toBe(1);
  answer();
  await expect(refresh).toBeEnabled();
  await page.clock.runFor(20_000);
  await expect.poll(() => asked).toBe(2);
  isSlow = false;
  answer();
  await page.unrouteAll({ behavior: 'wait' });
});

test('a refresh that ends after the next matches came does not take them away', async ({ page }) => {
  const names = ['match-0', 'match-1', 'match-2', 'match-3', 'match-4'];
  const held: Record<'refresh' | 'more', (() => void) | null> = { refresh: null, more: null };
  let isHeld = false;
  await stubMatches(page, () => names, async (url) => {
    if (!isHeld) return;
    const isMore = url.searchParams.get('q') && url.searchParams.get('offset') === '1';
    const which = isMore ? 'more' : url.searchParams.get('status') === 'undelivered' ? 'refresh' : null;
    if (!which || held[which]) return;
    await new Promise<void>((resolve) => {
      held[which] = resolve;
    });
  });
  await openTransfers(page);
  await page.getByRole('button', { name: /^Pending review/ }).click();
  await page.getByLabel('Filter transfers').fill('match');
  const more = page.getByRole('button', { name: 'Load more matches' });
  await expect(more).toBeVisible();

  // The next matches are asked for first, then a refresh begins. The matches come before the refresh ends.
  isHeld = true;
  await more.click();
  await expect.poll(() => held.more).not.toBeNull();
  const refresh = page.getByRole('button', { name: 'Refresh' });
  await refresh.click();
  await expect.poll(() => held.refresh).not.toBeNull();
  held.more?.();
  await expect(page.getByText('match-2.txt').first()).toBeVisible();
  held.refresh?.();
  await expect(refresh).toBeEnabled();
  await expect(page.getByText('match-2.txt').first()).toBeVisible({ timeout: 1000 });

  // The search goes on from there.
  isHeld = false;
  await more.click();
  await expect(page.getByText('match-3.txt').first()).toBeVisible();
  await more.click();
  await expect(page.getByText('match-4.txt').first()).toBeVisible();
  await expect(page.getByText('Searched all pending transfers you may see.')).toBeVisible();
});

test('a refresh during a search takes away what somebody else decided', async ({ page }) => {
  const names = ['match-0', 'match-1', 'match-2', 'match-3'];
  let others = ['newest', 'released-meanwhile'];
  const held: Record<'refresh' | 'more', (() => void) | null> = { refresh: null, more: null };
  let isHeld = false;
  await stubMatches(
    page,
    () => names,
    async (url) => {
      if (!isHeld) return;
      const isMore = url.searchParams.get('q') && url.searchParams.get('offset') === '1';
      const which = isMore ? 'more' : url.searchParams.get('status') === 'undelivered' ? 'refresh' : null;
      if (!which || held[which]) return;
      await new Promise<void>((resolve) => {
        held[which] = resolve;
      });
    },
    () => others
  );
  await openTransfers(page);
  const gone = page.getByText('released-meanwhile.txt');
  await expect(gone.first()).toBeVisible();
  const filter = page.getByLabel('Filter transfers');
  await filter.fill('match');
  const more = page.getByRole('button', { name: 'Load more matches' });
  await expect(more).toBeVisible();

  isHeld = true;
  await more.click();
  await expect.poll(() => held.more).not.toBeNull();
  others = ['newest'];
  const refresh = page.getByRole('button', { name: 'Refresh' });
  await refresh.click();
  await expect.poll(() => held.refresh).not.toBeNull();
  held.more?.();
  await expect(page.getByText('match-2.txt').first()).toBeVisible();
  held.refresh?.();
  await expect(refresh).toBeEnabled();
  await expect(page.getByText('match-2.txt').first()).toBeVisible();
  await filter.fill('');
  await expect(page.getByText('newest.txt').first()).toBeVisible();
  await expect(gone).toHaveCount(0);
});
