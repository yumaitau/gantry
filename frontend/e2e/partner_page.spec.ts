import { test, expect, type Browser, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

async function signIn(page: Page) {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  return { 'X-XSRF-TOKEN': token };
}

const file = (name: string, content = `${name}\n`) => ({ name, mimeType: 'text/plain', buffer: Buffer.from(content) });

/** The page of a link for files, on a phone. */
async function onAPhone(page: Page, browser: Browser, uses: number) {
  const headers = await signIn(page);
  const share = { entity_name: 'Fairlight Shipyard', mode: 'write_only', folder_label: 'Contracts', max_uses: uses };
  const made = await page.request.post('/api/v4/shares', { headers, data: share });
  const { public_url: link } = (await made.json()).api_response;
  const context = await browser.newContext({ viewport: { width: 360, height: 740 }, hasTouch: true });
  const partner = await context.newPage();
  await partner.goto(link);
  return partner;
}

const sentFile = (partner: Page, name: string) =>
  partner.getByRole('region', { name: 'What you sent from this browser' }).getByRole('listitem').filter({ hasText: name });

test('a partner sends three files, takes the wrong one back, and sends the right one', async ({ page, browser }) => {
  const partner = await onAPhone(page, browser, 3);
  const choose = partner.getByLabel('Choose files');
  await choose.setInputFiles([file('video.txt'), file('contract-2025.txt')]);
  // One after another, as phones offer them.
  await choose.setInputFiles(file('prices.txt'));
  await partner.getByRole('button', { name: 'Upload 3 files' }).click();
  for (const name of ['video.txt', 'contract-2025.txt', 'prices.txt']) {
    await expect(sentFile(partner, name)).toContainText('Received and cleared');
  }
  await expect(partner.getByText('This link takes no more files')).toBeVisible();
  // All went well, and the page still says so later.
  await partner.reload();
  await expect(sentFile(partner, 'video.txt')).toBeVisible();
  await partner.getByRole('button', { name: 'Take contract-2025.txt back' }).click();
  await partner.getByRole('button', { name: 'Take it back', exact: true }).click();
  await expect(sentFile(partner, 'contract-2025.txt')).toContainText('Taken back');
  await choose.setInputFiles([file('contract-2026.txt'), file('one-too-many.txt')]);
  await expect(partner.getByText('This link takes only one more file')).toBeVisible();
  await expect(partner.getByRole('button', { name: 'Upload 2 files' })).toBeDisabled();
  await partner.getByRole('button', { name: 'Do not send one-too-many.txt' }).click();
  await partner.getByRole('button', { name: 'Upload file' }).click();
  await expect(sentFile(partner, 'contract-2026.txt')).toContainText('Received and cleared');
  // Nothing goes beyond the side of the phone.
  expect(await partner.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
  // Whoever made the link sees what became of each.
  await page.goto('/transfers?tab=shares');
  await expect(page.getByText('Taken back').first()).toBeVisible();
});

test('a file whose answer was lost is there, and is not sent twice', async ({ page, browser }) => {
  const partner = await onAPhone(page, browser, 1);
  let uploads = 0;
  await partner.route(/\/upload$/, async (route) => {
    uploads += 1;
    // The server gets all of it, and the connection breaks before its answer.
    await route.fetch();
    await route.abort('connectionreset');
  });
  await partner.getByLabel('Choose files').setInputFiles(file('scan.txt'));
  await partner.getByRole('button', { name: 'Upload file' }).click();
  await expect(sentFile(partner, 'scan.txt')).toContainText('Received and cleared');
  await expect(partner.getByRole('alert')).toHaveCount(0);
  await expect(partner.getByText('This link takes no more files')).toBeVisible();
  expect(uploads).toBe(1);
});

test('a partner whose browser keeps no cookies still reads that the file is there', async ({ page, browser }) => {
  const partner = await onAPhone(page, browser, 2);
  await partner.getByLabel('Choose files').setInputFiles(file('scan.txt'));
  await partner.context().clearCookies();
  await partner.getByRole('button', { name: 'Upload file' }).click();
  await expect(sentFile(partner, 'scan.txt')).toContainText('Received and cleared');
  await expect(partner.getByRole('button', { name: /Take scan.txt back/ })).toHaveCount(0);
});

test('a file that broke off on its way can be sent again', async ({ page, browser }) => {
  const partner = await onAPhone(page, browser, 1);
  await partner.route(/\/upload$/, (route) => route.abort('connectionreset'), { times: 1 });
  await partner.getByLabel('Choose files').setInputFiles(file('scan.txt'));
  await partner.getByRole('button', { name: 'Upload file' }).click();
  await expect(partner.getByRole('alert')).toContainText('“scan.txt” has not arrived');
  await partner.getByRole('button', { name: 'Upload file' }).click();
  await expect(sentFile(partner, 'scan.txt')).toContainText('Received and cleared');
  await expect(partner.getByRole('alert')).toHaveCount(0);
});

test('the report names those whom it did not look for, and opens the file that was clicked', async ({ page }) => {
  const headers = await signIn(page);
  const stamp = Date.now();
  const send = async (name: string, to: string) => {
    const query = new URLSearchParams({
      filename: name,
      policy: 'external-exchange',
      classification: 'TLP:CLEAR',
      target_classification: 'TLP:CLEAR',
      target_domain: to,
    });
    const sent = await page.request.post(`/api/v4/transfer/submit?${query}`, {
      headers: { ...headers, 'Content-Type': 'application/octet-stream' },
      data: Buffer.from(`${name} ${stamp}\n`),
    });
    expect(sent.ok(), await sent.text()).toBe(true);
  };
  await send(`plan-${stamp}.txt`, `Northlight ${stamp}`);
  await send(`tides-${stamp}.txt`, `North Light ${stamp}`);
  // As if hundreds of others had been sent since.
  await page.route(/quarantine\?limit=\d+$/, async (route) => {
    const answer = await route.fetch();
    const body = await answer.json();
    const all = body.api_response.items as Array<{ filename: string }>;
    body.api_response.items = all.filter((it) => !it.filename.includes(String(stamp)));
    body.api_response.has_more = true;
    await route.fulfill({ response: answer, json: body });
  });
  await page.goto('/transfers?tab=report');
  await page.getByLabel('Partner').fill(`Northlight ${stamp}`);
  await page.getByRole('button', { name: 'Show' }).click();
  const report = page.getByRole('region', { name: 'Report' });
  await expect(report.getByRole('heading')).toContainText(`One file to Northlight ${stamp}`);
  await page.getByRole('button', { name: `North Light ${stamp} (1)` }).click();
  await expect(page.getByText('You changed what to look for')).toBeVisible();
  await page.getByRole('button', { name: 'Show', exact: true }).click();
  await expect(report.getByRole('heading')).toContainText('2 files');
  await report.getByRole('button', { name: `plan-${stamp}.txt` }).click();
  await expect(page.getByRole('heading', { name: `plan-${stamp}.txt` })).toBeVisible();

  // Nor has anybody to load page after page to find one.
  await page.goto('/transfers');
  await page.getByLabel('Filter transfers').fill(`tides-${stamp}`);
  const found = page.getByRole('list', { name: '1 transfer', exact: true });
  await expect(found).toContainText(`tides-${stamp}.txt`);
  // What a colleague does about it shows, although it is not among the newest.
  const all = await page.request.get(`/api/v4/transfer/quarantine?limit=9&q=tides-${stamp}`);
  const { id } = (await all.json()).api_response.items[0];
  const back = { action: 'withdraw', justification: 'An old one' };
  expect((await page.request.post(`/api/v4/transfer/quarantine/${id}/review`, { headers, data: back })).status()).toBe(200);
  await page.getByRole('button', { name: 'Refresh', exact: true }).click();
  await expect(found).toContainText('Taken back');
});

test('the first page says what an administrator has to see to', async ({ page }) => {
  await page.route(/\/api\/v4\/system\/status\/?$/, async (route) => {
    const answer = await route.fetch();
    const body = await answer.json();
    body.api_response.certificates = [
      { used_for: 'web', not_after: '2099-01-01T00:00:00Z', days_left: 9999, is_ending: false, refused: 'the key does not fit' },
    ];
    body.api_response.strict_without_address = ['ClamAV'];
    await route.fulfill({ response: answer, json: body });
  });
  await signIn(page);
  await page.goto('/');
  await expect(page.getByText('Gantry cannot use them: the key does not fit')).toBeVisible();
  await expect(page.getByText('Files are to wait if ClamAV cannot scan them, but no address is set')).toBeVisible();
});
