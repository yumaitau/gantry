import { test, expect, type Browser, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
const PASSWORD = 'a-day-at-the-harbour-7';

async function as(browser: Browser, user: string, password = PASSWORD, viewport = { width: 1440, height: 900 }): Promise<Page> {
  const page = await (await browser.newContext({ viewport })).newPage();
  await page.goto('/login');
  await page.locator('#login-username').fill(user);
  await page.locator('#login-password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  return page;
}

/** An administrator who sends files, and reviewers with these names. */
async function reviewers(browser: Browser, ...names: string[]): Promise<Page> {
  const admin = await as(browser, ADMIN_USER, ADMIN_PASS);
  for (const name of names) {
    const made = await admin.request.post(`/api/v4/user/${name}`, {
      data: { name, password: PASSWORD, roles: ['user', 'approver'], classification: 'TLP:RED', must_change_password: false },
    });
    expect(made.ok(), await made.text()).toBe(true);
  }
  return admin;
}

/** A file that waits for a decision. */
async function send(page: Page, filename: string, urgent = false): Promise<string> {
  const cookies = await page.context().cookies();
  const token = cookies.find((it) => it.name === 'XSRF-TOKEN')?.value ?? '';
  const sent = await page.request.post('/api/v4/transfer/submit', {
    headers: { 'X-XSRF-TOKEN': token },
    data: {
      filename,
      content: `Berths for ${filename}`,
      policy: 'bidirectional-controlled',
      classification: 'TLP:GREEN',
      target_classification: 'TLP:CLEAR',
      urgent,
    },
  });
  expect(sent.ok(), await sent.text()).toBe(true);
  return ((await sent.json()) as { api_response: { transfer: { id: string } } }).api_response.transfer.id;
}

const lineOf = (page: Page, name: string) => page.getByRole('list').getByRole('button', { name, exact: true });
const details = (page: Page) => page.getByRole('complementary', { name: 'The transfer that is open' });

test('a new file does not take the place of the one that a reviewer writes about', async ({ browser }) => {
  const stamp = Date.now();
  const admin = await reviewers(browser, `lee${stamp}`);
  await send(admin, `first-${stamp}.txt`);
  const lee = await as(browser, `lee${stamp}`);
  await lee.goto('/transfers?show=pending_review');
  // Lee has not clicked on it.
  await expect(details(lee).getByRole('heading', { name: `first-${stamp}.txt` })).toBeVisible();
  const reason = lee.getByLabel('Reason for your decision');
  await reason.fill('Agreed with the harbour master');
  await send(admin, `second-${stamp}.txt`, true);
  await lee.getByRole('button', { name: 'Refresh' }).click();
  await expect(lineOf(lee, `second-${stamp}.txt`)).toBeVisible();
  await expect(details(lee).getByRole('heading', { name: `first-${stamp}.txt` })).toBeVisible();
  await expect(reason).toHaveValue('Agreed with the harbour master');

  // What is urgent is at the top, and the text is still there after a look at it.
  await expect(lee.locator('[data-line]').first()).toHaveText(`second-${stamp}.txt`);
  await lineOf(lee, `second-${stamp}.txt`).click();
  await expect(reason).toHaveValue('');
  await lineOf(lee, `first-${stamp}.txt`).click();
  await expect(reason).toHaveValue('Agreed with the harbour master');
});

test('with the keyboard alone, somebody goes from one decision to the next', async ({ browser }) => {
  const stamp = Date.now();
  const admin = await reviewers(browser, `sam${stamp}`);
  for (const n of [1, 2, 3]) await send(admin, `berth-${n}-${stamp}.txt`);
  const sam = await as(browser, `sam${stamp}`);
  await sam.goto('/transfers?show=pending_review');
  await sam.getByLabel('Filter transfers').fill(String(stamp));
  await expect(sam.locator('[data-line]')).toHaveCount(3);
  await expect(sam.getByRole('button', { name: /^Pending review/ })).toHaveAttribute('aria-pressed', 'true');

  await lineOf(sam, `berth-3-${stamp}.txt`).focus();
  await sam.keyboard.press('ArrowDown');
  await expect(lineOf(sam, `berth-2-${stamp}.txt`)).toBeFocused();
  await sam.keyboard.press('Enter');
  await expect(details(sam).getByRole('heading', { name: `berth-2-${stamp}.txt` })).toBeVisible();
  // One key, and not one for each line of the list.
  await sam.keyboard.press('Tab');
  await expect(details(sam).locator(':focus')).toHaveCount(1);

  await sam.getByRole('button', { name: 'Reject', exact: true }).focus();
  await sam.keyboard.press('Enter');
  await expect(sam.getByLabel('Reason for your decision')).toBeFocused();
  await expect(sam.getByRole('alert').getByText('Say why, for the record.')).toBeVisible();
  await sam.keyboard.type('Wrong berth');
  await sam.getByRole('button', { name: 'Reject', exact: true }).focus();
  await sam.keyboard.press('Enter');
  await sam.getByRole('button', { name: 'Reject transfer' }).focus();
  await sam.keyboard.press('Enter');
  const next = details(sam).getByRole('button', { name: /^Next one that waits/ });
  await expect(next).toBeFocused();
  await sam.keyboard.press('Enter');
  await expect(details(sam).getByRole('heading', { name: new RegExp(`berth-[13]-${stamp}`) })).toBeFocused();
});

test('a reviewer hears that a colleague was faster, and keeps what they wrote', async ({ browser }) => {
  const stamp = Date.now();
  const admin = await reviewers(browser, `noor${stamp}`, `kim${stamp}`);
  const id = await send(admin, `crane-${stamp}.txt`);
  const [noor, kim] = [await as(browser, `noor${stamp}`), await as(browser, `kim${stamp}`)];
  await noor.goto(`/transfers?id=${id}`);
  await noor.getByLabel('Reason for your decision').fill('I think that it is fine');
  await kim.goto(`/transfers?id=${id}`);
  await kim.getByLabel('Reason for your decision').fill('Not ours');
  await kim.getByRole('button', { name: 'Reject', exact: true }).click();
  await kim.getByRole('button', { name: 'Reject transfer' }).click();
  await expect(details(kim).getByText(`Rejected by kim${stamp}`)).toBeVisible();

  await noor.getByRole('button', { name: 'Refresh' }).focus();
  await noor.keyboard.press('Enter');
  await expect(noor.getByRole('alert').getByText(`kim${stamp} decided about this file while you had it open.`)).toBeVisible();
  await expect(noor.getByLabel('What you had written. It was not used')).toHaveValue('I think that it is fine');
});

test('a reviewer who decides a moment too late keeps what they wrote', async ({ browser }) => {
  const stamp = Date.now();
  const admin = await reviewers(browser, `ida${stamp}`, `jun${stamp}`);
  const id = await send(admin, `buoy-${stamp}.txt`);
  const [ida, jun] = [await as(browser, `ida${stamp}`), await as(browser, `jun${stamp}`)];
  for (const [page, why] of [[ida, 'I agree'], [jun, 'Not ours']] as const) {
    await page.goto(`/transfers?id=${id}`);
    await page.getByLabel('Reason for your decision').fill(why);
  }
  await jun.getByRole('button', { name: 'Reject', exact: true }).click();
  await jun.getByRole('button', { name: 'Reject transfer' }).click();
  await expect(details(jun).getByText(`Rejected by jun${stamp}`)).toBeVisible();
  await expect(jun.getByText('while you had it open')).toHaveCount(0);

  await ida.getByRole('button', { name: 'Approve and release' }).click();
  await ida.getByRole('dialog').getByRole('button', { name: 'Approve and release' }).click();
  await expect(ida.getByText(`jun${stamp} decided about this file while you had it open.`)).toBeVisible();
  await expect(ida.getByLabel('What you had written. It was not used')).toHaveValue('I agree');
});

test('on a small laptop, the list and the decision are both in view', async ({ browser }) => {
  const stamp = Date.now();
  const admin = await reviewers(browser, `mo${stamp}`);
  for (let n = 0; n < 12; n += 1) await send(admin, `load-${n}-${stamp}.txt`);
  const mo = await as(browser, `mo${stamp}`, PASSWORD, { width: 1100, height: 640 });
  await mo.goto('/transfers?show=pending_review');
  await lineOf(mo, `load-6-${stamp}.txt`).click();
  await expect(mo.getByRole('button', { name: 'Reject', exact: true })).toBeInViewport({ ratio: 1 });
  await expect(lineOf(mo, `load-5-${stamp}.txt`)).toBeInViewport();
});
