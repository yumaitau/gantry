import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

const waits = (id: string, by: string, more: object) => ({
  id,
  by,
  at: new Date(Date.now() - 60_000).toISOString(),
  until: new Date(Date.now() + 6 * 86_400_000).toISOString(),
  ...more,
});
const reply = (body: unknown, code = 200) => ({
  status: code,
  json: { api_response: body, api_error_message: '', api_server_version: '0.1.0', api_status_code: code },
});

/** The server for these tests does not ask for two administrators, so the browser gets what one would say. */
async function signInWithTwo(page: Page, items: Array<{ id: string; by: string; leaves?: object }>) {
  await page.route('**/api/v4/user/whoami/', async (route) => {
    const response = await route.fetch();
    const body = await response.json();
    if (body.api_response) body.api_response.two_administrators = true;
    await route.fulfill({ response, json: body });
  });
  const decided: unknown[] = [];
  await page.route('**/api/v4/change/**', async (route) => {
    if (route.request().method() === 'POST') {
      const id = new URL(route.request().url()).pathname.split('/')[4];
      decided.push([id, route.request().postDataJSON().approve]);
      const [{ leaves }] = items.splice(items.findIndex((it) => it.id === id), 1);
      return route.fulfill(reply({ success: true, for_you: leaves }));
    }
    const forMe = items.filter((it) => it.by !== ADMIN_USER).length;
    return route.fulfill(reply({ is_on: true, for_me: forMe, items }));
  });
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  return decided;
}

test('an administrator sees what a change would do, and decides', async ({ page }) => {
  const items = [
    waits('a1', 'eve', {
      action: 'directional_policy.save',
      target: 'from-partners',
      kind: 'change',
      differences: [
        { field: 'allow_high_to_low', from: false, to: true },
        { field: 'allowed_kinds', from: ['pdf'], to: [] },
        { field: 'decryption_passwords', from: '[hidden]', to: '[hidden]' },
        { field: 'dirty_words', from: ['Falcon', 'Wattle'], to: ['Falcon', 'Kite'] },
      ],
    }),
    waits('a2', 'eve', {
      action: 'user.create',
      target: 'kim',
      kind: 'create',
      about: 'kim',
      differences: [
        { field: 'password', from: null, to: '[hidden]' },
        { field: 'knows_the_password', from: null, to: 'eve' },
        { field: 'email', from: null, to: null },
        { field: 'roles', from: null, to: ['approver'] },
      ],
    }),
    waits('a3', ADMIN_USER, {
      action: 'user.delete',
      target: 'lee',
      kind: 'delete',
      about: 'lee',
      differences: [
        { field: 'is_active', from: true, to: null },
        { field: 'is_admin', from: true, to: null },
        { field: 'roles', from: ['auditor'], to: null },
      ],
    }),
    waits('a4', 'eve', { action: 'user.update', target: ADMIN_USER, kind: 'change', about: ADMIN_USER, differences: [] }),
  ];
  const decided = await signInWithTwo(page, items);
  await page.getByRole('link', { name: /^Changes\s*3/ }).click();

  const policy = page.getByRole('article', { name: 'Change transfer policy from-partners' });
  await expect(policy.getByRole('row', { name: /allow_high_to_low No Yes$/ })).toBeVisible();
  // Whoever approves reads what whoever asked read in the form.
  await expect(policy).toContainText('Files may go to a lower classification.');
  await expect(policy).toContainText('All kinds of files may go through.');
  const words = policy.getByRole('row', { name: /dirty_words/ });
  await expect(words).toContainText('Added: Kite');
  await expect(words).toContainText('Removed: Wattle');
  await expect(policy).toContainText('A new one, which is not shown');
  const account = page.getByRole('article', { name: 'Add account kim' });
  await expect(account).toContainText('approver');
  await expect(account).not.toContainText('email');
  await expect(account).toContainText('kim could approve or reject transfers');
  await expect(account).toContainText('eve knows the password, and can sign in as kim');
  // Nobody can approve what they asked for.
  const own = page.getByRole('article', { name: 'Delete account lee' });
  await expect(own.getByRole('button', { name: 'Approve' })).toHaveCount(0);
  await expect(own.getByRole('row', { name: /roles auditor$/ })).toBeVisible();
  await expect(own).toContainText('If only one is left, that one can change everything alone.');
  // Nor refuse what is about their own account.
  const mine = page.getByRole('article', { name: `Change account ${ADMIN_USER}` });
  await expect(mine.getByRole('button', { name: 'Refuse' })).toHaveCount(0);

  await policy.getByRole('button', { name: 'Approve' }).click();
  await expect(policy).toHaveCount(0);
  await expect(page.getByText('Approved: Change transfer policy from-partners.')).toBeVisible();
  await account.getByRole('button', { name: 'Refuse' }).click();
  await own.getByRole('button', { name: 'Take back' }).click();
  await expect(own).toHaveCount(0);
  await mine.getByRole('button', { name: 'Approve' }).click();
  await expect(page.getByText('No change waits.')).toBeVisible();
  expect(decided).toEqual([['a1', true], ['a2', false], ['a3', false], ['a4', true]]);
  await expect(page.getByRole('link', { name: 'Changes', exact: true })).toBeVisible();
});

test('a change that has to wait closes its form and leads to the page', async ({ page }) => {
  const items: Array<{ id: string; by: string }> = [];
  await signInWithTwo(page, items);
  await page.route('**/api/v4/user/robin_waits/', async (route) => {
    const difference = { field: 'name', from: null, to: 'Robin' };
    const more = { action: 'user.create', target: 'robin_waits', kind: 'create', differences: [difference] };
    items.push(waits('b1', ADMIN_USER, more));
    await route.fulfill(reply({ waits_for_approval: 'b1', message: 'Another administrator has to approve this change' }, 202));
  });
  await page.goto('/admin/users');
  await page.getByRole('button', { name: 'Create user' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Username').fill('robin_waits');
  await dialog.getByLabel('First password').fill('three quiet otters');
  await dialog.getByRole('button', { name: 'Create user' }).click();
  await expect(page).toHaveURL(/\/changes$/);
  await expect(page.getByText('Another administrator has to approve this change.')).toBeVisible();
  await expect(page.getByRole('article', { name: 'Add account robin_waits' })).toBeVisible();
  await expect(dialog).toHaveCount(0);
});

test('without the setting there is no such page in the menu', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('link', { name: 'Users', exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: 'Changes' })).toHaveCount(0);
  await page.goto('/changes');
  await expect(page.getByText('One administrator is enough for changes on this server')).toBeVisible();
});

test('whoever approves a code for a passkey reads it in a dialog that keeps the focus', async ({ page }) => {
  const items = [
    waits('c1', 'eve', {
      action: 'user.passkey_code',
      target: 'kim',
      kind: 'change',
      about: 'kim',
      differences: [{ field: 'chose_the_password_before', from: 'eve', to: 'eve' }],
      leaves: { passkey_code: 'ABCD-EFGH-JKLM-NPQR', username: 'kim' },
    }),
  ];
  await signInWithTwo(page, items);
  await page.goto('/changes');
  const change = page.getByRole('article', { name: 'Make a code for a passkey for kim' });
  await expect(change).toContainText('eve chose the password before this one. Ask kim whether they have changed it');
  await change.getByRole('button', { name: 'Approve' }).click();
  const dialog = page.getByRole('dialog', { name: 'Code for kim to add a passkey' });
  await expect(dialog).toContainText('ABCD-EFGH-JKLM-NPQR');
  // The list is loaded again behind it.
  await expect(page.getByText('No change waits.')).toBeVisible();
  await expect(change).toHaveCount(0);
  expect(await dialog.evaluate((it) => it.contains(document.activeElement))).toBe(true);
  await dialog.getByRole('button', { name: 'Done' }).click();
  await expect(page.getByRole('heading', { name: 'Changes', exact: true })).toBeFocused();
});

test('an answer that comes late does not bring back a change that was decided', async ({ page }) => {
  const items = [waits('d1', 'eve', { action: 'user.create', target: 'kim', kind: 'create', about: 'kim', differences: [] })];
  await signInWithTwo(page, items);
  await page.clock.install();
  await page.goto('/changes');
  const change = page.getByRole('article', { name: 'Add account kim' });
  await expect(change).toBeVisible();
  // The next answer is from before the decision, and arrives after it.
  let arrive = () => {};
  const isLate = new Promise<void>((resolve) => (arrive = resolve));
  let asked = 0;
  await page.route('**/api/v4/change/', async (route) => {
    if (route.request().method() !== 'GET') return route.fallback();
    asked += 1;
    if (asked > 1) return route.fallback();
    const old = { is_on: true, for_me: 1, items: [...items] };
    await isLate;
    return route.fulfill(reply(old));
  });
  await page.clock.runFor(31_000);
  await expect.poll(() => asked).toBe(1);
  await change.getByRole('button', { name: 'Refuse' }).click();
  await expect(page.getByText('No change waits.')).toBeVisible();
  const last = page.waitForResponse('**/api/v4/change/');
  arrive();
  await last;
  await expect(page.getByText('No change waits.')).toBeVisible();
  await expect(change).toHaveCount(0);
});
