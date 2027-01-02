import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

async function signIn(page: Page, username: string, password: string) {
  await page.goto('/login');
  await page.locator('#login-username').fill(username);
  await page.locator('#login-password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

test('an administrator makes somebody an approver, and later closes the account', async ({ page }) => {
  const name = `robin_${Date.now()}`;
  const password = 'A-Long-Password-2026!';
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/admin/users');
  const dialog = page.getByRole('dialog');
  const row = page.getByRole('row', { name: new RegExp(name) });

  await page.getByRole('button', { name: 'Create user' }).click();
  await dialog.getByLabel('Username').fill(name);
  await dialog.getByLabel('First password').fill(password);
  await dialog.getByLabel('Ask for a new password at first sign-in').uncheck();
  await dialog.getByRole('button', { name: 'Create user' }).click();
  await expect(row).toContainText('Never');
  await expect(row).toContainText('Analyst');

  await row.getByRole('button', { name: `Edit ${name}` }).click();
  await dialog.getByLabel('Approver').check();
  await dialog.getByLabel('Name', { exact: true }).fill('Robin Reviewer');
  // Giving somebody more access signs nobody out, so nothing is asked.
  await dialog.getByRole('button', { name: 'Save' }).click();
  await expect(row).toContainText('Robin Reviewer');
  await expect(row.getByText('Approver', { exact: true })).toBeVisible();
  // The roles that the dialog does not show are still there.
  const saved = await page.request.get(`/api/v4/user/${name}`);
  expect((await saved.json()).api_response.roles).toContain('submission_view');

  await row.getByRole('button', { name: `Edit ${name}` }).click();
  await dialog.getByLabel('Account is active').uncheck();
  await dialog.getByRole('button', { name: 'Save' }).click();
  const question = page.getByRole('dialog', { name: `Save and sign ${name} out?` });
  await expect(question).toContainText('API keys are deleted');
  await question.getByRole('button', { name: 'Save and sign out' }).click();
  await expect(row).toContainText('Disabled');

  await page.request.post('/api/v4/auth/logout');
  await signIn(page, name, password);
  await expect(page.getByText('Invalid username or password')).toBeVisible();
});

test('an administrator confirms that somebody still needs their roles', async ({ page }) => {
  const name = `sam_${Date.now()}`;
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  const made = await page.request.post(`/api/v4/user/${name}`, {
    data: { password: 'A-Long-Password-2026!', roles: ['user', 'auditor'] },
  });
  expect(made.ok(), await made.text()).toBe(true);
  // The server for these tests does not have the setting, so the list says what one with it would.
  let end = new Date(Date.now() + 5 * 86_400_000).toISOString();
  await page.route('**/api/v4/user/list/', async (route) => {
    const reply = await route.fetch();
    const body = await reply.json();
    for (const user of body.api_response.items) {
      if (user.username === name || user.username === ADMIN_USER) user.roles_end_at = end;
    }
    await route.fulfill({ response: reply, json: body });
  });
  await page.goto('/admin/users');
  const notice = page.getByText('Roles end soon:');
  await expect(notice).toContainText(`${ADMIN_USER} on `);
  await expect(notice).toContainText(`${name} on `);
  // Nobody can confirm their own.
  await expect(page.getByRole('button', { name: `Confirm the roles of ${ADMIN_USER}`, exact: true })).toHaveCount(0);
  end = new Date(Date.now() + 365 * 86_400_000).toISOString();
  await page.getByRole('button', { name: `Confirm the roles of ${name}` }).click();
  await expect(page.getByText(`${name} keeps their roles`)).toBeVisible();
  await expect(notice).toHaveCount(0);
  // It says so, instead of asking again.
  await expect(page.getByRole('row', { name })).toContainText('Confirmed');
  await expect(page.getByRole('button', { name: `Confirm the roles of ${name}` })).toHaveCount(0);
  // The list may be on its way once more, and its answer is gone when the test ends.
  await page.unrouteAll({ behavior: 'ignoreErrors' });
});

test('nobody can take away their own access by accident', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/admin/users');
  await page.getByRole('button', { name: `Edit ${ADMIN_USER}`, exact: true }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('This is your own account');
  await expect(dialog.getByRole('checkbox')).toHaveCount(0);
});

test('the keyboard stays in a dialog, and returns to where it was', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/admin/users');
  const opener = page.getByRole('button', { name: 'Create user' });
  await opener.focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Username')).toBeFocused();
  for (const key of ['Shift+Tab', 'Shift+Tab', 'Tab', 'Tab', 'Tab']) await page.keyboard.press(key);
  for (let i = 0; i < 30; i += 1) {
    await page.keyboard.press('Tab');
    expect(await dialog.evaluate((el) => el.contains(document.activeElement))).toBe(true);
  }
  await page.keyboard.press('Escape');
  await expect(dialog).toHaveCount(0);
  await expect(opener).toBeFocused();
});

test('a stray click or key does not lose what was typed', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/admin/users');
  await page.getByRole('button', { name: 'Create user' }).click();
  const form = page.getByRole('dialog', { name: 'Create user' });
  // Nothing typed yet: a click outside closes it.
  await page.mouse.click(5, 5);
  await expect(form).toHaveCount(0);

  await page.getByRole('button', { name: 'Create user' }).click();
  await form.getByLabel('Username').fill('sam');
  await page.mouse.click(5, 5);
  await expect(form.getByLabel('Username')).toHaveValue('sam');
  await page.keyboard.press('Escape');
  const question = page.getByRole('dialog', { name: 'Close without saving?' });
  await question.getByRole('button', { name: 'Keep editing' }).click();
  await expect(form.getByLabel('Username')).toHaveValue('sam');
  await page.keyboard.press('Escape');
  await question.getByRole('button', { name: 'Discard' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('the page stays where it is behind a dialog', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 320 });
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/manage/services');
  const opener = page.getByRole('button', { name: 'Configure' }).last();
  await opener.scrollIntoViewIfNeeded();
  const nav = page.getByRole('navigation').first();
  const before = { scroll: await page.evaluate(() => window.scrollY), nav: await nav.boundingBox() };
  expect(before.scroll).toBeGreaterThan(0);
  await opener.click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.mouse.move(10, 200);
  await page.mouse.wheel(0, 600);
  expect(await page.evaluate(() => window.scrollY)).toBe(before.scroll);
  expect(await nav.boundingBox()).toEqual(before.nav);
});

test('a form that is still open does not turn an account on again that a colleague turned off', async ({ page, browser }) => {
  const [name, colleague] = [`kofi_${Date.now()}`, `tomas_${Date.now()}`];
  const password = 'A-Long-Password-2026!';
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  for (const [user, is_admin] of [[name, false], [colleague, true]] as const) {
    const made = await page.request.post(`/api/v4/user/${user}`, {
      headers: { 'X-XSRF-TOKEN': (await page.context().cookies()).find((it) => it.name === 'XSRF-TOKEN')?.value ?? '' },
      data: { password, is_admin, must_change_password: false },
    });
    expect(made.ok(), await made.text()).toBe(true);
  }
  // As if they had a second factor, so that the form has a button that loads the list again.
  await page.route('**/api/v4/user/list**', async (route) => {
    const answer = await route.fetch();
    const body = (await answer.json()) as { api_response: { items: Array<{ mfa_enabled: boolean }> } };
    for (const it of body.api_response.items) it.mfa_enabled = true;
    await route.fulfill({ response: answer, json: body });
  });
  await page.route(`**/api/v4/user/${name}/mfa/`, (route) =>
    route.fulfill({ json: { api_status_code: 200, api_response: { success: true } } })
  );
  await page.goto('/admin/users');
  await page.getByRole('button', { name: `Edit ${name}` }).click();

  const other = await (await browser.newContext()).newPage();
  await signIn(other, colleague, password);
  await expect(other).not.toHaveURL(/\/login$/);
  const off = await other.request.post(`/api/v4/user/${name}`, {
    headers: { 'X-XSRF-TOKEN': (await other.context().cookies()).find((it) => it.name === 'XSRF-TOKEN')?.value ?? '' },
    data: { is_active: false },
  });
  expect(off.ok(), await off.text()).toBe(true);

  const listed = page.waitForResponse('**/api/v4/user/list**');
  await page.getByRole('button', { name: /^Reset/ }).click();
  await page.getByRole('button', { name: 'Reset second factor' }).last().click();
  await listed;
  await page.getByRole('dialog').getByRole('button', { name: 'Save', exact: true }).click();
  await expect(page.getByText(`${colleague} has changed this after you opened it`)).toBeVisible();
});

test('accounts that could not be loaded are not shown as none', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  let fails = true;
  await page.route(/\/api\/v4\/user\/list\/?(\?.*)?$/, (route) =>
    fails
      ? route.fulfill({
          status: 500,
          json: { api_status_code: 500, api_error_message: 'The database is busy', api_response: null },
        })
      : route.continue()
  );
  await page.goto('/admin/users');
  const problem = page.getByRole('alert').filter({ hasText: 'The database is busy' });
  await expect(problem).toBeVisible();
  await expect(page.getByText('There are no accounts.')).toHaveCount(0);
  fails = false;
  await problem.getByRole('button', { name: 'Try again' }).click();
  await expect(page.getByRole('button', { name: `Edit ${ADMIN_USER}`, exact: true })).toBeVisible();
  await expect(problem).toHaveCount(0);
});
