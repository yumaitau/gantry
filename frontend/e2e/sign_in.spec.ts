import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

const envelope = (api_response: unknown) => ({
  json: { api_response, api_error_message: '', api_server_version: '', api_status_code: 200 },
});

async function offerProvider(page: Page) {
  await page.route('**/api/v4/auth/sso/providers', (route) =>
    route.fulfill(envelope({ items: [{ id: 'entra', name: 'Agency ID', kind: 'entra_saml' }], total: 1 }))
  );
}

async function signIn(page: Page) {
  await page.goto('/');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
}

test.describe('Sign-in page', () => {
  test('has no single sign-on section until a provider is set up', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
    await expect(page.getByRole('button', { name: /Continue with/ })).toHaveCount(0);
  });

  test('sends the browser to the identity provider', async ({ page }) => {
    await offerProvider(page);
    await page.route('**/api/v4/auth/saml/entra/authorize', (route) =>
      route.fulfill(envelope({ authorize_url: 'https://idp.example/agency/saml2' }))
    );
    await page.route('https://idp.example/**', (route) =>
      route.fulfill({ contentType: 'text/html', body: '<h1>Agency sign-in</h1>' })
    );
    await page.goto('/');
    if (process.env.ENTRA_SCREENSHOTS) {
      await page.getByRole('button', { name: 'Continue with Agency ID' }).waitFor();
      await page.screenshot({ path: process.env.ENTRA_SCREENSHOTS + '/28-entra-login.png', animations: 'disabled' });
    }
    await page.getByRole('button', { name: 'Continue with Agency ID' }).click();
    await expect(page.getByRole('heading', { name: 'Agency sign-in' })).toBeVisible();

    await page.goBack();
    await expect(page.getByRole('button', { name: 'Continue with Agency ID' })).toBeEnabled();
  });

  test('a failed SAML start shows the configuration error and leaves local admin access available', async ({ page }) => {
    const message = 'Check the Entra ID SAML configuration and signing certificate';
    await offerProvider(page);
    await page.route('**/api/v4/auth/saml/entra/authorize', (route) =>
      route.fulfill({
        status: 400,
        json: { api_response: null, api_error_message: message, api_status_code: 400 },
      })
    );
    await page.goto('/');
    await page.getByRole('button', { name: 'Continue with Agency ID' }).click();
    await expect(page.getByRole('alert')).toContainText(message);
    await expect(page.getByRole('button', { name: 'Continue with Agency ID' })).toBeEnabled();

    await page.unroute('**/api/v4/auth/sso/providers');
    await signIn(page);
    await page.goto('/admin/users');
    await page.getByRole('tab', { name: 'Single sign-on' }).click();
    await expect(page.getByRole('button', { name: 'Add provider' })).toBeEnabled();
  });

  test('explains a failed single sign-on, once', async ({ page }) => {
    await offerProvider(page);
    await page.goto('/?sso_error=no_account');
    await expect(page.getByRole('alert')).toContainText('you do not have access to Gantry');
    await expect(page).toHaveURL(/\/$/);
    await page.reload();
    await expect(page.getByRole('button', { name: 'Continue with Agency ID' })).toBeVisible();
    await expect(page.getByRole('alert')).toHaveCount(0);

    await page.goto('/?sso_error=__proto__');
    await expect(page.getByRole('alert')).toContainText('Single sign-on did not work');
  });
});

test.describe('Idle sessions', () => {
  test('a page left open says so when the session ends', async ({ page }) => {
    await page.clock.install();
    await signIn(page);
    await page.route('**/api/v4/user/whoami/', (route) =>
      route.fulfill({
        status: 401,
        json: { api_response: null, api_error_message: 'Authentication required', api_status_code: 401 },
      })
    );
    await page.clock.fastForward('16:00');
    await expect(page.getByRole('status')).toContainText('15 minutes without activity');
    await expect(page.getByRole('heading', { name: 'Overview' })).toHaveCount(0);
  });

  test('only requests that a person causes keep a session alive', async ({ page }) => {
    await page.clock.install();
    await signIn(page);
    await page.goto('/status');
    await expect(page.getByRole('heading', { name: /status/i }).first()).toBeVisible();

    const nextStatusRequest = () =>
      page.waitForRequest((r) => r.url().includes('/api/v4/system/status'));
    let request = nextStatusRequest();
    await page.clock.runFor(21_000);
    expect((await request).headers()['x-gantry-background']).toBe('1');

    request = nextStatusRequest();
    await page.keyboard.press('Shift');
    await page.clock.runFor(200);
    await page.getByRole('button', { name: /refresh/i }).first().click();
    expect((await request).headers()['x-gantry-background']).toBeUndefined();
  });
});

test('typing without sending anything keeps a session alive', async ({ page }) => {
  await page.clock.install();
  await signIn(page);
  await page.goto('/account');
  await expect(page.getByRole('heading', { name: /account/i }).first()).toBeVisible();
  await page.clock.runFor(21_000);

  const reports: (string | undefined)[] = [];
  let failNext = true;
  await page.route('**/api/v4/user/whoami/', (route) => {
    reports.push(route.request().headers()['x-gantry-background']);
    if (!failNext) return route.continue();
    failNext = false;
    return route.abort();
  });
  await page.keyboard.press('Shift');
  // Long enough after the key press that an ordinary request would count as background.
  await page.clock.runFor(21_000);
  await expect.poll(() => reports).toEqual([undefined]);
  // It failed, so it is sent again, and then no more.
  await page.clock.runFor(20_000);
  await expect.poll(() => reports).toEqual([undefined, undefined]);
  await page.waitForLoadState('networkidle');
  await page.clock.runFor(41_000);
  expect(reports).toEqual([undefined, undefined]);
});

test('only Microsoft Entra ID SAML settings are offered for SSO', async ({
  page,
}) => {
  await signIn(page);
  await page.goto('/admin/users');
  await page.getByRole('tab', { name: 'Single sign-on' }).click();
  await page.getByRole('button', { name: 'Add provider' }).click();
  await expect(page.getByLabel('Protocol')).toHaveCount(0);
  await expect(page.getByText(/LDAP|OpenID Connect|OAuth/)).toHaveCount(0);
  let saved: Record<string, unknown> = {};
  await page.route('**/api/v4/auth/sso/providers/agency', (route) => {
    saved = route.request().postDataJSON();
    return route.fulfill(envelope(saved));
  });
  await page.getByLabel('Name').fill('Agency');
  await page.getByLabel('Directory (tenant) ID').fill('1b54efb2-c219-4e36-9f4f-0c8a687333ed');
  await page.getByLabel('Public Gantry origin').fill('https://gantry.example/');
  await expect(page.getByLabel('Identifier (Entity ID)')).toHaveValue('https://gantry.example/saml/agency');
  await expect(page.getByLabel('Reply URL (ACS)')).toHaveValue('https://gantry.example/api/v4/auth/saml/acs');
  if (process.env.ENTRA_SCREENSHOTS) {
    await page.setViewportSize({ width: 1400, height: 1560 });
    await page.getByLabel('Public Gantry origin').blur();
    await page.getByRole('dialog').screenshot({
      path: process.env.ENTRA_SCREENSHOTS + '/26-entra-setup.png',
      animations: 'disabled',
    });
  }
  await page.getByLabel('SAML signing certificate').fill('test-certificate');
  await page.getByLabel(/Create an account when someone first signs in/).check();
  await page.getByRole('dialog').getByRole('button', { name: 'Save' }).click();
  await expect.poll(() => saved.allow_jit_provisioning).toBe(true);
  expect(saved.kind).toBe('entra_saml');
  expect(saved.signing_certificate).toBe('test-certificate');
  expect(saved.origin).toBe('https://gantry.example');
  expect(saved).not.toHaveProperty('client_secret_env');
});

test('after too many requests, the page says so and comes back by itself', async ({ page }) => {
  let isBusy = true;
  await page.route('**/api/v4/user/whoami/', async (route) => {
    if (!isBusy) return route.continue();
    await route.fulfill({
      status: 429,
      headers: { 'retry-after': '2' },
      json: { api_status_code: 429, api_error_message: 'API rate limit exceeded', api_response: null },
    });
  });
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'Too many requests' })).toBeVisible();
  isBusy = false;
  await expect(page.locator('#login-username')).toBeVisible();
});

test('an administrator confirms the existing account and the Entra object together', async ({ page }) => {
  await signIn(page);
  const tenant = '1b54efb2-c219-4e36-9f4f-0c8a687333ed';
  const object = '7315dbe6-5118-43c8-a166-9cc67670ae56';
  let linked: unknown;
  await page.route('**/api/v4/auth/sso/providers', (route) => route.fulfill(envelope({
    items: [{ id: 'agency', name: 'Agency', kind: 'entra_saml', tenant_id: tenant, enabled: true }],
    retired_accounts: [
      ...(!linked ? [{ username: 'alex', active: true }] : []),
      { username: 'morgan', active: false },
    ],
  })));
  await page.route('**/api/v4/auth/sso/providers/agency/link', (route) => {
    linked = route.request().postDataJSON();
    return route.fulfill(envelope({ linked: true }));
  });
  await page.goto('/admin/users');
  await page.getByRole('tab', { name: 'Single sign-on' }).click();
  await expect(page.getByText('morgan · Disabled')).toBeVisible();
  const accounts = page.getByLabel('Existing account');
  await expect(accounts.locator('option')).toHaveCount(2);
  await accounts.selectOption('alex');
  await page.getByLabel('Entra connection').selectOption('agency');
  await page.getByLabel('User object ID').fill(object);
  if (process.env.ENTRA_SCREENSHOTS) {
    await page.getByLabel('User object ID').blur();
    await page.locator('form').filter({ has: accounts }).screenshot({
      path: process.env.ENTRA_SCREENSHOTS + '/27-entra-migration.png',
      animations: 'disabled',
    });
  }
  await page.getByRole('button', { name: 'Link account' }).click();
  const review = page.getByRole('dialog');
  await expect(review).toContainText(tenant);
  await expect(review).toContainText(object);
  expect(linked).toBeUndefined();
  await review.getByRole('button', { name: 'Link account' }).click();
  await expect.poll(() => linked).toEqual({ username: 'alex', tenant_id: tenant, object_id: object });
  await expect(page.getByText('alex · Needs review')).toHaveCount(0);
});

test('an account that got a password can still move to Entra ID', async ({ page }) => {
  await signIn(page);
  let linked: unknown;
  await page.route('**/api/v4/auth/sso/providers', (route) => route.fulfill(envelope({
    items: [{ id: 'agency', name: 'Agency', kind: 'entra_saml', tenant_id: 'a-tenant', enabled: true }],
    retired_accounts: [],
    former_accounts: linked ? [] : [{ username: 'okta-jo', active: true }],
  })));
  await page.route('**/api/v4/auth/sso/providers/agency/link', (route) => {
    linked = route.request().postDataJSON();
    return route.fulfill(envelope({ linked: true }));
  });
  await page.goto('/admin/users');
  await page.getByRole('tab', { name: 'Single sign-on' }).click();
  await expect(page.getByText('okta-jo · Has a password')).toBeVisible();
  await expect(page.getByText('new accounts cannot be created')).toHaveCount(0);
  await page.getByLabel('Existing account').selectOption('okta-jo');
  await page.getByLabel('Entra connection').selectOption('agency');
  await page.getByLabel('User object ID').fill('an-object');
  await page.getByRole('button', { name: 'Link account' }).click();
  const review = page.getByRole('dialog');
  await expect(review).toContainText('only sign in with Entra ID. Their next sign-in');
  await review.getByRole('button', { name: 'Link account' }).click();
  await expect.poll(() => linked).toEqual({ username: 'okta-jo', tenant_id: 'a-tenant', object_id: 'an-object' });
  await expect(page.getByText('Accounts from retired sign-in connections')).toHaveCount(0);
});

test('an account without its provider can get a password', async ({ page }) => {
  await signIn(page);
  await page.route(/\/api\/v4\/user\/list\/?(\?.*)?$/, async (route) => {
    const response = await route.fetch();
    const json = await response.json();
    const admin = json.api_response.items[0];
    json.api_response.items = [
      admin,
      { ...admin, username: 'okta-jo', name: 'Jo', is_admin: false, single_sign_on: true, retired_sign_in: true },
      { ...admin, username: 'entra-sam', name: 'Sam', is_admin: false, single_sign_on: true, retired_sign_in: false },
    ];
    await route.fulfill({ response, json });
  });
  let sent: Record<string, unknown> | undefined;
  await page.route(/\/api\/v4\/user\/okta-jo\/?$/, (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    sent = route.request().postDataJSON();
    return route.fulfill(envelope({ success: true }));
  });
  await page.goto('/admin/users');
  const row = page.getByRole('row', { name: /okta-jo/ });
  await expect(row).toContainText('Cannot sign in');
  await expect(page.getByRole('row', { name: /entra-sam/ })).toContainText('Single sign-on');

  // Whoever has a provider gets no password here.
  await page.getByRole('button', { name: 'Edit entra-sam' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toContainText('Signs in through single sign-on');
  await expect(dialog.getByLabel('New password (optional)')).toHaveCount(0);
  let ended = false;
  await page.route(/\/api\/v4\/user\/entra-sam\/sign-on$/, (route) => {
    ended = route.request().method() === 'DELETE';
    return route.fulfill(envelope({ success: true }));
  });
  await dialog.getByRole('button', { name: 'End link' }).click();
  const ending = page.getByRole('dialog', { name: 'End the link to Entra ID?' });
  await expect(ending).toContainText('Nobody can sign in with the account until you link it again');
  expect(ended).toBe(false);
  await ending.getByRole('button', { name: 'End link' }).click();
  await expect.poll(() => ended).toBe(true);
  await expect(dialog).toHaveCount(0);

  await page.getByRole('button', { name: 'Edit okta-jo' }).click();
  await expect(dialog).toContainText('This person cannot sign in now');
  await dialog.getByLabel('New password (optional)').fill('a-first-password-2027');
  await expect(dialog.getByLabel('Ask for a new password at the next sign-in')).toBeChecked();
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await page.getByRole('button', { name: 'Save and sign out' }).click();
  await expect.poll(() => sent).toMatchObject({ password: 'a-first-password-2027', must_change_password: true });
});
