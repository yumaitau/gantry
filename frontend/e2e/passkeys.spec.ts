import { test, expect } from '@playwright/test';
import type { Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
const PASSWORD = 'green pumps run quietly';

/** Passkeys work only for names, and not for IP addresses. */
function local(baseURL: string | undefined): string {
  const address = new URL(baseURL ?? '');
  address.hostname = 'localhost';
  return address.origin;
}

/** Plug a security key into the browser. */
async function plugIn(page: Page) {
  const device = await page.context().newCDPSession(page);
  await device.send('WebAuthn.enable');
  const { authenticatorId } = await device.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'usb',
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return {
    /** Whether its owner knows the PIN. */
    knowsPin: (isUserVerified: boolean) =>
      device.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified }),
  };
}

async function signIn(page: Page, user: string, password: string) {
  await page.locator('#login-username').fill(user);
  await page.locator('#login-password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

test('somebody adds a passkey, signs in with it, and removes it', async ({ page, baseURL }) => {
  const at = local(baseURL);
  const user = `kay-${Date.now()}`;
  await page.goto(`${at}/login`);
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const made = await page.request.post(`${at}/api/v4/user/${user}`, {
    headers: { 'X-XSRF-TOKEN': token },
    data: { name: 'Kay', password: PASSWORD, roles: ['user'], classification: 'TLP:CLEAR' },
  });
  expect(made.ok(), await made.text()).toBe(true);
  await page.context().clearCookies();

  const key = await plugIn(page);
  await page.goto(`${at}/login`);
  await signIn(page, user, PASSWORD);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto(`${at}/account`);
  await page.getByRole('region', { name: 'Passkeys and security keys' }).getByRole('button', { name: 'Add' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Name').fill('Blue key');
  await dialog.getByLabel('Your password').fill('wrong');
  await dialog.getByRole('button', { name: 'Continue' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('The password is wrong');
  await dialog.getByLabel('Your password').fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Continue' }).click();
  const mine = page.getByRole('region', { name: 'Passkeys and security keys' }).getByRole('listitem');
  await expect(mine).toContainText('Blue key');
  await expect(mine).toContainText('not used yet');
  await expect(page.getByText('You sign in with a passkey, so Gantry does not ask for these codes.')).toBeVisible();

  await page.context().clearCookies();
  await page.goto(`${at}/login`);
  await key.knowsPin(false);
  await signIn(page, user, PASSWORD);
  await expect(page.getByRole('alert')).toContainText('The passkey was not used.');
  await key.knowsPin(true);
  await page.getByRole('button', { name: 'Try the passkey again' }).click();
  await expect(page).not.toHaveURL(/\/login$/);

  await page.goto(`${at}/account`);
  await expect(mine).toContainText('last used');
  await mine.getByRole('button', { name: 'Remove Blue key' }).click();
  await dialog.getByLabel('Your password').fill(PASSWORD);
  await dialog.getByRole('button', { name: 'Remove' }).click();
  await expect(mine).toHaveCount(0);
  await page.context().clearCookies();
  await page.goto(`${at}/login`);
  await signIn(page, user, PASSWORD);
  await expect(page).not.toHaveURL(/\/login$/);
});

test('at another address, the page says where passkeys work', async ({ page, baseURL }) => {
  const other = new URL(baseURL ?? '');
  other.hostname = '127.0.0.1';
  await page.goto(`${other.origin}/login`);
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto(`${other.origin}/account`);
  const section = page.getByRole('region', { name: 'Passkeys and security keys' });
  await expect(section).toContainText(`Passkeys work only at ${local(baseURL)}.`);
  await expect(section.getByRole('button', { name: 'Add' })).toHaveCount(0);
});

test('where passkeys are a must, an administrator gives out codes for the first', async ({ page }) => {
  // The tests share a server that does not ask for passkeys, so this one plays the replies.
  await page.route('**/api/v4/user/whoami/', async (route) => {
    const reply = await route.fetch();
    const body = await reply.json();
    if (body.api_response) body.api_response.passkey_required = true;
    await route.fulfill({ response: reply, json: body });
  });
  await page.goto('/login');
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const user = `may-${Date.now()}`;
  const made = await page.request.post(`/api/v4/user/${user}`, {
    headers: { 'X-XSRF-TOKEN': token },
    data: { name: 'May', password: PASSWORD, roles: ['approver'], classification: 'TLP:CLEAR' },
  });
  expect(made.ok(), await made.text()).toBe(true);
  await page.goto('/admin/users');
  await page.getByRole('button', { name: `Edit ${user}` }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('button', { name: 'Make a code for a passkey' }).click();
  await expect(dialog.getByRole('status')).toContainText(/[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}/);
  await page.keyboard.press('Escape');
  await page.getByRole('button', { name: `Edit ${ADMIN_USER}`, exact: true }).click();
  await expect(dialog).toContainText('Change your password on the Account page.');
  await expect(dialog.getByRole('button', { name: 'Make a code for a passkey' })).toHaveCount(0);
});

test('after the address changed, the sign-in page offers a recovery code', async ({ page }) => {
  const sent: Array<Record<string, unknown>> = [];
  const why = 'The passkey of this account works only at old.example.gov.au. An administrator can reset it';
  await page.route('**/api/v4/auth/login/', async (route) => {
    sent.push(route.request().postDataJSON());
    const asked = { passkey_required: null, has_recovery_codes: true };
    await route.fulfill({
      status: 401,
      json: { api_response: asked, api_error_message: why, api_server_version: '0.1.0', api_status_code: 401 },
    });
  });
  await page.goto('/login');
  await signIn(page, 'kay', PASSWORD);
  await expect(page.getByRole('alert')).toContainText('works only at old.example.gov.au');
  await page.getByRole('button', { name: 'Use recovery code' }).click();
  await page.locator('#login-mfa-code').fill('AAAA-BBBB-CCCC');
  await page.getByRole('button', { name: 'Verify and sign in' }).click();
  await expect.poll(() => sent.length).toBe(2);
  expect(sent[1].recovery_code).toBe('AAAA-BBBB-CCCC');
});
