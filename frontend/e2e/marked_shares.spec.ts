import { readFileSync } from 'node:fs';
import { test, expect, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

test('a marked file goes to a partner after somebody else released it', async ({ page, browser }) => {
  const signIn = async (p: Page, user: string, password: string) => {
    await p.goto('/login');
    await p.locator('#login-username').fill(user);
    await p.locator('#login-password').fill(password);
    await p.getByRole('button', { name: 'Sign in' }).click();
    await expect(p).not.toHaveURL(/\/login$/);
    const token = (await p.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
    return { 'X-XSRF-TOKEN': token };
  };
  const headers = await signIn(page, ADMIN_USER, ADMIN_PASS);
  const stamp = Date.now();
  const [reviewer, password, name] = [`rae${stamp}`, 'share-with-care-1', `harbour-plan-${stamp}.txt`];
  const made = await page.request.post(`/api/v4/user/${reviewer}`, {
    headers,
    data: { name: 'Rae', password, roles: ['user', 'approver'], classification: 'TLP:RED', must_change_password: false },
  });
  expect(made.ok(), await made.text()).toBe(true);
  const query = new URLSearchParams({
    filename: name,
    policy: 'external-exchange',
    classification: 'TLP:AMBER',
    target_classification: 'TLP:CLEAR',
  });
  const sent = await page.request.post(`/api/v4/transfer/submit?${query}`, {
    headers: { ...headers, 'Content-Type': 'application/octet-stream' },
    data: Buffer.from(`Plan of the harbour ${stamp}\n`),
  });
  const { transfer } = (await sent.json()).api_response;
  expect(transfer.status).toBe('pending_review');

  const theirs = await browser.newPage();
  await signIn(theirs, reviewer, password);
  await theirs.goto(`/transfers?id=${transfer.id}`);
  await expect(theirs.getByRole('heading', { name })).toBeVisible();
  await expect(theirs.getByRole('button', { name: 'Share with a partner' })).toHaveCount(0);
  await theirs.getByLabel('Reason for your decision').fill('Agreed with the harbour master');
  await theirs.getByRole('button', { name: 'Approve and release' }).click();
  await theirs.getByRole('dialog').getByRole('button', { name: /release/i }).click();
  await theirs.getByRole('button', { name: 'Share with a partner' }).click();

  // The form knows the file, and what it is marked.
  await expect(theirs.getByLabel('They can')).toHaveValue('read_only');
  await expect(theirs.getByLabel('SHA-256 of the file')).toHaveValue(transfer.sha256);
  await expect(theirs.getByLabel('Marking of the file')).toHaveValue('TLP:AMBER');
  await theirs.getByLabel('Who it is for').fill('Harbour Supplies');
  await theirs.getByLabel('Marking of the file').selectOption('TLP:GREEN');
  await theirs.getByRole('button', { name: 'Create share' }).click();
  await expect(theirs.getByText("The file is marked 'TLP:AMBER', and the share only 'TLP:GREEN'.")).toBeVisible();
  await theirs.getByLabel('Marking of the file').selectOption('TLP:AMBER');
  await theirs.getByRole('button', { name: 'Create share' }).click();
  const link = await theirs.getByText(/^http.*\/share\//).innerText();

  const partner = await (await browser.newContext()).newPage();
  await partner.goto(link);
  // It was released as TLP:CLEAR. What it was before is not their business.
  await expect(partner.getByText('Marking: TLP:CLEAR')).toBeVisible();
  await expect(partner.getByText('TLP:AMBER')).toHaveCount(0);
  const [file] = await Promise.all([partner.waitForEvent('download'), partner.getByRole('button', { name: /Download/ }).click()]);
  expect(file.suggestedFilename()).toBe(name);
  expect(readFileSync(await file.path(), 'utf8')).toBe(`Plan of the harbour ${stamp}\n`);

  // It was the wrong plan after all. The page says who has it.
  await theirs.goto(`/transfers?id=${transfer.id}`);
  await theirs.getByRole('button', { name: 'Take back the release' }).click();
  await expect(theirs.getByRole('button', { name: 'Take back', exact: true })).toBeDisabled();
  await theirs.getByLabel('Why the release is taken back').fill('An old version of the plan');
  await theirs.getByRole('button', { name: 'Take back', exact: true }).click();
  await expect(theirs.getByText('The release is taken back. One link has ended. It had gone to these before.')).toBeVisible();
  await expect(theirs.getByRole('listitem').filter({ hasText: /^Harbour Supplies, / })).toBeVisible();
  await expect(theirs.getByRole('listitem').filter({ hasText: /took it back, .*An old version of the plan/ })).toBeVisible();
  await expect(theirs.getByRole('button', { name: 'Share with a partner' })).toHaveCount(0);
  await partner.goto(link);
  await expect(partner.getByText('Share link unavailable')).toBeVisible();

  await page.goto(`/transfers?id=${transfer.id}`);
  // Also for whoever opens it later.
  await expect(page.getByText('The release is taken back. It had gone to these before.')).toBeVisible();
  await expect(page.getByRole('listitem').filter({ hasText: /^Harbour Supplies, / })).toBeVisible();
  // The approval stays on record next to its end.
  await expect(page.getByText('Agreed with the harbour master')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Take back the release' })).toHaveCount(0);
});

test('a partner sees what a file is after the passphrase, and before they take it', async ({ page, browser }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const headers = { 'X-XSRF-TOKEN': token };
  const share = { entity_name: 'Harbour Supplies', mode: 'write_only', folder_label: 'Drawings', max_uses: 3 };
  const curly = await page.request.post('/api/v4/shares', { headers, data: { ...share, passphrase: 'the harbour’s light' } });
  expect(curly.status()).toBe(400);
  expect((await curly.json()).api_error_message).toContain('without curly quotes');
  const made = await page.request.post('/api/v4/shares', { headers, data: { ...share, passphrase: "the harbour's light" } });
  const { public_url: link } = (await made.json()).api_response;

  const partner = await (await browser.newContext()).newPage();
  await partner.goto(link);
  await expect(partner.getByRole('heading', { name: 'Passphrase needed' })).toBeVisible();
  await expect(partner.getByLabel('Choose files')).toHaveCount(0);
  await partner.getByLabel('Passphrase', { exact: true }).fill('wrong');
  await partner.getByRole('button', { name: 'Continue' }).click();
  await expect(partner.getByRole('alert')).toHaveText('The passphrase is wrong. After 10 wrong ones in all, the link ends');
  await partner.getByLabel('Passphrase', { exact: true }).press('Enter');
  await expect(partner.getByLabel('Passphrase', { exact: true })).toBeFocused();
  await partner.getByLabel('Passphrase', { exact: true }).fill("the harbour's light");
  await partner.getByRole('button', { name: 'Continue' }).click();
  await expect(partner.getByRole('heading', { name: 'Harbour Supplies' })).toBeVisible();
  await expect(partner.getByText('Drawings')).toBeVisible();
  await expect(partner.getByText(/For files up to/)).toBeVisible();
  await expect(partner.getByLabel('Passphrase', { exact: true })).toHaveCount(0);
  await partner.getByLabel('Choose files').setInputFiles({ name: 'a.txt', mimeType: 'text/plain', buffer: Buffer.from('Depth 4 m\n') });
  await partner.getByRole('button', { name: 'Upload file' }).click();
  await expect(partner.getByText(/^Received/)).toBeVisible();
});

test('Status says when a certificate and the malware definitions need somebody', async ({ page }) => {
  await page.route(/\/api\/v4\/system\/status\/?$/, async (route) => {
    const answer = await route.fetch();
    const body = await answer.json();
    body.api_response.certificates = [
      { used_for: 'web', not_after: '2027-06-01T00:00:00Z', days_left: 150, is_ending: false },
      { used_for: 'mail', not_after: '2027-01-08T00:00:00Z', days_left: 9, is_ending: true },
    ];
    body.api_response.definitions = { made_at: '2026-11-16T08:00:00Z', is_old: true };
    await route.fulfill({ json: body });
  });
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/status');
  await expect(page.getByText('The TLS certificate for the mail gateway runs out on')).toBeVisible();
  await expect(page.getByText('The malware definitions of ClamAV are from')).toBeVisible();
  await expect(page.getByText('The TLS certificate for the web page')).toHaveCount(0);
});
