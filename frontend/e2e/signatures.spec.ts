import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test, expect } from '@playwright/test';
import type { Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
const FILES = new URL('../../crates/gantry-services/tests/fixtures/signatures/', import.meta.url);
const signed = readFileSync(new URL('signed.pdf', FILES));

async function send(page: Page, policy: string, filename: string, file: Buffer) {
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const sent = await page.request.post('/api/v4/transfer/submit', {
    headers: { 'X-XSRF-TOKEN': token },
    data: { policy, filename, content_base64: file.toString('base64') },
  });
  expect(sent.ok(), await sent.text()).toBe(true);
  return (await sent.json()).api_response.transfer.id as string;
}

test('a policy trusts signers, and a transfer says who signed the file', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers?tab=policies');
  await page.getByRole('button', { name: 'New policy' }).click();
  const dialog = page.getByRole('dialog');
  const name = `signed-${Date.now()}`;
  await dialog.getByLabel('Name', { exact: true }).fill(name);
  await dialog.getByLabel('Start with the settings of').selectOption('external-exchange');
  await dialog.getByLabel('Only files with a trusted signature may go through').check();
  await dialog.getByRole('button', { name: 'Create policy' }).click();
  await expect(dialog.getByRole('alert')).toHaveText('Add a certificate that says whose signatures count.');

  const certificates = dialog.getByLabel('Certificate files');
  await certificates.setInputFiles({ name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('Hello') });
  await expect(dialog.getByText('notes.txt: There is no certificate in it.')).toBeVisible();
  // Windows saves them in binary.
  const pem = readFileSync(new URL('ca.pem', FILES), 'utf8');
  const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
  await certificates.setInputFiles({ name: 'root.cer', mimeType: 'application/x-x509-ca-cert', buffer: der });
  const root = dialog.getByRole('listitem').filter({ hasText: 'Example Department Root' });
  await expect(root).toContainText('Trusts everybody whose certificate it made.');
  await dialog.getByRole('button', { name: 'Create policy' }).click();
  await expect(dialog).toHaveCount(0);

  const good = await send(page, name, 'plan.pdf', signed);
  await page.goto(`/transfers?id=${good}`);
  const details = page.getByRole('complementary').filter({ hasText: 'Transfer ID' });
  await expect(details.getByRole('heading', { name: 'Signatures on the file as it came' })).toBeVisible();
  await expect(details).toContainText('Signed by Jane Citizen (Example Department)');
  await expect(details).toContainText('The file was not changed after it was signed.');

  const changed = Buffer.from(signed);
  changed[signed.indexOf('12,000')] = '9'.charCodeAt(0);
  const bad = await send(page, name, 'plan.pdf', changed);
  await page.goto(`/transfers?id=${bad}`);
  await expect(details).toContainText('Do not rely on the name in it: Jane Citizen');
  await expect(details).toContainText('The signature does not match the file');
});

test('a file that does not match the checksum of its sender is refused', async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/transfers?tab=send');
  await page.getByRole('button', { name: 'Paste text' }).click();
  await page.getByLabel('Filename').fill('minutes.txt');
  await page.getByLabel('Text to transfer').fill('Minutes');
  await page.getByLabel('Transfer policy').selectOption('external-exchange');
  await page.getByLabel('Why the file is needed').fill('Test');
  await page.getByLabel('Marking of the file').selectOption('TLP:CLEAR');
  await page.getByLabel('To', { exact: true }).fill('Harbour Supplies');
  await page.getByText('More options').click();
  const checksum = page.getByLabel('SHA-256 checksum from the sender');
  await checksum.fill('ab'.repeat(32));
  await page.getByRole('button', { name: 'Send file' }).click();
  await expect(page.getByText('This is not the file that the checksum is for.').first()).toBeVisible();
  await checksum.fill(createHash('sha256').update('Minutes').digest('hex'));
  await page.getByRole('button', { name: 'Send file' }).click();
  await expect(page.getByText('minutes.txt is released')).toBeVisible();
  await expect(checksum).toHaveValue('');
});
