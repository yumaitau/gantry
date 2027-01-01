import { readFileSync } from 'node:fs';
import { test, expect, type Browser, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
const PASSWORD = 'a-day-at-the-harbour-7';

/** Signs somebody in, in a browser of their own. */
async function as(browser: Browser, user: string, password = PASSWORD): Promise<Page> {
  const page = await (await browser.newContext()).newPage();
  await page.goto('/login');
  await page.locator('#login-username').fill(user);
  await page.locator('#login-password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  return page;
}

/** A sender, a reviewer, and an auditor, whom nobody else uses. */
async function people(browser: Browser, stamp: number): Promise<{ nina: Page; tom: Page; olivia: Page }> {
  const admin = await as(browser, ADMIN_USER, ADMIN_PASS);
  for (const [name, roles] of [
    [`nina${stamp}`, ['user']],
    [`tom${stamp}`, ['user', 'approver']],
    [`olivia${stamp}`, ['user', 'auditor']],
  ] as const) {
    const made = await admin.request.post(`/api/v4/user/${name}`, {
      data: { name, password: PASSWORD, roles, classification: 'TLP:RED', must_change_password: false },
    });
    expect(made.ok(), await made.text()).toBe(true);
  }
  return {
    nina: await as(browser, `nina${stamp}`),
    tom: await as(browser, `tom${stamp}`),
    olivia: await as(browser, `olivia${stamp}`),
  };
}

async function send(page: Page, name: string, content: string, marking: string) {
  await page.goto('/transfers?tab=send');
  await page.locator('input[type="file"]').setInputFiles({ name, mimeType: 'text/plain', buffer: Buffer.from(content) });
  await page.getByLabel('To', { exact: true }).fill('Harbour Supplies');
  await page.getByLabel('Why the file is needed').fill('They plan with it');
  if (marking) await page.getByLabel('Marking of the file').selectOption(marking);
  await page.getByRole('button', { name: 'Send file' }).click();
}

test('somebody who is not technical gets a file to a partner, and sees that it arrived', async ({ browser }) => {
  const stamp = Date.now();
  const { nina, tom, olivia } = await people(browser, stamp);
  const name = `tides-${stamp}.txt`;
  // Nobody else knows the marking, so nothing goes before somebody chose one.
  await send(nina, name, `High tide 06:12, ${stamp}`, '');
  await expect(nina.getByRole('region', { name: 'Outcome' })).toHaveCount(0);
  await nina.getByLabel('Marking of the file').selectOption('TLP:CLEAR');
  await nina.getByRole('button', { name: 'Send file' }).click();
  const outcome = nina.getByRole('region', { name: 'Outcome' });
  await expect(outcome.getByText('The policy allowed this file. Nobody has received it yet.')).toBeVisible();
  await expect(outcome.getByText('Share with a partner')).toBeVisible();
  await outcome.getByRole('button', { name: 'Open transfer' }).click();
  await expect(nina.getByText('The policy lets such files go. No person decided about it.')).toBeVisible();
  await expect(nina.getByText('Ask one to open this transfer')).toBeVisible();

  await tom.goto('/transfers');
  await tom.getByRole('button', { name, exact: true }).click();
  await tom.getByRole('button', { name: 'Share with a partner' }).click();
  await tom.getByLabel('Who it is for').fill('Harbour Supplies');
  await tom.getByRole('button', { name: 'Create share' }).click();
  const link = await tom.getByText(/^http.*\/share\//).innerText();

  const partner = await (await browser.newContext()).newPage();
  await partner.goto(link);
  const [file] = await Promise.all([
    partner.waitForEvent('download'),
    partner.getByRole('button', { name: 'Download' }).click(),
  ]);
  expect(readFileSync(await file.path(), 'utf8')).toBe(`High tide 06:12, ${stamp}`);
  // The link is used up, and that is no error.
  await expect(partner.getByText(`${name} has arrived. Look in your downloads. The link is used up now.`)).toBeVisible();
  await expect(partner.getByText('Share link unavailable')).toHaveCount(0);

  await nina.goto('/transfers');
  await nina.getByRole('button', { name, exact: true }).click();
  await expect(nina.getByText('Harbour Supplies has downloaded it')).toBeVisible();

  // An auditor shows it to an inspector.
  await olivia.goto('/transfers?tab=report');
  await olivia.getByLabel('Partner').fill('harbour');
  await olivia.getByRole('button', { name: 'Show' }).click();
  const row = olivia.getByRole('row').filter({ hasText: name });
  await expect(row.getByText('The policy let it go. No person decided.')).toBeVisible();
  await expect(row.getByText(/Harbour Supplies, made by tom.*: downloaded/)).toBeVisible();
  const [sheet] = await Promise.all([
    olivia.waitForEvent('download'),
    olivia.getByRole('button', { name: 'Spreadsheet (CSV)' }).click(),
  ]);
  expect(readFileSync(await sheet.path(), 'utf8')).toContain(`${name},`);
});

test('a rejection by mistake is put back, and a file that waits is called off', async ({ browser }) => {
  const stamp = Date.now();
  const { nina, tom } = await people(browser, stamp);
  const name = `plan-${stamp}.txt`;
  await send(nina, name, `Crane 2 is out of service, ${stamp}`, 'TLP:AMBER');
  await expect(nina.getByText('Somebody else has to decide whether it goes.')).toBeVisible();

  await tom.goto('/transfers');
  await tom.getByRole('button', { name, exact: true }).click();
  await tom.getByLabel('Reason for your decision').fill('Friday evening');
  await tom.getByRole('button', { name: 'Reject', exact: true }).click();
  await expect(tom.getByRole('dialog').getByText('For 7 days, a reviewer can put it back for review.')).toBeVisible();
  await tom.getByRole('dialog').getByRole('button', { name: 'Reject transfer' }).click();
  await tom.getByRole('button', { name: 'Put back for review' }).click();
  await tom.getByLabel('Why it is put back').fill('I meant another one');
  await tom.getByRole('button', { name: 'Put back', exact: true }).click();
  await expect(tom.getByRole('heading', { name: 'Decided before' })).toBeVisible();
  await expect(tom.getByRole('button', { name: 'Approve and release' })).toBeVisible();
  await expect(tom.getByText('I meant another one')).toBeVisible();

  await nina.goto('/transfers');
  await nina.getByRole('button', { name, exact: true }).click();
  await nina.getByRole('button', { name: 'Call it off' }).click();
  await nina.getByLabel('Why it is called off').fill('The wrong version');
  await nina.getByRole('button', { name: 'Call off', exact: true }).click();
  await expect(nina.getByText('Called off').first()).toBeVisible();
  // The page of the reviewer hears of it by itself.
  await expect(tom.getByRole('button', { name: 'Approve and release' })).toHaveCount(0, { timeout: 30_000 });
});
