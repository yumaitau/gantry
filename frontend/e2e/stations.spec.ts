import { test, expect } from '@playwright/test';
import type { Page } from '@playwright/test';
import { nameAsMalicious, otherDrive, putInDrives, writeToOther } from './twoDrives';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

async function signIn(page: Page) {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
}

/** Set up a station with a policy that holds what names a project. Returns its link. */
async function setUp(page: Page, name: string): Promise<string> {
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const policy = `visitors-${Date.now()}`;
  const saved = await page.request.put(`/api/v4/transfer/policy/${policy}`, {
    headers: { 'X-XSRF-TOKEN': token },
    data: {
      name: policy, source_domain: 'Visitors', target_domain: 'Site', allow_low_to_high: true, allow_lateral: true,
      max_target_classification: 'TLP:RED', dirty_words: ['falcon'], enforce_content_marking_match: false,
    },
  });
  expect(saved.ok(), await saved.text()).toBe(true);
  await page.goto('/drives');
  await page.getByRole('tab', { name: 'Stations' }).click();
  await page.getByRole('button', { name: 'Set up a station' }).click();
  const form = page.getByRole('dialog');
  await form.getByLabel('Name, which visitors see').fill(name);
  await form.getByLabel('Text on the first page').fill('Welcome to the pump station');
  await form.getByLabel('Where to get a clean drive').fill('Ask reception for one.');
  await form.getByLabel('Transfer policy').selectOption(policy);
  await expect(form.getByLabel('From', { exact: true })).toHaveValue('Visitors');
  await form.getByLabel('Highest marking that visitors may bring').selectOption('TLP:CLEAR');
  await form.getByLabel('Marking where the files go').selectOption('TLP:GREEN');
  await form.getByRole('button', { name: 'Set it up' }).click();
  return page.getByText(/\/station#[0-9a-f]{48}$/).innerText();
}

/** Say who it is, and start the check. */
async function comeWith(gate: Page, name: string, files: Record<string, string>) {
  await gate.getByRole('button', { name: 'Start' }).click();
  await gate.getByLabel('Your name').fill(name);
  await gate.getByLabel('Your organisation').fill('Pump Works');
  await gate.getByLabel('Who are you visiting?').fill('Bob Lee');
  await gate.getByLabel('What are the files for?').fill('Service report');
  await gate.getByRole('button', { name: 'Continue' }).click();
  await putInDrives(gate, files);
  await gate.getByRole('button', { name: 'Choose the drive' }).click();
  await gate.getByRole('button', { name: /^Check \d+ files?$/ }).click();
}

test('a visitor without an account checks a drive at a station', async ({ page, browser }) => {
  await signIn(page);
  const name = `Gate ${Date.now()}`;
  const link = await setUp(page, name);
  const station = page.getByRole('listitem').filter({ hasText: name });
  await expect(station).toContainText('Link not opened yet');

  const context = await browser.newContext();
  const gate = await context.newPage();
  await gate.goto(link);
  await gate.getByRole('button', { name: 'Open the station' }).click();
  await expect(gate.getByRole('heading', { name: 'Check your USB drive' })).toBeVisible();
  await expect(gate.getByText('Welcome to the pump station')).toBeVisible();
  await expect(gate.getByText('Ask reception for one.')).toBeVisible();
  await expect(gate.getByText('files marked TLP:CLEAR or lower')).toBeVisible();
  // Nothing else of the console is there, whatever the address.
  await gate.goto('/admin/users');
  await expect(gate.getByRole('heading', { name: 'Check your USB drive' })).toBeVisible();
  await expect(gate.getByRole('navigation')).toHaveCount(0);

  const visitor = `Jo ${Date.now()}`;
  await comeWith(gate, visitor, {
    'report.html': `<p>Report of ${visitor}</p><script>alert(1)</script>`,
    'plan.txt': `Project Falcon ${visitor}`,
  });
  await expect(gate.getByRole('heading', { name: '1 of 2 files can go in' })).toBeVisible({ timeout: 30_000 });
  await expect(gate.getByText('Your own drive cannot.')).toBeVisible();
  await expect(gate.getByRole('heading', { name: 'Held back: 1 file' })).toBeVisible();
  await expect(gate.getByText('Tell Bob Lee, and show your receipt.')).toBeVisible();
  await expect(gate.getByText('plan.txt')).toBeVisible();
  await gate.getByRole('button', { name: 'Continue' }).click();
  await expect(gate.getByRole('heading', { name: 'Now put in the clean drive' })).toBeVisible();
  await gate.getByRole('button', { name: 'Choose the clean drive' }).click();
  await expect(gate.getByRole('heading', { name: 'Done. Use only the clean drive' })).toBeVisible();
  const copied = await otherDrive(gate);
  expect(copied['report.html']).toContain(visitor);
  expect(copied['report.html']).not.toContain('alert');
  expect(copied['plan.txt']).toBeUndefined();

  const receipt = gate.getByRole('region', { name: 'Receipt' });
  await expect(receipt).toContainText(`${visitor}, Pump Works`);
  const number = (await receipt.getByText(/^di-[0-9a-f]{16}$/).innerText()).trim();
  await expect(receipt.getByRole('img', { name: `QR code of the number ${number}` })).toBeVisible();

  // The next visitor sees nothing of the last one.
  await gate.getByRole('button', { name: 'Finish and clear the screen' }).click();
  await gate.getByRole('button', { name: 'Start' }).click();
  await expect(gate.getByLabel('Your name')).toHaveValue('');

  // The people who look after it see who was there.
  await page.reload();
  await expect(station).toContainText('Connected');
  await page.goto('/drives');
  const find = page.getByRole('searchbox', { name: 'Find an import' });
  await find.fill(`${visitor} nowhere`);
  await expect(
    page.getByText(new RegExp(`No import matches "${visitor} nowhere" across \\d+ imports? you may see\\.`))
  ).toBeVisible();
  await find.fill(visitor);
  await expect(page.getByRole('button', { name: new RegExp(visitor) })).toHaveCount(1);
  // As a scanner types the code on the receipt.
  await find.fill(number);
  await find.press('Enter');
  await expect(page.getByRole('heading', { name: `Drive of ${visitor}, Pump Works` })).toBeVisible();
  await expect(page.getByText(`at ${name}`).first()).toBeVisible();
  await expect(page.getByText('Visits Bob Lee.')).toBeVisible();

  await page.goto('/drives?tab=stations');
  await station.getByRole('button', { name: 'Remove' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Remove' }).click();
  await expect(station).toHaveCount(0);
  await gate.goto('/');
  await expect(gate.getByRole('heading', { name: 'This station is closed' })).toBeVisible();
  await gate.getByRole('button', { name: 'Staff sign-in' }).click();
  await expect(gate.getByRole('button', { name: 'Sign in' })).toBeVisible();
  await gate.goto(link);
  await gate.getByRole('button', { name: 'Open the station' }).click();
  await expect(gate.getByRole('alert')).toContainText('used before');
  await context.close();
});

/** A computer with one port gives the clean drive the place that the visitor's drive had. */
test('the clean drive may be where the other one was, but not the other one', async ({ page, browser }) => {
  await signIn(page);
  const link = await setUp(page, `Gate ${Date.now()}`);
  const context = await browser.newContext();
  const gate = await context.newPage();
  await gate.goto(link);
  await gate.getByRole('button', { name: 'Open the station' }).click();
  await comeWith(gate, 'Kim', { 'a.txt': `First of ${Date.now()}`, 'b.txt': `Second of ${Date.now()}` });
  await expect(gate.getByRole('heading', { name: 'All 2 files can go in' })).toBeVisible({ timeout: 30_000 });
  await gate.getByRole('button', { name: 'Continue' }).click();

  // The same place for both from now on.
  await gate.evaluate(async () => {
    const root = await navigator.storage.getDirectory();
    const place = await root.getDirectoryHandle('CAMERA');
    Object.assign(window, { showDirectoryPicker: async () => place });
  });
  const choose = gate.getByRole('button', { name: 'Choose the clean drive' });
  await choose.click();
  await expect(gate.getByRole('alert')).toContainText('the drive that the files came from');

  const putIn = (names: string[]) =>
    gate.evaluate(async (wanted) => {
      const place = await (await navigator.storage.getDirectory()).getDirectoryHandle('CAMERA');
      const before = [];
      for await (const [name] of place as unknown as AsyncIterable<[string, FileSystemHandle]>) before.push(name);
      for (const name of before) await place.removeEntry(name, { recursive: true });
      for (const name of wanted) await place.getFileHandle(name, { create: true });
    }, names);
  await putIn(['somebody else.txt']);
  await choose.click();
  await expect(gate.getByRole('alert')).toContainText('This drive is not empty');
  await putIn([]);
  await choose.click();
  await expect(gate.getByRole('heading', { name: 'Done. Use only the clean drive' })).toBeVisible();
  await context.close();
});

test('a file that may not go in any more does not keep the others, and its drive goes to the staff', async ({
  page,
  browser,
}) => {
  await signIn(page);
  const link = await setUp(page, `Gate ${Date.now()}`);
  const context = await browser.newContext();
  const gate = await context.newPage();
  await gate.goto(link);
  await gate.getByRole('button', { name: 'Open the station' }).click();
  const stamp = Date.now();
  await comeWith(gate, 'Kim', { 'docs/good.txt': `Good ${stamp}`, 'docs/bad.txt': `Bad ${stamp}` });
  await expect(gate.getByRole('heading', { name: 'All 2 files can go in' })).toBeVisible({ timeout: 30_000 });
  await gate.getByRole('button', { name: 'Continue' }).click();
  let lists = 0;
  await gate.route('**/api/v4/drive/*/list', async (route) => {
    lists += 1;
    if (lists === 1) {
      await nameAsMalicious(page, `Bad ${stamp}`);
      // So it cannot be taken off again.
      await writeToOther(gate, { 'docs/bad.txt': 'edited' }, false);
    }
    await route.continue();
  });
  const choose = gate.getByRole('button', { name: 'Choose the clean drive' });
  await choose.click();
  await expect(gate.getByRole('heading', { name: 'Not all files were copied' })).toBeVisible();
  await expect(gate.getByRole('alert')).toContainText('Give that drive to a staff member, and do not use it.');
  await expect(gate.getByText('malicious')).toHaveCount(0);

  // The same drive again, with that file in a folder where another one is on the list.
  await choose.click();
  await expect(gate.getByText('This drive is not empty.')).toBeVisible();
  await writeToOther(gate, {}, true);
  await choose.click();
  await expect(gate.getByRole('heading', { name: 'Done. Use only the clean drive' })).toBeVisible();
  await expect(gate.getByRole('heading', { name: 'Not allowed in: 1 file' })).toBeVisible();
  await expect(gate.getByRole('region', { name: 'Receipt' })).toContainText('Can go in1 file');
  const found = await otherDrive(gate);
  expect(found['docs/good.txt']).toBe(`Good ${stamp}`);
  expect(found['docs/bad.txt']).toBeUndefined();
  await context.close();
});

test('an unfinished check can go on after a copy that failed', async ({ page, browser }) => {
  await signIn(page);
  const link = await setUp(page, `Gate ${Date.now()}`);
  const context = await browser.newContext();
  const gate = await context.newPage();
  await gate.goto(link);
  await gate.getByRole('button', { name: 'Open the station' }).click();
  let started = 0;
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  await gate.route('**/api/v4/transfer/submit', async (route) => {
    started++;
    await held;
    await route.continue();
  });
  const names = ['a', 'b', 'c', 'd', 'e'];
  try {
    await comeWith(gate, 'Kim', Object.fromEntries(names.map((name) => [`${name}.txt`, `${name} of ${Date.now()}`])));
    // Stop is visible while the station is still recording the drive, before any uploads start.
    await expect.poll(() => started).toBe(3);
    await gate.getByRole('button', { name: 'Stop' }).click();
  } finally {
    release();
  }
  await expect(gate.getByRole('heading', { name: 'The check is not finished' })).toBeVisible({ timeout: 30_000 });
  await gate.getByRole('button', { name: 'Copy 3 files that can go in' }).click();
  await gate.route('**/api/v4/transfer/quarantine/*/download', (route) => route.fulfill({ status: 500, body: '{}' }));
  await gate.getByRole('button', { name: 'Choose the clean drive' }).click();
  await expect(gate.getByRole('heading', { name: 'Not all files were copied' })).toBeVisible();
  await gate.getByRole('button', { name: 'Check the other 2 files' }).click();
  await expect(gate.getByRole('heading', { name: 'All 5 files can go in' })).toBeVisible({ timeout: 30_000 });
  await context.close();
});

test('a station clears itself when somebody walks away', async ({ page, browser }) => {
  await signIn(page);
  const link = await setUp(page, `Gate ${Date.now()}`);
  const context = await browser.newContext();
  const gate = await context.newPage();
  await gate.clock.install();
  await gate.goto(link);
  await gate.getByRole('button', { name: 'Open the station' }).click();
  await gate.getByRole('button', { name: 'Start' }).click();
  await gate.getByLabel('Your name').fill('Jo Citizen');
  await gate.clock.fastForward(160_000);
  await expect(gate.getByText(/This screen clears itself soon/)).toBeVisible();
  // A touch is enough to go on.
  await gate.getByLabel('Your organisation').click();
  await gate.clock.fastForward(2_000);
  await expect(gate.getByText(/clears itself/)).toHaveCount(0);
  await expect(gate.getByLabel('Your name')).toHaveValue('Jo Citizen');
  await gate.clock.fastForward(200_000);
  await expect(gate.getByRole('button', { name: 'Start' })).toBeVisible();
  await gate.getByRole('button', { name: 'Start' }).click();
  await expect(gate.getByLabel('Your name')).toHaveValue('');
  await context.close();
});
