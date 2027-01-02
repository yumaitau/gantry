import { test, expect } from '@playwright/test';
import type { Page } from '@playwright/test';
import { answerDialogs, nameAsMalicious, otherDrive, putInDrives, writeToOther } from './twoDrives';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

/** Sign in, and make a policy that holds what names a project. Returns its name. */
async function ready(page: Page): Promise<string> {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  const token = (await page.context().cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
  const policy = `drives-${Date.now()}`;
  const saved = await page.request.put(`/api/v4/transfer/policy/${policy}`, {
    headers: { 'X-XSRF-TOKEN': token },
    data: {
      name: policy, source_domain: 'Camera', target_domain: 'Office', allow_low_to_high: true, allow_lateral: true,
      max_target_classification: 'TLP:RED', dirty_words: ['falcon'], enforce_content_marking_match: false,
    },
  });
  expect(saved.ok(), await saved.text()).toBe(true);
  return policy;
}

/** Choose the drive, and start checking it. */
async function begin(page: Page, policy: string, label: string, files: number) {
  await page.getByLabel('What is written on it, or where it is from').fill(label);
  await page.getByLabel('Why the files are needed').fill('Notes for the report');
  await page.getByLabel('Transfer policy').selectOption(policy);
  await expect(page.getByLabel('From', { exact: true })).toHaveValue('Camera');
  await page.getByLabel('Marking of the files').selectOption('TLP:CLEAR');
  await page.getByLabel('Marking where they go').selectOption('TLP:GREEN');
  await page.getByRole('button', { name: 'Choose the drive' }).click();
  await expect(page.getByText(`CAMERA: ${files} files`)).toBeVisible();
  await page.getByRole('button', { name: `Check ${files} files` }).click();
}

test('files from a drive are checked, and only released ones go to the other', async ({ page }) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  await putInDrives(page, {
    'notes/monday.html': `<p>Monday ${stamp}</p><script>alert(1)</script>`,
    'notes/tuesday.txt': `Tuesday ${stamp}`,
    'plan.txt': `Project Falcon ${stamp}`,
    'empty.txt': '',
    'System Volume Information/WPSettings.dat': 'x',
  });
  await begin(page, policy, `Camera ${stamp}`, 3);

  await expect(page.getByRole('button', { name: 'Copy 2 files to another drive' })).toBeVisible({ timeout: 30_000 });
  const row = (name: string) => page.getByRole('listitem').filter({ hasText: name });
  await expect(row('plan.txt')).toContainText('Waits for a reviewer');
  await expect(row('empty.txt')).toContainText('It is empty');

  await page.getByRole('button', { name: 'Copy 2 files to another drive' }).click();
  await expect(page.getByRole('alert')).toContainText('2 files copied to CLEAN and compared');
  const found = await otherDrive(page);
  const list = Object.keys(found).find((path) => path.endsWith('/SHA256SUMS')) ?? '';
  const id = new URL(page.url()).searchParams.get('id') ?? '';
  expect(list).toContain(`_gantry/${id} `);
  expect(Object.keys(found).sort()).toEqual(
    [list, `${list}.sig`, list.replace('SHA256SUMS', 'import.json'), 'notes/monday.html', 'notes/tuesday.txt'].sort()
  );
  expect(found['notes/monday.html']).toContain(`Monday ${stamp}`);
  expect(found['notes/monday.html']).not.toContain('alert');
  expect(found[list]).toMatch(/^[0-9a-f]{64} {2}notes\/monday\.html$/m);

  // The record is still there later, and says what became of each file.
  await page.reload();
  await expect(page.getByRole('heading', { name: `Camera ${stamp}` })).toBeVisible();
  await expect(row('notes/monday.html')).toContainText('Released, copied');
});

test('a copy that turns out to be malicious comes off the drive, and the others get their list', async ({ page }) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  await putInDrives(page, { 'good.txt': `Good ${stamp}`, 'bad.txt': `Bad ${stamp}` });
  await begin(page, policy, `Late ${stamp}`, 2);
  // Both are on the drive already when a feed names one of them.
  await page.route('**/api/v4/drive/*/list', async (route) => {
    await nameAsMalicious(page, `Bad ${stamp}`);
    await route.continue();
  });
  await page.getByRole('button', { name: 'Copy 2 files to another drive' }).click({ timeout: 30_000 });
  const outcome = page.getByRole('alert');
  await expect(outcome).toContainText('1 of 2 files copied to CLEAN');
  await expect(outcome).toContainText(/bad\.txt: .*malicious.* It was taken off the drive again\./);
  const found = await otherDrive(page);
  expect(found['good.txt']).toBe(`Good ${stamp}`);
  expect(found['bad.txt']).toBeUndefined();
  const list = Object.keys(found).find((path) => path.endsWith('/SHA256SUMS')) ?? '';
  expect(found[list]).toMatch(/^[0-9a-f]{64} {2}good\.txt$/m);
  expect(found[list]).not.toContain('bad.txt');
});

test('nothing is deleted on a drive that was put in while the list was made', async ({ page }) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  await putInDrives(page, { 'good.txt': `Good ${stamp}`, 'bad.txt': `Bad ${stamp}` });
  await begin(page, policy, `Swapped ${stamp}`, 2);
  // It has the same file, which somebody brought.
  const own = { 'bad.txt': `Bad ${stamp}`, 'own.txt': 'mine' };
  await page.route('**/api/v4/drive/*/list', async (route) => {
    await nameAsMalicious(page, `Bad ${stamp}`);
    await writeToOther(page, own, true);
    await route.continue();
  });
  await page.getByRole('button', { name: 'Copy 2 files to another drive' }).click({ timeout: 30_000 });
  const outcome = page.getByRole('alert');
  await expect(outcome).toContainText(/bad\.txt: .*malicious.* It is still on the drive that you took out\./);
  await expect(outcome).toContainText('The signed list: The drive that the files were copied to is not there any more.');
  await expect(outcome).toContainText('Without a signed list, nobody can check the file on this drive.');
  expect(await otherDrive(page)).toEqual(own);
});

test('a refused copy that somebody changed on the drive is left there', async ({ page }) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  await putInDrives(page, { 'good.txt': `Good ${stamp}`, 'bad.txt': `Bad ${stamp}` });
  await begin(page, policy, `Changed ${stamp}`, 2);
  await page.route('**/api/v4/drive/*/list', async (route) => {
    await nameAsMalicious(page, `Bad ${stamp}`);
    await writeToOther(page, { 'bad.txt': 'edited' }, false);
    await route.continue();
  });
  await page.getByRole('button', { name: 'Copy 2 files to another drive' }).click({ timeout: 30_000 });
  await expect(page.getByRole('alert')).toContainText('Something changed it on the drive, so it was left there.');
  const found = await otherDrive(page);
  expect(found['bad.txt']).toBe('edited');
  // The good one has its list, and the mark says that the drive is not fit for use.
  const marks = (all: Record<string, string>) => Object.keys(all).filter((path) => / copying /.test(path));
  expect(Object.keys(found).filter((path) => path.startsWith('_gantry/'))).toHaveLength(4);
  expect(marks(found)).toHaveLength(1);

  // Now it is refused before it is copied, and what is on the drive is named all the same.
  await page.getByRole('button', { name: 'Copy all 2 files to a new drive' }).click();
  const question = page.getByRole('dialog', { name: 'This drive is not empty' });
  await question.getByRole('button', { name: 'Copy to it anyway' }).click();
  await expect(page.getByRole('alert')).toContainText(/bad\.txt: .*malicious.* A file with its name is on the drive\./);
  const later = await otherDrive(page);
  expect(later['bad.txt']).toBe('edited');
  expect(marks(later)).toHaveLength(1);
});

test('files are not noted as copied if the other drive is taken out', async ({ page }) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  await putInDrives(page, { 'a.txt': `a ${stamp}`, 'b.txt': `b ${stamp}` });
  await begin(page, policy, `Out ${stamp}`, 2);
  const copy = page.getByRole('button', { name: 'Copy 2 files to another drive' });
  await expect(copy).toBeVisible({ timeout: 30_000 });
  let lists = 0;
  let downloads = 0;
  await page.route('**/api/v4/drive/*/list', async (route) => {
    lists += 1;
    await route.continue();
  });
  await page.route('**/api/v4/transfer/quarantine/*/download', async (route) => {
    downloads += 1;
    if (downloads === 2) {
      // The other one is on the drive when it goes.
      const texts = async () => Object.values(await otherDrive(page));
      await expect.poll(async () => (await texts()).some((text) => /^[ab] \d+$/.test(text))).toBe(true);
      await writeToOther(page, {}, true);
    }
    await route.continue();
  });
  await copy.click();
  await expect(page.getByRole('alert')).toContainText('is not there any more. Copy them again.');
  expect(lists).toBe(0);
  expect(await otherDrive(page)).toEqual({});
  await copy.click();
  // Not `1 of 2 files`, as it said before.
  await expect(page.getByRole('alert')).toContainText(/^2 files copied to CLEAN and compared/);
  expect(lists).toBe(1);
});

test('a drive that is taken out can be put back in, and checked to the end', async ({ page }) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  const names = Array.from({ length: 12 }, (_, n) => `note ${String(n).padStart(2, '0')}.txt`);
  const files = Object.fromEntries(names.map((name) => [name, `${name} of ${stamp}`]));
  await putInDrives(page, files);
  // After some files, the drive is gone.
  await page.evaluate(() => {
    const read = FileSystemFileHandle.prototype.getFile;
    const list = FileSystemDirectoryHandle.prototype[Symbol.asyncIterator as never] as () => AsyncIterable<unknown>;
    const state = { reads: 0, isOut: false };
    Object.assign(window, { drive: state });
    const gone = () => {
      throw new DOMException('A requested file or directory could not be found', 'NotFoundError');
    };
    FileSystemFileHandle.prototype.getFile = function getFile(this: FileSystemFileHandle) {
      // The first round is for the sizes.
      if (/^note/.test(this.name) && (state.reads += 1) > 17) state.isOut = true;
      return state.isOut && /^note/.test(this.name) ? gone() : read.call(this);
    };
    Object.defineProperty(FileSystemDirectoryHandle.prototype, Symbol.asyncIterator, {
      value(this: FileSystemDirectoryHandle) {
        return state.isOut && this.name === 'CAMERA' ? gone() : list.call(this);
      },
    });
  });
  await begin(page, policy, `Notes ${stamp}`, 12);
  await expect(page.getByRole('alert')).toContainText('Put it back in, and go on with it', { timeout: 30_000 });
  await expect(page.getByText(/^\d files? w(as|ere) not checked\.$/)).toBeVisible();

  await page.evaluate(() => {
    const { drive } = window as unknown as { drive: { reads: number; isOut: boolean } };
    Object.assign(drive, { reads: -1000, isOut: false });
  });
  await page.getByRole('button', { name: 'Go on with this drive' }).click();
  await expect(page.getByRole('button', { name: 'Copy 12 files to another drive' })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText('not checked', { exact: false })).toHaveCount(0);
});

test('nobody copies to a drive with unchecked files by accident, and work goes on behind other pages', async ({
  page,
}) => {
  const policy = await ready(page);
  const stamp = Date.now();
  await page.goto('/drives');
  await putInDrives(page, { 'a.txt': `a ${stamp}`, 'b.txt': `b ${stamp}` });
  await page.evaluate(async () => {
    const other = await (await navigator.storage.getDirectory()).getDirectoryHandle('CLEAN');
    const stream = await (await other.getFileHandle('b.txt', { create: true })).createWritable();
    await stream.write('something else');
    await stream.close();
  });
  // Slow enough to look at another page.
  let isHeld = true;
  await page.route('**/api/v4/transfer/submit', async (route) => {
    while (isHeld) await new Promise((resolve) => setTimeout(resolve, 100));
    await route.continue();
  });
  await begin(page, policy, `Two ${stamp}`, 2);
  await page.getByRole('link', { name: 'Hunt' }).click();
  const line = page.getByRole('link', { name: `Checking Two ${stamp}: 0 of 2 files` });
  await expect(line).toBeVisible();
  isHeld = false;
  await expect(line).toBeHidden({ timeout: 30_000 });
  await page.getByRole('link', { name: 'Drives' }).click();
  await page.getByRole('button', { name: new RegExp(`Two ${stamp}`) }).click();

  const copy = page.getByRole('button', { name: 'Copy 2 files to another drive' });
  await copy.click();
  const question = page.getByRole('dialog', { name: 'This drive is not empty' });
  await question.getByRole('button', { name: 'Cancel' }).click();
  expect(Object.keys(await otherDrive(page))).toEqual(['b.txt']);
  await copy.click();
  await question.getByRole('button', { name: 'Copy to it anyway' }).click();
  await expect(page.getByRole('alert')).toContainText('1 of 2 files copied to CLEAN');
  await expect(page.getByRole('alert')).toContainText('b.txt: Another file with this name is on the drive already');
  expect((await otherDrive(page))['b.txt']).toBe('something else');
});

test('older imports beyond 200 are searched on the server with paging, totals, errors, and stale-request protection', async ({
  page,
}) => {
  const allImports = Array.from({ length: 250 }, (_, n) => ({
    id: `di-${n.toString(16).padStart(16, '0')}`,
    label: n === 249 ? 'Older Archive Receipt 249' : n === 248 ? 'Fast Match 248' : n === 247 ? 'Slow Match 247' : `Daily Drive ${n}`,
    reason: 'Field records',
    username: ADMIN_USER,
    policy_name: 'external-exchange',
    profile_name: 'default',
    source_domain: 'Camera',
    target_domain: 'Office',
    classification: 'TLP:CLEAR',
    target_classification: 'TLP:CLEAR',
    started_at: new Date(Date.UTC(2026, 0, 1) - n * 60_000).toISOString(),
    copied_at: null,
    counts: { files: 2, released: 2, held: 0, rejected: 0, left_out: 0, not_checked: 0, gone: 0, copied: 2 },
  }));

  let releaseSlow!: () => void;
  const slowGate = new Promise<void>((resolve) => {
    releaseSlow = resolve;
  });
  let slowStarted = false;

  await page.route('**/api/v4/drive?*', async (route) => {
    const query = new URL(route.request().url()).searchParams;
    const q = (query.get('q') ?? '').trim().toLowerCase();
    const limit = Number(query.get('limit') ?? 50);
    const offset = Number(query.get('offset') ?? 0);

    if (q === 'broken') {
      await route.fulfill({
        status: 500,
        json: { api_status_code: 500, api_error_message: 'Database read failed' },
      });
      return;
    }
    if (q === 'slow') {
      slowStarted = true;
      await slowGate;
    }

    const words = q.split(/\s+/).filter(Boolean);
    const matched = allImports.filter((imp) => {
      const hay = [imp.id, imp.label, imp.reason, imp.username].join(' ').toLowerCase();
      return words.every((w) => hay.includes(w));
    });
    const items = matched.slice(offset, offset + limit);
    await route.fulfill({
      json: {
        api_status_code: 200,
        api_response: {
          items,
          total: matched.length,
          searched: allImports.length,
          offset,
          limit,
          has_more: offset + items.length < matched.length,
        },
      },
    });
  });

  await page.route('**/api/v4/drive/di-000000000000003c', async (route) => {
    await route.fulfill({
      json: {
        api_status_code: 200,
        api_response: { ...allImports[60], files: [] },
      },
    });
  });

  await page.route('**/api/v4/drive/di-00000000000000f9', async (route) => {
    await route.fulfill({
      json: {
        api_status_code: 200,
        api_response: { ...allImports[249], files: [] },
      },
    });
  });

  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/drives');

  await expect(page.getByText('Showing 50 of 250 imports you may see')).toBeVisible();
  await page.getByRole('button', { name: 'Load older imports' }).click();
  await expect(page.getByText('Showing 100 of 250 imports you may see')).toBeVisible();

  // Opening an import from page 2 keeps the loaded list at 100 instead of collapsing to 50.
  await page.getByRole('button', { name: /Daily Drive 60/ }).click();
  await expect(page.getByRole('heading', { name: 'Daily Drive 60' })).toBeVisible();
  await expect(page.getByText('Showing 100 of 250 imports you may see')).toBeVisible();

  const find = page.getByRole('searchbox', { name: 'Find an import' });
  await find.fill('Archive Receipt 249');
  await expect(page.getByText('1 match across 250 imports you may see')).toBeVisible();
  await expect(page.getByRole('button', { name: /Older Archive Receipt 249/ })).toBeVisible();

  // Empty search explicitly reports the visible count searched.
  await find.fill('no-such-drive');
  await expect(page.getByText('0 matches across 250 imports you may see')).toBeVisible();
  await expect(page.getByText('No import matches "no-such-drive" across 250 imports you may see.')).toBeVisible();

  // Failed search surfaces an error alert and never looks like 0 matches.
  await find.fill('broken');
  await expect(page.getByRole('alert')).toContainText('Database read failed');
  await expect(page.getByRole('button', { name: 'Try again' })).toBeVisible();
  await expect(page.getByText('0 matches')).toHaveCount(0);

  // Stale response from a slow earlier search never overwrites a newer query.
  await find.fill('slow');
  await expect.poll(() => slowStarted).toBe(true);
  await find.fill('fast');
  await expect(page.getByRole('button', { name: /Fast Match 248/ })).toBeVisible();
  releaseSlow();
  await page.waitForTimeout(200);
  await expect(page.getByRole('button', { name: /Fast Match 248/ })).toBeVisible();
  await expect(page.getByRole('button', { name: /Slow Match 247/ })).toHaveCount(0);

  // Exact scanner Enter lookup opens an older receipt directly.
  await find.fill('di-00000000000000f9');
  await find.press('Enter');
  await expect(page.getByRole('heading', { name: 'Older Archive Receipt 249' })).toBeVisible();
});

test('new arrivals between pages reload accurately, focus keeps >200 rows, and incomplete listings warn clearly', async ({
  page,
}) => {
  const makeImport = (n: number) => ({
    id: `di-${n.toString(16).padStart(16, '0')}`,
    label: `Arrival Drive ${n}`,
    reason: 'Field records',
    username: ADMIN_USER,
    policy_name: 'external-exchange',
    profile_name: 'default',
    source_domain: 'Camera',
    target_domain: 'Office',
    classification: 'TLP:CLEAR',
    target_classification: 'TLP:CLEAR',
    started_at: new Date(Date.UTC(2026, 0, 1) + n * 60_000).toISOString(),
    copied_at: null,
    counts: { files: 1, released: 1, held: 0, rejected: 0, left_out: 0, not_checked: 0, gone: 0, copied: 1 },
  });

  // 1) 60 imports initially (newest first: 59..0); 2 new imports (61, 60) arrive before page 2 is loaded.
  let dataset = Array.from({ length: 60 }, (_, idx) => makeImport(59 - idx));
  let addedArrivals = false;
  let incompleteMode: 'none' | 'neutral' | 'counted' = 'none';

  await page.route('**/api/v4/drive?*', async (route) => {
    const query = new URL(route.request().url()).searchParams;
    const q = (query.get('q') ?? '').trim().toLowerCase();
    const limit = Math.min(200, Math.max(1, Number(query.get('limit') ?? 50)));
    const offset = Number(query.get('offset') ?? 0);

    if (offset > 0 && !addedArrivals && dataset.length === 60) {
      addedArrivals = true;
      dataset = [makeImport(61), makeImport(60), ...dataset];
    }

    const words = q.split(/\s+/).filter(Boolean);
    const matched = dataset.filter((imp) => {
      const hay = [imp.id, imp.label, imp.reason, imp.username].join(' ').toLowerCase();
      return words.every((w) => hay.includes(w));
    });
    const items = matched.slice(offset, offset + limit);
    await route.fulfill({
      json: {
        api_status_code: 200,
        api_response: {
          items,
          total: matched.length,
          searched: dataset.length,
          offset,
          limit,
          has_more: offset + items.length < matched.length,
          incomplete: incompleteMode !== 'none',
          ...(incompleteMode === 'counted' ? { unreadable: 2 } : {}),
        },
      },
    });
  });

  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.goto('/drives');

  const earlier = page.locator('section[aria-labelledby="earlier"]');
  await expect(earlier.getByText('Showing 50 of 60 imports you may see')).toBeVisible();
  await earlier.getByRole('button', { name: 'Load older imports' }).click();

  // Because 2 new imports arrived between pages, Earlier reloads from the start so all 62 rows are actually shown.
  await expect(earlier.getByText('All 62 imports are shown')).toBeVisible();
  await expect(earlier.getByRole('listitem')).toHaveCount(62);
  await expect(earlier.getByRole('button', { name: /Arrival Drive 61/ })).toBeVisible();
  await expect(earlier.getByRole('button', { name: /Arrival Drive 0\b/ })).toBeVisible();

  // 2) Window focus must NOT shrink a list with >200 loaded rows back down to 200.
  dataset = Array.from({ length: 240 }, (_, idx) => makeImport(239 - idx));
  await page.goto('/drives');
  for (let i = 0; i < 4; i++) {
    await earlier.getByRole('button', { name: 'Load older imports' }).click();
  }
  await expect(earlier.getByText('All 240 imports are shown')).toBeVisible();
  await expect(earlier.getByRole('listitem')).toHaveCount(240);
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await page.waitForTimeout(300);
  await expect(earlier.getByRole('listitem')).toHaveCount(240);
  await expect(earlier.getByText('All 240 imports are shown')).toBeVisible();

  // 3) Incomplete listings show an explicit warning (both neutral and counted) and never claim "All N imports are shown".
  incompleteMode = 'neutral';
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await expect(earlier.getByRole('alert')).toContainText('Some import records could not be read');
  await expect(earlier.getByText('All 240 imports are shown')).toHaveCount(0);

  incompleteMode = 'counted';
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await expect(earlier.getByRole('alert')).toContainText('2 import records could not be read');
  await expect(earlier.getByText('All 240 imports are shown')).toHaveCount(0);
});
