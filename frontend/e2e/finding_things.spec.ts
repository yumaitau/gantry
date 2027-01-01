import { test, expect, type Page, type Route } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
const EICAR = String.raw`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`;

async function send(page: Page, filename: string, content: string) {
  const sent = await page.request.post('/api/v4/ingest', {
    data: { filename, content, persist: 'always' },
  });
  expect(sent.ok()).toBe(true);
}

test.beforeEach(async ({ page }) => {
  await page.goto('/login');
  await page.locator('#login-username').fill(ADMIN_USER);
  await page.locator('#login-password').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
});

test('a verdict filter finds what is not on the first page', async ({ page }) => {
  const mark = `needle${Date.now()}`;
  await send(page, `${mark}.com`, EICAR);
  for (let n = 0; n < 25; n += 1) await send(page, `hay-${mark}-${n}.txt`, `Nothing here ${mark} ${n}`);
  await page.goto('/submissions');
  const table = page.getByRole('table');
  await expect(table.getByRole('link').first()).toBeVisible();
  await expect(table.getByText(`${mark}.com`)).toHaveCount(0);
  await page.getByRole('button', { name: 'Malicious', exact: true }).click();
  await expect(table.getByText(`${mark}.com`).first()).toBeVisible();
  await expect(table.getByText(`hay-${mark}`)).toHaveCount(0);
  // Together with a search.
  await page.getByLabel('Filter submissions').fill(`${mark}`);
  await page.keyboard.press('Enter');
  await expect(table.getByText(`${mark}.com`).first()).toBeVisible();
  await page.getByRole('button', { name: 'Info', exact: true }).click();
  await expect(table.getByText(`${mark}.com`)).toHaveCount(0);
  await expect(table.getByText(`hay-${mark}`).first()).toBeVisible();
});

test('verdict filters only request completed submissions', async ({ page }) => {
  await page.goto('/submissions');
  const filters = page.getByRole('group', { name: 'Filter by verdict' });
  await expect(page.getByRole('table')).toBeVisible();
  for (const name of ['Info', 'Safe', 'Suspicious', 'Malicious', 'All']) {
    const next = page.waitForRequest(request => new URL(request.url()).pathname === '/api/v4/submission/');
    await filters.getByRole('button', { name, exact: true }).click();
    const query = new URL((await next).url()).searchParams.get('query') ?? '';
    expect(query.includes('state:completed'), name).toBe(name !== 'All');
  }
});

test('a tab of the search shows that kind of record', async ({ page }) => {
  await send(page, 'facet.txt', `Facet ${Date.now()}`);
  await page.goto('/search?q=*');
  await page.getByRole('tab', { name: 'Files' }).click();
  await expect(page).toHaveURL(/index=file/);
  await expect(page.getByRole('main')).not.toContainText('No records');
});

test('a workflow can go back to not changing the priority', async ({ page }) => {
  const name = `Quiet ${Date.now()}`;
  await page.goto('/manage/workflows');
  await page.getByRole('button', { name: /create workflow/i }).first().click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel(/name/i).first().fill(name);
  await dialog.getByLabel(/query/i).first().fill('score:>=500');
  await dialog.getByLabel(/priority/i).selectOption('HIGH');
  await dialog.getByRole('button', { name: /create|save/i }).last().click();
  await expect(dialog).toHaveCount(0);
  const stored = async () => {
    const list = await (await page.request.get('/api/v4/workflow/?rows=100')).json();
    return list.api_response.items.find((w: { name: string }) => w.name === name);
  };
  expect((await stored()).priority).toBe('HIGH');
  await page.getByRole('button', { name: new RegExp(`edit.*${name}`, 'i') }).click();
  await dialog.getByLabel(/priority/i).selectOption('');
  await dialog.getByRole('button', { name: /save|update/i }).last().click();
  await expect(dialog).toHaveCount(0);
  expect((await stored()).priority).toBeNull();
});

test('new alerts appear by themselves, and many at once cause few requests', async ({ page }) => {
  await page.goto('/alerts');
  await page.waitForLoadState('networkidle');
  let requests = 0;
  page.on('request', (request) => {
    if (/\/api\/v4\/alert\/\?/.test(request.url())) requests += 1;
  });
  const started = Date.now();
  const mark = `live${started}`;
  for (let n = 0; n < 12; n += 1) await send(page, `${mark}-${n}.com`, `${EICAR} ${n}`);
  await expect(page.getByText(`${mark}-11.com`).first()).toBeVisible();
  // One every two seconds at most, however many there are. On a busy computer, sending them takes longer.
  const seconds = (Date.now() - started) / 1000;
  expect(requests).toBeLessThan(Math.max(8, seconds / 2 + 2));
});

test.describe('Console layout', () => {
  test.use({ viewport: { width: 1024, height: 900 } });

  test('filters share a row and the last navigation item clears the footer', async ({ page }) => {
    for (const path of ['/transfers', '/alerts', '/submissions', '/status?tab=audit']) {
      await page.goto(path);
      const row = page.locator('.g-filter-row');
      await expect(row).toBeVisible();
      const layout = await row.evaluate((el) => {
        const boxes = Array.from(el.children, (child) => child.getBoundingClientRect());
        const nav = document.querySelector('aside nav')!;
        return {
          top: boxes.map((r) => Math.round(r.top)),
          heights: boxes.map((r) => Math.round(r.height)),
          gaps: boxes.slice(1).map((r, i) => Math.round(r.left - boxes[i].right)),
          overflow: el.scrollWidth - el.clientWidth,
          rail: nav.scrollHeight - nav.clientHeight,
        };
      });
      expect(new Set(layout.top).size, path).toBe(1);
      expect([...new Set(layout.heights)], path).toEqual([38]);
      expect([...new Set(layout.gaps)], path).toEqual([8]);
      expect(layout.overflow, path).toBe(0);
      expect(layout.rail, path).toBe(0);
    }
  });

  test('policy and connection fields keep their labels and fit the dialog', async ({ page }) => {
    for (const [url, action] of [
      ['/transfers?tab=policies', 'New policy'],
      ['/status?tab=connections', 'Add destination'],
    ]) {
      await page.goto(url);
      await page.getByRole('button', { name: action }).first().click();
      const dialog = page.getByRole('dialog');
      await expect(dialog.getByLabel('Name', { exact: true })).toBeVisible();
      for (const width of [1024, 720, 390, 360]) {
        await page.setViewportSize({ width, height: 900 });
        const fields = await dialog.locator('input.g-input:visible, select.g-input:visible').evaluateAll((inputs) =>
          inputs.map((input) => {
            const field = input as HTMLInputElement | HTMLSelectElement;
            const rect = field.getBoundingClientRect();
            const label = field.labels?.[0];
            return {
              height: Math.round(rect.height),
              gap: label && Math.round(rect.top - label.getBoundingClientRect().bottom),
              fits: rect.left >= 0 && rect.right <= window.innerWidth,
            };
          })
        );
        expect(fields.length).toBeGreaterThan(1);
        for (const field of fields) {
          expect(field, action + ' at ' + width).toEqual({ height: 38, gap: 6, fits: true });
        }
      }
    }
  });

  test('chips follow the loaded alerts through editing, selection and keyboard removal', async ({ page }) => {
    const alert = { alert_id: 'example', priority: 'HIGH', status: 'NEW', ts: new Date().toISOString() };
    await page.route('**/api/v4/alert/?*', (route) =>
      route.fulfill({ json: { api_status_code: 200, api_response: { items: [alert], total: 1 } } })
    );
    await page.goto('/alerts?q=example');
    const search = page.getByLabel('Filter alerts');
    const toggle = page.getByRole('button', { name: /^Filter/ });
    const chip = page.getByRole('button', { name: 'Remove Search: example' });
    await expect(chip).toBeVisible();
    await search.fill('draft');
    await expect(chip).toBeVisible();
    await toggle.click();
    const priority = page.getByLabel('Priority', { exact: true });
    await priority.selectOption('HIGH');
    await expect(toggle).toHaveText(/Filter\s*2/);
    await priority.press('Escape');
    await expect(toggle).toBeFocused();
    await page.getByLabel('Select alert example').check();
    await expect(chip).toBeVisible();
    await chip.press('Enter');
    await expect(chip).toHaveCount(0);
    await expect(toggle).toBeFocused();
    await expect(toggle).toHaveText(/Filter\s*1/);
    await expect(page).toHaveURL(/alerts\?priority=HIGH$/);
  });

  test('the CSV scope stays visible and agrees with the requested download', async ({ page }) => {
    await page.goto('/status?tab=audit');
    const search = page.getByLabel('Show entries with');
    await search.fill('auth.login');
    await search.press('Enter');
    const chip = page.getByRole('button', { name: 'Remove CSV and table: auth.login' });
    await expect(chip).toBeVisible();
    let capture!: (route: Route) => void;
    const pending = new Promise<Route>((resolve) => { capture = resolve; });
    await page.route('**/api/v4/system/audit/export?*', capture);
    await page.getByRole('button', { name: 'Download CSV' }).click();
    const route = await pending;
    expect(new URL(route.request().url()).searchParams.get('text')).toBe('auth.login');
    await search.fill('transfer');
    await search.press('Enter');
    const tableChip = page.getByRole('button', { name: 'Remove Table: transfer' });
    await expect(tableChip).toBeVisible();
    const scope = page.getByText('Downloading CSV with "auth.login".');
    await expect(scope).toBeVisible();
    await tableChip.press('Enter');
    await expect(search).toBeFocused();
    await expect(search).toHaveValue('');
    await expect(scope).toBeVisible();
    const download = page.waitForEvent('download');
    await route.continue();
    await download;
    await expect(scope).toBeHidden();
  });

  test('removing the same alert chip retries a failed request', async ({ page }) => {
    let failOnce = true;
    await page.route('**/api/v4/alert/?*', (route) => {
      if (!new URL(route.request().url()).searchParams.has('q') && failOnce) {
        failOnce = false;
        return route.fulfill({ status: 503 });
      }
      return route.fulfill({ json: { api_status_code: 200, api_response: { items: [], total: 0 } } });
    });
    await page.goto('/alerts?q=example');
    const chip = page.getByRole('button', { name: 'Remove Search: example' });
    await chip.click();
    const error = page.getByText(/Showing the previous results/);
    await expect(error).toBeVisible();
    await chip.click();
    await expect(chip).toHaveCount(0);
    await expect(error).toBeHidden();
    await expect(page.getByText('No alerts match your filters.')).toBeVisible();
  });

  test('a failed first alert request keeps the requested priority and shows an error', async ({ page }) => {
    await page.route('**/api/v4/alert/?*', (route) => route.fulfill({ status: 503 }));
    await page.goto('/alerts?priority=HIGH');
    await expect(page.getByRole('alert').filter({ hasText: 'Could not load alerts' })).toBeVisible();
    await expect(page.getByText('No alerts match your filters.')).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Remove Priority: High' })).toBeVisible();
    await expect(page.getByRole('button', { name: /^Filter/ })).toHaveText(/Filter\s*1/);
  });

  test('phone audit outcomes stay in view even with long actors and actions', async ({ page }) => {
    const items = ['denied', 'failed'].map((outcome, id) => ({
      id: id + 1, outcome, ts: new Date().toISOString(),
      actor: 'operator.with.a.long.name@partner.example', action: 'transfer.quarantine.download',
    }));
    await page.route('**/api/v4/system/audit/?*', (route) =>
      route.fulfill({ json: { api_status_code: 200, api_response: { items, total: items.length } } })
    );
    await page.goto('/status?tab=audit');
    for (const width of [390, 1024]) {
      await page.setViewportSize({ width, height: 844 });
      for (const outcome of ['Denied', 'Failed']) {
        const badge = page.getByText(outcome, { exact: true }).filter({ visible: true });
        await expect(badge).toBeInViewport({ ratio: 1 });
      }
      const table = page.getByRole('table');
      expect(await table.evaluate((el) => el.scrollWidth <= el.parentElement!.clientWidth)).toBe(true);
    }
  });

  test('storage keeps Not scanned in view and shows the loaded name and verdict', async ({ page }) => {
    const store = {
      id: 'records', kind: 's3', name: 'Records', bucket: 'records', path: '', classification: 'TLP:CLEAR',
      interval_minutes: 60, files: 1, withheld: 0, is_running: false,
      counts: { 'not-scanned': 1, 'put-away': 0, malicious: 0, spill: 0, suspicious: 0, clean: 0 },
    };
    await page.route('**/api/v4/storage', (route) =>
      route.fulfill({ json: { api_status_code: 200, api_response: { items: [store] } } })
    );
    await page.route('**/api/v4/storage/records/objects?*', (route) => {
      if (new URL(route.request().url()).searchParams.get('verdict') === 'malicious') {
        return route.fulfill({ status: 503 });
      }
      return route.fulfill({ json: { api_status_code: 200, api_response: { items: [], total: 0 } } });
    });
    await page.goto('/storage');
    const files = page.getByRole('region', { name: 'Files in Records' });
    await expect(files.getByRole('button', { name: 'Not scanned 1' })).toBeVisible();
    await files.getByRole('button', { name: 'Filter', exact: true }).click();
    await files.getByRole('button', { name: 'Suspicious 0' }).click();
    const field = files.getByLabel('Find files by name');
    await field.fill('berth');
    await field.press('Enter');
    await expect(files.getByRole('button', { name: 'Remove Name: berth' })).toBeVisible();
    await field.fill('a draft');
    await files.getByRole('button', { name: /^Filter/ }).click();
    await expect(files.getByRole('button', { name: 'Remove Verdict: Suspicious' })).toBeVisible();
    await expect(files.getByRole('button', { name: 'Remove Name: berth' })).toBeVisible();
    const toggle = files.getByRole('button', { name: /^Filter/ });
    await toggle.click();
    await files.getByRole('button', { name: 'Malicious 0' }).click();
    await toggle.click();
    await expect(files.getByRole('alert')).toBeVisible();
    await expect(files.getByRole('button', { name: 'Remove Verdict: Malicious' })).toBeVisible();
    await expect(toggle).toHaveText(/Filter\s*2/);
  });

  test('a transfer state remains visible with Filter closed', async ({ page }) => {
    await page.goto('/transfers');
    const toggle = page.getByRole('button', { name: /^Filter/ });
    await toggle.click();
    await page.getByRole('button', { name: /^Released/ }).click();
    await toggle.click();
    const chip = page.getByRole('button', { name: 'Remove Status: Released' });
    await expect(chip).toBeVisible();
    await chip.press('Enter');
    await expect(toggle).toBeFocused();
    await expect(page.getByRole('button', { name: /^All\b/ })).toHaveAttribute('aria-pressed', 'true');
  });

  test('undelivered mail stays beside search without overlapping Refresh', async ({ page }) => {
    const item = {
      id: 'tx-212', filename: 'cargo.pdf', status: 'approved_released', submitter: 'operator',
      classification: 'TLP:CLEAR', target_classification: 'TLP:CLEAR', created_at: new Date().toISOString(),
      approvals: [], reasons: [],
      mail: { sender: 'desk@partner.example', recipients: ['crew@agency.example'], delivery: { state: 'failed' } },
    };
    await page.route('**/api/v4/transfer/quarantine?*', (route) =>
      route.fulfill({ json: { api_status_code: 200, api_response: { items: [item], has_more: false } } })
    );
    await page.goto('/transfers');
    const states = page.getByRole('group', { name: 'Show transfers' });
    await expect(states.getByRole('button', { name: /Mail not delivered/ })).toBeVisible();
    await expect(page.getByText('Approved, but not delivered').first()).toBeVisible();
    expect(await states.evaluate((el) => el.scrollWidth - el.clientWidth)).toBe(0);
    const mail = await states.getByRole('button', { name: /Mail not delivered/ }).boundingBox();
    const refresh = await page.getByRole('button', { name: 'Refresh', exact: true }).boundingBox();
    expect(mail!.x + mail!.width).toBeLessThanOrEqual(refresh!.x);
    expect(mail!.y + mail!.height / 2).toBeCloseTo(refresh!.y + refresh!.height / 2, 0);
  });

  test('report heading keeps the displayed partner while a new download uses the visible fields', async ({ page }) => {
    await page.goto('/transfers?tab=report');
    const partner = page.getByLabel('Partner', { exact: true });
    await partner.fill('North');
    await page.getByRole('button', { name: 'Show', exact: true }).click();
    const report = page.getByRole('region', { name: 'Report' });
    await expect(report.getByRole('heading').first()).toContainText('North');
    await partner.fill('South');
    await expect(report.getByRole('heading').first()).toContainText('North');
    await expect(report.getByRole('status')).toContainText('Click Show again');
    const request = page.waitForRequest('**/api/v4/transfer/report?*format=csv');
    await page.getByRole('button', { name: 'Spreadsheet (CSV)' }).click();
    expect(new URL((await request).url()).searchParams.get('partner')).toBe('South');
  });
});
