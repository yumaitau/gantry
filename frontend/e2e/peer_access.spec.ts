import { test, expect, type Browser, type Page } from '@playwright/test';

const ADMIN_USER = process.env.GANTRY_E2E_USER || 'admin';
const ADMIN_PASS = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';

type ServicePeerPolicy =
  | 'disabled'
  | 'loopback'
  | 'network_open'
  | 'open'
  | 'policy_disabled'
  | 'unrestricted_rule'
  | 'network_policy';

interface ServiceNetworkAccess {
  enabled: boolean;
  bind: string | null;
  loopback_only: boolean;
  policy: ServicePeerPolicy;
  peer_rules: number | null;
  enforced_by_gantry: boolean;
  enforcement_verified: boolean;
  open_to_reachable_clients: boolean;
  setting_hint: string | null;
}

interface NetworkAccessStatus {
  http: ServiceNetworkAccess;
  icap: ServiceNetworkAccess;
  smtp: ServiceNetworkAccess;
}

const PEER_ALERT_TEXT = /NetworkPolicy|peer list|wildcard peer rule|without a login password|--no-auth|GANTRY_METRICS_PUBLIC/i;

async function signIn(page: Page, user: string, password: string) {
  await page.goto('/login');
  await page.locator('#login-username').fill(user);
  await page.locator('#login-password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page).not.toHaveURL(/\/login$/);
  await page.waitForLoadState('networkidle');
}

async function mockNetworkAccess(
  page: Page,
  networkAccess: NetworkAccessStatus,
  extra: { no_auth?: boolean; metrics_public?: boolean } = {}
) {
  await page.route(/\/api\/v4\/system\/status\/?$/, async (route) => {
    const response = await route.fetch();
    const json = await response.json();
    json.api_response.network_access = networkAccess;
    if (extra.no_auth !== undefined) json.api_response.no_auth = extra.no_auth;
    if (extra.metrics_public !== undefined) json.api_response.metrics_public = extra.metrics_public;
    await route.fulfill({ response, json });
  });
}

function peerService(
  bind: string | null,
  policy: ServicePeerPolicy,
  opts: Partial<ServiceNetworkAccess> = {}
): ServiceNetworkAccess {
  const enabled = policy !== 'disabled';
  return {
    enabled,
    bind: enabled ? bind : null,
    loopback_only: policy === 'loopback',
    policy,
    peer_rules: null,
    enforced_by_gantry: false,
    enforcement_verified: false,
    open_to_reachable_clients:
      policy === 'network_open' ||
      policy === 'open' ||
      policy === 'policy_disabled' ||
      policy === 'unrestricted_rule',
    setting_hint: null,
    ...opts,
  };
}

test('live loopback server shows loopback HTTP, off gateways, and no open-peer alert', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);

  const overviewStatus = page.waitForResponse(/\/api\/v4\/system\/status\/?$/);
  await page.goto('/');
  await overviewStatus;
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
  await expect(page.getByRole('alert').filter({ hasText: PEER_ALERT_TEXT })).toHaveCount(0);

  const connectionsStatus = page.waitForResponse(/\/api\/v4\/system\/status\/?$/);
  await page.goto('/status?tab=connections');
  await connectionsStatus;
  await expect(page.getByRole('alert').filter({ hasText: PEER_ALERT_TEXT })).toHaveCount(0);

  const section = page.locator('section[aria-labelledby="who-may-connect"]');
  await expect(section).toBeVisible();

  const httpRow = section.getByRole('row', { name: /Web and API \(HTTP\)/ });
  await expect(httpRow).toContainText('Only this machine (loopback)');
  await expect(httpRow).toContainText('If a reverse proxy is in front, check who may reach the proxy.');

  const icapRow = section.getByRole('row', { name: /Web gateway \(ICAP\)/ });
  await expect(icapRow).toContainText('Off');

  const smtpRow = section.getByRole('row', { name: /Mail gateway \(SMTP\)/ });
  await expect(smtpRow).toContainText('Off');
});

test('non-admin user does not see Who may connect on Connections', async ({ browser }: { browser: Browser }) => {
  const adminCtx = await browser.newContext();
  const adminPage = await adminCtx.newPage();
  const analystCtx = await browser.newContext();
  const analystPage = await analystCtx.newPage();

  try {
    await signIn(adminPage, ADMIN_USER, ADMIN_PASS);
    const token = (await adminCtx.cookies()).find((c) => /xsrf/i.test(c.name))?.value ?? '';
    const username = `peer_viewer_${Date.now()}`;
    const password = 'A-Long-Password-2026!';
    const made = await adminPage.request.post(`/api/v4/user/${username}`, {
      headers: { 'X-XSRF-TOKEN': token },
      data: {
        name: 'Peer Viewer',
        password,
        roles: ['user'],
        classification: 'TLP:CLEAR',
        must_change_password: false,
      },
    });
    expect(made.ok(), await made.text()).toBe(true);

    await signIn(analystPage, username, password);
    const analystStatus = analystPage.waitForResponse(/\/api\/v4\/system\/status\/?$/);
    await analystPage.goto('/status?tab=connections');
    await analystStatus;
    await expect(analystPage.getByRole('heading', { name: 'Addresses for programs' })).toBeVisible();
    await expect(analystPage.locator('section[aria-labelledby="who-may-connect"]')).toHaveCount(0);
    await expect(analystPage.getByRole('heading', { name: 'Who may connect' })).toHaveCount(0);
    await expect(analystPage.getByRole('alert').filter({ hasText: /who may connect/i })).toHaveCount(0);
  } finally {
    await analystCtx.close();
    await adminCtx.close();
  }
});

test('empty Helm peer lists alert on Overview and Status and mark all services open', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await mockNetworkAccess(page, {
    http: peerService('0.0.0.0:8080', 'open', { setting_hint: 'networkPolicy.from' }),
    icap: peerService('0.0.0.0:1344', 'open', { setting_hint: 'networkPolicy.icapFrom' }),
    smtp: peerService('0.0.0.0:2525', 'open', { setting_hint: 'networkPolicy.smtpFrom' }),
  });

  try {
    await page.goto('/');
    const overviewAlert = page.getByRole('alert').filter({ hasText: 'peer list is empty' });
    await expect(overviewAlert).toBeVisible();
    await expect(overviewAlert).toContainText('the console and API (HTTP)');
    await expect(overviewAlert).toContainText('the web gateway (ICAP)');
    await expect(overviewAlert).toContainText('the mail gateway (SMTP)');
    await expect(overviewAlert).toContainText('networkPolicy.from');
    await expect(overviewAlert).toContainText('networkPolicy.icapFrom');
    await expect(overviewAlert).toContainText('networkPolicy.smtpFrom');
    await expect(overviewAlert.getByRole('link', { name: 'Connections' })).toHaveAttribute(
      'href',
      '/status?tab=connections'
    );

    await page.goto('/status');
    await expect(page.getByRole('alert').filter({ hasText: 'peer list is empty' })).toBeVisible();

    await page.goto('/status?tab=connections');
    const section = page.locator('section[aria-labelledby="who-may-connect"]');
    await expect(section.getByRole('row', { name: /Web and API \(HTTP\)/ })).toContainText(
      'Every client that can reach the service (empty peer list)'
    );
    await expect(section.getByRole('row', { name: /Web and API \(HTTP\)/ })).toContainText(
      'Add allowed clients to networkPolicy.from.'
    );
    await expect(section.getByRole('row', { name: /Web gateway \(ICAP\)/ })).toContainText(
      'Every client that can reach the service (empty peer list)'
    );
    await expect(section.getByRole('row', { name: /Web gateway \(ICAP\)/ })).toContainText(
      'Add allowed clients to networkPolicy.icapFrom.'
    );
    await expect(section.getByRole('row', { name: /Mail gateway \(SMTP\)/ })).toContainText(
      'Every client that can reach the service (empty peer list)'
    );
    await expect(section.getByRole('row', { name: /Mail gateway \(SMTP\)/ })).toContainText(
      'Add allowed clients to networkPolicy.smtpFrom.'
    );
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
});

test('disabled NetworkPolicy alerts clearly and shows NetworkPolicy is off for all three', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await mockNetworkAccess(page, {
    http: peerService('0.0.0.0:8080', 'policy_disabled', { setting_hint: 'networkPolicy.enabled' }),
    icap: peerService('0.0.0.0:1344', 'policy_disabled', { setting_hint: 'networkPolicy.enabled' }),
    smtp: peerService('0.0.0.0:2525', 'policy_disabled', { setting_hint: 'networkPolicy.enabled' }),
  });

  try {
    await page.goto('/');
    const alert = page.getByRole('alert').filter({ hasText: 'NetworkPolicy is off' });
    await expect(alert).toBeVisible();
    await expect(alert).toContainText('networkPolicy.enabled');
    await expect(alert).toContainText('the console and API (HTTP)');
    await expect(alert).toContainText('the web gateway (ICAP)');
    await expect(alert).toContainText('the mail gateway (SMTP)');

    await page.goto('/status?tab=connections');
    const section = page.locator('section[aria-labelledby="who-may-connect"]');
    for (const service of [/Web and API \(HTTP\)/, /Web gateway \(ICAP\)/, /Mail gateway \(SMTP\)/]) {
      const row = section.getByRole('row', { name: service });
      await expect(row).toContainText('Every client that can reach the service (NetworkPolicy is off)');
      await expect(row).toContainText('Set networkPolicy.enabled to true');
    }
    // The hint of the server names the switch. The list for each service has to be named too.
    await expect(section.getByRole('row', { name: /Web gateway \(ICAP\)/ })).toContainText('networkPolicy.icapFrom');
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
});

test('wildcard peer rules trigger an alert and never look restricted', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await mockNetworkAccess(page, {
    http: peerService('0.0.0.0:8080', 'unrestricted_rule', { setting_hint: 'networkPolicy.from' }),
    icap: peerService('0.0.0.0:1344', 'unrestricted_rule', { setting_hint: 'networkPolicy.icapFrom' }),
    smtp: peerService('0.0.0.0:2525', 'unrestricted_rule', { setting_hint: 'networkPolicy.smtpFrom' }),
  });

  try {
    await page.goto('/');
    const alert = page.getByRole('alert').filter({ hasText: 'wildcard peer rule' });
    await expect(alert).toBeVisible();
    await expect(alert).toContainText('0.0.0.0/0');
    await expect(alert).toContainText('namespaceSelector');

    await page.goto('/status?tab=connections');
    const section = page.locator('section[aria-labelledby="who-may-connect"]');
    await expect(section).not.toContainText('Restricted by NetworkPolicy');
    await expect(section).not.toContainText('Configured in NetworkPolicy');
    for (const service of [/Web and API \(HTTP\)/, /Web gateway \(ICAP\)/, /Mail gateway \(SMTP\)/]) {
      const row = section.getByRole('row', { name: service });
      await expect(row).toContainText('Every client that can reach the service (wildcard peer rule)');
      await expect(row).toContainText('Replace wildcard rules');
    }
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
});

test('NetworkPolicy with peer rules shows unverified CNI enforcement and no open-peer alert', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await mockNetworkAccess(page, {
    http: peerService('0.0.0.0:8080', 'network_policy', {
      peer_rules: null,
      enforcement_verified: false,
      setting_hint: 'networkPolicy.from',
    }),
    icap: peerService('0.0.0.0:1344', 'network_policy', {
      peer_rules: 1,
      enforcement_verified: false,
      setting_hint: 'networkPolicy.icapFrom',
    }),
    smtp: peerService(null, 'disabled'),
  });

  try {
    const overviewStatus = page.waitForResponse(/\/api\/v4\/system\/status\/?$/);
    await page.goto('/');
    await overviewStatus;
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
    await expect(page.getByRole('alert').filter({ hasText: PEER_ALERT_TEXT })).toHaveCount(0);

    const connectionsStatus = page.waitForResponse(/\/api\/v4\/system\/status\/?$/);
    await page.goto('/status?tab=connections');
    await connectionsStatus;
    await expect(page.getByRole('alert').filter({ hasText: PEER_ALERT_TEXT })).toHaveCount(0);

    const section = page.locator('section[aria-labelledby="who-may-connect"]');
    const httpRow = section.getByRole('row', { name: /Web and API \(HTTP\)/ });
    await expect(httpRow).toContainText('Configured in NetworkPolicy (cluster enforcement not checked)');
    await expect(httpRow).toContainText('Gantry cannot check how wide the rules are, whether another NetworkPolicy allows more, or whether the cluster network plugin enforces them.');

    const icapRow = section.getByRole('row', { name: /Web gateway \(ICAP\)/ });
    await expect(icapRow).toContainText('Configured in NetworkPolicy (1 rule, cluster enforcement not checked)');
    await expect(icapRow).toContainText('Gantry cannot check how wide the rules are, whether another NetworkPolicy allows more, or whether the cluster network plugin enforces them.');
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
});

test('network_open alerts for ICAP, SMTP, and non-loopback no-auth or public metrics', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  await mockNetworkAccess(page, {
    http: peerService('0.0.0.0:8080', 'network_open'),
    icap: peerService(null, 'disabled'),
    smtp: peerService(null, 'disabled'),
  });

  try {
    const overviewStatus = page.waitForResponse(/\/api\/v4\/system\/status\/?$/);
    await page.goto('/');
    await overviewStatus;
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible();
    await expect(page.getByRole('alert').filter({ hasText: PEER_ALERT_TEXT })).toHaveCount(0);

    await page.goto('/status?tab=connections');
    const section = page.locator('section[aria-labelledby="who-may-connect"]');
    const httpRow = section.getByRole('row', { name: /Web and API \(HTTP\)/ });
    await expect(httpRow).toContainText('Every client that can reach this address');
    await expect(httpRow).toContainText('Gantry does not filter client IP addresses.');
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }

  await mockNetworkAccess(page, {
    http: peerService('0.0.0.0:8080', 'network_open'),
    icap: peerService('0.0.0.0:1344', 'network_open'),
    smtp: peerService('0.0.0.0:2525', 'network_open'),
  });

  try {
    await page.goto('/');
    const alert = page.getByRole('alert').filter({ hasText: 'without a peer list' });
    await expect(alert).toBeVisible();
    await expect(alert).toContainText('web gateway (ICAP)');
    await expect(alert).toContainText('mail gateway (SMTP)');
    await expect(alert).not.toContainText('console and API (HTTP)');
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }

  await mockNetworkAccess(
    page,
    {
      http: peerService('0.0.0.0:8080', 'network_open'),
      icap: peerService(null, 'disabled'),
      smtp: peerService(null, 'disabled'),
    },
    { no_auth: true, metrics_public: true }
  );

  try {
    await page.goto('/');
    const alert = page.getByRole('alert').filter({ hasText: '--no-auth' });
    await expect(alert).toBeVisible();
    await expect(alert).toContainText('GANTRY_METRICS_PUBLIC=true');
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
});

test('an answer that lacks or does not know a policy is unknown, and never off', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  const { enabled: _, ...withoutEnabled } = peerService('0.0.0.0:1344', 'open');
  await page.route(/\/api\/v4\/system\/status\/?$/, async (route) => {
    const response = await route.fetch();
    const json = await response.json();
    json.api_response.network_access = {
      http: { ...peerService('0.0.0.0:8080', 'open'), policy: 'from_the_future' },
      icap: withoutEnabled,
    };
    json.api_response.no_auth = true;
    await route.fulfill({ response, json });
  });
  try {
    await page.goto('/status?tab=connections');
    const section = page.locator('section[aria-labelledby="who-may-connect"]');
    for (const service of [/Web and API \(HTTP\)/, /Web gateway \(ICAP\)/, /Mail gateway \(SMTP\)/]) {
      const row = section.getByRole('row', { name: service });
      await expect(row).toContainText('Unknown');
      await expect(row).not.toContainText('Off');
    }
    const alert = page.getByRole('alert').filter({ hasText: 'did not say who may connect' });
    await expect(alert).toContainText('the mail gateway (SMTP)');
    await expect(alert).toContainText('--no-auth');

    // The same if the server itself does not know.
    await page.unrouteAll({ behavior: 'ignoreErrors' });
    await page.route(/\/api\/v4\/system\/status\/?$/, async (route) => {
      const response = await route.fetch();
      const json = await response.json();
      json.api_response.network_access = null;
      await route.fulfill({ response, json });
    });
    await page.reload();
    await expect(section.getByText('Unknown', { exact: true })).toHaveCount(3);
    await expect(alert).toContainText('the console and API (HTTP)');
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
});

test('a status that could not be read is not the same as no problem', async ({ page }) => {
  await signIn(page, ADMIN_USER, ADMIN_PASS);
  let isBroken = true;
  await page.route(/\/api\/v4\/system\/status\/?$/, async (route) => {
    if (isBroken) await route.fulfill({ status: 500, json: { api_error_message: 'broken', api_status_code: 500 } });
    else await route.continue();
  });
  try {
    await page.goto('/status?tab=connections');
    const alert = page.getByRole('alert').filter({ hasText: 'could not be checked' });
    await expect(alert).toBeVisible();
    const section = page.locator('section[aria-labelledby="who-may-connect"]');
    await expect(section.getByRole('row', { name: /Web and API \(HTTP\)/ })).toContainText('Unknown');

    await page.goto('/');
    await expect(alert).toBeVisible();
    isBroken = false;
    await alert.getByRole('button', { name: 'Try again' }).click();
    await expect(alert).toHaveCount(0);
  } finally {
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  }
});

for (const [name, path, seconds] of [['Status', '/status', 10], ['Overview', '/', 60]] as const) {
  test(`an old answer does not take away the warning of a newer request on ${name}`, async ({ page }) => {
    await signIn(page, ADMIN_USER, ADMIN_PASS);
    // Nothing of the page before may ask in between.
    await page.goto('about:blank');
    await page.clock.install();
    let asked = 0;
    let isBroken = false;
    const old: Array<() => void> = [];
    await page.route(/\/api\/v4\/system\/status\/?$/, async (route) => {
      asked += 1;
      if (isBroken) {
        await route.fulfill({ status: 500, json: { api_error_message: 'broken', api_status_code: 500 } });
        return;
      }
      await new Promise<void>((resolve) => old.push(resolve));
      await route.continue();
    });
    await page.goto(path);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    await expect.poll(() => old.length).toBeGreaterThan(0);
    await page.waitForTimeout(500);
    // The page asks again by itself, and this time it fails. All answers from before are still on their way.
    isBroken = true;
    await page.clock.runFor(seconds * 1000);
    const warning = page.getByRole('alert').filter({ hasText: 'could not be checked' });
    await expect(warning).toBeVisible();
    // A failure is no reason to ask again at once.
    const until = asked;
    await page.waitForTimeout(1500);
    expect(asked).toBe(until);
    const answered = page.waitForResponse((it) => /system\/status\/?$/.test(it.url()) && it.status() === 200);
    old.forEach((answer) => answer());
    await (await answered).finished();
    await page.waitForTimeout(500);
    // At once, because the next request would bring it back.
    expect(await warning.isVisible()).toBe(true);
    await page.unrouteAll({ behavior: 'ignoreErrors' });
  });
}
