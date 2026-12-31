import { request } from '@playwright/test';

/** The server of these tests has no antivirus, so accept that setting before testing transfers. */
export default async function acceptNoAntivirus() {
  const api = await request.newContext({ baseURL: process.env.GANTRY_E2E_BASE_URL || 'http://127.0.0.1:18095' });
  try {
    const user = process.env.GANTRY_E2E_USER || 'admin';
    const password = process.env.GANTRY_E2E_PASS || 'e2e-test-password-123';
    const signedIn = await api.post('/api/v4/auth/login', { data: { user, password } });
    if (!signedIn.ok()) throw new Error(`The administrator cannot sign in: ${await signedIn.text()}`);
    const token = (await api.storageState()).cookies.find((it) => /xsrf/i.test(it.name))?.value ?? '';
    const accepted = await api.put('/api/v4/system/without-antivirus', {
      headers: { 'X-XSRF-TOKEN': token },
      data: { accept: true, why: 'Browser tests' },
    });
    if (accepted.status() === 202) {
      throw new Error('Browser setup needs a second administrator to approve working without an antivirus.');
    }
    if (accepted.status() !== 200) throw new Error(await accepted.text());
  } finally {
    await api.dispose();
  }
}
