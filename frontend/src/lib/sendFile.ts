import { ApiError, apiRequest } from '../api/client';

/** A file that is being checked, or was in the last hour. */
export interface TransferCheck {
  id: string;
  filename: string;
  started_at: string;
  state: 'running' | 'done' | 'failed';
  status_code?: number;
  result?: unknown;
  error?: string;
}

const address = '/api/v4/transfer/checks';

export const listChecks = async () => (await apiRequest<{ items: TransferCheck[] }>(address)).items;

/** Wait until a file is checked, and return what became of it. */
async function resultOf<T>(id: string): Promise<T> {
  let misses = 0;
  for (let wait = 400; ; wait = Math.min(wait * 1.5, 4000)) {
    await new Promise((resolve) => setTimeout(resolve, wait));
    let check: TransferCheck;
    try {
      check = await apiRequest<TransferCheck>(`${address}/${encodeURIComponent(id)}`);
      misses = 0;
    } catch (err) {
      // The file is being checked all the same, so a connection that comes back is good enough.
      const isPassing = err instanceof ApiError && [0, 429, 502, 503, 504].includes(err.statusCode);
      misses += 1;
      if (isPassing && misses < 30) continue;
      throw err;
    }
    if (check.state === 'done') return check.result as T;
    if (check.state === 'failed') {
      throw new ApiError(check.status_code ?? 500, check.error || 'The file could not be checked');
    }
  }
}

/**
 * Send a file as a transfer, and wait until it is checked. That can take minutes, and many proxies cut
 * off a request after one, so none stays open meanwhile.
 */
export async function sendFile<T>(
  form: FormData,
  { headers = {}, onArrived }: { headers?: Record<string, string>; onArrived?: () => void } = {}
): Promise<T> {
  const check = await apiRequest<TransferCheck>('/api/v4/transfer/submit', {
    method: 'POST',
    body: form,
    headers: { ...headers, Prefer: 'respond-async' },
  });
  onArrived?.();
  return resultOf<T>(check.id);
}
