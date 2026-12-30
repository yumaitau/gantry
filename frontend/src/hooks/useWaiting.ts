import { useCallback, useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

const EVERY_MS = 60_000;
/** Fired when the list of transfers was loaded, because the numbers have often changed then. */
export const TRANSFERS_CHANGED_EVENT = 'gantry:transfers-changed';

/** What waits for somebody, counted for whoever asks. */
export interface Waiting {
  to_decide: number;
  after_restore: number;
  mails_to_send: number;
  mails_failed: number;
  /** People who sent out many files, and nobody has looked into it */
  many_files: number;
  /** For administrators only */
  without_reviewer?: number;
}

/** Undefined until it is known, and for people who do not decide about transfers. */
export function useWaiting(isApprover: boolean): Waiting | undefined {
  const [waiting, setWaiting] = useState<Waiting>();
  const look = useCallback(() => {
    apiRequest<Waiting>('/api/v4/transfer/waiting')
      .then(setWaiting)
      // The page itself says if something is wrong.
      .catch(() => undefined);
  }, []);
  useEffect(() => {
    if (!isApprover) return undefined;
    look();
    const timer = window.setInterval(look, EVERY_MS);
    window.addEventListener(TRANSFERS_CHANGED_EVENT, look);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener(TRANSFERS_CHANGED_EVENT, look);
    };
  }, [isApprover, look]);
  return waiting;
}
