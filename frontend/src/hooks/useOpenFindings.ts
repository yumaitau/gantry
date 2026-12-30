import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

const EVERY_MS = 60_000;
/** Fired when somebody dealt with a finding, or opened one again. */
export const FINDINGS_CHANGED_EVENT = 'gantry:look-back-changed';

/** How many files went out that are known as malicious now, and how many people sent out many files, and wait for somebody. */
export function useOpenFindings(isReviewer: boolean): number {
  const [open, setOpen] = useState(0);
  useEffect(() => {
    if (!isReviewer) return undefined;
    const look = () => {
      apiRequest<{ open: number; many_files: number }>('/api/v4/look-back/open')
        .then((found) => setOpen(found.open + found.many_files))
        // The page itself says if something is wrong.
        .catch(() => undefined);
    };
    look();
    const timer = window.setInterval(look, EVERY_MS);
    window.addEventListener(FINDINGS_CHANGED_EVENT, look);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener(FINDINGS_CHANGED_EVENT, look);
    };
  }, [isReviewer]);
  return open;
}
