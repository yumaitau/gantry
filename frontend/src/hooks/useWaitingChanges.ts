import { useEffect, useState } from 'react';
import { changesApi } from '../api/client';

const EVERY_MS = 60_000;
/** Fired when somebody decided about a change. */
export const CHANGES_DECIDED_EVENT = 'gantry:change-decided';

/** How many changes to the rules wait for this administrator. */
export function useWaitingChanges(isOn: boolean): number {
  const [waiting, setWaiting] = useState(0);
  useEffect(() => {
    if (!isOn) return undefined;
    const look = () => {
      changesApi
        .list()
        .then((found) => setWaiting(found.for_me))
        // The page itself says if something is wrong.
        .catch(() => undefined);
    };
    look();
    const timer = window.setInterval(look, EVERY_MS);
    window.addEventListener(CHANGES_DECIDED_EVENT, look);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener(CHANGES_DECIDED_EVENT, look);
    };
  }, [isOn]);
  return waiting;
}
