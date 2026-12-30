import { useCallback, useSyncExternalStore } from 'react';

/**
 * Texts that somebody has begun to write, by what they are about. They are only kept while the page is open, and nowhere
 * else, because they can say what is in a file.
 */
const drafts = new Map<string, string>();
const listeners = new Set<() => void>();

/** Asks before the page is closed or loaded again with a text that would be lost. */
const askFirst = (event: BeforeUnloadEvent) => event.preventDefault();

function write(key: string, text: string) {
  if (text) drafts.set(key, text);
  else drafts.delete(key);
  const isNeeded = [...drafts.values()].some((it) => it.trim());
  window.removeEventListener('beforeunload', askFirst);
  if (isNeeded) window.addEventListener('beforeunload', askFirst);
  listeners.forEach((tell) => tell());
}

const subscribe = (tell: () => void) => {
  listeners.add(tell);
  return () => void listeners.delete(tell);
};

/** Like `useState('')`, but the text is there again when somebody comes back to the same thing. */
export function useDraft(key: string): [string, (text: string) => void] {
  const text = useSyncExternalStore(subscribe, () => drafts.get(key) ?? '');
  return [text, useCallback((next: string) => write(key, next), [key])];
}

export const forgetDraft = (key: string) => write(key, '');
