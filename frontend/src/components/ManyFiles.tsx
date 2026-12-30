import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Loader2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { Passage } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { FINDINGS_CHANGED_EVENT } from '../hooks/useOpenFindings';
import { formatTimestamp } from '../lib/format';
import { Field, FormError } from './Field';

interface Entry {
  id: number;
  username: string;
  since: string;
  found_at: string;
  last_at: string;
  files: number;
  reviewed_by: string | null;
  reviewed_at: string | null;
  note: string | null;
}

interface Overview {
  limit: number;
  hours: number;
  holds: boolean;
  items: Entry[];
}

type SentOut = Entry & { passages: Passage[]; withheld: number };

const HOW: Record<string, string> = { transfer: 'transfer', mail: 'mail', share: 'link' };
const files = (n: number) => `${n.toLocaleString()} ${n === 1 ? 'file' : 'files'}`;

/** Who got how many, the most first. */
function byReceiver(passages: Passage[]): Array<[string, number]> {
  const counts = new Map<string, number>();
  for (const { receiver } of passages) counts.set(receiver || 'somebody', (counts.get(receiver || 'somebody') ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1]);
}

/** The files, and the question what it was. */
function Details({ entry, onDone }: { entry: Entry; onDone: () => void }) {
  const { user } = useAuth();
  const [sent, setSent] = useState<SentOut | null>(null);
  const [note, setNote] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [isBusy, setIsBusy] = useState(false);
  const path = `/api/v4/look-back/many-files/${entry.id}`;
  useEffect(() => {
    apiRequest<SentOut>(path)
      .then(setSent)
      .catch((err: unknown) => setError(err instanceof Error ? err.message : 'The files could not be loaded'));
  }, [path]);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setIsBusy(true);
    setError(null);
    try {
      await apiRequest<unknown>(path, { method: 'POST', body: { note } });
      window.dispatchEvent(new Event(FINDINGS_CHANGED_EVENT));
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'That could not be saved');
      setIsBusy(false);
    }
  };

  const isOwn = user?.username.toLowerCase() === entry.username.toLowerCase();
  return (
    <div className="space-y-3 pt-2 text-xs">
      {!sent && !error && (
        <p className="flex items-center gap-2 text-[var(--color-muted)]">
          <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} /> Loading the files…
        </p>
      )}
      {sent && (
        <>
          <p className="text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
            To {byReceiver(sent.passages).slice(0, 10).map(([who, n]) => `${who} (${n.toLocaleString()})`).join(', ') || 'nobody that you may see'}
          </p>
          {sent.withheld > 0 && (
            <p className="font-medium text-[var(--verdict-suspicious)]">
              {files(sent.withheld)} {sent.withheld === 1 ? 'is' : 'are'} marked higher than your clearance.
            </p>
          )}
          <div className="max-h-72 overflow-auto border border-[var(--color-rule)] rounded-[var(--radius-sm)]" tabIndex={0} role="region" aria-label={`Files that ${entry.username} sent out`}>
            <table className="w-full min-w-[520px] text-left border-collapse">
              <thead className="border-b border-[var(--color-rule)] text-[11px] text-[var(--color-muted)]">
                <tr>
                  {['File', 'To', 'Marking', 'When'].map((it) => (
                    <th key={it} scope="col" className="px-3 py-1.5 font-medium">{it}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-rule)]">
                {sent.passages.map((it, n) => (
                  <tr key={n}>
                    <td className="px-3 py-1.5 [overflow-wrap:anywhere]">{it.name}</td>
                    <td className="px-3 py-1.5 [overflow-wrap:anywhere]">{it.receiver || 'somebody'}, by {HOW[it.channel] ?? it.channel}</td>
                    <td className="px-3 py-1.5 whitespace-nowrap">{it.classification}</td>
                    <td className="px-3 py-1.5 whitespace-nowrap">{formatTimestamp(it.at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {!entry.reviewed_at && isOwn && <p>These are your own files, so somebody else has to look into it.</p>}
      {!entry.reviewed_at && !isOwn && (
        <form onSubmit={(e) => void save(e)} className="space-y-2">
          <Field label="What it was" hint="For example: end of the harbour project, agreed with the project lead. Counting begins again after this.">
            <textarea required rows={2} value={note} onChange={(e) => setNote(e.target.value)} className="g-textarea text-xs" />
          </Field>
          <button type="submit" disabled={isBusy || !note.trim()} className="g-btn-primary">
            I have looked into it
          </button>
          <p className="text-[var(--color-muted)]">
            If it is not right, an administrator turns off the account under Users. That ends its links too.
          </p>
        </form>
      )}
      <FormError>{error}</FormError>
    </div>
  );
}

/** People who sent out many files in a short time. */
export function ManyFiles() {
  const [found, setFound] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(() => {
    apiRequest<Overview>('/api/v4/look-back/many-files')
      .then((it) => {
        setFound(it);
        setError(null);
      })
      .catch((err: unknown) => setError(err instanceof Error ? err.message : 'This could not be loaded'));
  }, []);
  useEffect(() => {
    load();
    const timer = window.setInterval(load, 30_000);
    return () => window.clearInterval(timer);
  }, [load]);
  if (!found) return error ? <FormError>{error}</FormError> : null;
  const { limit, hours, holds, items } = found;
  const isOver = (entry: Entry) => entry.reviewed_at !== null;
  const row = (entry: Entry) => (
    <li key={entry.id} className="px-4 py-3">
      <details>
        <summary className="cursor-pointer text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
          <span className={`font-medium ${isOver(entry) ? 'text-[var(--color-ink)]' : 'text-[var(--verdict-critical)]'}`}>
            {entry.username} sent out {files(entry.files)}
          </span>{' '}
          between {formatTimestamp(entry.since)} and {formatTimestamp(entry.last_at)}
          {isOver(entry) && `. ${entry.reviewed_by}, ${formatTimestamp(entry.reviewed_at ?? '')}: ${entry.note}`}
        </summary>
        <Details key={entry.reviewed_at ?? 'open'} entry={entry} onDone={load} />
      </details>
    </li>
  );
  const over = items.filter(isOver);
  const open = items.filter((it) => !isOver(it));
  return (
    <section className="g-surface overflow-hidden" aria-labelledby="many-files">
      <div className="g-panel-header">
        <h2 id="many-files" className="text-[13px] font-semibold text-[var(--color-ink)]">
          Many files from one person
        </h2>
      </div>
      <p className="px-4 py-3 text-xs text-[var(--color-ink-2)]">
        {limit === 0
          ? 'Gantry is set not to watch this (GANTRY_MANY_FILES is 0).'
          : `Gantry says when somebody sends out ${files(limit)} or more in ${hours} hours. An archive counts as the files in it. ${
              holds ? 'Further files of theirs wait for a reviewer until somebody has looked into it.' : 'Nothing is held because of that.'
            }`}
        {limit > 0 && open.length === 0 && ' Nobody has, or somebody has looked into it.'}
      </p>
      {open.length > 0 && <ul className="border-t border-[var(--color-rule)] divide-y divide-[var(--color-rule)]">{open.map(row)}</ul>}
      {over.length > 0 && (
        <details className="border-t border-[var(--color-rule)]">
          <summary className="px-4 py-3 text-xs cursor-pointer">Looked into ({over.length.toLocaleString()})</summary>
          <ul className="divide-y divide-[var(--color-rule)]">{over.map(row)}</ul>
        </details>
      )}
    </section>
  );
}
