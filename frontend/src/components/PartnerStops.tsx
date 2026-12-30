import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Ban } from 'lucide-react';
import { ApiError, apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { formatTimestamp } from '../lib/format';
import { BusyButton } from './BusyButton';
import { CheckField, Field, FormError } from './Field';

interface Stop {
  id: string;
  name: string;
  words: string[];
  mail_domains: string[];
  reason: string;
  stopped_by: string;
  stopped_at: string;
  ended_by: string | null;
  ended_at: string | null;
  end_note: string | null;
}

interface Reach {
  /** By the name on them */
  links: Record<string, number>;
  other_names: string[];
  /** Links whose marking the reader may not see */
  withheld: number;
  folders: number;
  /** Only for administrators */
  folder_names: string[];
  waiting: number;
  transfers: number;
}

const PATH = '/api/v4/partners/stops';
const messageOf = (err: unknown) => (err instanceof Error ? err.message : 'The server did not answer');
const listOf = (text: string) => text.split(',').map((it) => it.trim()).filter(Boolean);
const count = (n: number, one: string, many: string) => `${n === 0 ? 'no' : n.toLocaleString()} ${n === 1 ? one : many}`;

function WhatItStops({ reach }: { reach: Reach }) {
  const names = Object.entries(reach.links);
  const links = names.reduce((sum, [, n]) => sum + n, 0);
  return (
    <div className="space-y-1.5 text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
      <p className="font-medium text-[var(--color-ink)]">
        This stops {count(links, 'link', 'links')} that would work now,{' '}
        {count(reach.folders, 'watched folder', 'watched folders')}, and{' '}
        {count(reach.waiting, 'transfer or mail that waits', 'transfers and mails that wait')}, and everything new.
      </p>
      {names.length > 0 && <p>Links for: {names.map(([name, n]) => `${name} (${n.toLocaleString()})`).join(', ')}</p>}
      {reach.folder_names.length > 0 && <p>Folders: {reach.folder_names.join(', ')}</p>}
      {reach.withheld > 0 && (
        <p>
          {count(reach.withheld, 'link is', 'links are')} marked above your clearance, and not in these numbers. The stop counts for them too.
        </p>
      )}
      <p>
        In the last 30 days, {count(reach.transfers, 'transfer or mail', 'transfers and mails')} had one of these names. If that
        is far too many, the words mean others too.
      </p>
      {reach.other_names.length > 0 && (
        <details>
          <summary className="cursor-pointer">
            Links that go on, for {count(reach.other_names.length, 'other name', 'other names')}. Is the partner among them?
          </summary>
          <p className="pt-1">{reach.other_names.join(', ')}</p>
        </details>
      )}
    </div>
  );
}

function StopForm({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const toast = useToast();
  const [name, setName] = useState('');
  /** `null` while it follows the name */
  const [words, setWords] = useState<string | null>(null);
  const [domains, setDomains] = useState('');
  const [reason, setReason] = useState('');
  const [reach, setReach] = useState<Reach | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isBusy, setIsBusy] = useState(false);
  // A name can have a comma, as in `Harbour Pilots, Inc.`, and `Inc.` would stop many others.
  const wanted = JSON.stringify({
    words: words === null ? [name.trim()].filter(Boolean) : listOf(words),
    mail_domains: listOf(domains),
  });

  useEffect(() => {
    const ask = JSON.parse(wanted) as { words: string[]; mail_domains: string[] };
    setReach(null);
    setProblem(null);
    if (ask.words.length + ask.mail_domains.length === 0) return;
    let isWanted = true;
    const timer = window.setTimeout(() => {
      apiRequest<Reach>(`${PATH}/preview`, { method: 'POST', body: ask }).then(
        (it) => isWanted && setReach(it),
        (err: unknown) => isWanted && setProblem(messageOf(err))
      );
    }, 500);
    return () => {
      isWanted = false;
      window.clearTimeout(timer);
    };
  }, [wanted]);

  const save = async (event: FormEvent) => {
    event.preventDefault();
    setIsBusy(true);
    setError(null);
    try {
      const ask = JSON.parse(wanted) as object;
      await apiRequest<unknown>(PATH, { method: 'POST', body: { ...ask, name, reason } });
      toast.success(`Everything to and from ${name.trim()} is stopped.`);
      onDone();
    } catch (err) {
      setError(messageOf(err));
      setIsBusy(false);
    }
  };

  return (
    <form onSubmit={(e) => void save(e)} className="px-4 py-3 space-y-3">
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3">
        <Field label="Partner">
          <input required autoFocus maxLength={128} value={name} onChange={(e) => setName(e.target.value)} className="g-input text-xs" />
        </Field>
        <Field label="Words in their name" hint="With commas between them. Whatever has one of them in the name is stopped.">
          <input value={words ?? name} onChange={(e) => setWords(e.target.value)} className="g-input text-xs" />
        </Field>
        <Field label="Their mail domains" hint="With commas between them, such as partner.example. Domains under them count too.">
          <input value={domains} onChange={(e) => setDomains(e.target.value)} className="g-input text-xs" />
        </Field>
      </div>
      <Field label="Why" hint="Reviewers see this, and it is in the audit log. The partner does not see it.">
        <textarea required rows={2} maxLength={2000} value={reason} onChange={(e) => setReason(e.target.value)} className="g-textarea text-xs" />
      </Field>
      <div role="status">
        {reach && <WhatItStops reach={reach} />}
        {problem && <p className="text-xs text-[var(--verdict-suspicious)]">{problem}</p>}
      </div>
      <FormError>{error}</FormError>
      <div className="flex gap-2">
        <BusyButton type="submit" isBusy={isBusy} className="g-btn-danger">
          <Ban className="w-3.5 h-3.5" strokeWidth={1.75} /> Stop everything now
        </BusyButton>
        <button type="button" onClick={onCancel} className="g-btn-ghost">
          Cancel
        </button>
      </div>
    </form>
  );
}

function EndForm({ stop, onDone, onCancel }: { stop: Stop; onDone: () => void; onCancel: () => void }) {
  const toast = useToast();
  const [note, setNote] = useState('');
  const [endLinks, setEndLinks] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [isBusy, setIsBusy] = useState(false);
  const save = async (event: FormEvent) => {
    event.preventDefault();
    setIsBusy(true);
    setError(null);
    try {
      const { links_ended: ended, still_stopped_by: still } = await apiRequest<{
        links_ended: number;
        still_stopped_by: string | null;
      }>(`${PATH}/${stop.id}/end`, {
        method: 'POST',
        body: { note, end_links: endLinks },
      });
      const links = ended > 0 ? ` Links ended: ${ended.toLocaleString()}.` : '';
      if (still) toast.error(`This stop has ended, but the one for ${still} still counts for them.${links}`);
      else toast.success(`${stop.name} can send and get files again.${links}`);
      onDone();
    } catch (err) {
      // A second administrator has to agree first. The page of the changes says so.
      if (err instanceof ApiError && err.statusCode === 202) return onDone();
      setError(messageOf(err));
      setIsBusy(false);
    }
  };
  return (
    <form onSubmit={(e) => void save(e)} className="space-y-3 pt-2">
      <Field label="Why they may come back" hint="For example: new passwords since Sunday, confirmed by telephone.">
        <textarea required autoFocus rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} className="g-textarea text-xs" />
      </Field>
      <CheckField
        label="End their links from before"
        hint="Whoever had the partner's mailbox has these links too. Without this, they work again until they expire."
        checked={endLinks}
        onChange={setEndLinks}
      />
      <FormError>{error}</FormError>
      <div className="flex gap-2">
        <BusyButton type="submit" isBusy={isBusy} disabled={!note.trim()} className="g-btn-primary">
          Let them back in
        </BusyButton>
        <button type="button" onClick={onCancel} className="g-btn-ghost">
          Cancel
        </button>
      </div>
    </form>
  );
}

/** Stop everything to and from a partner in one place, and let them back in. */
export function PartnerStops({ onChanged, onReport }: { onChanged: () => void; onReport?: (partner: string) => void }) {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const canStop = isAdmin || (user?.roles ?? []).some((role) => role.toLowerCase() === 'approver');
  const canSee = canStop || (user?.roles ?? []).some((role) => role.toLowerCase() === 'auditor');
  const [stops, setStops] = useState<Stop[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [isAsking, setIsAsking] = useState(false);
  const [ending, setEnding] = useState<string | null>(null);
  const load = useCallback(() => {
    if (!canSee) return;
    apiRequest<Stop[]>(PATH).then(
      (it) => {
        setStops(it);
        setError(null);
      },
      (err: unknown) => setError(messageOf(err))
    );
  }, [canSee]);
  useEffect(load, [load]);
  if (!canSee) return null;
  const done = () => {
    setIsAsking(false);
    setEnding(null);
    load();
    onChanged();
  };
  const open = stops.filter((it) => !it.ended_at);
  const over = stops.filter((it) => it.ended_at);
  const meant = (it: Stop) => [...it.words.map((word) => `"${word}"`), ...it.mail_domains].join(', ');
  return (
    <section className="g-surface overflow-hidden" aria-labelledby="partner-stops">
      <div className="g-panel-header flex-wrap">
        <h2 id="partner-stops" className="text-[13px] font-semibold text-[var(--color-ink)]">
          Stopped partners
        </h2>
        {canStop && !isAsking && (
          <button type="button" onClick={() => setIsAsking(true)} className="g-btn-secondary h-7 px-2.5 text-[11px]">
            <Ban className="w-3 h-3" strokeWidth={1.75} /> Stop a partner
          </button>
        )}
      </div>
      {open.length === 0 && !isAsking && (
        <p className="px-4 py-3 text-xs text-[var(--color-ink-2)]">
          None. If a partner tells you that somebody else reads their mail, stop everything to and from them here. Nothing is
          deleted by that.
        </p>
      )}
      {error && (
        <div className="px-4 py-3">
          <FormError>{error}</FormError>
        </div>
      )}
      {isAsking && <StopForm onDone={done} onCancel={() => setIsAsking(false)} />}
      {open.length > 0 && (
        <ul className={`divide-y divide-[var(--color-rule)] ${isAsking ? 'border-t border-[var(--color-rule)]' : ''}`}>
          {open.map((it) => (
            <li key={it.id} className="px-4 py-3 space-y-1.5 text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
              <p>
                <span className="font-medium text-[var(--verdict-critical)]">{it.name} is stopped</span> since{' '}
                {formatTimestamp(it.stopped_at)}, by {it.stopped_by}: {it.reason}
              </p>
              <p className="text-[var(--color-muted)]">Recognised by {meant(it)}</p>
              {ending === it.id ? (
                <EndForm stop={it} onDone={done} onCancel={() => setEnding(null)} />
              ) : (
                <div className="flex flex-wrap gap-2 pt-1">
                  {onReport && (
                    <button type="button" onClick={() => onReport(it.words[0] ?? it.name)} className="g-btn-secondary h-7 px-2.5 text-[11px]">
                      What they got
                    </button>
                  )}
                  {isAdmin ? (
                    <button type="button" onClick={() => setEnding(it.id)} className="g-btn-secondary h-7 px-2.5 text-[11px]">
                      Let them back in
                    </button>
                  ) : (
                    <span className="self-center text-[var(--color-muted)]">An administrator can let them back in.</span>
                  )}
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {over.length > 0 && (
        <details className="border-t border-[var(--color-rule)]">
          <summary className="px-4 py-3 text-xs cursor-pointer">Before ({over.length.toLocaleString()})</summary>
          <ul className="divide-y divide-[var(--color-rule)]">
            {over.map((it) => (
              <li key={it.id} className="px-4 py-3 text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
                {it.name}, stopped {formatTimestamp(it.stopped_at)} by {it.stopped_by}: {it.reason}. Back since{' '}
                {formatTimestamp(it.ended_at ?? '')}, by {it.ended_by}: {it.end_note}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
