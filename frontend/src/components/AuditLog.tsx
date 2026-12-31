import { FilterBar } from './FilterBar';
import { Fragment, useCallback, useEffect, useRef, useState } from 'react';
import { ChevronDown, ChevronRight, Download, Loader2, Lock, RefreshCw, Search } from 'lucide-react';
import { ApiError, apiRequest, systemApi } from '../api/client';
import type { AuditLogEntry } from '../api/types';
import { formatRelativeTime, formatTimestamp, inWords } from '../lib/format';

const PAGE = 50;
const REFRESH_MS = 10_000;
const TYPING_MS = 300;
const HIDDEN = '[hidden]';

/** Only what was refused or went wrong stands out. */
function outcomeClass(outcome: string): string {
  const isBad = ['denied', 'failed', 'failure', 'error', 'blocked', 'rejected'].includes(outcome.toLowerCase());
  return isBad ? 'text-[var(--verdict-critical)]' : 'text-[var(--color-ink-2)]';
}

const ACRONYMS = new Set(['api', 'cdr', 'dlp', 'id', 'ip', 'mfa', 'sha256', 'sid', 'sso', 'url']);

/** `client_ip` → `Client IP`, `is_admin` → `Admin` */
function fieldName(key: string): string {
  const words = key
    .replace(/^is_/, '')
    .split('_')
    .map((word) => (ACRONYMS.has(word) ? word.toUpperCase() : word))
    .join(' ');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function shown(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (Array.isArray(value) && value.every((v) => typeof v !== 'object')) {
    return value.length ? value.join(', ') : '—';
  }
  return typeof value === 'object' ? JSON.stringify(value, null, 1) : String(value);
}

/** Exact, with the time zone: entries are compared with the logs of other systems. */
function exactTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'long',
  }).format(date);
}

/** The outcome is the status that the transfer has now. What somebody did about it can be the bigger news. */
function OutcomeBadge({ entry }: { entry: AuditLogEntry }) {
  const { action, urgent_override: isOverride } = (entry.detail ?? {}) as { action?: unknown; urgent_override?: unknown };
  if (entry.action === 'transfer.review' && action === 'withdraw') return <span>Taken back</span>;
  if (entry.action === 'transfer.review' && action === 'call_off') return <span>Called off</span>;
  return (
    <span className={outcomeClass(entry.outcome)}>
      {inWords(entry.outcome)}
      {isOverride === true && (
        <span className="block font-medium text-[var(--verdict-suspicious)]">Urgent override</span>
      )}
    </span>
  );
}

type Change = { from?: unknown; to?: unknown };

function EntryDetail({ entry }: { entry: AuditLogEntry }) {
  const { changes, ...rest } = entry.detail ?? {};
  const changed = Object.entries((changes ?? {}) as Record<string, Change>);
  const others = Object.entries(rest).filter(([key]) => !changed.some(([field]) => field === key));
  return (
    <div className="space-y-3">
      {changed.length > 0 && (
        <table className="text-[11px] text-left">
          <thead className="text-[var(--color-muted)]">
            <tr>
              <th className="pr-6 pb-1 font-medium">Changed</th>
              <th className="pr-6 pb-1 font-medium">From</th>
              <th className="pb-1 font-medium">To</th>
            </tr>
          </thead>
          <tbody className="font-mono text-[var(--color-ink)] align-top">
            {changed.map(([field, { from, to }]) => (
              <tr key={field}>
                <td className="pr-6 py-0.5">{field}</td>
                {from === HIDDEN && to === HIDDEN ? (
                  <td colSpan={2} className="py-0.5 font-sans text-[var(--color-ink-2)]">
                    Yes, but the values are not recorded
                  </td>
                ) : (
                  <>
                    <td className="pr-6 py-0.5 break-all max-w-xs text-[var(--color-ink-2)]">
                      {shown(from)}
                    </td>
                    <td className="py-0.5 break-all max-w-xs font-semibold">{shown(to)}</td>
                  </>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {changes !== undefined && changed.length === 0 && (
        <p className="text-[11px] text-[var(--color-ink-2)]">Saved without changing a setting.</p>
      )}
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-1 text-[11px]">
        <dt className="text-[var(--color-muted)]">Outcome</dt>
        <dd>{entry.outcome}</dd>
        <dt className="text-[var(--color-muted)]">Time</dt>
        <dd className="tabular-nums">{exactTime(entry.ts)}</dd>
        <dt className="text-[var(--color-muted)]">Entry number</dt>
        <dd className="tabular-nums">{entry.id}</dd>
        {entry.target && (
          <>
            <dt className="text-[var(--color-muted)]">Target</dt>
            <dd className="font-mono break-all">{entry.target}</dd>
          </>
        )}
        {others.map(([key, value]) => (
          <Fragment key={key}>
            <dt className="text-[var(--color-muted)]">{fieldName(key)}</dt>
            <dd className="font-mono break-all whitespace-pre-wrap max-h-48 overflow-y-auto">
              {shown(value)}
            </dd>
          </Fragment>
        ))}
      </dl>
    </div>
  );
}

/** The security audit log, newest first, for administrators and auditors. */
export function AuditLog() {
  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [total, setTotal] = useState(0);
  /** Written since the list was put together. Shown when asked for, so that rows stay in place. */
  const [waiting, setWaiting] = useState<{ page: AuditLogEntry[]; total: number } | null>(null);
  const [typed, setTyped] = useState('');
  const [filter, setFilter] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [downloadFilter, setDownloadFilter] = useState<string | null>(null);
  const downloading = downloadFilter !== null;
  const [error, setError] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [refused, setRefused] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [olderError, setOlderError] = useState<string | null>(null);
  const [olderNote, setOlderNote] = useState('');
  const [open, setOpen] = useState<Set<number>>(new Set());
  const endRef = useRef<HTMLParagraphElement>(null);
  const moveFocusToEnd = useRef(false);
  // An answer to an earlier filter, or for a list that was replaced, must not be used.
  const now = useRef({ filter, entries });
  now.current = { filter, entries };

  const fetchPage = useCallback(
    (offset: number) =>
      systemApi.audit({
        limit: PAGE,
        offset,
        text: filter || undefined,
      }),
    [filter]
  );

  const showNewest = useCallback((page: AuditLogEntry[], newTotal: number) => {
    setEntries((before) => {
      const known = new Set(before.map((e) => e.id));
      // If all of them are new, some may be missing in between. Then start again.
      if (!page.some((e) => known.has(e.id))) return page;
      return [...page.filter((e) => !known.has(e.id)), ...before];
    });
    setTotal(newTotal);
    setWaiting(null);
  }, []);

  const loadNewest = useCallback(
    async (atOnce: boolean) => {
      try {
        const answer = await fetchPage(0);
        if (now.current.filter !== filter) return;
        const page = answer?.items ?? [];
        const newTotal = answer?.total ?? page.length;
        const shownNow = now.current.entries;
        if (atOnce || shownNow.length === 0) showNewest(page, newTotal);
        else if (page.length > 0 && page[0].id > shownNow[0].id) setWaiting({ page, total: newTotal });
        setLoaded(true);
        setError(null);
        setRefused(false);
      } catch (err) {
        if (now.current.filter !== filter) return;
        setRefused(err instanceof ApiError && err.statusCode === 403);
        setError(err instanceof Error ? err.message : 'Unable to load security audit log');
      }
    },
    [fetchPage, filter, showNewest]
  );

  useEffect(() => {
    setEntries([]);
    setWaiting(null);
    setLoaded(false);
    setError(null);
    setOlderError(null);
    setOlderNote('');
    now.current.entries = [];
    void loadNewest(true);
    const id = window.setInterval(() => void loadNewest(false), REFRESH_MS);
    return () => window.clearInterval(id);
  }, [loadNewest]);

  useEffect(() => {
    const id = window.setTimeout(() => setFilter(typed.trim()), TYPING_MS);
    return () => window.clearTimeout(id);
  }, [typed]);

  // The button that was used to load the last entries is gone.
  useEffect(() => {
    if (moveFocusToEnd.current) endRef.current?.focus();
    moveFocusToEnd.current = false;
  }, [entries]);

  const refresh = async () => {
    setRefreshing(true);
    await loadNewest(true);
    setRefreshing(false);
  };

  const loadOlder = async () => {
    const oldest = entries[entries.length - 1]?.id;
    setLoadingOlder(true);
    setOlderError(null);
    try {
      // Entries that were written in the meantime move the older ones further down.
      let offset = entries.length + (waiting ? waiting.total - total : 0);
      for (;;) {
        const answer = await fetchPage(offset);
        const { filter: filterNow, entries: shownNow } = now.current;
        if (filterNow !== filter || shownNow[shownNow.length - 1]?.id !== oldest) return;
        const page = answer?.items ?? [];
        const older = page.filter((e) => e.id < oldest);
        if (older.length === 0 && page.length > 0) {
          offset += page.length;
          continue;
        }
        setEntries([...shownNow, ...older]);
        setOlderNote(`${older.length} older entries added.`);
        moveFocusToEnd.current = true;
        return;
      }
    } catch (err) {
      if (now.current.filter !== filter) return;
      setOlderError(err instanceof Error ? err.message : 'Unable to load older entries');
    } finally {
      setLoadingOlder(false);
    }
  };

  const toggle = (id: number) =>
    setOpen((was) => {
      const next = new Set(was);
      if (!next.delete(id)) next.add(id);
      return next;
    });

  /** All entries as one spreadsheet, for whoever has to show what happened. */
  const download = async () => {
    setDownloadFilter(filter);
    setDownloadError(null);
    try {
      const parts: string[] = [];
      let after: number | null = null;
      do {
        const page: { payload: string; next_after_id: number | null } = await apiRequest(
          `/api/v4/system/audit/export?format=csv${filter ? `&text=${encodeURIComponent(filter)}` : ''}${
            after === null ? '' : `&after_id=${after}`
          }`
        );
        // Each part starts with the names of the columns.
        parts.push(parts.length ? page.payload.slice(page.payload.indexOf('\n') + 1) : page.payload);
        after = page.next_after_id;
      } while (after !== null);
      const url = URL.createObjectURL(new Blob(parts, { type: 'text/csv' }));
      const link = document.createElement('a');
      link.href = url;
      link.download = `gantry-audit-log-${new Date().toISOString().slice(0, 10)}.csv`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setDownloadError(`The audit log was not downloaded: ${err instanceof Error ? err.message : 'no answer'}`);
    } finally {
      setDownloadFilter(null);
    }
  };

  const isAll = entries.length >= total;
  const about = filter ? ` with "${filter}"` : '';
  const newCount = waiting ? waiting.total - total : 0;

  return (
    <section className="g-surface overflow-hidden">
      <div className="g-panel-header flex-wrap">
        <div className="flex flex-wrap items-center gap-x-2">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">Security audit log</h2>
          {loaded && !refused && (
            <span className="text-[11px] tabular-nums text-[var(--color-muted)]">
              {isAll
                ? `${total.toLocaleString()}${about}`
                : `Newest ${entries.length.toLocaleString()} of ${total.toLocaleString()}${about}`}
            </span>
          )}
        </div>

        {!refused && (
          <FilterBar
            choices={[{
              label: downloading ? 'Table' : 'CSV and table',
              value: filter,
              clear: () => { setTyped(''); setFilter(''); },
            }]}
          >
            <form
              onSubmit={(e) => {
                e.preventDefault();
                setFilter(typed.trim());
              }}
              className="relative"
            >
              <Search
                className="w-3 h-3 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--color-muted)] pointer-events-none"
                strokeWidth={1.75}
              />
              <input
                type="text"
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
                placeholder="Person, partner, file, or action"
                className="g-input g-search pl-8 text-xs"
                aria-label="Show entries with"
              />
            </form>
            <button
              type="button"
              onClick={() => void download()}
              disabled={downloading}
              className="g-btn-secondary"
            >
              {downloading ? (
                <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
              ) : (
                <Download className="w-3 h-3" strokeWidth={1.75} />
              )}
              Download CSV
            </button>
            <button
              type="button"
              onClick={() => void refresh()}
              disabled={refreshing}
              className="g-btn-secondary"
            >
              <RefreshCw
                className={`w-3 h-3 ${refreshing ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              Refresh
            </button>
          </FilterBar>
        )}
      </div>

      {downloading && (
        <p role="status" className="px-4 py-2 text-xs [overflow-wrap:anywhere]">
          {downloadFilter ? `Downloading CSV with "${downloadFilter}".` : 'Downloading CSV with all entries.'}
        </p>
      )}

      {refused ? (
        <div className="p-5 flex items-center gap-2.5 text-xs text-[var(--color-muted)]">
          <Lock className="w-4 h-4 shrink-0" strokeWidth={1.75} />
          <span>
            Reading the audit log needs the highest clearance as well as the auditor role, because
            entries can name files of any classification.
          </span>
        </div>
      ) : (
        <>
          {[error, downloadError].map(
            (problem, i) =>
              problem && (
                <div key={i} role="alert" className="px-4 py-3 text-xs text-[var(--verdict-critical)]">
                  {problem}
                </div>
              )
          )}
          {waiting && newCount > 0 && (
            <button
              type="button"
              onClick={() => showNewest(waiting.page, waiting.total)}
              className="w-full px-4 py-2 border-b border-[var(--color-rule)] bg-[var(--color-paper-inset)] text-[11px] font-semibold text-[var(--color-ink)] cursor-pointer"
            >
              {newCount === 1 ? 'Show 1 new entry' : `Show ${newCount.toLocaleString()} new entries`}
            </button>
          )}
          <div className="overflow-x-auto">
            <table className="g-list w-full table-fixed sm:table-auto sm:min-w-[620px] text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                  <th className="pl-4 pr-1 py-2 w-9">
                    <span className="sr-only">Details</span>
                  </th>
                  <th className="px-2 py-2 font-medium w-24 sm:w-auto">Time</th>
                  <th className="px-2 xl:px-4 py-2 font-medium">Actor</th>
                  <th className="px-2 xl:px-4 py-2 font-medium">Action</th>
                  <th className="hidden sm:table-cell px-2 xl:px-4 py-2 font-medium">Target</th>
                  <th className="hidden sm:table-cell px-2 xl:px-4 py-2 font-medium text-right">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-rule)]">
                {entries.map((entry) => {
                  const isOpen = open.has(entry.id);
                  return (
                    <Fragment key={entry.id}>
                      <tr
                        className="g-row-hover cursor-pointer"
                        onClick={() => {
                          // Somebody who marks text to copy it does not want to open the row.
                          if (!window.getSelection()?.toString()) toggle(entry.id);
                        }}
                      >
                        <td className="pl-4 pr-1 py-2 align-middle">
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              toggle(entry.id);
                            }}
                            aria-expanded={isOpen}
                            aria-label={`Details of ${entry.action}, entry ${entry.id}`}
                            className="flex text-[var(--color-muted)] hover:text-[var(--color-ink)] cursor-pointer"
                          >
                            {isOpen ? (
                              <ChevronDown className="w-3.5 h-3.5" strokeWidth={1.75} />
                            ) : (
                              <ChevronRight className="w-3.5 h-3.5" strokeWidth={1.75} />
                            )}
                          </button>
                        </td>
                        <td
                          className="px-2 py-2 align-middle text-[11px] tabular-nums text-[var(--color-ink-2)] xl:whitespace-nowrap"
                          title={formatRelativeTime(entry.ts)}
                        >
                          {formatTimestamp(entry.ts)}
                          <span className="sm:hidden block mt-1 text-xs font-medium">
                            <OutcomeBadge entry={entry} />
                          </span>
                        </td>
                        <td className="px-2 xl:px-4 py-2 align-middle font-semibold text-[var(--color-ink)] [overflow-wrap:anywhere] xl:whitespace-nowrap">
                          {entry.actor || 'system'}
                        </td>
                        <td className="px-2 xl:px-4 py-2 align-middle xl:whitespace-nowrap">
                          <span className="text-[var(--color-ink)] [overflow-wrap:anywhere]">{entry.action}</span>
                        </td>
                        <td
                          className="hidden sm:table-cell px-2 xl:px-4 py-2 align-middle font-mono text-[11px] text-[var(--color-ink-2)] max-w-xs truncate"
                          title={entry.target || undefined}
                        >
                          {entry.target}
                        </td>
                        <td className="hidden sm:table-cell px-2 xl:px-4 py-2 align-middle text-right whitespace-nowrap">
                          <OutcomeBadge entry={entry} />
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-[var(--color-paper-inset)]">
                          <td />
                          <td colSpan={5} className="px-2 py-3">
                            <EntryDetail entry={entry} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
                {entries.length === 0 && !error && (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-[var(--color-muted)]">
                      {!loaded && 'Loading entries…'}
                      {loaded && (filter ? `No entries${about}.` : 'No entries yet.')}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {entries.length > 0 && (!isAll || entries.length > PAGE) && (
            <div className="p-3 border-t border-[var(--color-rule)] text-center text-[11px]">
              {olderError && (
                <p role="alert" className="mb-2 text-[var(--verdict-critical)]">
                  {olderError}
                </p>
              )}
              {isAll ? (
                <p ref={endRef} tabIndex={-1} className="text-[var(--color-muted)] outline-none">
                  All {total.toLocaleString()} entries are shown
                </p>
              ) : (
                <button
                  type="button"
                  onClick={() => void loadOlder()}
                  disabled={loadingOlder}
                  className="g-btn-secondary px-3"
                >
                  {loadingOlder && <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />}
                  Load older entries
                </button>
              )}
            </div>
          )}
          <p role="status" className="sr-only">
            {olderNote}
          </p>
        </>
      )}
    </section>
  );
}
