import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { FormEvent, ReactNode, RefObject } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, ChevronRight, Loader2, Usb } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { DriveFile, DriveFileState, DriveImport, DriveImportAndFiles, DriveImportPage } from '../api/types';
import { Field, FormError } from '../components/Field';
import { Stations } from '../components/Stations';
import { Tabs } from '../components/Tabs';
import { useAuth } from '../context/AuthContext';
import { useDriveWork } from '../context/DriveWorkContext';
import type { Copied, DriveWork, Source } from '../context/DriveWorkContext';
import { canUseDrives, filesIn, pickFolder } from '../lib/drives';
import { classificationChoices } from '../lib/classification';
import { bytesToSize, formatRelativeTime, formatTimestamp } from '../lib/format';
import { TRANSFER_ROLES, hasRole } from '../lib/roles';
import { asRecord } from '../lib/records';
import { readTransferPolicy } from '../lib/transferPolicy';
import type { TransferPolicy } from '../lib/transferPolicy';

const PAGE_SIZE = 100;
const IMPORTS_PAGE_SIZE = 50;
const TYPING_MS = 300;

const count = (n: number) => n.toLocaleString();
const files = (n: number) => `${count(n)} ${n === 1 ? 'file' : 'files'}`;
const messageOf = (err: unknown, otherwise: string) => (err instanceof Error ? err.message : otherwise);

const STATES: Record<DriveFileState, { label: string; className: string }> = {
  not_checked: { label: 'Not checked', className: 'text-[var(--verdict-suspicious)]' },
  released: { label: 'Released', className: 'text-[var(--verdict-safe)]' },
  held: { label: 'Waits for a reviewer', className: 'text-[var(--verdict-suspicious)]' },
  rejected: { label: 'Rejected', className: 'text-[var(--verdict-critical)]' },
  left_out: { label: 'Left out', className: 'text-[var(--color-muted)]' },
  gone: { label: 'Deleted since', className: 'text-[var(--color-muted)]' },
};
const ORDER = Object.keys(STATES) as DriveFileState[];

export function DrivesPage() {
  const { work, current, copied, problem, open, check, goOn, copy, stop } = useDriveWork();
  const { user } = useAuth();
  const [search, setSearch] = useSearchParams();
  const showsStations = Boolean(user?.is_admin) && search.get('tab') === 'stations';
  const id = search.get('id');
  const [refreshTick, setRefreshTick] = useState(0);
  const title = useRef<HTMLHeadingElement>(null);
  const isWorking = work !== null;

  useEffect(() => {
    if (id) void open(id);
  }, [id, open]);
  // Refresh when returning to the window, or when a drive check/copy finishes.
  const wasWorking = useRef(false);
  useEffect(() => {
    if (wasWorking.current && !isWorking) {
      title.current?.focus();
      setRefreshTick((n) => n + 1);
    }
    wasWorking.current = isWorking;
  }, [isWorking]);
  useEffect(() => {
    if (isWorking) return;
    const refresh = () => {
      setRefreshTick((n) => n + 1);
      if (id) void open(id);
    };
    window.addEventListener('focus', refresh);
    return () => window.removeEventListener('focus', refresh);
  }, [id, isWorking, open]);

  const shown = current?.id === id ? current : null;
  const trouble = problem?.id === id ? problem.text : null;

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] leading-tight">Drives</h1>
      </div>
      {user?.is_admin && (
        <Tabs
          label="Drives"
          tabs={[
            { id: 'check', label: 'Check a drive' },
            { id: 'stations', label: 'Stations' },
          ]}
          selected={showsStations ? 'stations' : 'check'}
          onSelect={(tab) => setSearch(tab === 'stations' ? { tab } : {})}
        />
      )}
      {showsStations && <Stations />}

      {!id && !showsStations && (
        <CheckForm
          onStart={(started, from) => {
            setSearch({ id: started.id });
            void check(started, from);
          }}
        />
      )}
      {id && trouble && (
        <div
          role="alert"
          className="flex gap-2.5 p-3 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-xs text-[var(--verdict-critical)]"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" strokeWidth={1.75} aria-hidden />
          <span className="min-w-0 [overflow-wrap:anywhere]">{trouble}</span>
        </div>
      )}
      {id && !shown && !trouble && (
        <div role="status" className="g-surface p-6 flex justify-center text-[var(--color-muted)]">
          <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-hidden />
          <span className="sr-only">Loading</span>
        </div>
      )}
      {shown && (
        <Import
          drive={shown}
          title={title}
          work={work}
          copied={copied?.id === id ? copied : null}
          onStop={stop}
          onGoOn={() => void goOn(shown)}
          onCopy={(wanted) => void copy(shown, wanted)}
          onLeave={() => setSearch({})}
        />
      )}

      {!showsStations && (
        <Earlier current={id} refreshTick={refreshTick} onOpen={(which) => setSearch({ id: which })} />
      )}
    </div>
  );
}

function NoDrives() {
  return (
    <div className="space-y-1.5 text-xs text-[var(--color-ink-2)]">
      <p className="font-medium text-[var(--color-ink)]">This browser cannot read drives</p>
      <p>
        Open this page in Chrome or Edge, with an address that starts with https. Firefox and Safari do not let a page
        read a folder and write to another.
      </p>
    </div>
  );
}

function CheckForm({ onStart }: { onStart: (started: DriveImport, from: Source) => void }) {
  const { user } = useAuth();
  const definition = user?.classification_definition;
  const choices = useMemo(() => classificationChoices(definition), [definition]);
  const [policies, setPolicies] = useState<TransferPolicy[]>([]);
  const [draft, setDraft] = useState({
    label: '',
    reason: '',
    policy: '',
    source_domain: '',
    target_domain: '',
    classification: '',
    target_classification: '',
  });
  const [source, setSource] = useState<Source | null>(null);
  const [reading, setReading] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const choosePolicy = (policy: TransferPolicy) =>
    setDraft((now) => ({
      ...now,
      policy: policy.name,
      source_domain: policy.source_domain,
      target_domain: policy.target_domain,
    }));
  useEffect(() => {
    apiRequest<unknown>('/api/v4/transfer/policy')
      .then((raw) => {
        const list = Array.isArray(raw) ? raw : asRecord(raw).items;
        const all = Array.isArray(list) ? list.map(readTransferPolicy) : [];
        setPolicies(all);
        if (all[0]) choosePolicy(all[0]);
      })
      .catch((err) => setError(messageOf(err, 'The policies could not be loaded')));
  }, []);

  if (!canUseDrives()) {
    return (
      <section className="g-surface p-5">
        <NoDrives />
      </section>
    );
  }

  const chooseDrive = async () => {
    setError(null);
    try {
      const folder = await pickFolder('gantry-from', 'read');
      if (!folder) return;
      setSource(null);
      setReading(0);
      const found = await filesIn(folder, setReading);
      setSource({ folder, ...found });
    } catch (err) {
      setError(messageOf(err, 'The drive could not be read'));
    } finally {
      setReading(null);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    if (!source) {
      setError('Choose the drive first.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      onStart(await apiRequest<DriveImport>('/api/v4/drive', { method: 'POST', body: draft }), source);
    } catch (err) {
      setError(messageOf(err, 'The import could not be started'));
      setBusy(false);
    }
  };

  const text = (field: keyof typeof draft) => ({
    value: draft[field],
    onChange: (e: { target: { value: string } }) => setDraft({ ...draft, [field]: e.target.value }),
    className: 'g-input',
  });
  const marking = (field: 'classification' | 'target_classification') => (
    <select {...text(field)} required>
      <option value="">Choose a marking</option>
      {choices.options.map((option) => (
        <option key={option}>{option}</option>
      ))}
    </select>
  );
  const size = source?.files.reduce((sum, file) => sum + file.size, 0) ?? 0;

  return (
    <section className="g-surface" aria-labelledby="check-drive">
      <div className="g-panel-header">
        <div>
          <h2 id="check-drive" className="text-[13px] font-semibold text-[var(--color-ink)]">
            Check a drive
          </h2>
        </div>
      </div>
      <form onSubmit={(e) => void submit(e)} className="p-4 space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="What is written on it, or where it is from">
            <input type="text" required maxLength={500} {...text('label')} />
          </Field>
          <Field label="Why the files are needed">
            <input type="text" required maxLength={500} {...text('reason')} />
          </Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
          <Field label="Transfer policy">
            <select
              {...text('policy')}
              onChange={(e) => {
                const policy = policies.find((p) => p.name === e.target.value);
                if (policy) choosePolicy(policy);
              }}
            >
              {policies.map((policy) => (
                <option key={policy.name}>{policy.name}</option>
              ))}
            </select>
          </Field>
          <Field label="From">
            <input type="text" {...text('source_domain')} />
          </Field>
          <Field label="To">
            <input type="text" {...text('target_domain')} />
          </Field>
          <Field label="Marking of the files">{marking('classification')}</Field>
          <Field label="Marking where they go">{marking('target_classification')}</Field>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => void chooseDrive()}
            disabled={reading !== null}
            className={source ? 'g-btn-secondary' : 'g-btn-primary'}
          >
            <Usb className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden />
            {source ? 'Choose another drive' : 'Choose the drive'}
          </button>
          <p role="status" className="min-w-0 text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
            {reading !== null && `Reading the drive, ${files(reading)} so far…`}
            {source &&
              `${source.folder.name}: ${files(source.files.length)}, ${bytesToSize(size)}${
                source.passed.length > 0 ? `. ${count(source.passed.length)} more are only noted, with the reason` : ''
              }`}
          </p>
        </div>
        {source && (
          <button type="submit" disabled={busy || source.files.length === 0} className="g-btn-primary">
            {source.files.length === 0 ? 'There is nothing to check' : `Check ${files(source.files.length)}`}
          </button>
        )}
        <FormError>{error}</FormError>
      </form>
    </section>
  );
}

function Import({
  drive,
  title,
  work,
  copied,
  onStop,
  onGoOn,
  onCopy,
  onLeave,
}: {
  drive: DriveImportAndFiles;
  title: RefObject<HTMLHeadingElement | null>;
  work: DriveWork | null;
  copied: Copied | null;
  onStop: () => void;
  onGoOn: () => void;
  onCopy: (wanted: DriveFile[]) => void;
  onLeave: () => void;
}) {
  const { user } = useAuth();
  const isOwn = drive.username.toLowerCase() === (user?.username ?? '').toLowerCase();
  const isReviewer = Boolean(user?.is_admin) || TRANSFER_ROLES.some(({ role }) => hasRole(user?.roles, role));
  const { counts } = drive;
  const released = drive.files.filter((file) => file.state === 'released');
  const toCopy = released.filter((file) => !file.copied_at);

  return (
    <section className="g-surface overflow-hidden" aria-labelledby="import-title">
      <div className="g-panel-header flex-wrap">
        <div className="min-w-0">
          <h2
            id="import-title"
            ref={title}
            tabIndex={-1}
            className="text-[13px] font-semibold text-[var(--color-ink)] outline-none [overflow-wrap:anywhere]"
          >
            {drive.label}
          </h2>
          <p
            className="text-[11px] text-[var(--color-muted)] [overflow-wrap:anywhere]"
            title={formatTimestamp(drive.started_at)}
          >
            {drive.source_domain} → {drive.target_domain}, {drive.classification} → {drive.target_classification}. Started{' '}
            {drive.visitor ? `at ${drive.visitor.station}` : `by ${drive.username}`} {formatRelativeTime(drive.started_at)}
          </p>
          <p className="text-[11px] text-[var(--color-muted)] [overflow-wrap:anywhere]">
            {drive.visitor?.host && `Visits ${drive.visitor.host}. `}
            {drive.reason}
          </p>
        </div>
        {!work && (
          <button type="button" onClick={onLeave} className="g-btn-secondary h-8">
            Check another drive
          </button>
        )}
      </div>

      <div className="p-4 space-y-4 text-xs text-[var(--color-ink-2)]">
        {work && work.id === drive.id && <Progress work={work} onStop={onStop} />}
        {work && work.id !== drive.id && <p>Another drive is worked on. Wait until that is done.</p>}
        {!work && (
          <>
            {copied && <Outcome copied={copied} />}
            {counts.not_checked > 0 && (
              <div className="flex flex-wrap items-center gap-3">
                <p className="font-medium text-[var(--verdict-suspicious)]">
                  {files(counts.not_checked)} {counts.not_checked === 1 ? 'was' : 'were'} not checked.
                </p>
                {isOwn && canUseDrives() && (
                  <button type="button" onClick={onGoOn} className="g-btn-secondary h-8">
                    Go on with this drive
                  </button>
                )}
              </div>
            )}
            {isOwn && released.length > 0 && !canUseDrives() && <NoDrives />}
            {isOwn && released.length > 0 && canUseDrives() && (
              <div className="flex flex-wrap items-center gap-3">
                {toCopy.length > 0 && (
                  <button type="button" onClick={() => onCopy(toCopy)} className="g-btn-primary">
                    <Usb className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden />
                    Copy {files(toCopy.length)} to another drive
                  </button>
                )}
                {toCopy.length < released.length && (
                  <button type="button" onClick={() => onCopy(released)} className="g-btn-secondary">
                    Copy {released.length === 1 ? 'it' : `all ${files(released.length)}`} to a new drive
                  </button>
                )}
                {toCopy.length > 0 && (
                  <p className="text-[var(--color-muted)]">Put in an empty drive first, and choose it next.</p>
                )}
              </div>
            )}
            {counts.held > 0 && (
              <p>
                {files(counts.held)} {counts.held === 1 ? 'waits' : 'wait'} for a reviewer.{' '}
                {isOwn && `Come back to this import to copy ${counts.held === 1 ? 'it' : 'them'} after the release. `}
                {isReviewer && (
                  <Link to="/transfers" className="font-medium text-[var(--color-accent)] underline">
                    Open the quarantine
                  </Link>
                )}
              </p>
            )}
          </>
        )}
      </div>
      <Files drive={drive} />
    </section>
  );
}

function Progress({ work, onStop }: { work: DriveWork; onStop: () => void }) {
  const percent = work.all === 0 ? 100 : Math.floor((100 * work.done) / work.all);
  const verb = work.what === 'checking' ? 'Checked' : 'Copied and compared';
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-[var(--color-ink)] tabular-nums">
          {verb} {count(work.done)} of {files(work.all)}.{' '}
          <span className="text-[var(--color-muted)]">Leave the drive in, and Gantry open.</span>
        </p>
        <button type="button" onClick={onStop} disabled={work.isStopping} className="g-btn-secondary h-8">
          {work.isStopping ? 'Stopping…' : 'Stop'}
        </button>
      </div>
      <div
        role="progressbar"
        aria-label={work.label}
        aria-valuenow={percent}
        aria-valuemin={0}
        aria-valuemax={100}
        className="h-1.5 rounded-full bg-[var(--color-paper-3)] overflow-hidden"
      >
        <div className="h-full bg-[var(--color-ink)] transition-[width]" style={{ width: `${percent}%` }} />
      </div>
      <span role="status" className="sr-only">
        {verb} {Math.floor(percent / 10) * 10} percent
      </span>
    </div>
  );
}

function Outcome({ copied }: { copied: Copied }) {
  const isFine = copied.failed.length === 0 && !copied.isStopped && copied.folder !== null && copied.unlisted === 0;
  const Icon = isFine ? CheckCircle2 : AlertTriangle;
  const isAll = copied.files === copied.wanted;
  return (
    <div
      role="alert"
      className={`flex gap-2.5 p-3 rounded-[var(--radius-sm)] border ${
        isFine
          ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
          : 'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]'
      }`}
    >
      <Icon className="w-4 h-4 shrink-0" strokeWidth={1.75} aria-hidden />
      <div className="min-w-0 space-y-1.5 [overflow-wrap:anywhere]">
        <p className="font-medium">
          {copied.isStopped && 'Stopped. '}
          {isAll ? files(copied.files) : `${count(copied.files)} of ${files(copied.wanted)}`} copied to {copied.drive}{' '}
          and compared.
        </p>
        {copied.failed.length > 0 && (
          <ul className="space-y-1">
            {copied.failed.slice(0, 20).map((file) => (
              <li key={file.path}>
                {file.path}: {file.why}
              </li>
            ))}
            {copied.failed.length > 20 && <li>… and {files(copied.failed.length - 20)} more</li>}
          </ul>
        )}
        {copied.folder === null && copied.files > 0 && (
          <p>
            Without a signed list, nobody can check {copied.files === 1 ? 'the file' : 'the files'} on this drive. Do not
            pass it on, and copy to an empty drive again.
          </p>
        )}
        {copied.unlisted > 0 && (
          <p>
            Gantry did not check what was on the drive before. A check of the drive will report{' '}
            {copied.unlisted === 1 ? 'it' : 'those files'}.
          </p>
        )}
        {copied.folder && (
          <p className="text-[var(--color-ink-2)]">
            The signed list is in <span className="font-mono">{copied.folder}</span>. Another computer can{' '}
            <Link to="/docs/drives" className="font-medium text-[var(--color-accent)] underline">
              check the drive with it
            </Link>
            . Eject the drive before you take it out.
          </p>
        )}
      </div>
    </div>
  );
}

function Files({ drive }: { drive: DriveImportAndFiles }) {
  const [state, setState] = useState<DriveFileState | null>(null);
  const [most, setMost] = useState(PAGE_SIZE);
  const shown = drive.files.filter((file) => !state || file.state === state);
  const chip = (value: DriveFileState | null, label: string, n: number): ReactNode => (
    <button
      key={label}
      type="button"
      aria-pressed={state === value}
      onClick={() => {
        setState(value);
        setMost(PAGE_SIZE);
      }}
      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[var(--radius-sm)] text-xs cursor-pointer ${
        state === value
          ? 'bg-[var(--color-paper-3)] text-[var(--color-ink)] font-medium'
          : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
      }`}
    >
      {label} <span className="tabular-nums">{count(n)}</span>
    </button>
  );
  return (
    <div className="border-t border-[var(--color-rule)]">
      <div className="px-2 py-2 flex flex-wrap gap-1">
        {chip(null, 'All files', drive.files.length)}
        {ORDER.filter((s) => drive.counts[s] > 0).map((s) => chip(s, STATES[s].label, drive.counts[s]))}
      </div>
      <ul className="divide-y divide-[var(--color-rule)] border-t border-[var(--color-rule)]">
        {shown.slice(0, most).map((file) => (
          <li key={file.path} className="px-4 py-2 flex flex-wrap sm:flex-nowrap items-baseline gap-x-4 gap-y-0.5 text-xs">
            <span className="min-w-0 basis-full sm:basis-auto sm:flex-1 [overflow-wrap:anywhere]">
              <span className="text-[var(--color-ink)]">{file.path}</span>
              {file.copy_to && file.copy_to !== file.path && (
                <span className="text-[var(--color-muted)]"> → {file.copy_to}</span>
              )}
            </span>
            <span className="text-[11px] text-[var(--color-muted)] tabular-nums whitespace-nowrap">
              {bytesToSize(file.size)}
            </span>
            <span className={`sm:w-56 sm:text-right ${STATES[file.state].className}`}>
              {file.transfer_id ? (
                <Link
                  to={`/transfers?id=${encodeURIComponent(file.transfer_id)}`}
                  aria-label={`${STATES[file.state].label}: ${file.path}`}
                  className="hover:underline"
                >
                  {STATES[file.state].label}
                </Link>
              ) : (
                <>
                  {file.state === 'not_checked' && `${STATES.not_checked.label}. `}
                  {file.why}
                </>
              )}
              {file.copied_at && <span className="text-[var(--color-muted)]">, copied</span>}
            </span>
          </li>
        ))}
      </ul>
      {shown.length > most && (
        <div className="px-4 py-3 border-t border-[var(--color-rule)]">
          <button type="button" onClick={() => setMost(most + 5 * PAGE_SIZE)} className="g-btn-secondary h-8">
            Show more
          </button>
          <span className="ml-3 text-[11px] text-[var(--color-muted)]">
            {count(most)} of {files(shown.length)}
          </span>
        </div>
      )}
    </div>
  );
}

const MAX_SERVER_PAGE = 200;

function normalizeImportPage(raw: unknown): DriveImportPage {
  if (Array.isArray(raw)) {
    const items = raw as DriveImport[];
    return {
      items,
      total: items.length,
      searched: items.length,
      offset: 0,
      limit: items.length,
      has_more: false,
      incomplete: false,
    };
  }
  if (typeof raw !== 'object' || raw === null || !Array.isArray((raw as Partial<DriveImportPage>).items)) {
    throw new Error('The server returned an unexpected response for drive imports');
  }
  const page = raw as Partial<DriveImportPage>;
  const items = page.items as DriveImport[];
  const total = typeof page.total === 'number' ? page.total : items.length;
  const searched = typeof page.searched === 'number' ? page.searched : total;
  const offset = typeof page.offset === 'number' ? page.offset : 0;
  const limit = typeof page.limit === 'number' ? page.limit : IMPORTS_PAGE_SIZE;
  const has_more = typeof page.has_more === 'boolean' ? page.has_more : offset + items.length < total;
  const incomplete = Boolean(page.incomplete);
  const unreadable = typeof page.unreadable === 'number' ? page.unreadable : undefined;
  return { items, total, searched, offset, limit, has_more, incomplete, unreadable };
}

async function requestDrivePage(
  q: string,
  offset: number,
  limit: number,
  signal: AbortSignal
): Promise<DriveImportPage> {
  const params = new URLSearchParams({
    limit: String(Math.min(MAX_SERVER_PAGE, Math.max(1, limit))),
    offset: String(offset),
  });
  if (q) params.set('q', q);
  const raw = await apiRequest<DriveImportPage | DriveImport[]>(`/api/v4/drive?${params.toString()}`, { signal });
  return normalizeImportPage(raw);
}

/** Load from offset 0 across as many 200-row server pages as needed to reach `targetCount`. */
async function loadRangeFromStart(
  q: string,
  targetCount: number,
  signal: AbortSignal
): Promise<{
  items: DriveImport[];
  nextOffset: number;
  total: number;
  searched: number;
  hasMore: boolean;
  incomplete: boolean;
  unreadable: number | undefined;
}> {
  const wanted = Math.max(IMPORTS_PAGE_SIZE, targetCount);
  const collected: DriveImport[] = [];
  const seen = new Set<string>();
  let offset = 0;
  let last: DriveImportPage | null = null;
  for (;;) {
    const remaining = Math.max(1, wanted - collected.length);
    const page = await requestDrivePage(q, offset, Math.min(MAX_SERVER_PAGE, remaining), signal);
    last = page;
    for (const row of page.items) {
      if (!seen.has(row.id)) {
        seen.add(row.id);
        collected.push(row);
      }
    }
    offset = page.offset + page.items.length;
    if (!page.has_more || collected.length >= wanted || page.items.length === 0) break;
  }
  return {
    items: collected,
    nextOffset: offset,
    total: last?.total ?? collected.length,
    searched: last?.searched ?? collected.length,
    hasMore: last?.has_more ?? false,
    incomplete: last?.incomplete ?? false,
    unreadable: last?.unreadable,
  };
}

function Earlier({
  current,
  refreshTick,
  onOpen,
}: {
  current: string | null;
  refreshTick: number;
  onOpen: (id: string) => void;
}) {
  const { user } = useAuth();
  const [typed, setTyped] = useState('');
  const [query, setQuery] = useState('');
  const [items, setItems] = useState<DriveImport[]>([]);
  const [nextOffset, setNextOffset] = useState(0);
  const [total, setTotal] = useState(0);
  const [searched, setSearched] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [incomplete, setIncomplete] = useState(false);
  const [unreadable, setUnreadable] = useState<number | undefined>(undefined);
  const [loaded, setLoaded] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [olderError, setOlderError] = useState<string | null>(null);
  const requestSeq = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const itemsRef = useRef<DriveImport[]>(items);
  itemsRef.current = items;

  useEffect(() => {
    const timer = window.setTimeout(() => setQuery(typed.trim()), TYPING_MS);
    return () => window.clearTimeout(timer);
  }, [typed]);

  const fetchPage = useCallback(async (q: string, offset: number, append: boolean, targetCount = IMPORTS_PAGE_SIZE) => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const seq = ++requestSeq.current;
    if (append) {
      setLoadingOlder(true);
      setOlderError(null);
    } else {
      setLoading(true);
      setLoadingOlder(false);
      setError(null);
      setOlderError(null);
    }
    try {
      if (!append) {
        const result = await loadRangeFromStart(q, targetCount, controller.signal);
        if (seq !== requestSeq.current) return;
        setItems(result.items);
        setNextOffset(result.nextOffset);
        setTotal(result.total);
        setSearched(result.searched);
        setHasMore(result.hasMore);
        setIncomplete(result.incomplete);
        setUnreadable(result.unreadable);
        setLoaded(true);
        setError(null);
        return;
      }

      const page = await requestDrivePage(q, offset, IMPORTS_PAGE_SIZE, controller.signal);
      if (seq !== requestSeq.current) return;
      const prev = itemsRef.current;
      const known = new Set(prev.map((row) => row.id));
      const added = page.items.filter((row) => !known.has(row.id));
      const merged = [...prev, ...added];

      // If a new import arrived between pages, the end of the list has fewer rows than `total`.
      // Reload from the start so newly arrived imports appear and counts stay truthful.
      if (!page.has_more && merged.length < page.total) {
        const reloaded = await loadRangeFromStart(q, Math.max(page.total, merged.length), controller.signal);
        if (seq !== requestSeq.current) return;
        setItems(reloaded.items);
        setNextOffset(reloaded.nextOffset);
        setTotal(reloaded.total);
        setSearched(reloaded.searched);
        setHasMore(reloaded.hasMore);
        setIncomplete(reloaded.incomplete);
        setUnreadable(reloaded.unreadable);
        setLoaded(true);
        setError(null);
        return;
      }

      setItems(merged);
      setNextOffset(page.offset + page.items.length);
      setTotal(page.total);
      setSearched(page.searched);
      setHasMore(page.has_more);
      setIncomplete(page.incomplete);
      setUnreadable(page.unreadable);
      setLoaded(true);
      setError(null);
    } catch (err) {
      if (seq !== requestSeq.current || controller.signal.aborted) return;
      if (append) {
        setOlderError(messageOf(err, 'Older imports could not be loaded'));
      } else {
        setItems([]);
        setNextOffset(0);
        setHasMore(false);
        setIncomplete(false);
        setUnreadable(undefined);
        setError(messageOf(err, 'The imports could not be loaded'));
        setLoaded(true);
      }
    } finally {
      if (seq === requestSeq.current) {
        setLoading(false);
        setLoadingOlder(false);
      }
    }
  }, []);

  const prevQuery = useRef(query);
  useEffect(() => {
    const queryChanged = prevQuery.current !== query;
    prevQuery.current = query;
    const targetCount = queryChanged ? IMPORTS_PAGE_SIZE : Math.max(IMPORTS_PAGE_SIZE, itemsRef.current.length);
    void fetchPage(query, 0, false, targetCount);
  }, [query, refreshTick, fetchPage]);

  useEffect(() => () => abortRef.current?.abort(), []);

  // Scanners type the receipt number and press Enter. Open an exact receipt ID immediately.
  const find = (e: FormEvent) => {
    e.preventDefault();
    const text = typed.trim();
    if (/^di-[0-9a-f]{16}$/i.test(text)) {
      onOpen(text.toLowerCase());
      return;
    }
    if (text && text === query && !loading && !error && total === 1 && items.length === 1) {
      onOpen(items[0].id);
      return;
    }
    if (text === query) {
      void fetchPage(text, 0, false, Math.max(IMPORTS_PAGE_SIZE, itemsRef.current.length));
    } else {
      setQuery(text);
    }
  };

  if (loaded && !error && !loading && !incomplete && searched === 0 && !query && !typed.trim()) {
    return null;
  }

  const importsWord = (n: number) => `${count(n)} ${n === 1 ? 'import' : 'imports'}`;
  const matchesWord = (n: number) => `${count(n)} ${n === 1 ? 'match' : 'matches'}`;
  const allShown = !incomplete && !hasMore && items.length >= total;
  const scopeSummary = error
    ? null
    : loading
      ? query
        ? 'Searching imports…'
        : 'Loading imports…'
      : incomplete
        ? query
          ? hasMore || items.length < total
            ? `Showing ${count(items.length)} of ${matchesWord(total)} across ${importsWord(searched)} read (incomplete)`
            : `${matchesWord(total)} across ${importsWord(searched)} read (incomplete)`
          : `Showing ${count(items.length)} of ${importsWord(total)} read (incomplete)`
        : query
          ? total === 0
            ? `0 matches across ${importsWord(searched)} you may see`
            : allShown
              ? `${matchesWord(total)} across ${importsWord(searched)} you may see`
              : `Showing ${count(items.length)} of ${matchesWord(total)} across ${importsWord(searched)} you may see`
          : allShown
            ? `All ${importsWord(total)} you may see`
            : `Showing ${count(items.length)} of ${importsWord(total)} you may see`;

  const inShort = ({ counts }: DriveImport) =>
    [
      files(counts.files),
      counts.not_checked > 0 && `${count(counts.not_checked)} not checked`,
      counts.held > 0 && `${count(counts.held)} waiting`,
      counts.copied > 0 ? `${count(counts.copied)} copied` : counts.released > 0 && 'none copied',
    ]
      .filter(Boolean)
      .join(', ');

  return (
    <section className="g-surface overflow-hidden" aria-labelledby="earlier">
      <div className="g-panel-header flex-wrap gap-2">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 min-w-0">
          <h2 id="earlier" className="text-[13px] font-semibold text-[var(--color-ink)]">
            Earlier imports
          </h2>
          {scopeSummary && (
            <span role="status" className="text-[11px] tabular-nums text-[var(--color-muted)]">
              {scopeSummary}
            </span>
          )}
        </div>
        <form role="search" onSubmit={find}>
          <input
            type="search"
            aria-label="Find an import"
            placeholder="Name, place, or receipt number"
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            className="g-input h-8 w-64 max-w-full text-xs"
          />
        </form>
      </div>
      {!error && incomplete && (
        <div
          role="alert"
          className="px-4 py-2.5 border-b border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] flex items-start gap-2 text-xs text-[var(--verdict-suspicious)]"
        >
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} aria-hidden />
          <span className="min-w-0 [overflow-wrap:anywhere]">
            {typeof unreadable === 'number' && unreadable > 0
              ? `${count(unreadable)} ${unreadable === 1 ? 'import record' : 'import records'} could not be read, so results and totals may be incomplete. Check the server log for the import ${unreadable === 1 ? 'ID' : 'IDs'}.`
              : 'Some import records could not be read, so results and totals may be incomplete. Ask an administrator to check the server log.'}
          </span>
        </div>
      )}
      {error && (
        <div
          role="alert"
          className="p-4 flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]"
        >
          <span className="min-w-0 [overflow-wrap:anywhere]">{error}</span>
          <button
            type="button"
            onClick={() => void fetchPage(query, 0, false, Math.max(IMPORTS_PAGE_SIZE, itemsRef.current.length))}
            className="g-btn-secondary h-8 shrink-0"
          >
            Try again
          </button>
        </div>
      )}
      {!error && loading && items.length === 0 && (
        <div role="status" className="p-6 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
          <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} aria-hidden />
          <span>{query ? 'Searching imports…' : 'Loading imports…'}</span>
        </div>
      )}
      {!error && !loading && items.length === 0 && (
        <p role="status" className="p-6 text-center text-xs text-[var(--color-muted)]">
          {incomplete
            ? query
              ? `No readable import matches "${query}" across ${importsWord(searched)} read. Some records could not be read, so a matching import may exist.`
              : 'No readable imports were returned. Some records could not be read.'
            : query
              ? `No import matches "${query}" across ${importsWord(searched)} you may see.`
              : 'No earlier imports yet.'}
        </p>
      )}
      {items.length > 0 && (
        <ul className="divide-y divide-[var(--color-rule)]">
          {items.map((drive) => (
            <li key={drive.id}>
              <button
                type="button"
                onClick={() => onOpen(drive.id)}
                aria-current={drive.id === current ? 'true' : undefined}
                className="w-full px-4 py-2.5 flex items-center gap-3 text-left cursor-pointer g-row-hover aria-[current]:bg-[var(--color-paper-inset)]"
              >
                <span className="min-w-0 flex-1">
                  <span className="block text-xs font-medium text-[var(--color-ink)] [overflow-wrap:anywhere]">
                    {drive.label}
                  </span>
                  <span className="block text-[11px] text-[var(--color-muted)]">
                    {formatRelativeTime(drive.started_at)}
                    {drive.visitor
                      ? `, at ${drive.visitor.station}`
                      : drive.username !== user?.username && `, by ${drive.username}`}
                  </span>
                </span>
                <span className="text-xs text-right text-[var(--color-muted)] tabular-nums">{inShort(drive)}</span>
                <ChevronRight className="w-3.5 h-3.5 shrink-0 text-[var(--color-muted)]" strokeWidth={1.75} aria-hidden />
              </button>
            </li>
          ))}
        </ul>
      )}
      {!error && !loading && (hasMore || olderError || items.length > IMPORTS_PAGE_SIZE || items.length < total) && (
        <div className="p-3 border-t border-[var(--color-rule)] text-center space-y-1.5 text-[11px]">
          {olderError && (
            <p role="alert" className="text-[var(--verdict-critical)]">
              {olderError}
            </p>
          )}
          {hasMore ? (
            <button
              type="button"
              onClick={() => void fetchPage(query, nextOffset, true)}
              disabled={loading || loadingOlder}
              className="g-btn-secondary h-8 px-3 text-xs"
            >
              {loadingOlder && <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} aria-hidden />}
              {loadingOlder ? 'Loading older imports…' : 'Load older imports'}
            </button>
          ) : incomplete ? (
            <p className="text-[var(--color-muted)]">
              Showing {count(items.length)} readable {query ? 'matching ' : ''}imports (incomplete)
            </p>
          ) : items.length < total ? (
            <button
              type="button"
              onClick={() => void fetchPage(query, 0, false, Math.max(total, items.length))}
              className="g-btn-secondary h-8 px-3 text-xs"
            >
              Refresh list ({count(items.length)} of {count(total)} shown)
            </button>
          ) : (
            <p className="text-[var(--color-muted)]">
              All {count(total)} {query ? 'matching ' : ''}imports are shown
            </p>
          )}
        </div>
      )}
    </section>
  );
}
