import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, ChevronRight, Loader2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { CheckedTransfer, LogCheck, LogCheckInShort, LogChecks as Overview, ShownTransfer } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { formatTimestamp, inWords } from '../lib/format';
import { holdReasons } from '../lib/holdReasons';
import { Field, FormError } from './Field';
import { Modal } from './Modal';

const count = (n: number) => n.toLocaleString();
const transfers = (n: number) => `${count(n)} ${n === 1 ? 'transfer' : 'transfers'}`;
const messageOf = (err: unknown, otherwise: string) => (err instanceof Error ? err.message : otherwise);
const address = (id: string, rest = '') => `/api/v4/log-check/${encodeURIComponent(id)}${rest}`;

const RULES: Record<string, string> = {
  directional_policy: 'transfer policy',
  cdr: 'cleaning policy',
  dlp_policy: 'DLP policy',
  gatekeeper: 'Gatekeeper profile',
  gatekeeper_profile: 'Gatekeeper profile',
};
const CHANGES: Record<string, string> = { save: 'changed', delete: 'deleted', reset: 'reset' };

/** An entry of the audit log about the rules, in words. */
function ruleChange(action: string, name: string): string {
  const parts = action.split('.');
  const rule = RULES[parts[0]] ?? inWords(parts[0]).toLowerCase();
  return `${CHANGES[parts[parts.length - 1]] ?? inWords(parts[parts.length - 1]).toLowerCase()} the ${rule} ${name}`;
}

/** Checks of the log of transfers, for auditors and administrators. */
export function LogChecks({ onChanged }: { onChanged: () => void }) {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [open, setOpen] = useState<LogCheck | null>(null);
  /** What somebody writes at the end, which looking at an earlier check should not lose. */
  const [note, setNote] = useState('');
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const all = await apiRequest<Overview>('/api/v4/log-check');
      setOverview(all);
      setError(null);
      const going = all.checks.find((check) => !check.done_at);
      if (going) setOpen(await apiRequest<LogCheck>(address(going.id)));
    } catch (err) {
      setError(messageOf(err, 'The checks could not be loaded'));
    }
  }, []);
  useEffect(() => void load(), [load]);

  const show = async (check: LogCheckInShort) => {
    try {
      setOpen(await apiRequest<LogCheck>(address(check.id)));
    } catch (err) {
      setError(messageOf(err, 'The check could not be loaded'));
    }
  };

  if (error) {
    return (
      <div role="alert" className="g-surface p-4 flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]">
        <span className="min-w-0 [overflow-wrap:anywhere]">{error}</span>
        <button type="button" onClick={() => void load()} className="g-btn-secondary h-8">
          Try again
        </button>
      </div>
    );
  }
  if (!overview) {
    return (
      <div role="status" className="g-surface p-6 flex justify-center text-[var(--color-muted)]">
        <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-hidden />
        <span className="sr-only">Loading</span>
      </div>
    );
  }
  const isGoing = overview.checks.some((check) => !check.done_at);
  return (
    <div className="space-y-5">
      {!isGoing && !open && (
        <Start
          overview={overview}
          onStarted={(check) => {
            setOpen(check);
            onChanged();
            void load();
          }}
        />
      )}
      {open && (
        <Check
          key={open.id}
          check={open}
          onChange={setOpen}
          onDone={() => {
            onChanged();
            void load();
          }}
          note={note}
          onNote={setNote}
          onLeave={
            open.done_at
              ? () => {
                  setOpen(null);
                  void load();
                }
              : undefined
          }
        />
      )}
      <Earlier checks={overview.checks.filter((check) => check.done_at)} onShow={(check) => void show(check)} />
    </div>
  );
}

function Start({ overview, onStarted }: { overview: Overview; onStarted: (check: LogCheck) => void }) {
  const [scope, setScope] = useState<'some' | 'all'>('some');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const waiting = overview.not_checked;
  const start = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onStarted(await apiRequest<LogCheck>('/api/v4/log-check', { method: 'POST', body: { scope } }));
    } catch (err) {
      setError(messageOf(err, 'The check could not be started'));
      setBusy(false);
    }
  };
  if (!waiting || waiting.transfers === 0) {
    return (
      <section className="g-surface p-6 text-center text-xs text-[var(--color-muted)]">
        {overview.checks.length > 0 ? 'There was no transfer since the last check.' : 'There are no transfers yet.'}
      </section>
    );
  }
  const choice = (value: 'some' | 'all', label: string, hint: string) => (
    <label className="flex items-start gap-2 text-xs cursor-pointer">
      <input
        type="radio"
        name="scope"
        value={value}
        checked={scope === value}
        onChange={() => setScope(value)}
        className="mt-0.5 accent-[var(--color-accent)]"
      />
      <span>
        <span className="block text-[var(--color-ink)]">{label}</span>
        <span className="block text-[11px] text-[var(--color-muted)]">{hint}</span>
      </span>
    </label>
  );
  return (
    <section className="g-surface overflow-hidden" aria-labelledby="next-check">
      <div className="g-panel-header">
        <h2 id="next-check" className="text-[13px] font-semibold text-[var(--color-ink)]">
          {transfers(waiting.transfers)} since {formatTimestamp(waiting.from)}
        </h2>
        <span
          className={`text-xs ${waiting.is_due ? 'text-[var(--verdict-critical)] font-medium' : 'text-[var(--color-muted)]'}`}
        >
          {waiting.is_due ? 'The check is due' : `Next check by ${formatTimestamp(waiting.due_at)}`}
        </span>
      </div>
      <form onSubmit={(e) => void start(e)} className="p-4 space-y-4">
        <p className="text-xs text-[var(--color-ink-2)] max-w-[70ch]">
          Gantry compares each transfer with the audit log: the file, its markings, who approved it, and exceptions.
          Then you look at some of them, and say whether they went as they should.
        </p>
        <fieldset className="space-y-3">
          <legend className="sr-only">Transfers to look at</legend>
          {choice('some', 'Those that stand out, and one in ten of the others', 'At least 10 and at most 100, picked by chance.')}
          {choice('all', 'All of them', 'For SECRET and TOP SECRET systems, the ISM asks for that every month.')}
        </fieldset>
        <FormError>{error}</FormError>
        <button type="submit" disabled={busy} className="g-btn-primary">
          {busy ? 'Comparing…' : 'Start the check'}
        </button>
      </form>
    </section>
  );
}

function Check({
  check,
  note,
  onNote,
  onChange,
  onDone,
  onLeave,
}: {
  check: LogCheck;
  note: string;
  onNote: (note: string) => void;
  onChange: (change: (check: LogCheck | null) => LogCheck | null) => void;
  onDone: () => void;
  onLeave?: () => void;
}) {
  const toast = useToast();
  const { user } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /** The transfer about which somebody has to write something, and what they said about it. */
  const [asked, setAsked] = useState<{ item: ShownTransfer; isRight: boolean } | null>(null);
  /** Those whose judgement somebody wants to change */
  const [reopened, setReopened] = useState<string[]>([]);
  const rows = useRef(new Map<string, HTMLLIElement>());
  const summary = useRef<HTMLParagraphElement>(null);
  const left = check.items.filter((item) => item.is_right === null);
  const mine = left.filter((item) => !item.not_for_you);
  const standOut = check.items.filter((item) => item.problems.length > 0 || item.remarks.length > 0);
  const others = check.items.filter((item) => !standOut.includes(item));

  const look = async (item: ShownTransfer, isRight: boolean, said = '') => {
    const body = { transfer_id: item.id, is_right: isRight, note: said };
    const seen = await apiRequest<CheckedTransfer>(address(check.id, '/look'), { method: 'POST', body });
    // Another answer may have come in the meantime.
    onChange((now) =>
      now && now.id === check.id
        ? { ...now, items: now.items.map((other) => (other.id === item.id ? { ...other, ...seen } : other)) }
        : now
    );
    setReopened((all) => all.filter((id) => id !== item.id));
    // The buttons that were pressed are gone, so go on with the next transfer.
    const next = mine.find((other) => other.id !== item.id);
    window.setTimeout(() => (next ? rows.current.get(next.id) : summary.current)?.focus(), 0);
  };
  const say = (item: ShownTransfer, isRight: boolean) => {
    if (!isRight || item.problems.length > 0) {
      setAsked({ item, isRight });
      return;
    }
    look(item, true).catch((err) => toast.error(messageOf(err, 'That could not be saved')));
  };
  const finish = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const over = await apiRequest<LogCheck>(address(check.id, '/finish'), { method: 'POST', body: { note } });
      onNote('');
      onChange(() => over);
      onDone();
    } catch (err) {
      setError(messageOf(err, 'The check could not be finished'));
    } finally {
      setBusy(false);
    }
  };
  const download = async () => {
    try {
      const { payload, signature } = await apiRequest<{ payload: string; signature: unknown }>(address(check.id, '/report'));
      const save = (name: string, text: string) => {
        const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
        const link = document.createElement('a');
        link.href = url;
        link.download = name;
        link.click();
        URL.revokeObjectURL(url);
      };
      save(`${check.id}.json`, payload);
      save(`${check.id}.signature.json`, JSON.stringify(signature, null, 2));
    } catch (err) {
      toast.error(messageOf(err, 'The report could not be made'));
    }
  };

  return (
    <section className="g-surface overflow-hidden" aria-labelledby="check">
      <div className="g-panel-header">
        <div className="min-w-0">
          <h2 id="check" className="text-[13px] font-semibold text-[var(--color-ink)]">
            {transfers(check.transfers)}, {formatTimestamp(check.from)} to {formatTimestamp(check.to)}
          </h2>
          <p className="text-[11px] text-[var(--color-muted)]">
            {check.done_at
              ? `Finished by ${check.done_by}, ${formatTimestamp(check.done_at)}`
              : `Started by ${check.started_by}. ${count(check.items.length - left.length)} of ${count(check.items.length)} looked at.`}
          </p>
        </div>
        <div className="flex gap-2">
          {check.done_at && (
            <button type="button" onClick={() => void download()} className="g-btn-secondary h-8">
              Signed report
            </button>
          )}
          {onLeave && (
            <button type="button" onClick={onLeave} className="g-btn-secondary h-8">
              Close
            </button>
          )}
        </div>
      </div>
      <div className="p-4 space-y-2 text-xs border-b border-[var(--color-rule)]">
        <Result isFine={!check.log_problem}>
          {check.log_problem
            ? `The audit log cannot be relied on: ${check.log_problem}`
            : 'The entries of the audit log fit together.'}
        </Result>
        <Result isFine={check.misfits === 0}>
          {check.misfits === 0
            ? 'All transfers fit the audit log.'
            : `${transfers(check.misfits)} ${check.misfits === 1 ? 'does' : 'do'} not fit the audit log or the rules.`}
        </Result>
        {check.rule_changes.length > 0 && (
          <div className="pt-1 space-y-1.5">
            <h3 className="font-medium text-[var(--color-ink)]">Changes to the rules in this time</h3>
            <ul className="space-y-1.5 text-[var(--color-ink-2)]">
              {check.rule_changes.map((change) => (
                <li key={`${change.at} ${change.name}`} className="[overflow-wrap:anywhere]">
                  {formatTimestamp(change.at)}: {change.who} {ruleChange(change.action, change.name)}
                  {change.changes.length > 0 && (
                    <span className="block text-[11px] text-[var(--color-muted)]">{change.changes.join('; ')}</span>
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}
        {check.done_at && check.note && (
          <p className="whitespace-pre-line text-[var(--color-ink-2)] [overflow-wrap:anywhere]">{check.note}</p>
        )}
      </div>
      {[
        { title: 'Stand out', items: standOut },
        { title: check.scope === 'some' ? 'Picked by chance' : 'All others', items: others },
      ].map(
        ({ title, items }) =>
          items.length > 0 && (
            <div key={title} className="border-b border-[var(--color-rule)]">
              <h3 className="px-4 pt-3 text-xs font-medium text-[var(--color-muted)]">
                {title} ({count(items.length)})
              </h3>
              <ul className="divide-y divide-[var(--color-rule)]">
                {items.map((item) => (
                  <Item
                    key={item.id}
                    item={item}
                    row={(element) => {
                      if (element) rows.current.set(item.id, element);
                      else rows.current.delete(item.id);
                    }}
                    isOpen={check.done_at === null && (item.is_right === null || reopened.includes(item.id))}
                    isMine={item.looked_by === user?.username}
                    isOver={check.done_at !== null}
                    onSay={(isRight) => say(item, isRight)}
                    onReopen={() => setReopened((all) => [...all, item.id])}
                  />
                ))}
              </ul>
            </div>
          )
      )}
      {!check.done_at && (
        <form onSubmit={(e) => void finish(e)} className="p-4 space-y-3">
          {left.length > 0 && (
            <p ref={summary} tabIndex={-1} role="status" className="text-xs text-[var(--color-ink-2)] outline-none">
              {mine.length > 0
                ? `${transfers(mine.length)} left for you to look at.`
                : `Another auditor or an administrator has to look at ${transfers(left.length)}. After that, the check can be finished.`}
            </p>
          )}
          {left.length === 0 && (
            <>
              <p ref={summary} tabIndex={-1} role="status" className="text-xs text-[var(--color-ink-2)] outline-none">
                Every transfer was looked at.
              </p>
              <Field
                label="What you found, and what you do about it"
                hint={check.rule_changes.length > 0 ? 'Also say whether the changes to the rules were right.' : undefined}
              >
                <textarea rows={3} maxLength={2000} value={note} onChange={(e) => onNote(e.target.value)} className="g-textarea" />
              </Field>
              <FormError>{error}</FormError>
              <button type="submit" disabled={busy} className="g-btn-primary">
                Finish the check
              </button>
            </>
          )}
        </form>
      )}
      {asked && (
        <Explain
          item={asked.item}
          isRight={asked.isRight}
          onClose={() => setAsked(null)}
          onSave={async (said) => {
            await look(asked.item, asked.isRight, said);
            setAsked(null);
          }}
        />
      )}
    </section>
  );
}

function Result({ isFine, children }: { isFine: boolean; children: string }) {
  const Icon = isFine ? CheckCircle2 : AlertTriangle;
  return (
    <p className={`flex gap-2 ${isFine ? 'text-[var(--color-ink-2)]' : 'text-[var(--verdict-critical)]'}`}>
      <Icon
        className={`w-4 h-4 shrink-0 ${isFine ? 'text-[var(--verdict-safe)]' : ''}`}
        strokeWidth={1.75}
        aria-hidden
      />
      <span className="min-w-0 [overflow-wrap:anywhere]">{children}</span>
    </p>
  );
}

const STATUS: Record<string, string> = {
  approved_released: 'Released',
  pending_review: 'Held',
  rejected: 'Rejected',
  remediated: 'Rejected, to be sent again',
  expired: 'Expired',
};

function Item({
  item,
  row,
  isOpen,
  isMine,
  isOver,
  onSay,
  onReopen,
}: {
  item: ShownTransfer;
  row: (element: HTMLLIElement | null) => void;
  /** Whether it can be judged now */
  isOpen: boolean;
  /** Whether whoever is signed in judged it */
  isMine: boolean;
  isOver: boolean;
  onSay: (isRight: boolean) => void;
  onReopen: () => void;
}) {
  const { transfer } = item;
  const name = transfer?.filename ?? item.id;
  return (
    <li
      ref={row}
      tabIndex={-1}
      className="px-4 py-3 flex flex-wrap items-start gap-x-4 gap-y-3 text-xs outline-none focus:bg-[var(--color-paper-inset)]"
    >
      <div className="min-w-[240px] flex-1 space-y-1">
        {transfer ? (
          <>
            <Link
              to={`/transfers?id=${item.id}`}
              target="_blank"
              className="font-medium text-[var(--color-ink)] hover:underline [overflow-wrap:anywhere]"
            >
              {name}
              <span className="sr-only"> (opens in a new tab)</span>
            </Link>
            <p className="text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
              Sent by {transfer.submitter}, {formatTimestamp(transfer.created_at)}, under {transfer.policy_name}.{' '}
              {STATUS[transfer.status] ?? inWords(transfer.status)}.
            </p>
            <p className="text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
              From {transfer.source_domain} to {transfer.target_domain}. File {transfer.classification}, destination{' '}
              {transfer.target_classification}.
            </p>
            {transfer.reasons.length > 0 && (
              <p className="text-[var(--color-muted)] [overflow-wrap:anywhere]">
                Why it {transfer.status === 'pending_review' ? 'is' : 'was'} held: {holdReasons(transfer.reasons)}
              </p>
            )}
            {transfer.approvals.map((decision) => (
              <p
                key={`${decision.reviewer} ${decision.decided_at}`}
                className="text-[var(--color-muted)] [overflow-wrap:anywhere]"
              >
                {decision.action === 'approve' ? 'Approved' : 'Rejected'} by {decision.reviewer}: {decision.justification}
              </p>
            ))}
          </>
        ) : (
          <p className="font-medium text-[var(--color-ink)]">
            {item.is_above ? 'A transfer above your clearance' : <span className="g-code">{item.id}</span>}
          </p>
        )}
        {item.problems.map((problem) => (
          <p key={problem} className="font-medium text-[var(--verdict-critical)] [overflow-wrap:anywhere]">
            Does not fit: {problem}
          </p>
        ))}
        {item.remarks.map((remark) => (
          <p key={remark} className="font-medium text-[var(--verdict-suspicious)] [overflow-wrap:anywhere]">
            {remark}
          </p>
        ))}
      </div>
      <div className="flex flex-col items-end gap-1.5">
        {item.is_right !== null && !isOpen && (
          <span className={item.is_right ? 'text-[var(--verdict-safe)]' : 'text-[var(--verdict-critical)]'}>
            {item.is_right ? 'As it should be' : 'Not right'}, {item.looked_by}
          </span>
        )}
        {item.note && !isOpen && (
          <span className="max-w-[320px] text-right text-[var(--color-ink-2)] [overflow-wrap:anywhere]">{item.note}</span>
        )}
        {item.is_right !== null && !isOpen && isMine && !isOver && (
          <button type="button" onClick={onReopen} className="text-[var(--color-link)] hover:underline cursor-pointer">
            Change<span className="sr-only"> what you said about {name}</span>
          </button>
        )}
        {isOpen && !item.not_for_you && (
          <span className="flex gap-2">
            <button type="button" onClick={() => onSay(true)} className="g-btn-secondary h-8">
              As it should be<span className="sr-only">: {name}</span>
            </button>
            <button type="button" onClick={() => onSay(false)} className="g-btn-secondary h-8">
              Not right<span className="sr-only">: {name}</span>
            </button>
          </span>
        )}
        {isOpen && item.not_for_you && (
          <span className="text-[var(--color-muted)]">{item.not_for_you}. Somebody else has to look at it.</span>
        )}
      </div>
    </li>
  );
}

/** Asks why something is not right, or why it is right although it does not fit. */
function Explain({
  item,
  isRight,
  onClose,
  onSave,
}: {
  item: ShownTransfer;
  isRight: boolean;
  onClose: () => void;
  onSave: (note: string) => Promise<void>;
}) {
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const name = item.transfer?.filename ?? item.id;
  const save = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    try {
      await onSave(note);
    } catch (err) {
      setError(messageOf(err, 'That could not be saved'));
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={onClose} title={isRight ? `Why is ${name} as it should be?` : `What is not right with ${name}?`}>
      <form onSubmit={(e) => void save(e)} className="space-y-4">
        {isRight && (
          <ul className="space-y-1 text-xs text-[var(--verdict-critical)]">
            {item.problems.map((problem) => (
              <li key={problem} className="[overflow-wrap:anywhere]">
                {problem}
              </li>
            ))}
          </ul>
        )}
        <Field label={isRight ? 'How this came about' : 'What you found'}>
          <textarea required rows={4} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} className="g-textarea" />
        </Field>
        <FormError>{error}</FormError>
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} className="g-btn-secondary">
            Cancel
          </button>
          <button type="submit" disabled={busy} className="g-btn-primary">
            Save
          </button>
        </div>
      </form>
    </Modal>
  );
}

/** The outcome of a check in a few words, with the worst first. */
function outcome(check: LogCheckInShort): { text: string; isFine: boolean } {
  const parts = [
    check.has_log_problem && 'Audit log not intact',
    check.misfits > 0 && `${count(check.misfits)} did not fit the audit log`,
    check.not_right > 0 && `${count(check.not_right)} not right`,
  ].filter(Boolean);
  return parts.length > 0 ? { text: parts.join(', '), isFine: false } : { text: 'All right', isFine: true };
}

function Earlier({ checks, onShow }: { checks: LogCheckInShort[]; onShow: (check: LogCheckInShort) => void }) {
  if (checks.length === 0) return null;
  return (
    <section className="g-surface overflow-hidden" aria-labelledby="earlier-checks">
      <div className="g-panel-header">
        <h2 id="earlier-checks" className="text-[13px] font-semibold text-[var(--color-ink)]">
          Earlier checks
        </h2>
      </div>
      <ul className="divide-y divide-[var(--color-rule)]">
        {checks.map((check) => (
          <li key={check.id}>
            <button
              type="button"
              onClick={() => onShow(check)}
              className="w-full px-4 py-2.5 grid grid-cols-[1fr_auto] sm:flex items-center gap-x-3 gap-y-1 text-left text-xs cursor-pointer g-row-hover"
            >
              <span className="min-w-0 flex-1">
                <span className="block font-medium text-[var(--color-ink)]">
                  {formatTimestamp(check.from)} to {formatTimestamp(check.to)}
                </span>
                <span className="block text-[11px] text-[var(--color-muted)]">
                  {transfers(check.transfers)}, {count(check.to_look_at)} looked at. Finished by {check.done_by}
                </span>
              </span>
              <span
                className={`row-start-2 sm:text-right ${outcome(check).isFine ? 'text-[var(--color-muted)]' : 'text-[var(--verdict-critical)]'}`}
              >
                {outcome(check).text}
              </span>
              <ChevronRight className="w-3.5 h-3.5 shrink-0 text-[var(--color-muted)]" strokeWidth={1.75} aria-hidden />
            </button>
          </li>
        ))}
      </ul>
    </section>
  );
}
