import { useCallback, useEffect, useRef, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { changesApi } from '../api/client';
import type { WaitingChange, WaitingChanges } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { CHANGES_DECIDED_EVENT } from '../hooks/useWaitingChanges';
import { formatDay, formatRelativeTime } from '../lib/format';
import { hasRole } from '../lib/roles';
import { FILE_KINDS, readTransferPolicy, weakened } from '../lib/transferPolicy';

const REFRESH_MS = 30_000;
const HIDDEN = '[hidden]';

/** What a change is about, by the start of its name in the audit log. */
const THINGS: Array<[string, string]> = [
  ['cdr.policy', 'cleaning policy'],
  ['gatekeeper_profile', 'Gatekeeper profile'],
  ['dlp_policy', 'DLP policy'],
  ['directional_policy', 'transfer policy'],
  ['connector', 'watched folder'],
  ['sso', 'sign-in provider'],
  ['intel.tip', 'threat platform'],
  ['siem.sink', 'destination for results'],
  ['service', 'service'],
  ['safelist', 'safelist entry'],
  ['mcp.safelist', 'safelist entry'],
  ['user', 'account'],
];

function titleOf({ action, kind }: WaitingChange): string {
  if (action === 'user.mfa.reset') return 'Reset the two-factor authentication of';
  if (action === 'safelist.enable') return 'Turn on safelist entry';
  const thing = THINGS.find(([start]) => action.startsWith(start))?.[1] ?? action;
  if (action.endsWith('.reset')) return `Bring back the shipped ${thing}`;
  return { create: `Add ${thing}`, change: `Change ${thing}`, delete: `Delete ${thing}` }[kind];
}

/** What the forms call a setting. */
const LABELS: Record<string, Record<string, string>> = {
  directional_policy: {
    source_domain: 'From',
    target_domain: 'To',
    allow_low_to_high: 'Files may go to a system with a higher classification',
    allow_high_to_low: 'Files may go to a system with a lower classification',
    allow_lateral: 'Files may go to a system with the same classification',
    max_target_classification: 'Highest classification of the destination',
    require_human_approval_high_to_low: 'Files that go to a lower classification need approval',
    require_human_approval_low_to_high: 'Files that go to a higher classification need approval',
    required_approvals: 'People who have to approve',
    require_look_before_approval: 'Reviewers have to look at the content first',
    allow_urgent_override: 'Administrators may release files against this policy',
    require_cdr_before_release: 'Files are only released if they were cleaned',
    require_dlp_clean: 'Files are only released if they have no sensitive data',
    enforce_content_marking_match: 'Files are only released if they are not marked too high',
    allowed_kinds: 'Kinds of files that may go through',
    require_signature: 'Only files with a trusted signature may go through',
    trusted_signers: 'Trusted signers',
    dirty_words: 'Files with these words or phrases are held',
    blocked_caveats: 'Files with these caveats are held',
    rms_encrypted_policy: 'Files that Purview encrypted',
    decryption_passwords: 'Passwords to try on locked files',
  },
  user: {
    classification: 'Clearance',
    email: 'Email',
    groups: 'Groups',
    is_active: 'Account is active',
    is_admin: 'Administrator',
    must_change_password: 'Asks for a new password at the next sign-in',
    password: 'Password',
    roles: 'Roles',
    two_factor_authentication: 'Two-factor authentication',
    is_signed_out: 'Signed out everywhere',
  },
  'siem.sink': {
    audit_events: 'The audit log is sent too',
    'kind.type': 'Kind',
    'kind.url': 'Address',
    'kind.hec_token': 'Key for the other system',
    'kind.bearer_token': 'Key for the other system',
    'kind.api_key': 'Key for the other system',
    'kind.secret_header': 'Key for the other system',
    'kind.client_secret': 'Key for the other system',
    'kind.min_score': 'From this score on',
  },
  safelist: { type: 'Kind', expires: 'Until', 'hashes.sha256': 'SHA-256' },
};
const COMMON_LABELS: Record<string, string> = { name: 'Name', description: 'Description', enabled: 'On' };

/** What an empty value means, where that is not "nothing". */
const WHEN_EMPTY: Record<string, string> = {
  allowed_kinds: 'All kinds',
  max_target_classification: 'No limit',
  expires: 'No end',
};

const isEmpty = (value: unknown) =>
  value === null || value === undefined || value === '' || (Array.isArray(value) && value.length === 0);
const isPlainList = (value: unknown): value is unknown[] =>
  Array.isArray(value) && value.every((entry) => typeof entry !== 'object');

function labelOf(change: WaitingChange, field: string): string | undefined {
  const about = Object.keys(LABELS).find((start) => change.action.includes(start));
  return (about && LABELS[about][field]) || COMMON_LABELS[field];
}

function shown(field: string, value: unknown): string {
  if (isEmpty(value)) return WHEN_EMPTY[field] ?? 'None';
  if (value === HIDDEN) return 'Set, but not shown';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (field === 'allowed_kinds') return FILE_KINDS.find(([kind]) => kind === value)?.[1] ?? String(value);
  return typeof value === 'object' ? JSON.stringify(value, null, 1) : String(value);
}

/** A list has a line for each entry, or two lists could look the same: one entry can have a comma in it. */
function Value({ field, of: value }: { field: string; of: unknown }) {
  if (!isPlainList(value) || value.length === 0) return shown(field, value);
  return (
    <ul className="list-disc pl-4">
      {value.map((entry, index) => (
        <li key={index}>{shown(field, entry)}</li>
      ))}
    </ul>
  );
}

/** What is new in a list, and what is gone: nobody finds that in two long ones. */
function ListChange({ field, from, to }: { field: string; from: unknown[]; to: unknown[] }) {
  const added = to.filter((entry) => !from.includes(entry));
  const removed = from.filter((entry) => !to.includes(entry));
  if (added.length + removed.length === 0) return <Value field={field} of={to} />;
  return (
    <div className="space-y-1">
      {added.length > 0 && (
        <div>
          Added: <Value field={field} of={added} />
        </div>
      )}
      {removed.length > 0 && (
        <div>
          Removed: <Value field={field} of={removed} />
        </div>
      )}
      {to.length === 0 && <div>Now it is: {shown(field, to)}</div>}
    </div>
  );
}

/** What a change allows, in sentences. */
function consequences(change: WaitingChange): string[] {
  const value = (field: string) => change.differences.find((it) => it.field === field);
  const said: string[] = [];
  if (change.action.startsWith('directional_policy') && change.kind === 'change') {
    const side = (which: 'from' | 'to') =>
      readTransferPolicy(Object.fromEntries(change.differences.map((it) => [it.field, it[which]])));
    said.push(...weakened(side('from'), side('to')));
  }
  if (change.about && change.kind !== 'delete') {
    const who = change.target;
    const has = (list: unknown, role: string) => Array.isArray(list) && hasRole(list.map(String), role);
    const gets = (role: string) => has(value('roles')?.to, role) && !has(value('roles')?.from, role);
    if (value('is_admin')?.to === true && value('is_admin')?.from !== true)
      said.push(`${who} could change accounts and rules, and approve such changes.`);
    if (gets('approver')) said.push(`${who} could approve or reject transfers that somebody else submitted.`);
    if (gets('auditor')) said.push(`${who} could see all transfers.`);
    if (value('password')?.to) {
      const by = change.by;
      said.push(`${by} knows the new password, and can sign in as ${who} until ${who} has changed it.`);
    }
  }
  return said;
}

function Differences({ change }: { change: WaitingChange }) {
  const [isNew, isGone] = [change.kind === 'create', change.kind === 'delete'];
  // What is new or gone, and empty, says nothing, unless that means "everything".
  const says = ({ field, from, to }: { field: string; from: unknown; to: unknown }) =>
    field in WHEN_EMPTY || !isEmpty(from) || !isEmpty(to);
  const differences = isNew || isGone ? change.differences.filter(says) : change.differences;
  if (differences.length === 0) {
    return change.kind === 'change' ? (
      <p className="text-xs text-[var(--color-ink-2)]">Only the order of entries is different.</p>
    ) : null;
  }
  const cell = 'py-1 max-w-md whitespace-pre-wrap break-words';
  return (
    <div className="overflow-x-auto">
      <table className="text-xs text-left">
        <thead className="text-[11px] text-[var(--color-muted)]">
          <tr>
            <th className="pr-6 pb-1 font-medium">Setting</th>
            {!isNew && <th className="pr-6 pb-1 font-medium">Now</th>}
            {!isGone && <th className="pb-1 font-medium">{isNew ? 'Value' : 'After the change'}</th>}
          </tr>
        </thead>
        <tbody className="align-top text-[var(--color-ink)]">
          {differences.map(({ field, from, to }) => {
            const isSecret = from === HIDDEN && to === HIDDEN;
            const isSame = !isSecret && JSON.stringify(from) === JSON.stringify(to);
            const label = labelOf(change, field);
            const isListChange = !isNew && !isGone && !isSame && isPlainList(from ?? []) && isPlainList(to ?? []);
            return (
              <tr key={field}>
                <td className="pr-6 py-1 max-w-xs">
                  {label && <div>{label}</div>}
                  <div className="font-mono text-[11px] text-[var(--color-muted)] break-all">{field}</div>
                </td>
                {!isNew && (
                  <td className={`pr-6 text-[var(--color-ink-2)] ${cell}`}>
                    <Value field={field} of={from} />
                  </td>
                )}
                {!isGone && (
                  <td className={`${cell} ${isSame ? 'text-[var(--color-ink-2)]' : 'font-medium'}`}>
                    {isSecret ? (
                      'A new one, which is not shown'
                    ) : isListChange && (Array.isArray(from) || Array.isArray(to)) ? (
                      <ListChange field={field} from={(from as unknown[]) ?? []} to={(to as unknown[]) ?? []} />
                    ) : (
                      <Value field={field} of={to} />
                    )}
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function ChangesPage() {
  const { user } = useAuth();
  const toast = useToast();
  const [changes, setChanges] = useState<WaitingChanges | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const heading = useRef<HTMLHeadingElement>(null);

  const load = useCallback(async () => {
    try {
      setChanges(await changesApi.list());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The changes could not be loaded');
    }
  }, []);
  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const decide = async (change: WaitingChange, approve: boolean) => {
    setBusy(change.id);
    try {
      await changesApi.decide(change.id, approve);
      const done = approve ? 'Approved' : change.by === user?.username ? 'Taken back' : 'Refused';
      toast.success(`${done}: ${titleOf(change)} ${change.target}.`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'That did not work');
    } finally {
      await load();
      window.dispatchEvent(new Event(CHANGES_DECIDED_EVENT));
      setBusy(null);
      // The button that was used is gone.
      heading.current?.focus();
    }
  };

  const items = changes?.items ?? [];
  const isOwn = (change: WaitingChange) => change.by === user?.username;
  const groups = [
    { title: 'For you to decide', items: items.filter((it) => !isOwn(it)) },
    { title: 'Yours, for another administrator to decide', items: items.filter(isOwn) },
  ].filter((group) => group.items.length > 0);

  return (
    <div className="space-y-5">
      <div>
        <h1
          ref={heading}
          tabIndex={-1}
          className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)] outline-none"
        >
          Changes
        </h1>
        <p className="text-xs text-[var(--color-muted)] mt-1">
          A second administrator approves each change to the rules before Gantry makes it. Changes wait for up to
          7 days, and are lost if Gantry restarts.
        </p>
      </div>

      {error && (
        <div role="alert" className="g-surface p-4 flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]">
          <span>{error}</span>
          <button type="button" onClick={() => void load()} className="g-btn-secondary h-8">
            Try again
          </button>
        </div>
      )}
      {!changes && !error && (
        <div role="status" className="g-surface p-6 flex justify-center text-[var(--color-muted)]">
          <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} aria-label="Loading" />
        </div>
      )}
      {changes && items.length === 0 && (
        <p className="g-surface px-6 py-10 text-center text-xs text-[var(--color-muted)]">
          {changes.is_on
            ? 'No change waits.'
            : 'One administrator is enough for changes on this server. Set GANTRY_TWO_ADMINISTRATORS to change that.'}
        </p>
      )}

      {groups.map((group) => (
        <section key={group.title} className="space-y-3">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">{group.title}</h2>
          {group.items.map((change) => (
            <article key={change.id} aria-label={`${titleOf(change)} ${change.target}`} className="g-surface p-4 space-y-3">
              <div>
                <h3 className="text-[13px] text-[var(--color-ink)] break-words">
                  {titleOf(change)} <span className="font-semibold">{change.target}</span>
                </h3>
                <p className="text-[11px] text-[var(--color-muted)] mt-0.5">
                  {isOwn(change) ? 'You asked for it' : `${change.by} asked for it`} {formatRelativeTime(change.at)}. It
                  waits until {formatDay(change.until)}.
                </p>
              </div>
              {consequences(change).map((sentence) => (
                <p key={sentence} className="text-xs text-[var(--color-ink)]">
                  {sentence}
                </p>
              ))}
              <Differences change={change} />
              {/* After what it does, also for those who hear the page. */}
              <div className="flex gap-2">
                {!isOwn(change) && (
                  <button
                    type="button"
                    disabled={busy !== null || user?.second_factor_missing}
                    onClick={() => void decide(change, true)}
                    aria-label={`Approve: ${titleOf(change)} ${change.target}`}
                    className="g-btn-primary"
                  >
                    {busy === change.id ? 'Working…' : 'Approve'}
                  </button>
                )}
                {/* Nobody can refuse that they lose their own account. */}
                {(isOwn(change) || change.about !== user?.username) && (
                  <button
                    type="button"
                    disabled={busy !== null || user?.second_factor_missing}
                    onClick={() => void decide(change, false)}
                    aria-label={`${isOwn(change) ? 'Take back' : 'Refuse'}: ${titleOf(change)} ${change.target}`}
                    className="g-btn-secondary"
                  >
                    {isOwn(change) ? 'Take back' : 'Refuse'}
                  </button>
                )}
              </div>
            </article>
          ))}
        </section>
      ))}
    </div>
  );
}
