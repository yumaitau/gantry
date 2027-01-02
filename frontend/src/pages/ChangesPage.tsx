import { useCallback, useEffect, useRef, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { changesApi } from '../api/client';
import type { TrustedSigner, WaitingChange, WaitingChanges } from '../api/types';
import { readSigners } from '../components/TrustedSigners';
import { CopyButton } from '../components/CopyButton';
import { Modal } from '../components/Modal';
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
  if (action === 'user.passkey_code') return 'Make a code for a passkey for';
  if (action === 'sso.link') return 'Link to Entra ID:';
  if (action === 'sso.unlink') return 'End the link to Entra ID of';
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
    knows_the_password: 'Who else knows the password',
    chose_the_password_before: 'Who else chose the password before this one',
    roles: 'Roles',
    two_factor_authentication: 'Two-factor authentication',
    can_add_a_passkey_with_a_code: 'Can add a passkey with a code, for a day',
    is_signed_out: 'Signed out everywhere',
  },
  'sso.unlink': {
    single_sign_on: 'Signs in with Entra ID',
    is_admin: 'Administrator',
    roles: 'Roles',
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
  knows_the_password: 'Nobody that Gantry knows of',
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
  if (field === 'trusted_signers' && typeof value === 'string' && value) return <Signers pem={value} />;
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

/** The rules of a new policy are compared with these, which let nothing through by themselves. */
const STRICT = {
  allow_high_to_low: false,
  require_human_approval_high_to_low: true,
  require_look_before_approval: true,
  allow_urgent_override: false,
  require_cdr_before_release: true,
  require_dlp_clean: true,
  enforce_content_marking_match: true,
};

/** What a transfer policy allows. */
function ofPolicy(change: WaitingChange): string[] {
  const value = (field: string) => change.differences.find((it) => it.field === field);
  const side = (which: 'from' | 'to') => Object.fromEntries(change.differences.map((it) => [it.field, it[which]]));
  if (change.kind === 'create') {
    const after = side('to');
    const before = { ...after, ...STRICT };
    const said = weakened(readTransferPolicy(before), readTransferPolicy(after));
    if (isEmpty(after.allowed_kinds)) said.push('All kinds of files may go through.');
    return said;
  }
  const said = weakened(readTransferPolicy(side('from')), readTransferPolicy(side('to')));
  const limit = value('max_target_classification');
  if (limit?.from && limit.to)
    said.push(`The highest classification of the destination is ${String(limit.to)}, and not ${String(limit.from)}.`);
  if (value('trusted_signers')) said.push('The signatures of other people count.');
  if (change.differences.some(({ field }) => field.startsWith('mip_label_map')))
    said.push('Sensitivity labels stand for other markings.');
  return said;
}

/** What an account can do then, and who can use it. */
function ofAccount(change: WaitingChange): string[] {
  const value = (field: string) => change.differences.find((it) => it.field === field);
  const who = change.target;
  const said: string[] = [];
  const wasAdmin = value('is_admin')?.from === true && value('is_active')?.from !== false;
  const isAdmin = value('is_admin')?.to === true && value('is_active')?.to !== false;
  // With one administrator, nobody else is asked, or there could never be a second one again.
  if (wasAdmin && !isAdmin)
    said.push(`${who} is no administrator then. If only one is left, that one can change everything alone.`);
  if (change.kind === 'delete' || value('is_active')?.to === false) return said;
  const has = (list: unknown, role: string) => Array.isArray(list) && hasRole(list.map(String), role);
  const gets = (role: string) => has(value('roles')?.to, role) && !has(value('roles')?.from, role);
  if (value('is_admin')?.to === true)
    said.push(
      value('is_admin')?.from === true
        ? `${who} is an administrator, who can change accounts and rules, and approve such changes.`
        : `${who} could change accounts and rules, and approve such changes.`
    );
  if (gets('approver')) said.push(`${who} could approve or reject transfers that somebody else submitted.`);
  if (gets('auditor')) said.push(`${who} could see all transfers.`);
  if (change.action === 'user.passkey_code')
    said.push(`Whoever approves this gets the code, and gives it to ${who} in person. ${change.by} does not see it.`);
  const knows = value('knows_the_password')?.to;
  if (knows) said.push(`${String(knows)} knows the password, and can sign in as ${who} until ${who} has changed it.`);
  const before = value('chose_the_password_before')?.to;
  if (before)
    said.push(
      `${String(before)} chose the password before this one. Ask ${who} whether they have changed it: ${String(before)} could have done that too.`
    );
  return said;
}

/** What a change allows, in sentences. */
function consequences(change: WaitingChange): string[] {
  if (change.about) return ofAccount(change);
  if (change.kind === 'delete') return [];
  if (change.action.startsWith('directional_policy')) return ofPolicy(change);
  if (!change.action.startsWith('sso')) return [];
  // Whoever is in the group gets the role when they sign in.
  return change.differences.flatMap(({ field, from, to }) => {
    const group = field.startsWith('role_mappings.') ? field.slice('role_mappings.'.length) : null;
    const gets = (...names: string[]) => {
      const has = (list: unknown) => Array.isArray(list) && names.some((name) => hasRole(list.map(String), name));
      return has(to) && !has(from);
    };
    if (group === null) return [];
    if (gets('admin', 'administrator')) return [`Everybody in the group ${group} becomes an administrator.`];
    return gets('approver') ? [`Everybody in the group ${group} could approve transfers.`] : [];
  });
}

/** The names in the certificates that a policy trusts. */
function Signers({ pem }: { pem: string }) {
  const [signers, setSigners] = useState<TrustedSigner[] | null>(null);
  useEffect(() => {
    readSigners(pem)
      .then(setSigners)
      .catch(() => setSigners(null));
  }, [pem]);
  if (!signers) return pem;
  return (
    <ul className="list-disc pl-4">
      {signers.map((signer) => (
        <li key={signer.sha256} className="[overflow-wrap:anywhere]">
          {signer.name}
          {signer.is_authority && ', and everybody whose certificate it made'}
          <div className="font-mono text-[11px] font-normal text-[var(--color-muted)]">{signer.sha256}</div>
        </li>
      ))}
    </ul>
  );
}

function Differences({ change }: { change: WaitingChange }) {
  const [isNew, isGone] = [change.kind === 'create', change.kind === 'delete'];
  // What is new or gone, and empty, says nothing, unless that means "everything".
  const says = ({ field, from, to }: { field: string; from: unknown; to: unknown }) =>
    field in WHEN_EMPTY || !isEmpty(from) || !isEmpty(to);
  const differences = change.differences.filter((it) =>
    isNew || isGone ? says(it) : it.field !== 'chose_the_password_before' || !isEmpty(it.from) || !isEmpty(it.to)
  );
  if (differences.length === 0) {
    return change.kind === 'change' ? (
      <p className="text-xs text-[var(--color-ink-2)]">No value is different, only how they are arranged: the order of entries, or a group without any values.</p>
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
  const [code, setCode] = useState<{ passkey_code: string; username: string } | null>(null);

  /** An answer that comes after a newer one is old. */
  const asked = useRef(0);
  const load = useCallback(async () => {
    const turn = ++asked.current;
    try {
      const found = await changesApi.list();
      if (turn !== asked.current) return;
      setChanges(found);
      setError(null);
    } catch (err) {
      if (turn !== asked.current) return;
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
    let hasCode = false;
    try {
      const { for_you: left } = await changesApi.decide(change.id, approve);
      hasCode = Boolean(left);
      if (left) setCode(left);
      const done = approve ? 'Approved' : change.by === user?.username ? 'Taken back' : 'Refused';
      toast.success(`${done}: ${titleOf(change)} ${change.target}.`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'That did not work');
    } finally {
      await load();
      window.dispatchEvent(new Event(CHANGES_DECIDED_EVENT));
      setBusy(null);
      // The button that was used is gone. The dialog with a code keeps the focus until it closes.
      if (!hasCode) heading.current?.focus();
    }
  };

  const closeCode = () => {
    setCode(null);
    window.setTimeout(() => heading.current?.focus());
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

      {code && (
        <Modal
          open
          onClose={closeCode}
          title={`Code for ${code.username} to add a passkey`}
          maxWidth="max-w-md"
          footer={
            <button type="button" onClick={closeCode} className="g-btn-primary">
              Done
            </button>
          }
        >
          <div className="space-y-2 text-xs text-[var(--color-ink-2)]">
            <p className="flex items-center gap-2">
              <span className="font-mono text-[13px] text-[var(--color-ink)]">{code.passkey_code}</span>
              <CopyButton value={code.passkey_code} label="Copy" />
            </p>
            <p>
              Give it to {code.username} in person, and check that it is really them. They enter it under Account within
              a day. It is shown only now, and nobody else sees it.
            </p>
          </div>
        </Modal>
      )}

      {groups.map((group) => (
        <section key={group.title} className="space-y-3">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">{group.title}</h2>
          {group.items.map((change) => (
            <article key={change.id} aria-label={`${titleOf(change)} ${change.target}`} className="g-surface p-4 space-y-3">
              <div>
                <h3 className="text-[13px] text-[var(--color-ink)] break-words">
                  {titleOf(change)} <span className="font-semibold whitespace-pre-wrap">{change.target}</span>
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
