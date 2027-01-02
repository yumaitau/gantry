import { useCallback, useEffect, useState } from 'react';
import { Pencil, Plus, Trash2 } from 'lucide-react';
import { Tabs } from '../components/Tabs';
import { userApi } from '../api/client';
import type { User } from '../api/types';
import { formatDay, formatRelativeTime } from '../lib/format';
import { rolesInWords } from '../lib/roles';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { ClassificationBadge } from '../components/ClassificationBadge';
import { AccountDialog } from '../components/AccountDialog';
import { ConfirmModal } from '../components/Modal';
import { SingleSignOn } from '../components/SingleSignOn';
import { useUrlValue } from '../hooks/useUrlValue';

const DAY = 24 * 60 * 60 * 1000;
/** How many people whose roles end soon are named above the table. */
const MOST_NAMES = 5;

/** Whether roles end within a month, which is when somebody should look at them. */
const endsSoon = (user: User) =>
  Boolean(user.roles_end_at) && Date.parse(user.roles_end_at ?? '') < Date.now() + 30 * DAY;

export function UsersPage() {
  const { user: currentUser } = useAuth();
  const toast = useToast();
  const [tab, setTab] = useUrlValue('tab', 'accounts');
  const isAboutSignOn = tab === 'sign-on';

  const [users, setUsers] = useState<User[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // The account being edited, or `null` for a new one.
  const [editing, setEditing] = useState<{ account: User | null } | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [confirming, setConfirming] = useState<string | null>(null);
  /** Whom somebody confirmed on this page just now. */
  const [confirmed, setConfirmed] = useState<string[]>([]);
  const endingSoon = users.filter(endsSoon);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await userApi.list();
      setUsers(res.items ?? []);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The accounts could not be loaded');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const requestDelete = (uname: string) => {
    if (uname === currentUser?.username) {
      toast.error('You cannot delete your own account.');
      return;
    }
    setDeleteTarget(uname);
  };

  const confirmRoles = async (uname: string) => {
    setConfirming(uname);
    try {
      const { roles_end_at: end } = await userApi.confirmRoles(uname);
      toast.success(`${uname} keeps their roles${end ? ` until ${formatDay(end)}` : ''}.`);
      setConfirmed((names) => [...names, uname]);
      await load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The roles could not be confirmed');
    } finally {
      setConfirming(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await userApi.delete(deleteTarget);
      toast.success(`Deleted user ${deleteTarget}`);
      setDeleteTarget(null);
      void load();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
            Users
          </h1>
          {currentUser?.second_factor_missing && (
            <p className="text-xs text-[var(--color-muted)] mt-0.5">
              Sign in with a second factor to change accounts.
            </p>
          )}
        </div>
        {!isAboutSignOn && (
          <button
            type="button"
            disabled={currentUser?.second_factor_missing}
            onClick={() => setEditing({ account: null })}
            className="g-btn-primary"
          >
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
            Create user
          </button>
        )}
      </div>

      <Tabs
        label="Users"
        tabs={[
          { id: 'accounts', label: 'Accounts' },
          { id: 'sign-on', label: 'Single sign-on' },
        ]}
        selected={isAboutSignOn ? 'sign-on' : 'accounts'}
        onSelect={setTab}
      />

      {isAboutSignOn ? (
        <SingleSignOn />
      ) : (
      <div className="space-y-3">
      {endingSoon.length > 0 && (
        <p className="text-xs text-[var(--color-ink-2)]">
          Roles end soon:{' '}
          {endingSoon
            .slice(0, MOST_NAMES)
            .map((u) => `${u.username} on ${formatDay(u.roles_end_at ?? '')}`)
            .join(', ')}
          {endingSoon.length > MOST_NAMES && `, and ${endingSoon.length - MOST_NAMES} more`}. Confirm those who still
          need them. Nobody can confirm their own.
        </p>
      )}
      {error && (
        <div
          role="alert"
          className="g-surface p-4 flex items-center justify-between gap-3 text-xs text-[var(--verdict-critical)]"
        >
          <span>{users.length > 0 ? `This list may be out of date: ${error}` : error}</span>
          <button type="button" disabled={loading} onClick={() => void load()} className="g-btn-secondary h-8">
            Try again
          </button>
        </div>
      )}
      <div className="g-surface overflow-hidden">
        <div className="overflow-x-auto">
          <table className="g-list w-full min-w-[640px] text-xs text-left border-collapse">
            <thead>
              <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                <th className="px-4 py-2.5 font-medium">Username</th>
                <th className="px-4 py-2.5 font-medium">Roles</th>
                <th className="px-4 py-2.5 font-medium">Name</th>
                <th className="px-4 py-2.5 font-medium">Clearance</th>
                <th className="px-4 py-2.5 font-medium">Signs in with</th>
                <th className="px-4 py-2.5 font-medium text-right">Last sign-in</th>
                <th className="px-4 py-2.5">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--color-rule)]">
              {users.map((u) => (
                <tr key={u.username} className="g-row-hover">
                  <td className="px-4 py-2.5 align-middle font-semibold text-[var(--color-ink)] whitespace-nowrap">
                    {u.username}
                    {!u.is_active && (
                      <span className="ml-3 font-normal text-[var(--verdict-critical)]">Disabled</span>
                    )}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-[var(--color-ink-2)]" title={(u.roles ?? []).join(', ')}>
                    {rolesInWords(u)}
                    {u.roles_end_at && (
                      <div className="mt-0.5 flex items-center gap-2 text-[11px] whitespace-nowrap">
                        <span className={endsSoon(u) ? 'text-[var(--verdict-critical)]' : 'text-[var(--color-muted)]'}>
                          Until {formatDay(u.roles_end_at)}
                        </span>
                        {confirmed.includes(u.username) && (
                          <span className="text-[var(--verdict-safe)]">Confirmed</span>
                        )}
                        {u.username !== currentUser?.username && !confirmed.includes(u.username) && (
                          <button
                            type="button"
                            disabled={currentUser?.second_factor_missing || confirming !== null}
                            onClick={() => void confirmRoles(u.username)}
                            className="g-btn-secondary px-2"
                            aria-label={`Confirm the roles of ${u.username}`}
                          >
                            Confirm
                          </button>
                        )}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-2.5 align-middle">
                    <div className="text-[var(--color-ink)]">{u.name}</div>
                    {u.email && <div className="text-[11px] text-[var(--color-muted)]">{u.email}</div>}
                  </td>
                  <td className="px-4 py-2.5 align-middle whitespace-nowrap">
                    <ClassificationBadge classification={u.classification} size="xs" />
                  </td>
                  <td className="px-4 py-2.5 align-middle text-[var(--color-ink-2)] whitespace-nowrap">
                    {u.retired_sign_in
                      ? 'Cannot sign in'
                      : u.single_sign_on
                      ? 'Single sign-on'
                      : u.passkeys
                        ? 'Password and passkey'
                        : u.mfa_enabled
                          ? 'Password and code'
                          : 'Password only'}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right tabular-nums text-[var(--color-muted)] whitespace-nowrap">
                    {u.last_login ? formatRelativeTime(u.last_login) : 'Never'}
                  </td>
                  <td className="px-4 py-2.5 align-middle text-right whitespace-nowrap">
                    <button
                      type="button"
                      disabled={currentUser?.second_factor_missing}
                      onClick={() => setEditing({ account: u })}
                      className="g-btn-ghost h-7! w-7! p-0!"
                      title="Edit user"
                      aria-label={`Edit ${u.username}`}
                    >
                      <Pencil className="w-3.5 h-3.5" strokeWidth={1.75} />
                    </button>
                    <button
                      type="button"
                      disabled={u.username === currentUser?.username || currentUser?.second_factor_missing}
                      onClick={() => requestDelete(u.username)}
                      className="g-btn-ghost h-7! w-7! p-0! hover:text-[var(--verdict-critical)]! hover:bg-[var(--verdict-critical-bg)]!"
                      title="Delete user"
                      aria-label={`Delete ${u.username}`}
                    >
                      <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                    </button>
                  </td>
                </tr>
              ))}
              {!loading && !error && users.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-12 text-center text-[var(--color-muted)]">
                    There are no accounts.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
      </div>
      )}

      {editing && (
        <AccountDialog
          key={editing.account?.username ?? ''}
          account={editing.account}
          onClose={() => setEditing(null)}
          onSaved={() => void load()}
        />
      )}

      <ConfirmModal
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        onConfirm={confirmDelete}
        title="Delete this user?"
        confirmLabel={deleting ? 'Deleting…' : 'Delete user'}
        busy={deleting}
        message={
          <>
            <strong>{deleteTarget}</strong> is signed out, and their API keys stop working. This cannot be undone.
          </>
        }
      />
    </div>
  );
}
