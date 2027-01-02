import { useEffect, useMemo, useState } from 'react';
import { apiRequest, revisionOf, userApi } from '../api/client';
import type { User } from '../api/types';
import { useToast } from '../context/ToastContext';
import { classificationChoices } from '../lib/classification';
import { CopyButton } from './CopyButton';
import { useAuth } from '../context/AuthContext';
import { ADMIN_ROLE, TRANSFER_ROLES, hasRole, passwordRule } from '../lib/roles';
import { CheckField, Field } from './Field';
import { SecretInput } from './SecretInput';
import { ConfirmModal, Modal } from './Modal';

const BASE_ROLES = ['submission_create', 'submission_view'];

/** Create an account, or change that of `account`. */
export function AccountDialog({
  account,
  onClose,
  onSaved,
}: {
  account: User | null;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { user: me } = useAuth();
  const [setupCode, setSetupCode] = useState<string | null>(null);
  const toast = useToast();
  const { options, unrestricted } = useMemo(
    () => classificationChoices(me?.classification_definition),
    [me?.classification_definition]
  );
  const isOwn = account?.username === me?.username;
  /** The fields are from then, also if the list is loaded again while this is open. */
  const [seen] = useState(() => (account ? revisionOf(account) : undefined));

  const [username, setUsername] = useState('');
  const [name, setName] = useState(account?.name ?? '');
  const [email, setEmail] = useState(account?.email ?? '');
  const [password, setPassword] = useState('');
  const [mustChange, setMustChange] = useState(true);
  const [clearance, setClearance] = useState(account?.classification ?? unrestricted);
  const [isAdmin, setIsAdmin] = useState(account?.is_admin ?? false);
  const [roles, setRoles] = useState<string[]>(account?.roles ?? BASE_ROLES);
  const [isActive, setIsActive] = useState(account?.is_active ?? true);
  const [saving, setSaving] = useState(false);
  const [asking, setAsking] = useState<'reset' | 'save' | 'unlink' | null>(null);
  const [secondFactor, setSecondFactor] = useState(
    account?.passkeys ? 'passkey' : account?.mfa_enabled ? 'codes from an app' : null
  );

  // Clearances with caveats or groups cannot be chosen here, but must not be lost either.
  const clearances = options.includes(clearance) ? options : [clearance, ...options];
  const signsOut =
    account !== null &&
    (password !== '' ||
      !isActive ||
      (account.is_admin && !isAdmin) ||
      TRANSFER_ROLES.some(
        ({ role }) => hasRole(account.roles, role) && !hasRole(roles, role)
      ) ||
      (clearance !== account.classification &&
        (!options.includes(account.classification) ||
          options.indexOf(clearance) < options.indexOf(account.classification))));

  /** Who the links are for that end with their access. */
  const [partners, setPartners] = useState<string[] | null>(null);
  useEffect(() => {
    if (asking !== 'save' || !account) return;
    apiRequest<{ items: Array<{ created_by: string; entity_name: string }> }>('/api/v4/shares?active_only=true&limit=500').then(
      ({ items }) => setPartners(items.filter((it) => it.created_by === account.username).map((it) => it.entity_name)),
      () => undefined
    );
  }, [asking, account]);

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!account && (!username.trim() || !password)) {
      toast.error('Username and password are required.');
    } else if (signsOut) {
      setAsking('save');
    } else {
      void save();
    }
  };

  const save = async () => {
    const target = account?.username ?? username.trim();
    const others = roles.filter((role) => role !== ADMIN_ROLE);
    setSaving(true);
    try {
      await userApi.save(target, {
        name: name.trim() || target,
        email: email.trim(),
        ...(password ? { password, must_change_password: mustChange } : {}),
        // Not about oneself: then the server need not check whether an administrator remains.
        ...(isOwn
          ? {}
          : {
              classification: clearance,
              is_admin: isAdmin,
              is_active: isActive,
              roles: isAdmin ? [ADMIN_ROLE, ...others] : others,
            }),
        create_only: !account,
      }, seen);
      toast.success(account ? `Saved ${target}` : `Created user ${target}`);
      onSaved();
      onClose();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save the user');
    } finally {
      setSaving(false);
      setAsking(null);
    }
  };

  // Where passkeys are a must, they need one to add their first passkey, or another after they lost theirs.
  const hasProvider = Boolean(account?.single_sign_on && !account.retired_sign_in);
  const canHaveCode = me?.passkey_required && !isOwn && !account?.single_sign_on;
  const makeCode = async () => {
    if (!account) return;
    // A second code would end the first one, and so would a reset.
    setSaving(true);
    try {
      setSetupCode((await userApi.makePasskeyCode(account.username)).code);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The code could not be made');
    } finally {
      setSaving(false);
    }
  };

  const endLink = async () => {
    if (!account) return;
    setSaving(true);
    try {
      await userApi.endSignOn(account.username);
      toast.success(`Ended the link of ${account.username} to Entra ID`);
      onSaved();
      onClose();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The link could not be ended');
    } finally {
      setSaving(false);
      setAsking(null);
    }
  };

  const resetSecondFactor = async () => {
    if (!account) return;
    setSaving(true);
    try {
      await userApi.resetMfa(account.username);
      toast.success(`Reset the second factor of ${account.username}`);
      setSecondFactor(null);
      setSetupCode(null);
      onSaved();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to reset the second factor');
    } finally {
      setSaving(false);
      setAsking(null);
    }
  };

  return (
    <>
      <Modal
        open
        onClose={onClose}
        title={account ? `Edit ${account.username}` : 'Create user'}
        footer={
          <>
            <button type="button" onClick={onClose} className="g-btn-secondary">
              Cancel
            </button>
            <button type="submit" form="account-form" disabled={saving} className="g-btn-primary">
              {account ? (saving ? 'Saving…' : 'Save') : saving ? 'Creating…' : 'Create user'}
            </button>
          </>
        }
      >
        <form id="account-form" onSubmit={submit} className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {!account && (
              <Field label="Username">
                <input
                  type="text"
                  required
                  autoComplete="off"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="jdoe"
                  className="g-input"
                />
              </Field>
            )}
            <Field label="Name">
              <input
                type="text"
                autoComplete="off"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Jane Doe"
                className="g-input"
              />
            </Field>
            <Field label="Email" className={account ? undefined : 'sm:col-span-2'}>
              <input
                type="email"
                autoComplete="off"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@example.org"
                className="g-input"
              />
            </Field>
          </div>

          {account?.retired_sign_in && (
            <p role="status" className="text-[11px] text-[var(--verdict-suspicious)]">
              This person cannot sign in now, because their single sign-on ended. Link the
              account under Single sign-on, or set a password here. With a password it becomes an account of Gantry
              itself, and can still be linked later.
            </p>
          )}
          {hasProvider && (
            <div className="flex items-center justify-between gap-3">
              <p className="text-[11px] text-[var(--color-muted)]">
                Signs in through single sign-on. If the provider has group mappings, they set the roles and
                clearance again at each sign-in.
              </p>
              {!isOwn && (
                <button
                  type="button"
                  disabled={saving}
                  onClick={() => setAsking('unlink')}
                  className="g-btn-secondary shrink-0 px-2.5"
                >
                  End link
                </button>
              )}
            </div>
          )}

          {isOwn ? (
            <p className="text-[11px] text-[var(--color-muted)]">
              This is your own account. Another administrator can change its access. Change your password
              on the Account page.
            </p>
          ) : (
            <>
              <Field
                label="Clearance"
                hint="They cannot see anything that has a higher marking."
              >
                <select
                  value={clearance}
                  onChange={(e) => setClearance(e.target.value)}
                  className="g-input"
                >
                  {clearances.map((marking) => (
                    <option key={marking} value={marking}>
                      {marking}
                    </option>
                  ))}
                </select>
              </Field>

              <fieldset className="space-y-2">
                <legend className="text-xs font-medium text-[var(--color-ink-2)] mb-1.5">Roles</legend>
                <p className="text-[11px] text-[var(--color-muted)]">
                  Without any of these, they are an analyst: they can submit files and see what their
                  clearance allows.
                </p>
                <CheckField
                  label="Administrator"
                  hint="Can change every setting and account, and review transfers."
                  checked={isAdmin}
                  onChange={setIsAdmin}
                />
                {TRANSFER_ROLES.map(({ role, label, hint }) => (
                  <CheckField
                    key={role}
                    label={label}
                    hint={hint}
                    checked={hasRole(roles, role)}
                    onChange={(checked) =>
                      setRoles(
                        checked
                          ? [...roles, role]
                          : roles.filter((r) => r.trim().toLowerCase() !== role)
                      )
                    }
                  />
                ))}
              </fieldset>

              {!hasProvider && (
                <div className="space-y-2">
                  <Field
                    label={account ? 'New password (optional)' : 'First password'}
                    hint={
                      (account ? 'Leave this empty to keep the password they have. ' : '') +
                      passwordRule(me?.password_min_chars)
                    }
                  >
                    <SecretInput
                      name="password"
                      required={!account}
                      autoComplete="new-password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                    />
                  </Field>
                  {(!account || password !== '') && (
                    <CheckField
                      label={
                        account
                          ? 'Ask for a new password at the next sign-in'
                          : 'Ask for a new password at first sign-in'
                      }
                      checked={mustChange}
                      onChange={setMustChange}
                    />
                  )}
                </div>
              )}

              {account && (
                <>
                  <div className="flex items-center justify-between gap-3 border-t border-[var(--color-rule)] pt-3 text-xs text-[var(--color-ink-2)]">
                    <span>Two-factor authentication: {secondFactor ?? 'not set up'}</span>
                    {canHaveCode && !setupCode && (
                      <button
                        type="button"
                        disabled={saving}
                        onClick={() => void makeCode()}
                        className="g-btn-secondary px-2.5"
                      >
                        Make a code for a passkey
                      </button>
                    )}
                    {secondFactor && !isOwn && (
                      <button
                        type="button"
                        disabled={saving}
                        onClick={() => setAsking('reset')}
                        className="g-btn-secondary px-2.5"
                      >
                        Reset
                      </button>
                    )}
                  </div>
                  {setupCode && (
                    <div role="status" className="space-y-1 text-xs text-[var(--color-ink-2)]">
                      <p className="font-medium text-[var(--color-ink)]">
                        Code for {account.username} to add a passkey
                      </p>
                      <p className="flex items-center gap-2">
                        <span className="font-mono text-[13px] text-[var(--color-ink)]">{setupCode}</span>
                        <CopyButton value={setupCode} label="Copy" />
                      </p>
                      <p>
                        Give it to {account.username} in person, and check that it is really them. They enter it under
                        Account within a day. It works already, also if you cancel here, and it is shown only now.
                      </p>
                    </div>
                  )}
                  <CheckField
                    label="Account is active"
                    hint="Somebody whose account is not active cannot sign in. Their files and history stay."
                    checked={isActive}
                    onChange={setIsActive}
                  />
                </>
              )}

            </>
          )}
        </form>
      </Modal>

      <ConfirmModal
        open={asking === 'save'}
        onClose={() => setAsking(null)}
        onConfirm={save}
        busy={saving}
        title={`Save and sign ${account?.username} out?`}
        confirmLabel="Save and sign out"
        message={
          <>
            They are signed out everywhere, their API keys are deleted, their share links stop working, and
            workflows that they made are turned off. This cannot be undone.
            {partners && partners.length > 0 && (
              <span className="block pt-2 font-medium text-[var(--color-ink)] [overflow-wrap:anywhere]">
                {partners.length === 1 ? 'One link for a partner ends' : `${partners.length} links for partners end`}:{' '}
                {[...new Set(partners)].join(', ')}. Somebody else has to make new ones, if the partners still need them.
              </span>
            )}
            {partners?.length === 0 && <span className="block pt-2">They have no links for partners that still work.</span>}
          </>
        }
      />

      <ConfirmModal
        open={asking === 'unlink'}
        onClose={() => setAsking(null)}
        onConfirm={endLink}
        busy={saving}
        title="End the link to Entra ID?"
        confirmLabel="End link"
        message={
          <>
            Do this if <strong>{account?.username}</strong> has another object ID in Entra ID now, or if the wrong
            person was linked. They are signed out everywhere, their API keys are deleted, their share links stop
            working, and workflows that they made are turned off. Nobody can sign in with the account until you link
            it again under Single sign-on, or give it a password here. Until then, new accounts cannot be created at
            sign-in.
          </>
        }
      />

      <ConfirmModal
        open={asking === 'reset'}
        onClose={() => setAsking(null)}
        onConfirm={resetSecondFactor}
        busy={saving}
        title="Reset the second factor?"
        confirmLabel="Reset second factor"
        message={
          <>
            Do this if <strong>{account?.username}</strong> has lost their device. Check first that it is
            really them who is asking. They are signed out everywhere, their API keys are deleted, and
            they can sign in with only their password until they set it up again. If somebody else could know their
            password, give them a new one as well.
          </>
        }
      />
    </>
  );
}
