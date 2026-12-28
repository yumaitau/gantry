import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { KeyRound, Plus } from 'lucide-react';
import { authApi } from '../api/client';
import type { MyPasskeys, PasskeyRecord } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { formatDay, formatRelativeTime } from '../lib/format';
import { hasPasskeys, makePasskey } from '../lib/passkeys';
import { Field, FormError } from './Field';
import { Modal } from './Modal';

/** The passkeys and security keys of whoever is signed in. */
export function Passkeys({
  onCount,
  onChange,
  codesChanged,
}: {
  onCount: (count: number) => void;
  onChange: () => void;
  /** How often codes were turned on or off: adding a passkey asks for something else then. */
  codesChanged: number;
}) {
  const toast = useToast();
  const { user, refresh } = useAuth();
  const [mine, setMine] = useState<MyPasskeys | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isAdding, setIsAdding] = useState(false);
  const [removing, setRemoving] = useState<PasskeyRecord | null>(null);

  const load = useCallback(async () => {
    try {
      const found = await authApi.passkeys();
      setMine(found);
      onCount(found.passkeys.length);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The passkeys could not be loaded');
    }
  }, [onCount]);
  useEffect(() => {
    void load();
  }, [load, codesChanged]);
  // What the caller may do can be different now.
  const reload = () => {
    void load();
    void refresh();
    // The API keys can be gone.
    onChange();
  };

  // The identity provider signs these people in, and asks them for what it wants.
  if (user?.no_auth || (user?.single_sign_on && !mine?.passkeys.length)) return null;
  const isHere = mine?.address === window.location.origin;
  const isLocked = mine?.needs === 'passkey';
  const canAdd = isHere && hasPasskeys() && !isLocked;
  return (
    <section className="g-surface overflow-hidden" aria-labelledby="passkeys">
      <div className="g-panel-header">
        <h2 id="passkeys" className="text-[13px] font-semibold text-[var(--color-ink)]">
          Passkeys and security keys
        </h2>
        {canAdd && (
          <button type="button" onClick={() => setIsAdding(true)} className="g-btn-secondary h-8 text-xs">
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
            Add
          </button>
        )}
      </div>
      {error && <div className="p-4"><FormError>{error}</FormError></div>}
      {mine && mine.passkeys.length > 0 && (
        <ul className="divide-y divide-[var(--color-rule)]">
          {mine.passkeys.map((passkey) => (
            <li key={passkey.id} className="px-4 py-2.5 flex items-center gap-3 text-xs">
              <KeyRound className="w-3.5 h-3.5 shrink-0 text-[var(--color-muted)]" strokeWidth={1.75} aria-hidden />
              <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                <p className="font-medium text-[var(--color-ink)]">{passkey.name}</p>
                <p className="text-[11px] text-[var(--color-muted)]">
                  Added {formatDay(passkey.created_at)},{' '}
                  {passkey.last_used_at ? `last used ${formatRelativeTime(passkey.last_used_at)}` : 'not used yet'}
                </p>
              </div>
              {!isLocked && (
                <button
                  type="button"
                  onClick={() => setRemoving(passkey)}
                  aria-label={`Remove ${passkey.name}`}
                  className="g-btn-ghost h-8 px-2.5 text-xs"
                >
                  Remove
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {mine && (
        <p className="px-4 py-3 border-t border-[var(--color-rule)] text-xs text-[var(--color-ink-2)] first-of-type:border-t-0">
          {isLocked &&
            'Sign in with your passkey to change them. If you lost it, ask an administrator to reset your second factor. '}
          {mine.passkeys.length === 1 &&
            !isLocked &&
            'Add a second one, on another device. If you lose the only one, you need a recovery code or an administrator. '}
          {mine.passkeys.length === 0 &&
            canAdd &&
            'Sign in with your fingerprint, your face, or a security key, after your password. A fake sign-in page cannot steal it, as it could a code.'}
          {!mine.address &&
            (user?.is_admin
              ? 'Set GANTRY_PUBLIC_URL to the address of Gantry in the browser to use passkeys.'
              : 'Passkeys are not set up on this Gantry.')}
          {mine.address && !isHere && (
            <>
              Passkeys work only at{' '}
              <a href={`${mine.address}/account`} className="text-[var(--color-link)] hover:underline">
                {mine.address}
              </a>
              .
            </>
          )}
          {isHere && !hasPasskeys() && 'This browser does not know passkeys.'}
        </p>
      )}
      {isAdding && mine && (
        <AddPasskey
          mine={mine}
          onClose={() => setIsAdding(false)}
          onAdded={(added) => {
            setIsAdding(false);
            toast.success(`${added.name} is added`);
            reload();
          }}
        />
      )}
      {removing && mine && (
        <RemovePasskey
          passkey={removing}
          mine={mine}
          onClose={() => setRemoving(null)}
          onRemoved={() => {
            toast.success(`${removing.name} is removed`);
            setRemoving(null);
            reload();
          }}
        />
      )}
    </section>
  );
}

/** The password, and the code of an app or a recovery code if the account asks for one. */
function useOwner(mine: MyPasskeys) {
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const isRecoveryCode = mine.needs === 'recovery_code';
  const fields = (
    <>
      <Field label="Your password">
        <input
          type="password"
          required
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="g-input"
        />
      </Field>
      {(mine.needs === 'code' || isRecoveryCode) && (
        <Field
          label={isRecoveryCode ? 'Recovery code' : 'Code'}
          hint={isRecoveryCode ? undefined : 'From your authenticator app, or a recovery code.'}
        >
          <input
            type="text"
            required
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            className="g-input font-mono"
          />
        </Field>
      )}
    </>
  );
  return { fields, owner: { current_password: password, ...(code.trim() ? { code: code.trim() } : {}) } };
}

function AddPasskey({
  mine,
  onClose,
  onAdded,
}: {
  mine: MyPasskeys;
  onClose: () => void;
  onAdded: (added: PasskeyRecord) => void;
}) {
  const { user } = useAuth();
  const [name, setName] = useState('');
  const [setupCode, setSetupCode] = useState('');
  const { fields, owner } = useOwner(mine);
  const [error, setError] = useState<string | null>(null);
  const [step, setStep] = useState<'form' | 'device'>('form');
  const waiting = useRef<AbortController | null>(null);
  // A key that is touched after this dialog is gone adds nothing.
  useEffect(() => () => waiting.current?.abort(), []);

  const add = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setStep('device');
    const controller = new AbortController();
    waiting.current = controller;
    try {
      const asked = await authApi.startPasskey(
        mine.needs_setup_code ? { ...owner, setup_code: setupCode } : owner
      );
      const credential = await makePasskey(asked.options, controller.signal);
      if (controller.signal.aborted) return;
      onAdded(await authApi.finishPasskey(asked.id, name.trim(), credential));
    } catch (err) {
      if (controller.signal.aborted) return;
      setError(err instanceof Error ? err.message : 'The passkey could not be added');
      setStep('form');
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title="Add a passkey or security key"
      maxWidth="max-w-md"
      footer={
        <>
          <button type="button" onClick={onClose} className="g-btn-secondary">
            Cancel
          </button>
          <button type="submit" form="add-passkey" disabled={step === 'device'} className="g-btn-primary">
            {step === 'device' ? 'Waiting for your device…' : 'Continue'}
          </button>
        </>
      }
    >
      <form id="add-passkey" onSubmit={(e) => void add(e)} className="space-y-4">
        <Field label="Name" hint="So that you can tell it from others, such as Work laptop or Blue key.">
          <input
            type="text"
            required
            maxLength={60}
            autoComplete="off"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="g-input"
          />
        </Field>
        {fields}
        {mine.needs_setup_code && (
          <Field
            label="Code from an administrator"
            hint={
              'An administrator makes this code under Users and gives it to you in person. It works for one day.' +
              (user?.is_admin
                ? ' If nobody else can do that, make it on the server with gantry --passkey-code.'
                : '')
            }
          >
            <input
              type="text"
              required
              autoComplete="off"
              spellCheck={false}
              value={setupCode}
              onChange={(e) => setSetupCode(e.target.value)}
              className="g-input font-mono"
            />
          </Field>
        )}
        {mine.passkeys.length === 0 && (
          <p className="text-xs text-[var(--color-ink-2)]">
            From the next sign-in, Gantry asks for your password and this passkey, and not for a code from an app.
            Adding it signs you out everywhere else, and the API keys that you made stop working.
          </p>
        )}
        <FormError>{error}</FormError>
      </form>
    </Modal>
  );
}

function RemovePasskey({
  passkey,
  mine,
  onClose,
  onRemoved,
}: {
  passkey: PasskeyRecord;
  mine: MyPasskeys;
  onClose: () => void;
  onRemoved: () => void;
}) {
  const { fields, owner } = useOwner(mine);
  const [error, setError] = useState<string | null>(null);
  const [isBusy, setIsBusy] = useState(false);

  const remove = async (event: FormEvent) => {
    event.preventDefault();
    setIsBusy(true);
    setError(null);
    try {
      await authApi.removePasskey(passkey.id, owner);
      onRemoved();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The passkey could not be removed');
      setIsBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title={`Remove ${passkey.name}?`}
      maxWidth="max-w-md"
      footer={
        <>
          <button type="button" onClick={onClose} className="g-btn-secondary">
            Cancel
          </button>
          <button type="submit" form="remove-passkey" disabled={isBusy} className="g-btn-primary">
            Remove
          </button>
        </>
      }
    >
      <form id="remove-passkey" onSubmit={(e) => void remove(e)} className="space-y-4">
        <p className="text-xs text-[var(--color-ink-2)]">
          It cannot be used to sign in any more. You are signed out everywhere else, and the API keys that you made
          stop working.
          {mine.passkeys.length === 1 &&
            ' It is your only one. After that, your password is enough, unless you use codes from an app.'}
        </p>
        {fields}
        <FormError>{error}</FormError>
      </form>
    </Modal>
  );
}
