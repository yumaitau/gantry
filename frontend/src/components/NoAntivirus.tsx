import { useState } from 'react';
import { ApiError, apiRequest } from '../api/client';
import type { SystemStatusResponse } from '../api/types';
import { formatTimestamp } from '../lib/format';
import { Field } from './Field';

const LINE = 'g-surface px-4 py-3 text-xs space-y-3';

/** An antivirus is required by default. An administrator can take it upon themselves that files go all the same. */
export function NoAntivirus({ antivirus, onChanged }: { antivirus: SystemStatusResponse['antivirus']; onChanged: () => void }) {
  const [isAsking, setIsAsking] = useState(false);
  const [why, setWhy] = useState('');
  const [isBusy, setIsBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  if (!antivirus) return null;
  const accepted = antivirus.works_without;
  if (antivirus.is_set_up && !accepted) return null;

  const save = async (accept: boolean) => {
    setIsBusy(true);
    setProblem(null);
    setNote(null);
    try {
      await apiRequest<unknown>('/api/v4/system/without-antivirus', {
        method: 'PUT',
        body: { accept, why: accept ? why.trim() : '' },
      });
      setIsAsking(false);
      onChanged();
    } catch (err) {
      if (err instanceof ApiError && err.statusCode === 202) {
        setIsAsking(false);
        setNote('A second administrator has to agree, under Changes. Until then, nothing changes.');
      } else {
        setProblem(err instanceof Error ? err.message : 'It could not be saved');
      }
    } finally {
      setIsBusy(false);
    }
  };

  return (
    <div className={`${LINE} text-[var(--verdict-critical)] border-[var(--verdict-critical)]`}>
      {accepted ? (
        <p role="alert">
          <strong>Files go without an antivirus.</strong> {accepted.by} has accepted that on {formatTimestamp(accepted.at)}:{' '}
          {accepted.why}
          {antivirus.is_set_up && '. One is set up now, so this can end.'}
        </p>
      ) : (
        <p role="alert">
          <strong>No antivirus is set up. Files and mail are held by default.</strong> Set one up, such as ClamAV with{' '}
          <code>GANTRY_CLAMD_ADDR</code>. Empty files and files cleared by the safelist are exempt. Other checks still apply.
        </p>
      )}
      {!isAsking && (
        <button
          type="button"
          disabled={isBusy}
          onClick={() => (accepted ? void save(false) : setIsAsking(true))}
          className="g-btn-secondary"
        >
          {accepted ? 'Hold files again that no antivirus has scanned' : 'Let files go without an antivirus…'}
        </button>
      )}
      {isAsking && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void save(true);
          }}
          className="space-y-3 text-[var(--color-ink)]"
        >
          <p>
            If files go without an antivirus, known malware can leave without anybody noticing. Your name, the time, and the reason stay
            here and in the audit log. With outgoing mail configured, Gantry emails administrators who have an address.
          </p>
          <Field label="Why files may go without an antivirus">
            <input
              value={why}
              onChange={(e) => setWhy(e.target.value)}
              required
              maxLength={500}
              className="g-input text-xs"
              placeholder="For example: the mail server behind Gantry scans everything"
            />
          </Field>
          <div className="flex flex-wrap gap-2">
            <button type="submit" disabled={isBusy || !why.trim()} className="g-btn-danger">
              Let files go without an antivirus
            </button>
            <button type="button" onClick={() => setIsAsking(false)} className="g-btn-secondary">
              Cancel
            </button>
          </div>
        </form>
      )}
      {problem && <p role="alert">{problem}</p>}
      {note && <p role="status">{note}</p>}
    </div>
  );
}
