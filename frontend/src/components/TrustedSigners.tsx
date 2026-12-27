import { useRef, useState } from 'react';
import { Plus, X } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { TrustedSigner } from '../api/types';
import { formatDay } from '../lib/format';
import { FormError } from './Field';

/** Say what is in certificates. */
export const readSigners = (certificates: string) =>
  apiRequest<TrustedSigner[]>('/api/v4/transfer/signers/read', { method: 'POST', body: { certificates } });

/** The text of a certificate file. Windows often saves them in binary. */
async function textOf(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (bytes[0] !== 0x30) return new TextDecoder().decode(bytes);
  const base64 = btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(''));
  const lines = base64.match(/.{1,64}/g) ?? [];
  return ['-----BEGIN CERTIFICATE-----', ...lines, '-----END CERTIFICATE-----'].join('\n');
}

/** The certificates that a transfer policy trusts. */
export function TrustedSigners({
  signers,
  onChange,
}: {
  signers: TrustedSigner[];
  onChange: (signers: TrustedSigner[]) => void;
}) {
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  const add = async (files: File[]) => {
    setError(null);
    const all = [...signers];
    for (const file of files) {
      try {
        for (const signer of await readSigners(await textOf(file))) {
          if (!all.some((other) => other.sha256 === signer.sha256)) all.push(signer);
        }
      } catch (err) {
        setError(`${file.name}: ${err instanceof Error ? err.message : 'it could not be read'}`);
      }
    }
    if (all.length > signers.length) onChange(all);
  };

  return (
    <div className="space-y-2">
      <p className="text-xs font-medium text-[var(--color-ink-2)]">Certificates that this policy trusts</p>
      {signers.length > 0 && (
        <ul className="border border-[var(--color-rule)] rounded-[var(--radius-sm)] divide-y divide-[var(--color-rule)]">
          {signers.map((signer) => (
            <li key={signer.sha256} className="flex items-center gap-2 pl-3 pr-1 py-1.5 text-xs">
              <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                <p className="text-[var(--color-ink)]">{signer.name}</p>
                <p className="text-[11px] text-[var(--color-muted)]">
                  {signer.is_authority ? 'Trusts everybody whose certificate it made.' : 'Trusts only this signer.'}
                  {signer.good_until && ` Valid until ${formatDay(signer.good_until)}.`}
                </p>
                <p className="text-[11px] text-[var(--color-muted)]">
                  Fingerprint (SHA-256): <span className="font-mono">{signer.sha256}</span>
                </p>
              </div>
              <button
                type="button"
                aria-label={`Remove ${signer.name}`}
                onClick={() => {
                  onChange(signers.filter((other) => other !== signer));
                  button.current?.focus();
                }}
                className="g-btn-ghost h-8 w-8 p-0! shrink-0"
              >
                <X className="w-3.5 h-3.5" strokeWidth={1.75} />
              </button>
            </li>
          ))}
        </ul>
      )}
      {signers.length > 0 && (
        <p className="text-[11px] text-[var(--color-muted)]">
          Compare each fingerprint with one that you got from the owner in another way. Gantry does not ask
          whether a certificate was withdrawn. If one was, remove it here.
        </p>
      )}
      <input
        ref={input}
        type="file"
        multiple
        accept=".pem,.crt,.cer,.der"
        aria-label="Certificate files"
        className="sr-only"
        tabIndex={-1}
        onChange={(e) => {
          void add([...(e.target.files ?? [])]);
          e.target.value = '';
        }}
      />
      <button
        type="button"
        ref={button}
        onClick={() => input.current?.click()}
        className="g-btn-secondary h-8 text-xs"
      >
        <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
        Add certificate
      </button>
      <FormError>{error}</FormError>
    </div>
  );
}
