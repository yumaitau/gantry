import { CheckCircle2, CircleHelp, AlertTriangle } from 'lucide-react';
import type { FileSignature } from '../api/types';
import { formatTimestamp } from '../lib/format';

/** What Gantry found out about the file. */
const FOUND: Record<FileSignature['state'], string> = {
  fits: 'Nothing was changed since.',
  added_to: 'Something was added after that. What was signed is unchanged.',
  broken: 'It does not fit. The file was changed after it was signed, or the signature is not real.',
  not_checked: 'Gantry could not check it.',
};

function look({ state, is_trusted }: FileSignature) {
  if (state === 'broken') return { Icon: AlertTriangle, color: 'text-[var(--verdict-critical)]' };
  if (state === 'fits' && is_trusted) return { Icon: CheckCircle2, color: 'text-[var(--verdict-safe)]' };
  return { Icon: CircleHelp, color: 'text-[var(--color-muted)]' };
}

function name({ signer, state, is_trusted }: FileSignature) {
  if (is_trusted) return signer;
  if (state === 'broken' || state === 'not_checked') return `Supposed to be by ${signer}`;
  return `By somebody who calls themselves ${signer}`;
}

/** Who signed a file, and the files in it, before it came. */
export function FileSignatures({ signatures, filename }: { signatures: FileSignature[]; filename: string }) {
  if (signatures.length === 0) return null;
  return (
    <div className="pt-3 border-t border-[var(--color-rule)] space-y-1.5">
      <h3 className="font-semibold text-[var(--color-ink)]">Signatures</h3>
      <ul className="space-y-2">
        {signatures.map((signature, at) => {
          const { Icon, color } = look(signature);
          return (
            <li key={at} className="flex items-start gap-2 [overflow-wrap:anywhere]">
              <Icon className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${color}`} strokeWidth={1.75} aria-hidden />
              <div className="min-w-0">
                <p className="text-[var(--color-ink)]">
                  {name(signature)}
                  {signature.signed_at && (
                    <span className="text-[var(--color-muted)]">, {formatTimestamp(signature.signed_at)}</span>
                  )}
                </p>
                {signature.place !== filename && (
                  <p className="text-[11px] text-[var(--color-muted)]">{signature.place}</p>
                )}
                <p className={signature.state === 'broken' ? `font-medium ${color}` : 'text-[var(--color-ink-2)]'}>
                  {FOUND[signature.state]}
                </p>
                {signature.problem && <p className="text-[var(--color-ink-2)]">{signature.problem}.</p>}
                {signature.is_trusted && (
                  <p className="text-[11px] text-[var(--color-muted)]">Certificate by {signature.issuer}</p>
                )}
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
