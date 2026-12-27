import { AlertTriangle, CheckCircle2, CircleHelp, FilePlus2 } from 'lucide-react';
import type { FileSignature } from '../api/types';
import { formatTimestamp } from '../lib/format';

/** What to say first, and how it looks. */
function verdict({ state, is_trusted, signer, kind }: FileSignature) {
  switch (state) {
    case 'broken':
      return { Icon: AlertTriangle, color: 'text-[var(--verdict-critical)]', title: 'The signature does not match the file' };
    case 'not_checked':
      return { Icon: CircleHelp, color: 'text-[var(--color-muted)]', title: 'Signature not checked' };
  }
  if (!is_trusted)
    return { Icon: CircleHelp, color: 'text-[var(--verdict-suspicious)]', title: 'Signer not confirmed' };
  return state === 'fits'
    ? { Icon: CheckCircle2, color: 'text-[var(--verdict-safe)]', title: `Signed by ${signer}` }
    : {
        Icon: FilePlus2,
        color: 'text-[var(--verdict-suspicious)]',
        title: `Signed by ${signer}, ${kind === 'mail' ? 'but only a part of it' : 'and added to later'}`,
      };
}

const UNCHANGED: Record<FileSignature['kind'], string> = {
  pdf: 'The file was not changed after it was signed.',
  mail: 'The text and the attachments were not changed after they were signed. The signature does not cover the subject, the date, and the receivers.',
  office: '',
};

/** The sentences below that. */
function details({ state, is_trusted, signer, issuer, kind, problem }: FileSignature): string[] {
  const doubt = problem ? [`${problem}.`] : [];
  switch (state) {
    case 'broken':
      return [
        'The file was changed after it was signed, or the signature is forged.',
        ...doubt,
        `Do not rely on the name in it: ${signer}.`,
      ];
    case 'not_checked':
      return [...doubt, `The name in it is ${signer}.`];
    case 'added_to':
    case 'fits':
      return [
        ...(is_trusted ? [] : [`The certificate says ${signer}. Anybody can write that name.`, ...doubt]),
        state === 'fits'
          ? UNCHANGED[kind]
          : kind === 'mail'
            ? 'Everything else in the mail can be from somebody else.'
            : 'What was added can change what the pages show, and this signature does not cover it.',
        ...(is_trusted ? [`The policy trusts this signer. Certificate by ${issuer}.`] : []),
      ];
  }
}

/** Who signed a file, and the files in it, before it came. */
export function FileSignatures({
  signatures,
  filename,
  fileType,
  isCleaned,
}: {
  /** Null if nobody looked for any. */
  signatures: FileSignature[] | null;
  filename: string;
  fileType: string;
  isCleaned: boolean;
}) {
  const canBeSigned = fileType === 'document/pdf' || fileType === 'document/email';
  if (!signatures?.length && !canBeSigned) return null;
  return (
    <div className="pt-3 border-t border-[var(--color-rule)] space-y-1.5">
      <h3 className="font-semibold text-[var(--color-ink)]">Signatures on the file as it came</h3>
      {!signatures?.length && (
        <p className="text-[var(--color-ink-2)]">
          {signatures ? 'None found. If you expected one, ask the sender.' : 'Not checked.'}
        </p>
      )}
      {signatures && signatures.length > 0 && (
        <ul className="space-y-3">
          {signatures.map((signature, at) => {
            const { Icon, color, title } = verdict(signature);
            return (
              <li key={at} className="flex items-start gap-2 [overflow-wrap:anywhere]">
                <Icon className={`w-3.5 h-3.5 mt-0.5 shrink-0 ${color}`} strokeWidth={1.75} aria-hidden />
                <div className="min-w-0 space-y-0.5 text-[var(--color-ink-2)]">
                  <p className={`font-medium ${signature.state === 'broken' ? color : 'text-[var(--color-ink)]'}`}>
                    {title}
                  </p>
                  {signature.place !== filename && <p>In {signature.place}</p>}
                  {details(signature).map((text) => (
                    <p key={text}>{text}</p>
                  ))}
                  {signature.signed_at && (signature.state === 'fits' || signature.state === 'added_to') && (
                    <p className="text-[11px] text-[var(--color-muted)]">
                      Time given by the signer: {formatTimestamp(signature.signed_at)}
                    </p>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {signatures && signatures.length > 0 && isCleaned && (
        <p className="text-[11px] text-[var(--color-muted)]">The cleaned copy has no signature.</p>
      )}
    </div>
  );
}
