import { useState } from 'react';
import { Loader2, Send } from 'lucide-react';
import { apiRequest } from '../api/client';
import { formatTimestamp } from '../lib/format';

/** The mail that a held file is a part of. */
export interface HeldMail {
  sender: string;
  recipients: string[];
  subject?: string;
  /** Who wrote it, as the mail says. */
  from?: string;
  /** Missing until somebody approved it. */
  delivery?: {
    state: 'delivered' | 'held_again' | 'waiting' | 'failed';
    /** Why not, who did not get it, or the ID of the transfer that has to be decided next. */
    detail?: string;
    tries: number;
    at: string;
  };
}

/** Whether the mail names an address that it did not come from, also in the name in front of it. */
function namesSomebodyElse(from: string, sender: string): boolean {
  const addresses = from.toLowerCase().match(/[^\s<>,;:"()]+@[^\s<>,;:"()]+/g) ?? [];
  return addresses.length === 0 || addresses.some((it) => it !== sender.trim().toLowerCase());
}

/** While Gantry sends it, there is no detail yet. */
const settled = (mail?: HeldMail) => mail?.delivery?.state !== 'waiting' || Boolean(mail.delivery.detail);

/** Says what approving does to a mail, and what became of it. */
export function HeldMailNote({
  id,
  mail,
  status,
  nobodyCanApprove,
  onOpen,
  onSent,
}: {
  id: string;
  mail: HeldMail;
  status: string;
  nobodyCanApprove: boolean;
  onOpen: (id: string) => void;
  /** Missing for people who may not send it. */
  onSent?: (transfer: unknown) => Promise<void>;
}) {
  const { delivery } = mail;
  const [isSending, setIsSending] = useState(false);
  const [refusal, setRefusal] = useState<string | null>(null);
  const waits = delivery?.state === 'failed' || (delivery?.state === 'waiting' && Boolean(delivery.detail));
  const canSend = status === 'approved_released' && waits && onSent;

  const send = async () => {
    setIsSending(true);
    setRefusal(null);
    const path = `/api/v4/transfer/quarantine/${encodeURIComponent(id)}`;
    try {
      let transfer = await apiRequest<{ mail?: HeldMail }>(`${path}/review`, { method: 'POST', body: { action: 'send' } });
      // It says why if it did not work again.
      const before = delivery?.at;
      for (let n = 0; n < 15 && (transfer.mail?.delivery?.at === before || !settled(transfer.mail)); n += 1) {
        await new Promise((done) => window.setTimeout(done, 1000));
        transfer = await apiRequest<{ mail?: HeldMail }>(path);
      }
      await onSent?.(transfer);
    } catch (err) {
      setRefusal(err instanceof Error ? err.message : 'The server did not answer. Look at the mail again.');
    } finally {
      setIsSending(false);
    }
  };
  let news = null;
  if (status === 'pending_review') {
    news = nobodyCanApprove ? null : (
      <p>
        If you approve this part, Gantry checks the mail again and sends it on. Your approval covers only the problems
        listed here. If anything else is found, the mail is held again.
      </p>
    );
  } else if (status === 'approved_released') {
    if (delivery?.state === 'delivered') {
      news = (
        <p>
          The mail was delivered, {formatTimestamp(delivery.at)}.{delivery.detail && ` ${delivery.detail}.`}
        </p>
      );
    } else if (delivery?.state === 'held_again') {
      const next = delivery.detail ?? '';
      news = (
        <p>
          The mail was not delivered yet. Another part of it has to be decided too:{' '}
          <button type="button" className="underline text-[var(--color-ink)]" onClick={() => onOpen(next)}>
            open {next}
          </button>
        </p>
      );
    } else if (delivery?.state === 'failed') {
      news = (
        <p className="font-medium text-[var(--verdict-suspicious)]">
          The mail was not delivered, and Gantry does not try again. {delivery.detail}.
        </p>
      );
    } else {
      news = (
        <p>
          {delivery?.detail
            ? `The mail was not delivered yet. ${delivery.detail}. Gantry tries again after 2, 4, 8 minutes and so on, then each hour, for up to five days.`
            : 'The mail is being sent.'}
        </p>
      );
    }
  } else {
    news = <p>The mail does not go to anybody.</p>;
  }
  return (
    <div className="pt-3 border-t border-[var(--color-rule)] space-y-1.5 text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
      <h3 className="font-semibold text-[var(--color-ink)]">Part of a mail</h3>
      <p>
        From {mail.sender || 'nobody'} to {mail.recipients.join(', ')}
      </p>
      {mail.from && namesSomebodyElse(mail.from, mail.sender) && (
        <p>The mail itself says that it is from {mail.from}</p>
      )}
      {mail.subject && <p>Subject: {mail.subject}</p>}
      <div role="status">{news}</div>
      {canSend && (
        <button type="button" onClick={() => void send()} disabled={isSending} className="g-btn-secondary">
          {isSending ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
          ) : (
            <Send className="w-3.5 h-3.5" strokeWidth={1.75} />
          )}
          Send now
        </button>
      )}
      {refusal && (
        <p role="alert" className="text-[var(--verdict-critical)]">
          {refusal}
        </p>
      )}
    </div>
  );
}
