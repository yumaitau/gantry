import { useEffect, useState } from 'react';
import { RotateCcw, Undo2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import { formatTimestamp } from '../lib/format';
import { BusyButton } from './BusyButton';

interface Answer {
  had_left?: number;
  /** Only for reviewers, auditors, and administrators. */
  had_left_to?: Array<{ who: string; at: string | null }>;
  links_ended?: number;
  /** Links to the same file that somebody had made before, for another reason. */
  links_left?: number;
}

/** What somebody can undo, and what they have to know before. */
const KINDS = {
  /** A release that was a mistake */
  'take-back': {
    action: 'withdraw',
    button: 'Take back the release',
    about:
      'Nobody can get the file through this transfer any more, and its links end. Copies that are out already stay: with people, on drives, and in the folders of connectors. If the same file was released in another transfer too, that release stays.',
    why: 'Why the release is taken back',
    confirm: 'Take back',
    icon: Undo2,
  },
  /** A file of one's own that nobody has decided about */
  'call-off': {
    action: 'withdraw',
    button: 'Call it off',
    about: 'Nobody has to decide about the file any more, and it does not go. If you need it later, send it again.',
    why: 'Why it is called off',
    confirm: 'Call off',
    icon: Undo2,
  },
  /** A rejection that was a mistake */
  'put-back': {
    action: 'reopen',
    button: 'Put back for review',
    about: 'The file waits for a decision again, and needs all of its approvals again. Nothing leaves by this.',
    why: 'Why it is put back',
    confirm: 'Put back',
    icon: RotateCcw,
  },
} as const;

/** A button that asks why, and then undoes a decision. */
export function Undo({
  kind,
  id,
  onAsk,
  onDone,
}: {
  kind: keyof typeof KINDS;
  id: string;
  onAsk: () => void;
  onDone: (transfer: unknown) => Promise<void>;
}) {
  const { action, button, about, why: whyLabel, confirm, icon: Icon } = KINDS[kind];
  const ask = () => {
    onAsk();
    setIsAsking(true);
  };
  const [isAsking, setIsAsking] = useState(false);
  const [why, setWhy] = useState('');
  const [isSending, setIsSending] = useState(false);
  const [refusal, setRefusal] = useState<string | null>(null);

  const undo = async () => {
    setIsSending(true);
    setRefusal(null);
    try {
      const transfer = await apiRequest<unknown>(`/api/v4/transfer/quarantine/${encodeURIComponent(id)}/review`, {
        method: 'POST',
        body: { action, justification: why.trim() },
      });
      await onDone(transfer);
    } catch (err) {
      setRefusal(err instanceof Error ? err.message : 'The server did not answer. Look at the transfer again.');
      setIsSending(false);
    }
  };

  if (!isAsking) {
    return (
      <button type="button" onClick={ask} className="g-btn-secondary">
        <Icon className="w-3.5 h-3.5" strokeWidth={1.75} />
        {button}
      </button>
    );
  }
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void undo();
      }}
      className="w-full space-y-2 pt-2"
    >
      <p className="text-xs text-[var(--color-ink-2)]">{about}</p>
      <label htmlFor="undo-why" className="block text-xs font-medium text-[var(--color-ink-2)]">
        {whyLabel}
      </label>
      <textarea
        id="undo-why"
        rows={2}
        value={why}
        onChange={(e) => setWhy(e.target.value)}
        className="g-textarea text-xs"
        autoFocus
        required
      />
      {refusal && (
        <p role="alert" className="text-xs text-[var(--verdict-critical)]">
          {refusal}
        </p>
      )}
      <div className="flex gap-2">
        <BusyButton
          type="submit"
          isBusy={isSending}
          disabled={!why.trim()}
          className={kind === 'put-back' ? 'g-btn-primary' : 'g-btn-danger'}
        >
          {confirm}
        </BusyButton>
        <button type="button" onClick={() => setIsAsking(false)} className="g-btn-ghost">
          Cancel
        </button>
      </div>
    </form>
  );
}

/** Who got a file before its release was taken back. Without `answer`, it was not just now, and the server is asked. */
export function WhereItHadGone({ id, answer }: { id: string; answer: unknown }) {
  const [found, setFound] = useState<unknown>(undefined);
  const isKnown = answer !== undefined;
  useEffect(() => {
    if (isKnown) return;
    let isOpen = true;
    apiRequest<unknown>(`/api/v4/transfer/quarantine/${encodeURIComponent(id)}`).then(
      (transfer) => isOpen && setFound(transfer),
      () => undefined
    );
    return () => {
      isOpen = false;
    };
  }, [id, isKnown]);
  const known = (answer ?? found) as Answer | undefined;
  // Whoever only sent the file does not get to know it later.
  if (known?.had_left === undefined && known?.had_left_to === undefined) return null;
  const { had_left = 0, had_left_to = [], links_ended = 0, links_left = 0 } = known;
  let news = 'As far as Gantry knows, nobody had got the file.';
  if (had_left_to.length > 0) news = 'It had gone to these before. Ask them to delete it:';
  else if (had_left > 0) news = `It had gone out before, ${had_left === 1 ? 'in one way' : `in ${had_left} ways`}. Ask a reviewer to whom.`;
  return (
    <div role="status" className="text-xs text-[var(--color-ink-2)] space-y-1">
      <p>
        The release is taken back.{links_ended > 0 && ` ${links_ended === 1 ? 'One link has' : `${links_ended} links have`} ended.`}{' '}
        {news}
      </p>
      {had_left_to.length > 0 && (
        <ul className="list-disc pl-4">
          {had_left_to.map((it, i) => (
            <li key={i}>
              {it.who}
              {it.at && `, ${formatTimestamp(it.at)}`}
            </li>
          ))}
        </ul>
      )}
      {links_left > 0 && (
        <p className="font-medium text-[var(--verdict-suspicious)]">
          {links_left === 1 ? 'One link to the same file still works' : `${links_left} links to the same file still work`}:
          somebody had shared it before, for another reason. If they have to end too, ask a reviewer.
        </p>
      )}
    </div>
  );
}

export interface PartnerLink {
  partner: string;
  made_by: string;
  made_at: string;
  expires_at: string;
  has_ended: boolean;
  /** Nothing goes to the partner for now. */
  is_stopped?: boolean;
  downloads: number;
  broken_off: number;
  last_at: string | null;
}

/** Whether the partner has the file. That is what whoever sent it wants to know. */
export function PartnerLinks({
  id,
  links,
  isReleased,
  hasToAsk,
}: {
  id: string;
  links: PartnerLink[] | null;
  isReleased: boolean;
  /** Whether somebody else has to make the link */
  hasToAsk: boolean;
}) {
  const [found, setFound] = useState<PartnerLink[] | null>(links);
  useEffect(() => {
    // Also when the release has just been taken back, which ends its links.
    let isOpen = true;
    apiRequest<{ links?: PartnerLink[] }>(`/api/v4/transfer/quarantine/${encodeURIComponent(id)}`).then(
      (transfer) => isOpen && setFound(transfer.links ?? []),
      () => undefined
    );
    return () => {
      isOpen = false;
    };
  }, [id, isReleased]);
  if (!found) return null;
  if (found.length === 0) {
    return hasToAsk ? (
      <p className="text-[var(--color-ink-2)]">
        A partner gets it by a link, and a reviewer makes that. Ask one to open this transfer and to click{' '}
        <strong>Share with a partner</strong>.
      </p>
    ) : null;
  }
  return (
    <div className="space-y-1">
      <h3 className="font-semibold text-[var(--color-ink)]">Links for partners</h3>
      <ul className="space-y-1 text-[var(--color-ink-2)]">
        {found.map((link, at) => (
          <li key={at}>
            <span className="text-[var(--color-ink)]">{link.partner}</span>
            {link.downloads > 0
              ? ` has downloaded it${link.last_at ? `, ${formatTimestamp(link.last_at)}` : ''}.`
              : ' has not downloaded it yet.'}{' '}
            <span className="text-[var(--color-muted)]">
              Made by {link.made_by}, {link.has_ended ? 'ended' : link.is_stopped ? 'stopped with the partner' : `works until ${formatTimestamp(link.expires_at)}`}.
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}
