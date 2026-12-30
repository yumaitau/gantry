import { useEffect, useState } from 'react';
import { Undo2 } from 'lucide-react';
import { apiRequest } from '../api/client';
import { formatTimestamp } from '../lib/format';

interface Answer {
  had_left?: number;
  /** Only for reviewers, auditors, and administrators. */
  had_left_to?: Array<{ who: string; at: string | null }>;
  links_ended?: number;
}

/** Lets people take back a release that was a mistake, and says who has the file already. */
export function TakeBack({
  id,
  onAsk,
  onDone,
}: {
  id: string;
  onAsk: () => void;
  onDone: (transfer: unknown) => Promise<void>;
}) {
  const ask = () => {
    onAsk();
    setIsAsking(true);
  };
  const [isAsking, setIsAsking] = useState(false);
  const [why, setWhy] = useState('');
  const [isSending, setIsSending] = useState(false);
  const [refusal, setRefusal] = useState<string | null>(null);

  const takeBack = async () => {
    setIsSending(true);
    setRefusal(null);
    try {
      const transfer = await apiRequest<unknown>(`/api/v4/transfer/quarantine/${encodeURIComponent(id)}/review`, {
        method: 'POST',
        body: { action: 'withdraw', justification: why.trim() },
      });
      await onDone(transfer);
    } catch (err) {
      setRefusal(err instanceof Error ? err.message : 'The server did not answer. Look whether the file is still released.');
      setIsSending(false);
    }
  };

  if (!isAsking) {
    return (
      <button type="button" onClick={ask} className="g-btn-secondary">
        <Undo2 className="w-3.5 h-3.5" strokeWidth={1.75} />
        Take back the release
      </button>
    );
  }
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void takeBack();
      }}
      className="w-full space-y-2 pt-2"
    >
      <p className="text-xs text-[var(--color-ink-2)]">
        Nobody can get the file through this transfer any more, and its links end. Copies that are out already stay: with
        people, on drives, and in the folders of connectors. If the same file was released in another transfer too, that
        release stays. To release this one after all, it has to be sent again.
      </p>
      <label htmlFor="take-back-why" className="block text-xs font-medium text-[var(--color-ink-2)]">
        Why the release is taken back
      </label>
      <textarea
        id="take-back-why"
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
        <button type="submit" disabled={isSending || !why.trim()} className="g-btn-danger">
          Take back
        </button>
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
  const { had_left = 0, had_left_to = [], links_ended = 0 } = known;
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
    </div>
  );
}
