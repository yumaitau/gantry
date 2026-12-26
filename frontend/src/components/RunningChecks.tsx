import { useEffect, useRef, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { listChecks } from '../lib/sendFile';
import type { TransferCheck } from '../lib/sendFile';

const LOOK_AGAIN_MS = 3000;

/** `75` → `1:15` */
const minutes = (seconds: number) =>
  `${Math.floor(seconds / 60)}:${String(Math.max(0, seconds) % 60).padStart(2, '0')}`;

interface RunningChecksProps {
  /** When a file was sent from this page that has no outcome yet. */
  since?: number | null;
  /** Called when a check has ended, by a list that shows its file from then on. */
  onDone?: () => void;
}

/** Files that this person sent and that are still being checked, also after a reload of the page. */
export function RunningChecks({ since = null, onDone }: RunningChecksProps) {
  const [running, setRunning] = useState<TransferCheck[]>([]);
  const [now, setNow] = useState(() => Date.now());
  // Not known while the connection is down, so it has to be asked again.
  const [isUnsure, setIsUnsure] = useState(false);
  const isAny = running.length > 0 || since !== null || isUnsure;
  const shown = useRef<string[]>([]);
  useEffect(() => {
    const ids = running.map((check) => check.id);
    const hasEnded = shown.current.some((id) => !ids.includes(id));
    shown.current = ids;
    if (hasEnded) onDone?.();
  }, [running, onDone]);

  useEffect(() => {
    let isGone = false;
    const look = () =>
      listChecks()
        .then((checks) => {
          if (isGone) return;
          setRunning(checks.filter((check) => check.state === 'running'));
          setIsUnsure(false);
        })
        .catch(() => {
          if (!isGone) setIsUnsure(true);
        });
    void look();
    if (!isAny) return;
    const again = window.setInterval(look, LOOK_AGAIN_MS);
    const tick = window.setInterval(() => setNow(Date.now()), 1000);
    return () => {
      isGone = true;
      window.clearInterval(again);
      window.clearInterval(tick);
    };
  }, [isAny, since]);

  if (running.length === 0) return null;
  return (
    <section aria-label="Being checked" className="xl:col-span-5 g-surface px-4 py-3 space-y-2 text-xs">
      <ul className="space-y-1.5">
        {running.map((check) => (
          <li key={check.id} className="flex items-center gap-2 text-[var(--color-ink)]">
            <Loader2 className="w-3.5 h-3.5 shrink-0 animate-spin text-[var(--color-muted)]" strokeWidth={1.75} />
            <span className="min-w-0 break-all">{check.filename}</span>
            <span className="ml-auto shrink-0 tabular-nums text-[var(--color-muted)]">
              {minutes(Math.floor((now - Date.parse(check.started_at)) / 1000))}
            </span>
          </li>
        ))}
      </ul>
      <p className="text-[var(--color-muted)]">
        Being checked and cleaned. You can leave this page. The file shows up{' '}
        {onDone ? 'in the list' : 'under Quarantine'} when it is done.
      </p>
    </section>
  );
}
