import { useCallback, useEffect, useRef, useState } from 'react';
import { AlertCircle, Loader2, Upload, X } from 'lucide-react';
import { bytesToSize, formatTimestamp } from '../lib/format';
import { setLargestFile, whyTooLarge } from '../lib/largestFile';

/** A file that this browser has sent through the link, as the server knows it. */
export interface SentFile {
  number: string;
  filename: string;
  size: number;
  at: string;
  state: 'checking' | 'arrived' | 'held' | 'refused' | 'taken_back' | 'ended';
  can_take_back: boolean;
  receipt: string | null;
}

/** What the page has to know again after something was sent. */
interface News {
  remaining_uses: number | null;
  sent?: SentFile[];
}

/** One that was chosen, and is not there yet. */
interface Chosen {
  /** The server knows by it that a file is the same one, if its answer was lost. */
  number: string;
  file: File;
}

const STATES: Record<SentFile['state'], { words: string; colour: string }> = {
  checking: { words: 'Arrived, and is being checked. You can close this page.', colour: 'text-[var(--color-ink-2)]' },
  arrived: { words: 'Received and cleared', colour: 'text-[var(--verdict-safe)]' },
  held: { words: 'Received. Somebody has to look at it first.', colour: 'text-[var(--verdict-suspicious)]' },
  refused: {
    words: 'Not accepted. Ask whoever gave you the link what has to change.',
    colour: 'text-[var(--verdict-critical)]',
  },
  taken_back: { words: 'Taken back', colour: 'text-[var(--color-muted)]' },
  ended: {
    words: 'Its time is over, and it was deleted. Ask whoever gave you the link whether they have it.',
    colour: 'text-[var(--color-muted)]',
  },
};

/** It also works on a page without HTTPS. */
function newNumber(): string {
  return [...crypto.getRandomValues(new Uint8Array(16))].map((it) => it.toString(16).padStart(2, '0')).join('');
}

/** What the server says about a file that it has just taken. */
interface Taken {
  filename?: string;
  size?: number;
  status?: string;
  quarantine_id?: string | null;
}

/** The connection broke off. The file can have arrived all the same. */
class BrokenOff extends Error {}

/** `onProgress` gets the part that has left this device, from 0 to 1. */
function upload(url: string, headers: Record<string, string>, file: File, onProgress: (part: number) => void): Promise<Taken> {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open('POST', url);
    for (const [name, value] of Object.entries(headers)) request.setRequestHeader(name, value);
    request.upload.onprogress = (event) => event.lengthComputable && onProgress(event.loaded / event.total);
    request.upload.onload = () => onProgress(1);
    request.onerror = () => reject(new BrokenOff());
    request.onabort = () => reject(new BrokenOff());
    request.onload = () => {
      if (request.status < 300) {
        try {
          return resolve((JSON.parse(request.responseText) as { api_response: Taken }).api_response);
        } catch {
          return reject(new BrokenOff());
        }
      }
      let why = `The file was not taken (HTTP ${request.status})`;
      try {
        why = (JSON.parse(request.responseText) as { api_error_message?: string }).api_error_message || why;
      } catch {
        // A proxy between this and the server can answer with something else.
        if (request.status >= 502) return reject(new BrokenOff());
      }
      reject(new Error(why));
    };
    const form = new FormData();
    form.append('file', file, file.name);
    request.send(form);
  });
}

const wait = (ms: number) => new Promise((done) => window.setTimeout(done, ms));

/** For a partner: send files one after another, and see what became of them. */
export function SendToLink({
  token,
  passphrase,
  remainingUses,
  maxFileSize,
  sent,
  askAgain,
  onNews,
}: {
  token: string;
  passphrase: string;
  remainingUses: number | null;
  maxFileSize: number;
  sent: SentFile[];
  /** The link as the server knows it now */
  askAgain: () => Promise<News>;
  onNews: (news: News) => void;
}) {
  const [chosen, setChosen] = useState<Chosen[]>([]);
  const [sending, setSending] = useState<{ number: string; part: number } | null>(null);
  const [isLooking, setIsLooking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [asked, setAsked] = useState<string | null>(null);
  const [isTaking, setIsTaking] = useState(false);
  const isBusy = useRef(false);
  /** Without cookies, the server does not know this browser again, and its list stays empty. */
  const [unlisted, setUnlisted] = useState<SentFile[]>([]);
  const listed = [...unlisted.filter((it) => sent.every((known) => known.number !== it.number)), ...sent];

  useEffect(() => setLargestFile(maxFileSize), [maxFileSize]);

  // Leaving the page stops a file that is on its way. What has arrived is checked without the page.
  const isOnItsWay = sending !== null && sending.part < 1;
  useEffect(() => {
    if (!isOnItsWay) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [isOnItsWay]);

  // What is being checked or looked at changes without anybody doing something here.
  const isChecking = sent.some((it) => it.state === 'checking');
  const isWaiting = isChecking || sent.some((it) => it.state === 'held');
  useEffect(() => {
    if (!isWaiting || sending) return;
    const look = () => {
      if (document.visibilityState === 'visible') askAgain().then(onNews, () => undefined);
    };
    const timer = window.setInterval(look, isChecking ? 3000 : 30_000);
    return () => window.clearInterval(timer);
  }, [isWaiting, isChecking, sending, askAgain, onNews]);

  /** Whether the server has the file. `null` if nobody can say, because there is no connection. */
  const lookWhetherItArrived = useCallback(
    async (number: string): Promise<boolean | null> => {
      setIsLooking(true);
      try {
        for (let tries = 0; tries < 20; tries += 1) {
          try {
            const news = await askAgain();
            onNews(news);
            return (news.sent ?? []).some((it) => it.number === number);
          } catch (err) {
            // The server has an answer, and it is no.
            if (!(err instanceof TypeError)) return false;
          }
          await wait(3000);
        }
        return null;
      } finally {
        setIsLooking(false);
      }
    },
    [askAgain, onNews]
  );

  const send = async (wanted: Chosen[]) => {
    if (isBusy.current) return;
    isBusy.current = true;
    setError(null);
    for (const { number, file } of wanted) {
      const headers: Record<string, string> = { 'X-Upload-Number': number };
      if (passphrase) headers['X-Share-Passphrase'] = passphrase;
      const url = `/api/v4/public/share/${encodeURIComponent(token)}/upload`;
      setSending({ number, part: 0 });
      let problem: string | null = null;
      try {
        const taken = await upload(url, headers, file, (part) => setSending({ number, part }));
        setUnlisted((all) => [
          ...all,
          {
            number,
            filename: taken.filename ?? file.name,
            size: taken.size ?? file.size,
            at: new Date().toISOString(),
            state: taken.status === 'accepted' ? 'arrived' : 'held',
            can_take_back: false,
            receipt: taken.quarantine_id ?? null,
          },
        ]);
        askAgain().then(onNews, () => undefined);
      } catch (err) {
        if (err instanceof BrokenOff) {
          const hasArrived = await lookWhetherItArrived(number);
          if (hasArrived === null) {
            problem = `There is no connection, so nobody knows whether “${file.name}” has arrived. When it is back, click Upload again: a file that is there already is not taken twice.`;
          } else if (!hasArrived) {
            problem = `The connection broke off, and “${file.name}” has not arrived. Click Upload to send it again from the beginning.`;
          }
        } else {
          problem = `${file.name}: ${err instanceof Error ? err.message : 'It could not be sent'}`;
        }
      }
      if (problem) {
        setError(problem);
        break;
      }
      setChosen((all) => all.filter((it) => it.number !== number));
    }
    setSending(null);
    isBusy.current = false;
  };

  const add = (files: FileList | null) => {
    setError(null);
    const good: Chosen[] = [];
    for (const file of files ?? []) {
      const form = new FormData();
      form.append('file', file, file.name);
      const problem = file.size === 0 ? `“${file.name}” is empty.` : whyTooLarge(form);
      if (problem) setError(problem);
      else good.push({ number: newNumber(), file });
    }
    setChosen((all) => [...all, ...good]);
  };

  const takeBack = async (file: SentFile) => {
    setIsTaking(true);
    setError(null);
    try {
      const path = `/api/v4/public/share/${encodeURIComponent(token)}/sent/${encodeURIComponent(file.number)}/withdraw`;
      const headers: Record<string, string> = passphrase ? { 'X-Share-Passphrase': passphrase } : {};
      const answer = await fetch(path, { method: 'POST', headers });
      const body = (await answer.json().catch(() => null)) as { api_response?: News; api_error_message?: string } | null;
      if (!answer.ok || !body?.api_response) throw new Error(body?.api_error_message ?? 'It could not be taken back');
      onNews(body.api_response);
      setAsked(null);
    } catch (err) {
      setError(err instanceof TypeError ? 'There is no connection. Try again when it is back.' : (err as Error).message);
    } finally {
      setIsTaking(false);
    }
  };

  const others = chosen.filter((it) => it.number !== sending?.number);
  const percent = sending && Math.floor(sending.part * 100);
  const isUsedUp = remainingUses === 0;
  const tooMany = remainingUses !== null && chosen.length > remainingUses && !sending;

  return (
    <div className="space-y-5 text-sm">
      {error && (
        <p
          role="alert"
          className="flex items-start gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2.5 text-[var(--verdict-critical)]"
        >
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" strokeWidth={1.75} />
          <span className="min-w-0 [overflow-wrap:anywhere]">{error}</span>
        </p>
      )}

      {isUsedUp && !sending && chosen.length === 0 ? (
        <p className="text-[var(--color-ink-2)]">
          This link takes no more files. If one is missing, ask whoever gave you the link for another.
        </p>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void send(chosen);
          }}
          className="space-y-3.5"
        >
          <div>
            <label htmlFor="share-file-input" className="sr-only">
              Choose files
            </label>
            <input
              id="share-file-input"
              type="file"
              multiple
              disabled={sending !== null}
              onChange={(e) => {
                add(e.target.files);
                // So that the same file can be chosen again, and the field does not name one that is gone.
                e.target.value = '';
              }}
              className="block w-full text-transparent file:mr-3 file:h-11 file:px-4 file:rounded-[var(--radius-sm)] file:border file:border-[var(--color-rule-strong)] file:bg-[var(--color-paper-2)] file:text-[15px] file:font-medium file:text-[var(--color-ink)] hover:file:bg-[var(--color-paper-3)] disabled:opacity-50 cursor-pointer"
            />
            <p className="mt-1.5 text-xs text-[var(--color-muted)]">
              Up to {bytesToSize(maxFileSize)} each. They go one after another, so keep this page open until all are there.
            </p>
          </div>

          {sending && (
            <div className="space-y-1.5" role="status">
              <p className="[overflow-wrap:anywhere]">
                {chosen.find((it) => it.number === sending.number)?.file.name}:{' '}
                {isLooking
                  ? 'the connection broke off. Looking whether the file has arrived…'
                  : sending.part < 1
                    ? `${percent}% sent`
                    : 'has arrived, and is being checked. That can take a minute'}
              </p>
              <progress
                aria-label="Sent"
                max={100}
                value={sending.part < 1 && !isLooking ? (percent ?? 0) : undefined}
                className="block w-full h-1.5 accent-[var(--color-accent)]"
              />
            </div>
          )}

          {others.length > 0 && (
            <ul aria-label="Files to send" className="divide-y divide-[var(--color-rule)] border-y border-[var(--color-rule)]">
              {others.map(({ number, file }) => (
                <li key={number} className="flex items-center justify-between gap-3 py-1">
                  <span className="min-w-0 [overflow-wrap:anywhere]">
                    {file.name} <span className="text-[var(--color-muted)] tabular-nums">({bytesToSize(file.size)})</span>
                  </span>
                  {!sending && (
                    <button
                      type="button"
                      onClick={() => setChosen((all) => all.filter((it) => it.number !== number))}
                      aria-label={`Do not send ${file.name}`}
                      className="grid place-items-center w-11 h-11 shrink-0 text-[var(--color-muted)] hover:text-[var(--color-ink)] cursor-pointer"
                    >
                      <X className="w-4 h-4" strokeWidth={1.75} />
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
          {tooMany && (
            <p role="status" className="text-[var(--verdict-suspicious)]">
              This link takes only {remainingUses === 1 ? 'one more file' : `${remainingUses} more files`}. Take out what is not
              needed, or ask for another link.
            </p>
          )}

          <button type="submit" disabled={sending !== null || chosen.length === 0 || tooMany} className="g-btn-primary w-full">
            {sending ? <Loader2 className="w-4 h-4 animate-spin" /> : <Upload className="w-4 h-4" />}
            {sending ? 'Uploading…' : chosen.length > 1 ? `Upload ${chosen.length} files` : 'Upload file'}
          </button>
        </form>
      )}

      {listed.length > 0 && (
        <section aria-labelledby="sent-files" className="pt-4 border-t border-[var(--color-rule)] space-y-2">
          <h2 id="sent-files" className="text-sm font-semibold text-[var(--color-ink)]">
            What you sent from this browser
          </h2>
          <ul className="divide-y divide-[var(--color-rule)]">
            {[...listed].sort((a, b) => b.at.localeCompare(a.at)).map((it) => (
              <li key={it.number} className="py-3 space-y-1">
                <div className="flex flex-wrap items-baseline justify-between gap-x-3">
                  <span className="font-medium text-[var(--color-ink)] [overflow-wrap:anywhere]">{it.filename}</span>
                  <span className="text-xs text-[var(--color-muted)] tabular-nums">
                    {bytesToSize(it.size)}, {formatTimestamp(it.at)}
                  </span>
                </div>
                <p className={STATES[it.state].colour}>{STATES[it.state].words}</p>
                {it.receipt && (it.state === 'held' || it.state === 'refused') && (
                  <p className="text-xs text-[var(--color-muted)]">
                    If you ask about it, give this number: <span className="font-mono select-all whitespace-nowrap">{it.receipt}</span>
                  </p>
                )}
                {it.can_take_back && asked !== it.number && (
                  <button
                    type="button"
                    onClick={() => setAsked(it.number)}
                    disabled={sending !== null}
                    className="py-2 text-[var(--color-ink-2)] underline underline-offset-2 hover:text-[var(--color-ink)] disabled:opacity-50 cursor-pointer"
                    aria-label={`Wrong file? Take ${it.filename} back`}
                  >
                    Wrong file? Take it back
                  </button>
                )}
                {asked === it.number && (
                  <div role="group" aria-label={`Take ${it.filename} back`} className="g-surface-inset p-3 space-y-3">
                    <p>
                      Nobody can download it any more, and whoever has a copy is asked to delete it.
                      {remainingUses !== null && ' You can then send the right one instead.'}
                    </p>
                    <div className="flex flex-wrap gap-2">
                      <button type="button" disabled={isTaking} onClick={() => void takeBack(it)} className="g-btn-primary">
                        Take it back
                      </button>
                      <button type="button" disabled={isTaking} onClick={() => setAsked(null)} className="g-btn-secondary">
                        Keep it
                      </button>
                    </div>
                  </div>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
