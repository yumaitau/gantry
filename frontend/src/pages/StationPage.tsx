import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent, ReactNode } from 'react';
import { AlertTriangle, CheckCircle2, Loader2, Printer, Usb } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { DriveFile, DriveImport, DriveImportAndFiles, ThisStation } from '../api/types';
import { Field, FormError } from '../components/Field';
import { QrCode } from '../components/QrCode';
import { NOT_YET, useDriveWork } from '../context/DriveWorkContext';
import type { Copied, DriveWork, Source } from '../context/DriveWorkContext';
import { msSinceInput } from '../lib/activity';
import { canUseDrives, filesIn, pickFolder } from '../lib/drives';
import { bytesToSize, formatTimestamp } from '../lib/format';
import { forgetStation } from '../lib/station';

/** After this long without a touch, whoever was here has left. */
const LEFT_AFTER_SECS = 180;
/** Somebody may be away to get a clean drive. */
const FETCHING_SECS = 600;
const WARN_SECS = 30;
const RETRY_MS = 10_000;

const count = (n: number) => n.toLocaleString();
const files = (n: number) => `${count(n)} ${n === 1 ? 'file' : 'files'}`;
const messageOf = (err: unknown, otherwise: string) => (err instanceof Error ? err.message : otherwise);

/**
 * Loading the page again is the surest way to forget somebody, and the drive that they allowed. It then
 * tells Gantry that they have left.
 */
const startOver = () => window.location.replace('/');

type VisitStarted = DriveImport & { qr_code: string[] };
type Step = 'start' | 'who' | 'drive' | 'visit';

/** All that the computer of a station shows, to people who have never seen Gantry. */
export function StationPage() {
  const { work, current, copied, problem, check, goOn, copy, stop } = useDriveWork();
  /** Files that were released, and that Gantry did not let go when they were copied. */
  const [refused, setRefused] = useState<string[]>([]);
  const [station, setStation] = useState<ThisStation | null>(null);
  const [isLost, setIsLost] = useState(false);
  const [step, setStep] = useState<Step>('start');
  const [who, setWho] = useState({ name: '', organisation: '', host: '', reason: '' });
  const [visit, setVisit] = useState<VisitStarted | null>(null);
  const [isReading, setIsReading] = useState(false);

  useEffect(() => {
    let timer: number | undefined;
    const load = () =>
      apiRequest('/api/v4/station/visit/over', { method: 'POST' })
        .then(() => apiRequest<ThisStation>('/api/v4/station/this'))
        .then((found) => {
          setStation(found);
          setIsLost(false);
        })
        .catch(() => {
          setIsLost(true);
          timer = window.setTimeout(load, RETRY_MS);
        });
    void load();
    return () => window.clearTimeout(timer);
  }, []);

  const begin = async (from: Source) => {
    const started = await apiRequest<VisitStarted>('/api/v4/station/visit', { method: 'POST', body: who });
    setVisit(started);
    setStep('visit');
    void check(started, from);
  };

  const drive = visit && current?.id === visit.id ? withRefused(current, refused) : null;
  const trouble = visit && problem?.id === visit.id ? problem.text : null;
  const done = visit && copied?.id === visit.id ? copied : null;
  const isAllCopied =
    done !== null && done.folder !== null && !done.isUnsafe && done.files + done.refused.length === done.wanted;
  useEffect(() => {
    // The next attempt does not ask for them, and says nothing about them.
    if (copied?.refused.length) setRefused((now) => [...new Set([...now, ...copied.refused])]);
  }, [copied]);
  const isBusy = work !== null || isReading || (step === 'visit' && !drive && !trouble);

  return (
    <div className="g-station min-h-screen flex flex-col bg-[var(--color-paper)] text-[var(--color-ink)]">
      <header className="no-print px-6 sm:px-10 py-5 flex items-center gap-3 border-b border-[var(--color-rule)]">
        <img
          src="/logo.png"
          alt=""
          className="w-8 h-8 rounded-[var(--radius-sm)] border border-[var(--color-rule-strong)]"
        />
        <span className="min-w-0 text-base font-semibold [overflow-wrap:anywhere]">{station?.name ?? 'Gantry'}</span>
      </header>

      <main className="flex-1 w-full max-w-[760px] mx-auto px-6 sm:px-10 py-10 sm:py-14 print:max-w-none print:p-0">
        {isLost && !station && <NotWorking />}
        {station && !canUseDrives() && (
          <Trouble>
            This browser cannot read drives. Open the station in Chrome or Edge, with an address that starts with https.
          </Trouble>
        )}
        {station && canUseDrives() && (
          <>
            {step === 'start' && <Start station={station} onStart={() => setStep('who')} />}
            {step === 'who' && <Who who={who} onChange={setWho} onDone={() => setStep('drive')} />}
            {step === 'drive' && <PutIn onBack={() => setStep('who')} onChecked={begin} onReading={setIsReading} />}
            {step === 'visit' && visit && (
              <>
                {work && <Working work={work} onStop={stop} />}
                {!work && !drive && (trouble ? <NotWorking /> : <Waiting />)}
                {!work && drive && (
                  <Result
                    drive={drive}
                    copied={done}
                    isAllCopied={isAllCopied}
                    trouble={trouble}
                    whereFrom={station.goodbye}
                    number={visit.id}
                    qrCode={visit.qr_code}
                    onGoOn={() => void goOn(drive)}
                    onCopy={(wanted) => void copy(drive, wanted, true)}
                  />
                )}
              </>
            )}
          </>
        )}
      </main>
      {step !== 'start' && !isBusy && (
        <LeftAlone after={step === 'visit' && !isAllCopied ? FETCHING_SECS : LEFT_AFTER_SECS} />
      )}
    </div>
  );
}

/** For a computer that was a station until somebody removed it, or opened it elsewhere. */
export function StationClosedPage() {
  return (
    <main className="g-station min-h-screen flex items-center justify-center bg-[var(--color-paper)] text-[var(--color-ink)] px-6 py-10">
      <div className="w-full max-w-[560px] space-y-6">
        <h1 className="text-[30px] leading-tight font-semibold">This station is closed</h1>
        <p className="text-lg text-[var(--color-ink-2)]">Please ask a staff member.</p>
        <button
          type="button"
          onClick={() => {
            forgetStation();
            window.location.reload();
          }}
          className="text-sm text-[var(--color-muted)] underline cursor-pointer"
        >
          Staff sign-in
        </button>
      </div>
    </main>
  );
}

/** The title of a step, which gets the focus, so that a screen reader says what is next. */
function Title({ children }: { children: ReactNode }) {
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => title.current?.focus(), []);
  return (
    <h1 ref={title} tabIndex={-1} className="text-[30px] sm:text-[36px] leading-tight font-semibold outline-none">
      {children}
    </h1>
  );
}

function Trouble({ children }: { children: ReactNode }) {
  return (
    <div
      role="alert"
      className="flex gap-3 p-4 rounded-[var(--radius-md)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-base text-[var(--verdict-critical)]"
    >
      <AlertTriangle className="mt-0.5 w-5 h-5 shrink-0" strokeWidth={1.75} aria-hidden />
      <span className="min-w-0 [overflow-wrap:anywhere]">{children}</span>
    </div>
  );
}

const NotWorking = () => (
  <div className="space-y-8">
    <Title>This station is not working</Title>
    <p className="text-lg text-[var(--color-ink-2)]">Please ask a staff member. It tries again by itself.</p>
    <button type="button" onClick={startOver} className="g-btn-primary">
      Start again
    </button>
  </div>
);

const Buttons = ({ children }: { children: ReactNode }) => <div className="flex flex-wrap gap-3">{children}</div>;

function Steps({ children }: { children: string[] }) {
  return (
    <ol className="space-y-3 text-lg text-[var(--color-ink-2)]">
      {children.map((text, n) => (
        <li key={text} className="flex gap-4">
          <span className="w-5 shrink-0 text-[var(--color-muted)] tabular-nums">{n + 1}</span>
          {text}
        </li>
      ))}
    </ol>
  );
}

function Start({ station, onStart }: { station: ThisStation; onStart: () => void }) {
  return (
    <div className="space-y-8">
      <Title>Check your USB drive</Title>
      {station.greeting && (
        <p className="text-lg text-[var(--color-ink-2)] [overflow-wrap:anywhere]">{station.greeting}</p>
      )}
      <div className="space-y-2 text-lg">
        <p>
          You need two USB drives: the one that you brought, and an empty one from this site.{' '}
          <span className="[overflow-wrap:anywhere]">{station.goodbye}</span>
        </p>
        <p>
          Only use this station for files marked <strong className="font-semibold">{station.classification}</strong> or
          lower. If any file has a higher marking, stop and ask a staff member.
        </p>
      </div>
      <button type="button" onClick={onStart} className="g-btn-primary">
        Start
      </button>
    </div>
  );
}

type Answers = { name: string; organisation: string; host: string; reason: string };

function Who({
  who,
  onChange,
  onDone,
}: {
  who: Answers;
  onChange: (who: Answers) => void;
  onDone: () => void;
}) {
  const answer = (field: keyof Answers) => ({
    type: 'text',
    value: who[field],
    onChange: (e: { target: { value: string } }) => onChange({ ...who, [field]: e.target.value }),
    maxLength: 200,
    // The next visitor should not be offered what the last one typed.
    autoComplete: 'off',
    className: 'g-input',
  });
  return (
    <form
      autoComplete="off"
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        onDone();
      }}
      className="space-y-8"
    >
      <Title>Who are you?</Title>
      <div className="grid gap-6 sm:grid-cols-2">
        <Field label="Your name">
          <input required {...answer('name')} />
        </Field>
        <Field label="Your organisation">
          <input required {...answer('organisation')} />
        </Field>
        <Field label="Who are you visiting? (optional)">
          <input {...answer('host')} />
        </Field>
        <Field label="What are the files for?">
          <input required {...answer('reason')} />
        </Field>
      </div>
      <Buttons>
        <button type="submit" className="g-btn-primary">
          Continue
        </button>
        <button type="button" onClick={startOver} className="g-btn-secondary">
          Cancel
        </button>
      </Buttons>
    </form>
  );
}

function PutIn({
  onBack,
  onChecked,
  onReading,
}: {
  onBack: () => void;
  onChecked: (from: Source) => Promise<void>;
  onReading: (isReading: boolean) => void;
}) {
  const [source, setSource] = useState<Source | null>(null);
  const [reading, setReading] = useState<number | null>(null);
  const [isStarting, setIsStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const choose = async () => {
    setError(null);
    try {
      const folder = await pickFolder('gantry-from', 'read');
      if (!folder) return;
      setSource(null);
      setReading(0);
      onReading(true);
      setSource({ folder, ...(await filesIn(folder, setReading)) });
    } catch (err) {
      setError(messageOf(err, 'The drive could not be read'));
    } finally {
      setReading(null);
      onReading(false);
    }
  };
  const start = async () => {
    if (!source) return;
    setIsStarting(true);
    setError(null);
    try {
      await onChecked(source);
    } catch (err) {
      setError(messageOf(err, 'The check could not be started'));
      setIsStarting(false);
    }
  };
  const size = source?.files.reduce((sum, file) => sum + file.size, 0) ?? 0;
  const isEmpty = source?.files.length === 0;

  return (
    <div className="space-y-8">
      {source ? <Title key="chosen">Is this your drive?</Title> : <Title key="choose">Put in the USB drive that you brought</Title>}
      {!source && reading === null && (
        <Steps>
          {[
            'Plug it into this computer. Nothing is written to it.',
            'Press “Choose the drive”.',
            'In the window that opens, select your USB drive and confirm.',
            'If the browser asks, allow it to view the files.',
          ]}
        </Steps>
      )}
      {reading !== null && (
        <p role="status" className="text-lg text-[var(--color-ink-2)]">
          Reading the drive, {files(reading)} so far…
        </p>
      )}
      {source && (
        <div className="space-y-2 text-lg">
          <p className="[overflow-wrap:anywhere]">
            <strong className="font-semibold">{source.folder.name}</strong>, {files(source.files.length)},{' '}
            {bytesToSize(size)}
          </p>
          {isEmpty && <p className="text-[var(--color-ink-2)]">There is nothing on it that can be checked.</p>}
        </div>
      )}
      <FormError>{error}</FormError>
      <Buttons>
        {source && !isEmpty && (
          <button type="button" onClick={() => void start()} disabled={isStarting} className="g-btn-primary">
            Check {files(source.files.length)}
          </button>
        )}
        <button
          type="button"
          onClick={() => void choose()}
          disabled={reading !== null || isStarting}
          className={source && !isEmpty ? 'g-btn-secondary' : 'g-btn-primary'}
        >
          {source ? 'Choose another drive' : 'Choose the drive'}
        </button>
        <button type="button" onClick={onBack} disabled={isStarting} className="g-btn-secondary">
          Back
        </button>
      </Buttons>
    </div>
  );
}

const Waiting = () => (
  <p role="status" className="flex items-center gap-3 text-lg text-[var(--color-ink-2)]">
    <Loader2 className="w-5 h-5 animate-spin" strokeWidth={1.75} aria-hidden />
    One moment…
  </p>
);

function Working({ work, onStop }: { work: DriveWork; onStop: () => void }) {
  const isChecking = work.what === 'checking';
  const percent = work.all === 0 ? 100 : Math.floor((100 * work.done) / work.all);
  return (
    <div className="space-y-8">
      <Title key={work.what}>{isChecking ? 'Checking your files' : 'Copying to the clean drive'}</Title>
      <div className="space-y-3">
        <div
          role="progressbar"
          aria-label={isChecking ? 'Files checked' : 'Files copied'}
          aria-valuenow={percent}
          aria-valuemin={0}
          aria-valuemax={100}
          className="h-3 rounded-full bg-[var(--color-paper-3)] overflow-hidden"
        >
          <div className="h-full bg-[var(--color-ink)] transition-[width]" style={{ width: `${percent}%` }} />
        </div>
        <p className="text-lg tabular-nums">
          {count(work.done)} of {files(work.all)}
        </p>
      </div>
      <p className="text-lg text-[var(--color-ink-2)]">
        Leave {isChecking ? 'your drive' : 'the clean drive'} in until this is done.
      </p>
      {/* Not where the button was that started this, for whoever presses twice. */}
      <div className="flex justify-end">
        <button type="button" onClick={onStop} disabled={work.isStopping} className="g-btn-secondary">
          {work.isStopping ? 'Stopping…' : 'Stop'}
        </button>
      </div>
    </div>
  );
}

function Result({
  drive,
  copied,
  isAllCopied,
  trouble,
  whereFrom,
  number,
  qrCode,
  onGoOn,
  onCopy,
}: {
  drive: DriveImportAndFiles;
  copied: Copied | null;
  isAllCopied: boolean;
  trouble: string | null;
  /** Where visitors get a clean drive, in the words of the site. */
  whereFrom: string;
  number: string;
  qrCode: string[];
  onGoOn: () => void;
  onCopy: (wanted: DriveFile[]) => void;
}) {
  // This is not shown during the work, and begins anew after it. A copy that did not end well is what counts then.
  const [step, setStep] = useState<'result' | 'swap' | 'over'>(copied ? 'swap' : 'result');
  const { counts, visitor } = drive;
  const released = drive.files.filter((file) => file.state === 'released');
  const all = counts.files - counts.left_out;
  // Files that cannot be read or are too large stay unchecked, however often somebody tries.
  const left = drive.files.filter((file) => file.state === 'not_checked' && file.why === NOT_YET).length;
  const isUnfinished = left > 0;
  const isOver = isAllCopied || step === 'over';

  const warning = copied?.isUnsafe && (
    <Trouble>
      A file on {copied.drive} is not allowed in any more. Give that drive to a staff member, and do not use it.
    </Trouble>
  );
  if (step === 'swap' && !isAllCopied && released.length > 0) {
    return (
      <div className="space-y-8">
        <Title key="swap">{copied ? 'Not all files were copied' : 'Now put in the clean drive'}</Title>
        {copied && (
          <p className="text-lg [overflow-wrap:anywhere]">
            {copied.files > 0 && copied.folder === null
              ? `The list that Gantry signs for the files is not on ${copied.drive}.`
              : `${copied.files === 0 ? 'None' : `Only ${count(copied.files)}`} of ${files(copied.wanted)} ${
                  copied.files === 1 ? 'is' : 'are'
                } on ${copied.drive}.`}{' '}
            {copied.isUnsafe || (copied.files > 0 && copied.folder === null)
              ? 'Use another empty drive.'
              : 'Try again, or use another empty drive.'}
          </p>
        )}
        {warning}
        <Steps>
          {[
            'Take out the drive that you brought.',
            `Put in the empty drive from this site.${whereFrom ? ` ${whereFrom}` : ''}`,
            'Press “Choose the clean drive”, select it in the window that opens, and allow the browser to save files on it.',
          ]}
        </Steps>
        {trouble && <Trouble>{trouble}</Trouble>}
        <Buttons>
          <button type="button" onClick={() => onCopy(released)} className="g-btn-primary">
            <Usb className="w-5 h-5" strokeWidth={1.75} aria-hidden />
            Choose the clean drive
          </button>
          {copied && isUnfinished && (
            <button type="button" onClick={onGoOn} className="g-btn-secondary">
              Check the other {files(left)}
            </button>
          )}
          <button type="button" onClick={() => setStep('over')} className="g-btn-secondary">
            Finish without a copy
          </button>
        </Buttons>
      </div>
    );
  }

  const title = () => {
    if (isAllCopied) return 'Done. Use only the clean drive';
    if (isUnfinished) return 'The check is not finished';
    if (released.length === 0) return all === 1 ? 'Your file cannot go in' : 'None of your files can go in';
    if (released.length === all) return all === 1 ? 'Your file can go in' : `All ${files(all)} can go in`;
    return `${count(released.length)} of ${files(all)} can go in`;
  };
  const isFine = isAllCopied || (released.length === all && !isUnfinished);
  const Icon = isFine ? CheckCircle2 : AlertTriangle;

  return (
    <div className="space-y-8">
      <div className="no-print space-y-8">
        <div className="flex items-start gap-4">
          <Icon
            className={`mt-1 w-9 h-9 shrink-0 ${isFine ? 'text-[var(--verdict-safe)]' : 'text-[var(--verdict-suspicious)]'}`}
            strokeWidth={1.75}
            aria-hidden
          />
          <Title key={title()}>{title()}</Title>
        </div>
        {trouble && !isAllCopied && <Trouble>{trouble}</Trouble>}
        {warning}
        {isAllCopied && copied && (
          <div className="space-y-2 text-lg [overflow-wrap:anywhere]">
            <p>
              {files(copied.files)} {copied.files === 1 ? 'is' : 'are'} on{' '}
              <strong className="font-semibold">{copied.drive}</strong>. Take it out now. If this computer has an Eject
              button for it, press that first.
            </p>
            <p>On this site, do not use the drive that you brought.</p>
          </div>
        )}
        {!isAllCopied && released.length > 0 && !isUnfinished && (
          <p className="text-lg">
            {step === 'over'
              ? 'You have no copy of them. On this site, do not use the drive that you brought.'
              : 'Only the cleaned copies can go in, on a clean drive. Your own drive cannot.'}
          </p>
        )}
        <KeptBack drive={drive} host={visitor?.host ?? ''} />
        <Buttons>
          {!isOver && isUnfinished && (
            <button type="button" onClick={onGoOn} className="g-btn-primary">
              Check the other {files(left)}
            </button>
          )}
          {!isOver && released.length > 0 && (
            <button
              type="button"
              onClick={() => setStep('swap')}
              className={isUnfinished ? 'g-btn-secondary' : 'g-btn-primary'}
            >
              {isUnfinished ? `Copy ${files(released.length)} that can go in` : 'Continue'}
            </button>
          )}
          {!isOver && released.length === 0 && (
            <button
              type="button"
              onClick={() => setStep('over')}
              className={isUnfinished ? 'g-btn-secondary' : 'g-btn-primary'}
            >
              Continue
            </button>
          )}
          {isOver && (
            <>
              <button type="button" onClick={() => window.print()} className="g-btn-primary">
                <Printer className="w-5 h-5" strokeWidth={1.75} aria-hidden />
                Print the receipt
              </button>
              <button type="button" onClick={startOver} className="g-btn-secondary">
                Finish and clear the screen
              </button>
            </>
          )}
        </Buttons>
      </div>
      {isOver && <Receipt drive={drive} copied={isAllCopied ? copied : null} number={number} qrCode={qrCode} />}
    </div>
  );
}

const MOST_NAMES = 8;

/** The import, with the `refused` files as those that are not allowed in. */
function withRefused(drive: DriveImportAndFiles, refused: string[]): DriveImportAndFiles {
  const isRefused = (file: DriveFile) => file.state === 'released' && refused.includes(file.path);
  const some = drive.files.filter(isRefused).length;
  if (some === 0) return drive;
  const { counts } = drive;
  return {
    ...drive,
    counts: { ...counts, released: counts.released - some, rejected: counts.rejected + some },
    files: drive.files.map((file) => (isRefused(file) ? { ...file, state: 'rejected' } : file)),
  };
}

/** The files that a visitor does not get, and what to do about it. What was found is for the staff. */
function KeptBack({ drive, host }: { drive: DriveImportAndFiles; host: string }) {
  const inState = (state: DriveFile['state']) => drive.files.filter((file) => file.state === state);
  const [held, rejected, unchecked] = [inState('held'), inState('rejected'), inState('not_checked')];
  const it = held.length === 1 ? 'it' : 'them';
  return (
    <>
      {held.length > 0 && (
        <Names title={`Held back: ${files(held.length)}`} those={held}>
          A staff member must look at {it} first. Tell {host || 'the person you are visiting'}, and show your receipt.
        </Names>
      )}
      {rejected.length > 0 && (
        <Names title={`Not allowed in: ${files(rejected.length)}`} those={rejected} />
      )}
      {unchecked.length > 0 && <Names title={`Not checked: ${files(unchecked.length)}`} those={unchecked} />}
    </>
  );
}

function Names({ title, those, children }: { title: string; those: DriveFile[]; children?: ReactNode }) {
  return (
    <section>
      <h2 className="text-lg font-semibold">{title}</h2>
      {children && <p className="text-base text-[var(--color-ink-2)]">{children}</p>}
      <ul className="mt-2 text-base text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
        {those.slice(0, MOST_NAMES).map((file) => (
          <li key={file.path}>
            {file.path}
            {file.state === 'not_checked' && file.why !== NOT_YET && (
              <span className="text-[var(--color-muted)]">. {file.why}</span>
            )}
          </li>
        ))}
        {those.length > MOST_NAMES && <li>and {files(those.length - MOST_NAMES)} more</li>}
      </ul>
    </section>
  );
}

/** What a visitor can take along, on screen and on paper. The number finds the record in Gantry. */
function Receipt({
  drive,
  copied,
  number,
  qrCode,
}: {
  drive: DriveImportAndFiles;
  copied: Copied | null;
  number: string;
  qrCode: string[];
}) {
  const { visitor, counts } = drive;
  if (!visitor) return null;
  const row = (name: string, value: ReactNode) => (
    <div key={name} className="contents">
      <dt className="text-[var(--color-muted)] print:text-black">{name}</dt>
      <dd className="[overflow-wrap:anywhere]">{value}</dd>
    </div>
  );
  const kept = drive.files.filter((file) => file.state === 'held' || file.state === 'rejected');
  return (
    <section
      aria-labelledby="receipt"
      className="g-surface p-6 space-y-5 print:border-0 print:p-0 print:bg-white print:text-black"
    >
      <div>
        <h2 id="receipt" className="text-lg font-semibold">
          USB drive check receipt
        </h2>
        <p className="no-print text-base text-[var(--color-ink-2)]">
          Print it, or take a photo. Staff can find your check with the number.
        </p>
      </div>
      <div className="flex flex-wrap items-start gap-6">
        <QrCode rows={qrCode} label={`QR code of the number ${number}`} />
        <dl className="flex-1 min-w-[260px] grid grid-cols-[auto_1fr] gap-x-6 gap-y-1.5 text-base">
          {row('Number', <span className="g-code">{number}</span>)}
          {row('When', formatTimestamp(drive.started_at))}
          {row('Where', visitor.station)}
          {row('Who', `${visitor.name}, ${visitor.organisation}`)}
          {visitor.host && row('Visiting', visitor.host)}
          {row('Can go in', files(counts.released))}
          {counts.held > 0 && row('Held back', files(counts.held))}
          {counts.rejected > 0 && row('Not allowed in', files(counts.rejected))}
          {counts.not_checked > 0 && row('Not checked', files(counts.not_checked))}
          {row('Copied to', copied ? copied.drive : 'No drive')}
        </dl>
      </div>
      {kept.length > 0 && (
        <p className="hidden print:block text-base [overflow-wrap:anywhere]">
          Not on the clean drive: {kept.slice(0, 3 * MOST_NAMES).map((file) => file.path).join(', ')}
          {kept.length > 3 * MOST_NAMES && ` and ${files(kept.length - 3 * MOST_NAMES)} more`}
        </p>
      )}
    </section>
  );
}

/** Clears the screen for the next visitor, and says so before it does. */
function LeftAlone({ after }: { after: number }) {
  const [left, setLeft] = useState(after);
  const since = useRef(Date.now());
  const look = useCallback(() => {
    // A new step counts like a touch.
    const quiet = Math.min(msSinceInput(), Date.now() - since.current) / 1000;
    const secs = Math.ceil(after - quiet);
    setLeft(secs);
    if (secs <= 0) startOver();
  }, [after]);
  useEffect(() => {
    since.current = Date.now();
    const timer = window.setInterval(look, 1000);
    return () => window.clearInterval(timer);
  }, [look]);
  if (left > WARN_SECS) return null;
  return (
    <div className="no-print sticky bottom-0 px-6 sm:px-10 py-4 border-t border-[var(--color-rule)] bg-[var(--color-paper-3)] text-base">
      <span role="status">
        Are you still there? This screen clears itself soon. Touch the screen or move the mouse to stay.
      </span>{' '}
      {/* Not read aloud, as it changes every second. */}
      <span aria-hidden className="tabular-nums">
        {Math.max(left, 0)} seconds left.
      </span>
    </div>
  );
}
