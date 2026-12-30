import { useState } from 'react';
import { Download } from 'lucide-react';
import { apiRequest } from '../api/client';
import { formatTimestamp } from '../lib/format';
import { Field } from './Field';

interface Decision {
  who: string;
  action: string;
  at: string;
  why: string;
  read_at: string | null;
  is_over: boolean;
}

interface Line {
  sent_at: string;
  file: string;
  left_as: string | null;
  transfer_id: string | null;
  sent_by: string;
  purpose: string | null;
  to: string;
  marking: string;
  released_as: string;
  outcome: string;
  released_by_policy: boolean;
  decisions: Decision[];
  links: Array<{ id: string; partner: string; made_by: string; made_at: string; taken_at: string[]; broke_off_at: string[] }>;
  misfits: string[];
  sensitive_data: string | null;
}

interface Answer {
  /** Transfers that are left out, because they are marked higher than whoever asks may see */
  above_clearance: number;
  payload: string;
  signature: unknown;
}

const DID: Record<string, string> = {
  approve: 'approved',
  reject: 'rejected',
  remediate: 'marked it remediated',
  withdraw: 'took it back',
  call_off: 'called it off',
  reopen: 'put it back for review',
};

const dayOf = (date: Date) => {
  const two = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${two(date.getMonth() + 1)}-${two(date.getDate())}`;
};

function save(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

/** What went out to one partner, for an inspector. */
export function PartnerReport({ about = '', onOpen }: { about?: string; onOpen: (id: string) => void }) {
  const today = new Date();
  const [partner, setPartner] = useState(about);
  const [from, setFrom] = useState(dayOf(new Date(today.getFullYear(), today.getMonth() - 2, 1)));
  const [to, setTo] = useState(dayOf(today));
  const [lines, setLines] = useState<Line[] | null>(null);
  const [above, setAbove] = useState(0);
  const [isBusy, setIsBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const ask = async (extra: string) => {
    setIsBusy(true);
    setError(null);
    try {
      // The days are those of whoever asks, so the times say where that is.
      const start = new Date(`${from}T00:00:00`).toISOString();
      const end = new Date(`${to}T23:59:59.999`).toISOString();
      const query = new URLSearchParams({ partner: partner.trim(), from: start, to: end });
      return await apiRequest<Answer>(`/api/v4/transfer/report?${query}${extra}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The report could not be made');
      return null;
    } finally {
      setIsBusy(false);
    }
  };
  const show = async () => {
    const answer = await ask('');
    if (!answer) return;
    setLines((JSON.parse(answer.payload) as { lines: Line[] }).lines);
    setAbove(answer.above_clearance);
  };
  const name = `gantry-report-${partner.trim().replace(/[^\p{L}\p{N}]+/gu, '-').toLowerCase() || 'everybody'}-${from}-${to}`;
  const download = async (kind: 'csv' | 'signed') => {
    const answer = await ask(kind === 'csv' ? '&format=csv' : '&sign=true');
    if (!answer) return;
    if (kind === 'csv') return save(`${name}.csv`, answer.payload, 'text/csv');
    save(`${name}.json`, answer.payload, 'application/json');
    save(`${name}.signature.json`, JSON.stringify(answer.signature, null, 2), 'application/json');
  };

  return (
    <div className="space-y-4">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void show();
        }}
        className="g-surface p-4 space-y-3"
      >
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-end">
          <Field label="Partner" className="sm:col-span-2">
            <input
              value={partner}
              onChange={(e) => setPartner(e.target.value)}
              placeholder="A part of the name. Empty is everybody"
              className="g-input text-xs"
            />
          </Field>
          <Field label="Sent from">
            <input type="date" required value={from} max={to} onChange={(e) => setFrom(e.target.value)} className="g-input text-xs" />
          </Field>
          <Field label="to">
            <input type="date" required value={to} min={from} onChange={(e) => setTo(e.target.value)} className="g-input text-xs" />
          </Field>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="submit" disabled={isBusy} className="g-btn-primary">
            Show
          </button>
          <button type="button" disabled={isBusy} onClick={() => void download('csv')} className="g-btn-secondary">
            <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
            Spreadsheet (CSV)
          </button>
          <button type="button" disabled={isBusy} onClick={() => void download('signed')} className="g-btn-secondary">
            <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
            Signed report
          </button>
        </div>
        <p className="text-[11px] text-[var(--color-muted)]">
          Everything that was sent, decided about, shared, or downloaded in these days. Days are in the time zone of this
          computer. Times in the files are in UTC.
        </p>
        {error && (
          <p role="alert" className="text-xs text-[var(--verdict-critical)]">
            {error}
          </p>
        )}
      </form>

      {lines && (
        <section className="g-surface overflow-hidden" aria-label="Report">
          <div className="g-panel-header">
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              {lines.length === 1 ? 'One file' : `${lines.length.toLocaleString()} files`}
            </h2>
            {above > 0 && (
              <p className="text-xs text-[var(--verdict-suspicious)]">
                {above === 1 ? 'One more is' : `${above.toLocaleString()} more are`} marked above your clearance, and left out
              </p>
            )}
          </div>
          {lines.length === 0 ? (
            <p className="p-6 text-xs text-[var(--color-muted)]">
              Nothing went to them in these days. The partner is found by <strong>To</strong> in the transfer, and by{' '}
              <strong>Who it is for</strong> of a link.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[900px] text-xs text-left">
                <thead>
                  <tr className="border-b border-[var(--color-rule)] text-[11px] text-[var(--color-muted)]">
                    {['Sent', 'File', 'Marking', 'Outcome', 'Who decided, and why', 'Links'].map((it) => (
                      <th key={it} className="px-4 py-2.5 font-medium">
                        {it}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--color-rule)] align-top">
                  {lines.map((line, at) => (
                    <tr key={line.transfer_id ?? at}>
                      <td className="px-4 py-3 tabular-nums whitespace-nowrap">
                        {formatTimestamp(line.sent_at)}
                        <div className="text-[var(--color-muted)]">by {line.sent_by}</div>
                      </td>
                      <td className="px-4 py-3 [overflow-wrap:anywhere]">
                        {line.transfer_id ? (
                          <button type="button" onClick={() => onOpen(line.transfer_id ?? '')} className="text-left underline underline-offset-2 cursor-pointer">
                            {line.file}
                          </button>
                        ) : (
                          line.file
                        )}
                        <div className="text-[var(--color-muted)]">
                          to {line.to}
                          {line.purpose && `: ${line.purpose}`}
                        </div>
                      </td>
                      <td className="px-4 py-3">
                        {line.marking === line.released_as ? line.marking : `${line.marking} → ${line.released_as}`}
                      </td>
                      <td className="px-4 py-3">
                        {line.outcome}
                        {line.sensitive_data && (
                          <div className="text-[var(--verdict-suspicious)]">Sensitive data: {line.sensitive_data}</div>
                        )}
                        {line.misfits.map((it) => (
                          <div key={it} className="font-medium text-[var(--verdict-critical)]">
                            {it}
                          </div>
                        ))}
                      </td>
                      <td className="px-4 py-3 space-y-1">
                        {line.released_by_policy && line.decisions.length === 0 && 'The policy let it go. No person decided.'}
                        {line.decisions.map((it, i) => (
                          <div key={i} className={it.is_over ? 'text-[var(--color-muted)]' : ''}>
                            {it.who} {DID[it.action] ?? it.action}, {formatTimestamp(it.at)}: {it.why}
                          </div>
                        ))}
                      </td>
                      <td className="px-4 py-3 space-y-1">
                        {line.links.length === 0 && <span className="text-[var(--color-muted)]">None</span>}
                        {line.links.map((it) => (
                          <div key={it.id}>
                            {it.partner}, made by {it.made_by}:{' '}
                            {it.taken_at.length === 0
                              ? 'not downloaded'
                              : `downloaded ${it.taken_at.map((when) => formatTimestamp(when)).join(', ')}`}
                          </div>
                        ))}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
