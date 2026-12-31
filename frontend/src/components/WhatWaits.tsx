import { Link } from 'react-router-dom';
import { ArrowRight } from 'lucide-react';
import type { Waiting } from '../hooks/useWaiting';

const count = (n: number, one: string, more: string) => `${n.toLocaleString()} ${n === 1 ? one : more}`;

/** What somebody has to do about transfers, on the first page they see. Nothing if there is nothing to do. */
export function WhatWaits({ waiting }: { waiting: Waiting | undefined }) {
  if (!waiting) return null;
  const { to_decide, after_restore, mails_to_send, mails_failed, many_files, without_reviewer = 0 } = waiting;
  const lines: Array<{ text: string; number?: number; more?: string; to: string; isBad?: boolean }> = [];
  if (to_decide > 0) {
    lines.push({
      number: to_decide,
      text: `${to_decide === 1 ? 'file or mail waits' : 'files and mails wait'} for your decision`,
      more: after_restore
        ? `${count(after_restore, 'of them comes', 'of them come')} from a restored backup and may have arrived already. Ask the recipients first.`
        : undefined,
      to: '/transfers?show=pending_review',
    });
  }
  if (mails_failed > 0) {
    lines.push({
      text: `${count(mails_failed, 'approved mail', 'approved mails')} did not arrive`,
      more: 'Gantry does not try again by itself.',
      to: '/transfers?show=undelivered',
      isBad: true,
    });
  }
  if (mails_to_send > 0) {
    lines.push({
      text: `${count(mails_to_send, 'approved mail waits', 'approved mails wait')} for the mail server`,
      more: `Do not switch Gantry off before ${mails_to_send === 1 ? 'it has' : 'they have'} gone.`,
      to: '/transfers?show=undelivered',
    });
  }
  if (many_files > 0) {
    lines.push({
      text: many_files === 1 ? 'Somebody has sent out many files' : `${count(many_files, 'person', 'people')} have sent out many files`,
      more: 'See which files went to whom, and say what it was.',
      to: '/look-back#many-files',
      isBad: true,
    });
  }
  if (without_reviewer > 0) {
    lines.push({
      text: `${count(without_reviewer, 'transfer waits', 'transfers wait')}, and nobody else is cleared to decide`,
      more: 'Make somebody an approver whose clearance reaches the marking. Nobody decides about their own.',
      to: '/users',
      isBad: true,
    });
  }
  if (lines.length === 0) return null;
  return (
    <section className="g-surface overflow-hidden" aria-label="What waits for you">
      <ul className="divide-y divide-[var(--color-rule)]">
        {lines.map((line) => (
          <li key={line.text}>
            <Link to={line.to} className="flex items-center justify-between gap-3 px-4 py-3 text-xs g-row-hover">
              {line.number !== undefined && (
                <span className="text-[38px] leading-tight font-semibold tabular-nums">{line.number.toLocaleString()}</span>
              )}
              <span className="min-w-0 flex-1 text-sm">
                <span className={`font-medium ${line.isBad ? 'text-[var(--verdict-critical)]' : 'text-[var(--color-ink)]'}`}>
                  {line.text}
                </span>
                {line.more && <span className="block mt-0.5 text-[var(--color-ink-2)]">{line.more}</span>}
              </span>
              <ArrowRight className="w-3.5 h-3.5 shrink-0" />
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}
