import { Link } from 'react-router-dom';
import { NoAntivirus } from './NoAntivirus';
import type { SystemStatusResponse } from '../api/types';
import { bytesToSize, formatRelativeTime, formatTimestamp } from '../lib/format';

const CERTIFICATE_FOR = {
  web: 'the web page and the API',
  mail: 'the mail gateway',
  icap: 'the web gateway (ICAP)',
};

/** What an administrator has to see to, on the first page that they open and on Status. */
export function SystemProblems({ status, onChanged }: { status: SystemStatusResponse | null; onChanged: () => void }) {
  if (!status) return null;
  return (
    <>
      <NoAntivirus antivirus={status.antivirus} onChanged={onChanged} />

      {!!status.audit_write_failures && (
        <p
          role="alert"
          className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)]"
        >
          {status.audit_log_works === false &&
            "The audit log cannot be written to, so no files are released. Check that the server's disk is not full. "}
          {status.audit_write_failures === 1
            ? 'One entry is missing from the audit log. '
            : `${status.audit_write_failures.toLocaleString()} entries are missing from the audit log. `}
          The server log says what is missing.
        </p>
      )}

      {status.disk?.is_low && (
        <p
          role="alert"
          className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)]"
        >
          {status.disk.is_full
            ? `The disk is full, so Gantry takes no more files. Mail that has to be held waits with its sender. ${bytesToSize(status.disk.free_bytes)} are left. `
            : `Only ${bytesToSize(status.disk.free_bytes)} are left on the disk. When it is full, Gantry takes no more files. `}
          Make the disk larger, or delete old submissions, backups, and copies of the data from before an update.
        </p>
      )}

      {status.certificates
        ?.filter((it) => it.is_ending)
        .map((it) => (
          <p
            key={it.used_for}
            role="alert"
            className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)]"
          >
            The TLS certificate for {CERTIFICATE_FOR[it.used_for]}{' '}
            {it.days_left < 0 ? 'ran out on' : 'runs out on'} {formatTimestamp(it.not_after)}. Put the new certificate and its key
            in the place of the old files: Gantry uses them within a minute.
          </p>
        ))}

      {status.certificates
        ?.filter((it) => it.refused)
        .map((it) => (
          <p
            key={`refused-${it.used_for}`}
            role="alert"
            className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)] break-words"
          >
            There are new files for the TLS certificate for {CERTIFICATE_FOR[it.used_for]}, and Gantry cannot use them: {it.refused}.
            The one from before stays. Do not restart Gantry until this is right, because it does not start with these files.
          </p>
        ))}

      {!!status.strict_without_address?.length && (
        <p
          role="alert"
          className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)]"
        >
          Files are to wait if {status.strict_without_address.join(' and ')} cannot scan them, but no address is set for{' '}
          {status.strict_without_address.length === 1 ? 'it' : 'them'}, so files go without that scan. Look at the settings for a
          mistyped name.
        </p>
      )}

      {status.definitions?.is_old && (
        <p
          role="alert"
          className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)]"
        >
          The malware definitions of ClamAV are from {formatTimestamp(status.definitions.made_at)}. Newer malware is not
          recognised. Check that freshclam still gets its updates.
        </p>
      )}

      {status.notices_reach_no_administrator && (
        <p
          role="alert"
          className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)]"
        >
          Gantry sends mails about what goes wrong, but no administrator has an email address for them. Enter one under{' '}
          <Link to="/users" className="underline">
            Users
          </Link>
          .
        </p>
      )}

      {status.backups?.problem && (
        <p
          role="alert"
          className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)] break-words"
        >
          {status.backups.last
            ? `The newest good backup is from ${formatTimestamp(status.backups.last.made_at)}. `
            : 'Gantry has no backup. '}
          The last attempt failed {formatRelativeTime(status.backups.failed_at)}: {status.backups.problem}.
        </p>
      )}
    </>
  );
}
