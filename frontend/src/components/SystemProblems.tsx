import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { NoAntivirus } from './NoAntivirus';
import type { NetworkAccessStatus, ServiceNetworkAccess, SystemStatusResponse } from '../api/types';
import { bytesToSize, formatRelativeTime, formatTimestamp } from '../lib/format';
import { isPeerAccessKnown } from '../lib/peerAccess';

const CERTIFICATE_FOR = {
  web: 'the web page and the API',
  mail: 'the mail gateway',
  icap: 'the web gateway (ICAP)',
};

type ServiceKey = keyof NetworkAccessStatus;

const SERVICE_ORDER: ServiceKey[] = ['http', 'icap', 'smtp'];

const SERVICE_NAME: Record<ServiceKey, string> = {
  http: 'the console and API (HTTP)',
  icap: 'the web gateway (ICAP)',
  smtp: 'the mail gateway (SMTP)',
};

const DEFAULT_PEER_HINT: Record<ServiceKey, string> = {
  http: 'networkPolicy.from',
  icap: 'networkPolicy.icapFrom',
  smtp: 'networkPolicy.smtpFrom',
};

function peerSettingHint(key: ServiceKey, service: ServiceNetworkAccess): string {
  const hint = service.setting_hint?.trim();
  if (hint && hint !== 'networkPolicy.enabled') return hint;
  return DEFAULT_PEER_HINT[key];
}

function joinWords(items: string[]): string {
  if (items.length <= 1) return items[0] ?? '';
  if (items.length === 2) return `${items[0]} and ${items[1]}`;
  return `${items.slice(0, -1).join(', ')}, and ${items[items.length - 1]}`;
}

function joinCodeList(items: string[]): ReactNode {
  return items.map((item, idx) => (
    <span key={`${item}-${idx}`}>
      {idx > 0 && (idx === items.length - 1 ? (items.length === 2 ? ' and ' : ', and ') : ', ')}
      <code>{item}</code>
    </span>
  ));
}

function capitalize(text: string): string {
  return text ? text[0].toUpperCase() + text.slice(1) : text;
}

function networkAccessAlert(
  given: Partial<NetworkAccessStatus> | null | undefined,
  noAuth: boolean | undefined,
  metricsPublic: boolean | undefined
): ReactNode {
  const access = given ?? {};
  // Without an answer about HTTP, it counts as reachable.
  const isHttpExposed = !isPeerAccessKnown(access.http) || (access.http.enabled && !access.http.loopback_only);
  const unknown: ServiceKey[] = [];
  const policyDisabled: Array<{ key: ServiceKey; service: ServiceNetworkAccess }> = [];
  const openEmpty: Array<{ key: ServiceKey; service: ServiceNetworkAccess }> = [];
  const unrestricted: Array<{ key: ServiceKey; service: ServiceNetworkAccess }> = [];
  const networkOpenGateways: Array<{ key: ServiceKey; service: ServiceNetworkAccess }> = [];
  const httpExposedNoAuth = Boolean(noAuth) && isHttpExposed;
  const httpExposedMetrics = Boolean(metricsPublic) && isHttpExposed;

  for (const key of SERVICE_ORDER) {
    const service = access[key];
    if (!isPeerAccessKnown(service)) {
      unknown.push(key);
      continue;
    }
    if (!service.enabled) continue;
    if (service.policy === 'policy_disabled') {
      policyDisabled.push({ key, service });
    } else if (service.policy === 'open') {
      openEmpty.push({ key, service });
    } else if (service.policy === 'unrestricted_rule') {
      unrestricted.push({ key, service });
    } else if (service.policy === 'network_open' && (key === 'icap' || key === 'smtp')) {
      networkOpenGateways.push({ key, service });
    }
  }

  const parts: ReactNode[] = [];

  if (unknown.length > 0) {
    parts.push(
      <span key="unknown">
        Gantry did not say who may connect to {joinWords(unknown.map((key) => SERVICE_NAME[key]))}. Reload the
        page. If this stays, the console and the server may be of different versions.
      </span>
    );
  }

  if (policyDisabled.length > 0) {
    const names = joinWords(policyDisabled.map(({ key }) => SERVICE_NAME[key]));
    const hints = policyDisabled.map(({ key, service }) => peerSettingHint(key, service));
    parts.push(
      <span key="policy_disabled">
        Every client that can reach the service can connect to {names} because NetworkPolicy is off (
        <code>networkPolicy.enabled</code> is false). Set <code>networkPolicy.enabled</code> to{' '}
        <code>true</code> and add allowed clients to {joinCodeList(hints)}.
      </span>
    );
  }

  if (openEmpty.length > 0) {
    const names = joinWords(openEmpty.map(({ key }) => SERVICE_NAME[key]));
    const hints = openEmpty.map(({ key, service }) => peerSettingHint(key, service));
    parts.push(
      <span key="open">
        Every client that can reach the service can connect to {names} because the peer list is empty.
        Add allowed clients to {joinCodeList(hints)}.
      </span>
    );
  }

  if (unrestricted.length > 0) {
    const names = joinWords(unrestricted.map(({ key }) => SERVICE_NAME[key]));
    const hints = unrestricted.map(({ key, service }) => peerSettingHint(key, service));
    parts.push(
      <span key="unrestricted_rule">
        Every client that can reach the service can connect to {names} because a wildcard peer rule
        allows all clients. Replace wildcard rules (such as <code>0.0.0.0/0</code> or an empty{' '}
        <code>namespaceSelector</code>) in {joinCodeList(hints)}.
      </span>
    );
  }

  if (networkOpenGateways.length > 0) {
    const names = capitalize(joinWords(networkOpenGateways.map(({ key }) => SERVICE_NAME[key])));
    parts.push(
      <span key="network_open">
        {names} {networkOpenGateways.length === 1 ? 'listens' : 'listen'} on the network without a peer
        list, so every client that can reach the address can connect without a login password. Bind to
        loopback or restrict access with a firewall or Kubernetes NetworkPolicy.
      </span>
    );
  }

  if (httpExposedNoAuth) {
    parts.push(
      <span key="http_no_auth">
        Authentication is off (<code>--no-auth</code>) on a non-loopback HTTP address, so every
        client that can reach it has administrator access.
      </span>
    );
  }

  if (httpExposedMetrics) {
    parts.push(
      <span key="http_metrics_public">
        Prometheus metrics (<code>/metrics</code>) are readable without signing in (
        <code>GANTRY_METRICS_PUBLIC=true</code>) on a non-loopback address.
      </span>
    );
  }

  if (parts.length === 0) return null;

  return (
    <p
      role="alert"
      className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)] break-words"
    >
      {parts.map((part, idx) => (
        <span key={idx}>
          {idx > 0 && ' '}
          {part}
        </span>
      ))}{' '}
      See{' '}
      <Link to="/status?tab=connections" className="underline">
        Connections
      </Link>
      .
    </p>
  );
}

/** What an administrator has to see to, on the first page that they open and on Status. */
export function SystemProblems({
  status,
  isAdmin,
  hasFailed = false,
  onChanged,
}: {
  status: SystemStatusResponse | null;
  /** Only administrators are told who may connect, so for others its absence means nothing. */
  isAdmin: boolean;
  /** The newest request for the status failed, so that no problem shown means nothing. */
  hasFailed?: boolean;
  onChanged: () => void;
}) {
  const failure = hasFailed && (
    <p
      role="alert"
      className="g-surface px-4 py-2.5 text-xs text-[var(--verdict-critical)] border-[var(--verdict-critical)] break-words"
    >
      The state of the system could not be checked, so there may be problems that are not shown here.{' '}
      <button type="button" onClick={onChanged} className="underline">
        Try again
      </button>
    </p>
  );
  if (!status) return failure || null;
  return (
    <>
      {failure}
      <NoAntivirus antivirus={status.antivirus} onChanged={onChanged} />

      {isAdmin && networkAccessAlert(status.network_access, status.no_auth, status.metrics_public)}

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
