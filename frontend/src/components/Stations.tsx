import { useCallback, useEffect, useMemo, useState } from 'react';
import type { FormEvent } from 'react';
import { Copy, Plus } from 'lucide-react';
import { apiRequest } from '../api/client';
import type { Station } from '../api/types';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { useConfirm } from '../hooks/useConfirm';
import { classificationChoices } from '../lib/classification';
import { copyTextToClipboard } from '../lib/clipboard';
import { formatRelativeTime, formatTimestamp } from '../lib/format';
import { asRecord } from '../lib/records';
import { readTransferPolicy } from '../lib/transferPolicy';
import type { TransferPolicy } from '../lib/transferPolicy';
import { Field, FormError } from './Field';
import { Modal } from './Modal';
import { StatusDot } from './StatusDot';

const messageOf = (err: unknown, otherwise: string) => (err instanceof Error ? err.message : otherwise);
const address = (id: string, rest = '') => `/api/v4/station/${encodeURIComponent(id)}${rest}`;

interface NewLink {
  station: Station;
  code: string;
  expires_at: string;
}

/** The computers at which visitors check their drives. */
export function Stations() {
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
  const [stations, setStations] = useState<Station[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [edited, setEdited] = useState<Station | 'new' | null>(null);
  const [link, setLink] = useState<NewLink | null>(null);

  const load = useCallback(async () => {
    try {
      setStations(await apiRequest<Station[]>('/api/v4/station'));
      setError(null);
    } catch (err) {
      setError(messageOf(err, 'The stations could not be loaded'));
    }
  }, []);
  useEffect(() => {
    void load();
    window.addEventListener('focus', load);
    return () => window.removeEventListener('focus', load);
  }, [load]);

  const newLink = async (station: Station) => {
    try {
      setLink(await apiRequest<NewLink>(address(station.id, '/link'), { method: 'POST' }));
      await load();
    } catch (err) {
      toast.error(messageOf(err, 'There is no new link'));
    }
  };
  const remove = async (station: Station) => {
    const isSure = await confirm({
      title: `Remove ${station.name}?`,
      message: 'Its computer is signed out at once. The record of its visitors stays.',
      confirmLabel: 'Remove',
      variant: 'danger',
    });
    if (!isSure) return;
    try {
      await apiRequest(address(station.id), { method: 'DELETE' });
      if (link?.station.id === station.id) setLink(null);
      await load();
    } catch (err) {
      toast.error(messageOf(err, 'The station could not be removed'));
    }
  };

  return (
    <div className="space-y-5">
      {link && <Link link={link} onClose={() => setLink(null)} />}
      <section className="g-surface overflow-hidden" aria-labelledby="stations">
        <div className="g-panel-header">
          <div className="min-w-0">
            <h2 id="stations" className="text-[13px] font-semibold text-[var(--color-ink)]">
              Stations
            </h2>
            <p className="text-[11px] text-[var(--color-muted)]">
              Computers at which visitors check the drives that they bring, without an account.
            </p>
          </div>
          <button type="button" onClick={() => setEdited('new')} className="g-btn-primary">
            <Plus className="w-3.5 h-3.5" strokeWidth={1.75} aria-hidden />
            Set up a station
          </button>
        </div>
        {error && (
          <p role="alert" className="p-4 text-xs text-[var(--verdict-critical)]">
            {error}
          </p>
        )}
        {stations?.length === 0 && (
          <p className="p-6 text-center text-xs text-[var(--color-muted)]">There is no station yet.</p>
        )}
        {stations && stations.length > 0 && (
          <ul className="divide-y divide-[var(--color-rule)]">
            {stations.map((station) => (
              <li key={station.id} className="px-4 py-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
                <div className="min-w-[200px] flex-1">
                  <h3 className="text-xs font-medium text-[var(--color-ink)]">{station.name}</h3>
                  <p className="text-[11px] text-[var(--color-muted)] [overflow-wrap:anywhere]">
                    {station.policy_name}, {station.classification} → {station.target_classification}
                  </p>
                </div>
                <InUse station={station} />
                <div className="flex gap-2">
                  <button type="button" onClick={() => setEdited(station)} className="g-btn-secondary h-8">
                    Change
                  </button>
                  <button type="button" onClick={() => void newLink(station)} className="g-btn-secondary h-8">
                    New link
                  </button>
                  <button type="button" onClick={() => void remove(station)} className="g-btn-danger h-8">
                    Remove
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
      {edited && (
        <StationDialog
          station={edited === 'new' ? null : edited}
          onClose={() => setEdited(null)}
          onSaved={(made) => {
            setEdited(null);
            if (made) setLink(made);
            void load();
          }}
        />
      )}
      {confirmDialog}
    </div>
  );
}

function InUse({ station }: { station: Station }) {
  const waits = station.link_expires_at !== null;
  const label = station.is_open ? 'Connected' : waits ? 'Link not opened yet' : 'Not connected';
  return (
    <div className="w-44">
      <StatusDot
        label={label}
        dotClass={station.is_open ? 'bg-[var(--verdict-safe)]' : 'bg-[var(--color-rule-strong)]'}
        textClass={station.is_open ? 'text-[var(--verdict-safe)]' : 'text-[var(--color-muted)]'}
      />
      {station.is_open && station.last_used_at && (
        <p className="text-[11px] text-[var(--color-muted)]" title={formatTimestamp(station.last_used_at)}>
          Last used {formatRelativeTime(station.last_used_at)}
        </p>
      )}
    </div>
  );
}

/** The link that makes a computer the station. Gantry does not keep it, so it is shown once. */
function Link({ link, onClose }: { link: NewLink; onClose: () => void }) {
  const toast = useToast();
  const url = `${window.location.origin}/station#${link.code}`;
  return (
    <section
      aria-labelledby="station-link"
      className="p-4 rounded-[var(--radius-md)] border border-[var(--color-teal-rule)] bg-[var(--color-teal-soft)] space-y-3 text-xs"
    >
      <h2 id="station-link" className="text-[13px] font-semibold text-[var(--color-ink)]">
        Open this link on the computer of {link.station.name}
      </h2>
      <div className="flex flex-wrap items-center gap-2">
        <span className="g-code min-w-0 text-[11px] text-[var(--color-ink)] break-all">{url}</span>
        <button
          type="button"
          onClick={async () => {
            if (await copyTextToClipboard(url)) toast.success('Copied');
          }}
          className="g-btn-secondary h-7 px-2 text-[11px]"
        >
          <Copy className="w-3 h-3" strokeWidth={1.75} aria-hidden />
          Copy
        </button>
      </div>
      <p className="text-[var(--color-ink-2)]">
        It works once, and until {formatTimestamp(link.expires_at)}. Copy it now, because it is not shown again. Once it
        is opened, any other computer that was this station is disconnected.
      </p>
      <button type="button" onClick={onClose} className="g-btn-secondary h-8">
        Close
      </button>
    </section>
  );
}

function StationDialog({
  station,
  onClose,
  onSaved,
}: {
  station: Station | null;
  onClose: () => void;
  onSaved: (made: NewLink | null) => void;
}) {
  const { user } = useAuth();
  const definition = user?.classification_definition;
  const choices = useMemo(() => classificationChoices(definition), [definition]);
  const [policies, setPolicies] = useState<TransferPolicy[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [draft, setDraft] = useState({
    name: station?.name ?? '',
    greeting: station?.greeting ?? '',
    goodbye: station?.goodbye ?? '',
    policy: station?.policy_name ?? '',
    profile: station?.profile_name ?? 'default',
    source_domain: station?.source_domain ?? '',
    target_domain: station?.target_domain ?? '',
    classification: station?.classification ?? '',
    target_classification: station?.target_classification ?? '',
  });
  const [profiles, setProfiles] = useState<string[]>([]);

  useEffect(() => {
    const listOf = (raw: unknown) => {
      const list = Array.isArray(raw) ? raw : asRecord(raw).items;
      return Array.isArray(list) ? list : [];
    };
    apiRequest<unknown>('/api/v4/transfer/policy')
      .then((raw) => {
        const all = listOf(raw).map(readTransferPolicy);
        setPolicies(all);
        const first = all[0];
        if (!first) return;
        setDraft((now) =>
          now.policy
            ? now
            : { ...now, policy: first.name, source_domain: first.source_domain, target_domain: first.target_domain }
        );
      })
      .catch((err) => setError(messageOf(err, 'The policies could not be loaded')));
    apiRequest<unknown>('/api/v4/gatekeeper/profile')
      .then((raw) => setProfiles(listOf(raw).map((profile) => String(asRecord(profile).name ?? ''))))
      .catch(() => setProfiles([]));
  }, []);

  const text = (field: keyof typeof draft) => ({
    value: draft[field],
    onChange: (e: { target: { value: string } }) => setDraft((now) => ({ ...now, [field]: e.target.value })),
    className: 'g-input',
  });
  const marking = (field: 'classification' | 'target_classification') => (
    <select {...text(field)} required>
      <option value="">Choose a marking</option>
      {choices.options.map((option) => (
        <option key={option}>{option}</option>
      ))}
    </select>
  );
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (station) {
        await apiRequest(address(station.id), { method: 'PUT', body: draft });
        onSaved(null);
      } else {
        onSaved(await apiRequest<NewLink>('/api/v4/station', { method: 'POST', body: draft }));
      }
    } catch (err) {
      setError(messageOf(err, 'The station could not be saved'));
      setBusy(false);
    }
  };

  return (
    <Modal open onClose={onClose} title={station ? `Change ${station.name}` : 'Set up a station'}>
      <form onSubmit={(e) => void save(e)} className="space-y-4">
        <Field label="Name, which visitors see">
          <input type="text" required maxLength={100} placeholder="Main gate" {...text('name')} />
        </Field>
        <Field label="Text on the first page (optional)">
          <input type="text" maxLength={500} {...text('greeting')} />
        </Field>
        <Field label="Where to get a clean drive (optional)">
          <input
            type="text"
            maxLength={500}
            placeholder="Ask reception for one"
            {...text('goodbye')}
          />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Transfer policy">
            <select
              {...text('policy')}
              onChange={(e) => {
                const policy = policies.find((p) => p.name === e.target.value);
                if (!policy) return;
                const { name, source_domain, target_domain } = policy;
                setDraft((now) => ({ ...now, policy: name, source_domain, target_domain }));
              }}
            >
              {policies.map((policy) => (
                <option key={policy.name}>{policy.name}</option>
              ))}
            </select>
          </Field>
          <Field label="Gatekeeper profile">
            <select {...text('profile')}>
              {[...new Set([draft.profile, ...profiles])].filter(Boolean).map((name) => (
                <option key={name}>{name}</option>
              ))}
            </select>
          </Field>
          <Field label="From">
            <input type="text" {...text('source_domain')} />
          </Field>
          <Field label="To">
            <input type="text" {...text('target_domain')} />
          </Field>
          <Field label="Highest marking that visitors may bring">{marking('classification')}</Field>
          <Field label="Marking where the files go">{marking('target_classification')}</Field>
        </div>
        <FormError>{error}</FormError>
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} className="g-btn-secondary">
            Cancel
          </button>
          <button type="submit" disabled={busy} className="g-btn-primary">
            {station ? 'Save' : 'Set it up'}
          </button>
        </div>
      </form>
    </Modal>
  );
}
