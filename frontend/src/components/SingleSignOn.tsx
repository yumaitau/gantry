import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Pencil, Plus, Trash2, X } from 'lucide-react';
import { apiRequest, asOldAs, revisionOf } from '../api/client';
import { useToast } from '../context/ToastContext';
import { useConfirm } from '../hooks/useConfirm';
import { idOfName } from '../lib/format';
import { asBoolean, asRecord, asString, extractRawList } from '../lib/records';
import { CheckField, Field } from './Field';
import { Modal } from './Modal';

interface EntraProviderConfig {
  id: string;
  name: string;
  kind: string;
  enabled: boolean;
  tenant_id: string;
  origin: string;
  signing_certificate: string;
  allow_jit_provisioning: boolean;
  enforces_mfa: boolean;
  role_mappings: Record<string, string[]>;
  clearance_mappings: Record<string, string>;
}

interface KeyValueMappingRow {
  group: string;
  value: string;
}

function makeEmptyEntraDraft(): EntraProviderConfig {
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://gantry.local';
  return {
    id: '',
    name: '',
    kind: 'entra_saml',
    enabled: true,
    tenant_id: '',
    origin,
    signing_certificate: '',
    allow_jit_provisioning: false,
    enforces_mfa: false,
    role_mappings: {},
    clearance_mappings: {},
  };
}

function normalizeRoleMappings(raw: unknown): Record<string, string[]> {
  const obj = asRecord(raw);
  const out: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (Array.isArray(v)) {
      out[k] = v.map(String).filter(Boolean);
    } else if (typeof v === 'string' && v.trim()) {
      out[k] = v
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    }
  }
  return out;
}

function normalizeClearanceMappings(raw: unknown): Record<string, string> {
  const obj = asRecord(raw);
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === 'string' && v.trim()) {
      out[k] = v.trim();
    }
  }
  return out;
}

function normalizeEntraProvider(raw: unknown): EntraProviderConfig {
  const o = asRecord(raw);
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://gantry.local';
  return {
    id: asString(o.id, ''),
    name: asString(o.name, asString(o.id, 'Microsoft Entra ID')),
    kind: asString(o.kind, 'entra_saml').toLowerCase(),
    enabled: asBoolean(o.enabled, true),
    tenant_id: asString(o.tenant_id, ''),
    origin: asString(o.origin, origin),
    signing_certificate: asString(o.signing_certificate, ''),
    allow_jit_provisioning: asBoolean(o.allow_jit_provisioning, false),
    enforces_mfa: asBoolean(o.enforces_mfa, false),
    role_mappings: normalizeRoleMappings(o.role_mappings),
    clearance_mappings: normalizeClearanceMappings(o.clearance_mappings),
  };
}

function roleMappingsToRows(map: Record<string, string[]>): KeyValueMappingRow[] {
  return Object.entries(map).map(([group, roles]) => ({
    group,
    value: roles.join(', '),
  }));
}

function rowsToRoleMappings(rows: KeyValueMappingRow[]): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const row of rows) {
    const g = row.group.trim();
    if (!g) continue;
    const roles = row.value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (roles.length > 0) {
      out[g] = roles;
    }
  }
  return out;
}

function clearanceMappingsToRows(map: Record<string, string>): KeyValueMappingRow[] {
  return Object.entries(map).map(([group, value]) => ({ group, value }));
}

function rowsToClearanceMappings(rows: KeyValueMappingRow[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const row of rows) {
    const g = row.group.trim();
    const v = row.value.trim();
    if (g && v) out[g] = v;
  }
  return out;
}

function MappingRowsEditor({
  title,
  valuePlaceholder,
  rows,
  onChange,
}: {
  title: string;
  valuePlaceholder: string;
  rows: KeyValueMappingRow[];
  onChange: (next: KeyValueMappingRow[]) => void;
}) {
  const updateRow = (index: number, field: 'group' | 'value', val: string) => {
    const next = rows.map((r, i) => (i === index ? { ...r, [field]: val } : r));
    onChange(next);
  };

  const removeRow = (index: number) => {
    onChange(rows.filter((_, i) => i !== index));
  };

  const addRow = () => {
    onChange([...rows, { group: '', value: '' }]);
  };

  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-[var(--color-ink-2)]">{title}</span>
        <button type="button" onClick={addRow} className="g-btn-ghost h-6 px-2 text-[11px]">
          <Plus className="w-3 h-3" strokeWidth={1.75} />
          Add group
        </button>
      </div>
      {rows.length > 0 && (
        <div className="space-y-1.5">
          {rows.map((row, idx) => (
            <div key={idx} className="grid grid-cols-[1fr_1fr_auto] gap-1.5 items-center">
              <input
                type="text"
                value={row.group}
                onChange={(e) => updateRow(idx, 'group', e.target.value)}
                placeholder="Group"
                aria-label="Group"
                className="g-input text-xs"
              />
              <input
                type="text"
                value={row.value}
                onChange={(e) => updateRow(idx, 'value', e.target.value)}
                placeholder={valuePlaceholder}
                aria-label={title}
                className="g-input text-xs"
              />
              <button
                type="button"
                onClick={() => removeRow(idx)}
                className="g-btn-ghost h-8! w-8! p-0!"
                aria-label="Remove group"
              >
                <X className="w-3.5 h-3.5" strokeWidth={1.75} />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** The identity providers that people can sign in with. */
export function SingleSignOn() {
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();
  const [ssoProviders, setSsoProviders] = useState<EntraProviderConfig[]>([]);
  const [retired, setRetired] = useState<{ username: string; active: boolean }[]>([]);
  /** Those who got a password instead. They can still move to Entra ID. */
  const [former, setFormer] = useState<{ username: string; active: boolean }[]>([]);
  const [account, setAccount] = useState('');
  const [connection, setConnection] = useState('');
  const [objectId, setObjectId] = useState('');
  const [linking, setLinking] = useState(false);
  const [loadingSso, setLoadingSso] = useState(false);
  const [ssoDraft, setSsoDraft] = useState<EntraProviderConfig>(() => makeEmptyEntraDraft());
  // The ID of the provider in the dialog, or `''` for a new one.
  const [editing, setEditing] = useState<string | null>(null);
  const change = (values: Partial<EntraProviderConfig>) => setSsoDraft((draft) => ({ ...draft, ...values }));
  const [ssoRoleRows, setSsoRoleRows] = useState<KeyValueMappingRow[]>([]);
  const [ssoClearanceRows, setSsoClearanceRows] = useState<KeyValueMappingRow[]>([]);
  const [savingSso, setSavingSso] = useState(false);
  const [deletingSsoId, setDeletingSsoId] = useState<string | null>(null);

  const [error, setError] = useState<string | null>(null);

  const loadSsoProviders = useCallback(async () => {
    setLoadingSso(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/auth/sso/providers');
      const { retired_accounts, former_accounts } = asRecord(raw);
      setRetired(Array.isArray(retired_accounts) ? retired_accounts : []);
      setFormer(Array.isArray(former_accounts) ? former_accounts : []);
      setSsoProviders(extractRawList(raw).map((it) => asOldAs(it, normalizeEntraProvider(it))));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The providers could not be loaded');
    } finally {
      setLoadingSso(false);
    }
  }, []);

  useEffect(() => {
    void loadSsoProviders();
  }, [loadSsoProviders]);

  /** The state that the form was filled in with. The list can be loaded again meanwhile. */
  const seen = useRef<number | undefined>(undefined);
  const edit = (provider: EntraProviderConfig) => {
    seen.current = revisionOf(provider);
    setEditing(provider.id);
    setSsoDraft({ ...provider });
    setSsoRoleRows(roleMappingsToRows(provider.role_mappings));
    setSsoClearanceRows(clearanceMappingsToRows(provider.clearance_mappings));
  };

  const add = () => {
    setEditing('');
    setSsoDraft(makeEmptyEntraDraft());
    setSsoRoleRows([]);
    setSsoClearanceRows([]);
  };

  const handleSaveSsoProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanId = editing || idOfName(ssoDraft.name);
    if (!cleanId) {
      toast.error('The name needs a letter or a digit.');
      return;
    }
    if (!editing && ssoProviders.some((provider) => provider.id.toLowerCase() === cleanId)) {
      toast.error('There is a provider with this name already.');
      return;
    }

    setSavingSso(true);
    try {
      const payload = {
        ...ssoDraft,
        origin,
        id: cleanId,
        name: ssoDraft.name.trim() || cleanId,
        role_mappings: rowsToRoleMappings(ssoRoleRows),
        clearance_mappings: rowsToClearanceMappings(ssoClearanceRows),
      };

      await apiRequest<unknown>(`/api/v4/auth/sso/providers/${encodeURIComponent(cleanId)}`, {
        method: 'PUT',
        seen: editing ? seen.current : undefined,
        body: payload,
      });
      toast.success(`Saved ${payload.name}`);
      setEditing(null);
      await loadSsoProviders();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The provider could not be saved');
    } finally {
      setSavingSso(false);
    }
  };

  const linkAccount = async (event: React.FormEvent) => {
    event.preventDefault();
    const provider = ssoProviders.find((p) => p.id === connection && p.enabled && p.kind === 'entra_saml');
    if (!provider || ![...retired, ...former].some((u) => u.username === account && u.active)) return;
    const hasPassword = former.some((u) => u.username === account);
    if (!(await confirm({
      title: 'Link this account to Entra ID?',
      confirmLabel: 'Link account',
      message: (
        <span className="break-words">
          Check that object <strong>{objectId.trim()}</strong> in tenant <strong>{provider.tenant_id}</strong>
          {' '}belongs to <strong>{account}</strong>. Linking ends their sessions and revokes their API keys.
          {hasPassword && ' Their password, passkeys and codes end too, and they can only sign in with Entra ID.'}{' '}
          Their next sign-in applies the current group mappings.
        </span>
      ),
    }))) return;
    setLinking(true);
    try {
      await apiRequest('/api/v4/auth/sso/providers/' + encodeURIComponent(provider.id) + '/link', {
        method: 'POST',
        body: { username: account, tenant_id: provider.tenant_id, object_id: objectId.trim() },
      });
      toast.success('Linked ' + account + ' to ' + provider.name);
      setAccount('');
      setObjectId('');
      await loadSsoProviders();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The account could not be linked');
    } finally {
      setLinking(false);
    }
  };

  const handleDeleteSsoProvider = async (provider: EntraProviderConfig) => {
    const isSure = await confirm({
      title: 'Delete this provider?',
      confirmLabel: 'Delete provider',
      message: (
        <>
          Nobody can sign in through <strong>{provider.name || provider.id}</strong> any more. Make sure
          that an administrator can sign in with a password.
        </>
      ),
    });
    if (!isSure) return;
    setDeletingSsoId(provider.id);
    try {
      await apiRequest<unknown>(`/api/v4/auth/sso/providers/${encodeURIComponent(provider.id)}`, {
        method: 'DELETE',
      });
      toast.success(`Deleted ${provider.name || provider.id}`);
      await loadSsoProviders();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The provider could not be deleted');
    } finally {
      setDeletingSsoId(null);
    }
  };

  const origin = ssoDraft.origin.trim().replace(/\/+$/, '');
  const providerId = editing || idOfName(ssoDraft.name);
  const entityId = providerId ? `${origin}/saml/${providerId}` : '';

  return (
    <div className="space-y-4">
      {confirmDialog}
      {error && (
        <div className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)]">
          <span>{error}</span>
          <button type="button" onClick={() => void loadSsoProviders()} className="g-btn-secondary px-2">
            Try again
          </button>
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-[var(--color-muted)]">
          Connect Microsoft Entra ID using SAML 2.0. Local accounts keep their sign-in options and API keys.
        </p>
        <button type="button" onClick={add} className="g-btn-primary">
          <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
          Add provider
        </button>
      </div>

      {retired.length + former.length > 0 && (
        <form onSubmit={linkAccount} className="g-card space-y-3 p-4">
          <h3 className="font-semibold">Accounts from retired sign-in connections</h3>
          {retired.length > 0 && (
            <p className="text-sm">
              Link each active account, give it a password in Users, or disable it there. Until then, new accounts cannot
              be created at sign-in.
              Verify each object ID in Entra before linking. Disabled accounts stay disabled.
            </p>
          )}
          {former.length > 0 && (
            <p className="text-sm">
              People who got a password instead can stay as they are, or move to Entra ID. Linking ends their password,
              passkeys and codes.
            </p>
          )}
          <ul className="text-xs">
            {retired.map((u) => <li key={u.username}>{u.username} · {u.active ? 'Needs review' : 'Disabled'}</li>)}
            {former.map((u) => <li key={u.username}>{u.username} · {u.active ? 'Has a password' : 'Disabled'}</li>)}
          </ul>
          <div className="grid gap-3 lg:grid-cols-3">
            <Field label="Existing account">
              <select className="g-input" required value={account} onChange={(e) => { setAccount(e.target.value); setObjectId(''); }}>
                <option value="">Choose an account</option>
                {[...retired, ...former].filter((u) => u.active).map((u) => <option key={u.username}>{u.username}</option>)}
              </select>
            </Field>
            <Field label="Entra connection">
              <select className="g-input" required value={connection} onChange={(e) => { setConnection(e.target.value); setObjectId(''); }}>
                <option value="">Choose a connection</option>
                {ssoProviders.filter((p) => p.enabled && p.kind === 'entra_saml').map((p) => (
                  <option key={p.id} value={p.id}>{p.name} ({p.id})</option>
                ))}
              </select>
            </Field>
            <Field label="User object ID">
              <input className="g-input" required value={objectId} onChange={(e) => setObjectId(e.target.value)} />
            </Field>
          </div>
          <button type="submit" className="g-btn-primary" disabled={linking || loadingSso}>Link account</button>
        </form>
      )}
      {ssoProviders.length === 0 ? (
        <p className="g-surface px-4 py-10 text-center text-xs text-[var(--color-muted)]">
          {loadingSso ? 'Loading…' : 'Everybody signs in with a Gantry password.'}
        </p>
      ) : (
        <div className="g-surface overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                  <th className="px-4 py-2.5 font-medium">Name</th>
                  <th className="px-4 py-2.5 font-medium">Tenant ID</th>
                  <th className="px-4 py-2.5 font-medium">New accounts</th>
                  <th className="px-4 py-2.5 font-medium">Second factor</th>
                  <th className="px-4 py-2.5">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-rule)]">
                {ssoProviders.map((provider) => (
                  <tr key={provider.id} className="g-row-hover">
                    <td className="px-4 py-2.5">
                      <span className="font-semibold text-[var(--color-ink)]">{provider.name}</span>
                      {provider.kind !== 'entra_saml' ? (
                        <span className="block text-[11px] text-[var(--verdict-critical)]">
                          Retired provider. Add an Entra ID SAML connection.
                        </span>
                      ) : (
                        !provider.enabled && (
                          <span className="block text-[11px] text-[var(--color-muted)]">Off</span>
                        )
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)] break-all">{provider.tenant_id}</td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)]">
                      {provider.allow_jit_provisioning ? 'Made at first sign-in' : 'Not made'}
                    </td>
                    <td className="px-4 py-2.5 text-[var(--color-ink-2)]">
                      {provider.enforces_mfa ? 'Trusted' : 'If the provider says so'}
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        disabled={provider.kind !== 'entra_saml'}
                        onClick={() => edit(provider)}
                        className="g-btn-ghost h-7! w-7! p-0!"
                        title="Edit"
                        aria-label={`Edit ${provider.name}`}
                      >
                        <Pencil className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDeleteSsoProvider(provider)}
                        disabled={deletingSsoId === provider.id}
                        className="g-btn-ghost h-7! w-7! p-0! hover:text-[var(--verdict-critical)]! hover:bg-[var(--verdict-critical-bg)]!"
                        title="Delete"
                        aria-label={`Delete ${provider.name}`}
                      >
                        <Trash2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <Modal
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={editing ? `Edit ${ssoDraft.name}` : 'Add provider'}
        footer={
          <>
            <button type="button" onClick={() => setEditing(null)} className="g-btn-secondary">
              Cancel
            </button>
            <button type="submit" form="provider-form" disabled={savingSso} className="g-btn-primary">
              {savingSso ? 'Saving…' : 'Save'}
            </button>
          </>
        }
      >
        <form id="provider-form" onSubmit={(e) => void handleSaveSsoProvider(e)} className="space-y-4">
          <Field label="Name" hint="The button on the sign-in page has this name.">
            <input
              type="text"
              required
              value={ssoDraft.name}
              onChange={(e) => change({ name: e.target.value })}
              className="g-input text-xs"
            />
          </Field>
          <Field label="Directory (tenant) ID">
            <input required className="g-input text-xs" value={ssoDraft.tenant_id}
              onChange={(e) => change({ tenant_id: e.target.value })} />
          </Field>
          <Field label="Public Gantry origin" hint="Use the HTTPS address that people use to reach Gantry.">
            <input type="url" required className="g-input text-xs" value={ssoDraft.origin}
              onChange={(e) => change({ origin: e.target.value })} />
          </Field>
          <Field label="Identifier (Entity ID)" hint="Copy this into Basic SAML Configuration in Entra ID.">
            <input readOnly className="g-input text-xs" value={entityId} placeholder="Enter a name first" />
          </Field>
          <Field label="Reply URL (ACS)">
            <input readOnly className="g-input text-xs" value={`${origin}/api/v4/auth/saml/acs`} />
          </Field>
          <Field label="SAML signing certificate" hint="Paste Certificate (Base64) from Entra ID. Choose Sign SAML response and assertion with SHA-256.">
            <textarea required rows={4} spellCheck={false} className="g-input text-xs font-mono"
              value={ssoDraft.signing_certificate} onChange={(e) => change({ signing_certificate: e.target.value })} />
          </Field>
          <CheckField
            label="Create an account when someone first signs in"
            hint="It gets the lowest clearance unless a group says otherwise. While this is off, only people who have used this provider before can sign in with it."
            checked={ssoDraft.allow_jit_provisioning}
            onChange={(allow_jit_provisioning) => change({ allow_jit_provisioning })}
          />
          <CheckField
            label="This provider always asks for a second factor"
            hint="Only select this if Conditional Access requires MFA for everyone assigned to this application."
            checked={ssoDraft.enforces_mfa}
            onChange={(enforces_mfa) => change({ enforces_mfa })}
          />
          <CheckField
            label="People can sign in with this provider"
            checked={ssoDraft.enabled}
            onChange={(enabled) => change({ enabled })}
          />

          <details>
            <summary className="text-xs text-[var(--color-ink-2)] cursor-pointer hover:text-[var(--color-ink)]">
              Roles and clearance from groups
            </summary>
            <div className="mt-4 space-y-4">
              <p className="text-xs text-[var(--color-ink-2)]">
                Each Entra sign-in replaces roles and clearance, including manual changes.
                With no matching groups, the account gets the user role and lowest clearance.
              </p>
              <MappingRowsEditor
                title="Roles"
                valuePlaceholder="approver, admin"
                rows={ssoRoleRows}
                onChange={setSsoRoleRows}
              />
              <MappingRowsEditor
                title="Clearance"
                valuePlaceholder="SECRET"
                rows={ssoClearanceRows}
                onChange={setSsoClearanceRows}
              />
              <p className="text-xs text-[var(--color-muted)]">Use group object IDs from Microsoft Entra ID.</p>
            </div>
          </details>
        </form>
      </Modal>
    </div>
  );
}
