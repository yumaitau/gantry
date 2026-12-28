import { asBoolean, asNumber, asRecord, asString, asStringArray } from './records';

/** The rules for transfers from one system to another. */
export interface TransferPolicy {
  name: string;
  description: string;
  is_builtin: boolean;
  source_domain: string;
  target_domain: string;
  allow_low_to_high: boolean;
  allow_high_to_low: boolean;
  allow_lateral: boolean;
  require_human_approval_high_to_low: boolean;
  require_human_approval_low_to_high: boolean;
  required_approvals: number;
  require_cdr_before_release: boolean;
  require_dlp_clean: boolean;
  allow_urgent_override: boolean;
  /** Empty if there is no limit. */
  max_target_classification: string;
  enforce_content_marking_match: boolean;
  require_look_before_approval: boolean;
  /** Only administrators get these three. */
  dirty_words: string[];
  blocked_caveats: string[];
  /** Kinds of files that may go through. All may if there is none. */
  allowed_kinds: string[];
  /** Whether only files may go through that somebody signed whom the policy trusts. */
  require_signature: boolean;
  /** Certificates in PEM format. */
  trusted_signers: string;
  decryption_passwords: string[];
  /** A Purview or STANAG 4774 label, by name or ID, and the marking that it stands for. */
  mip_label_map: Record<string, string>;
  rms_encrypted_policy: 'hold' | 'block';
}

/** The policy that never lets anything go down. The server does not take changes to that. */
export const ONE_WAY_POLICY = 'one-way-low-to-high';

export function readTransferPolicy(raw: unknown): TransferPolicy {
  const o = asRecord(raw);
  const labels = Object.entries(asRecord(o.mip_label_map));
  return {
    name: asString(o.name, 'unnamed-policy'),
    description: asString(o.description),
    is_builtin: asBoolean(o.is_builtin),
    source_domain: asString(o.source_domain),
    target_domain: asString(o.target_domain),
    allow_low_to_high: asBoolean(o.allow_low_to_high),
    allow_high_to_low: asBoolean(o.allow_high_to_low),
    allow_lateral: asBoolean(o.allow_lateral),
    require_human_approval_high_to_low: asBoolean(o.require_human_approval_high_to_low),
    require_human_approval_low_to_high: asBoolean(o.require_human_approval_low_to_high),
    required_approvals: asNumber(o.required_approvals, 1),
    require_cdr_before_release: asBoolean(o.require_cdr_before_release),
    require_dlp_clean: asBoolean(o.require_dlp_clean),
    allow_urgent_override: asBoolean(o.allow_urgent_override),
    max_target_classification: asString(o.max_target_classification),
    enforce_content_marking_match: asBoolean(o.enforce_content_marking_match, true),
    require_look_before_approval: asBoolean(o.require_look_before_approval, false),
    dirty_words: asStringArray(o.dirty_words),
    blocked_caveats: asStringArray(o.blocked_caveats),
    allowed_kinds: asStringArray(o.allowed_kinds),
    require_signature: asBoolean(o.require_signature),
    trusted_signers: asString(o.trusted_signers),
    decryption_passwords: asStringArray(o.decryption_passwords),
    mip_label_map: Object.fromEntries(labels.map(([label, marking]) => [label, asString(marking)])),
    rms_encrypted_policy: o.rms_encrypted_policy === 'block' ? 'block' : 'hold',
  };
}

export interface GatekeeperProfileOption {
  name: string;
  description?: string;
}

/** The kinds of files that a policy can let through: the name in the API, what people call it, and examples. */
export const FILE_KINDS: ReadonlyArray<readonly [string, string, string?]> = [
  ['pdf', 'PDF'],
  ['documents', 'Documents', 'Word, RTF, OpenDocument, EPUB'],
  ['spreadsheets', 'Spreadsheets', 'Excel, OpenDocument, CSV'],
  ['presentations', 'Presentations'],
  ['text', 'Plain text'],
  ['pictures', 'Pictures'],
  ['recordings', 'Video and sound'],
  ['email', 'Mail, calendars, and contacts'],
  ['web_pages', 'Web pages'],
  ['data', 'Data', 'XML, JSON, databases'],
  ['maps', 'Maps', 'Shapefiles, GeoPackage, KML, GeoJSON'],
  ['drawings', 'Drawings and CAD models', 'DXF, IFC, STEP, Visio'],
  ['ai_models', 'AI models'],
  ['archives', 'Archives', 'ZIP, 7z, TAR'],
  ['programs', 'Programs and scripts'],
  ['other', 'Everything else'],
];

/** What `after` no longer protects against, compared with `before`. */
export function weakened(before: TransferPolicy, after: TransferPolicy): string[] {
  const lost: string[] = [];
  const off = (key: keyof TransferPolicy) => before[key] === true && after[key] === false;
  const on = (key: keyof TransferPolicy) => before[key] === false && after[key] === true;
  if (on('allow_high_to_low')) lost.push('Files may go to a lower classification.');
  if (off('require_human_approval_high_to_low'))
    lost.push('Files that go to a lower classification no longer need approval.');
  if (off('require_human_approval_low_to_high'))
    lost.push('Files that go to a higher classification no longer need approval.');
  if (before.max_target_classification && !after.max_target_classification)
    lost.push('There is no limit on the classification of the destination any more.');
  if (after.required_approvals < before.required_approvals)
    lost.push(
      `${after.required_approvals} instead of ${before.required_approvals} people have to approve.`
    );
  if (off('require_look_before_approval'))
    lost.push('Reviewers may approve a file without looking at its content.');
  if (on('allow_urgent_override')) lost.push('Administrators may release files against this policy.');
  if (off('require_cdr_before_release')) lost.push('Files are released without being cleaned.');
  if (off('require_dlp_clean')) lost.push('Files with sensitive data are no longer held.');
  if (off('enforce_content_marking_match')) lost.push('Files that are marked too high are no longer held.');
  const isAllowed = (kind: string) => before.allowed_kinds.length === 0 || before.allowed_kinds.includes(kind);
  if (after.allowed_kinds.length === 0 && before.allowed_kinds.length > 0) lost.push('All kinds of files may go through.');
  const added = FILE_KINDS.filter(([kind]) => after.allowed_kinds.includes(kind) && !isAllowed(kind));
  if (added.length > 0) lost.push(`More kinds of files may go through: ${added.map(([, label]) => label).join(', ')}.`);
  if (off('require_signature')) lost.push('Files without a trusted signature may go through.');
  const gone = (field: 'dirty_words' | 'blocked_caveats') =>
    before[field].filter((entry) => !after[field].includes(entry)).join(', ');
  if (gone('dirty_words')) lost.push(`These words no longer hold a file: ${gone('dirty_words')}.`);
  if (gone('blocked_caveats')) lost.push(`These caveats no longer hold a file: ${gone('blocked_caveats')}.`);
  return lost;
}
