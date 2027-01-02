import { FilterInput } from '../components/FilterInput';
import { FilterBar } from '../components/FilterBar';
import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { HeldMailNote, type HeldMail } from '../components/HeldMail';
import { TRANSFERS_CHANGED_EVENT } from '../hooks/useWaiting';
import { PartnerReport } from '../components/PartnerReport';
import { PartnerLinks, Undo, WhereItHadGone } from '../components/TakeBack';
import type { PartnerLink } from '../components/TakeBack';
import { Navigate, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Ban,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  Link2,
  Loader2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { Tabs } from '../components/Tabs';
import { PartnerStops } from '../components/PartnerStops';
import { BusyButton } from '../components/BusyButton';
import { useDraft } from '../lib/drafts';
import { ApiError, apiRequest, asOldAs } from '../api/client';
import type { FileSignature, LogChecks as LogChecksOverview } from '../api/types';
import { FileSignatures } from '../components/FileSignatures';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { classificationChoices } from '../lib/classification';
import { bytesToSize, formatRelativeTime, formatTimestamp, inWords, truncateHash } from '../lib/format';
import { findingCount, holdReasons, STAGE_NAMES } from '../lib/holdReasons';
import { hasRole } from '../lib/roles';
import { sendFile } from '../lib/sendFile';
import { RunningChecks } from '../components/RunningChecks';
import { CheckField, Field } from '../components/Field';
import { ReviewContent } from '../components/ReviewContent';
import type { SeenContent } from '../components/ReviewContent';
import { SecretInput } from '../components/SecretInput';
import { LogChecks } from '../components/LogChecks';
import { TransferPolicyDialog } from '../components/TransferPolicyDialog';
import { useConfirm } from '../hooks/useConfirm';
import { useUrlValue } from '../hooks/useUrlValue';
import { copyTextToClipboard } from '../lib/clipboard';
import { StatusDot } from '../components/StatusDot';
import { WatchedFolders } from '../components/WatchedFolders';
import {
  asBoolean,
  asNullableString,
  asNumber,
  asRecord,
  asString,
  asStringArray,
  extractRawList,
} from '../lib/records';
import { readTransferPolicy } from '../lib/transferPolicy';
import type { GatekeeperProfileOption, TransferPolicy } from '../lib/transferPolicy';

// ============================================================================
// Local Types (Self-contained, strict TypeScript, zero `any`)
// ============================================================================

type QuarantineStatus =
  | 'pending_review'
  | 'approved_released'
  | 'rejected'
  | 'remediated'
  | 'expired';
type QuarantineFilter = 'all' | 'undelivered' | QuarantineStatus;
type TransferDirection =
  | 'low_to_high'
  | 'high_to_low'
  | 'lateral'
  | 'one_way_low_to_high'
  | 'bi_directional'
  | 'external_ingress'
  | 'external_egress';
type QuarantineReviewAction = 'approve' | 'remediate' | 'reject';

/**
 * Between which domains a policy lets files go. The one for partners works both ways, and whoever sends a file here sends it
 * out. Who gets it is theirs to say: the record and the report name the partner by that.
 */
function domainsOf(policy: TransferPolicy): { from: string; to: string } {
  if (policy.name === 'external-exchange') return { from: 'INTERNAL', to: '' };
  return { from: policy.source_domain ?? '', to: policy.target_domain ?? '' };
}

/** What people do when nobody may let their file go. */
const WHO_CAN_RELEASE = {
  approver: 'Somebody else has to decide whether it goes. Nothing is sent until then.',
  administrator:
    'Only an administrator can let it go like this, as an exception. It is quicker to correct what is wrong with it, and to send it again.',
  nobody:
    'Nobody can approve this transfer. Check the reasons, correct any problems and send the file again.',
};

/** The sender of a mail heard that it was refused, and has no account here. */
const WHO_CAN_RELEASE_MAIL = {
  approver: 'A reviewer has to decide whether it goes. The sender was told that it is held.',
  administrator:
    'Only an administrator can let it go like this, as an exception. The sender was told that it is held, and can also correct it and send it again.',
  nobody: 'Nobody can approve this mail. Ask the sender to check the reasons and send it again.',
};

interface ApprovalDecisionRecord {
  reviewer: string;
  action: string;
  justification: string;
  urgent_override: boolean;
  decided_at: string | null;
  /** When the reviewer looked at the content of the file. */
  looked_at: string | null;
}

interface TransferQuarantineItem {
  id: string;
  filename: string;
  /** Its name when it leaves. Cleaning can make another kind of file of it. */
  released_name: string;
  /** Whether the file that leaves is a cleaned copy. */
  is_cleaned: boolean;
  /** Whether an approver is not enough to release it. */
  needs_administrator: boolean;
  /** What was found, in words */
  sensitive_data: string | null;
  package_check: string | null;
  /** Who can let it go while it waits. Nobody can if the policy never allows it. */
  who_can_release: 'approver' | 'administrator' | 'nobody' | null;
  /** Whether a link for a partner can be made of it. */
  can_be_shared: boolean;
  /** Until when a rejection can be undone. Null if it cannot. */
  reopen_until: string | null;
  /** For how many days a rejected file stays. */
  rejected_days: number;
  /** The copy that leaves opens without the password that the file had. */
  password_removed: boolean;
  links: PartnerLink[] | null;
  /** From before somebody put it back for review */
  earlier_decisions: ApprovalDecisionRecord[];
  sha256: string;
  size_bytes: number;
  status: QuarantineStatus;
  direction: TransferDirection;
  source_domain: string;
  target_domain: string;
  classification: string;
  target_classification: string;
  policy_name: string;
  profile_name: string;
  submitter: string;
  sponsor: string | null;
  reasons: string[];
  reason_details: string[];
  /** Null if nobody looked for any. */
  signatures: FileSignature[] | null;
  file_type: string;
  urgent: boolean;
  retention_purpose: string;
  expires_at: string | null;
  created_at: string | null;
  approvals: ApprovalDecisionRecord[];
  required_approvals: number;
  reviewed_by: string | null;
  reviewed_at: string | null;
  review_justification: string | null;
  urgent_override: boolean;
  /** Missing if it did not come by mail. */
  mail: HeldMail | null;
}

interface TransferStageOutcome {
  stage: string;
  status: string;
  detail: string;
}

interface TransferSubmitOutcome {
  outcome: 'released' | 'quarantined' | 'blocked' | string;
  transfer_id: string;
  quarantine_id: string | null;
  filename: string;
  released_name: string;
  sha256: string;
  direction: TransferDirection;
  source_domain: string;
  target_domain: string;
  classification: string;
  target_classification: string;
  policy_name: string;
  profile_name: string;
  idempotent_replay: boolean;
  reasons: string[];
  stages: TransferStageOutcome[];
  sanitized: boolean;
  /** What becomes of it, and who can decide */
  transfer: TransferQuarantineItem;
  /** The marking that was chosen, if Gantry knows the file by a higher one. */
  stated_classification: string | null;
  /** What whoever sent it can do about it */
  remediation: string[];
  redacted: boolean;
  threat_score: number;
  dlp_matches: number | null;
  cve_count: number | null;
  output_base64: string | null;
}

type ShareMode = 'write_only' | 'read_only' | 'read_write';

interface ShareUploadedFile {
  filename: string;
  sha256: string;
  size_bytes: number;
  uploaded_at: string | null;
  /** What became of it since, if the server knows */
  state: string;
  gatekeeper_action: string;
  quarantine_id: string | null;
}

interface ExternalShare {
  id: string;
  entity_name: string;
  folder_label: string;
  mode: ShareMode;
  classification: string;
  /** The marking on the page of the partner */
  partner_sees: string;
  last_accessed_at: string | null;
  profile_name: string;
  file_sha256: string | null;
  /** What people see as the name of the file that they can download. */
  filename: string | null;
  use_count: number;
  max_uses: number | null;
  has_passphrase: boolean;
  /** Gantry ends a link after ten. */
  failed_passphrase_attempts: number;
  revoked: boolean;
  revoked_at: string | null;
  /** Who or what ended it. Missing for old ones. */
  revoked_why: string | null;
  /** Nothing goes to or comes from the partner for now. */
  stopped: boolean;
  expires_at: string | null;
  created_at: string | null;
  created_by: string;
  retention_days: number;
  retention_purpose: string;
  uploaded_files: ShareUploadedFile[];
}

interface CreatedShareBanner {
  id: string;
  entity_name: string;
  folder_label: string;
  mode: ShareMode;
  token: string;
  public_url: string;
  expires_at: string | null;
}

// ============================================================================
// Constants & Fallback Presets
// ============================================================================

const FALLBACK_GATEKEEPER_PROFILES: GatekeeperProfileOption[] = [
  { name: 'default', description: 'Balanced 5-stage Gatekeeper pipeline' },
  { name: 'zero-trust', description: 'Strict CDR + DLP + quarantine' },
  { name: 'email-gateway', description: 'Email & attachment screening' },
  { name: 'kiosk', description: 'Media / external intake sanitization' },
];

const SYNTHETIC_TRANSFER_SAMPLES: Array<{ label: string; filename: string; content: string }> = [
  {
    label: 'Clean Briefing',
    filename: 'briefing-summary.txt',
    content:
      'Quarterly cross-domain readiness report.\nAll CDR and signature checks nominal.\n',
  },
  {
    label: 'DLP Sensitive Draft',
    filename: 'entity-export.csv',
    content:
      'entity,contact,reference\nACME Corp,compliance@acme.internal,AKIAIOSFODNN7EXAMPLE\nTaxRef,ops@acme.internal,123-45-6789\n',
  },
  {
    label: 'Spoofed PDF Payload',
    filename: 'clearance-form.pdf',
    content: '<html><body><script>alert("spoofed")</script>Embedded active content</body></html>',
  },
];

// ============================================================================
// Pure Helpers & Resilient Response Normalizers
// ============================================================================

function normalizeDirection(raw: unknown): TransferDirection {
  const s = asString(raw, 'low_to_high').toLowerCase();
  if (s === 'high_to_low' || s === 'high-to-low') return 'high_to_low';
  if (s === 'lateral') return 'lateral';
  if (s === 'one_way_low_to_high') return 'one_way_low_to_high';
  if (s === 'bi_directional') return 'bi_directional';
  if (s === 'external_ingress') return 'external_ingress';
  if (s === 'external_egress') return 'external_egress';
  return 'low_to_high';
}

function normalizeQuarantineStatus(raw: unknown): QuarantineStatus {
  const s = asString(raw, 'pending_review').toLowerCase();
  if (s === 'approved_released' || s === 'released' || s === 'approved') return 'approved_released';
  if (s === 'rejected') return 'rejected';
  if (s === 'remediated') return 'remediated';
  if (s === 'expired') return 'expired';
  return 'pending_review';
}

function isCleaningSkipped(item: Record<string, unknown>): boolean {
  const { stages } = asRecord(item.gatekeeper_summary);
  const all = Array.isArray(stages) ? stages.map(asRecord) : [];
  return all.some((it) => it.stage === 'deep_cdr' && it.status === 'skipped');
}

/** What a check found or could not inspect, even when the file could leave. */
function inspectionNote(item: Record<string, unknown>, name: string): string | null {
  const { stages, checks } = asRecord(item.gatekeeper_summary);
  const parts = Array.isArray(checks) ? checks.map(asRecord).filter((it) => it.stage === name) : [];
  const notes: string[] = [];
  for (const part of parts) {
    const detail = asNullableString(part.detail);
    if (detail) notes.push(part.filename ? String(part.filename) + ': ' + detail : detail);
  }
  for (const stage of Array.isArray(stages) ? stages.map(asRecord) : []) {
    if (stage.stage !== name || !stage.status || stage.status === 'pass') continue;
    const detail = asNullableString(stage.detail);
    if (detail && !parts.some((part) => part.detail === detail)) notes.push(detail);
  }
  return notes.join('; ') || null;
}

function normalizeQuarantineItem(raw: unknown): TransferQuarantineItem {
  const o = asRecord(raw);
  const decisions = (raw: unknown): ApprovalDecisionRecord[] => (Array.isArray(raw) ? raw : []).map((a) => {
    const ao = asRecord(a);
    return {
      reviewer: asString(ao.reviewer, 'unknown'),
      action: asString(ao.action, ''),
      justification: asString(ao.justification, ''),
      urgent_override: asBoolean(ao.urgent_override, false),
      decided_at: asNullableString(ao.decided_at),
      looked_at: asNullableString(ao.looked_at),
    };
  });
  const approvals = decisions(o.approvals);
  const latestApproval = approvals.length > 0 ? approvals[approvals.length - 1] : null;
  return {
    id: asString(o.id, asString(o.quarantine_id, 'unknown')),
    filename: asString(o.filename, asString(o.name, 'unnamed.bin')),
    released_name: asString(o.clean_filename, asString(o.filename, 'unnamed.bin')),
    is_cleaned:
      Boolean(asNullableString(o.clean_sha256)) &&
      asRecord(o.gatekeeper_summary).clean_sha256_is_raw_plaintext !== true &&
      // A profile can leave cleaning out. Then it is the file as it came, unless DLP took something out.
      !(isCleaningSkipped(o) && o.clean_sha256 === o.sha256),
    needs_administrator: asBoolean(o.needs_administrator, false),
    who_can_release: asNullableString(o.who_can_release) as TransferQuarantineItem['who_can_release'],
    can_be_shared: asBoolean(o.can_be_shared, false),
    reopen_until: asNullableString(o.reopen_until),
    rejected_days: asNumber(o.rejected_days, 0),
    password_removed: asRecord(o.gatekeeper_summary).password_removed === true,
    sensitive_data: inspectionNote(o, 'proactive_dlp'),
    package_check: inspectionNote(o, 'vuln_sbom'),
    links: Array.isArray(o.links) ? (o.links as PartnerLink[]) : null,
    earlier_decisions: decisions(o.earlier_decisions),
    sha256: asString(o.sha256, asString(o.file_sha256, '')),
    size_bytes: asNumber(o.size, asNumber(o.size_bytes, 0)),
    status: normalizeQuarantineStatus(o.status),
    direction: normalizeDirection(o.direction),
    source_domain: asString(o.source_domain, 'source'),
    target_domain: asString(o.target_domain, 'target'),
    classification: asString(o.classification, 'TLP:CLEAR'),
    target_classification: asString(o.target_classification, asString(o.classification, 'TLP:CLEAR')),
    policy_name: asString(o.policy_name, 'default'),
    profile_name: asString(o.profile_name, asString(o.gatekeeper_profile, 'default')),
    submitter: asString(o.submitter, 'unknown'),
    sponsor: asNullableString(o.sponsor),
    reasons: asStringArray(o.reasons),
    reason_details: asStringArray(o.reason_details),
    signatures: Array.isArray(o.signatures) ? (o.signatures as FileSignature[]) : null,
    file_type: asString(o.file_type, ''),
    urgent: asBoolean(o.urgent, false),
    retention_purpose: asString(o.retention_purpose, ''),
    expires_at: asNullableString(o.expires_at),
    created_at: asNullableString(o.created_at),
    approvals,
    required_approvals: Math.max(1, asNumber(o.required_approvals, 1)),
    reviewed_by: latestApproval?.reviewer ?? asNullableString(o.reviewed_by),
    reviewed_at: latestApproval?.decided_at ?? asNullableString(o.reviewed_at),
    review_justification: latestApproval?.justification ?? asNullableString(o.review_justification),
    urgent_override: latestApproval?.urgent_override ?? asBoolean(o.urgent_override, false),
    mail: o.mail ? (o.mail as HeldMail) : null,
  };
}

function normalizeTransferSubmitOutcome(
  raw: unknown,
  fallback: {
    filename: string;
    source_domain: string;
    target_domain: string;
    classification: string;
    target_classification: string;
    policy_name: string;
    profile_name: string;
  }
): TransferSubmitOutcome {
  const o = asRecord(raw);
  const tx = asRecord(o.transfer);
  const dir = asRecord(o.directional);
  const gk = asRecord(o.gatekeeper ?? o.gatekeeper_decision ?? tx.gatekeeper_summary);

  const rawStages = Array.isArray(gk.stages)
    ? gk.stages
    : Array.isArray(o.stages)
      ? o.stages
      : [];
  const stages: TransferStageOutcome[] = rawStages.map((s) => {
    const so = asRecord(s);
    return {
      stage: asString(so.stage, 'stage'),
      status: asString(so.status, 'unknown'),
      detail: asString(so.detail, ''),
    };
  });

  const reasons = [
    ...asStringArray(tx.reason_details),
    ...asStringArray(tx.reasons),
    ...asStringArray(dir.reasons),
    ...asStringArray(gk.blocked_reasons),
  ];
  const uniqueReasons = Array.from(new Set(reasons));

  const released = o.released === true;
  const txStatus = asString(tx.status, '').toLowerCase();
  const transferId = asString(tx.id, asString(o.transfer_id, ''));
  const outcome = released ? 'released' : txStatus === 'pending_review' ? 'quarantined' : 'blocked';
  const quarantineId = released ? null : transferId || asNullableString(o.quarantine_id);

  return {
    outcome,
    transfer_id: transferId,
    quarantine_id: quarantineId,
    filename: asString(tx.filename, fallback.filename),
    released_name: asString(tx.clean_filename, asString(tx.filename, fallback.filename)),
    sha256: asString(tx.sha256, ''),
    direction: normalizeDirection(tx.direction ?? dir.direction),
    source_domain: asString(tx.source_domain, fallback.source_domain),
    target_domain: asString(tx.target_domain, fallback.target_domain),
    classification: asString(tx.classification, fallback.classification),
    target_classification: asString(tx.target_classification, fallback.target_classification),
    policy_name: asString(tx.policy_name, fallback.policy_name),
    profile_name: asString(tx.profile_name, asString(gk.profile_name, fallback.profile_name)),
    idempotent_replay: asBoolean(o.idempotent_replay, false),
    reasons: uniqueReasons,
    stages,
    // What cleaning would have taken out of a file that is blocked is not what leaves.
    sanitized: Boolean(asNullableString(tx.clean_sha256)) && asBoolean(gk.sanitized, false),
    transfer: normalizeQuarantineItem(tx),
    stated_classification:
      asNullableString(o.stated_classification) !== asNullableString(tx.classification)
        ? asNullableString(o.stated_classification)
        : null,
    remediation: asStringArray(o.remediation_steps),
    redacted: asBoolean(gk.redacted, false),
    threat_score: asNumber(gk.threat_score, 0),
    dlp_matches: typeof gk.dlp_matches === 'number' ? gk.dlp_matches : null,
    cve_count: typeof gk.cve_count === 'number' ? gk.cve_count : null,
    output_base64: asNullableString(o.clean_base64 ?? o.output_base64),
  };
}

function normalizeExternalShare(raw: unknown): ExternalShare {
  const o = asRecord(raw);
  const rawMode = asString(o.mode, 'write_only').toLowerCase();
  const mode: ShareMode =
    rawMode === 'read_only' || rawMode === 'read_write' ? rawMode : 'write_only';

  const rawFiles = Array.isArray(o.uploaded_files) ? o.uploaded_files : [];

  const uploaded_files: ShareUploadedFile[] = rawFiles.map((f) => {
    const fo = asRecord(f);
    return {
      filename: asString(fo.filename, 'upload.bin'),
      sha256: asString(fo.sha256, ''),
      size_bytes: asNumber(fo.size, asNumber(fo.size_bytes, 0)),
      uploaded_at: asNullableString(fo.uploaded_at),
      state: asString(fo.state, ''),
      gatekeeper_action: asString(fo.gatekeeper_action, asString(fo.status, 'unknown')),
      quarantine_id: asNullableString(fo.quarantine_id),
    };
  });

  const maxUses =
    o.max_uses === null || o.max_uses === undefined ? null : asNumber(o.max_uses, 0) || null;

  return {
    id: asString(o.id, 'unknown'),
    entity_name: asString(o.entity_name, 'External Entity'),
    folder_label: asString(o.folder_label, ''),
    mode,
    classification: asString(o.classification, ''),
    partner_sees: asString(o.partner_sees, asString(o.classification, '')),
    last_accessed_at: asNullableString(o.last_accessed_at),
    profile_name: asString(o.profile_name, asString(o.gatekeeper_profile, 'default')),
    file_sha256: asNullableString(o.file_sha256),
    filename: asNullableString(o.filename),
    use_count: asNumber(o.use_count, 0),
    max_uses: maxUses,
    has_passphrase: asBoolean(o.has_passphrase, false),
    failed_passphrase_attempts: asNumber(o.failed_passphrase_attempts, 0),
    revoked: asBoolean(o.revoked, false),
    revoked_at: asNullableString(o.revoked_at),
    revoked_why: asNullableString(o.revoked_why),
    stopped: asBoolean(o.stopped, false),
    expires_at: asNullableString(o.expires_at),
    created_at: asNullableString(o.created_at),
    created_by: asString(o.created_by, 'operator'),
    retention_days: asNumber(o.retention_days, 30),
    retention_purpose: asString(o.retention_purpose, ''),
    uploaded_files,
  };
}

/** Combine lists of transfers, newest first, with each only once. */
function mergeQuarantineItems(
  lists: unknown[],
  shown: TransferQuarantineItem[] = []
): TransferQuarantineItem[] {
  const byId = new Map(shown.map((item) => [item.id, item]));
  for (const raw of lists) {
    for (const item of extractRawList(raw).map(normalizeQuarantineItem)) byId.set(item.id, item);
  }
  // What is waiting comes first, and of that, what is urgent. Otherwise a page of older transfers would land in the middle.
  const isDone = (item: TransferQuarantineItem) =>
    item.status !== 'pending_review' ? 2 : Number(!item.urgent);
  return [...byId.values()].sort(
    (a, b) =>
      isDone(a) - isDone(b) || (b.created_at ?? '').localeCompare(a.created_at ?? '')
  );
}

function generateIdempotencyKey(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `tx-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

const sentence = (words: string) => words.charAt(0).toUpperCase() + words.slice(1);

function getDirectionMeta(direction: TransferDirection): {
  label: string;
  textClass: string;
} {
  switch (direction) {
    case 'high_to_low':
      return {
        label: 'To lower',
        textClass: 'text-[var(--verdict-malicious)]',
      };
    case 'lateral':
      return {
        label: 'Same level',
        textClass: 'text-[var(--verdict-info)]',
      };
    case 'bi_directional':
      return {
        label: 'Both ways',
        textClass: 'text-[var(--verdict-suspicious)]',
      };
    case 'external_ingress':
      return {
        label: 'From outside',
        textClass: 'text-[var(--verdict-suspicious)]',
      };
    case 'external_egress':
      return {
        label: 'To outside',
        textClass: 'text-[var(--verdict-malicious)]',
      };
    case 'one_way_low_to_high':
    case 'low_to_high':
    default:
      return {
        label: 'To higher',
        textClass: 'text-[var(--color-teal)]',
      };
  }
}

function getQuarantineStatusMeta(status: QuarantineStatus): {
  label: string;
  dotClass: string;
  textClass: string;
} {
  switch (status) {
    case 'pending_review':
      return {
        label: 'Pending review',
        dotClass: 'bg-[var(--verdict-suspicious)]',
        textClass: 'text-[var(--verdict-suspicious)]',
      };
    case 'approved_released':
      return {
        label: 'Released',
        dotClass: 'bg-[var(--verdict-safe)]',
        textClass: 'text-[var(--verdict-safe)]',
      };
    case 'remediated':
      return {
        label: 'Remediated',
        dotClass: 'bg-[var(--verdict-info)]',
        textClass: 'text-[var(--verdict-info)]',
      };
    case 'expired':
      return {
        label: 'Expired',
        dotClass: 'bg-[var(--color-muted)]',
        textClass: 'text-[var(--color-muted)]',
      };
    case 'rejected':
      return {
        label: 'Rejected',
        dotClass: 'bg-[var(--verdict-critical)]',
        textClass: 'text-[var(--verdict-critical)]',
      };
  }
}

function getShareModeLabel(mode: ShareMode): string {
  switch (mode) {
    case 'write_only':
      return 'Can send files';
    case 'read_only':
      return 'Can download a file';
    case 'read_write':
      return 'Can send and download';
  }
}

/** What became of a file that a partner sent. */
const UPLOAD_STATES: Record<string, string> = {
  pending_review: 'Waits for a reviewer',
  approved_released: 'Released',
  rejected: 'Rejected',
  remediated: 'Remediated',
  expired: 'Expired',
  taken_back: 'Taken back',
  called_off: 'Called off',
};

function isTimestampExpired(iso: string | null): boolean {
  if (!iso) return false;
  const ts = Date.parse(iso);
  return !Number.isNaN(ts) && ts < Date.now();
}

// ============================================================================
// Reusable Mapping Editor (Group -> Roles / Group -> Clearance)
// ============================================================================

// ============================================================================
// Tab 1: Quarantine & Human Approval Queue (Separation of Duties)
// ============================================================================

/** A released file that somebody can share, with what the form for shares needs to know. */
interface FileToShare {
  sha256: string;
  name: string;
  classification: string;
  /** The marking that it was released under, which the partner sees */
  released_as: string;
}

/** A transfer that somebody took back is no rejection, and one that was called off never went anywhere. */
function statusOf(item: TransferQuarantineItem): ReturnType<typeof getQuarantineStatusMeta> {
  const meta = getQuarantineStatusMeta(item.status);
  if (item.mail && item.status === 'approved_released') {
    const sent = item.mail.delivery?.state;
    if (sent === 'delivered') return { ...meta, label: 'Delivered' };
    if (sent === 'held_again') return { ...meta, label: 'Approved, but another part of the mail waits' };
    const textClass = sent === 'failed' ? 'text-[var(--verdict-critical)]' : 'text-[var(--verdict-suspicious)]';
    return { ...meta, textClass, label: sent === 'failed' ? 'Approved, but not delivered' : 'Approved, waits for the mail server' };
  }
  const last = item.approvals.at(-1)?.action;
  if (item.status !== 'rejected') return meta;
  return { ...meta, label: last === 'withdraw' ? 'Taken back' : last === 'call_off' ? 'Called off' : meta.label };
}

const DECISIONS: Record<string, string> = {
  approve: 'approved it',
  reject: 'rejected it',
  remediate: 'marked it remediated',
  withdraw: 'took it back',
  call_off: 'called it off',
  reopen: 'put it back for review',
};

/** Who decided what, when, and why. */
function Decisions({ of }: { of: ApprovalDecisionRecord[] }) {
  return (
    <ul className="space-y-1.5 text-[var(--color-muted)]">
      {of.map((it, at) => (
        <li key={at}>
          <span className="text-[var(--color-ink)]">{it.reviewer}</span> {DECISIONS[it.action] ?? it.action},{' '}
          {formatTimestamp(it.decided_at)}
          {it.action === 'approve' &&
            (it.looked_at
              ? `, and had read the content to the end, ${formatTimestamp(it.looked_at)}`
              : ', without a record of reading the content')}
          {it.justification && (
            <div className="text-[var(--color-ink-2)] whitespace-pre-wrap">{it.justification}</div>
          )}
        </li>
      ))}
    </ul>
  );
}

/** A mail that has gone to the mail server cannot be taken back. */
function canBeTakenBack(item: TransferQuarantineItem): boolean {
  const sent = item.mail?.delivery?.state;
  return item.status === 'approved_released' && sent !== 'delivered' && sent !== 'held_again';
}

const isUndelivered = (item: TransferQuarantineItem) => Boolean(item.mail) && canBeTakenBack(item);

function QuarantineQueueTab({
  items,
  policies,
  loading,
  selectedId,
  onSelectId,
  onDisplayedIdChange,
  onRefresh,
  onShare,
  onLoadOlder,
  hasMoreWaiting,
  hasMoreUndelivered,
  firstFilter,
  onSearch,
  refreshedSearch,
  isMissing,
}: {
  items: TransferQuarantineItem[];
  policies: TransferPolicy[];
  loading: boolean;
  selectedId: string | null;
  onSelectId: (id: string | null) => void;
  /** Called whenever the displayed transfer ID changes, including automatic selection. */
  onDisplayedIdChange: (id: string | null) => void;
  /** `reviewed` is a transfer whose new state must be shown even if it is an old one. */
  onRefresh: (reviewed?: unknown) => Promise<void>;
  onShare: (file: FileToShare) => void;
  /** Missing when there is nothing older. Resolves to how many were added. */
  onLoadOlder?: () => Promise<number>;
  /** True when more than 500 pending transfers exist on the server. */
  hasMoreWaiting: boolean;
  /** True when more than 500 undelivered mails exist on the server. */
  hasMoreUndelivered: boolean;
  firstFilter: QuarantineFilter;
  /** Look for text across transfers on the server, optionally scoped to `status` and paged via `offset`. */
  onSearch: (text: string, status: QuarantineFilter, offset?: number) => Promise<{ hasMore: boolean; loaded: number }>;
  /** Updated paging metadata from a background/manual refresh of retained search pages. */
  refreshedSearch: {
    text: string;
    status: QuarantineFilter;
    hasMore: boolean;
    nextOffset: number;
    seq: number;
  } | null;
  /** The chosen transfer is not there, or this person may not see it. */
  isMissing: boolean;
}) {
  const { user } = useAuth();
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();

  const [statusFilter, setStatusFilter] = useState(firstFilter);
  useEffect(() => setStatusFilter(firstFilter), [firstFilter]);
  const [searchTerm, setSearchTerm] = useState('');
  const [urgentOverride, setUrgentOverride] = useState(false);
  const [isReasonMissing, setIsReasonMissing] = useState(false);
  const [submittingAction, setSubmittingAction] = useState<QuarantineReviewAction | null>(null);
  /** Why a decision was refused. It says what to do, so it stays until the next try. */
  const [refusal, setRefusal] = useState<string | null>(null);
  /** What became of a release that was taken back here. */
  const [takenBack, setTakenBack] = useState<{ id: string; answer: unknown } | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [olderError, setOlderError] = useState<string | null>(null);
  const [olderNote, setOlderNote] = useState('');
  const [isLooking, setIsLooking] = useState(false);
  /** The transfers whose file was shown to the end since the page was opened, and what was in it. */
  const [seen, setSeen] = useState<ReadonlyMap<string, SeenContent>>(new Map());

  // The list has the newest only, so the server looks through all of them (including 1-char queries).
  const hasOlder = Boolean(onLoadOlder) || hasMoreWaiting || hasMoreUndelivered;
  const [search, setSearch] = useState<'looking' | 'done' | 'more' | 'failed' | null>(null);
  const [searchOffset, setSearchOffset] = useState(0);
  const [failedAtOffset, setFailedAtOffset] = useState(0);
  const [loadingMoreMatches, setLoadingMoreMatches] = useState(false);
  const searchRun = useRef(0);

  const runServerSearch = useCallback(
    (text: string, status: QuarantineFilter, offset: number, run: number) => {
      if (offset === 0) {
        setSearch('looking');
      } else {
        setLoadingMoreMatches(true);
      }
      onSearch(text, status, offset).then(
        ({ hasMore, loaded }) => {
          if (run !== searchRun.current) return;
          setSearchOffset(loaded);
          setSearch(hasMore ? 'more' : 'done');
        },
        () => {
          if (run !== searchRun.current) return;
          setFailedAtOffset(offset);
          setSearch('failed');
        }
      ).finally(() => {
        if (run === searchRun.current) setLoadingMoreMatches(false);
      });
    },
    [onSearch]
  );

  useEffect(() => {
    const text = searchTerm.trim();
    const run = ++searchRun.current;
    setSearch(null);
    setSearchOffset(0);
    setFailedAtOffset(0);
    setLoadingMoreMatches(false);
    if (!text || !hasOlder) {
      void onSearch('', statusFilter, 0);
      return;
    }
    const timer = window.setTimeout(() => {
      if (run !== searchRun.current) return;
      runServerSearch(text, statusFilter, 0, run);
    }, 350);
    return () => {
      window.clearTimeout(timer);
    };
  }, [searchTerm, statusFilter, hasOlder, onSearch, runServerSearch]);

  /** Each refresh counts once. The same words typed again later are a new search, which has found nothing yet. */
  const appliedRefresh = useRef(0);
  useEffect(() => {
    if (!refreshedSearch || refreshedSearch.seq === appliedRefresh.current) return;
    appliedRefresh.current = refreshedSearch.seq;
    if (
      refreshedSearch.text !== searchTerm.trim() ||
      refreshedSearch.status !== statusFilter
    ) {
      return;
    }
    setSearchOffset(refreshedSearch.nextOffset);
    setSearch((prev) =>
      prev === 'looking' || prev === 'failed'
        ? prev
        : refreshedSearch.hasMore
          ? 'more'
          : 'done'
    );
  }, [refreshedSearch, searchTerm, statusFilter]);

  const handleLoadMoreMatches = () => {
    const text = searchTerm.trim();
    if (!text || loadingMoreMatches) return;
    runServerSearch(text, statusFilter, searchOffset, searchRun.current);
  };

  const handleRetrySearch = () => {
    const text = searchTerm.trim();
    if (!text || loadingMoreMatches) return;
    runServerSearch(text, statusFilter, failedAtOffset, searchRun.current);
  };

  const handleLoadOlder = async () => {
    if (!onLoadOlder) return;
    setLoadingOlder(true);
    setOlderError(null);
    try {
      const added = await onLoadOlder();
      setOlderNote(`${added} older ${added === 1 ? 'transfer' : 'transfers'} added.`);
    } catch (err) {
      const reason = err instanceof Error ? ` (${err.message})` : '';
      setOlderError(`Could not load older transfers${reason}. Try again.`);
    } finally {
      setLoadingOlder(false);
    }
  };

  const counts = useMemo(() => {
    const map: Record<QuarantineFilter, number> = {
      all: items.length,
      undelivered: items.filter(isUndelivered).length,
      pending_review: 0,
      approved_released: 0,
      rejected: 0,
      remediated: 0,
      expired: 0,
    };
    for (const item of items) {
      map[item.status] += 1;
    }
    return map;
  }, [items]);

  const filteredItems = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return items.filter((item) => {
      if (statusFilter === 'undelivered' && !isUndelivered(item)) return false;
      if (statusFilter !== 'all' && statusFilter !== 'undelivered' && item.status !== statusFilter) return false;
      if (!q) return true;
      return (
        item.filename.toLowerCase().includes(q) ||
        item.id.toLowerCase().includes(q) ||
        item.submitter.toLowerCase().includes(q) ||
        item.sponsor?.toLowerCase().includes(q) ||
        item.source_domain.toLowerCase().includes(q) ||
        item.target_domain.toLowerCase().includes(q) ||
        item.mail?.subject?.toLowerCase().includes(q) ||
        item.mail?.from?.toLowerCase().includes(q) ||
        item.mail?.recipients.some((it) => it.toLowerCase().includes(q)) ||
        item.sha256.toLowerCase().includes(q) ||
        item.reason_details.some((r) => r.toLowerCase().includes(q)) ||
        item.reasons.some((r) => r.toLowerCase().includes(q))
      );
    });
  }, [items, statusFilter, searchTerm]);

  /** What is shown before somebody chooses. It stays when another file arrives, until they look for something else. */
  const [shownFor, setShownFor] = useState<{ id: string; view: string } | null>(null);
  const view = `${statusFilter} ${searchTerm.trim().toLowerCase()}`;
  const lastSelected = useRef<TransferQuarantineItem | null>(null);
  const selectedItem = useMemo(() => {
    const id = selectedId ?? (shownFor?.view === view ? shownFor.id : null);
    const exact = id && items.find((it) => it.id === id);
    if (exact) return exact;
    // An older one that a refresh took from the list.
    if (id && lastSelected.current?.id === id) return lastSelected.current;
    // Another transfer in its place would look like the one that somebody asked for.
    if (selectedId) return null;
    return filteredItems[0] ?? null;
  }, [items, filteredItems, selectedId, shownFor, view]);
  useEffect(() => {
    lastSelected.current = selectedItem;
    if (selectedItem) setShownFor({ id: selectedItem.id, view });
    onDisplayedIdChange(selectedItem?.id ?? null);
  }, [selectedItem, view, onDisplayedIdChange]);

  useEffect(() => {
    setUrgentOverride(false);
    setIsReasonMissing(false);
    setRefusal(null);
  }, [selectedItem?.id]);

  const currentUsername = user?.username ?? '';
  const [justification, setJustification] = useDraft(`decision ${currentUsername} ${selectedItem?.id ?? ''}`);

  const heading = useRef<HTMLHeadingElement | null>(null);
  const nextButton = useRef<HTMLButtonElement | null>(null);
  /** What somebody who does not see the page has to hear. */
  const [news, setNews] = useState('');
  /** Transfers that this person decides about just now. */
  const own = useRef<string | null>(null);
  const [decidedByOther, setDecidedByOther] = useState<string | null>(null);
  const before = useRef<TransferQuarantineItem | null>(null);
  useLayoutEffect(() => {
    const was = before.current;
    before.current = selectedItem;
    if (!was || !selectedItem || was.id !== selectedItem.id) {
      setDecidedByOther(null);
      return;
    }
    if (was.status === selectedItem.status) return;
    const isOwn = own.current === selectedItem.id;
    // The answer to one's own decision can get lost.
    const isByMe = selectedItem.reviewed_by?.toLowerCase() === currentUsername.toLowerCase();
    if (was.status === 'pending_review' && !isOwn && !isByMe) setDecidedByOther(selectedItem.id);
    if (selectedItem.status === 'pending_review') setDecidedByOther(null);
    // What had the focus is gone. Without this, the next key would start at the top of the page.
    if (document.activeElement && document.activeElement !== document.body) return;
    const unused = document.getElementById('unused-reason');
    if (unused) unused.focus();
    else if (isOwn && nextButton.current) nextButton.current.focus();
    else heading.current?.focus();
  }, [selectedItem, currentUsername]);

  const waitingBefore = useRef<Set<string> | null>(null);
  useEffect(() => {
    const waiting = items.filter((it) => it.status === 'pending_review').map((it) => it.id);
    const known = waitingBefore.current;
    waitingBefore.current = items.length > 0 || known ? new Set([...(known ?? []), ...waiting]) : null;
    const added = known ? waiting.filter((id) => !known.has(id)).length : 0;
    if (added > 0) setNews(added === 1 ? 'One more file waits for a decision.' : `${added} more files wait for a decision.`);
  }, [items]);
  // Council L1: Match backend user_can_approve() exactly (is_admin or 'approver' role).
  const hasApproverRole = Boolean(
    user &&
      (user.is_admin ||
        (user.roles ?? []).some((role) => role.toLowerCase() === 'approver'))
  );

  const isSelfSubmitter = Boolean(
    selectedItem &&
      currentUsername &&
      (currentUsername.toLowerCase() === selectedItem.submitter.toLowerCase() ||
        (selectedItem.sponsor &&
          currentUsername.toLowerCase() === selectedItem.sponsor.toLowerCase()))
  );

  const seenContent = selectedItem ? seen.get(selectedItem.id) : undefined;
  const details = useRef<HTMLElement | null>(null);
  /** On a narrow screen the details are below the list, where nobody would see them change. */
  const open = (id: string) => {
    onSelectId(id);
    if (window.matchMedia('(max-width: 1023px)').matches) {
      requestAnimationFrame(() => details.current?.scrollIntoView({ block: 'start' }));
    }
  };

  /** The file that waits after this one, or the first one if this is the last. */
  const nextAfter = (item: TransferQuarantineItem | null) => {
    const isFor = (it: TransferQuarantineItem) =>
      it.id !== item?.id &&
      it.status === 'pending_review' &&
      !it.approvals.some((a) => a.action === 'approve' && a.reviewer.toLowerCase() === currentUsername.toLowerCase()) &&
      ![it.submitter, it.sponsor ?? ''].some((name) => name.toLowerCase() === currentUsername.toLowerCase());
    const at = filteredItems.findIndex((it) => it.id === item?.id);
    return filteredItems.slice(at + 1).find(isFor) ?? filteredItems.find(isFor) ?? items.find(isFor);
  };
  const [nextId, setNextId] = useState<string | null>(null);
  const afterDecision = items.find((it) => it.id === nextId && it.status === 'pending_review');
  const next = selectedItem?.status === 'pending_review' ? nextAfter(selectedItem) : (afterDecision ?? nextAfter(null));
  const openNext = () => {
    if (!next) return;
    open(next.id);
    // By then, it shows the other file.
    requestAnimationFrame(() => {
      details.current?.scrollTo({ top: 0 });
      heading.current?.focus({ preventScroll: true });
    });
  };

  /** Only one line of the list is on the way of the Tab key. The arrow keys go to the others. */
  const [lineWithFocus, setLineWithFocus] = useState<string | null>(null);
  const isInList = (id: string | null | undefined) => filteredItems.some((it) => it.id === id);
  const tabStop = [lineWithFocus, selectedItem?.id].find(isInList) ?? filteredItems[0]?.id;
  const moveInList = (event: React.KeyboardEvent<HTMLUListElement>) => {
    const lines = [...event.currentTarget.querySelectorAll<HTMLElement>('[data-line]')];
    const at = lines.indexOf(event.target as HTMLElement);
    if (at < 0 || event.altKey || event.ctrlKey || event.metaKey) return;
    const to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: lines.length - 1 }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    lines[Math.max(0, Math.min(to, lines.length - 1))].focus();
  };
  const mustLook = policies.some(
    (policy) => policy.name === selectedItem?.policy_name && policy.require_look_before_approval
  );

  const canDecide = Boolean(
    selectedItem &&
      selectedItem.status === 'pending_review' &&
      hasApproverRole &&
      !isSelfSubmitter
  );
  const approvedBy = new Set(
    selectedItem?.approvals.filter((a) => a.action === 'approve').map((a) => a.reviewer.toLowerCase())
  );
  const hasApproved = selectedItem?.status === 'pending_review' && approvedBy.has(currentUsername.toLowerCase());
  const isLastApproval = approvedBy.size + 1 >= (selectedItem?.required_approvals ?? 1);
  /** The server would refuse it from everybody else. */
  const nobodyCanApprove = selectedItem?.who_can_release === 'nobody';
  const canApprove =
    canDecide && !nobodyCanApprove && !hasApproved && (Boolean(user?.is_admin) || !selectedItem?.needs_administrator);

  const handleReviewAction = async (action: QuarantineReviewAction) => {
    // The list may be refreshed, and the selection change, while the question is open.
    const item = selectedItem;
    if (!item) return;
    if (action === 'approve' && isSelfSubmitter) {
      toast.error('Separation of Duties: Submitter cannot self-approve.');
      return;
    }
    if (!hasApproverRole) {
      toast.error('Approver or Administrator role is required to review quarantined transfers.');
      return;
    }
    if (!justification.trim()) {
      setIsReasonMissing(true);
      document.getElementById('quarantine-justification')?.focus();
      return;
    }

    const approvers = new Set(
      item.approvals.filter((a) => a.action === 'approve').map((a) => a.reviewer.toLowerCase())
    );
    const number = approvers.size + 1;
    const releases = number >= item.required_approvals;
    const file = <strong className="break-all">{item.filename}</strong>;
    const undoFor =
      item.rejected_days > 0
        ? `For ${item.rejected_days === 1 ? 'one day' : `${item.rejected_days} days`}, a reviewer can put it back for review. After that, the copy that is held here is deleted.`
        : 'The copy that is held here is deleted, so this cannot be undone.';
    const questions: Record<QuarantineReviewAction, Parameters<typeof confirm>[0]> = {
      approve: {
        title: releases ? 'Release this file?' : 'Record your approval?',
        confirmLabel: releases ? 'Approve and release' : 'Record approval',
        variant: 'primary',
        message: (
          <div className="space-y-2">
            <p>
              {file} goes from {item.source_domain} ({item.classification}) to {item.target_domain} (
              {item.target_classification}).{' '}
              {releases
                ? 'You can take the release back later, but not the copies that somebody has got by then.'
                : `This is approval ${number} of ${item.required_approvals}, so it is not released yet.`}
            </p>
            {items.some((it) => it.id !== item.id && it.filename === item.filename && it.status === item.status) && (
              <p>
                Another file with this name waits too. This is the one from {item.submitter}, {formatTimestamp(item.created_at ?? '')} (
                {item.id}).
              </p>
            )}
            {seen.get(item.id)?.hasHiddenText && (
              <p className="font-medium text-[var(--verdict-suspicious)]">Hidden text leaves with this file.</p>
            )}
            {urgentOverride && (
              <p className="font-medium text-[var(--verdict-critical)]">
                You are overriding the safety checks. The file can be released even if some of them failed.
              </p>
            )}
          </div>
        ),
      },
      remediate: {
        title: 'Mark this transfer as remediated?',
        confirmLabel: 'Mark remediated',
        message: (
          <>
            {file} is not released. {undoFor}{' '}
            {item.submitter} has to submit the corrected file as a new transfer.
          </>
        ),
      },
      reject: {
        title: 'Reject this transfer?',
        confirmLabel: 'Reject transfer',
        message: (
          <>
            {file} is not released. {undoFor}
          </>
        ),
      },
    };
    if (!(await confirm(questions[action]))) return;

    // Whatever comes of it is shown with this transfer, also when it moves down the list.
    onSelectId(item.id);
    setNextId(nextAfter(item)?.id ?? null);
    own.current = item.id;
    setSubmittingAction(action);
    setRefusal(null);
    try {
      const reviewed = await apiRequest<unknown>(
        `/api/v4/transfer/quarantine/${encodeURIComponent(item.id)}/review`,
        {
          method: 'POST',
          body: {
            action,
            justification: justification.trim(),
            urgent_override: urgentOverride,
          },
        }
      );

      const actionLabel =
        action === 'approve'
          ? normalizeQuarantineItem(reviewed).status === 'approved_released'
            ? 'approved and released'
            : `approved (${number} of ${item.required_approvals}). It is released once all have approved`
          : action === 'remediate'
            ? 'marked remediated'
            : 'rejected';
      toast.success(`Transfer "${item.filename}" ${actionLabel}.`);
      setJustification('');
      setUrgentOverride(false);
      await onRefresh(reviewed);
      // By then, the mail has mostly arrived.
      if (item.mail && action === 'approve') window.setTimeout(() => void onRefresh(), 4000);
    } catch (err) {
      setRefusal(err instanceof Error ? err.message : 'The server did not answer. Look whether the decision counts.');
      // A colleague may have been faster.
      if (err instanceof ApiError && err.statusCode === 409) {
        // Then it is not this decision that the list brings.
        own.current = null;
        await onRefresh(
          await apiRequest<unknown>(`/api/v4/transfer/quarantine/${encodeURIComponent(item.id)}`).catch(() => undefined)
        );
      }
    } finally {
      own.current = null;
      setSubmittingAction(null);
    }
  };

  const handleDownloadReleased = async (item: TransferQuarantineItem) => {
    setDownloadingId(item.id);
    try {
      const res = await fetch(
        `/api/v4/transfer/quarantine/${encodeURIComponent(item.id)}/download`,
        {
          method: 'GET',
          credentials: 'same-origin',
        }
      );
      if (!res.ok) {
        let errMsg = `Download failed (${res.status})`;
        try {
          const parsed = (await res.json()) as { api_error_message?: string };
          if (parsed.api_error_message) errMsg = parsed.api_error_message;
        } catch {
          // ignore non-json error response
        }
        throw new Error(errMsg);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = item.released_name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      toast.success(`Downloaded released file "${item.released_name}"`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Unable to download released file');
    } finally {
      setDownloadingId(null);
    }
  };

  const filterButtons: Array<{ id: QuarantineFilter; label: string }> = [
    { id: 'all', label: 'All' },
    { id: 'pending_review', label: 'Pending review' },
    { id: 'approved_released', label: 'Released' },
    // Only for mails, and only while there are any.
    ...(counts.undelivered > 0 || statusFilter === 'undelivered'
      ? [{ id: 'undelivered' as const, label: 'Mail not delivered' }]
      : []),
    { id: 'rejected', label: 'Rejected' },
    { id: 'remediated', label: 'Remediated' },
    { id: 'expired', label: 'Expired' },
  ];

  const statusButton = ({ id, label }: (typeof filterButtons)[number]) => {
    const capped = (id === 'pending_review' && hasMoreWaiting) || (id === 'undelivered' && hasMoreUndelivered);
    return (
      <button key={id} type="button" aria-pressed={statusFilter === id} onClick={() => setStatusFilter(id)}>
        {label}
        {counts[id] > 0 && (
          <span className="g-tab-count">
            {counts[id]}
            {capped ? '+' : ''}
          </span>
        )}
      </button>
    );
  };
  // Keep undelivered mail visible even with Filter closed.
  const frequent = filterButtons.filter(({ id }) => ['all', 'pending_review', 'undelivered'].includes(id));
  const extra = filterButtons.filter((option) => !frequent.includes(option));
  const selected = filterButtons.find(({ id }) => id !== 'all' && id === statusFilter);

  return (
    <div className="space-y-4">
      {isLooking && selectedItem && (
        <ReviewContent
          transferId={selectedItem.id}
          filename={selectedItem.filename}
          onClose={() => setIsLooking(false)}
          route={`${selectedItem.source_domain} → ${selectedItem.target_domain}, ${selectedItem.classification} → ${selectedItem.target_classification}`}
          onSeen={(content) => setSeen((before) => new Map(before).set(selectedItem.id, content))}
        />
      )}
      {confirmDialog}
      <FilterBar
        choices={[
          { label: 'Status', value: selected?.label ?? '', clear: () => setStatusFilter('all') },
        ]}
        more={
          <div className="g-segments" role="group" aria-label="Other transfer states">
            {extra.map(statusButton)}
          </div>
        }
      >
        <FilterInput
          label="Filter transfers"
          value={searchTerm}
          onChange={setSearchTerm}
          placeholder="Name, subject, or sender"
        />
        <div role="group" aria-label="Show transfers" className="g-segments">
          {frequent.map(statusButton)}
        </div>
        <button
          type="button"
          onClick={() => void onRefresh()}
          disabled={loading}
          className="g-btn-secondary"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
          Refresh
        </button>
      </FilterBar>

      {(hasMoreWaiting && (statusFilter === 'all' || statusFilter === 'pending_review')) && (
        <p role="status" className="text-xs text-[var(--verdict-suspicious)]">
          More than 500 transfers wait for review; only the newest 500 are loaded initially. Search or load older transfers to find earlier ones.
        </p>
      )}
      {(hasMoreUndelivered && (statusFilter === 'all' || statusFilter === 'undelivered')) && (
        <p role="status" className="text-xs text-[var(--verdict-suspicious)]">
          More than 500 approved mails have not been delivered yet; only the newest 500 are loaded initially. Search or load older transfers to find earlier ones.
        </p>
      )}
      {search === 'done' && searchTerm.trim().length > 0 && (
        <p role="status" className="text-[11px] text-[var(--color-muted)]">
          Searched all{' '}
          {
            {
              all: 'transfers',
              pending_review: 'pending transfers',
              approved_released: 'released transfers',
              undelivered: 'undelivered mails',
              rejected: 'rejected transfers',
              remediated: 'remediated transfers',
              expired: 'expired transfers',
            }[statusFilter]
          }{' '}
          you may see.
        </p>
      )}
      {(search === 'more' || search === 'failed') && (
        <div role="status" className="flex flex-wrap items-center gap-3 text-xs text-[var(--verdict-suspicious)]">
          <span>
            {search === 'more'
              ? `Showing the first ${searchOffset.toLocaleString()} matches across transfers you may see. More matches exist.`
              : 'Older transfers could not be looked through, so some matches may be missing. Try again.'}
          </span>
          {search === 'more' && (
            <button
              type="button"
              onClick={handleLoadMoreMatches}
              disabled={loadingMoreMatches}
              className="g-btn-secondary h-7 px-2.5 text-xs"
            >
              {loadingMoreMatches ? 'Loading more matches…' : 'Load more matches'}
            </button>
          )}
          {search === 'failed' && (
            <button
              type="button"
              onClick={handleRetrySearch}
              disabled={loadingMoreMatches}
              className="g-btn-secondary h-7 px-2.5 text-xs"
            >
              Try again
            </button>
          )}
        </div>
      )}

      {/* Main Split: Queue List + Separation of Duties Review Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Queue List. On a narrow screen it scrolls by itself, so that the details are never far away. */}
        <section
          aria-label="List of transfers"
          className="g-queue group lg:col-span-5 xl:col-span-6 g-surface overflow-x-hidden max-lg:max-h-[45vh] max-lg:overflow-y-auto"
        >
          <p className="sr-only group-has-[[data-line]:focus-visible]:not-sr-only px-4! py-1.5! text-[11px] text-[var(--color-muted)] border-b border-[var(--color-rule)]">
            The arrow keys move in the list, and Enter opens a transfer. Tab goes on to its details.
          </p>
          {loading && items.length === 0 ? (
            <div className="p-8 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              Loading transfers…
            </div>
          ) : filteredItems.length === 0 ? (
            <div className="p-8 text-center space-y-1">
              <p className="text-xs font-medium text-[var(--color-ink)]">
                {search === 'looking' || (searchTerm.trim().length > 0 && hasOlder && search === null)
                  ? 'Looking through older transfers…'
                  : search === 'failed'
                    ? 'Search is incomplete. Older transfers could not be searched, so matching transfers may exist.'
                    : items.length > 0 || search === 'done'
                      ? 'No transfer matches.'
                      : 'Transfers show up here. Those that need a decision wait for a reviewer.'}
              </p>
              {hasApproverRole && (
                <p className="text-[11px] text-[var(--color-muted)]">
                  You see transfers up to your clearance, {user?.classification}. What is marked higher waits for somebody
                  else, and is not shown here.
                </p>
              )}
            </div>
          ) : (
            <ul
              onKeyDown={moveInList}
              aria-label={`${filteredItems.length.toLocaleString()} ${filteredItems.length === 1 ? 'transfer' : 'transfers'}`}
              className="divide-y divide-[var(--color-rule)]"
            >
              {filteredItems.map((item) => {
                const isSelected = selectedItem?.id === item.id;
                const selfOwned =
                  Boolean(currentUsername) &&
                  currentUsername.toLowerCase() === item.submitter.toLowerCase();

                return (
                  <li
                    key={item.id}
                    onClick={() => open(item.id)}
                    className={`pr-4 py-3 transition-colors cursor-pointer ${
                      isSelected
                        ? 'pl-3 border-l-4 border-l-[var(--color-accent)] bg-[var(--color-accent-soft)]'
                        : 'pl-4 hover:bg-[var(--color-paper-inset)]'
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1 space-y-1 text-xs text-[var(--color-ink-2)]">
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                          <button
                            type="button"
                            data-line
                            tabIndex={item.id === tabStop ? 0 : -1}
                            aria-pressed={isSelected}
                            aria-describedby={`about-${item.id}`}
                            onFocus={() => setLineWithFocus(item.id)}
                            onClick={(e) => {
                              e.stopPropagation();
                              open(item.id);
                            }}
                            className="font-semibold text-left text-[var(--color-ink)] cursor-pointer hover:underline"
                          >
                            {item.filename}
                          </button>
                          <span className={statusOf(item).textClass}>{statusOf(item).label}</span>
                          {item.urgent && (
                            <span className="font-medium text-[var(--verdict-critical)]">Urgent</span>
                          )}
                          {item.status === 'pending_review' && item.required_approvals > 1 && (
                            <span>
                              {new Set(item.approvals.filter((a) => a.action === 'approve').map((a) => a.reviewer.toLowerCase())).size} of{' '}
                              {item.required_approvals} approvals
                            </span>
                          )}
                        </div>
                        {item.mail && (
                          <div className="text-[var(--color-ink)] [overflow-wrap:anywhere]">
                            {item.mail.subject || 'No subject'}
                          </div>
                        )}
                        <div id={`about-${item.id}`} className="flex flex-wrap gap-x-5 gap-y-0.5">
                          <span>
                            {item.source_domain} → {item.target_domain}
                          </span>
                          <span>
                            {item.classification === item.target_classification
                              ? item.classification
                              : `${item.classification} → ${item.target_classification}`}
                          </span>
                          <span className="text-[var(--color-muted)]">
                            {selfOwned ? 'from you' : `from ${item.submitter}`}
                            {item.created_at && `, ${formatTimestamp(item.created_at)}`}
                          </span>
                        </div>
                        {item.status === 'pending_review' && (
                          <div className="text-[var(--color-muted)]">
                            {holdReasons(item.reasons)}
                            {item.expires_at && `. Expires ${formatRelativeTime(item.expires_at)}`}
                          </div>
                        )}
                      </div>

                      {item.status === 'approved_released' && (
                        <BusyButton
                          tabIndex={item.id === tabStop ? 0 : -1}
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleDownloadReleased(item);
                          }}
                          isBusy={downloadingId === item.id}
                          aria-label={`Download ${item.filename}`}
                          className="g-btn-secondary px-2.5 shrink-0"
                        >
                          {downloadingId === item.id ? (
                            <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
                          ) : (
                            <Download className="w-3 h-3" strokeWidth={1.75} />
                          )}
                          Download
                        </BusyButton>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}

          {onLoadOlder && (
            <div className="p-3 border-t border-[var(--color-rule)] text-center space-y-1.5">
              <button
                type="button"
                onClick={() => void handleLoadOlder()}
                disabled={loading || loadingOlder}
                className="g-btn-secondary h-8 px-3 text-xs"
              >
                {loadingOlder && <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />}
                {loadingOlder ? 'Loading older transfers…' : 'Load older transfers'}
              </button>
              {olderError ? (
                <p role="alert" className="text-[11px] text-[var(--verdict-critical)]">
                  {olderError}
                </p>
              ) : (
                <p className="text-[11px] text-[var(--color-muted)]">
                  The counts cover the transfers loaded so far. A search looks through all of them.
                </p>
              )}
            </div>
          )}
          <p role="status" className="sr-only">
            {olderNote}
          </p>
          <p role="status" className="sr-only">
            {news}
          </p>
        </section>

        {/* Separation of Duties Review Panel */}
        <aside
          ref={details}
          aria-label="The transfer that is open"
          className="lg:col-span-7 xl:col-span-6 g-surface overflow-x-hidden scroll-mt-14 lg:sticky lg:top-16 lg:max-h-[calc(100dvh-5rem)] lg:overflow-y-auto"
        >
          {!selectedItem ? (
            <div className="p-6 text-center text-xs text-[var(--color-muted)]">
              {!selectedId
                ? 'Select a transfer to see it.'
                : isMissing
                  ? 'This transfer is not there any more, or it is marked above your clearance.'
                  : 'Loading the transfer…'}
            </div>
          ) : (
            <div className="p-4 space-y-4">
              {/* Metadata Summary */}
              <div className="space-y-3 text-xs">
                <div className="flex max-sm:flex-col items-start justify-between gap-3">
                  <h2
                    ref={heading}
                    tabIndex={-1}
                    className="text-sm font-semibold text-[var(--color-ink)] [overflow-wrap:anywhere]"
                  >
                    {selectedItem.filename}
                  </h2>
                  {hasApproverRole && next && (
                    <button
                      ref={nextButton}
                      type="button"
                      onClick={openNext}
                      aria-label={`Next one that waits: ${next.filename}`}
                      className="g-btn-secondary px-2.5 shrink-0"
                    >
                      Next one that waits
                    </button>
                  )}
                </div>
                {decidedByOther === selectedItem.id && (
                  <div role="alert" className="space-y-1.5">
                    <p className="font-medium text-[var(--verdict-suspicious)]">
                      {selectedItem.reviewed_by || 'Somebody else'} decided about this file while you had it open.
                    </p>
                    {justification.trim() && (
                      <label className="block space-y-1 text-[var(--color-ink-2)]">
                        <span>What you had written. It was not used</span>
                        <textarea id="unused-reason" readOnly rows={2} value={justification} className="g-textarea text-xs" />
                      </label>
                    )}
                  </div>
                )}

                <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs [&_dt]:text-[11px] [&_dd]:[overflow-wrap:anywhere]">
                  <div>
                    <dt className="text-[var(--color-muted)]">Submitter</dt>
                    <dd className="text-[var(--color-ink)]">{selectedItem.submitter}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Direction</dt>
                    <dd className="text-[var(--color-ink)]">{getDirectionMeta(selectedItem.direction).label}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Domains</dt>
                    <dd className="text-[var(--color-ink)]">
                      {selectedItem.source_domain} → {selectedItem.target_domain}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Marking</dt>
                    <dd className="text-[var(--color-ink)]">
                      {selectedItem.classification} → {selectedItem.target_classification}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Policy</dt>
                    <dd className="text-[var(--color-ink)]">{selectedItem.policy_name}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Gatekeeper profile</dt>
                    <dd className="text-[var(--color-ink)]">{selectedItem.profile_name}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">Transfer ID</dt>
                    <dd className="font-mono text-[var(--color-ink)]">{selectedItem.id}</dd>
                  </div>
                  <div>
                    <dt className="text-[var(--color-muted)]">SHA-256</dt>
                    <dd className="font-mono text-[var(--color-ink)]" title={selectedItem.sha256}>
                      {truncateHash(selectedItem.sha256, 16)}
                    </dd>
                  </div>
                  {selectedItem.retention_purpose && (
                    <div>
                      <dt className="text-[var(--color-muted)]">Purpose</dt>
                      <dd className="text-[var(--color-ink)]">{selectedItem.retention_purpose}</dd>
                    </div>
                  )}
                  {selectedItem.sensitive_data && (
                    <div className="col-span-2">
                      <dt className="text-[var(--color-muted)]">Sensitive data</dt>
                      <dd className="font-medium text-[var(--verdict-suspicious)]">{selectedItem.sensitive_data}</dd>
                    </div>
                  )}
                  {selectedItem.package_check && (
                    <div className="col-span-2">
                      <dt className="text-[var(--color-muted)]">Package check</dt>
                      <dd className="font-medium text-[var(--verdict-suspicious)]">{selectedItem.package_check}</dd>
                    </div>
                  )}
                  {selectedItem.expires_at && (
                    <div>
                      <dt className="text-[var(--color-muted)]">Kept until</dt>
                      <dd className="text-[var(--color-ink)] tabular-nums">
                        {formatTimestamp(selectedItem.expires_at)}
                      </dd>
                    </div>
                  )}
                </dl>

                {(selectedItem.reasons.length > 0 || selectedItem.reason_details.length > 0) && (
                  <div className="pt-3 border-t border-[var(--color-rule)] space-y-1.5">
                    <h3 className="font-semibold text-[var(--color-ink)]">
                    {selectedItem.status === 'pending_review'
                      ? 'Why it is held'
                      : selectedItem.reasons.length > 0
                        ? 'Why it was held'
                        : 'Note'}
                  </h3>
                    <ul className="list-disc pl-4 space-y-1 text-[var(--color-ink-2)]">
                      {(selectedItem.reason_details.length > 0
                        ? selectedItem.reason_details
                        : [holdReasons(selectedItem.reasons)]
                      ).map((detail, idx) => (
                        <li key={idx}>{detail}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <FileSignatures
                  signatures={selectedItem.signatures}
                  filename={selectedItem.filename}
                  fileType={selectedItem.file_type}
                  isCleaned={selectedItem.is_cleaned}
                />
                {selectedItem.mail && (
                  <HeldMailNote
                    key={selectedItem.id}
                    id={selectedItem.id}
                    mail={selectedItem.mail}
                    nobodyCanApprove={nobodyCanApprove}
                    status={selectedItem.status}
                    onOpen={onSelectId}
                    onSent={
                      hasApproverRole
                        ? async (sent) => {
                            // It says there that it arrived, also when the list no longer has it.
                            onSelectId(selectedItem.id);
                            await onRefresh(sent);
                          }
                        : undefined
                    }
                  />
                )}
              </div>

              {/* Action Section by Status */}
              {selectedItem.status === 'pending_review' ? (
                <div className="pt-3.5 border-t border-[var(--color-rule)] space-y-3">
                  {!nobodyCanApprove && (isSelfSubmitter || !hasApproverRole) && (
                    <p role="status" className="text-xs font-medium text-[var(--color-ink)]">
                      {isSelfSubmitter
                        ? 'You sent this file, so somebody else has to approve it.'
                        : 'Only an approver or an administrator can decide.'}
                    </p>
                  )}
                  {selectedItem.who_can_release && selectedItem.who_can_release !== 'approver' && (
                    <p className="text-xs text-[var(--color-ink-2)]">
                      {selectedItem.mail
                        ? WHO_CAN_RELEASE_MAIL[selectedItem.who_can_release]
                        : WHO_CAN_RELEASE[selectedItem.who_can_release]}
                    </p>
                  )}
                  {selectedItem.password_removed && (
                    <p className="text-xs font-medium text-[var(--verdict-suspicious)]">
                      The file had a password. The copy that leaves opens without one.
                    </p>
                  )}
                  {selectedItem.earlier_decisions.length > 0 && (
                    <div className="text-xs space-y-1.5">
                      <h3 className="font-semibold text-[var(--color-ink)]">Decided before</h3>
                      <Decisions of={selectedItem.earlier_decisions} />
                    </div>
                  )}
                  {isSelfSubmitter && !selectedItem.mail && (
                    <Undo
                      key={`off-${selectedItem.id}`}
                      kind="call-off"
                      id={selectedItem.id}
                      onAsk={() => onSelectId(selectedItem.id)}
                      onDone={onRefresh}
                    />
                  )}

                  {canApprove && !selectedItem.mail && (
                    <p className="text-xs text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
                      {selectedItem.is_cleaned ? (
                        <>
                          If you approve it, the cleaned copy leaves
                          {selectedItem.released_name !== selectedItem.filename &&
                            `, as ${selectedItem.released_name}`}
                          .
                        </>
                      ) : (
                        <span className="font-medium text-[var(--verdict-suspicious)]">
                          It was not cleaned. If you approve it, the file leaves as it was sent.
                        </span>
                      )}
                    </p>
                  )}

                  {hasApproverRole && (
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          onSelectId(selectedItem.id);
                          setIsLooking(true);
                        }}
                        className="g-btn-secondary"
                      >
                        <Eye className="w-3.5 h-3.5" strokeWidth={1.75} />
                        Look at the content
                      </button>
                      <span role="status" className="text-xs text-[var(--color-muted)]">
                        {seenContent
                          ? 'You read it to the end.'
                          : mustLook && !isSelfSubmitter && 'The policy asks for this before you approve.'}
                        {seenContent?.isIncomplete && ' Some of the file could not be shown.'}
                        {seenContent?.hasHiddenText && (
                          <span className="font-medium text-[var(--verdict-suspicious)]">
                            {' '}
                            Hidden text would leave with this file.
                          </span>
                        )}
                      </span>
                    </div>
                  )}

                  {hasApproverRole && !isSelfSubmitter && (
                    <>
                  {!nobodyCanApprove && selectedItem.required_approvals > 1 && (
                    <p className="text-xs text-[var(--color-ink-2)]">
                      Needs {selectedItem.required_approvals} approvals from different people.{' '}
                      {selectedItem.approvals.length > 0
                        ? `So far: ${selectedItem.approvals.map((a) => a.reviewer).join(', ')}.`
                        : 'None so far.'}
                    </p>
                  )}

                  {/* Only an administrator may use it: the server refuses it from others. */}
                  {user?.is_admin && !nobodyCanApprove && (
                    <CheckField
                      label="Urgent override"
                      hint="Releases the file even if checks failed, if the policy allows that. The audit log is flagged for a security officer."
                      checked={urgentOverride}
                      onChange={setUrgentOverride}
                    />
                  )}

                  {/* It stays in view, however long the reasons above are. */}
                  <div className="lg:sticky lg:bottom-0 -mx-4 -mb-4 px-4 pt-3 pb-4 space-y-2.5 bg-[var(--color-paper-2)] lg:border-t border-[var(--color-rule)]">
                  {/* Justification */}
                  <div className="space-y-1">
                    <label
                      htmlFor="quarantine-justification"
                      className="block text-xs font-medium text-[var(--color-ink-2)]"
                    >
                      Reason for your decision
                    </label>
                    <textarea
                      id="quarantine-justification"
                      rows={2}
                      value={justification}
                      required
                      aria-invalid={isReasonMissing || undefined}
                      aria-describedby={isReasonMissing ? 'reason-is-missing' : undefined}
                      onChange={(e) => {
                        setJustification(e.target.value);
                        setIsReasonMissing(false);
                      }}
                      className="g-textarea text-xs"
                    />
                    {isReasonMissing && (
                      <p id="reason-is-missing" role="alert" className="text-xs text-[var(--verdict-critical)]">
                        Say why, for the record.
                      </p>
                    )}
                  </div>
                  {refusal && (
                    <p role="alert" className="text-xs text-[var(--verdict-critical)]">
                      {refusal}
                    </p>
                  )}
                  {!nobodyCanApprove && !user?.is_admin && selectedItem.needs_administrator && (
                    <p className="text-xs text-[var(--color-ink-2)]">
                      Only an administrator can release this one, and only if the policy allows it. You can reject it.
                    </p>
                  )}
                  {!nobodyCanApprove && hasApproved && (
                    <p className="text-xs text-[var(--color-ink-2)]">You have approved it. Now it needs somebody else.</p>
                  )}
                  <div className="flex flex-wrap items-center gap-2">
                    <BusyButton
                      disabled={!canApprove}
                      isBusy={submittingAction !== null}
                      onClick={() => void handleReviewAction('approve')}
                      className="g-btn-primary flex-1 min-w-[140px]"
                    >
                      {submittingAction === 'approve' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                      ) : (
                        <CheckCircle2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                      )}
                      {isLastApproval ? 'Approve and release' : 'Approve'}
                    </BusyButton>

                    <BusyButton
                      disabled={!canDecide}
                      isBusy={submittingAction !== null}
                      onClick={() => void handleReviewAction('remediate')}
                      className="g-btn-secondary"
                    >
                      {submittingAction === 'remediate' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                      ) : (
                        <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.75} />
                      )}
                      Mark remediated
                    </BusyButton>

                    <BusyButton
                      disabled={!canDecide}
                      isBusy={submittingAction !== null}
                      onClick={() => void handleReviewAction('reject')}
                      className="g-btn-danger"
                    >
                      {submittingAction === 'reject' ? (
                        <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
                      ) : (
                        <Ban className="w-3.5 h-3.5" strokeWidth={1.75} />
                      )}
                      Reject
                    </BusyButton>
                  </div>
                  </div>
                    </>
                  )}
                </div>
              ) : (
                <div className="pt-3.5 border-t border-[var(--color-rule)] space-y-3">
                  {/* Completed Review Audit Record */}
                  <div className="space-y-1.5 text-xs">
                    <div>
                      {statusOf(selectedItem).label}
                      {/* It ends by itself. Who decided before that is in the list below. */}
                      {selectedItem.status !== 'expired' && selectedItem.reviewed_by && ` by ${selectedItem.reviewed_by}`}
                      {selectedItem.status !== 'expired' && selectedItem.reviewed_at && (
                        <span className="text-[var(--color-muted)] tabular-nums">
                          , {formatTimestamp(selectedItem.reviewed_at)}
                        </span>
                      )}
                    </div>
                    {selectedItem.status === 'approved_released' && selectedItem.approvals.length === 0 && (
                      <p className="text-[var(--color-ink-2)]">
                        The policy lets such files go. No person decided about it.
                      </p>
                    )}
                    <Decisions of={selectedItem.approvals} />
                    {selectedItem.urgent_override && (
                      <div className="text-[11px] font-medium text-[var(--verdict-suspicious)]">
                        Released with an urgent override
                      </div>
                    )}
                    {refusal && (
                      <p role="alert" className="text-[var(--verdict-critical)]">
                        {refusal}
                      </p>
                    )}
                    {selectedItem.approvals.at(-1)?.action === 'withdraw' && (
                      <WhereItHadGone
                        key={selectedItem.id}
                        id={selectedItem.id}
                        answer={takenBack?.id === selectedItem.id ? takenBack.answer : undefined}
                      />
                    )}
                    <PartnerLinks
                      key={`links-${selectedItem.id}`}
                      id={selectedItem.id}
                      links={selectedItem.links}
                      isReleased={selectedItem.status === 'approved_released' && !selectedItem.mail}
                      hasToAsk={!hasApproverRole && selectedItem.can_be_shared}
                    />
                    {selectedItem.reopen_until && (
                      <p className="text-[var(--color-muted)]">
                        A reviewer can put it back for review until {formatTimestamp(selectedItem.reopen_until)}. After that,
                        the file is deleted.
                      </p>
                    )}
                    <div className="flex flex-wrap gap-2 pt-1">
                    {hasApproverRole && !isSelfSubmitter && selectedItem.can_be_shared && (
                      <button
                        type="button"
                        onClick={() =>
                          onShare({
                            sha256: selectedItem.sha256,
                            name: selectedItem.released_name,
                            classification: selectedItem.classification,
                            released_as: selectedItem.target_classification,
                          })
                        }
                        className="g-btn-secondary"
                      >
                        <Link2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                        Share with a partner
                      </button>
                    )}
                    {(hasApproverRole || isSelfSubmitter) && canBeTakenBack(selectedItem) && (
                      <Undo
                        key={`back-${selectedItem.id}`}
                        kind="take-back"
                        id={selectedItem.id}
                        // It stays open when it moves in the list, unless somebody opens another one meanwhile.
                        onAsk={() => onSelectId(selectedItem.id)}
                        onDone={async (transfer) => {
                          setTakenBack({ id: selectedItem.id, answer: transfer });
                          await onRefresh(transfer);
                        }}
                      />
                    )}
                    {hasApproverRole && !isSelfSubmitter && selectedItem.reopen_until && (
                      <Undo
                        key={`reopen-${selectedItem.id}`}
                        kind="put-back"
                        id={selectedItem.id}
                        onAsk={() => onSelectId(selectedItem.id)}
                        onDone={async (transfer) => {
                          await onRefresh(transfer);
                          toast.success(`"${selectedItem.filename}" waits for a decision again.`);
                        }}
                      />
                    )}
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

// ============================================================================
// Tab 2: Directional Policies & Controlled Transfer Submit
// ============================================================================

function DirectionalTransferTab({
  part,
  isAdmin,
  hasApproverRole,
  policies,
  loadingPolicies,
  gatekeeperProfiles,
  classificationOptions,
  defaultClassification,
  onRefreshPolicies,
  onTransferSubmitted,
  onOpenQuarantineItem,
}: {
  part: 'send' | 'policies';
  isAdmin: boolean;
  hasApproverRole: boolean;
  policies: TransferPolicy[];
  loadingPolicies: boolean;
  gatekeeperProfiles: GatekeeperProfileOption[];
  classificationOptions: string[];
  defaultClassification: string;
  onRefreshPolicies: () => Promise<void>;
  onTransferSubmitted: () => Promise<void>;
  onOpenQuarantineItem: (quarantineId: string) => void;
}) {
  const toast = useToast();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [inputMode, setInputMode] = useState<'upload' | 'paste'>('upload');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [pasteFilename, setPasteFilename] = useState('briefing-summary.txt');
  const [pasteContent, setPasteContent] = useState(SYNTHETIC_TRANSFER_SAMPLES[0].content);

  const [policyName, setPolicyName] = useState('external-exchange');
  const [gatekeeperProfile, setGatekeeperProfile] = useState('default');
  const [sourceDomain, setSourceDomain] = useState('');
  const [targetDomain, setTargetDomain] = useState('');
  /** Nobody else knows how the file is marked, so there is no answer before somebody gives one. */
  const [classification, setClassification] = useState('');
  const [targetClassification, setTargetClassification] = useState(defaultClassification);
  const [idempotencyKey, setIdempotencyKey] = useState('');
  const [callbackUrl, setCallbackUrl] = useState('');
  const [retentionPurpose, setRetentionPurpose] = useState('');
  const [filePassword, setFilePassword] = useState('');
  const [expectedSha256, setExpectedSha256] = useState('');
  const [urgent, setUrgent] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  // When the file had arrived, and Gantry began to check it.
  const [checkedSince, setCheckedSince] = useState<number | null>(null);
  const [outcome, setOutcome] = useState<TransferSubmitOutcome | null>(null);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    if (classificationOptions.length > 0) {
      if (classification && !classificationOptions.includes(classification)) {
        setClassification('');
      }
      if (!classificationOptions.includes(targetClassification)) {
        setTargetClassification(defaultClassification);
      }
    }
  }, [classificationOptions, defaultClassification, classification, targetClassification]);

  useEffect(() => {
    if (policies.length === 0) return;
    const policy = policies.find((p) => p.name === policyName) ?? policies[0];
    setPolicyName(policy.name);
    // Somebody may have typed another one already.
    setSourceDomain((typed) => typed || domainsOf(policy).from);
    setTargetDomain((typed) => typed || domainsOf(policy).to);
  }, [policies, policyName]);

  useEffect(() => {
    if (
      gatekeeperProfiles.length > 0 &&
      !gatekeeperProfiles.some((p) => p.name === gatekeeperProfile)
    ) {
      setGatekeeperProfile(gatekeeperProfiles[0].name);
    }
  }, [gatekeeperProfiles, gatekeeperProfile]);

  // Closing the page now would lose the file without a word.
  useEffect(() => {
    if (!submitting || checkedSince) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [submitting, checkedSince]);

  /** On a narrow screen, the answer is below the form, where nobody would see it. */
  const answer = useRef<HTMLElement | null>(null);
  useEffect(() => {
    if (outcome && window.matchMedia('(max-width: 1279px)').matches) {
      answer.current?.scrollIntoView({ block: 'start' });
    }
  }, [outcome]);

  const { confirm, confirmDialog } = useConfirm();
  const [editing, setEditing] = useState<TransferPolicy | 'new' | null>(null);

  const removePolicy = async (policy: TransferPolicy) => {
    const isSure = await confirm(
      policy.is_builtin
        ? {
            title: 'Reset this policy?',
            confirmLabel: 'Reset policy',
            message: (
              <>
                All changes that were made to <strong>{policy.name}</strong> are lost, and the settings that
                came with Gantry apply again, also to transfers that are waiting for approval.
              </>
            ),
          }
        : {
            title: 'Delete this policy?',
            confirmLabel: 'Delete policy',
            message: (
              <>
                Transfers under <strong>{policy.name}</strong> that are waiting can no longer be approved, and
                released ones can no longer be downloaded.
              </>
            ),
          }
    );
    if (!isSure) return;
    try {
      await apiRequest<unknown>(`/api/v4/transfer/policy/${encodeURIComponent(policy.name)}`, {
        method: 'DELETE',
      });
      toast.success(`${policy.is_builtin ? 'Reset' : 'Deleted'} ${policy.name}`);
      await onRefreshPolicies();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'The policy could not be changed');
    }
  };

  /** A policy says between which domains files go, so these come with it. */
  const choosePolicy = (name: string) => {
    setPolicyName(name);
    const policy = policies.find((p) => p.name === name);
    if (!policy) return;
    setSourceDomain(domainsOf(policy).from);
    setTargetDomain(domainsOf(policy).to);
  };

  const handleSubmitTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);

    let blob: Blob;
    let filename: string;
    if (inputMode === 'upload') {
      if (!selectedFile) {
        toast.error('Select a file to transfer or switch to text paste mode.');
        return;
      }
      blob = selectedFile;
      filename = selectedFile.name;
    } else {
      if (!pasteContent.trim()) {
        toast.error('Enter text content to submit.');
        return;
      }
      filename = pasteFilename.trim() || 'transfer-payload.txt';
      blob = new Blob([pasteContent], { type: 'application/octet-stream' });
    }

    setSubmitting(true);
    setOutcome(null);
    try {
      const fd = new FormData();
      fd.append('bin', blob, filename);
      fd.append('filename', filename);
      fd.append('policy', policyName);
      fd.append('profile', gatekeeperProfile);
      fd.append('source_domain', sourceDomain.trim() || 'low-domain');
      fd.append('target_domain', targetDomain.trim() || 'high-domain');
      fd.append('classification', classification);
      fd.append('target_classification', targetClassification);
      if (callbackUrl.trim()) {
        fd.append('callback_url', callbackUrl.trim());
      }
      if (retentionPurpose.trim()) {
        fd.append('retention_purpose', retentionPurpose.trim());
      }
      if (filePassword.trim()) {
        fd.append('password', filePassword.trim());
      }
      if (expectedSha256.trim()) {
        fd.append('expected_sha256', expectedSha256.trim());
      }
      fd.append('urgent', urgent ? 'true' : 'false');

      const headers: Record<string, string> = {};
      if (idempotencyKey.trim()) {
        headers['Idempotency-Key'] = idempotencyKey.trim();
      }
      if (filePassword.trim()) {
        headers['x-file-password'] = filePassword.trim();
      }

      const raw = await sendFile<unknown>(fd, { headers, onArrived: () => setCheckedSince(Date.now()) });

      const normalized = normalizeTransferSubmitOutcome(raw, {
        filename,
        source_domain: sourceDomain,
        target_domain: targetDomain,
        classification,
        target_classification: targetClassification,
        policy_name: policyName,
        profile_name: gatekeeperProfile,
      });

      setOutcome(normalized);
      setExpectedSha256('');
      await onTransferSubmitted();

      if (normalized.outcome === 'released') {
        toast.success(`${filename} is released`);
      } else if (normalized.outcome === 'quarantined') {
        toast.info(
          `${filename} is held for review`
        );
      } else {
        toast.error(`${filename} is blocked`);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'The file could not be sent';
      setSubmitError(msg);
      toast.error(msg);
    } finally {
      setSubmitting(false);
      setCheckedSince(null);
    }
  };

  return (
    <div className="space-y-5">
      {confirmDialog}
      {editing && (
        <TransferPolicyDialog
          policy={editing === 'new' ? null : editing}
          policies={policies}
          markings={classificationOptions}
          onClose={() => setEditing(null)}
          onSaved={() => void onRefreshPolicies()}
        />
      )}

      {part === 'policies' && (
      <section className="g-surface overflow-hidden">
        <div className="g-panel-header">
          <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
            Transfer policies
          </h2>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void onRefreshPolicies()}
              disabled={loadingPolicies}
              className="g-btn-secondary h-8 px-2.5 text-xs"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loadingPolicies ? 'animate-spin' : ''}`}
                strokeWidth={1.75}
              />
              Refresh
            </button>
            {isAdmin && (
              <button
                type="button"
                onClick={() => setEditing('new')}
                className="g-btn-secondary h-8 px-2.5 text-xs"
              >
                <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
                New policy
              </button>
            )}
          </div>
        </div>

        {loadingPolicies && policies.length === 0 ? (
          <div className="p-6 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
            <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
            Loading policies…
          </div>
        ) : policies.length === 0 ? (
          <div className="p-6 text-center text-xs text-[var(--color-muted)]">
            No transfer policy yet. A file can only go where a policy allows it.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="g-list w-full min-w-[760px] text-xs text-left border-collapse">
              <thead>
                <tr className="border-b border-[var(--color-rule)] text-[11px] font-medium text-[var(--color-muted)]">
                  <th className="px-4 py-2.5 font-medium">Name</th>
                  <th className="px-4 py-2.5 font-medium">Domains</th>
                  <th className="px-4 py-2.5 font-medium">May go to</th>
                  <th className="px-4 py-2.5 font-medium">Before release</th>
                  <th className="px-4 py-2.5">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--color-rule)]">
            {policies.map((policy) => {
              const ways = [
                policy.allow_low_to_high && 'higher',
                policy.allow_lateral && 'same',
                policy.allow_high_to_low && 'lower',
              ].filter((way) => way !== false);

              const controls: string[] = [];
              if (policy.allow_high_to_low && policy.require_human_approval_high_to_low)
                controls.push('approval to go lower');
              if (policy.allow_low_to_high && policy.require_human_approval_low_to_high)
                controls.push('approval to go higher');
              if (policy.required_approvals > 1) controls.push(`${policy.required_approvals} approvers`);
              if (policy.require_cdr_before_release) controls.push('cleaned');
              if (policy.require_dlp_clean) controls.push('no sensitive data');
              const missing: string[] = [];
              if (policy.allow_high_to_low && !policy.require_human_approval_high_to_low)
                missing.push('goes lower without approval');
              if (!policy.require_cdr_before_release) missing.push('not cleaned');
              if (!policy.require_dlp_clean) missing.push('sensitive data is not held');
              if (!policy.enforce_content_marking_match) missing.push('markings are not checked');

              return (
                <tr key={policy.name} className="g-row-hover align-top">
                  <td className="px-4 py-3">
                    <span className="font-medium text-[var(--color-ink)]" title={policy.description || undefined}>
                      {policy.name}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-[var(--color-ink-2)]">
                    {policy.source_domain || 'Any'} → {policy.target_domain || 'any'}
                  </td>
                  <td className="px-4 py-3 text-[var(--color-ink-2)]">
                    {ways.length === 0 ? 'Nothing may go' : `${sentence(ways.join(', '))} classification`}
                    {policy.max_target_classification && `, up to ${policy.max_target_classification}`}
                  </td>
                  <td className="px-4 py-3 text-[var(--color-ink-2)]">
                    {sentence(controls.join(', '))}
                    {missing.length > 0 && (
                      <div className="text-[var(--verdict-critical)]">Weak: {missing.join(', ')}</div>
                    )}
                  </td>
                  <td className="px-4 py-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      {isAdmin && (
                        <>
                          <button
                            type="button"
                            onClick={() => void removePolicy(policy)}
                            aria-label={`${policy.is_builtin ? 'Reset' : 'Delete'} ${policy.name}`}
                            className="g-btn-ghost h-7 px-2 text-[11px]"
                          >
                            {policy.is_builtin ? 'Reset' : 'Delete'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditing(policy)}
                            aria-label={`Edit ${policy.name}`}
                            className="g-btn-secondary px-2.5"
                          >
                            Edit
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
              </tbody>
            </table>
          </div>
        )}
      </section>
      )}

      {part === 'send' && (
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        <form onSubmit={(e) => void handleSubmitTransfer(e)} className="xl:col-span-7 g-surface overflow-hidden">
          <div className="p-4 space-y-4">
            {/* Payload Source Mode */}
            <div className="space-y-2">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="text-xs font-medium text-[var(--color-ink-2)]">File</span>
                <div className="inline-flex rounded-[var(--radius-sm)] border border-[var(--color-rule)] overflow-hidden">
                  <button
                    type="button"
                    onClick={() => setInputMode('upload')}
                    className={`px-2.5 py-1 text-[11px] font-medium cursor-pointer transition-colors ${
                      inputMode === 'upload'
                        ? 'bg-[var(--color-paper-3)] text-[var(--color-ink)]'
                        : 'bg-[var(--color-paper-2)] text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                    }`}
                  >
                    Upload file
                  </button>
                  <button
                    type="button"
                    onClick={() => setInputMode('paste')}
                    className={`px-2.5 py-1 text-[11px] font-medium cursor-pointer transition-colors ${
                      inputMode === 'paste'
                        ? 'bg-[var(--color-paper-3)] text-[var(--color-ink)]'
                        : 'bg-[var(--color-paper-2)] text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                    }`}
                  >
                    Paste text
                  </button>
                </div>
              </div>

              {inputMode === 'upload' ? (
                <div className="rounded-[var(--radius-sm)] border border-[var(--color-rule)] px-3 py-2.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2 min-w-0">
                    <Upload className="w-3.5 h-3.5 text-[var(--color-muted)] shrink-0" strokeWidth={1.75} />
                    <span className="text-xs text-[var(--color-ink)] truncate">
                      {selectedFile
                        ? `${selectedFile.name} (${bytesToSize(selectedFile.size)})`
                        : 'No file selected'}
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      ref={fileInputRef}
                      type="file"
                      className="hidden"
                      onChange={(e) => setSelectedFile(e.target.files?.[0] ?? null)}
                    />
                    <button
                      type="button"
                      onClick={() => fileInputRef.current?.click()}
                      className="g-btn-secondary h-8 text-xs"
                    >
                      Choose file
                    </button>
                  </div>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] text-[var(--color-muted)]">Samples:</span>
                    {SYNTHETIC_TRANSFER_SAMPLES.map((sample) => (
                      <button
                        key={sample.label}
                        type="button"
                        onClick={() => {
                          setPasteFilename(sample.filename);
                          setPasteContent(sample.content);
                        }}
                        className="g-btn-ghost min-h-[38px] px-2 text-xs border border-[var(--color-control)]"
                      >
                        {sample.label}
                      </button>
                    ))}
                  </div>
                  <input
                    type="text"
                    aria-label="Filename"
                    value={pasteFilename}
                    onChange={(e) => setPasteFilename(e.target.value)}
                    placeholder="briefing.txt"
                    className="g-input text-xs"
                  />
                  <textarea
                    rows={4}
                    aria-label="Text to transfer"
                    value={pasteContent}
                    onChange={(e) => setPasteContent(e.target.value)}
                    className="g-textarea font-mono text-xs"
                  />
                </div>
              )}
            </div>

            {/* Policy & Profile */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Transfer policy">
                <select
                  value={policyName}
                  onChange={(e) => choosePolicy(e.target.value)}
                  className="g-input text-xs"
                >
                  {policies.map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>

              <Field label="Gatekeeper profile">
                <select
                  value={gatekeeperProfile}
                  onChange={(e) => setGatekeeperProfile(e.target.value)}
                  className="g-input font-mono text-xs"
                >
                  {gatekeeperProfiles.map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>
            </div>

            {/* Source & Target Domains */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="From">
                <input
                  type="text"
                  value={sourceDomain}
                  onChange={(e) => setSourceDomain(e.target.value)}
                  className="g-input text-xs"
                />
              </Field>
              <Field label="To">
                <input
                  type="text"
                  value={targetDomain}
                  onChange={(e) => setTargetDomain(e.target.value)}
                  placeholder="Who gets it"
                  className="g-input text-xs"
                  required
                />
              </Field>
            </div>

            {/* Source & Target Classification */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Marking of the file">
                <select
                  value={classification}
                  onChange={(e) => setClassification(e.target.value)}
                  className="g-input font-mono text-xs"
                  required
                >
                  <option value="" disabled>
                    Choose…
                  </option>
                  {classificationOptions.map((cls) => (
                    <option key={cls} value={cls}>
                      {cls}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Marking where it goes">
                <select
                  value={targetClassification}
                  onChange={(e) => setTargetClassification(e.target.value)}
                  className="g-input font-mono text-xs"
                >
                  {classificationOptions.map((cls) => (
                    <option key={cls} value={cls}>
                      {cls}
                    </option>
                  ))}
                </select>
              </Field>
            </div>

            {/* Retention Purpose & Urgent Flag */}
            <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-end">
              <Field label="Why the file is needed" className="sm:col-span-8">
                <input
                  type="text"
                  required
                  value={retentionPurpose}
                  onChange={(e) => setRetentionPurpose(e.target.value)}
                  className="g-input text-xs"
                />
              </Field>
              <div className="sm:col-span-4 pb-1">
                <label className="flex items-center gap-2 text-xs text-[var(--color-ink)] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={urgent}
                    onChange={(e) => setUrgent(e.target.checked)}
                    className="rounded border-[var(--color-rule-strong)] accent-[var(--color-accent)]"
                  />
                  <span>Urgent</span>
                </label>
              </div>
            </div>

            <details>
              <summary className="text-xs text-[var(--color-muted)] cursor-pointer hover:text-[var(--color-ink)]">
                More options
              </summary>
            <div className="mt-3 grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field
                label="Password of the file"
                hint="Gantry opens the file with it to look inside. The copy that leaves has no password any more."
                className="sm:col-span-2"
              >
                <SecretInput
                  name="password of the file"
                  value={filePassword}
                  onChange={(e) => setFilePassword(e.target.value)}
                  className="text-xs"
                />
              </Field>
              <Field
                label="SHA-256 checksum from the sender"
                hint="Gantry refuses the file if it has another one."
                className="sm:col-span-2"
              >
                <input
                  type="text"
                  spellCheck={false}
                  autoComplete="off"
                  value={expectedSha256}
                  onChange={(e) => setExpectedSha256(e.target.value)}
                  className="g-input font-mono text-xs"
                />
              </Field>
              <div className="space-y-1">
                <label
                  htmlFor="transfer-idempotency-key"
                  className="block text-xs font-medium text-[var(--color-ink-2)]"
                >
                  Idempotency key
                </label>
                <div className="flex items-center gap-1.5">
                  <input
                    id="transfer-idempotency-key"
                    type="text"
                    value={idempotencyKey}
                    onChange={(e) => setIdempotencyKey(e.target.value)}
                    className="g-input font-mono text-xs"
                  />
                  <button
                    type="button"
                    onClick={() => setIdempotencyKey(generateIdempotencyKey())}
                    className="g-btn-secondary px-2.5 shrink-0"
                    title="Generate UUID Idempotency-Key"
                  >
                    UUID
                  </button>
                </div>
              </div>

              <Field label="Callback URL">
                <input
                  type="text"
                  value={callbackUrl}
                  onChange={(e) => setCallbackUrl(e.target.value)}
                    className="g-input font-mono text-xs"
                />
              </Field>
            </div>
            </details>

            {submitError && (
              <div className="p-3 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-xs text-[var(--verdict-critical)]">
                {submitError}
              </div>
            )}

            <div className="flex items-center justify-end gap-3 pt-1">
              {submitting && !checkedSince && (
                <span role="status" className="text-xs text-[var(--color-ink-2)]">
                  Keep this page open until the file has arrived.
                </span>
              )}
              <button type="submit" disabled={submitting} className="g-btn-primary">
                {checkedSince ? 'Checking…' : submitting ? 'Sending…' : 'Send file'}
              </button>
            </div>
          </div>
        </form>

        <RunningChecks since={checkedSince} />
        {outcome && (
        <section ref={answer} aria-label="Outcome" className="xl:col-span-5 g-surface overflow-hidden scroll-mt-14">
            <div className="p-4 space-y-4">
              {/* Verdict Banner */}
              <div
                className={`p-3 rounded-[var(--radius-sm)] border flex items-start justify-between gap-2 ${
                  outcome.outcome === 'released'
                    ? 'border-[var(--verdict-safe-rule)] bg-[var(--verdict-safe-bg)] text-[var(--verdict-safe)]'
                    : outcome.outcome === 'quarantined'
                      ? 'border-[var(--verdict-suspicious-rule)] bg-[var(--verdict-suspicious-bg)] text-[var(--verdict-suspicious)]'
                      : 'border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] text-[var(--verdict-critical)]'
                }`}
              >
                <div className="space-y-0.5">
                  <div className="text-[13px] font-semibold">
                    {outcome.outcome === 'released'
                      ? 'Released'
                      : outcome.outcome === 'quarantined'
                        ? 'Held for review'
                        : 'Blocked'}
                  </div>
                  <div className="text-xs">{outcome.filename}</div>
                  {outcome.idempotent_replay && (
                    <div className="text-xs">It was sent before. This is the decision from then.</div>
                  )}
                </div>
                {outcome.transfer_id && (
                  <button
                    type="button"
                    onClick={() => onOpenQuarantineItem(outcome.transfer_id)}
                    className="g-btn-secondary px-2 shrink-0"
                  >
                    Open transfer
                  </button>
                )}
              </div>

              {/* What happens next */}
              <div className="space-y-2 text-xs text-[var(--color-ink-2)]">
                {outcome.outcome === 'released' && (
                  <p>
                    The policy allowed this file. Nobody has received it yet. A partner gets it by a link.{' '}
                    {hasApproverRole ? (
                      <>
                        Click <strong>Open transfer</strong>, and then <strong>Share with a partner</strong>.
                      </>
                    ) : (
                      <>
                        A reviewer makes that: ask one to open transfer {outcome.transfer_id} and to click{' '}
                        <strong>Share with a partner</strong>. You see here under Quarantine when the partner has downloaded it.
                      </>
                    )}
                  </p>
                )}
                {outcome.outcome === 'quarantined' && (
                  <p>
                    {WHO_CAN_RELEASE[outcome.transfer.who_can_release ?? 'approver']} You see the decision under Quarantine. If
                    it is urgent, give a reviewer the transfer&apos;s ID: {outcome.quarantine_id}
                  </p>
                )}
                {outcome.outcome === 'blocked' && (
                  <p>It does not go, and nobody has to decide about it. Correct what is wrong with it, and send it again.</p>
                )}
                {outcome.remediation.length > 0 && outcome.outcome !== 'released' && (
                  <ul className="list-disc pl-4 space-y-1">
                    {outcome.remediation.map((it) => (
                      <li key={it}>{it}</li>
                    ))}
                  </ul>
                )}
                {outcome.stated_classification && (
                  <p className="font-medium text-[var(--verdict-suspicious)]">
                    You marked it {outcome.stated_classification}, but Gantry knows this file as {outcome.classification}, from
                    when it was submitted before. The higher one counts.
                  </p>
                )}
                {outcome.transfer.password_removed && (
                  <p className="font-medium text-[var(--verdict-suspicious)]">
                    Gantry took the password off to look inside. The copy that leaves opens without one. If that must not be,
                    call it off, and agree on another way.
                  </p>
                )}
              </div>

              {/* Quarantine ID & Summary */}
              <dl className="grid grid-cols-2 gap-x-4 gap-y-3 text-xs [&_dt]:text-[11px] [&_dd]:[overflow-wrap:anywhere]">
                <div>
                  <dt className="text-[var(--color-muted)]">Threat score</dt>
                  <dd className="text-[var(--color-ink)] tabular-nums">{outcome.threat_score}</dd>
                </div>
                <div>
                  <dt className="text-[var(--color-muted)]">Sensitive data</dt>
                  <dd className="text-[var(--color-ink)] tabular-nums">
                    {findingCount(outcome.stages, 'proactive_dlp', outcome.dlp_matches)}
                    {outcome.redacted && (outcome.outcome === 'released' ? ' and blacked out' : ', and blacked out in the copy that a reviewer can release')}
                  </dd>
                </div>
                <div>
                  <dt className="text-[var(--color-muted)]">Cleaned</dt>
                  <dd className="text-[var(--color-ink)]">{outcome.sanitized ? 'Yes' : 'No'}</dd>
                </div>
                <div>
                  <dt className="text-[var(--color-muted)]">Vulnerabilities</dt>
                  <dd className="text-[var(--color-ink)] tabular-nums">{findingCount(outcome.stages, 'vuln_sbom', outcome.cve_count)}</dd>
                </div>
              </dl>

              {outcome.reasons.length > 0 && (
                <div className="pt-3 border-t border-[var(--color-rule)] space-y-1">
                  <h3 className="text-xs font-semibold text-[var(--color-ink)]">Why it is held</h3>
                  <p className="text-xs text-[var(--color-ink-2)]">
                    {holdReasons(outcome.reasons)}
                  </p>
                </div>
              )}

              {/* Stage Breakdown */}
              {outcome.stages.length > 0 && (
                <div className="pt-3 border-t border-[var(--color-rule)] space-y-1.5">
                  <h3 className="text-xs font-semibold text-[var(--color-ink)]">Checks</h3>
                  <div className="divide-y divide-[var(--color-rule)]">
                    {outcome.stages.map((st, idx) => (
                      <div
                        key={`${st.stage}-${idx}`}
                        className="py-1.5 flex items-center justify-between gap-2 text-[11px]"
                      >
                        <div className="min-w-0">
                          <span className="text-[var(--color-ink)]">{STAGE_NAMES[st.stage] ?? inWords(st.stage)}</span>
                          {st.detail && (
                            <span className="ml-2 text-[var(--color-muted)]">{st.detail}</span>
                          )}
                        </div>
                        <span className="text-[var(--color-ink-2)] shrink-0">{inWords(st.status)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {outcome.outcome === 'released' && (
                <a
                  href={`/api/v4/transfer/quarantine/${encodeURIComponent(outcome.transfer_id)}/download`}
                  download={outcome.released_name}
                  className="g-btn-secondary w-fit"
                >
                  <Download className="w-3.5 h-3.5" strokeWidth={1.75} />
                  {outcome.sanitized ? 'Download cleaned file' : 'Download'}
                </a>
              )}
            </div>
        </section>
        )}
      </div>
      )}
    </div>
  );
}

// ============================================================================
// Tab 3: External Shares & Entity Dropboxes
// ============================================================================

function ExternalSharesTab({
  onReport,
  onOpen,
  hasApproverRole,
  isAdmin,
  username,
  fileToShare,
  classificationOptions,
  defaultClassification,
  shares,
  loadingShares,
  gatekeeperProfiles,
  onRefreshShares,
  onLoadMoreShares,
}: {
  /** Missing for those who may not see the report. */
  onReport?: (partner: string) => void;
  onOpen: (transferId: string) => void;
  hasApproverRole: boolean;
  isAdmin: boolean;
  username: string;
  /** Chosen under Quarantine. */
  fileToShare: FileToShare | null;
  classificationOptions: string[];
  defaultClassification: string;
  shares: ExternalShare[];
  loadingShares: boolean;
  gatekeeperProfiles: GatekeeperProfileOption[];
  onRefreshShares: () => Promise<void>;
  /** Missing when every share is shown. */
  onLoadMoreShares?: () => Promise<void>;
}) {
  const toast = useToast();
  const { confirm, confirmDialog } = useConfirm();

  const [entityName, setEntityName] = useState('');
  const [folderLabel, setFolderLabel] = useState('');
  const [mode, setMode] = useState<ShareMode>(fileToShare ? 'read_only' : 'write_only');
  const [classification, setClassification] = useState(fileToShare?.classification ?? defaultClassification);
  const [gatekeeperProfile, setGatekeeperProfile] = useState('default');
  const [fileSha256, setFileSha256] = useState(fileToShare?.sha256 ?? '');
  const [fileName, setFileName] = useState(fileToShare?.name ?? '');
  const [expiresInHours, setExpiresInHours] = useState('24');
  const [maxUses, setMaxUses] = useState('1');
  const [passphrase, setPassphrase] = useState('');
  const [retentionDays, setRetentionDays] = useState('30');
  const [retentionPurpose, setRetentionPurpose] = useState('');

  const [creating, setCreating] = useState(false);
  /** Why there is no share. It says what to do, so it stays until the next try. */
  const [refusal, setRefusal] = useState<string | null>(null);
  const [createdBanner, setCreatedBanner] = useState<CreatedShareBanner | null>(null);
  const [copiedField, setCopiedField] = useState<'token' | 'url' | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'ended'>('all');

  useEffect(() => {
    if (
      gatekeeperProfiles.length > 0 &&
      !gatekeeperProfiles.some((p) => p.name === gatekeeperProfile)
    ) {
      setGatekeeperProfile(gatekeeperProfiles[0].name);
    }
  }, [gatekeeperProfiles, gatekeeperProfile]);

  const handleCreateShare = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!entityName.trim()) {
      toast.error('Say who it is for.');
      return;
    }
    if (mode === 'read_only' && !fileSha256.trim()) {
      toast.error('Enter the SHA-256 of the file that they can download.');
      return;
    }

    const parsedHours = Math.max(1, Number.parseInt(expiresInHours, 10) || 24);
    const parsedMaxUses = Math.max(1, Number.parseInt(maxUses, 10) || 1);
    const parsedRetention = Math.max(1, Number.parseInt(retentionDays, 10) || 30);

    setCreating(true);
    setRefusal(null);
    try {
      const payload: Record<string, unknown> = {
        entity_name: entityName.trim(),
        folder_label: folderLabel.trim(),
        mode,
        classification,
        profile_name: gatekeeperProfile,
        expires_in_hours: parsedHours,
        max_uses: parsedMaxUses,
        retention_days: parsedRetention,
        retention_purpose: retentionPurpose.trim() || 'External entity exchange',
      };
      if (fileSha256.trim()) {
        payload.file_sha256 = fileSha256.trim();
        if (fileName.trim()) payload.filename = fileName.trim();
      }
      if (passphrase.trim()) {
        payload.passphrase = passphrase.trim();
      }

      const raw = await apiRequest<unknown>('/api/v4/shares', {
        method: 'POST',
        body: payload,
      });

      const obj = asRecord(raw);
      const shareObj = asRecord(obj.share ?? obj);
      const rawToken = asString(obj.token, asString(obj.share_token, asString(shareObj.token, '')));
      const publicPath = asString(
        obj.public_url,
        rawToken ? `/share/${rawToken}` : ''
      );
      const fullPublicUrl =
        publicPath.startsWith('http://') || publicPath.startsWith('https://')
          ? publicPath
          : `${window.location.origin}${publicPath.startsWith('/') ? '' : '/'}${publicPath}`;

      if (rawToken) {
        setCreatedBanner({
          id: asString(shareObj.id, asString(obj.id, '')),
          entity_name: entityName.trim(),
          folder_label: folderLabel.trim(),
          mode,
          token: rawToken,
          public_url: fullPublicUrl,
          expires_at: asNullableString(shareObj.expires_at ?? obj.expires_at),
        });
      }

      toast.success(`Created external share for "${entityName.trim()}".`);
      setEntityName('');
      setFolderLabel('');
      setFileSha256('');
      setFileName('');
      setClassification(defaultClassification);
      setPassphrase('');
      await onRefreshShares();
    } catch (err) {
      setRefusal(err instanceof Error ? err.message : 'The share was not made: the server did not answer.');
    } finally {
      setCreating(false);
    }
  };

  const handleRevokeShare = async (share: ExternalShare) => {
    const isSure = await confirm({
      title: 'Revoke this share?',
      confirmLabel: 'Revoke share',
      message: (
        <>
          The link for <strong>{share.entity_name}</strong> stops working at once. It cannot be turned on
          again; they would need a new one.
        </>
      ),
    });
    if (!isSure) return;
    setRevokingId(share.id);
    try {
      await apiRequest<unknown>(`/api/v4/shares/${encodeURIComponent(share.id)}`, {
        method: 'DELETE',
      });
      toast.success(`Revoked external share for "${share.entity_name}".`);
      await onRefreshShares();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to revoke external share');
    } finally {
      setRevokingId(null);
    }
  };

  const handleCopy = async (kind: 'token' | 'url', value: string) => {
    const ok = await copyTextToClipboard(value);
    if (ok) {
      setCopiedField(kind);
      toast.success(kind === 'token' ? 'Copied one-time share token' : 'Copied public share URL');
      window.setTimeout(() => setCopiedField(null), 2000);
    } else {
      toast.error('Clipboard write blocked by browser permissions.');
    }
  };

  const filteredShares = useMemo(() => {
    return shares.filter((s) => {
      if (statusFilter === 'active') return !s.revoked && !isTimestampExpired(s.expires_at);
      if (statusFilter === 'ended') return s.revoked || isTimestampExpired(s.expires_at);
      return true;
    });
  }, [shares, statusFilter]);

  return (
    <div className="space-y-5">
      {confirmDialog}
      {/* One-Time Share Token Callout Banner */}
      {createdBanner && (
        <div
          role="status"
          className="g-surface p-4 space-y-3"
        >
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-0.5">
              <h3 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Link for {createdBanner.entity_name}
              </h3>
              <p className="text-xs text-[var(--color-ink-2)]">
                Copy it now. Gantry does not keep it, and cannot show it again.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setCreatedBanner(null)}
              className="g-btn-ghost h-7 w-7 p-0 shrink-0"
              aria-label="Dismiss token banner"
            >
              <X className="w-3.5 h-3.5" strokeWidth={1.75} />
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-2.5 border-t border-[var(--color-teal-rule)]">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Token
                </div>
                <div className="font-mono text-xs text-[var(--color-ink)] break-all">
                  {createdBanner.token}
                </div>
              </div>
              <button
                type="button"
                onClick={() => void handleCopy('token', createdBanner.token)}
                className="g-btn-secondary h-8 px-2.5 text-xs shrink-0"
              >
                {copiedField === 'token' ? (
                  <Check className="w-3.5 h-3.5 text-[var(--verdict-safe)]" strokeWidth={2} />
                ) : (
                  <Copy className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                Copy token
              </button>
            </div>

            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[11px] font-medium text-[var(--color-muted)]">
                  Link
                </div>
                <div className="font-mono text-xs text-[var(--color-ink)] break-all">
                  {createdBanner.public_url}
                </div>
              </div>
              <button
                type="button"
                onClick={() => void handleCopy('url', createdBanner.public_url)}
                className="g-btn-secondary h-8 px-2.5 text-xs shrink-0"
              >
                {copiedField === 'url' ? (
                  <Check className="w-3.5 h-3.5 text-[var(--verdict-safe)]" strokeWidth={2} />
                ) : (
                  <Link2 className="w-3.5 h-3.5" strokeWidth={1.75} />
                )}
                Copy link
              </button>
            </div>
          </div>
        </div>
      )}

      <PartnerStops onChanged={() => void onRefreshShares()} onReport={onReport} />

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Create External Share / Dropbox Form */}
        <form onSubmit={(e) => void handleCreateShare(e)} className="xl:col-span-5 g-surface overflow-hidden">
          <div className="g-panel-header">
            <div>
              <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
                Create share
              </h2>
            </div>
          </div>

          <div className="p-4 space-y-3">
            <Field label="Who it is for">
              <input
                type="text"
                value={entityName}
                onChange={(e) => setEntityName(e.target.value)}
                className="g-input text-xs"
                required
              />
            </Field>

            <Field label="Title (optional)">
              <input
                type="text"
                value={folderLabel}
                onChange={(e) => setFolderLabel(e.target.value)}
                className="g-input text-xs"
              />
            </Field>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="They can">
                <select
                  value={mode}
                  onChange={(e) => setMode(e.target.value as ShareMode)}
                  className="g-input text-xs"
                >
                  <option value="write_only">send files</option>
                  {hasApproverRole && <option value="read_only">download a file</option>}
                  {hasApproverRole && <option value="read_write">do both</option>}
                </select>
              </Field>

              <Field label="Gatekeeper profile">
                <select
                  value={gatekeeperProfile}
                  onChange={(e) => setGatekeeperProfile(e.target.value)}
                  className="g-input font-mono text-xs"
                >
                  {gatekeeperProfiles.map((p) => (
                    <option key={p.name} value={p.name}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>
            </div>

            {!hasApproverRole && (
              <p className="text-xs text-[var(--color-muted)]">
                With your account, partners can send you files. If they have to get one from you, send it under{' '}
                <strong>Send a file</strong>. A reviewer then makes the link.
              </p>
            )}
            <Field label={mode === 'write_only' ? 'Marking of what they send' : 'Marking of the file'}>
              <select
                value={classification}
                onChange={(e) => setClassification(e.target.value)}
                className="g-input font-mono text-xs"
              >
                {Array.from(new Set([...classificationOptions, classification])).map((it) => (
                  <option key={it} value={it}>
                    {it}
                  </option>
                ))}
              </select>
            </Field>
            {fileToShare && mode !== 'write_only' && fileToShare.released_as !== classification && (
              <p className="text-xs text-[var(--color-muted)]">
                The partner sees <span className="font-mono">{fileToShare.released_as}</span>, the marking that it was released
                under.
              </p>
            )}
            {!fileToShare && mode !== 'write_only' && classification !== defaultClassification && (
              <p className="text-xs text-[var(--color-muted)]">
                With this marking, a file can be shared after somebody else released it for partners in a transfer. Open the
                transfer under Quarantine, and click Share with a partner.
              </p>
            )}

            {(mode === 'read_only' || mode === 'read_write') && (
              <Field
                label={mode === 'read_only' ? 'SHA-256 of the file' : 'SHA-256 of the file (optional)'}
              >
                <input
                  type="text"
                  value={fileSha256}
                  onChange={(e) => setFileSha256(e.target.value)}
                  className="g-input font-mono text-xs"
                />
              </Field>
            )}
            {(mode === 'read_only' || mode === 'read_write') && (
              <Field label="Name that they see (optional)">
                <input
                  type="text"
                  value={fileName}
                  onChange={(e) => setFileName(e.target.value)}
                  placeholder="The name it was submitted under"
                  className="g-input text-xs"
                />
              </Field>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <Field label="Hours until it expires">
                <input
                  type="number"
                  min={1}
                  max={8760}
                  value={expiresInHours}
                  onChange={(e) => setExpiresInHours(e.target.value)}
                  className="g-input font-mono text-xs tabular-nums"
                />
              </Field>

              <Field
                label={mode === 'write_only' ? 'How many files they can send' : 'How often it can be used'}
                hint={mode === 'write_only' ? 'Each file counts once' : undefined}
              >
                <input
                  type="number"
                  min={1}
                  max={10000}
                  value={maxUses}
                  onChange={(e) => setMaxUses(e.target.value)}
                  className="g-input font-mono text-xs tabular-nums"
                />
              </Field>
            </div>

            <Field label="Passphrase (optional)">
              <SecretInput
                name="passphrase"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                className="text-xs"
              />
            </Field>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <Field label="Days to keep files">
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                  className="g-input font-mono text-xs tabular-nums"
                />
              </Field>
              <Field label="Why they are kept" className="sm:col-span-2">
                <input
                  type="text"
                  value={retentionPurpose}
                  onChange={(e) => setRetentionPurpose(e.target.value)}
                  className="g-input text-xs"
                />
              </Field>
            </div>

            {refusal && (
              <p
                role="alert"
                className="rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3 py-2 text-xs text-[var(--verdict-critical)]"
              >
                {refusal}
              </p>
            )}
            <button type="submit" disabled={creating} className="g-btn-primary mt-1">
              {creating ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" strokeWidth={1.75} />
              ) : (
                <Plus className="w-3.5 h-3.5" strokeWidth={1.75} />
              )}
              Create share
            </button>
          </div>
        </form>

        {/* Active & Revoked Shares List */}
        <section className="xl:col-span-7 g-surface overflow-hidden">
          <div className="g-panel-header flex-wrap">
            <h2 className="text-[13px] font-semibold text-[var(--color-ink)]">
              External shares
            </h2>

            <div className="flex items-center gap-1">
              {(['all', 'active', 'ended'] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  aria-pressed={statusFilter === f}
                  onClick={() => setStatusFilter(f)}
                  className={`px-2 py-1 rounded-[var(--radius-xs)] text-[11px] capitalize cursor-pointer transition-colors ${
                    statusFilter === f
                      ? 'bg-[var(--color-paper-3)] text-[var(--color-ink)] font-medium'
                      : 'text-[var(--color-muted)] hover:text-[var(--color-ink)]'
                  }`}
                >
                  {f}
                </button>
              ))}
              <button
                type="button"
                onClick={() => void onRefreshShares()}
                disabled={loadingShares}
                className="g-btn-secondary px-2 ml-1"
                aria-label="Refresh external shares"
              >
                <RefreshCw
                  className={`w-3 h-3 ${loadingShares ? 'animate-spin' : ''}`}
                  strokeWidth={1.75}
                />
              </button>
            </div>
          </div>

          {loadingShares && shares.length === 0 ? (
            <div className="p-8 flex items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
              <Loader2 className="w-4 h-4 animate-spin" strokeWidth={1.75} />
              Loading external shares…
            </div>
          ) : filteredShares.length === 0 ? (
            <div className="p-8 text-center text-xs text-[var(--color-muted)]">
              {onLoadMoreShares
                ? 'No match in the shares loaded so far. Load more to keep looking.'
                : shares.length > 0
                  ? 'No share matches.'
                  : 'With a share, somebody outside can send or download files without an account.'}
            </div>
          ) : (
            <div className="divide-y divide-[var(--color-rule)]">
              {filteredShares.map((share) => {
                const modeLabel = getShareModeLabel(share.mode);
                const expired = isTimestampExpired(share.expires_at);
                const exhausted =
                  share.max_uses !== null && share.max_uses > 0 && share.use_count >= share.max_uses;
                const statusProps = share.revoked
                  ? {
                      label: share.failed_passphrase_attempts >= 10 ? 'Ended after 10 wrong passphrases' : 'Ended',
                      dotClass: 'bg-[var(--verdict-critical)]',
                      textClass: 'text-[var(--verdict-critical)]',
                    }
                  : expired
                    ? {
                        label: 'Expired',
                        dotClass: 'bg-[var(--verdict-suspicious)]',
                        textClass: 'text-[var(--verdict-suspicious)]',
                      }
                    : exhausted
                      ? {
                          label: 'Used up',
                          dotClass: 'bg-[var(--color-muted)]',
                          textClass: 'text-[var(--color-muted)]',
                        }
                      : share.stopped
                        ? {
                            label: 'Stopped with the partner',
                            dotClass: 'bg-[var(--verdict-critical)]',
                            textClass: 'text-[var(--verdict-critical)]',
                          }
                        : null;

                return (
                  <div key={share.id} className="p-4 space-y-2.5">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                          <span className="text-xs font-semibold text-[var(--color-ink)]">
                            {share.entity_name}
                          </span>
                          <span className="text-xs text-[var(--color-ink-2)]">
                            {share.folder_label}
                          </span>
                          {statusProps && <StatusDot {...statusProps} />}
                        </div>

                        <div className="flex flex-wrap items-center gap-x-5 gap-y-0.5 text-xs text-[var(--color-muted)]">
                          <span className="text-[var(--color-ink-2)]">{modeLabel}</span>
                          {share.classification && (
                            <span>
                              <span className="font-mono">{share.classification}</span>
                              {share.partner_sees !== share.classification && (
                                <>
                                  , the partner sees <span className="font-mono">{share.partner_sees}</span>
                                </>
                              )}
                            </span>
                          )}
                          {share.filename && <span className="break-all">{share.filename}</span>}
                          <span className="tabular-nums">
                            Used {share.use_count}
                            {share.max_uses !== null && ` of ${share.max_uses}`} times
                            {share.use_count > 0 &&
                              share.last_accessed_at &&
                              `, last ${formatTimestamp(share.last_accessed_at)}`}
                          </span>
                          {share.created_at && (
                            <span className="tabular-nums">
                              Made by {share.created_by}, {formatTimestamp(share.created_at)}
                            </span>
                          )}
                          {share.expires_at && (
                            <span className="tabular-nums">Expires {formatTimestamp(share.expires_at)}</span>
                          )}
                          {share.has_passphrase && <span>With a passphrase</span>}
                          {share.revoked && (share.revoked_at || share.revoked_why) && (
                            <span className="text-[var(--color-ink-2)] [overflow-wrap:anywhere]">
                              Ended {share.revoked_at && formatTimestamp(share.revoked_at)} {share.revoked_why}
                            </span>
                          )}
                        </div>
                      </div>

                      {!share.revoked && (isAdmin || share.created_by.toLowerCase() === username.toLowerCase()) && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeShare(share)}
                          disabled={revokingId === share.id}
                          className="g-btn-danger h-7 px-2.5 text-[11px] shrink-0"
                        >
                          {revokingId === share.id ? (
                            <Loader2 className="w-3 h-3 animate-spin" strokeWidth={1.75} />
                          ) : (
                            <Trash2 className="w-3 h-3" strokeWidth={1.75} />
                          )}
                          Revoke
                        </button>
                      )}
                    </div>

                    {/* Uploaded Files List */}
                    {share.uploaded_files.length > 0 && (
                      <div className="pt-2.5 border-t border-[var(--color-rule)] space-y-1">
                        <div className="text-[11px] font-medium text-[var(--color-muted)]">
                          Files they sent
                        </div>
                        <div className="space-y-1">
                          {share.uploaded_files.map((uf, idx) => (
                            <div
                              key={`${uf.sha256}-${idx}`}
                              className="flex flex-wrap items-center justify-between gap-2 text-[11px]"
                            >
                              <div className="flex items-center gap-1.5 min-w-0">
                                {uf.quarantine_id ? (
                                  <button
                                    type="button"
                                    onClick={() => onOpen(uf.quarantine_id ?? '')}
                                    className="text-left text-[var(--color-ink)] break-all underline underline-offset-2 cursor-pointer"
                                  >
                                    {uf.filename}
                                  </button>
                                ) : (
                                  <span className="text-[var(--color-ink)] truncate">{uf.filename}</span>
                                )}
                                <span className="text-[var(--color-muted)] tabular-nums">
                                  ({bytesToSize(uf.size_bytes)})
                                </span>
                              </div>
                              <span className="text-[var(--color-ink-2)]" title={uf.sha256}>
                                {UPLOAD_STATES[uf.state] ?? inWords(uf.gatekeeper_action)}
                              </span>
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {onLoadMoreShares && (
            <div className="p-3 border-t border-[var(--color-rule)] text-center">
              <button
                type="button"
                onClick={() => void onLoadMoreShares()}
                disabled={loadingShares}
                className="g-btn-secondary h-8 px-3 text-xs"
              >
                Load more shares
              </button>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

// ============================================================================
// Tab 4: Watched Folders, TOTP MFA & Single Sign-On
// ============================================================================

/** The second factor of whoever is signed in, the folders that Gantry watches, or single sign-on. */
// ============================================================================
// Main Unified Workbench Page
// ============================================================================

/** The transfer that a link names, if it is still there and the user may see it. */
async function loadLinkedTransfer(id: string): Promise<unknown[]> {
  try {
    return [await apiRequest<unknown>(`/api/v4/transfer/quarantine/${encodeURIComponent(id)}`)];
  } catch (err) {
    // A connection that broke off says nothing about the transfer.
    if (err instanceof ApiError && (err.statusCode === 403 || err.statusCode === 404)) return [];
    throw err;
  }
}

const searchPath = (text: string, status: QuarantineFilter = 'all', offset = 0) => {
  const params = new URLSearchParams({ limit: '500', q: text });
  if (status !== 'all') params.set('status', status);
  if (offset > 0) params.set('offset', String(offset));
  return `/api/v4/transfer/quarantine?${params.toString()}`;
};

/** How far a search got: how many matches are loaded, and which is the last of them. */
interface SearchPlace {
  loaded: number;
  last: string | null;
}

const SEARCH_START: SearchPlace = { loaded: 0, last: null };

/**
 * Load matches until at least `wanted` are there, or all of them.
 *
 * Each page after the first starts with the last match of the page before. If another one is there, transfers have
 * left the list in the meantime, and the rest moved up. The next page would leave some out, so it starts again.
 */
async function loadSearch(text: string, status: QuarantineFilter, wanted: number, from = SEARCH_START) {
  let place = from;
  for (let attempt = 0; attempt < 4; attempt += 1) {
    const pages: unknown[] = [];
    for (;;) {
      const raw = await apiRequest<unknown>(searchPath(text, status, Math.max(0, place.loaded - 1)));
      const rows = extractRawList(raw).map((row) => asString(asRecord(row).id, ''));
      if (place.loaded > 0 && rows[0] !== place.last) break;
      const added = place.loaded > 0 ? rows.length - 1 : rows.length;
      pages.push(raw);
      place = { loaded: place.loaded + added, last: rows[rows.length - 1] ?? null };
      const hasMore = asBoolean(asRecord(raw).has_more, false);
      if (!hasMore || added === 0 || place.loaded >= wanted) return { pages, place, hasMore };
    }
    place = SEARCH_START;
  }
  throw new Error('The list of transfers changed again and again during the search. Try again.');
}

/** A load that takes longer than this has most likely lost its connection. */
const LONGEST_LOAD_MS = 120_000;

export function TransfersPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_admin);
  const hasApproverRole = isAdmin || (user?.roles ?? []).some((role) => role.toLowerCase() === 'approver');
  const isAuditor = isAdmin || hasRole(user?.roles, 'auditor');

  const { options: classificationOptions, unrestricted: defaultClassification } = useMemo(
    () => classificationChoices(user?.classification_definition),
    [user?.classification_definition],
  );

  const [searchParams] = useSearchParams();
  const [wantedTab, setActiveTab] = useUrlValue('tab', 'quarantine');
  // Another page can link to a transfer, which may be too old for the list.
  const linkedId = searchParams.get('id');
  const show = searchParams.get('show');
  const shownFirst: QuarantineFilter = show === 'pending_review' || show === 'undelivered' ? show : 'all';
  const [selectedQuarantineId, setSelectedQuarantineId] = useState<string | null>(linkedId);
  useEffect(() => {
    if (linkedId) setSelectedQuarantineId(linkedId);
  }, [linkedId]);

  const [quarantineItems, setQuarantineItems] = useState<TransferQuarantineItem[]>([]);
  const [loadingQuarantine, setLoadingQuarantine] = useState(false);
  /** Where the next older page starts, or null when everything is shown. */
  const [olderFrom, setOlderFrom] = useState<number | null>(null);
  const [hasMoreWaiting, setHasMoreWaiting] = useState(false);
  const [hasMoreUndelivered, setHasMoreUndelivered] = useState(false);
  /** How many of the newest transfers are shown, whatever their status. */
  const newestShown = useRef(100);

  const [policies, setPolicies] = useState<TransferPolicy[]>([]);
  const [loadingPolicies, setLoadingPolicies] = useState(false);

  const [shares, setShares] = useState<ExternalShare[]>([]);
  const [loadingShares, setLoadingShares] = useState(false);
  const [fileToShare, setFileToShare] = useState<FileToShare | null>(null);
  const [shareTotal, setShareTotal] = useState(0);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [loadedAt, setLoadedAt] = useState<string | null>(null);

  const [gatekeeperProfiles, setGatekeeperProfiles] = useState<GatekeeperProfileOption[]>(
    FALLBACK_GATEKEEPER_PROFILES
  );

  /** What a search and an opened report line are about. They are not among the newest, so each refresh asks for them again. */
  const searchedFor = useRef<{ text: string; status: QuarantineFilter; place: SearchPlace }>({
    text: '',
    status: 'all',
    place: SEARCH_START,
  });
  const searchSeq = useRef(0);
  const loadSeq = useRef(0);
  /** When the newest load began, while it is still going on. */
  const loadingSince = useRef<number | null>(null);
  /** What searches found since the newest load began, which it does not have. */
  const foundMeanwhile = useRef<unknown[]>([]);
  const opened = useRef<string | null>(null);
  const displayedQuarantineId = useRef<string | null>(null);
  const [missingId, setMissingId] = useState<string | null>(null);
  const [refreshedSearch, setRefreshedSearch] = useState<{
    text: string;
    status: QuarantineFilter;
    hasMore: boolean;
    nextOffset: number;
    seq: number;
  } | null>(null);
  const handleDisplayedIdChange = useCallback((id: string | null) => {
    displayedQuarantineId.current = id;
  }, []);

  const loadQuarantine = useCallback(async (reviewed?: unknown) => {
    const myLoadSeq = ++loadSeq.current;
    const startedSearchSeq = searchSeq.current;
    foundMeanwhile.current = [];
    loadingSince.current = Date.now();
    setLoadingQuarantine(true);
    // It counts, even if the list cannot be loaded now.
    if (reviewed) setQuarantineItems((items) => mergeQuarantineItems([[reviewed]], items));
    try {
      // As many as were shown, so that a refresh does not take older ones away.
      const limit = Math.min(500, newestShown.current);
      const activeSearch = { ...searchedFor.current };
      const displayedId = displayedQuarantineId.current;
      const shouldRefreshDisplayed =
        Boolean(displayedId) && displayedId !== linkedId && displayedId !== opened.current;
      // Everything still waiting is loaded, however long ago it arrived (up to 500 per request; overflow is flagged).
      const [waiting, undelivered, recent, linked, found, open, displayed] = await Promise.all([
        apiRequest<unknown>('/api/v4/transfer/quarantine?status=pending_review&limit=500'),
        apiRequest<unknown>('/api/v4/transfer/quarantine?status=undelivered&limit=500'),
        apiRequest<unknown>(`/api/v4/transfer/quarantine?limit=${limit}`),
        linkedId ? loadLinkedTransfer(linkedId) : [],
        activeSearch.text ? loadSearch(activeSearch.text, activeSearch.status, activeSearch.place.loaded) : null,
        opened.current ? loadLinkedTransfer(opened.current) : [],
        shouldRefreshDisplayed && displayedId ? loadLinkedTransfer(displayedId) : [],
      ]);
      if (myLoadSeq !== loadSeq.current) return;
      const fresh = [...(found?.pages ?? []), open, displayed, waiting, undelivered, recent, linked, reviewed ? [reviewed] : []];
      // A newer search, or more matches of the same one, may have come while this refresh was under way. They stay.
      // Anything else that this refresh did not bring is gone, or decided by somebody in the meantime.
      setQuarantineItems(mergeQuarantineItems([...foundMeanwhile.current, ...fresh]));
      const hasMoved = searchedFor.current.place !== activeSearch.place;
      if (searchSeq.current === startedSearchSeq && !hasMoved) {
        if (found) {
          searchedFor.current = { ...activeSearch, place: found.place };
          setRefreshedSearch({
            text: activeSearch.text,
            status: activeSearch.status,
            hasMore: found.hasMore,
            nextOffset: found.place.loaded,
            seq: myLoadSeq,
          });
        }
      }
      setHasMoreWaiting(asBoolean(asRecord(waiting).has_more, false));
      setHasMoreUndelivered(asBoolean(asRecord(undelivered).has_more, false));
      const hasMore = asBoolean(asRecord(recent).has_more, false);
      setOlderFrom(hasMore ? extractRawList(recent).length : null);
      setLoadedAt(new Date().toISOString());
      setLoadError(null);
      window.dispatchEvent(new Event(TRANSFERS_CHANGED_EVENT));
    } catch (err) {
      if (myLoadSeq !== loadSeq.current) return;
      setLoadError(err instanceof Error ? err.message : 'Failed loading quarantine queue');
    } finally {
      if (myLoadSeq === loadSeq.current) {
        loadingSince.current = null;
        setLoadingQuarantine(false);
      }
    }
  }, [linkedId]);

  const searchQuarantine = useCallback(async (text: string, status: QuarantineFilter, offset = 0) => {
    const seq = ++searchSeq.current;
    if (!text) {
      searchedFor.current = { text: '', status, place: SEARCH_START };
      return { hasMore: false, loaded: 0 };
    }
    const before = searchedFor.current;
    const isNext = offset > 0 && before.text === text && before.status === status;
    const from = isNext ? before.place : SEARCH_START;
    searchedFor.current = { text, status, place: from };
    const { pages, place, hasMore } = await loadSearch(text, status, from.loaded + 1, from);
    if (seq !== searchSeq.current) return { hasMore: false, loaded: 0 };
    searchedFor.current = { text, status, place };
    foundMeanwhile.current.push(...pages);
    setQuarantineItems((items) => mergeQuarantineItems(pages, items));
    return { hasMore, loaded: place.loaded };
  }, []);

  // A report or a list of links can open one that is too old for the list.
  const isLoaded = !selectedQuarantineId || quarantineItems.some((item) => item.id === selectedQuarantineId);
  useEffect(() => {
    if (isLoaded || !selectedQuarantineId) return;
    let isOver = false;
    opened.current = selectedQuarantineId;
    loadLinkedTransfer(selectedQuarantineId).then(
      (items) => {
        if (isOver) return;
        if (items.length === 0) return setMissingId(selectedQuarantineId);
        setQuarantineItems((shown) => mergeQuarantineItems([items], shown));
      },
      // The next refresh asks again.
      () => undefined
    );
    return () => {
      isOver = true;
    };
  }, [isLoaded, selectedQuarantineId]);

  const loadOlderQuarantine = useCallback(async () => {
    const shown = new Set(quarantineItems.map((item) => item.id));
    const pages: unknown[] = [];
    let added = 0;
    let next = olderFrom;
    // A page can hold only transfers that are shown already, because they are still waiting.
    while (next !== null && added === 0) {
      const raw = await apiRequest<unknown>(`/api/v4/transfer/quarantine?offset=${next}`);
      const page = extractRawList(raw);
      pages.push(page);
      added = page.filter((item) => !shown.has(asString(asRecord(item).id, ''))).length;
      newestShown.current = Math.max(newestShown.current, next + page.length);
      const hasMore = page.length > 0 && asBoolean(asRecord(raw).has_more, false);
      next = hasMore ? next + page.length : null;
    }
    setQuarantineItems((items) => mergeQuarantineItems(pages, items));
    setOlderFrom(next);
    return added;
  }, [olderFrom, quarantineItems]);

  const loadPolicies = useCallback(async () => {
    setLoadingPolicies(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/transfer/policy');
      setPolicies(extractRawList(raw).map((it) => asOldAs(it, readTransferPolicy(it))));
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed loading directional policies');
    } finally {
      setLoadingPolicies(false);
    }
  }, []);

  const loadShares = useCallback(async () => {
    setLoadingShares(true);
    try {
      const raw = await apiRequest<unknown>('/api/v4/shares');
      setShares(extractRawList(raw).map(normalizeExternalShare));
      setShareTotal(asNumber(asRecord(raw).total_matching, 0));
      setLoadError(null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed loading external shares');
    } finally {
      setLoadingShares(false);
    }
  }, []);

  const loadMoreShares = useCallback(async () => {
    setLoadingShares(true);
    try {
      const raw = await apiRequest<unknown>(`/api/v4/shares?offset=${shares.length}`);
      const more = extractRawList(raw).map(normalizeExternalShare);
      // A new share moves the rest along by one, so the first of these may be shown already.
      const shown = new Set(shares.map((share) => share.id));
      const added = more.filter((share) => !shown.has(share.id));
      setShares([...shares, ...added]);
      setShareTotal(added.length > 0 ? asNumber(asRecord(raw).total_matching, 0) : shares.length);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed loading more external shares');
    } finally {
      setLoadingShares(false);
    }
  }, [shares]);

  const loadGatekeeperProfiles = useCallback(async () => {
    try {
      const raw = await apiRequest<unknown>('/api/v4/gatekeeper/profile');
      const list = extractRawList(raw)
        .map((item) => {
          const o = asRecord(item);
          return {
            name: asString(o.name, ''),
            description: asString(o.description, ''),
          };
        })
        .filter((p) => p.name.length > 0);
      if (list.length > 0) {
        setGatekeeperProfiles(list);
      }
    } catch {
      // Keep fallback profiles
    }
  }, []);

  useEffect(() => {
    void loadQuarantine();
    void loadPolicies();
    void loadShares();
    void loadGatekeeperProfiles();
  }, [loadQuarantine, loadPolicies, loadShares, loadGatekeeperProfiles]);

  // Somebody else decides while the page is open. It must not say that the file still waits.
  useEffect(() => {
    if (wantedTab !== 'quarantine') return;
    const timer = window.setInterval(() => {
      if (document.visibilityState !== 'visible') return;
      // A second load makes the first one worthless, so slow answers would never be shown.
      const since = loadingSince.current;
      if (since === null || Date.now() - since > LONGEST_LOAD_MS) void loadQuarantine();
    }, 20_000);
    return () => window.clearInterval(timer);
  }, [loadQuarantine, wantedTab]);

  /** The partner that somebody wants the report about. */
  const [reportFor, setReportFor] = useState('');
  const [checkState, setCheckState] = useState('');
  const loadCheckDue = useCallback(() => {
    if (!isAuditor) return;
    apiRequest<LogChecksOverview>('/api/v4/log-check').then(
      ({ checks, not_checked: waiting }) => {
        const isGoing = checks.some((check) => !check.done_at);
        setCheckState(isGoing ? ' (not finished)' : waiting?.is_due ? ' (due)' : '');
      },
      () => undefined
    );
  }, [isAuditor]);
  useEffect(loadCheckDue, [loadCheckDue]);

  const waitingCapped = hasMoreWaiting && olderFrom !== null;
  const undeliveredCapped = hasMoreUndelivered && olderFrom !== null;
  const pendingReviewCount = useMemo(
    () => quarantineItems.filter((item) => item.status === 'pending_review').length,
    [quarantineItems]
  );

  const handleOpenQuarantineItem = (quarantineId: string) => {
    setSelectedQuarantineId(quarantineId);
    setActiveTab('quarantine');
  };

  const quarantineBadge: number | string | undefined =
    pendingReviewCount === 0
      ? undefined
      : waitingCapped
        ? `${pendingReviewCount}+`
        : pendingReviewCount;

  const tabs: Array<{ id: string; label: string; count?: number | string }> = [
    { id: 'quarantine', label: 'Quarantine', count: quarantineBadge },
    { id: 'send', label: 'Send a file' },
    { id: 'policies', label: 'Policies' },
    { id: 'shares', label: 'External shares' },
    // The server answers these questions for administrators only.
    ...(isAdmin ? [{ id: 'folders', label: 'Watched folders' }] : []),
    ...(isAuditor ? [{ id: 'log', label: `Log checks${checkState}` }] : []),
    ...(isAuditor ? [{ id: 'report', label: 'Report' }] : []),
  ];
  const activeTab = tabs.some((tab) => tab.id === wantedTab) ? wantedTab : 'quarantine';

  // The second factor was on this page once, and links to it are still around.
  if (wantedTab === 'identity') return <Navigate to="/account" replace />;

  return (
    <div className="space-y-5">
      {/* Page Header */}
      <div>
        <h1 className="text-[20px] font-semibold tracking-[-0.02em] text-[var(--color-ink)]">
          Transfers
        </h1>
      </div>

      <Tabs label="Transfers" tabs={tabs} selected={activeTab} onSelect={setActiveTab} />

      {/* Load Error Banner (Council M8) */}
      {loadError && (
        <div className="flex items-center justify-between gap-2 rounded-[var(--radius-sm)] border border-[var(--verdict-critical-rule)] bg-[var(--verdict-critical-bg)] px-3.5 py-2.5 text-xs text-[var(--verdict-critical)]">
          <div role="status" className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
              {loadError}
              {loadedAt && `. The transfers here are from ${formatTimestamp(loadedAt)}`}
            </span>
          </div>
          <button
            type="button"
            onClick={() => {
              void loadQuarantine();
              void loadPolicies();
              void loadShares();
            }}
            className="g-btn-secondary px-2"
          >
            Retry
          </button>
        </div>
      )}

      {/* Active Tab Panel */}
      <div>
        {activeTab === 'quarantine' && (
          <div className="space-y-4">
            <RunningChecks onDone={loadQuarantine} />
            <QuarantineQueueTab
              policies={policies}
              items={quarantineItems}
              loading={loadingQuarantine}
              selectedId={selectedQuarantineId}
              onSelectId={setSelectedQuarantineId}
              onDisplayedIdChange={handleDisplayedIdChange}
              firstFilter={shownFirst}
              onRefresh={loadQuarantine}
              onLoadOlder={olderFrom === null ? undefined : loadOlderQuarantine}
              hasMoreWaiting={waitingCapped}
              hasMoreUndelivered={undeliveredCapped}
              onSearch={searchQuarantine}
              refreshedSearch={refreshedSearch}
              isMissing={missingId === selectedQuarantineId}
              onShare={(file) => {
                setFileToShare(file);
                setActiveTab('shares');
              }}
            />
          </div>
        )}
        {(activeTab === 'send' || activeTab === 'policies') && (
          <DirectionalTransferTab
            part={activeTab}
            isAdmin={isAdmin}
            hasApproverRole={hasApproverRole}
            policies={policies}
            loadingPolicies={loadingPolicies}
            gatekeeperProfiles={gatekeeperProfiles}
            classificationOptions={classificationOptions}
            defaultClassification={defaultClassification}
            onRefreshPolicies={loadPolicies}
            onTransferSubmitted={loadQuarantine}
            onOpenQuarantineItem={handleOpenQuarantineItem}
          />
        )}
        {activeTab === 'shares' && (
          <ExternalSharesTab
            // Another file starts the form again.
            key={fileToShare?.sha256}
            onOpen={handleOpenQuarantineItem}
            onReport={
              isAuditor
                ? (partner) => {
                    setReportFor(partner);
                    setActiveTab('report');
                  }
                : undefined
            }
            hasApproverRole={hasApproverRole}
            isAdmin={isAdmin}
            username={user?.username ?? ''}
            fileToShare={fileToShare}
            classificationOptions={classificationOptions}
            defaultClassification={defaultClassification}
            shares={shares}
            loadingShares={loadingShares}
            gatekeeperProfiles={gatekeeperProfiles}
            onRefreshShares={loadShares}
            onLoadMoreShares={shares.length < shareTotal ? loadMoreShares : undefined}
          />
        )}
        {activeTab === 'log' && <LogChecks onChanged={loadCheckDue} />}
        {activeTab === 'report' && <PartnerReport about={reportFor} onOpen={handleOpenQuarantineItem} />}
        {activeTab === 'folders' && (
          <WatchedFolders
            policies={policies}
            gatekeeperProfiles={gatekeeperProfiles}
            classificationOptions={classificationOptions}
            defaultClassification={defaultClassification}
          />
        )}
      </div>
    </div>
  );
}
