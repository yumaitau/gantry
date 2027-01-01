import { inWords } from './format';

/** Why a transfer is held, in words. The server gives a code for each, and a sentence with details. */
const REASONS: Record<string, string> = {
  high_to_low_release: 'Goes to a lower marking',
  threat_score_exceeded: 'May be malicious',
  dlp_violation: 'Has sensitive data',
  cdr_disallowed: 'Could not be cleaned',
  encrypted_archive: 'Locked with a password',
  unsupported_file_type: 'Unknown kind of file',
  type_mismatch: 'Not what its name says',
  cve_gate_blocked: 'Has a known vulnerability',
  directional_blocked: 'Not allowed by the policy',
  manual_hold: 'Needs approval',
  marking_mismatch: 'The marking does not fit',
  mip_label_mismatch: 'The Purview label does not fit',
  rms_protected: 'Protected by rights management',
  dirty_word_match: 'Has a word on the list',
  caveat_blocked: 'Has a caveat that is not allowed',
  structured_data_invalid: 'Data does not fit its schema',
  kind_not_allowed: 'A kind of file that is not allowed',
  signature_broken: 'The signature does not match the file',
  signature_missing: 'No signature that the policy trusts',
  checksum_mismatch: 'Does not match its checksum',
  not_checked: 'Could not be looked into',
};

const words = (code: string) => REASONS[code] ?? inWords(code);

/** All reasons in one sentence. */
export const holdReasons = (codes: string[]): string =>
  codes
    .map(words)
    .map((reason, at) => (at === 0 ? reason : reason.charAt(0).toLowerCase() + reason.slice(1)))
    .join(', ');

/** The checks of the Gatekeeper, in words. */
export const STAGE_NAMES: Record<string, string> = {
  true_type: 'File type',
  malware_scan: 'Threat score',
  proactive_dlp: 'Sensitive data',
  deep_cdr: 'Cleaning',
  vuln_sbom: 'Vulnerabilities',
};

/** Zero describes the whole file only when the check finished. */
export function findingCount(
  stages: { stage: string; status: string }[],
  check: 'proactive_dlp' | 'vuln_sbom',
  count: number | null,
): string {
  const status = stages.find((it) => it.stage === check)?.status;
  if (status === 'partial') return count ? `Partial check · ${count} found` : 'Partial check';
  if (status === 'skipped') return 'Skipped';
  if (status === 'unreadable') return count ? `Data unreadable · ${count} found` : 'Data unreadable';
  if (status === 'failed' || status === 'error') return 'Check failed';
  if (status === 'busy' || status === 'incomplete') return 'Incomplete';
  if (!status || count === null) return 'Unknown';
  if (count > 0) return `${count} found`;
  return status === 'pass' ? 'None found' : 'See check details';
}
