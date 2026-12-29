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

/** Cleaning does not take these away, so an approver cannot release the file. The server decides; this is to say so before. */
const NOT_CLEANED_AWAY = [
  'directional_blocked',
  'marking_mismatch',
  'mip_label_mismatch',
  'rms_protected',
  'dirty_word_match',
  'caveat_blocked',
  'structured_data_invalid',
  'kind_not_allowed',
  'signature_broken',
  'signature_missing',
  'checksum_mismatch',
  'not_checked',
];
/** With these, an approver can release the cleaned copy, if there is one. */
const FINE_IF_CLEANED = [
  'threat_score_exceeded',
  'cdr_disallowed',
  'unsupported_file_type',
  'dlp_violation',
  'type_mismatch',
  'cve_gate_blocked',
  'encrypted_archive',
];

/** Whether only an administrator can release a transfer, with an urgent override. */
export const needsAdministrator = (reasons: string[], isCleaned: boolean): boolean =>
  reasons.some((it) => NOT_CLEANED_AWAY.includes(it) || (!isCleaned && FINE_IF_CLEANED.includes(it)));

/** The checks of the Gatekeeper, in words. */
export const STAGE_NAMES: Record<string, string> = {
  true_type: 'File type',
  malware_scan: 'Threat score',
  proactive_dlp: 'Sensitive data',
  deep_cdr: 'Cleaning',
  vuln_sbom: 'Vulnerabilities',
};
