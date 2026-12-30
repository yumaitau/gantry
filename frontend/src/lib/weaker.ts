import type { DlpAction, DlpPolicy } from './dlpPolicy';

/** From the one that does nothing to the one that stops the file. */
const ACTIONS: DlpAction[] = ['allow', 'detect', 'redact', 'block'];
const DOES: Record<DlpAction, string> = {
  allow: 'not looked for any more',
  detect: 'only reported',
  redact: 'blacked out instead of stopping the file',
  block: 'blocked',
};

/** What a DLP policy no longer protects against, compared with how it was. */
export function dlpWeakened(before: DlpPolicy, after: DlpPolicy): string[] {
  if (!before.enabled) return [];
  if (!after.enabled) return ['Nothing is looked for any more: the policy is turned off.'];
  const kinds: Array<[string, DlpAction, DlpAction]> = [
    ['Keys and tokens', before.secrets_action, after.secrets_action],
    ['Card and bank numbers', before.financial_action, after.financial_action],
    [
      'Business numbers',
      before.business_numbers_action ?? before.financial_action,
      after.business_numbers_action ?? after.financial_action,
    ],
    ['Government IDs, such as passport and tax file numbers', before.gov_id_action, after.gov_id_action],
    ['Personal data', before.pii_action, after.pii_action],
  ];
  const isLess = (was: DlpAction, is: DlpAction) => ACTIONS.indexOf(is) < ACTIONS.indexOf(was);
  const lost = kinds.filter(([, was, is]) => isLess(was, is)).map(([what, , is]) => `${what} are ${DOES[is]}.`);
  for (const rule of before.custom_rules) {
    const now = after.custom_rules.find((it) => it.id === rule.id);
    if (!now) lost.push(`The rule "${rule.name}" is gone.`);
    else if (isLess(rule.action, now.action)) lost.push(`What "${rule.name}" finds is ${DOES[now.action]}.`);
    if (now && now.pattern !== rule.pattern) lost.push(`The rule "${rule.name}" looks for something else. Try it on a sample.`);
  }
  return lost;
}

/** The parts of a Gatekeeper profile that protect. */
interface Profile {
  verify_true_type: boolean;
  block_on_type_mismatch: boolean;
  max_threat_score: number;
  dlp_mode: string;
  dlp_policy_name: string;
  cdr_enabled: boolean;
  cdr_policy_name: string;
  cve_gate: string;
  encrypted_archive_action: string;
  on_threat_action: string;
}

const CVE_GATES = ['none', 'critical', 'high', 'medium', 'low'];
const FILE_ACTIONS = ['allow', 'sanitize', 'quarantine', 'block'];

/** What a Gatekeeper profile no longer protects against, compared with how it was. */
export function profileWeakened(before: Profile, after: Profile): string[] {
  const lost: string[] = [];
  const isLess = (order: string[], was: string, is: string) => order.indexOf(is) < order.indexOf(was);
  if (before.dlp_mode !== after.dlp_mode) {
    if (after.dlp_mode === 'off') lost.push('Sensitive data is not looked for any more.');
    else if (after.dlp_mode === 'detect') lost.push('Sensitive data is only reported.');
    else if (before.dlp_mode === 'block') lost.push('Sensitive data does not always stop a file any more.');
  }
  if (before.dlp_policy_name !== after.dlp_policy_name && before.dlp_mode !== 'off' && after.dlp_mode !== 'off')
    lost.push(`Sensitive data follows the policy ${after.dlp_policy_name} instead of ${before.dlp_policy_name}. Compare the two.`);
  if (before.cdr_enabled && !after.cdr_enabled) lost.push('Files are not cleaned any more.');
  if (before.cdr_enabled && after.cdr_enabled && before.cdr_policy_name !== after.cdr_policy_name)
    lost.push(`Files are cleaned by the policy ${after.cdr_policy_name} instead of ${before.cdr_policy_name}. Compare the two.`);
  if (after.max_threat_score > before.max_threat_score)
    lost.push(`Files with a threat score of up to ${after.max_threat_score} may pass, instead of ${before.max_threat_score}.`);
  if (before.verify_true_type && !after.verify_true_type) lost.push('Nobody notices a file that is not what its name says.');
  else if (before.block_on_type_mismatch && !after.block_on_type_mismatch)
    lost.push('A file that is not what its name says may pass.');
  if (isLess(CVE_GATES, before.cve_gate, after.cve_gate)) lost.push('Software with known weaknesses may pass that was stopped before.');
  if (isLess(FILE_ACTIONS, before.encrypted_archive_action, after.encrypted_archive_action))
    lost.push('Locked files that cannot be opened are let through more easily.');
  if (isLess(FILE_ACTIONS, before.on_threat_action, after.on_threat_action))
    lost.push('Files with something dangerous in them are let through more easily.');
  return lost;
}
