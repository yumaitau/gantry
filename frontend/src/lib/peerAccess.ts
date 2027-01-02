import type { ServiceNetworkAccess } from '../api/types';

const POLICIES = [
  'disabled',
  'loopback',
  'network_open',
  'open',
  'policy_disabled',
  'unrestricted_rule',
  'network_policy',
];

/** Whether the server said who may connect. Anything that is missing or new must not look like "Off". */
export function isPeerAccessKnown(service: Partial<ServiceNetworkAccess> | undefined): service is ServiceNetworkAccess {
  return (
    !!service &&
    typeof service.enabled === 'boolean' &&
    !!service.policy &&
    POLICIES.includes(service.policy) &&
    service.enabled === (service.policy !== 'disabled')
  );
}
