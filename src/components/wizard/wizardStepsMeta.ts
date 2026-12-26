import type { CredentialProtocol } from '../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../api.ts';

export type WizardStepId = 'policy' | 'credentials' | 'discover';

export interface SetupStepStatus {
  id: WizardStepId;
  title: string;
  shortLabel: string;
  description: string;
  optional?: boolean;
  complete: boolean;
}

export const WIZARD_PROTOCOLS: CredentialProtocol[] = [
  'Domain User / Password',
  'WinRM / Kerberos',
  'SSH Password',
  'SNMPv3',
];

export function getSetupSteps(
  workspace: WorkspacePayload,
  policyConfirmed: boolean
): SetupStepStatus[] {
  const hasPolicy = policyConfirmed || workspace.assets.length > 0 || workspace.updates.length > 0;
  const hasCredentials = workspace.credentialRefs.length > 0;
  const hasAssets = workspace.assets.length > 0;

  return [
    {
      id: 'policy',
      title: 'Organization & Scan Defaults',
      shortLabel: 'Organization',
      description: 'Confirm your organization name and scan preferences.',
      complete: hasPolicy,
    },
    {
      id: 'credentials',
      title: 'Access Credentials',
      shortLabel: 'Credentials',
      description: 'Store an encrypted credential for remote Windows, Linux, or AD scans.',
      optional: true,
      complete: hasCredentials,
    },
    {
      id: 'discover',
      title: 'Discover & Group Endpoints',
      shortLabel: 'Discovery',
      description: 'Add devices manually, sweep a CIDR subnet, or skip and finish straight to Endpoints.',
      optional: true,
      complete: hasAssets,
    },
  ];
}
