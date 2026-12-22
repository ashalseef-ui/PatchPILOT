import type { CredentialProtocol } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';

export type WizardStepId = 'policy' | 'credentials' | 'discover' | 'feeds' | 'launch';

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
  const hasUpdates = workspace.updates.length > 0;
  const hasDeployments = workspace.deployments.length > 0;

  return [
    {
      id: 'policy',
      title: 'Organization & Safety Mode',
      shortLabel: 'Safety Mode',
      description: 'Confirm your organization name and choose Read-Only or Managed mode.',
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
      description: 'Add devices manually by IP or name, sweep a subnet CIDR, or launch Active Directory discovery.',
      complete: hasAssets,
    },
    {
      id: 'feeds',
      title: 'Sync Vulnerability Intelligence',
      shortLabel: 'Threat Feeds',
      description: 'Pull live CISA KEV, MSRC, and EPSS data and match against your inventory.',
      complete: hasUpdates,
    },
    {
      id: 'launch',
      title: 'Ready to Patch',
      shortLabel: 'Launch',
      description: 'Review your readiness summary and jump straight into remediation.',
      complete: hasDeployments || (hasAssets && hasUpdates),
    },
  ];
}
