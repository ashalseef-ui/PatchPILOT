import type { ScanScope } from './types/index.ts';

export interface ScanScopeDefinition {
  id: ScanScope;
  title: string;
  shortLabel: string;
  badge: string;
  badgeTone: 'info' | 'success' | 'warning' | 'neutral' | 'danger';
  description: string;
  approxDuration: string;
  requiresCredentials: boolean;
  requiresNetworkProbe: boolean;
}

export const SCAN_SCOPES: ScanScopeDefinition[] = [
  {
    id: 'all',
    title: 'Full Deep Scan',
    shortLabel: 'Full Scan',
    badge: 'Recommended',
    badgeTone: 'info',
    description: 'Runs reachability, hardware & drivers, installed software & KBs, and updates patch compliance.',
    approxDuration: '~30-60s',
    requiresCredentials: true,
    requiresNetworkProbe: true,
  },
  {
    id: 'reachability',
    title: 'Quick Reachability & Online Status',
    shortLabel: 'Reachability',
    badge: 'Fast',
    badgeTone: 'success',
    description: 'Probes network ping and management ports (WinRM/SSH/TCP) to update Healthy/Unreachable status without running heavy inventory scripts.',
    approxDuration: '~1-3s',
    requiresCredentials: false,
    requiresNetworkProbe: true,
  },
  {
    id: 'hardware',
    title: 'Hardware & Drivers Inventory',
    shortLabel: 'Hardware',
    badge: 'Specs & Drivers',
    badgeTone: 'warning',
    description: 'Collects CPU, RAM, motherboard, BIOS/firmware, physical & logical disks, GPUs, battery, and signed drivers.',
    approxDuration: '~15-30s',
    requiresCredentials: true,
    requiresNetworkProbe: true,
  },
  {
    id: 'software',
    title: 'Installed Software & Patches',
    shortLabel: 'Software & KBs',
    badge: 'Apps & KBs',
    badgeTone: 'neutral',
    description: 'Audits installed registry applications, MSI packages, and Windows Hotfixes (KBs) to refresh software catalog.',
    approxDuration: '~15-30s',
    requiresCredentials: true,
    requiresNetworkProbe: true,
  },
  {
    id: 'pending_updates',
    title: 'Pending Windows Updates (WUA / WinGet)',
    shortLabel: 'Pending Updates',
    badge: 'Live WUA',
    badgeTone: 'warning',
    description: 'Queries Windows Update Agent and WinGet for currently pending OS patches, driver updates, and reboot required flags.',
    approxDuration: '~20-45s',
    requiresCredentials: true,
    requiresNetworkProbe: true,
  },
  {
    id: 'compliance',
    title: 'Threat Feed & Catalog Compliance',
    shortLabel: 'Compliance',
    badge: 'Instant',
    badgeTone: 'success',
    description: 'Re-evaluates fleet against CISA KEV, MSRC, and Microsoft Catalog without querying remote machines.',
    approxDuration: '< 1s',
    requiresCredentials: false,
    requiresNetworkProbe: false,
  },
];

export function getScanScopeDefinition(scope: ScanScope = 'all'): ScanScopeDefinition {
  return SCAN_SCOPES.find((s) => s.id === scope) ?? SCAN_SCOPES[0];
}

export function getActivityTitleForScope(scope: ScanScope, targetCount: number): string {
  const targetLabel = targetCount === 1 ? '1 Device' : `${targetCount} Devices`;
  switch (scope) {
    case 'reachability':
      return `Reachability & Online Status Probe (${targetLabel})`;
    case 'hardware':
      return `Hardware & Drivers Inventory Scan (${targetLabel})`;
    case 'software':
      return `Installed Software & Patches Scan (${targetLabel})`;
    case 'pending_updates':
      return `Pending Windows Updates Scan (${targetLabel})`;
    case 'compliance':
      return `Fleet Threat Feed & Catalog Compliance (${targetLabel})`;
    case 'all':
    default:
      return `Full Hardware & Software Inventory Scan (${targetLabel})`;
  }
}
