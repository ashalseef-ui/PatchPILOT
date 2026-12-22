import type React from 'react';
import { CheckSquare, GitBranch, HardDrive, KeyRound, PackageCheck, Radar } from 'lucide-react';
import type { NavView } from './DashboardView.tsx';
import type { WorkspacePayload } from '../api.ts';

export interface TutorialStep {
  id: string;
  number: number;
  title: string;
  shortTitle: string;
  Icon: React.ComponentType<{ className?: string }>;
  definition: string;
  whyItMatters: string;
  steps: Array<{ action: string; detail: string }>;
  keyOutputs: string[];
  completed: boolean;
  statusSummary: string;
  actions: Array<{ label: string; view: NavView; filterHint?: Record<string, string>; primary?: boolean }>;
}

export interface GlossaryEntry {
  term: string;
  category:
    | 'Inventory & Discovery'
    | 'Updates & Threat Intel'
    | 'Compliance & Statuses'
    | 'Deployment & Governance';
  summary: string;
  details: string;
}

export const GLOSSARY_ENTRIES: GlossaryEntry[] = [
  {
    term: 'Asset',
    category: 'Inventory & Discovery',
    summary: 'Any managed endpoint, server, VM, or network appliance registered in your inventory.',
    details: 'Each asset stores hardware specs, OS/firmware version, site, environment (Production, Staging, Lab, Corporate), criticality, connection method, and its bound credential profile.',
  },
  {
    term: 'Domain User / Password & Vaulted Credentials',
    category: 'Inventory & Discovery',
    summary: 'AES-256-GCM encrypted login profiles used to authenticate scans and remote patching.',
    details: 'Use Domain User / Password for straightforward Windows/AD accounts, WinRM / Kerberos or SSH Ed25519 for hardened fleet automation, or SNMPv3 / Vendor API Token for network hardware and cloud services. Secrets stay sealed on the server and are never exposed to the browser.',
  },
  {
    term: 'Domain Scan vs. CIDR Scan',
    category: 'Inventory & Discovery',
    summary: 'Two discovery modes under Assets for finding endpoints before adding them.',
    details: 'Domain Scan queries Active Directory (LDAP/LDAPS) for computer accounts and OU structure. CIDR Scan sweeps IPv4 subnets or ranges (e.g. 192.168.1.0/24) to detect reachable hosts and open management ports (445, 5985, 22, 161, 443).',
  },
  {
    term: 'Read-Only Inventory Scan',
    category: 'Inventory & Discovery',
    summary: 'Non-intrusive collection of OS versions, installed packages, and hardware telemetry.',
    details: 'Queries installed software (Windows Registry, winget, dpkg, rpm, brew, macOS Info.plist) and OS/BIOS revisions without installing, restarting, or modifying anything on target devices.',
  },
  {
    term: 'On-Premises Connector',
    category: 'Inventory & Discovery',
    summary: 'An outbound-only worker running inside private or segmented LANs.',
    details: 'Polls PatchPilot over HTTPS using short-lived bearer tokens and HMAC-signed results so private endpoints that cannot be reached directly from the control plane can still be inventoried and patched.',
  },
  {
    term: 'CISA KEV, MSRC, NVD CVSS & FIRST EPSS',
    category: 'Updates & Threat Intel',
    summary: 'Live threat intelligence feeds synced in Updates to identify which patches matter most.',
    details: 'CISA KEV flags vulnerabilities actively exploited in the wild; MSRC provides Microsoft security bulletins and KB IDs; NVD CVSS scores technical severity (0–10); FIRST EPSS estimates the 30-day probability of real-world exploitation.',
  },
  {
    term: 'Update Sources & Firewall Allowlist',
    category: 'Updates & Threat Intel',
    summary: 'Central registry of every threat feed, Microsoft Update Catalog, Windows, M365, Edge, Defender, and CRL endpoint.',
    details: 'Located under Patches → Storage & Sources → Update Sources. Lets you verify live HTTPS links, export TXT/CSV/JSON domain allowlists for proxy/firewall teams, and add custom approved vendor update hosts.',
  },
  {
    term: 'Asset-Update Assessment',
    category: 'Updates & Threat Intel',
    summary: 'Automatic matching between an asset’s collected OS/software and known update advisories.',
    details: 'Whenever you scan devices or sync feeds, PatchPilot compares each asset’s installed software and OS version against the Advisory Catalog to compute whether an update is Pending, Compliant, or Not applicable.',
  },
  {
    term: 'Assessment Statuses (Pending, Compliant, Reboot required, Excluded)',
    category: 'Compliance & Statuses',
    summary: 'The lifecycle state of a specific patch or update on a specific device.',
    details: 'Pending = update is missing and needed; Approved / Scheduled = queued for rollout; Reboot required = staged/installed awaiting restart; Compliant = verified patched; Failed = rollout error; Excluded = time-bound risk exception with owner and expiry.',
  },
  {
    term: 'Priority Risk & Install Sequence',
    category: 'Compliance & Statuses',
    summary: 'Prioritized remediation queue under Patches → Missing & Priority ranked by exploit risk, SLA, and safe install order.',
    details: 'Combines CISA KEV status, EPSS probability, CVSS score, asset criticality, and days overdue against your SLA targets, alongside a phased Install Sequence switcher for safe Windows rollout order.',
  },
  {
    term: 'Patch Storage',
    category: 'Deployment & Governance',
    summary: 'Local SHA-256 verified repository for staging offline .msu, .msi, .deb, .rpm, or firmware files.',
    details: 'Located under Patches → Storage & Sources. Allows pre-collecting or uploading verified patch binaries so Managed Mode deployments push checksum-verified installers without relying on external internet access on target machines.',
  },
  {
    term: 'Read-Only Mode vs. Managed Mode',
    category: 'Deployment & Governance',
    summary: 'Safety switch in Settings controlling whether PatchPilot only audits or can deploy changes.',
    details: 'Read-Only Mode (default) permits scanning, feed syncing, and compliance reporting while blocking deployments and software uninstalls. Managed Mode unlocks phased rollouts across Deployment Rings.',
  },
  {
    term: 'Deployment Rings (Test → Pilot → Broad)',
    category: 'Deployment & Governance',
    summary: 'Phased rollout groups for validating patches before fleet-wide deployment.',
    details: 'Test and Pilot rings validate updates on non-critical machines before Broad production rollout, with prior-ring failure checks and rollback tracking built in.',
  },
];

export function buildTutorialSteps(
  workspace: WorkspacePayload,
  counts: { boundAssetsCount: number; scannedAssetsCount: number; pendingPairsCount: number; applicablePairsCount: number }
): TutorialStep[] {
  const { boundAssetsCount, scannedAssetsCount, pendingPairsCount, applicablePairsCount } = counts;
  return [
    {
      id: 'credentials',
      number: 1,
      title: 'Create & Bind Credentials',
      shortTitle: 'Credentials',
      Icon: KeyRound,
      definition: 'A Credential Profile stores encrypted access details (such as Domain User / Password, WinRM, SSH keys, or SNMPv3) inside PatchPilot’s server-side AES-256-GCM vault so scans can query devices securely.',
      whyItMatters: 'Without a credential bound to an asset or AD scan, PatchPilot can only check basic TCP port reachability. Credentials let it authenticate to read OS build numbers, installed applications, and patch history.',
      steps: [
        { action: 'Open Settings → Credentials → New Credential Profile', detail: 'New profiles default to "Domain User / Password (Recommended for Windows)". Click "More connection types (7)" only if you need WinRM / Kerberos, AD / LDAP Bind, SSH Ed25519, or SNMPv3. Click "View Supported Protocols" anytime for the full matrix.' },
        { action: 'Enter identity details & secret', detail: 'Provide Username, Domain / Realm (if applicable), and Password or private key, then click "Encrypt & Store Profile".' },
        { action: 'Bind to compatible assets (or select in Domain Scan)', detail: 'Click "Bind" on the credential row (or enable "Auto-bind unassigned compatible fleet assets") to attach the profile to your Windows, Linux, or network assets.' },
      ],
      keyOutputs: [
        'Encrypted secret stored server-side (never exposed back to the browser)',
        'Ready for Asset Discovery scans and Active Directory Domain Scans',
      ],
      completed: workspace.credentialRefs.length > 0,
      statusSummary: workspace.credentialRefs.length > 0 ? `${workspace.credentialRefs.length} profile(s) · ${boundAssetsCount} asset(s) bound` : 'No credential profiles created yet',
      actions: [{ label: 'Go to Credentials', view: 'credentials', primary: true }],
    },
    {
      id: 'discover',
      number: 2,
      title: 'Discover & Add Devices to Assets',
      shortTitle: 'Add Devices',
      Icon: Radar,
      definition: 'Device discovery finds endpoints on your network or Active Directory domain and registers them in the Asset Inventory with hostnames, IP addresses, OS hints, and inferred asset types.',
      whyItMatters: 'You cannot track missing patches or compliance until devices exist in Assets. Discovery automates onboarding entire subnets or AD organizational units instead of adding hosts one by one.',
      steps: [
        { action: 'Open Assets → Domain Scan or CIDR Scan', detail: 'Use Domain Scan to query Active Directory computer objects (optionally selecting your vaulted Domain User / Password or AD / LDAP Bind profile), or CIDR Scan to sweep IPv4 ranges like 192.168.1.0/24.' },
        { action: 'Run the scan and review discovered hosts', detail: 'PatchPilot lists discovered computers, open ports, OS hints, and whether each host is already in inventory.' },
        { action: 'Import selected hosts into Endpoints', detail: 'Select the devices you want to manage and click "Import Selected to Assets", or use "Add Asset" and the "More" menu ("Import CSV" / "Scan Local Host") under Endpoints.' },
      ],
      keyOutputs: [
        'Devices appear in Endpoints with site, environment, and criticality tags',
        'Newly imported devices are ready for credential binding and software inventory scanning',
      ],
      completed: workspace.assets.length > 0,
      statusSummary: workspace.assets.length > 0 ? `${workspace.assets.length} asset(s) in inventory` : 'No assets added yet',
      actions: [{ label: 'Open Domain / CIDR Scan', view: 'domain-scan', primary: true }, { label: 'Open Endpoints', view: 'assets' }],
    },
    {
      id: 'inventory',
      number: 3,
      title: 'Scan Devices for OS & Installed Software',
      shortTitle: 'Scan Inventory',
      Icon: HardDrive,
      definition: 'An Inventory Scan connects to each registered asset in read-only mode to collect its exact OS/firmware version, hardware specs, and full list of installed software, packages, and hotfixes.',
      whyItMatters: 'Adding a device via CIDR/AD only gives its name and IP. PatchPilot needs the device’s actual installed packages and OS build to determine which security patches are missing or already applied.',
      steps: [
        { action: 'Verify credentials or connector assignment', detail: 'Ensure remote devices have a matching credential bound (or an Online On-Premises Connector for private LAN segments).' },
        { action: 'Run a Read-Only Inventory Scan', detail: 'In Endpoints, click "Scan All" to scan the fleet, select specific rows to scan, or click a hostname to open its 5-tab drawer and click "Scan Device".' },
        { action: 'Inspect collected software & patches', detail: 'Inside any device drawer, open "Hardware & Drivers" (toggle Hardware/Firmware or Drivers), "Software" (with the Install MSI button inside), and "Installed Patches".' },
      ],
      keyOutputs: [
        'Updated OS/firmware version and reachability health on each asset',
        'Populated Software Catalog across Windows Registry, winget, dpkg, rpm, brew, and hotfixes',
      ],
      completed: scannedAssetsCount > 0 || workspace.installedSoftware.length > 0,
      statusSummary: scannedAssetsCount > 0 ? `${scannedAssetsCount}/${workspace.assets.length} scanned · ${workspace.installedSoftware.length} software items` : 'Devices have not been scanned for software yet',
      actions: [{ label: 'Go to Endpoints', view: 'assets', primary: true }],
    },
    {
      id: 'feeds',
      number: 4,
      title: 'Sync Threat Feeds & Match Advisories',
      shortTitle: 'Sync Feeds',
      Icon: PackageCheck,
      definition: 'Feed Synchronization fetches live vulnerability advisories from CISA KEV, Microsoft MSRC, FIRST EPSS, and NVD CVSS, then automatically correlates them against every asset’s collected software and OS versions.',
      whyItMatters: 'This is the step that turns raw software lists into actionable patch intelligence—telling you which CVEs, KBs, or package upgrades apply to which specific devices.',
      steps: [
        { action: 'Run Full Check from Overview (or sync in Patches)', detail: 'Click "Run Full Check" on Overview to scan devices and sync CISA KEV, MSRC, EPSS, and CVSS feeds in one click, or open Patches → Compliance & Catalog → Advisory Catalog and click "Sync Live CISA/MSRC Feeds".' },
        { action: 'Optionally import custom vendor advisories', detail: 'Use "Import Advisory" for internal applications, network appliance firmware, or vendor-specific bulletins not covered by public feeds.' },
      ],
      keyOutputs: [
        'Advisory Catalog populated with CVEs, severity, KEV flags, and target versions',
        'Asset-Update compliance pairs automatically generated for matching devices',
      ],
      completed: workspace.updates.length > 0,
      statusSummary: workspace.updates.length > 0 ? `${workspace.updates.length} advisories · ${applicablePairsCount} applicable matches` : 'No vulnerability feeds synced yet',
      actions: [
        { label: 'Go to Patches', view: 'updates', primary: true },
        { label: 'View Update Sources & Allowlist', view: 'update-sources' },
      ],
    },
    {
      id: 'check-needed',
      number: 5,
      title: 'Check Needed Patches & Updates per Device',
      shortTitle: 'Check Needed',
      Icon: CheckSquare,
      definition: 'Checking needed patches means reviewing Asset-Update Assessments—every device-to-update pair marked Pending, Approved, Scheduled, Reboot required, or Failed shows exactly what a device still needs.',
      whyItMatters: 'Instead of guessing what a machine is missing, you can inspect gaps at three levels: single-device view, risk-prioritized queue, or full compliance matrix.',
      steps: [
        { action: 'Quick jump with Ctrl+K (or Cmd+K) anywhere', detail: 'Press Ctrl+K (or click Search in the top bar) to jump straight to any device, update, installed app, rollout, or page.' },
        { action: 'Option A — Overview queue ("By Update" or "By Device")', detail: 'In Overview → What needs attention, switch between "By Update" and "By Device". Empty secondary tabs hide automatically until they have items.' },
        { action: 'Option B — Single device or priority queue', detail: 'Open a device drawer (Updates tab) for one PC, or go to Patches → Missing & Priority to switch between "Priority Risk" and phased "Install Sequence".' },
        { action: 'Option C — Filter the full fleet matrix (Patches → Compliance & Catalog)', detail: 'Use the "Compliance Matrix" switcher, filter by "Pending" (or "Reboot required" / "Failed"), and search by hostname, KB, or CVE to review or export gaps.' },
      ],
      keyOutputs: [
        'Clear list of Pending patches and version gaps for every scanned device',
        'Ability to grant time-bound Exclusions or schedule a rollout directly from an update',
      ],
      completed: applicablePairsCount > 0,
      statusSummary: applicablePairsCount > 0 ? `${pendingPairsCount} action needed · ${workspace.summary.overallCompliancePercent}% compliant` : 'Sync feeds and scan devices to generate assessments',
      actions: [
        { label: 'Open Compliance Matrix', view: 'compliance', filterHint: { status: 'Pending' }, primary: true },
        { label: 'View Missing & Priority', view: 'updates' },
        { label: 'Inspect Endpoints', view: 'assets' },
      ],
    },
    {
      id: 'deploy',
      number: 6,
      title: 'Stage & Roll Out Updates (Optional)',
      shortTitle: 'Deploy Updates',
      Icon: GitBranch,
      definition: 'Managed Mode lets you stage SHA-256 verified installers under Patches → Storage & Sources and promote updates safely across Deployment Rings (Test → Pilot → Broad).',
      whyItMatters: 'Separating Read-Only auditing from Managed Mode ensures accidental changes never occur while giving ops teams controlled, auditable rollouts and rollback tracking when ready.',
      steps: [
        { action: 'Switch from Read-Only Mode to Managed Mode (Settings → Policy & Safety)', detail: 'By default, PatchPilot starts in Read-Only Inventory Mode. Expand "Advanced policy, automation & SLA thresholds" only when you need custom pause, stale, sync, or SLA settings.' },
        { action: 'Stage patch binaries (Patches → Storage & Sources → Patch Storage)', detail: 'Collect, upload, or fetch HTTPS patch files with SHA-256 checksum verification. Optional repo rules live under "Advanced repository options".' },
        { action: 'Queue, review summary & run rollout (Deployments)', detail: 'Select an update and target Deployment Ring, review the plain-English "Summary before queuing" card, run live execution, and use "Retry failed only" if any targets fail. Re-scan to confirm Compliant status.' },
      ],
      keyOutputs: [
        'Change-controlled rollouts with pre-update backups and audit trail',
        'Post-deployment verification confirming devices reach Compliant status',
      ],
      completed: workspace.deployments.length > 0 || !workspace.settings.readOnlyMode,
      statusSummary: workspace.settings.readOnlyMode ? `Read-Only Mode active · ${workspace.deployments.length} rollout(s)` : `Managed Mode active · ${workspace.deployments.length} rollout(s)`,
      actions: [{ label: 'Go to Deployments', view: 'deployments', primary: true }, { label: 'Open Settings', view: 'settings' }],
    },
  ];
}
