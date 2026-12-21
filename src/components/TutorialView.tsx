import {
  ArrowLeft,
  ArrowRight,
  BookOpen,
  CheckCircle2,
  CheckSquare,
  ExternalLink,
  GitBranch,
  HardDrive,
  KeyRound,
  PackageCheck,
  Radar,
  Search,
  ShieldCheck,
  X,
} from 'lucide-react';
import React, { useMemo, useState } from 'react';
import type { WorkspacePayload } from '../api.ts';
import type { NavView } from './DashboardView.tsx';
import { StatusBadge } from './StatusBadge.tsx';
import { SectionTabs } from './ui/SectionTabs.tsx';

interface TutorialStep {
  id: string;
  number: number;
  title: string;
  shortTitle: string;
  Icon: React.ComponentType<{ className?: string }>;
  definition: string;
  whyItMatters: string;
  steps: Array<{
    action: string;
    detail: string;
  }>;
  keyOutputs: string[];
  completed: boolean;
  statusSummary: string;
  actions: Array<{
    label: string;
    view: NavView;
    filterHint?: Record<string, string>;
    primary?: boolean;
  }>;
}

interface GlossaryEntry {
  term: string;
  category:
    | 'Inventory & Discovery'
    | 'Updates & Threat Intel'
    | 'Compliance & Statuses'
    | 'Deployment & Governance';
  summary: string;
  details: string;
}

const GLOSSARY_ENTRIES: GlossaryEntry[] = [
  {
    term: 'Asset',
    category: 'Inventory & Discovery',
    summary: 'Any managed endpoint, server, VM, or network appliance registered in your inventory.',
    details:
      'Each asset stores hardware specs, OS/firmware version, site, environment (Production, Staging, Lab, Corporate), criticality, connection method, and its bound credential profile.',
  },
  {
    term: 'Domain User / Password & Vaulted Credentials',
    category: 'Inventory & Discovery',
    summary: 'AES-256-GCM encrypted login profiles used to authenticate scans and remote patching.',
    details:
      'Use Domain User / Password for straightforward Windows/AD accounts, WinRM / Kerberos or SSH Ed25519 for hardened fleet automation, or SNMPv3 / Vendor API Token for network hardware and cloud services. Secrets stay sealed on the server and are never exposed to the browser.',
  },
  {
    term: 'Domain Scan vs. CIDR Scan',
    category: 'Inventory & Discovery',
    summary: 'Two discovery modes under Assets for finding endpoints before adding them.',
    details:
      'Domain Scan queries Active Directory (LDAP/LDAPS) for computer accounts and OU structure. CIDR Scan sweeps IPv4 subnets or ranges (e.g. 192.168.1.0/24) to detect reachable hosts and open management ports (445, 5985, 22, 161, 443).',
  },
  {
    term: 'Read-Only Inventory Scan',
    category: 'Inventory & Discovery',
    summary: 'Non-intrusive collection of OS versions, installed packages, and hardware telemetry.',
    details:
      'Queries installed software (Windows Registry, winget, dpkg, rpm, brew, macOS Info.plist) and OS/BIOS revisions without installing, restarting, or modifying anything on target devices.',
  },
  {
    term: 'On-Premises Connector',
    category: 'Inventory & Discovery',
    summary: 'An outbound-only worker running inside private or segmented LANs.',
    details:
      'Polls PatchPilot over HTTPS using short-lived bearer tokens and HMAC-signed results so private endpoints that cannot be reached directly from the control plane can still be inventoried and patched.',
  },
  {
    term: 'CISA KEV, MSRC, NVD CVSS & FIRST EPSS',
    category: 'Updates & Threat Intel',
    summary: 'Live threat intelligence feeds synced in Updates to identify which patches matter most.',
    details:
      'CISA KEV flags vulnerabilities actively exploited in the wild; MSRC provides Microsoft security bulletins and KB IDs; NVD CVSS scores technical severity (0–10); FIRST EPSS estimates the 30-day probability of real-world exploitation.',
  },
  {
    term: 'Asset-Update Assessment',
    category: 'Updates & Threat Intel',
    summary: 'Automatic matching between an asset’s collected OS/software and known update advisories.',
    details:
      'Whenever you scan devices or sync feeds, PatchPilot compares each asset’s installed software and OS version against the Update Catalog to compute whether an update is Pending, Compliant, or Not applicable.',
  },
  {
    term: 'Assessment Statuses (Pending, Compliant, Reboot required, Excluded)',
    category: 'Compliance & Statuses',
    summary: 'The lifecycle state of a specific patch or update on a specific device.',
    details:
      'Pending = update is missing and needed; Approved / Scheduled = queued for rollout; Reboot required = staged/installed awaiting restart; Compliant = verified patched; Failed = rollout error; Excluded = time-bound risk exception with owner and expiry.',
  },
  {
    term: 'Risk Priority',
    category: 'Compliance & Statuses',
    summary: 'Prioritized remediation queue under Updates ranked by exploit risk and SLA.',
    details:
      'Combines CISA KEV status, EPSS probability, CVSS score, asset criticality, and days overdue against your SLA targets so you fix the highest-risk missing patches first.',
  },
  {
    term: 'Central Repo Storage',
    category: 'Deployment & Governance',
    summary: 'Local SHA-256 verified repository for staging offline .msu, .msi, .deb, .rpm, or firmware files.',
    details:
      'Allows pre-collecting or uploading verified patch binaries so Managed Mode deployments push checksum-verified installers without relying on external internet access on target machines.',
  },
  {
    term: 'Read-Only Mode vs. Managed Mode',
    category: 'Deployment & Governance',
    summary: 'Safety switch in Settings controlling whether PatchPilot only audits or can deploy changes.',
    details:
      'Read-Only Mode (default) permits scanning, feed syncing, and compliance reporting while blocking deployments and software uninstalls. Managed Mode unlocks phased rollouts across Deployment Rings.',
  },
  {
    term: 'Deployment Rings (Test → Pilot → Broad)',
    category: 'Deployment & Governance',
    summary: 'Phased rollout groups for validating patches before fleet-wide deployment.',
    details:
      'Test and Pilot rings validate updates on non-critical machines before Broad production rollout, with prior-ring failure checks and rollback tracking built in.',
  },
];

export function TutorialView({
  workspace,
  onNavigate,
  onClose,
}: {
  workspace: WorkspacePayload;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onClose?: () => void;
}) {
  const [subTab, setSubTab] = useState<'workflow' | 'glossary'>('workflow');
  const [glossarySearch, setGlossarySearch] = useState('');
  const [glossaryCategory, setGlossaryCategory] = useState<string>('ALL');

  const scannedAssetsCount = useMemo(
    () => workspace.assets.filter((a) => Boolean(a.lastScanAt)).length,
    [workspace.assets]
  );
  const boundAssetsCount = useMemo(
    () => workspace.assets.filter((a) => Boolean(a.credentialRefId)).length,
    [workspace.assets]
  );
  const pendingPairsCount = useMemo(
    () =>
      workspace.assetUpdates.filter(
        (au) =>
          au.status === 'Pending' ||
          au.status === 'Approved' ||
          au.status === 'Scheduled' ||
          au.status === 'Reboot required' ||
          au.status === 'Failed'
      ).length,
    [workspace.assetUpdates]
  );
  const applicablePairsCount = useMemo(
    () =>
      workspace.assetUpdates.filter(
        (au) => au.status !== 'Not applicable' && au.status !== 'Excluded'
      ).length,
    [workspace.assetUpdates]
  );

  const steps: TutorialStep[] = useMemo(
    () => [
      {
        id: 'credentials',
        number: 1,
        title: 'Create & Bind Credentials',
        shortTitle: 'Credentials',
        Icon: KeyRound,
        definition:
          'A Credential Profile stores encrypted access details (such as Domain User / Password, WinRM, SSH keys, or SNMPv3) inside PatchPilot’s server-side AES-256-GCM vault so scans can query devices securely.',
        whyItMatters:
          'Without a credential bound to an asset or AD scan, PatchPilot can only check basic TCP port reachability. Credentials let it authenticate to read OS build numbers, installed applications, and patch history.',
        steps: [
          {
            action: 'Open Credentials → New Credential Profile',
            detail:
              'Choose a protocol — for example, "Domain User / Password" for standard Windows/AD accounts, "AD / LDAP Bind" for directory-only queries, or "SSH Ed25519" for Linux/macOS.',
          },
          {
            action: 'Enter identity details & secret',
            detail:
              'Provide Username, Domain / Realm (if applicable), and Password or private key, then click "Encrypt & Store Profile".',
          },
          {
            action: 'Bind to compatible assets (or select in Domain Scan)',
            detail:
              'Click "Bind" on the credential row (or enable "Auto-bind unassigned compatible fleet assets") to attach the profile to your Windows, Linux, or network assets.',
          },
        ],
        keyOutputs: [
          'Encrypted secret stored server-side (never exposed back to the browser)',
          'Ready for Asset Discovery scans and Active Directory Domain Scans',
        ],
        completed: workspace.credentialRefs.length > 0,
        statusSummary:
          workspace.credentialRefs.length > 0
            ? `${workspace.credentialRefs.length} profile(s) · ${boundAssetsCount} asset(s) bound`
            : 'No credential profiles created yet',
        actions: [
          { label: 'Go to Credentials', view: 'credentials', primary: true },
        ],
      },
      {
        id: 'discover',
        number: 2,
        title: 'Discover & Add Devices to Assets',
        shortTitle: 'Add Devices',
        Icon: Radar,
        definition:
          'Device discovery finds endpoints on your network or Active Directory domain and registers them in the Asset Inventory with hostnames, IP addresses, OS hints, and inferred asset types.',
        whyItMatters:
          'You cannot track missing patches or compliance until devices exist in Assets. Discovery automates onboarding entire subnets or AD organizational units instead of adding hosts one by one.',
        steps: [
          {
            action: 'Open Assets → Domain Scan or CIDR Scan',
            detail:
              'Use Domain Scan to query Active Directory computer objects (optionally selecting your vaulted Domain User / Password or AD / LDAP Bind profile), or CIDR Scan to sweep IPv4 ranges like 192.168.1.0/24.',
          },
          {
            action: 'Run the scan and review discovered hosts',
            detail:
              'PatchPilot lists discovered computers, open ports, OS hints, and whether each host is already in inventory.',
          },
          {
            action: 'Import selected hosts into Assets',
            detail:
              'Select the devices you want to manage and click "Import Selected to Assets" (or use "Add Asset" / "CSV Import" / "Manual Scan Local Host" under Assets → Inventory).',
          },
        ],
        keyOutputs: [
          'Devices appear in Assets → Inventory with site, environment, and criticality tags',
          'Newly imported devices are ready for credential binding and software inventory scanning',
        ],
        completed: workspace.assets.length > 0,
        statusSummary:
          workspace.assets.length > 0
            ? `${workspace.assets.length} asset(s) in inventory`
            : 'No assets added yet',
        actions: [
          { label: 'Open Domain / CIDR Scan', view: 'domain-scan', primary: true },
          { label: 'Open Asset Inventory', view: 'assets' },
        ],
      },
      {
        id: 'inventory',
        number: 3,
        title: 'Scan Devices for OS & Installed Software',
        shortTitle: 'Scan Inventory',
        Icon: HardDrive,
        definition:
          'An Inventory Scan connects to each registered asset in read-only mode to collect its exact OS/firmware version, hardware specs, and full list of installed software, packages, and hotfixes.',
        whyItMatters:
          'Adding a device via CIDR/AD only gives its name and IP. PatchPilot needs the device’s actual installed packages and OS build to determine which security patches are missing or already applied.',
        steps: [
          {
            action: 'Verify credentials or connector assignment',
            detail:
              'Ensure remote devices have a matching credential bound (or an Online On-Premises Connector for private LAN segments).',
          },
          {
            action: 'Run a Read-Only Inventory Scan',
            detail:
              'In Assets → Inventory, click "Manual Scan All" to scan the fleet, select specific rows and scan them, or click a hostname to open its drawer and click "Manual Read-Only Scan".',
          },
          {
            action: 'Inspect collected software & patches',
            detail:
              'Inside any asset’s detail drawer, check the "Hardware", "Software", and "Installed Patches" tabs to confirm inventory data is populated.',
          },
        ],
        keyOutputs: [
          'Updated OS/firmware version and reachability health on each asset',
          'Populated Software Catalog across Windows Registry, winget, dpkg, rpm, brew, and hotfixes',
        ],
        completed: scannedAssetsCount > 0 || workspace.installedSoftware.length > 0,
        statusSummary:
          scannedAssetsCount > 0
            ? `${scannedAssetsCount}/${workspace.assets.length} scanned · ${workspace.installedSoftware.length} software items`
            : 'Devices have not been scanned for software yet',
        actions: [
          { label: 'Go to Asset Inventory', view: 'assets', primary: true },
        ],
      },
      {
        id: 'feeds',
        number: 4,
        title: 'Sync Threat Feeds & Match Advisories',
        shortTitle: 'Sync Feeds',
        Icon: PackageCheck,
        definition:
          'Feed Synchronization fetches live vulnerability advisories from CISA KEV, Microsoft MSRC, FIRST EPSS, and NVD CVSS, then automatically correlates them against every asset’s collected software and OS versions.',
        whyItMatters:
          'This is the step that turns raw software lists into actionable patch intelligence—telling you which CVEs, KBs, or package upgrades apply to which specific devices.',
        steps: [
          {
            action: 'Open Updates → Update Catalog',
            detail:
              'Review currently loaded advisories or start with a fresh sync.',
          },
          {
            action: 'Click "Sync Live CISA/MSRC Feeds"',
            detail:
              'PatchPilot downloads the latest KEV, MSRC, EPSS, and CVSS data and runs the assessment engine across all assets.',
          },
          {
            action: 'Optionally import custom vendor advisories',
            detail:
              'Use "Import Advisory" for internal applications, network appliance firmware, or vendor-specific bulletins not covered by public feeds.',
          },
        ],
        keyOutputs: [
          'Update Catalog populated with CVEs, severity, KEV flags, and target versions',
          'Asset-Update compliance pairs automatically generated for matching devices',
        ],
        completed: workspace.updates.length > 0,
        statusSummary:
          workspace.updates.length > 0
            ? `${workspace.updates.length} advisories · ${applicablePairsCount} applicable matches`
            : 'No vulnerability feeds synced yet',
        actions: [
          { label: 'Go to Updates Catalog', view: 'updates', primary: true },
        ],
      },
      {
        id: 'check-needed',
        number: 5,
        title: 'Check Needed Patches & Updates per Device',
        shortTitle: 'Check Needed',
        Icon: CheckSquare,
        definition:
          'Checking needed patches means reviewing Asset-Update Assessments—every device-to-update pair marked Pending, Approved, Scheduled, Reboot required, or Failed shows exactly what a device still needs.',
        whyItMatters:
          'Instead of guessing what a machine is missing, you can inspect gaps at three levels: single-device view, risk-prioritized queue, or full compliance matrix.',
        steps: [
          {
            action: 'Option A — Check a single device (Assets → click hostname → Updates tab)',
            detail:
              'Opens that device’s dedicated drawer showing every applicable update, its status (e.g. Pending vs. Compliant), detected version vs. target version, and evidence.',
          },
          {
            action: 'Option B — Check highest-risk gaps first (Updates → Risk Priority)',
            detail:
              'Lists needed updates ranked by CISA KEV active exploitation, EPSS score, CVSS severity, and SLA days remaining, with affected device counts.',
          },
          {
            action: 'Option C — Filter the full fleet matrix (Compliance → Assessment Matrix)',
            detail:
              'Set the status filter to "Pending" (or "Reboot required" / "Failed") and search by hostname, KB, or CVE to export or review every outstanding patch across all devices.',
          },
        ],
        keyOutputs: [
          'Clear list of Pending patches and version gaps for every scanned device',
          'Ability to grant time-bound Exclusions or schedule a rollout directly from an update',
        ],
        completed: applicablePairsCount > 0,
        statusSummary:
          applicablePairsCount > 0
            ? `${pendingPairsCount} action needed · ${workspace.summary.overallCompliancePercent}% compliant`
            : 'Sync feeds and scan devices to generate assessments',
        actions: [
          {
            label: 'Open Pending Compliance Matrix',
            view: 'compliance',
            filterHint: { status: 'Pending' },
            primary: true,
          },
          { label: 'View Updates & Risk Priority', view: 'updates' },
          { label: 'Inspect Devices in Assets', view: 'assets' },
        ],
      },
      {
        id: 'deploy',
        number: 6,
        title: 'Stage & Roll Out Updates (Optional)',
        shortTitle: 'Deploy Updates',
        Icon: GitBranch,
        definition:
          'Managed Mode lets you stage SHA-256 verified installers in Central Repo Storage and promote updates safely across Deployment Rings (Test → Pilot → Broad).',
        whyItMatters:
          'Separating Read-Only auditing from Managed Mode ensures accidental changes never occur while giving ops teams controlled, auditable rollouts and rollback tracking when ready.',
        steps: [
          {
            action: 'Switch from Read-Only Mode to Managed Mode (Settings)',
            detail:
              'By default, PatchPilot starts in Read-Only Inventory Mode. Administrators can disable Read-Only Mode in Settings when ready to execute rollouts.',
          },
          {
            action: 'Stage patch binaries (Updates → Central Repo Storage)',
            detail:
              'Collect, upload, or fetch HTTPS patch files with SHA-256 checksum verification.',
          },
          {
            action: 'Queue & run rollout (Deployments)',
            detail:
              'Select an update and target Deployment Ring under Deployments, run live execution when ready, and re-scan afterward to confirm Compliant status.',
          },
        ],
        keyOutputs: [
          'Change-controlled rollouts with pre-update backups and audit trail',
          'Post-deployment verification confirming devices reach Compliant status',
        ],
        completed: workspace.deployments.length > 0 || !workspace.settings.readOnlyMode,
        statusSummary: workspace.settings.readOnlyMode
          ? `Read-Only Mode active · ${workspace.deployments.length} rollout(s)`
          : `Managed Mode active · ${workspace.deployments.length} rollout(s)`,
        actions: [
          { label: 'Go to Deployments', view: 'deployments', primary: true },
          { label: 'Open Settings', view: 'settings' },
        ],
      },
    ],
    [
      workspace.credentialRefs.length,
      workspace.assets.length,
      workspace.installedSoftware.length,
      workspace.updates.length,
      workspace.deployments.length,
      workspace.settings.readOnlyMode,
      workspace.summary.overallCompliancePercent,
      boundAssetsCount,
      scannedAssetsCount,
      pendingPairsCount,
      applicablePairsCount,
    ]
  );

  const [selectedStepIdx, setSelectedStepIdx] = useState<number>(() => {
    const firstIncomplete = steps.findIndex((s) => !s.completed);
    return firstIncomplete === -1 ? 4 : firstIncomplete;
  });

  const activeStep = steps[selectedStepIdx] ?? steps[0];
  const completedCount = steps.filter((s) => s.completed).length;

  const filteredGlossary = useMemo(() => {
    const q = glossarySearch.trim().toLowerCase();
    return GLOSSARY_ENTRIES.filter((entry) => {
      if (glossaryCategory !== 'ALL' && entry.category !== glossaryCategory) return false;
      if (!q) return true;
      return (
        entry.term.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q) ||
        entry.details.toLowerCase().includes(q)
      );
    });
  }, [glossarySearch, glossaryCategory]);

  return (
    <div className="space-y-3">
      {/* Header Banner */}
      <section className="rounded-lg border border-slate-200 bg-white p-3.5 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1 max-w-3xl">
          <div className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-blue-700" />
            <h2 className="text-base font-semibold text-slate-900">
              PatchPilot Step-by-Step Guide &amp; Definitions
            </h2>
          </div>
          <p className="text-xs text-slate-600 leading-relaxed">
            Follow the 6-stage workflow from credential setup and device discovery to checking
            missing patches per device, syncing threat intelligence, and governing rollouts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs">
            <span className="text-slate-500">Workspace Progress: </span>
            <span className="font-semibold text-slate-900 tabular-nums">
              {completedCount} / {steps.length} stages active
            </span>
          </div>
          <button
            type="button"
            onClick={() => setSelectedStepIdx(4)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 text-xs font-medium whitespace-nowrap"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>Jump to: Check Needed Patches</span>
          </button>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close guide"
              className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
            >
              <X className="w-5 h-5" />
            </button>
          )}
        </div>
      </section>

      <SectionTabs
        ariaLabel="Tutorial sections"
        active={subTab}
        onChange={setSubTab}
        tabs={[
          { id: 'workflow', label: 'Step-by-Step Workflow', count: steps.length },
          { id: 'glossary', label: 'Key Terms & Definitions', count: GLOSSARY_ENTRIES.length },
        ]}
      />

      {subTab === 'workflow' ? (
        <div className="space-y-4">
          {/* Interactive Step Rail */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
            {steps.map((step, idx) => {
              const isSelected = idx === selectedStepIdx;
              return (
                <button
                  key={step.id}
                  type="button"
                  onClick={() => setSelectedStepIdx(idx)}
                  className={`rounded-lg border p-3 text-left transition-colors ${
                    isSelected
                      ? 'border-blue-600 bg-blue-50/70 ring-1 ring-blue-600/20'
                      : 'border-slate-200 bg-white hover:bg-slate-50'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`inline-flex items-center justify-center w-5 h-5 rounded-full text-[11px] font-semibold tabular-nums ${
                        step.completed
                          ? 'bg-emerald-100 text-emerald-800'
                          : isSelected
                            ? 'bg-blue-700 text-white'
                            : 'bg-slate-100 text-slate-700'
                      }`}
                    >
                      {step.completed ? '✓' : step.number}
                    </span>
                    <step.Icon
                      className={`w-3.5 h-3.5 ${
                        isSelected ? 'text-blue-700' : 'text-slate-400'
                      }`}
                    />
                  </div>
                  <div className="mt-2 text-xs font-semibold text-slate-900 truncate">
                    {step.shortTitle}
                  </div>
                  <div className="text-[11px] text-slate-500 truncate mt-0.5 tabular-nums">
                    {step.completed ? 'Active' : 'Pending setup'}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Two-Column Step Explorer */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
            {/* Left Sidebar Step List */}
            <aside className="lg:col-span-4 rounded-lg border border-slate-200 bg-white divide-y divide-slate-200 overflow-hidden">
              {steps.map((step, idx) => {
                const isSelected = idx === selectedStepIdx;
                return (
                  <button
                    key={step.id}
                    type="button"
                    onClick={() => setSelectedStepIdx(idx)}
                    className={`w-full px-4 py-3 text-left flex items-start gap-3 transition-colors ${
                      isSelected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                    }`}
                  >
                    <div
                      className={`mt-0.5 w-6 h-6 rounded-full flex items-center justify-center text-xs font-semibold shrink-0 tabular-nums ${
                        step.completed
                          ? 'bg-emerald-100 text-emerald-800'
                          : isSelected
                            ? 'bg-blue-700 text-white'
                            : 'bg-slate-100 text-slate-700'
                      }`}
                    >
                      {step.completed ? <CheckCircle2 className="w-3.5 h-3.5" /> : step.number}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-xs font-semibold text-slate-900">
                        Step {step.number}: {step.title}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5 truncate tabular-nums">
                        {step.statusSummary}
                      </div>
                    </div>
                  </button>
                );
              })}
            </aside>

            {/* Right Active Step Detail Panel */}
            <section className="lg:col-span-8 rounded-lg border border-slate-200 bg-white p-3.5 space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-slate-200">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-mono text-[11px] font-semibold uppercase tracking-wide text-blue-700">
                      Step {activeStep.number} of {steps.length}
                    </span>
                    <StatusBadge
                      label={activeStep.completed ? 'Completed / Active' : 'Next Action'}
                      toneOverride={activeStep.completed ? 'success' : 'neutral'}
                      compact
                    />
                  </div>
                  <h3 className="text-lg font-semibold text-slate-900">{activeStep.title}</h3>
                  <div className="text-xs text-slate-500 tabular-nums">
                    Current state: {activeStep.statusSummary}
                  </div>
                </div>
              </div>

              {/* Definition Block */}
              <div className="rounded-lg border border-slate-200 bg-slate-50/70 p-4 space-y-2">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  Definition — What This Stage Is
                </div>
                <p className="text-xs text-slate-800 leading-relaxed">{activeStep.definition}</p>
                <p className="text-xs text-slate-600 leading-relaxed">
                  <strong className="text-slate-800">Why it matters: </strong>
                  {activeStep.whyItMatters}
                </p>
              </div>

              {/* Step-by-Step Instructions */}
              <div className="space-y-2.5">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                  Step-by-Step Instructions
                </div>
                <ol className="space-y-2.5">
                  {activeStep.steps.map((sub, i) => (
                    <li
                      key={sub.action}
                      className="rounded-lg border border-slate-200 p-3.5 flex items-start gap-3"
                    >
                      <span className="w-5 h-5 rounded bg-blue-50 border border-blue-200 text-blue-800 font-mono text-[11px] font-semibold flex items-center justify-center shrink-0 mt-0.5 tabular-nums">
                        {i + 1}
                      </span>
                      <div className="space-y-1">
                        <div className="text-xs font-semibold text-slate-900">{sub.action}</div>
                        <p className="text-xs text-slate-600 leading-relaxed">{sub.detail}</p>
                      </div>
                    </li>
                  ))}
                </ol>
              </div>

              {/* Expected Outcome */}
              <div className="rounded-lg border border-emerald-200 bg-emerald-50/60 p-3.5 space-y-1.5">
                <div className="text-[11px] font-semibold uppercase tracking-wide text-emerald-900">
                  What You Get After This Step
                </div>
                <ul className="space-y-1 text-xs text-emerald-950">
                  {activeStep.keyOutputs.map((out) => (
                    <li key={out} className="flex items-start gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-700 shrink-0 mt-0.5" />
                      <span>{out}</span>
                    </li>
                  ))}
                </ul>
              </div>

              {/* Action & Step Navigation Footer */}
              <div className="pt-3 border-t border-slate-200 flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2">
                  {activeStep.actions.map((act) => (
                    <button
                      key={act.label}
                      type="button"
                      onClick={() => onNavigate(act.view, act.filterHint)}
                      className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-semibold whitespace-nowrap ${
                        act.primary
                          ? 'bg-blue-700 text-white hover:bg-blue-800'
                          : 'border border-slate-300 bg-white text-slate-700 hover:bg-slate-50'
                      }`}
                    >
                      <span>{act.label}</span>
                      <ExternalLink className="w-3.5 h-3.5" />
                    </button>
                  ))}
                </div>

                <div className="flex items-center gap-2 ml-auto">
                  <button
                    type="button"
                    disabled={selectedStepIdx === 0}
                    onClick={() => setSelectedStepIdx((prev) => Math.max(0, prev - 1))}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    <span>Previous</span>
                  </button>
                  <button
                    type="button"
                    disabled={selectedStepIdx === steps.length - 1}
                    onClick={() =>
                      setSelectedStepIdx((prev) => Math.min(steps.length - 1, prev + 1))
                    }
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-40"
                  >
                    <span>Next</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            </section>
          </div>
        </div>
      ) : (
        /* Glossary & Definitions Tab */
        <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={glossarySearch}
                onChange={(e) => setGlossarySearch(e.target.value)}
                placeholder="Search terms, statuses, feeds, protocols…"
                className="pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 text-xs w-full sm:w-72"
              />
            </div>

            <select
              aria-label="Filter glossary category"
              value={glossaryCategory}
              onChange={(e) => setGlossaryCategory(e.target.value)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
            >
              <option value="ALL">All Categories</option>
              <option value="Inventory & Discovery">Inventory &amp; Discovery</option>
              <option value="Updates & Threat Intel">Updates &amp; Threat Intel</option>
              <option value="Compliance & Statuses">Compliance &amp; Statuses</option>
              <option value="Deployment & Governance">Deployment &amp; Governance</option>
            </select>
          </div>

          {filteredGlossary.length === 0 ? (
            <div className="py-4 text-center text-xs text-slate-500">
              No matching definitions found. Clear the search or category filter.
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {filteredGlossary.map((entry) => (
                <div
                  key={entry.term}
                  className="rounded-lg border border-slate-200 p-4 space-y-1.5 bg-slate-50/40"
                >
                  <div className="flex items-start justify-between gap-2">
                    <h4 className="text-sm font-semibold text-slate-900">{entry.term}</h4>
                    <span className="rounded border border-slate-200 bg-white px-2 py-0.5 text-[10px] font-medium text-slate-600 whitespace-nowrap shrink-0">
                      {entry.category}
                    </span>
                  </div>
                  <p className="text-xs font-medium text-slate-700">{entry.summary}</p>
                  <p className="text-xs text-slate-600 leading-relaxed">{entry.details}</p>
                </div>
              ))}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
