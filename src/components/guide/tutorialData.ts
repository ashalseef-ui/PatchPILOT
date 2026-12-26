import type React from 'react';
import { CheckSquare, GitBranch, HardDrive, KeyRound, PackageCheck, Radar } from 'lucide-react';
import type { NavView } from '../dashboard/DashboardView.tsx';
import type { WorkspacePayload } from '../../api.ts';

interface TutorialStep {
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
    details: 'Use Domain User / Password for straightforward Windows/AD accounts, WinRM / Kerberos or SSH Ed25519 for hardened fleet automation, or SNMPv3 / Vendor API Token for network hardware and cloud services. Secrets stay encrypted inside SQLite with separated master keys (supporting atomic key rotation) and are never exposed to the browser.',
  },
  {
    term: 'Domain Scan vs. CIDR Scan',
    category: 'Inventory & Discovery',
    summary: 'Two discovery modes under Assets for finding endpoints before adding them.',
    details: 'Domain Scan queries Active Directory (LDAP/LDAPS) and trusts AD OS metadata first so Windows PCs are never skipped due to naming quirks. CIDR Scan sweeps the full IPv4 subnet on Windows management ports, checks WinRM (Microsoft-HTTPAPI) banners and runs secondary printer/camera/VoIP port checks on ambiguous SMB hosts, holds unconfirmed SMB-only responders from auto-enrollment, and puts every excluded device in a reviewable Skipped tab with the exact reason.',
  },
  {
    term: 'Inventory Scan (Non-Modifying)',
    category: 'Inventory & Discovery',
    summary: 'Non-intrusive collection of OS versions, installed packages, and hardware telemetry without login popups.',
    details: 'Queries installed software (Windows HKLM/HKCU/HKU Registry, Microsoft Store/Appx, winget, dpkg, rpm, brew, macOS Info.plist), drivers, KBs, and OS/BIOS revisions without modifying target devices. Domain User / Password credentials saved with port 445 automatically try WinRM (5985/5986) and CIM/DCOM.',
  },
  {
    term: 'On-Premises Connector',
    category: 'Inventory & Discovery',
    summary: 'An outbound-only worker running inside private or segmented LANs.',
    details: 'Polls SeefPatchPulse over HTTPS using short-lived bearer tokens and HMAC-signed results so private endpoints that cannot be reached directly from the control plane can still be inventoried and patched.',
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
    details: 'Whenever you scan devices or sync feeds, SeefPatchPulse compares each asset’s installed software and OS version against the Advisory Catalog to compute whether an update is Pending, Compliant, or Not applicable.',
  },
  {
    term: 'Assessment Statuses (Pending, Compliant, Reboot required, Excluded)',
    category: 'Compliance & Statuses',
    summary: 'The lifecycle state of a specific patch or update on a specific device.',
    details: 'Pending = update is missing and needed; Approved / Scheduled = queued for rollout; Reboot required = staged/installed awaiting restart; Compliant = verified patched; Unverified / Not executed = inconclusive check or unsupported transport; Excluded = time-bound approved exception skipped in Risk & Sequence, re-checked immediately before execution (audited as Skipped (Excluded)), and automatically returned to Pending once expired.',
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
    summary: 'Local SHA-256 verified repository for downloading each unique patch once and serving endpoints locally.',
    details: 'Located under Patches → Storage & Sources. Scans merge missing updates by UpdateID + RevisionNumber, the repo downloads only files not already stored, and endpoints copy from local storage before installing and rescanning.',
  },
  {
    term: 'On-Demand Credentials (Changes Only)',
    category: 'Deployment & Governance',
    summary: 'Browsing, Threat Check, scanning, and discovery run directly — credentials are requested only when making device changes.',
    details: 'SeefPatchPulse v1.0.0 removes global Read-Only Mode locks. Threat Check syncs vulnerability feeds with no login required and keeps the last good copy with a stale warning if feeds are down. Admin credentials are prompted only when executing software installs, uninstalls, patch deployments, or rollbacks, and cancelled prompts keep selections intact and are audited.',
  },
  {
    term: 'Direct Deployments, Failure Types & Readiness Checks',
    category: 'Deployment & Governance',
    summary: 'Pre-flight reachability, Wake-on-LAN, separated failure reasons, BitLocker BIOS gates, and explicit Unverified / Not executed outcomes.',
    details: 'Before execution, SeefPatchPulse checks transport support (unsupported targets record Not executed, never Compliant), offers Wake-on-LAN with a 3-minute wait (marking timeouts as Failed: Wake timeout), and re-checks approved unexpired exclusions. Failures are separated into Auth Failed (2-attempt login cap), Safety Failed (pre-check retry limit or disk blocker), Exec Failed (install, rollback, or verification error), and Failed: Wake timeout. SeefPatchPulse never auto-retries after Auth Failed or Safety Failed, and offers Retry / Rollback only for Exec Failed outcomes. If saving a finished result fails, it is held as Unsaved for a save-only retry that never re-runs device changes.',
  },
  {
    term: 'Appearance, Themes & Layout Shells',
    category: 'Deployment & Governance',
    summary: 'Switch between 9 curated presets across distinct design styles (Frosted Glass, Technical HUD, Editorial, 2px High-Contrast, Layered Slate) under Settings → Appearance.',
    details: 'Choose from 9 curated presets across distinct surface materials, borders, and tab styles — including Aurora Glass (light frosted glass), High-Contrast Studio (2px bold solid frames), Twilight Slate (low-glare layered dark), Obsidian Emerald (compact graphite workbench), Spatial Glass (midnight dot-grid frosted glass), and Swiss Editorial (flat hairline) — plus 4 navigation layouts, 8 accent colors, spacing density, and corner geometry. Preferences save locally in your browser without affecting fleet data.',
  },
  {
    term: 'Encrypted Backup & Restore (.ppbackup)',
    category: 'Deployment & Governance',
    summary: 'Lightweight passphrase-encrypted disaster recovery snapshots under Settings → Backup & Restore (and Restore from backup in the Startup Setup Wizard).',
    details: 'Backs up your central SQLite database, devices, updates, settings, audit logs, and encrypted Credential Vault secrets—excluding downloaded patch installer binaries so backups stay small. Runs on demand right on screen with retention rotation, optional mirroring to an external folder or network share, preview-before-restore integrity checks, automatic pre-restore/pre-clear safety snapshots, and missing-patch re-download alerts.',
  },
  {
    term: 'Patch Impact & Reboot Estimator',
    category: 'Deployment & Governance',
    summary: 'Pre-deploy calculator shown when opening an update or scheduling a deployment.',
    details: 'Estimates total local payload transfer size, reachable vs. offline targets, reboot wave counts, estimated duration range, approval tier (Standard vs. Dual-Control), and pre-flight warnings (low disk space, missing prerequisites, BitLocker/backup or restore-point requirements) before you queue changes.',
  },
  {
    term: 'Pre-Patch Restore Point & BitLocker Safeguard',
    category: 'Deployment & Governance',
    summary: 'Creates a Windows System Restore checkpoint and optionally suspends BitLocker for 1 reboot before risky OS, driver, or firmware changes.',
    details: 'Configured under Settings → Policy & Safety (or triggered manually on a Windows endpoint under Hardware & Drivers). Before installation, SeefPatchPulse creates a local restore point (Checkpoint-Computer) and safely suspends BitLocker protection for 1 reboot cycle on BIOS/Firmware rollouts.',
  },
  {
    term: 'Post-Patch Reboot Orchestration',
    category: 'Deployment & Governance',
    summary: 'Controlled Staggered, Immediate, or Verify-Only reboot execution with post-reboot compliance verification.',
    details: 'Inside Deployment Details, when endpoints report Reboot required, pick Staggered waves (with configurable batch size and inter-wave delay), Immediate restart, or Verify Only (for endpoints already restarted manually). Respects Suppress reboot policies unless overridden, logs an audited Reboot job, and clears pending-reboot flags once verified online.',
  },
  {
    term: 'Hardware & Warranty Lifecycle Tracker',
    category: 'Inventory & Discovery',
    summary: 'Fleet and per-device aging view under Endpoints → Hardware & Warranty covering purchase/warranty dates, OS EoL, BIOS age, and SMART disk health.',
    details: 'Edit Purchase Date, Warranty End Date, and OS/Firmware EoL Date on any device’s Overview tab to classify assets into Healthy, Expiring Soon (≤90 days), Expired / EoL, or At Risk (BIOS ≥3 years old or SMART disk failure), filter by status, and export hardware lifecycle CSV reports.',
  },
  {
    term: 'Dark-Room / NOC Wallboard Mode',
    category: 'Compliance & Statuses',
    summary: 'Full-screen high-contrast dark slate display mode launched from Overview → NOC Wallboard for operations monitors.',
    details: 'Shows a live clock, configurable 30s / 60s / Off auto-refresh timer, Fullscreen toggle, live fleet compliance %, active rollout health, site compliance matrix, top critical/KEV gaps, and hardware/warranty alerts. Press Esc or click Exit Wallboard to return to the console.',
  },
  {
    term: 'Logs & Audit Module (SHA-256 Chain, Activity Logs & Remote PC Logs)',
    category: 'Deployment & Governance',
    summary: 'Unified observability and tamper-evident auditing center under Logs & Audit in the main navigation.',
    details: 'Consolidates Audit Trail (SHA-256 cryptographic hash-chained events with live integrity verification), Activity & System Logs (persistent daily JSONL capture of every scan, download, install, API request, and security denial), Remote PC Logs (per-endpoint execution transcripts), and Compliance Reports.',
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
      definition: 'A Credential Profile stores encrypted access details (such as Domain User / Password, WinRM, SSH keys, or SNMPv3) inside SeefPatchPulse’s central SQLite database using AES-256-GCM encryption (with master encryption keys stored separately) so scans can query devices securely.',
      whyItMatters: 'Without a credential bound to an asset or AD scan, SeefPatchPulse can only check basic TCP port reachability. Credentials let it authenticate to read OS build numbers, installed applications, and patch history.',
      steps: [
        { action: 'Open Settings → Credentials → New Credential Profile (or skip for now)', detail: 'New profiles default to "Domain User / Password (Recommended for Windows)". Click "More connection types (7)" only if you need WinRM / Kerberos, AD / LDAP Bind, SSH Ed25519, or SNMPv3. If you skip Step 2 in the Setup Wizard, scans stay blocked (CREDENTIALS_REQUIRED) with a compact "Creds pending" link tucked in the sidebar/header that returns you to your scan view once saved.' },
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
        { action: 'Open Startup Wizard, Overview "Discover assets", or Assets → CIDR / Domain Scan', detail: 'When no endpoints exist yet, Overview shows a "Discover assets" button straight into discovery. In the 3-step Startup Wizard, add manual devices by IP or endpoint name (comma-separated supported), run a full-range CIDR sweep, or jump to AD Domain Scan—with live progress %, counts, and a Stop button. Discovery is optional: click Finish Setup anytime (even with zero devices found) to go straight to Endpoints.' },
        { action: 'Run the scan (optionally auto-add new devices)', detail: 'Click "Run CIDR Scan" to preview discovered computers with live progress on screen and choose which to import — or check "Auto-add new devices" to enroll newly found Windows hosts directly into Endpoints. Every scan runs only when triggered on screen.' },
        { action: 'Import selected hosts to Endpoints (without extra scan)', detail: 'In Domain/CIDR Scan, select endpoints and click "Import Selected" to enroll them with the selected credential and mark reachability/login status — without starting extra automatic scans.' },
      ],
      keyOutputs: [
        'Devices appear in Endpoints with the selected or default vaulted credential bound',
        'Unreachable devices or failed logins are flagged immediately for review',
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
      definition: 'An Inventory Scan connects to each registered asset without modifying it to collect its exact OS/firmware version, hardware specs, and full list of installed software, packages, and hotfixes.',
      whyItMatters: 'Adding a device via CIDR/AD only gives its name and IP. SeefPatchPulse collects real installed packages, drivers, KBs, and OS build details—showing honest status and fix steps if WinRM/CIM/connector access is unavailable.',
      steps: [
        { action: 'Verify credentials or connector assignment', detail: 'Remote Windows devices automatically use WinRM (5985/5986) or CIM/DCOM even when a Domain User / Password profile uses port 445. On Linux servers, pair a Windows On-Premises Connector for full Windows inventory.' },
        { action: 'Select devices & run a Targeted or Full Scan', detail: 'In Endpoints, check one or more devices and click "Scan" (or open its dropdown) to pick Full Deep Scan, Quick Reachability, Hardware & Drivers, Installed Software & KBs, Pending Windows Updates, or Compliance Only — or scan from inside a single device drawer. Clicking Scan with no devices selected prompts you to select devices first.' },
        { action: 'Inspect collected software, patches & hardware lifecycle', detail: 'Inside any device drawer, open "Hardware & Drivers", "Software", and "Installed Patches", or record Purchase / Warranty End / OS EoL dates under "Overview" to track aging, BIOS age, and SMART disk health in Endpoints → Hardware & Warranty.' },
      ],
      keyOutputs: [
        'Real OS/firmware, hardware, BIOS, driver, SMART health, and KB data (never placeholder specs)',
        'Complete Software Catalog across HKLM/HKCU/HKU Registry, Store/Appx, winget, dpkg, rpm, and hotfixes',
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
        { action: 'Run Threat Check from Overview (or sync in Patches)', detail: 'Click "Run Threat Check" on Overview to sync CISA KEV, MSRC, EPSS, and CVSS feeds and refresh matches against collected inventory without sweeping devices, or click "Sync Threat Feeds" inside Patches.' },
        { action: 'Optionally import custom vendor advisories', detail: 'Use "Import Advisory" for internal applications, network appliance firmware, or vendor-specific bulletins not covered by public feeds.' },
      ],
      keyOutputs: [
        'Live Windows Update / WinGet findings and threat feeds populate the Advisory Catalog automatically',
        'Required Patches ("Collect Required Patches") and Device Drawer "Download Missing" enable right after scanning',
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
        { action: 'Option A — Overview queue ("By Update" / "By Device") or NOC Wallboard', detail: 'In Overview → What needs attention, switch between "By Update" and "By Device", or open "NOC Wallboard" for a full-screen dark-slate monitor view of KPIs, site compliance, and hardware/warranty alerts. Empty secondary tabs hide automatically until they have items.' },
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
      title: 'Stage & Deploy Updates',
      shortTitle: 'Deploy Updates',
      Icon: GitBranch,
      definition: 'Stage SHA-256 verified installers under Patches → Storage & Sources and deploy updates directly to all eligible devices or a selected subset — no mode lock to unlock first.',
      whyItMatters: 'You can prepare downloads and inspect devices freely, while every install, uninstall, deployment, or rollback prompts for credentials and records a complete audit trail.',
      steps: [
        { action: 'Review policy safeguards & impact estimates before scheduling', detail: 'Under Settings → Policy & Safety, enable Windows System Restore checkpoints, 1-reboot BitLocker suspension for BIOS/firmware updates, and default Post-Patch Reboot policy. When opening an update or scheduling a deployment, review the Patch Impact & Reboot Estimate (transfer size, duration, reboot waves, and safety warnings) first.' },
        { action: 'Stage OS patches and drivers separately (with existing-file pre-check)', detail: 'In a device’s Updates tab or under Patches, OS Patches and Drivers show item sizes plus total size on top and download separately with an inline progress bar. Before downloading, SeefPatchPulse checks local storage for existing files and disables the download button once everything in that category is stored.' },
        { action: 'Deploy from local storage & orchestrate post-patch reboots', detail: 'The Patch button only activates after an update’s verified file is stored locally (never online). Click Deploy Update, confirm credentials in the popup so endpoints install from local storage and record restore-point/BitLocker safeguards, and when endpoints report Reboot required, launch Staggered, Immediate, or Verify-Only reboot orchestration directly from Deployment Details.' },
      ],
      keyOutputs: [
        'Change-controlled rollouts with pre-update backups and audit trail',
        'Post-deployment verification confirming devices reach Compliant status',
      ],
      completed: workspace.deployments.length > 0,
      statusSummary: workspace.deployments.length > 0 ? `${workspace.deployments.length} rollout(s) recorded` : 'Ready to deploy · credentials prompted on changes',
      actions: [
        { label: 'Go to Deployments', view: 'deployments', primary: true },
        { label: 'Open Logs & Audit', view: 'logs-audit' },
        { label: 'Open Settings', view: 'settings' },
      ],
    },
  ];
}
