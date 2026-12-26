import {
  ArrowRight,
  BookOpen,
  GitBranch,
  HardDrive,
  LayoutDashboard,
  LayoutGrid,
  Package,
  PackageCheck,
  RefreshCw,
  ScrollText,
  Search,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import type React from 'react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { Asset, Deployment, UpdateItem } from '../../../shared/types/index.ts';
import type { WorkspacePayload } from '../../api.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import type { WorkspaceViewMode } from '../dashboard/layouts/layoutMetrics.ts';
import { LiveComplianceRing } from '../dashboard/layouts/LayoutVisuals.tsx';

interface SearchResultItem {
  id: string;
  group: 'Quick Actions' | 'Devices' | 'Missing & Advisories' | 'Installed Apps' | 'Rollouts' | 'Pages';
  title: string;
  subtitle: string;
  shortcut?: string;
  Icon: React.ComponentType<{ className?: string }>;
  preview:
    | { kind: 'fleet' }
    | { kind: 'asset'; asset: Asset }
    | { kind: 'update'; update: UpdateItem }
    | { kind: 'deployment'; deployment: Deployment }
    | { kind: 'action'; heading: string; body: string; cta: string };
  onSelect: () => void;
}

export function GlobalSearchModal({
  open,
  workspace,
  onClose,
  onNavigate,
  onSelectAsset,
  onSelectUpdate,
  onSelectDeployment,
  onSyncFeeds,
  onSwitchViewMode,
}: {
  open: boolean;
  workspace: WorkspacePayload;
  onClose: () => void;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectDeployment: (dep: Deployment) => void;
  onSyncFeeds?: () => void;
  onSwitchViewMode?: (mode: WorkspaceViewMode) => void;
}) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setActiveIndex(0);
    const id = window.setTimeout(() => inputRef.current?.focus(), 20);
    return () => window.clearTimeout(id);
  }, [open]);

  const pageItems = useMemo<SearchResultItem[]>(() => {
    const actions: SearchResultItem[] = [];
    if (onSyncFeeds) {
      actions.push({
        id: 'act-threat-check',
        group: 'Quick Actions',
        title: 'Run Threat Check',
        subtitle: 'Sync feeds & refresh compliance without sweeping devices',
        shortcut: '↵',
        Icon: RefreshCw,
        preview: {
          kind: 'action',
          heading: 'Run Threat Check',
          body: 'Pulls latest vulnerability intelligence and recalculates compliance across existing inventory without running heavy endpoint sweeps.',
          cta: 'Run Threat Check ↵',
        },
        onSelect: () => onSyncFeeds(),
      });
    }
    if (onSwitchViewMode) {
      const views: Array<[WorkspaceViewMode, string, string]> = [
        ['bento-hub', 'Switch Overview to Bento Hub', 'Compliance ring, trend chart & expandable rows'],
        ['split-inspector', 'Switch Overview to Split Inspector', 'Device inbox queue with live right-hand panel'],
        ['action-deck', 'Switch Overview to Action Deck', '3 simple priority steps to up-to-date'],
        ['fleet-map', 'Switch Overview to Fleet Map', 'Interactive site cluster status tiles'],
        ['swiss-editorial', 'Switch Overview to Swiss Editorial', 'Bold compliance metric & 5-stage pipeline'],
      ];
      for (const [id, title, subtitle] of views) {
        actions.push({
          id: `view-${id}`,
          group: 'Quick Actions',
          title,
          subtitle,
          Icon: LayoutGrid,
          preview: {
            kind: 'action',
            heading: title,
            body: subtitle,
            cta: 'Switch Layout ↵',
          },
          onSelect: () => {
            onNavigate('dashboard');
            onSwitchViewMode(id);
          },
        });
      }
    }

    const pages: SearchResultItem[] = [
      { id: 'nav-overview', group: 'Pages', title: 'Overview', subtitle: 'Health summary, overdue fixes & Run Threat Check', Icon: LayoutDashboard, preview: { kind: 'fleet' }, onSelect: () => onNavigate('dashboard') },
      { id: 'nav-assets', group: 'Pages', title: 'Endpoints', subtitle: 'All computers, servers, groups & selected-only scanning', Icon: HardDrive, preview: { kind: 'action', heading: 'Endpoints Inventory', body: 'Browse devices, filter groups, and select specific endpoints for targeted scans.', cta: 'Open Endpoints ↵' }, onSelect: () => onNavigate('assets') },
      { id: 'nav-domain', group: 'Pages', title: 'Active Directory Scan', subtitle: 'Find computers in your Windows domain', Icon: HardDrive, preview: { kind: 'action', heading: 'Active Directory Discovery', body: 'Find domain computers and import them cleanly without automatic post-import scans.', cta: 'Open AD Scan ↵' }, onSelect: () => onNavigate('domain-scan') },
      { id: 'nav-patches', group: 'Pages', title: 'Patches · Missing & Priority', subtitle: 'Highest-risk missing fixes & safe install order', Icon: PackageCheck, preview: { kind: 'action', heading: 'Patches & Priority', body: 'Review missing Windows KBs, drivers, firmware, and safe phased install sequence.', cta: 'Open Patches ↵' }, onSelect: () => onNavigate('updates') },
      { id: 'nav-deployments', group: 'Pages', title: 'Deployments', subtitle: 'Deploy updates to devices & retry failed jobs', Icon: GitBranch, preview: { kind: 'action', heading: 'Deployments & Rollouts', body: 'Schedule updates, run pre-flight checks, and retry failed targets only.', cta: 'Open Deployments ↵' }, onSelect: () => onNavigate('deployments') },
      { id: 'nav-logs-audit', group: 'Pages', title: 'Logs & Audit · Audit Trail', subtitle: 'SHA-256 tamper-evident audit ledger & verification', Icon: ScrollText, preview: { kind: 'action', heading: 'Audit Trail', body: 'Inspect every configuration, scan, credential, security, and rollout event with SHA-256 hash-chain verification.', cta: 'Open Audit Trail ↵' }, onSelect: () => onNavigate('logs-audit', { tab: 'audit' }) },
      { id: 'nav-system-logs', group: 'Pages', title: 'Logs & Audit · Activity & System Logs', subtitle: 'All live tasks, API actions, auth & security events', Icon: ScrollText, preview: { kind: 'action', heading: 'Activity & System Logs', body: 'Search persistent daily logs of every scan, download, install, API request, and security refusal.', cta: 'Open Activity Logs ↵' }, onSelect: () => onNavigate('logs-audit', { tab: 'activity' }) },
      { id: 'nav-remote-logs', group: 'Pages', title: 'Logs & Audit · Remote PC Logs', subtitle: 'Per-device Windows / endpoint execution transcripts', Icon: ScrollText, preview: { kind: 'action', heading: 'Remote PC Logs', body: 'Read or download per-endpoint daily transcripts collected during scans and remote deployments.', cta: 'Open Remote Logs ↵' }, onSelect: () => onNavigate('logs-audit', { tab: 'remote-pc' }) },
      { id: 'nav-reports', group: 'Pages', title: 'Logs & Audit · Compliance Reports', subtitle: 'Compliance summaries & filtered CSV exports', Icon: ScrollText, preview: { kind: 'action', heading: 'Compliance Reports', body: 'Generate executive summaries, asset compliance gaps, and audit-logged CSV exports.', cta: 'Open Reports ↵' }, onSelect: () => onNavigate('reports') },
      { id: 'nav-credentials', group: 'Pages', title: 'Credentials Vault', subtitle: 'Saved logins & passwords for device scans', Icon: Settings, preview: { kind: 'action', heading: 'Credentials Vault', body: 'Manage encrypted logins, test connections, and bind credentials to endpoints.', cta: 'Open Credentials ↵' }, onSelect: () => onNavigate('credentials') },
      { id: 'nav-settings', group: 'Pages', title: 'Settings · Appearance & Policy', subtitle: 'Themes, layouts, backups & safety thresholds', Icon: Settings, preview: { kind: 'action', heading: 'Settings', body: 'Switch between 16 themes, layouts, safety policies, and backups.', cta: 'Open Settings ↵' }, onSelect: () => onNavigate('settings') },
      { id: 'nav-guide', group: 'Pages', title: 'Workflow Guide & Flowchart', subtitle: 'Step-by-step instructions & glossary', Icon: BookOpen, preview: { kind: 'action', heading: 'Workflow Guide', body: 'Interactive walkthrough explaining discovery, scanning, patching, and recovery.', cta: 'Open Guide ↵' }, onSelect: () => onNavigate('tutorial') },
    ];

    return [...actions, ...pages];
  }, [onNavigate, onSyncFeeds, onSwitchViewMode]);

  const uniqueApps = useMemo(() => {
    const map = new Map<string, { name: string; version: string; assetIds: Set<string> }>();
    for (const sw of workspace.installedSoftware) {
      const key = sw.name.trim().toLowerCase();
      if (!key) continue;
      const existing = map.get(key);
      if (existing) existing.assetIds.add(sw.assetId);
      else map.set(key, { name: sw.name, version: sw.version, assetIds: new Set([sw.assetId]) });
    }
    return Array.from(map.values());
  }, [workspace.installedSoftware]);

  const results = useMemo<SearchResultItem[]>(() => {
    const q = query.trim().toLowerCase();
    if (!q) {
      return [
        ...pageItems.slice(0, 6),
        ...workspace.assets.slice(0, 4).map<SearchResultItem>((a) => ({
          id: `asset-${a.id}`,
          group: 'Devices',
          title: a.hostname,
          subtitle: `${a.ipAddresses[0] || a.assetType} · ${a.site} · ${a.connectorHealth}`,
          Icon: HardDrive,
          preview: { kind: 'asset', asset: a },
          onSelect: () => onSelectAsset(a),
        })),
      ];
    }

    const out: SearchResultItem[] = [];

    for (const a of workspace.assets) {
      const hay = `${a.hostname} ${a.ipAddresses.join(' ')} ${a.site} ${a.groupTag || ''} ${a.osOrFirmwareVersion} ${a.assetType}`.toLowerCase();
      if (hay.includes(q)) {
        out.push({
          id: `asset-${a.id}`,
          group: 'Devices',
          title: a.hostname,
          subtitle: `${a.ipAddresses[0] || a.assetType} · ${a.site} · ${a.osOrFirmwareVersion}`,
          Icon: HardDrive,
          preview: { kind: 'asset', asset: a },
          onSelect: () => onSelectAsset(a),
        });
      }
      if (out.length >= 8) break;
    }

    let updateCount = 0;
    for (const u of workspace.updates) {
      const hay = `${u.externalId} ${u.title} ${u.vendor} ${(u.cves || []).join(' ')}`.toLowerCase();
      if (hay.includes(q)) {
        out.push({
          id: `upd-${u.id}`,
          group: 'Missing & Advisories',
          title: `${u.externalId} — ${u.title}`,
          subtitle: `${u.severity}${u.knownExploited ? ' · Actively exploited' : ''} · ${u.vendor}`,
          Icon: PackageCheck,
          preview: { kind: 'update', update: u },
          onSelect: () => onSelectUpdate(u),
        });
        if (++updateCount >= 6) break;
      }
    }

    let appCount = 0;
    for (const app of uniqueApps) {
      if (app.name.toLowerCase().includes(q)) {
        const firstAsset = workspace.assets.find((a) => app.assetIds.has(a.id));
        out.push({
          id: `app-${app.name}`,
          group: 'Installed Apps',
          title: app.name,
          subtitle: `Installed on ${app.assetIds.size} device${app.assetIds.size === 1 ? '' : 's'} (e.g., v${app.version})`,
          Icon: Package,
          preview: {
            kind: 'action',
            heading: app.name,
            body: `Detected version v${app.version} across ${app.assetIds.size} device${app.assetIds.size === 1 ? '' : 's'}.`,
            cta: 'Inspect Device ↵',
          },
          onSelect: () => {
            if (firstAsset) onSelectAsset(firstAsset);
            else onNavigate('assets');
          },
        });
        if (++appCount >= 5) break;
      }
    }

    let depCount = 0;
    for (const d of workspace.deployments) {
      if (`${d.name} ${d.status}`.toLowerCase().includes(q)) {
        out.push({
          id: `dep-${d.id}`,
          group: 'Rollouts',
          title: d.name,
          subtitle: `${d.status} · ${d.successCount} ok · ${d.failureCount} failed`,
          Icon: GitBranch,
          preview: { kind: 'deployment', deployment: d },
          onSelect: () => onSelectDeployment(d),
        });
        if (++depCount >= 4) break;
      }
    }

    for (const p of pageItems) {
      if (`${p.title} ${p.subtitle}`.toLowerCase().includes(q)) {
        out.push(p);
      }
    }

    return out;
  }, [query, pageItems, workspace.assets, workspace.updates, workspace.deployments, uniqueApps, onSelectAsset, onSelectUpdate, onSelectDeployment, onNavigate]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query]);

  if (!open) return null;

  const activeItem = results[activeIndex] ?? null;
  const grouped = new Map<SearchResultItem['group'], Array<{ item: SearchResultItem; idx: number }>>();
  results.forEach((item, idx) => {
    const list = grouped.get(item.group) ?? [];
    list.push({ item, idx });
    grouped.set(item.group, list);
  });

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onClose();
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      setActiveIndex((prev) => (results.length ? (prev + 1) % results.length : 0));
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setActiveIndex((prev) => (results.length ? (prev - 1 + results.length) % results.length : 0));
    } else if (e.key === 'Enter' && activeItem) {
      e.preventDefault();
      activeItem.onSelect();
      onClose();
    }
  };

  const openForAsset = (assetId: string) =>
    workspace.assetUpdates.filter(
      (au) =>
        au.assetId === assetId &&
        ['Pending', 'Approved', 'Scheduled', 'Reboot required', 'Failed'].includes(au.status)
    ).length;

  const failedHostsCount = workspace.assets.filter(
    (a) => a.connectorHealth === 'Unreachable' || Boolean(a.discoveryError)
  ).length;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Spotlight command console"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-[65] flex items-start justify-center bg-slate-950/55 backdrop-blur-sm pt-[6vh] sm:pt-[10vh] px-2 sm:px-4"
    >
      <div
        onKeyDown={handleKeyDown}
        className="w-full max-w-3xl rounded-2xl border border-[var(--pp-border)] pp-surface-glass overflow-hidden flex flex-col max-h-[82dvh] sm:max-h-[72dvh]"
      >
        <div className="flex items-center gap-2.5 px-4 py-3.5 border-b border-[var(--pp-border)]">
          <Search className="w-4 h-4 text-[var(--pp-text-muted)] shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search PCs, KBs, apps, rollouts, or switch workspace layout…"
            aria-label="Search across SeefPatchPulse"
            className="flex-1 text-sm text-[var(--pp-text)] placeholder:text-[var(--pp-text-subtle)] focus:outline-none bg-transparent"
          />
          <kbd className="hidden sm:inline rounded border border-[var(--pp-border)] bg-[var(--pp-surface)] px-1.5 py-0.5 text-[10px] font-mono text-[var(--pp-text-muted)]">
            Esc
          </kbd>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close spotlight console"
            className="p-1 rounded-md text-[var(--pp-text-muted)] hover:text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 min-h-0 grid grid-cols-1 md:grid-cols-12 divide-y md:divide-y-0 md:divide-x divide-[var(--pp-border)] overflow-hidden">
          {/* Left Command List */}
          <div className="md:col-span-7 overflow-y-auto p-2 space-y-2">
            {results.length === 0 ? (
              <div className="py-12 text-center text-xs text-[var(--pp-text-muted)]">
                No matching devices, fixes, apps, or commands for &ldquo;{query}&rdquo;.
              </div>
            ) : (
              Array.from(grouped.entries()).map(([group, entries]) => (
                <div key={group} className="space-y-0.5">
                  <div className="px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--pp-text-muted)]">
                    {group}
                  </div>
                  {entries.map(({ item, idx }) => {
                    const selected = idx === activeIndex;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        aria-current={selected ? 'true' : undefined}
                        onMouseEnter={() => setActiveIndex(idx)}
                        onClick={() => {
                          item.onSelect();
                          onClose();
                        }}
                        className={`w-full flex items-center justify-between gap-3 px-2.5 py-2 rounded-lg text-left transition-colors ${
                          selected
                            ? 'bg-[var(--nw-accent)] text-[var(--nw-accent-fg)]'
                            : 'text-[var(--pp-text)] hover:bg-[var(--pp-surface-hover)]'
                        }`}
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          <item.Icon
                            className={`w-4 h-4 shrink-0 ${
                              selected ? 'opacity-95' : 'text-[var(--pp-text-muted)]'
                            }`}
                          />
                          <div className="min-w-0">
                            <div className="text-xs font-semibold truncate">{item.title}</div>
                            <div
                              className={`text-[11px] truncate ${
                                selected ? 'opacity-85' : 'text-[var(--pp-text-muted)]'
                              }`}
                            >
                              {item.subtitle}
                            </div>
                          </div>
                        </div>
                        {item.shortcut ? (
                          <kbd
                            className={`rounded px-1.5 py-0.5 text-[10px] font-mono shrink-0 ${
                              selected
                                ? 'bg-black/20 text-inherit'
                                : 'border border-[var(--pp-border)] bg-[var(--pp-surface-muted)] text-[var(--pp-text-muted)]'
                            }`}
                          >
                            {item.shortcut}
                          </kbd>
                        ) : (
                          <ArrowRight
                            className={`w-3.5 h-3.5 shrink-0 ${selected ? 'opacity-95' : 'opacity-30'}`}
                          />
                        )}
                      </button>
                    );
                  })}
                </div>
              ))
            )}
          </div>

          {/* Right Live Preview Pane */}
          <div className="hidden md:flex md:col-span-5 flex-col justify-between p-4 bg-[var(--pp-surface-muted)]">
            {activeItem ? (
              <div className="space-y-4">
                {activeItem.preview.kind === 'fleet' && (
                  <>
                    <div className="text-xs font-semibold text-[var(--pp-text-muted)]">
                      Live Fleet Snapshot
                    </div>
                    <div className="flex items-center gap-4">
                      <LiveComplianceRing
                        value={Math.round(workspace.summary.overallCompliancePercent)}
                        size={82}
                        stroke={8}
                      />
                      <div className="space-y-1 text-xs tabular-nums">
                        <div className="font-bold text-[var(--pp-text)]">
                          {workspace.assets.length} endpoint{workspace.assets.length === 1 ? '' : 's'}
                        </div>
                        <div className={failedHostsCount > 0 ? 'text-red-500 font-medium' : 'text-emerald-500'}>
                          {failedHostsCount > 0 ? `${failedHostsCount} login issue(s)` : 'Logins healthy'}
                        </div>
                        <div className="text-[var(--pp-text-muted)]">
                          {workspace.summary.failedDeployments.length} failed rollout(s)
                        </div>
                      </div>
                    </div>
                  </>
                )}

                {activeItem.preview.kind === 'asset' && (() => {
                  const a = activeItem.preview.asset;
                  const openCount = openForAsset(a.id);
                  return (
                    <div className="space-y-3">
                      <div>
                        <div className="text-[11px] font-semibold text-[var(--pp-text-muted)]">
                          Endpoint Preview
                        </div>
                        <div className="font-display text-base font-bold text-[var(--pp-text)] truncate">
                          {a.hostname}
                        </div>
                        <div className="text-[11px] font-mono text-[var(--pp-text-muted)]">
                          {a.ipAddresses[0] || 'No IP'} · {a.site || 'Default'}
                        </div>
                      </div>
                      <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-3 space-y-1.5 text-xs">
                        <div className="flex justify-between">
                          <span className="text-[var(--pp-text-muted)]">OS</span>
                          <span className="font-medium text-[var(--pp-text)] truncate max-w-[160px]">{a.osOrFirmwareVersion}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-[var(--pp-text-muted)]">Open updates</span>
                          <span className="font-bold tabular-nums text-[var(--pp-text)]">{openCount}</span>
                        </div>
                        <div className="flex justify-between">
                          <span className="text-[var(--pp-text-muted)]">Health</span>
                          <span className={a.connectorHealth === 'Unreachable' ? 'text-red-500 font-semibold' : 'text-emerald-500 font-semibold'}>
                            {a.connectorHealth}
                          </span>
                        </div>
                      </div>
                      {a.discoveryError && (
                        <div className="rounded-lg border border-red-300 bg-red-50 px-2.5 py-2 text-[11px] text-red-950 flex items-start gap-1.5">
                          <ShieldAlert className="w-3.5 h-3.5 text-red-600 shrink-0 mt-0.5" />
                          <span>{a.discoveryError}</span>
                        </div>
                      )}
                    </div>
                  );
                })()}

                {activeItem.preview.kind === 'update' && (() => {
                  const u = activeItem.preview.update;
                  return (
                    <div className="space-y-2.5">
                      <div className="text-[11px] font-mono font-semibold text-[var(--nw-accent-text)]">
                        {u.externalId} · {u.severity}
                      </div>
                      <div className="font-display text-sm font-bold text-[var(--pp-text)] leading-snug">
                        {u.title}
                      </div>
                      <div className="text-[11px] text-[var(--pp-text-muted)]">
                        {u.vendor}
                        {u.knownExploited ? ' · Actively exploited' : ''}
                      </div>
                    </div>
                  );
                })()}

                {activeItem.preview.kind === 'deployment' && (() => {
                  const d = activeItem.preview.deployment;
                  return (
                    <div className="space-y-3">
                      <div>
                        <div className="text-[11px] font-semibold text-[var(--pp-text-muted)]">{d.status}</div>
                        <div className="font-display text-sm font-bold text-[var(--pp-text)]">{d.name}</div>
                      </div>
                      <div className="grid grid-cols-2 gap-2 text-center text-xs tabular-nums">
                        <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-2">
                          <div className="text-[10px] text-[var(--pp-text-muted)]">Succeeded</div>
                          <div className="font-bold text-emerald-500">{d.successCount}</div>
                        </div>
                        <div className="rounded-lg border border-[var(--pp-border)] bg-[var(--pp-surface)] p-2">
                          <div className="text-[10px] text-[var(--pp-text-muted)]">Failed</div>
                          <div className="font-bold text-red-500">{d.failureCount}</div>
                        </div>
                      </div>
                    </div>
                  );
                })()}

                {activeItem.preview.kind === 'action' && (
                  <div className="space-y-2">
                    <div className="text-[11px] font-semibold text-[var(--nw-accent-text)]">
                      Preview
                    </div>
                    <div className="font-display text-sm font-bold text-[var(--pp-text)]">
                      {activeItem.preview.heading}
                    </div>
                    <p className="text-xs leading-relaxed text-[var(--pp-text-muted)]">
                      {activeItem.preview.body}
                    </p>
                  </div>
                )}
              </div>
            ) : (
              <div className="text-xs text-[var(--pp-text-muted)]">
                Select any command or device to preview details.
              </div>
            )}

            {activeItem && (
              <button
                type="button"
                onClick={() => {
                  activeItem.onSelect();
                  onClose();
                }}
                className="w-full py-2 px-3 rounded-lg pp-accent-fill text-xs font-semibold flex items-center justify-center gap-1.5"
              >
                <span>
                  {activeItem.preview.kind === 'action' ? activeItem.preview.cta : 'Open Selected ↵'}
                </span>
              </button>
            )}
          </div>
        </div>

        <div className="px-4 py-2 border-t border-[var(--pp-border)] bg-[var(--pp-surface-muted)] flex items-center justify-between text-[11px] text-[var(--pp-text-muted)]">
          <span>↑ ↓ Navigate · ↵ Open · Esc Close</span>
          <span className="hidden sm:inline">Selected-only scans · Zero post-import sweeps</span>
        </div>
      </div>
    </div>
  );
}
