import {
  ArrowRight,
  BookOpen,
  GitBranch,
  HardDrive,
  LayoutDashboard,
  Package,
  PackageCheck,
  Search,
  Settings,
  X,
} from 'lucide-react';
import type React from 'react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { Asset, Deployment, UpdateItem } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';

interface SearchResultItem {
  id: string;
  group: 'Pages & Actions' | 'Devices' | 'Missing & Advisories' | 'Installed Apps' | 'Rollouts';
  title: string;
  subtitle: string;
  Icon: React.ComponentType<{ className?: string }>;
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
}: {
  open: boolean;
  workspace: WorkspacePayload;
  onClose: () => void;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onSelectAsset: (asset: Asset) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onSelectDeployment: (dep: Deployment) => void;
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

  const pageItems = useMemo<SearchResultItem[]>(
    () => [
      { id: 'nav-overview', group: 'Pages & Actions', title: 'Overview', subtitle: 'Health summary, overdue fixes & Run Threat Check', Icon: LayoutDashboard, onSelect: () => onNavigate('dashboard') },
      { id: 'nav-assets', group: 'Pages & Actions', title: 'Endpoints', subtitle: 'All computers, servers, groups & scanning', Icon: HardDrive, onSelect: () => onNavigate('assets') },
      { id: 'nav-domain', group: 'Pages & Actions', title: 'Active Directory Scan', subtitle: 'Find computers in your Windows domain', Icon: HardDrive, onSelect: () => onNavigate('domain-scan') },
      { id: 'nav-cidr', group: 'Pages & Actions', title: 'Network Range Scan', subtitle: 'Sweep an IP address range to find devices', Icon: HardDrive, onSelect: () => onNavigate('domain-scan', { tab: 'cidr' }) },
      { id: 'nav-patches', group: 'Pages & Actions', title: 'Patches · Missing & Priority', subtitle: 'Highest-risk missing fixes & safe install order', Icon: PackageCheck, onSelect: () => onNavigate('updates') },
      { id: 'nav-compliance', group: 'Pages & Actions', title: 'Compliance Matrix', subtitle: 'Check which devices need each update', Icon: PackageCheck, onSelect: () => onNavigate('compliance') },
      { id: 'nav-sources', group: 'Pages & Actions', title: 'Update Sources & Firewall List', subtitle: 'Allowed Microsoft & vendor download links', Icon: PackageCheck, onSelect: () => onNavigate('update-sources') },
      { id: 'nav-deployments', group: 'Pages & Actions', title: 'Deployments', subtitle: 'Deploy updates to devices & retry failed jobs', Icon: GitBranch, onSelect: () => onNavigate('deployments') },
      { id: 'nav-credentials', group: 'Pages & Actions', title: 'Credentials Vault', subtitle: 'Saved logins & passwords for device scans', Icon: Settings, onSelect: () => onNavigate('credentials') },
      { id: 'nav-connectors', group: 'Pages & Actions', title: 'On-Premises Connectors', subtitle: 'Manage private-network scan agents', Icon: Settings, onSelect: () => onNavigate('connectors') },
      { id: 'nav-settings', group: 'Pages & Actions', title: 'Settings · Policy & Safety', subtitle: 'Backups, scan defaults & advanced thresholds', Icon: Settings, onSelect: () => onNavigate('settings') },
      { id: 'nav-audit', group: 'Pages & Actions', title: 'Audit Trail & Reports', subtitle: 'Activity history & CSV exports', Icon: Settings, onSelect: () => onNavigate('reports') },
      { id: 'nav-guide', group: 'Pages & Actions', title: 'Workflow Guide & Flowchart', subtitle: 'Step-by-step instructions & glossary', Icon: BookOpen, onSelect: () => onNavigate('tutorial') },
    ],
    [onNavigate]
  );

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
    } else if (e.key === 'Enter' && results[activeIndex]) {
      e.preventDefault();
      results[activeIndex].onSelect();
      onClose();
    }
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Global search"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-[65] flex items-start justify-center bg-slate-900/45 backdrop-blur-[2px] pt-[6vh] sm:pt-[12vh] px-2 sm:px-4"
    >
      <div
        onKeyDown={handleKeyDown}
        className="w-full max-w-xl rounded-xl border border-slate-200 bg-white shadow-2xl overflow-hidden flex flex-col max-h-[82vh] max-h-[82dvh] sm:max-h-[70dvh]"
      >
        <div className="flex items-center gap-2.5 px-4 py-3 border-b border-slate-200">
          <Search className="w-4 h-4 text-slate-400 shrink-0" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search PCs, IPs, apps, KB/CVE fixes, rollouts, or settings…"
            aria-label="Search across PatchPilot"
            className="flex-1 text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none bg-transparent"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close search"
            className="p-1 rounded-md text-slate-400 hover:text-slate-700 hover:bg-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="overflow-y-auto p-2 space-y-2 flex-1">
          {results.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">
              No matching devices, fixes, apps, or pages for &ldquo;{query}&rdquo;.
            </div>
          ) : (
            Array.from(grouped.entries()).map(([group, entries]) => (
              <div key={group} className="space-y-0.5">
                <div className="px-2.5 py-1 text-[11px] font-medium text-slate-500">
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
                        selected ? 'bg-blue-50 text-blue-950' : 'text-slate-800 hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center gap-2.5 min-w-0">
                        <item.Icon
                          className={`w-4 h-4 shrink-0 ${selected ? 'text-blue-700' : 'text-slate-400'}`}
                        />
                        <div className="min-w-0">
                          <div className="text-xs font-medium truncate">{item.title}</div>
                          <div className="text-[11px] text-slate-500 truncate">{item.subtitle}</div>
                        </div>
                      </div>
                      <ArrowRight
                        className={`w-3.5 h-3.5 shrink-0 ${selected ? 'text-blue-700' : 'text-slate-300'}`}
                      />
                    </button>
                  );
                })}
              </div>
            ))
          )}
        </div>

        <div className="px-4 py-2 border-t border-slate-100 bg-slate-50/70 flex items-center justify-between text-[11px] text-slate-500">
          <span>Use ↑ ↓ arrows and Enter to jump</span>
          <span>Esc to close</span>
        </div>
      </div>
    </div>
  );
}
