import { Download, Search, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import type {
  Asset,
  Criticality,
  EnvironmentType,
  InstalledSoftware,
  SoftwareSourceCategory,
} from '../../shared/types.ts';
import {
  getProtectedPackageReason,
  getUninstallCommandPreview,
} from '../../shared/uninstall.ts';

export { AssetHardwareTab } from './AssetHardwareTab.tsx';

export function AssetSoftwareTab({
  asset,
  software,
  canUninstall = false,
  onUninstallSoftware,
}: {
  asset: Asset;
  software: InstalledSoftware[];
  canUninstall?: boolean;
  onUninstallSoftware?: (sw: InstalledSoftware, reason: string) => Promise<void>;
}) {
  const [query, setQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<'ALL' | SoftwareSourceCategory>('ALL');
  const [confirmTarget, setConfirmTarget] = useState<InstalledSoftware | null>(null);
  const [uninstallReason, setUninstallReason] = useState('');
  const [uninstalling, setUninstalling] = useState(false);

  const counts = useMemo(() => {
    const map: Record<string, number> = {
      ALL: software.length,
      Registry: 0,
      'Package Manager': 0,
      'On-Device': 0,
      Runtime: 0,
    };
    for (const s of software) {
      const cat = s.sourceCategory || 'On-Device';
      map[cat] = (map[cat] || 0) + 1;
    }
    return map;
  }, [software]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return software
      .filter((s) => {
        const cat = s.sourceCategory || 'On-Device';
        if (sourceFilter !== 'ALL' && cat !== sourceFilter) return false;
        if (
          q &&
          !s.name.toLowerCase().includes(q) &&
          !s.version.toLowerCase().includes(q) &&
          !s.vendor.toLowerCase().includes(q) &&
          !s.source.toLowerCase().includes(q) &&
          !(s.installPath || '').toLowerCase().includes(q)
        ) {
          return false;
        }
        return true;
      })
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [software, query, sourceFilter]);

  const exportCsv = () => {
    const esc = (v: unknown) => {
      let s = String(v ?? '');
      if (/^[=+\-@\t\r]/.test(s)) {
        s = `'${s}`;
      }
      return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const headers = ['Name', 'Version', 'Vendor / Publisher', 'Category', 'Source', 'Arch', 'Size (MB)', 'Install Path'];
    const lines = [
      headers.join(','),
      ...filtered.map((s) =>
        [
          s.name,
          s.version,
          s.vendor,
          s.sourceCategory || 'On-Device',
          s.source,
          s.architecture || '',
          s.sizeMb ?? '',
          s.installPath || '',
        ]
          .map(esc)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${asset.hostname}-software-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="space-y-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(['ALL', 'Registry', 'Package Manager', 'On-Device', 'Runtime'] as const).map((cat) => (
            <button
              key={cat}
              onClick={() => setSourceFilter(cat)}
              className={`px-2.5 py-1 rounded border text-[11px] font-medium ${
                sourceFilter === cat
                  ? 'border-blue-600 bg-blue-50 text-blue-800'
                  : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
              }`}
            >
              {cat === 'ALL' ? 'All Sources' : cat} ({counts[cat] || 0})
            </button>
          ))}
        </div>
        <button
          disabled={filtered.length === 0}
          onClick={exportCsv}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-45"
        >
          <Download className="w-3 h-3" />
          <span>Export CSV</span>
        </button>
      </div>

      <div className="relative">
        <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2" />
        <input
          type="text"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search software name, exact version, publisher, source, or install path..."
          className="w-full pl-9 pr-3 py-1.5 rounded-lg border border-slate-300"
        />
      </div>

      <div className="border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto max-h-[52vh]">
          <table className="w-full text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600 sticky top-0">
              <tr>
                <th className="px-3 py-2 font-medium">Software / Package</th>
                <th className="px-3 py-2 font-medium">Exact Version</th>
                <th className="px-3 py-2 font-medium">Source</th>
                <th className="px-3 py-2 font-medium">Publisher</th>
                {onUninstallSoftware && (
                  <th className="px-3 py-2 font-medium text-right">Action</th>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td
                    colSpan={onUninstallSoftware ? 5 : 4}
                    className="px-4 py-8 text-center text-slate-500"
                  >
                    No matching software entries collected for this filter.
                  </td>
                </tr>
              ) : (
                filtered.map((sw) => {
                  const protectedReason = getProtectedPackageReason(sw.name);
                  return (
                    <tr key={sw.id} className="hover:bg-slate-50">
                      <td className="px-3 py-2 align-top">
                        <div className="font-medium text-slate-900">{sw.name}</div>
                        {sw.installPath && (
                          <div className="font-mono text-[10px] text-slate-500 truncate max-w-[220px]">
                            {sw.installPath}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2 align-top font-mono text-[11px] text-slate-900 tabular-nums whitespace-nowrap">
                        <div>{sw.version}</div>
                        <div className="text-[10px] text-slate-500">
                          {sw.architecture || ''}
                          {sw.architecture && sw.sizeMb ? ' · ' : ''}
                          {sw.sizeMb ? `${sw.sizeMb} MB` : ''}
                        </div>
                      </td>
                      <td className="px-3 py-2 align-top">
                        <span className="inline-flex rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] font-medium text-slate-700 whitespace-nowrap">
                          {sw.sourceCategory || 'On-Device'}
                        </span>
                        <div className="font-mono text-[10px] text-slate-500 mt-0.5">
                          {sw.source}
                        </div>
                      </td>
                      <td className="px-3 py-2 align-top text-[11px] text-slate-600">
                        {sw.vendor}
                      </td>
                      {onUninstallSoftware && (
                        <td className="px-3 py-2 align-top text-right whitespace-nowrap">
                          {protectedReason ? (
                            <span
                              title={protectedReason}
                              className="text-[10px] text-slate-400"
                            >
                              Protected
                            </span>
                          ) : !canUninstall ? (
                            <span
                              title="Switch off Read-Only Inventory Mode in Settings to uninstall software"
                              className="text-[10px] text-slate-400"
                            >
                              Read-Only
                            </span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => {
                                setConfirmTarget(sw);
                                setUninstallReason(`Uninstall ${sw.name} (${sw.version}) from ${asset.hostname}`);
                              }}
                              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-red-200 bg-white text-red-700 hover:bg-red-50 text-[11px] font-medium"
                            >
                              <Trash2 className="w-3 h-3" />
                              <span>Uninstall</span>
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {confirmTarget && onUninstallSoftware && (
        <div className="rounded-lg border border-red-200 bg-red-50/70 p-3.5 space-y-2.5 text-xs">
          <div className="font-semibold text-red-950">
            Confirm Uninstall: {confirmTarget.name} ({confirmTarget.version}) on {asset.hostname}
          </div>
          <div className="font-mono text-[11px] text-slate-800 bg-white border border-red-200 rounded px-2.5 py-1.5">
            {getUninstallCommandPreview(
              asset,
              confirmTarget.name,
              confirmTarget.sourceCategory
            )}
          </div>
          <input
            value={uninstallReason}
            onChange={(e) => setUninstallReason(e.target.value)}
            placeholder="Reason for removal..."
            className="w-full rounded border border-red-200 bg-white px-2.5 py-1.5"
          />
          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setConfirmTarget(null)}
              className="px-2.5 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={uninstalling || !uninstallReason.trim()}
              onClick={async () => {
                setUninstalling(true);
                try {
                  await onUninstallSoftware(confirmTarget, uninstallReason.trim());
                  setConfirmTarget(null);
                } finally {
                  setUninstalling(false);
                }
              }}
              className="px-3 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800 disabled:opacity-45"
            >
              {uninstalling ? 'Removing...' : 'Confirm Uninstall'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export function AssetMetadataEditor({
  asset,
  existingGroups,
  onSave,
}: {
  asset: Asset;
  existingGroups: string[];
  onSave: (patch: {
    groupTag?: string;
    site?: string;
    department?: string;
    owner?: string;
    environment?: EnvironmentType;
    criticality?: Criticality;
    tags?: string[];
    internetFacing?: boolean;
  }) => Promise<void>;
}) {
  const [groupTag, setGroupTag] = useState(asset.groupTag || '');
  const [site, setSite] = useState(asset.site);
  const [department, setDepartment] = useState(asset.department);
  const [owner, setOwner] = useState(asset.owner);
  const [environment, setEnvironment] = useState<EnvironmentType>(asset.environment);
  const [criticality, setCriticality] = useState<Criticality>(asset.criticality);
  const [tagsText, setTagsText] = useState((asset.tags || []).join(', '));
  const [internetFacing, setInternetFacing] = useState(Boolean(asset.internetFacing));
  const [saving, setSaving] = useState(false);

  return (
    <section className="rounded-lg border border-slate-200 p-4 space-y-3 text-xs bg-white">
      <div className="font-semibold text-slate-900">
        Asset Grouping &amp; Classification (Inventory Only)
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Asset Group</label>
          <input
            list="drawer-group-list"
            value={groupTag}
            onChange={(e) => setGroupTag(e.target.value)}
            placeholder="e.g. Finance PCs"
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
          <datalist id="drawer-group-list">
            {existingGroups.map((g) => (
              <option key={g} value={g} />
            ))}
          </datalist>
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Site</label>
          <input
            value={site}
            onChange={(e) => setSite(e.target.value)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Department</label>
          <input
            value={department}
            onChange={(e) => setDepartment(e.target.value)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Owner</label>
          <input
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Environment</label>
          <select
            value={environment}
            onChange={(e) => setEnvironment(e.target.value as EnvironmentType)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5 bg-white"
          >
            <option value="Production">Production</option>
            <option value="Staging">Staging</option>
            <option value="Corporate">Corporate</option>
            <option value="Lab">Lab</option>
          </select>
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Criticality</label>
          <select
            value={criticality}
            onChange={(e) => setCriticality(e.target.value as Criticality)}
            className="w-full rounded border border-slate-300 px-2.5 py-1.5 bg-white"
          >
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>
        </div>
        <div className="sm:col-span-2">
          <label className="block text-[11px] text-slate-500 mb-1">Tags (comma-separated)</label>
          <input
            value={tagsText}
            onChange={(e) => setTagsText(e.target.value)}
            placeholder="e.g. floor-2, finance, windows-11"
            className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono"
          />
        </div>
        <label className="sm:col-span-2 flex items-center gap-2 rounded border border-slate-200 px-2.5 py-2 bg-slate-50 cursor-pointer">
          <input
            type="checkbox"
            checked={internetFacing}
            onChange={(e) => setInternetFacing(e.target.checked)}
          />
          <span className="text-slate-800">
            <span className="font-medium">Internet-Facing / DMZ Exposure</span>
            <span className="text-slate-500 ml-1">
              — adds +4 priority risk weight when exposed to open CVEs
            </span>
          </span>
        </label>
      </div>
      <div className="flex justify-end">
        <button
          disabled={saving}
          onClick={async () => {
            setSaving(true);
            try {
              await onSave({
                groupTag: groupTag.trim(),
                site: site.trim(),
                department: department.trim(),
                owner: owner.trim(),
                environment,
                criticality,
                internetFacing,
                tags: tagsText
                  .split(',')
                  .map((t) => t.trim())
                  .filter(Boolean),
              });
            } finally {
              setSaving(false);
            }
          }}
          className="px-3.5 py-1.5 rounded-lg bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-50"
        >
          {saving ? 'Saving...' : 'Save Grouping & Metadata'}
        </button>
      </div>
    </section>
  );
}
