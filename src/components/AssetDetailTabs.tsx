import { Cpu, Download, HardDrive, Network, Search } from 'lucide-react';
import React, { useMemo, useState } from 'react';
import type {
  Asset,
  Criticality,
  EnvironmentType,
  InstalledSoftware,
  SoftwareSourceCategory,
} from '../../shared/types.ts';
import { formatShortDate } from './StatusBadge.tsx';

export function AssetHardwareTab({ asset }: { asset: Asset }) {
  const hw = asset.hardware;
  if (!hw) {
    return (
      <div className="rounded-lg border border-slate-200 bg-slate-50 p-6 text-center text-xs text-slate-600 space-y-1">
        <div className="font-semibold text-slate-800">No hardware inventory collected yet</div>
        <p>Click Manual Scan to read CPU, RAM, disk volumes, BIOS, motherboard, and network details.</p>
      </div>
    );
  }

  return (
    <div className="space-y-4 text-xs">
      {/* Processor & Memory */}
      <section className="rounded-lg border border-slate-200 p-4 space-y-3">
        <div className="font-semibold text-slate-900 flex items-center gap-1.5">
          <Cpu className="w-4 h-4 text-blue-700" />
          <span>Processor, Memory &amp; Platform</span>
        </div>
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2.5">
          <div>
            <dt className="text-slate-500">CPU Model</dt>
            <dd className="font-mono text-slate-900 mt-0.5">{hw.cpuModel}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Threads / Clock / Arch</dt>
            <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
              {hw.cpuThreads} threads · {hw.cpuSpeedMhz ? `${hw.cpuSpeedMhz} MHz` : 'N/A'} ·{' '}
              {hw.architecture}
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">Total RAM</dt>
            <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
              {hw.ramTotalGb} GB ({hw.ramTotalMb.toLocaleString()} MB)
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">Uptime / Virtualization</dt>
            <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
              {hw.uptimeHours} hrs · {hw.virtualization || 'Bare Metal / Unknown'}
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">OS Name &amp; Exact Version</dt>
            <dd className="font-mono text-slate-900 mt-0.5">
              {hw.osName} {hw.osVersion}
              {hw.osBuild ? ` (Build ${hw.osBuild})` : ''}
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">Kernel Release</dt>
            <dd className="font-mono text-slate-900 mt-0.5">{hw.kernelVersion}</dd>
          </div>
        </dl>
      </section>

      {/* BIOS & Motherboard */}
      <section className="rounded-lg border border-slate-200 p-4 space-y-3">
        <div className="font-semibold text-slate-900">BIOS / Firmware &amp; System Board</div>
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2.5">
          <div>
            <dt className="text-slate-500">BIOS Vendor / Version</dt>
            <dd className="font-mono text-slate-900 mt-0.5">
              {hw.biosVendor || 'N/A'} · {hw.biosVersion || 'N/A'}
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">BIOS Release Date</dt>
            <dd className="font-mono text-slate-900 mt-0.5">{hw.biosReleaseDate || 'N/A'}</dd>
          </div>
          <div>
            <dt className="text-slate-500">Motherboard</dt>
            <dd className="font-mono text-slate-900 mt-0.5">
              {hw.boardManufacturer || 'N/A'} · {hw.boardProduct || 'N/A'}
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">Serial / System UUID</dt>
            <dd className="font-mono text-slate-900 mt-0.5 break-all">
              {asset.serialNumber}
              {hw.systemUuid ? ` / ${hw.systemUuid}` : ''}
            </dd>
          </div>
        </dl>
      </section>

      {/* Disk Volumes */}
      <section className="rounded-lg border border-slate-200 overflow-hidden">
        <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 font-semibold text-slate-900 flex items-center gap-1.5">
          <HardDrive className="w-4 h-4 text-blue-700" />
          <span>Disk Volumes ({hw.disks.length})</span>
        </div>
        {hw.disks.length === 0 ? (
          <div className="p-4 text-slate-500">No disk volume details reported.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="px-3 py-2 font-medium">Mount / Drive</th>
                  <th className="px-3 py-2 font-medium">Device</th>
                  <th className="px-3 py-2 font-medium text-right">Used</th>
                  <th className="px-3 py-2 font-medium text-right">Free</th>
                  <th className="px-3 py-2 font-medium text-right">Total</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 font-mono text-[11px] tabular-nums">
                {hw.disks.map((d, idx) => (
                  <tr key={`${d.mount}-${idx}`}>
                    <td className="px-3 py-2 font-semibold text-slate-900">{d.mount}</td>
                    <td className="px-3 py-2 text-slate-600">{d.device}</td>
                    <td className="px-3 py-2 text-right text-slate-700">{d.usedGb} GB</td>
                    <td className="px-3 py-2 text-right text-emerald-700">{d.freeGb} GB</td>
                    <td className="px-3 py-2 text-right font-semibold text-slate-900">
                      {d.totalGb} GB
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Network Interfaces */}
      <section className="rounded-lg border border-slate-200 overflow-hidden">
        <div className="px-4 py-2.5 bg-slate-50 border-b border-slate-200 font-semibold text-slate-900 flex items-center gap-1.5">
          <Network className="w-4 h-4 text-blue-700" />
          <span>Network Interfaces ({hw.networkInterfaces.length})</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th className="px-3 py-2 font-medium">Interface</th>
                <th className="px-3 py-2 font-medium">IP Address</th>
                <th className="px-3 py-2 font-medium">MAC</th>
                <th className="px-3 py-2 font-medium">Family</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 font-mono text-[11px] tabular-nums">
              {hw.networkInterfaces.map((n, idx) => (
                <tr key={`${n.name}-${n.ip}-${idx}`}>
                  <td className="px-3 py-2 font-medium text-slate-900">
                    {n.name}
                    {n.internal ? ' (loopback)' : ''}
                  </td>
                  <td className="px-3 py-2 text-slate-800">{n.ip}</td>
                  <td className="px-3 py-2 text-slate-600">{n.mac}</td>
                  <td className="px-3 py-2 text-slate-500">{n.family}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="text-[11px] text-slate-500">
        Collected {formatShortDate(hw.collectedAt)} via {hw.collectionSources.join(' · ')}
      </div>
    </div>
  );
}

export function AssetSoftwareTab({
  asset,
  software,
}: {
  asset: Asset;
  software: InstalledSoftware[];
}) {
  const [query, setQuery] = useState('');
  const [sourceFilter, setSourceFilter] = useState<'ALL' | SoftwareSourceCategory>('ALL');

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
      const s = String(v ?? '');
      return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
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
    a.click();
    URL.revokeObjectURL(url);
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
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-8 text-center text-slate-500">
                    No matching software entries collected for this filter.
                  </td>
                </tr>
              ) : (
                filtered.map((sw) => (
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
                      <div className="font-mono text-[10px] text-slate-500 mt-0.5">{sw.source}</div>
                    </td>
                    <td className="px-3 py-2 align-top text-[11px] text-slate-600">{sw.vendor}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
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
  }) => Promise<void>;
}) {
  const [groupTag, setGroupTag] = useState(asset.groupTag || '');
  const [site, setSite] = useState(asset.site);
  const [department, setDepartment] = useState(asset.department);
  const [owner, setOwner] = useState(asset.owner);
  const [environment, setEnvironment] = useState<EnvironmentType>(asset.environment);
  const [criticality, setCriticality] = useState<Criticality>(asset.criticality);
  const [tagsText, setTagsText] = useState((asset.tags || []).join(', '));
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
