import {
  CheckCircle2,
  Download,
  Globe,
  HardDrive,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
} from 'lucide-react';
import React, { useEffect, useMemo, useState } from 'react';
import type {
  DomainContextInfo,
  DomainDiscoveredHost,
  DomainScanMode,
  DomainScanResult,
} from '../../shared/types.ts';
import { api } from '../api.ts';
import { SegmentedToggle } from './ui/DashboardCharts.tsx';

export function DomainScanView({
  canOperate,
  onImported,
  onNotify,
  onOpenAssets,
}: {
  canOperate: boolean;
  onImported: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onOpenAssets: () => void;
}) {
  const [context, setContext] = useState<DomainContextInfo | null>(null);
  const [loadingContext, setLoadingContext] = useState(true);

  const [mode, setMode] = useState<DomainScanMode>('both');
  const [domainInput, setDomainInput] = useState('');
  const [ouFilter, setOuFilter] = useState('');
  const [cidrInput, setCidrInput] = useState('');
  const [maxHosts, setMaxHosts] = useState(128);
  const [probePorts, setProbePorts] = useState(true);

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [result, setResult] = useState<DomainScanResult | null>(null);

  const [searchTerm, setSearchTerm] = useState('');
  const [filterScope, setFilterScope] = useState<'all' | 'new' | 'reachable' | 'existing'>('all');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  const [importing, setImporting] = useState(false);
  const [defaultSite, setDefaultSite] = useState('');
  const [defaultDepartment, setDefaultDepartment] = useState('IT Operations');

  useEffect(() => {
    let active = true;
    async function loadContext() {
      try {
        const info = await api.getDomainInfo();
        if (!active) return;
        setContext(info);
        if (info.isDomainJoined) {
          setDomainInput(info.domainOrWorkgroup);
          setMode('both');
        } else {
          setMode('subnet');
        }
        if (info.suggestedCidrs.length > 0) {
          setCidrInput(info.suggestedCidrs[0]);
        }
        if (info.isDomainJoined && info.domainOrWorkgroup) {
          setDefaultSite(info.domainOrWorkgroup);
        }
      } catch (err) {
        if (active) {
          onNotify(err instanceof Error ? err.message : 'Unable to detect domain info', true);
        }
      } finally {
        if (active) setLoadingContext(false);
      }
    }
    loadContext();
    return () => {
      active = false;
    };
  }, [onNotify]);

  const handleRunScan = async () => {
    setScanning(true);
    setScanError(null);
    setSelectedIds(new Set());
    try {
      const data = await api.runDomainScan({
        mode,
        domain: mode === 'subnet' ? undefined : domainInput.trim() || undefined,
        ouFilter: mode === 'subnet' ? undefined : ouFilter.trim() || undefined,
        cidr: mode === 'ad' ? undefined : cidrInput.trim() || undefined,
        maxHosts,
        probePorts,
      });
      setResult(data);
      const autoSelect = new Set(data.hosts.filter((h) => !h.alreadyInInventory).map((h) => h.id));
      setSelectedIds(autoSelect);
      onNotify(
        `Domain scan complete in ${(data.durationMs / 1000).toFixed(1)}s: ${data.totalFound} host(s) found (${data.newCount} new, ${data.reachableCount} reachable).`
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Domain scan failed.';
      setScanError(message);
      onNotify(message, true);
    } finally {
      setScanning(false);
    }
  };

  const filteredHosts = useMemo(() => {
    if (!result) return [];
    const q = searchTerm.trim().toLowerCase();
    return result.hosts.filter((h) => {
      if (filterScope === 'new' && h.alreadyInInventory) return false;
      if (filterScope === 'existing' && !h.alreadyInInventory) return false;
      if (filterScope === 'reachable' && !h.reachable) return false;
      if (!q) return true;
      return (
        h.hostname.toLowerCase().includes(q) ||
        (h.ip || '').toLowerCase().includes(q) ||
        h.osHint.toLowerCase().includes(q) ||
        h.ouGroup.toLowerCase().includes(q)
      );
    });
  }, [result, searchTerm, filterScope]);

  const toggleHost = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectAllVisible = () => {
    setSelectedIds(new Set(filteredHosts.map((h) => h.id)));
  };

  const selectAllNew = () => {
    if (!result) return;
    setSelectedIds(new Set(result.hosts.filter((h) => !h.alreadyInInventory).map((h) => h.id)));
  };

  const handleImport = async () => {
    if (!result || selectedIds.size === 0) return;
    const chosen: DomainDiscoveredHost[] = result.hosts.filter((h) => selectedIds.has(h.id));
    setImporting(true);
    try {
      const res = await api.importDomainHosts({
        hosts: chosen,
        defaultSite: defaultSite.trim() || undefined,
        defaultDepartment: defaultDepartment.trim() || undefined,
      });
      await onImported();
      // Update local preview badges immediately
      setResult((prev) =>
        prev
          ? {
              ...prev,
              hosts: prev.hosts.map((h) =>
                selectedIds.has(h.id) ? { ...h, alreadyInInventory: true } : h
              ),
              newCount: Math.max(
                0,
                prev.hosts.filter((h) => !h.alreadyInInventory && !selectedIds.has(h.id)).length
              ),
              existingCount: prev.hosts.filter(
                (h) => h.alreadyInInventory || selectedIds.has(h.id)
              ).length,
            }
          : prev
      );
      setSelectedIds(new Set());
      onNotify(
        `Imported ${res.createdCount} new asset(s) and updated ${res.updatedCount} existing asset(s).`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to import discovered hosts', true);
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header & Read-Only Scope Note */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900 flex items-center gap-2">
            <Radar className="w-5 h-5 text-blue-700" />
            <span>Domain &amp; Network Discovery Scan</span>
          </h2>
          <p className="text-xs text-slate-600 mt-0.5 max-w-2xl">
            Manual, read-only discovery of computers in Active Directory (no RSAT module required on Windows) or reachable hosts across a local IPv4 subnet. Nothing is scanned automatically or modified on target devices.
          </p>
        </div>
        <button
          onClick={onOpenAssets}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
        >
          <HardDrive className="w-3.5 h-3.5 text-slate-500" />
          <span>View Assets</span>
        </button>
      </div>

      {/* Host Domain Context Strip */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
        <div>
          <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
            Host Platform
          </div>
          <div className="font-medium text-slate-900 mt-0.5 font-mono">
            {loadingContext ? 'Detecting…' : context?.platform || 'Unknown'}
          </div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
            Detected Domain / Workgroup
          </div>
          <div className="font-medium text-slate-900 mt-0.5 truncate">
            {loadingContext ? 'Detecting…' : context?.domainOrWorkgroup || 'Not detected'}
          </div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
            Active Directory Status
          </div>
          <div
            className={`font-semibold mt-0.5 ${
              context?.adAvailable ? 'text-emerald-700' : 'text-amber-700'
            }`}
          >
            {loadingContext
              ? 'Checking…'
              : context?.adAvailable
                ? 'AD-Joined (LDAP Ready)'
                : 'Use Subnet Mode'}
          </div>
        </div>
        <div>
          <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
            Suggested Local Subnet
          </div>
          <div className="font-mono text-slate-900 mt-0.5">
            {loadingContext
              ? 'Detecting…'
              : context?.suggestedCidrs?.[0] || 'Enter CIDR manually'}
          </div>
        </div>
      </div>

      {/* Discovery Configuration Form */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">Scan Parameters</h3>
            <p className="text-[11px] text-slate-500">
              Choose Active Directory LDAP enumeration, LAN TCP/DNS probe, or combine both.
            </p>
          </div>
          <SegmentedToggle<DomainScanMode>
            value={mode}
            onChange={setMode}
            options={[
              { value: 'ad', label: 'AD Domain' },
              { value: 'subnet', label: 'Network Subnet' },
              { value: 'both', label: 'Both' },
            ]}
          />
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs">
          {mode !== 'subnet' && (
            <>
              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  AD Domain (DNS name)
                </label>
                <input
                  type="text"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  placeholder="Auto-detect or corp.example.com"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                />
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  OU Filter (Optional)
                </label>
                <input
                  type="text"
                  value={ouFilter}
                  onChange={(e) => setOuFilter(e.target.value)}
                  placeholder="e.g. OU=Workstations"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                />
              </div>
            </>
          )}

          {mode !== 'ad' && (
            <div>
              <label className="block font-medium text-slate-700 mb-1">
                IPv4 Subnet CIDR
              </label>
              <input
                type="text"
                value={cidrInput}
                onChange={(e) => setCidrInput(e.target.value)}
                placeholder="192.168.1.0/24"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
              />
            </div>
          )}

          <div>
            <label className="block font-medium text-slate-700 mb-1">Max Hosts (1–256)</label>
            <input
              type="number"
              min={1}
              max={256}
              value={maxHosts}
              onChange={(e) =>
                setMaxHosts(Math.max(1, Math.min(256, Number(e.target.value) || 64)))
              }
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
            />
          </div>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
          <label className="inline-flex items-center gap-2 text-xs text-slate-700 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={probePorts}
              onChange={(e) => setProbePorts(e.target.checked)}
              className="rounded border-slate-300"
            />
            <span>
              Check read-only management ports (445 SMB, 5985 WinRM, 3389 RDP, 22 SSH, 443/80)
            </span>
          </label>

          <button
            type="button"
            disabled={!canOperate || scanning}
            onClick={handleRunScan}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
            <span>{scanning ? 'Scanning…' : 'Run Manual Domain Scan'}</span>
          </button>
        </div>

        {!canOperate && (
          <div className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded px-3 py-2">
            Administrator or Operator role is required to run discovery scans and import hosts.
          </div>
        )}

        {scanError && (
          <div className="text-xs text-red-800 bg-red-50 border border-red-200 rounded px-3 py-2 flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-600" />
            <span>{scanError}</span>
          </div>
        )}
      </section>

      {/* Warnings from last scan */}
      {result && result.warnings.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900 space-y-1">
          <div className="font-semibold">Discovery Notes</div>
          {result.warnings.map((w, i) => (
            <div key={i}>{w}</div>
          ))}
        </div>
      )}

      {/* Results Area */}
      {result ? (
        <section className="space-y-4">
          {/* Summary KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Discovered Hosts
              </div>
              <div className="font-display text-2xl font-bold text-slate-900 tabular-nums mt-1">
                {result.totalFound}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                Completed in {(result.durationMs / 1000).toFixed(1)}s
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Reachable Online
              </div>
              <div className="font-display text-2xl font-bold text-emerald-700 tabular-nums mt-1">
                {result.reachableCount}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                {result.totalFound > 0
                  ? `${Math.round((result.reachableCount / result.totalFound) * 100)}% responding`
                  : '0% responding'}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                New to Inventory
              </div>
              <div className="font-display text-2xl font-bold text-blue-700 tabular-nums mt-1">
                {result.newCount}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">Ready to import</div>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Already Tracked
              </div>
              <div className="font-display text-2xl font-bold text-slate-700 tabular-nums mt-1">
                {result.existingCount}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">Matched hostname/IP</div>
            </div>
          </div>

          {/* Import Toolbar + Results Table */}
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    placeholder="Filter hostname, IP, OS, OU…"
                    className="pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 text-xs w-56"
                  />
                </div>
                <SegmentedToggle
                  value={filterScope}
                  onChange={setFilterScope}
                  options={[
                    { value: 'all', label: `All (${result.totalFound})` },
                    { value: 'new', label: `New (${result.newCount})` },
                    { value: 'reachable', label: `Online (${result.reachableCount})` },
                    { value: 'existing', label: `Tracked (${result.existingCount})` },
                  ]}
                />
              </div>

              <div className="flex flex-wrap items-center gap-2 text-xs">
                <input
                  value={defaultSite}
                  onChange={(e) => setDefaultSite(e.target.value)}
                  placeholder="Site for import"
                  className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs w-36"
                />
                <input
                  value={defaultDepartment}
                  onChange={(e) => setDefaultDepartment(e.target.value)}
                  placeholder="Department"
                  className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs w-32"
                />
                <button
                  type="button"
                  onClick={selectAllNew}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  Select New
                </button>
                <button
                  type="button"
                  onClick={selectAllVisible}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  Select Visible
                </button>
                <button
                  type="button"
                  disabled={!canOperate || importing || selectedIds.size === 0}
                  onClick={handleImport}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-700 text-white font-semibold hover:bg-emerald-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>
                    {importing
                      ? 'Importing…'
                      : `Import Selected (${selectedIds.size})`}
                  </span>
                </button>
              </div>
            </div>

            {filteredHosts.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500">
                No discovered hosts match the active filter.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 text-slate-500 uppercase tracking-wide text-[10px]">
                    <tr>
                      <th className="w-10 px-4 py-2.5">
                        <input
                          type="checkbox"
                          aria-label="Toggle all visible hosts"
                          checked={
                            filteredHosts.length > 0 &&
                            filteredHosts.every((h) => selectedIds.has(h.id))
                          }
                          onChange={(e) => {
                            if (e.target.checked) selectAllVisible();
                            else setSelectedIds(new Set());
                          }}
                        />
                      </th>
                      <th className="px-3 py-2.5 font-semibold">Hostname</th>
                      <th className="px-3 py-2.5 font-semibold">IPv4</th>
                      <th className="px-3 py-2.5 font-semibold">OS / Role Hint</th>
                      <th className="px-3 py-2.5 font-semibold">OU / Group</th>
                      <th className="px-3 py-2.5 font-semibold">Open Ports</th>
                      <th className="px-3 py-2.5 font-semibold">Source</th>
                      <th className="px-3 py-2.5 font-semibold">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredHosts.map((h) => {
                      const checked = selectedIds.has(h.id);
                      return (
                        <tr
                          key={h.id}
                          onClick={() => toggleHost(h.id)}
                          className={`cursor-pointer transition-colors ${
                            checked ? 'bg-blue-50/40' : 'hover:bg-slate-50'
                          }`}
                        >
                          <td className="px-4 py-2.5" onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              checked={checked}
                              onChange={() => toggleHost(h.id)}
                            />
                          </td>
                          <td className="px-3 py-2.5 font-medium text-slate-900">
                            <div className="flex items-center gap-1.5">
                              {h.suggestedAssetType.includes('Server') ? (
                                <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                              ) : (
                                <Globe className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                              )}
                              <span>{h.hostname}</span>
                            </div>
                          </td>
                          <td className="px-3 py-2.5 font-mono text-slate-700 tabular-nums">
                            {h.ip || '—'}
                          </td>
                          <td className="px-3 py-2.5 text-slate-700">
                            <div>{h.osHint}</div>
                            {h.osVersion && (
                              <div className="font-mono text-[10px] text-slate-400">
                                {h.osVersion}
                              </div>
                            )}
                          </td>
                          <td className="px-3 py-2.5 text-slate-600">{h.ouGroup}</td>
                          <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums">
                            {h.openPorts.length > 0 ? h.openPorts.join(', ') : '—'}
                          </td>
                          <td className="px-3 py-2.5 text-slate-500">{h.source}</td>
                          <td className="px-3 py-2.5 whitespace-nowrap">
                            {h.alreadyInInventory ? (
                              <span className="inline-flex items-center gap-1 text-emerald-700 font-medium">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                <span>Tracked</span>
                              </span>
                            ) : h.reachable ? (
                              <span className="text-blue-700 font-medium">New · Online</span>
                            ) : (
                              <span className="text-slate-500">New · Offline</span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      ) : (
        <section className="rounded-lg border border-dashed border-slate-300 bg-white p-10 text-center space-y-2">
          <Radar className="w-8 h-8 text-slate-300 mx-auto" />
          <div className="text-sm font-semibold text-slate-800">Ready for manual domain discovery</div>
          <p className="text-xs text-slate-500 max-w-md mx-auto">
            Click <span className="font-medium text-slate-700">Run Manual Domain Scan</span> to enumerate Active Directory computer objects (with OU mapping) or discover live devices across your chosen IPv4 CIDR subnet. You can preview and choose which hosts to import.
          </p>
        </section>
      )}
    </div>
  );
}
