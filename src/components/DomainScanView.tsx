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
  Square,
} from 'lucide-react';
import React, { useEffect, useMemo, useRef, useState } from 'react';
import type {
  DomainContextInfo,
  DomainDiscoveredHost,
  DomainScanMode,
  DomainScanResult,
} from '../../shared/types.ts';
import { api } from '../api.ts';
import { SegmentedToggle } from './ui/DashboardCharts.tsx';

const DEFAULT_PORTS_TEXT = '445, 5985, 3389, 22, 443';

function parsePortsInput(text: string): number[] | undefined {
  const nums = text
    .split(/[\s,;]+/)
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
  return nums.length > 0 ? Array.from(new Set(nums)) : undefined;
}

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
  const [manualDomainOverride, setManualDomainOverride] = useState(false);
  const [ouFilter, setOuFilter] = useState('');
  const [cidrInput, setCidrInput] = useState('');
  const [maxHostsInput, setMaxHostsInput] = useState(''); // blank = unlimited
  const [portsInput, setPortsInput] = useState(DEFAULT_PORTS_TEXT);
  const [timeoutMs, setTimeoutMs] = useState(400);
  const [concurrency, setConcurrency] = useState(4);
  const [delayMs, setDelayMs] = useState(50);
  const [probePorts, setProbePorts] = useState(false);
  const [includeDisabled, setIncludeDisabled] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [result, setResult] = useState<DomainScanResult | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const [searchTerm, setSearchTerm] = useState('');
  const [filterScope, setFilterScope] = useState<'all' | 'new' | 'reachable' | 'existing'>('all');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  const [importing, setImporting] = useState(false);
  const [defaultSite, setDefaultSite] = useState('');
  const [defaultDepartment, setDefaultDepartment] = useState('IT Operations');

  const detectDomain = async (notifyOnSuccess = false) => {
    setLoadingContext(true);
    try {
      const info = await api.getDomainInfo();
      setContext(info);
      if (info.isDomainJoined) {
        setMode('ad');
        setProbePorts(false);
        if (!manualDomainOverride) setDomainInput('');
        setDefaultSite((prev) => prev || info.domainOrWorkgroup);
      } else {
        setMode('subnet');
        setProbePorts(true);
      }
      if (info.suggestedCidrs.length > 0) {
        setCidrInput(info.suggestedCidrs.join(', '));
      }
      if (notifyOnSuccess) {
        onNotify(
          info.isDomainJoined
            ? `Auto-detected AD domain: ${info.domainOrWorkgroup}`
            : `Host is not AD-joined (${info.domainOrWorkgroup}). Switched to Network Subnet mode.`
        );
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to detect domain info', true);
    } finally {
      setLoadingContext(false);
    }
  };

  useEffect(() => {
    detectDomain(false);
    return () => {
      abortRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleStopScan = () => {
    abortRef.current?.abort();
  };

  const handleRunScan = async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    setScanning(true);
    setScanError(null);
    setSelectedIds(new Set());

    const trimmedMax = maxHostsInput.trim();
    const parsedMax = trimmedMax === '' ? 0 : Math.max(0, Math.floor(Number(trimmedMax) || 0));

    try {
      const data = await api.runDomainScan(
        {
          mode,
          domain:
            mode === 'subnet' || !manualDomainOverride
              ? undefined
              : domainInput.trim() || undefined,
          ouFilter: mode === 'subnet' ? undefined : ouFilter.trim() || undefined,
          cidr: mode === 'ad' ? undefined : cidrInput.trim() || undefined,
          maxHosts: parsedMax,
          probePorts: mode === 'ad' ? probePorts : true,
          ports: (mode === 'ad' ? probePorts : true) ? parsePortsInput(portsInput) : undefined,
          timeoutMs,
          concurrency,
          delayMs,
          includeDisabled,
        },
        controller.signal
      );
      setResult(data);
      const autoSelect = new Set(data.hosts.filter((h) => !h.alreadyInInventory).map((h) => h.id));
      setSelectedIds(autoSelect);
      onNotify(
        `Domain scan complete in ${(data.durationMs / 1000).toFixed(1)}s: ${data.totalFound} host(s) found (${data.newCount} new, ${data.reachableCount} reachable).`
      );
    } catch (err) {
      if ((err as Error)?.name === 'AbortError') {
        onNotify('Domain scan stopped.');
      } else {
        const message = err instanceof Error ? err.message : 'Domain scan failed.';
        setScanError(message);
        onNotify(message, true);
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
      }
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
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900 flex items-center gap-2">
            <Radar className="w-5 h-5 text-blue-700" />
            <span>Domain &amp; Network Discovery Scan</span>
          </h2>
          <p className="text-xs text-slate-600 mt-0.5 max-w-2xl">
            Manual, read-only discovery with no host or subnet limits. Enumerate an entire Active Directory domain (paged, zero RSAT required on Windows) and/or scan multiple IPv4 CIDRs, ranges, or single hosts with customizable ports.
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
            Detected Local Subnets
          </div>
          <div className="font-mono text-slate-900 mt-0.5 truncate">
            {loadingContext
              ? 'Detecting…'
              : context?.suggestedCidrs?.length
                ? context.suggestedCidrs.join(', ')
                : 'Enter CIDR or IP range'}
          </div>
        </div>
      </div>

      {/* Discovery Configuration Form */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-100 pb-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">Scan Parameters</h3>
            <p className="text-[11px] text-slate-500">
              Leave Max Hosts empty (or 0) to scan every AD object and every address in your target ranges.
            </p>
          </div>
          <SegmentedToggle<DomainScanMode>
            value={mode}
            onChange={(next) => {
              setMode(next);
              if (next === 'ad') setProbePorts(false);
              else setProbePorts(true);
            }}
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
                <div className="flex items-center justify-between mb-1">
                  <label className="font-medium text-slate-700">AD Domain</label>
                  <div className="flex items-center gap-2 text-[11px]">
                    <button
                      type="button"
                      onClick={() => detectDomain(true)}
                      disabled={loadingContext}
                      className="text-blue-700 hover:underline disabled:opacity-50"
                    >
                      Re-detect
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setManualDomainOverride((v) => !v);
                        if (manualDomainOverride) setDomainInput('');
                      }}
                      className="text-slate-500 hover:text-slate-800 hover:underline"
                    >
                      {manualDomainOverride ? 'Use Auto' : 'Custom'}
                    </button>
                  </div>
                </div>
                {manualDomainOverride ? (
                  <input
                    type="text"
                    value={domainInput}
                    onChange={(e) => setDomainInput(e.target.value)}
                    placeholder="corp.example.com"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                  />
                ) : (
                  <div className="w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-mono text-slate-800 truncate">
                    {loadingContext
                      ? 'Auto-detecting…'
                      : context?.isDomainJoined
                        ? `${context.domainOrWorkgroup} (auto)`
                        : 'Auto-detect via RootDSE'}
                  </div>
                )}
              </div>
              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  OU / Base DN Filter (Optional)
                </label>
                <input
                  type="text"
                  value={ouFilter}
                  onChange={(e) => setOuFilter(e.target.value)}
                  placeholder="e.g. OU=Workstations or full DN"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                />
              </div>
            </>
          )}

          {mode !== 'ad' && (
            <div className={mode === 'subnet' ? 'md:col-span-2 lg:col-span-3' : ''}>
              <label className="block font-medium text-slate-700 mb-1">
                IPv4 CIDRs / IP Ranges (comma-separated, any prefix)
              </label>
              <input
                type="text"
                value={cidrInput}
                onChange={(e) => setCidrInput(e.target.value)}
                placeholder="192.168.1.0/24, 10.0.0.0/16, 172.16.0.1-50"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
              />
            </div>
          )}

          <div>
            <label className="block font-medium text-slate-700 mb-1">
              Max Hosts (blank = Unlimited)
            </label>
            <input
              type="number"
              min={0}
              value={maxHostsInput}
              onChange={(e) => setMaxHostsInput(e.target.value)}
              placeholder="Unlimited"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs">
          <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={probePorts}
              onChange={(e) => setProbePorts(e.target.checked)}
              className="rounded border-slate-300"
            />
            <span>Probe read-only TCP management ports</span>
          </label>

          {mode !== 'subnet' && (
            <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={includeDisabled}
                onChange={(e) => setIncludeDisabled(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Include disabled AD computer accounts</span>
            </label>
          )}

          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="text-blue-700 hover:underline font-medium"
          >
            {showAdvanced ? 'Hide Advanced Options' : 'Advanced Ports & Tuning'}
          </button>
        </div>

        {showAdvanced && (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-4 pt-2 border-t border-slate-100 text-xs">
            <div className="md:col-span-5">
              <label className="block font-medium text-slate-700 mb-1">
                TCP Ports (sequential per host, comma-separated)
              </label>
              <input
                type="text"
                value={portsInput}
                onChange={(e) => setPortsInput(e.target.value)}
                placeholder={DEFAULT_PORTS_TEXT}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block font-medium text-slate-700 mb-1">
                Timeout (ms)
              </label>
              <input
                type="number"
                min={150}
                max={10000}
                step={50}
                value={timeoutMs}
                onChange={(e) =>
                  setTimeoutMs(Math.max(150, Math.min(10000, Number(e.target.value) || 400)))
                }
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block font-medium text-slate-700 mb-1">
                Workers (1–32)
              </label>
              <input
                type="number"
                min={1}
                max={32}
                value={concurrency}
                onChange={(e) =>
                  setConcurrency(Math.max(1, Math.min(32, Number(e.target.value) || 4)))
                }
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
              />
            </div>
            <div className="md:col-span-3">
              <label className="block font-medium text-slate-700 mb-1">
                Pacing Delay (ms / host)
              </label>
              <input
                type="number"
                min={0}
                max={5000}
                step={10}
                value={delayMs}
                onChange={(e) =>
                  setDelayMs(Math.max(0, Math.min(5000, Number(e.target.value) || 0)))
                }
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
              />
            </div>
          </div>
        )}

        <div className="text-[11px] text-slate-500 border-t border-slate-100 pt-2.5">
          Strictly read-only with no files, services, or registry changes on remote endpoints and gentle pacing ({concurrency} workers, {delayMs}ms delay, sequential port checks). Standard OS/EDR telemetry and PatchPilot audit logs remain active and unmodified.
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center justify-end gap-2 pt-1">
          {scanning && (
            <button
              type="button"
              onClick={handleStopScan}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg border border-red-300 bg-red-50 text-red-800 text-xs font-semibold hover:bg-red-100 whitespace-nowrap shrink-0"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              <span>Stop Scan</span>
            </button>
          )}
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

      {/* Warnings */}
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
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Discovered Hosts
              </div>
              <div className="font-display text-2xl font-bold text-slate-900 tabular-nums mt-1">
                {result.totalFound.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                {(result.durationMs / 1000).toFixed(1)}s
                {typeof result.totalTargetsChecked === 'number'
                  ? ` · ${result.totalTargetsChecked.toLocaleString()} checked`
                  : ''}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Reachable Online
              </div>
              <div className="font-display text-2xl font-bold text-emerald-700 tabular-nums mt-1">
                {result.reachableCount.toLocaleString()}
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
                {result.newCount.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">Ready to import</div>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Already Tracked
              </div>
              <div className="font-display text-2xl font-bold text-slate-700 tabular-nums mt-1">
                {result.existingCount.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">Matched hostname/IP</div>
            </div>
          </div>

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
                      : `Import Selected (${selectedIds.size.toLocaleString()})`}
                  </span>
                </button>
              </div>
            </div>

            {filteredHosts.length === 0 ? (
              <div className="p-10 text-center text-xs text-slate-500">
                No discovered hosts match the active filter.
              </div>
            ) : (
              <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 text-slate-500 uppercase tracking-wide text-[10px] sticky top-0 z-10">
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
          <div className="text-sm font-semibold text-slate-800">Ready for unlimited manual domain discovery</div>
          <p className="text-xs text-slate-500 max-w-md mx-auto">
            Click <span className="font-medium text-slate-700">Run Manual Domain Scan</span> to enumerate every Active Directory computer object or scan any combination of IPv4 CIDRs, ranges, and ports.
          </p>
        </section>
      )}
    </div>
  );
}
