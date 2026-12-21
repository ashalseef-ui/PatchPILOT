import { FolderTree, Radar, ScanSearch } from 'lucide-react';
import { useMemo, useState } from 'react';
import { api, type WorkspacePayload } from '../../api.ts';
import { buildAutoGroupPreview, type AutoGroupStrategy } from '../../utils/assetManagement.ts';
import type { NavView } from '../DashboardView.tsx';

export function WizardDiscoverStep({
  workspace,
  canOperate,
  onClose,
  onRefreshWorkspace,
  onNavigate,
  onNotify,
  onInlineError,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onRefreshWorkspace: () => Promise<void>;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onNotify: (message: string, isError?: boolean) => void;
  onInlineError: (err: string | null) => void;
}) {
  const [cidrOverride, setCidrOverride] = useState(workspace.settings.autoDiscoveryCidrs || '');
  const [scanningLocal, setScanningLocal] = useState(false);
  const [sweepingCidr, setSweepingCidr] = useState(false);
  const [groupingBusy, setGroupingBusy] = useState(false);
  const [groupStrategy, setGroupStrategy] = useState<AutoGroupStrategy>('osFamily');
  const [discoverFeedback, setDiscoverFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  const ungroupedCount = useMemo(
    () => workspace.assets.filter((a) => !a.groupTag?.trim()).length,
    [workspace.assets]
  );

  const handleScanLocal = async () => {
    onInlineError(null);
    setDiscoverFeedback(null);
    setScanningLocal(true);
    try {
      const res = await api.discoverLocalHost();
      await onRefreshWorkspace();
      const msg = `Scanned ${res.asset.hostname} (${res.softwareCount} software item${res.softwareCount === 1 ? '' : 's'}, ${res.matchedPairs} advisory match${res.matchedPairs === 1 ? '' : 'es'}).`;
      setDiscoverFeedback({ ok: true, msg });
      onNotify(msg);
    } catch (err) {
      setDiscoverFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : 'Local host scan failed.',
      });
    } finally {
      setScanningLocal(false);
    }
  };

  const handleSubnetSweep = async () => {
    onInlineError(null);
    setDiscoverFeedback(null);
    setSweepingCidr(true);
    try {
      const res = await api.runAutoDiscovery({
        cidrOverride: cidrOverride.trim() || undefined,
        autoEnroll: true,
      });
      await onRefreshWorkspace();
      setDiscoverFeedback({ ok: true, msg: res.result.summary });
      onNotify(res.result.summary);
    } catch (err) {
      setDiscoverFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : 'Subnet discovery sweep failed.',
      });
    } finally {
      setSweepingCidr(false);
    }
  };

  const handleQuickAutoGroup = async () => {
    onInlineError(null);
    setGroupingBusy(true);
    try {
      const buckets = buildAutoGroupPreview({
        assets: workspace.assets,
        strategy: groupStrategy,
        onlyUngrouped: false,
      });
      const assignments: Array<{ assetId: string; groupTag: string }> = [];
      for (const b of buckets) {
        for (const a of b.assets) {
          assignments.push({ assetId: a.id, groupTag: b.groupName });
        }
      }
      if (assignments.length === 0) {
        setDiscoverFeedback({ ok: true, msg: 'No endpoints available to group yet.' });
        return;
      }
      const strategyLabel =
        groupStrategy === 'osFamily'
          ? 'OS Family'
          : groupStrategy === 'environmentCriticality'
            ? 'Prod vs Test Tiers'
            : 'Department';
      const res = await api.autoGroupAssets({ assignments, strategyLabel });
      await onRefreshWorkspace();
      const msg = `Grouped ${res.updatedCount} endpoint${res.updatedCount === 1 ? '' : 's'} into ${res.groupCount} group${res.groupCount === 1 ? '' : 's'} by ${strategyLabel}.`;
      setDiscoverFeedback({ ok: true, msg });
      onNotify(msg);
    } catch (err) {
      onInlineError(err instanceof Error ? err.message : 'Auto-grouping failed.');
    } finally {
      setGroupingBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2 pb-3 border-b border-slate-100">
        <div className="text-xs text-slate-700 tabular-nums">
          <span className="text-lg font-bold text-slate-900 mr-1.5">{workspace.assets.length}</span>
          endpoint{workspace.assets.length === 1 ? '' : 's'} discovered
          <span className="text-slate-300 mx-2">·</span>
          <span className="font-semibold text-slate-900">{workspace.totalSoftwareCount}</span>{' '}
          software items cataloged
          {ungroupedCount > 0 && (
            <>
              <span className="text-slate-300 mx-2">·</span>
              <span className="text-amber-700 font-medium">{ungroupedCount} ungrouped</span>
            </>
          )}
        </div>
      </div>

      {discoverFeedback && (
        <div
          className={`rounded-lg border px-3.5 py-2.5 text-xs ${
            discoverFeedback.ok
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
              : 'border-red-200 bg-red-50 text-red-900'
          }`}
        >
          {discoverFeedback.msg}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="p-4 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-3">
          <div>
            <div className="font-semibold text-slate-900 flex items-center gap-1.5">
              <ScanSearch className="w-4 h-4 text-blue-700" />
              <span>Local Host</span>
            </div>
            <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
              Fastest way to start. Inventories this machine’s OS, hardware, and software.
            </p>
          </div>
          <button
            type="button"
            disabled={!canOperate || scanningLocal}
            onClick={handleScanLocal}
            className="w-full px-3 py-2 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
          >
            {scanningLocal ? 'Scanning…' : 'Scan Local Host'}
          </button>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-3">
          <div className="space-y-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <Radar className="w-4 h-4 text-blue-700" />
                <span>Subnet (CIDR) Sweep</span>
              </div>
              <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
                Leave blank to sweep local subnets automatically.
              </p>
            </div>
            <input
              type="text"
              disabled={!canOperate || sweepingCidr}
              value={cidrOverride}
              onChange={(e) => setCidrOverride(e.target.value)}
              placeholder="e.g. 192.168.1.0/24"
              className="w-full rounded border border-slate-300 px-2 py-1 text-[11px] font-mono"
            />
          </div>
          <button
            type="button"
            disabled={!canOperate || sweepingCidr}
            onClick={handleSubnetSweep}
            className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
          >
            {sweepingCidr ? 'Sweeping…' : 'Run Subnet Sweep'}
          </button>
        </div>

        <div className="p-4 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-3">
          <div>
            <div className="font-semibold text-slate-900 flex items-center gap-1.5">
              <FolderTree className="w-4 h-4 text-blue-700" />
              <span>Active Directory</span>
            </div>
            <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
              Query domain computers and OUs using your vaulted or inline domain login.
            </p>
          </div>
          <button
            type="button"
            onClick={() => {
              onClose();
              onNavigate('domain-scan');
            }}
            className="w-full px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 whitespace-nowrap"
          >
            Open AD Scanner
          </button>
        </div>
      </div>

      {workspace.assets.length > 0 && canOperate && (
        <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="font-medium text-slate-900">Quick-group discovered fleet</div>
            <div className="text-[11px] text-slate-500">
              Organize devices cleanly before prioritizing patches.
            </div>
          </div>
          <div className="flex items-center gap-2">
            <select
              aria-label="Grouping strategy"
              value={groupStrategy}
              onChange={(e) => setGroupStrategy(e.target.value as AutoGroupStrategy)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
            >
              <option value="osFamily">By OS Family</option>
              <option value="environmentCriticality">By Prod vs Test</option>
              <option value="department">By Department</option>
            </select>
            <button
              type="button"
              disabled={groupingBusy}
              onClick={handleQuickAutoGroup}
              className="px-3.5 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
            >
              {groupingBusy ? 'Grouping…' : 'Auto-Group'}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
