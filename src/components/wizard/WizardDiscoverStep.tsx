import {
  FolderTree,
  KeyRound,
  Plus,
  Radar,
  Square,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type {
  ActivitySnapshot,
  ActivityTask,
  AssetType,
} from '../../../shared/types.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import {
  getActivityProgressLabel,
  getActivityProgressPct,
} from '../../utils/activityProgress.ts';
import {
  SCAN_ACTIVITY_KINDS,
  publishActivitySnapshot,
} from '../../utils/activityStore.ts';
import { buildAutoGroupPreview, type AutoGroupStrategy } from '../../utils/assetManagement.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';
import {
  inferConnectionMethod,
  MANUAL_DEVICE_TYPES,
  parseManualTargets,
} from './wizardDiscoverUtils.ts';
import { WizardScanProgressCard } from './WizardScanProgressCard.tsx';

export function WizardDiscoverStep({
  workspace,
  canOperate,
  onClose,
  onRefreshWorkspace,
  onNavigate,
  onNotify,
  onInlineError,
  onScanStateChange,
  onPromptAddCredentials,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onRefreshWorkspace: () => Promise<void>;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onNotify: (message: string, isError?: boolean) => void;
  onInlineError: (err: string | null) => void;
  onScanStateChange?: (state: { isScanning: boolean; hasCompletedScan: boolean }) => void;
  onPromptAddCredentials?: (actionTitle?: string, targetLabel?: string) => Promise<boolean>;
}) {
  const [cidrOverride, setCidrOverride] = useState(workspace.settings.autoDiscoveryCidrs || '');
  const [credentialRefId, setCredentialRefId] = useState<string>('');
  const autoScanNewHosts = false;

  const [manualInput, setManualInput] = useState('');
  const [manualAssetType, setManualAssetType] = useState<AssetType>('Windows Desktop');
  const manualScanNow = false;
  const [addingManual, setAddingManual] = useState(false);

  const [sweepingCidr, setSweepingCidr] = useState(false);
  const [stoppingScan, setStoppingScan] = useState(false);
  const [groupingBusy, setGroupingBusy] = useState(false);
  const [groupStrategy, setGroupStrategy] = useState<AutoGroupStrategy>('osFamily');
  const [discoverFeedback, setDiscoverFeedback] = useState<{ ok: boolean; msg: string } | null>(null);
  const [completedScanInSession, setCompletedScanInSession] = useState(false);

  const [activitySnapshot, setActivitySnapshot] = useState<ActivitySnapshot | null>(null);
  const [lastTaskId, setLastTaskId] = useState<string | null>(null);
  const [showSteps, setShowSteps] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const hasManuallyChosenCred = useRef(false);
  const mountedRef = useRef(true);
  const hadActiveTaskRef = useRef(false);

  const credentials = workspace.credentialRefs || [];
  const hasUsableCredentials = credentials.some((c) => c.secretPresent !== false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (hasManuallyChosenCred.current || credentialRefId) return;
    const preferred = credentials.find((c) => c.secretPresent !== false) ?? credentials[0];
    if (preferred) setCredentialRefId(preferred.id);
  }, [credentials, credentialRefId]);

  const activeTask: ActivityTask | null =
    activitySnapshot?.active?.find((t) => SCAN_ACTIVITY_KINDS.has(t.kind)) ?? null;
  const hasActiveBackendScan = Boolean(activeTask);
  const localActionBusy = sweepingCidr || addingManual;
  const isScanning = localActionBusy || hasActiveBackendScan;

  useEffect(() => {
    let inFlight = false;
    const poll = async () => {
      if (inFlight || document.visibilityState === 'hidden') return;
      inFlight = true;
      try {
        const data = await api.getActivity();
        if (!mountedRef.current) return;
        setActivitySnapshot(data);
        publishActivitySnapshot(data);
        const activeScanTask = data.active.find((t) => SCAN_ACTIVITY_KINDS.has(t.kind));
        if (activeScanTask) {
          hadActiveTaskRef.current = true;
          setLastTaskId(activeScanTask.id);
        } else if (hadActiveTaskRef.current) {
          hadActiveTaskRef.current = false;
          setCompletedScanInSession(true);
          const recentScan = data.recent.find((t) => SCAN_ACTIVITY_KINDS.has(t.kind));
          if (recentScan) setLastTaskId(recentScan.id);
        }
      } catch {
        // Transient network hiccup; next poll will reconcile
      } finally {
        inFlight = false;
      }
    };

    void poll();
    const timer = window.setInterval(poll, isScanning ? 800 : 3000);
    return () => window.clearInterval(timer);
  }, [isScanning]);

  useEffect(() => {
    if (!isScanning) return;
    const t = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [isScanning]);

  const hasCompletedScan = completedScanInSession || workspace.assets.length > 0;

  useEffect(() => {
    onScanStateChange?.({ isScanning, hasCompletedScan });
  }, [isScanning, hasCompletedScan, onScanStateChange]);

  const displayedTask = useMemo<ActivityTask | null>(() => {
    if (activeTask) return activeTask;
    if (!lastTaskId || !activitySnapshot) return null;
    return activitySnapshot.recent.find((t) => t.id === lastTaskId) ?? null;
  }, [activeTask, lastTaskId, activitySnapshot]);

  const displayedPct = displayedTask ? getActivityProgressPct(displayedTask) : null;
  const displayedCountText = displayedTask ? getActivityProgressLabel(displayedTask) : null;

  const ungroupedCount = useMemo(
    () => workspace.assets.filter((a) => !a.groupTag?.trim()).length,
    [workspace.assets]
  );

  const handleStopScan = async () => {
    setStoppingScan(true);
    try {
      await api.stopAllActivities();
      const data = await api.getActivity();
      if (mountedRef.current) setActivitySnapshot(data);
      publishActivitySnapshot(data);
      onNotify('Stop requested — halting active scan...');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to stop scan.', true);
      if (mountedRef.current) setStoppingScan(false);
    }
  };

  const handleSubnetSweep = async () => {
    onInlineError(null);
    setDiscoverFeedback(null);
    if (!hasUsableCredentials) {
      if (onPromptAddCredentials) {
        const ready = await onPromptAddCredentials('Run Subnet Sweep', cidrOverride.trim() || 'Local Subnet');
        if (!ready) return;
      } else {
        const msg = 'No credentials are configured. Add at least one credential profile with a saved secret in the Credentials step before scanning.';
        setDiscoverFeedback({ ok: false, msg });
        onNotify(msg, true);
        return;
      }
    }
    setSweepingCidr(true);
    setStoppingScan(false);
    try {
      const res = await api.runAutoDiscovery({
        cidrOverride: cidrOverride.trim() || undefined,
        autoEnroll: true,
        credentialRefId: credentialRefId ? credentialRefId : null,
        autoScanNewHosts,
      });
      await onRefreshWorkspace();
      setCompletedScanInSession(true);
      const ok = !res.result.stopped && (res.result.inventoryWarningCount ?? 0) === 0;
      const warnNote =
        res.result.warnings.length > 0 ? ` — ${res.result.warnings[0]}` : '';
      const msg = `${res.result.summary}${warnNote}`;
      setDiscoverFeedback({ ok, msg });
      onNotify(res.result.summary, Boolean(res.result.stopped));
    } catch (err) {
      setDiscoverFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : 'Subnet discovery sweep failed.',
      });
    } finally {
      setSweepingCidr(false);
      setStoppingScan(false);
    }
  };

  const handleAddManualDevices = async () => {
    onInlineError(null);
    setDiscoverFeedback(null);
    const trimmed = manualInput.trim();
    if (!trimmed) {
      onInlineError('Enter at least one IP address or endpoint name.');
      return;
    }
    const { valid, invalid } = parseManualTargets(trimmed);
    if (invalid.length > 0) {
      onInlineError(
        `Invalid IP or endpoint name${invalid.length === 1 ? '' : 's'}: ${invalid.slice(0, 5).join(', ')}`
      );
      return;
    }
    if (valid.length === 0) {
      onInlineError('Enter at least one valid IP address or endpoint name.');
      return;
    }

    setAddingManual(true);
    setStoppingScan(false);
    try {
      const existingByKey = new Map<string, string>();
      for (const a of workspace.assets) {
        existingByKey.set(a.hostname.trim().toLowerCase(), a.id);
        for (const ip of a.ipAddresses || []) {
          existingByKey.set(ip.trim().toLowerCase(), a.id);
        }
      }

      const addedIds: string[] = [];
      const existingIdsToScan: string[] = [];
      const addedLabels: string[] = [];
      let skippedCount = 0;

      for (const entry of valid) {
        const key = entry.toLowerCase();
        const existingId = existingByKey.get(key);
        if (existingId) {
          skippedCount++;
          if (!existingIdsToScan.includes(existingId)) {
            existingIdsToScan.push(existingId);
          }
          continue;
        }
        const res = await api.createAsset({
          hostname: entry,
          ipAddresses: [entry],
          assetType: manualAssetType,
          connectionMethod: inferConnectionMethod(manualAssetType),
          credentialRefId: credentialRefId ? credentialRefId : null,
        });
        addedIds.push(res.asset.id);
        addedLabels.push(entry);
        existingByKey.set(key, res.asset.id);
      }

      await onRefreshWorkspace();
      setManualInput('');

      const targetIdsToScan = manualScanNow ? [...addedIds, ...existingIdsToScan] : [];
      if (targetIdsToScan.length > 0) {
        const scanRes = await api.discoverAssets(
          targetIdsToScan,
          credentialRefId ? credentialRefId : null
        );
        await onRefreshWorkspace();
        setCompletedScanInSession(true);
        const warningNote = scanRes.lastInventoryWarning ? ` — ${scanRes.lastInventoryWarning}` : '';
        const swCount = scanRes.softwareItemsCollected ?? 0;
        const msg = `${addedIds.length > 0 ? `Added ${addedIds.length} device${addedIds.length === 1 ? '' : 's'}` : 'Device already in inventory'}${skippedCount > 0 && addedIds.length > 0 ? ` (${skippedCount} existing)` : ''} and scanned ${scanRes.discoveredCount}/${targetIdsToScan.length} endpoint${targetIdsToScan.length === 1 ? '' : 's'} (${swCount} software items)${warningNote}`;
        const ok = !scanRes.stopped && (scanRes.inventoryWarningCount ?? 0) === 0;
        setDiscoverFeedback({ ok, msg });
        onNotify(msg, !ok);
      } else {
        if (addedIds.length > 0) setCompletedScanInSession(true);
        const msg =
          addedIds.length > 0
            ? `Added ${addedIds.length} manual device${addedIds.length === 1 ? '' : 's'} (${addedLabels.join(', ')})${skippedCount > 0 ? ` · ${skippedCount} already existed` : ''}.`
            : `All entered devices (${skippedCount}) are already in your inventory.`;
        setDiscoverFeedback({ ok: true, msg });
        onNotify(msg);
      }
    } catch (err) {
      setDiscoverFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : 'Failed to add manual device.',
      });
    } finally {
      setAddingManual(false);
      setStoppingScan(false);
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

  const showQuickGroup = workspace.assets.length > 0 && canOperate;

  return (
    <div className="space-y-2.5">
      {/* Top fleet status + shared credential assignment bar */}
      <div className="pb-2.5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div className="text-xs text-slate-700 tabular-nums flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
          <span>
            <span className="text-base font-bold text-slate-900 mr-1">{workspace.assets.length}</span>
            endpoint{workspace.assets.length === 1 ? '' : 's'} discovered
          </span>
          <span className="text-slate-300" aria-hidden="true">·</span>
          <span>
            <span className="font-semibold text-slate-900">{workspace.totalSoftwareCount}</span>{' '}
            software items
          </span>
          {ungroupedCount > 0 && (
            <>
              <span className="text-slate-300" aria-hidden="true">·</span>
              <span className="text-amber-700 font-medium">{ungroupedCount} ungrouped</span>
            </>
          )}
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          <label
            htmlFor="wizard-shared-cred"
            className="text-[11px] font-medium text-slate-500 flex items-center gap-1 whitespace-nowrap"
          >
            <KeyRound className="w-3 h-3 text-blue-700 shrink-0" />
            <span>Assign login:</span>
          </label>
          <select
            id="wizard-shared-cred"
            aria-label="Credential to assign to discovered endpoints"
            disabled={!canOperate || isScanning}
            value={credentialRefId}
            onChange={(e) => {
              hasManuallyChosenCred.current = true;
              setCredentialRefId(e.target.value);
            }}
            className="rounded border border-slate-300 bg-white px-2 py-1 text-[11px] max-w-[210px] disabled:bg-slate-50"
          >
            <option value="">None (unassigned)</option>
            {credentials.map((cred) => (
              <option key={cred.id} value={cred.id}>
                {cred.name} ({cred.protocol})
              </option>
            ))}
          </select>
        </div>
      </div>

      {!hasUsableCredentials && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950">
          <strong className="font-semibold">Credentials needed to scan:</strong> Clicking <strong>Run Subnet Sweep</strong> will prompt you to add and save a login before starting.
        </div>
      )}

      {(displayedTask || localActionBusy) && (
        <WizardScanProgressCard
          displayedTask={displayedTask}
          sweepingCidr={sweepingCidr}
          displayedPct={displayedPct}
          displayedCountText={displayedCountText}
          nowMs={nowMs}
          isScanning={isScanning}
          stoppingScan={stoppingScan}
          showSteps={showSteps}
          onToggleSteps={() => setShowSteps((v) => !v)}
          onStopScan={handleStopScan}
        />
      )}

      {discoverFeedback && (
        <div
          className={`rounded-lg border px-3 py-2 text-xs ${
            discoverFeedback.ok
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
              : 'border-amber-200 bg-amber-50 text-amber-950'
          }`}
        >
          {discoverFeedback.msg}
        </div>
      )}

      {!isScanning && workspace.assets.length === 0 && completedScanInSession && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[11px] text-amber-950">
          <strong>Zero endpoints found:</strong> You can adjust the range and click <strong>Run Subnet Sweep</strong> to rescan, add devices manually on the left, or click <strong>Skip</strong> to continue with none.
        </div>
      )}

      {/* Balanced 2-column Discovery Methods */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 items-stretch">
        {/* Manual Device */}
        <div className="p-3 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-2.5">
          <div className="space-y-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <Plus className="w-3.5 h-3.5 text-blue-700 shrink-0" />
                <span>Add Manual Device</span>
              </div>
              <p className="text-[11px] text-slate-500 mt-0.5 leading-snug">
                Enter an IP address or endpoint name (comma-separated for multiple).
              </p>
            </div>
            <input
              type="text"
              aria-label="Manual device IP address or endpoint name"
              disabled={!canOperate || isScanning}
              value={manualInput}
              onChange={(e) => setManualInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && canOperate && !isScanning) {
                  e.preventDefault();
                  void handleAddManualDevices();
                }
              }}
              placeholder="e.g. 192.168.1.50 or WS-FINANCE-01"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-[11px] font-mono disabled:bg-slate-50"
            />
            <div>
              <label
                htmlFor="wizard-manual-type"
                className="block text-[10px] font-medium text-slate-500 mb-0.5"
              >
                Endpoint Type
              </label>
              <select
                id="wizard-manual-type"
                aria-label="Manual device type"
                disabled={!canOperate || isScanning}
                value={manualAssetType}
                onChange={(e) => setManualAssetType(e.target.value as AssetType)}
                className="w-full rounded border border-slate-300 bg-white px-2 py-1.5 text-[11px] disabled:bg-slate-50"
              >
                {MANUAL_DEVICE_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <button
            type="button"
            disabled={!canOperate || isScanning}
            onClick={handleAddManualDevices}
            className="w-full px-3 py-1.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
          >
            {addingManual ? 'Adding…' : 'Add Device'}
          </button>
        </div>

        {/* Subnet (CIDR) Sweep */}
        <div className="p-3 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-2.5">
          <div className="space-y-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <Radar className="w-3.5 h-3.5 text-blue-700 shrink-0" />
                <span>Subnet (CIDR) Sweep</span>
              </div>
              <p className="text-[11px] text-slate-500 mt-0.5 leading-snug">
                Sweeps your IP range for Windows PCs &amp; servers (skipping printers &amp; other devices) and assigns the selected login.
              </p>
            </div>
            <div>
              <label
                htmlFor="wizard-cidr-input"
                className="block text-[10px] font-medium text-slate-500 mb-0.5"
              >
                CIDR Range (leave blank for auto)
              </label>
              <input
                id="wizard-cidr-input"
                type="text"
                disabled={!canOperate || isScanning}
                value={cidrOverride}
                onChange={(e) => setCidrOverride(e.target.value)}
                placeholder="e.g. 192.168.1.0/24"
                className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-[11px] font-mono disabled:bg-slate-50"
              />
            </div>
            <p className="text-[10px] text-slate-400 leading-snug">
              Uses the selected login above when enrolling discovered devices.
            </p>
          </div>
          <div className="flex items-center gap-1.5">
            {isScanning && !addingManual && (
              <button
                type="button"
                disabled={stoppingScan}
                onClick={handleStopScan}
                className="inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-lg border border-red-300 bg-red-50 text-red-800 text-xs font-semibold hover:bg-red-100 disabled:opacity-50 whitespace-nowrap"
              >
                <Square className="w-3 h-3 fill-current" />
                <span>Stop</span>
              </button>
            )}
            <button
              type="button"
              disabled={!canOperate || isScanning}
              onClick={handleSubnetSweep}
              className="flex-1 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
            >
              {sweepingCidr ? 'Sweeping & Scanning…' : 'Run Subnet Sweep'}
            </button>
          </div>
        </div>
      </div>

      {/* Bottom Utility Strip: Active Directory + Quick-Group */}
      <div className={`grid grid-cols-1 ${showQuickGroup ? 'lg:grid-cols-2' : ''} gap-2.5`}>
        <div className="px-3 py-2.5 rounded-lg border border-slate-200 bg-slate-50/60 flex items-center justify-between gap-2.5">
          <div className="flex items-center gap-2 min-w-0">
            <FolderTree className="w-4 h-4 text-blue-700 shrink-0" />
            <div className="min-w-0">
              <div className="font-semibold text-slate-900">Active Directory</div>
              <div className="text-[11px] text-slate-500 truncate">
                Query domain computers &amp; OUs
              </div>
            </div>
          </div>
          <button
            type="button"
            disabled={isScanning}
            onClick={() => {
              onClose();
              onNavigate('domain-scan');
            }}
            className="px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            Open AD Scanner
          </button>
        </div>

        {showQuickGroup && (
          <div className="px-3 py-2.5 rounded-lg border border-slate-200 bg-white flex flex-wrap sm:flex-nowrap items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="font-semibold text-slate-900">Quick-group fleet</div>
              <div className="text-[11px] text-slate-500 truncate">
                Organize devices before patching
              </div>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              <select
                aria-label="Grouping strategy"
                disabled={isScanning}
                value={groupStrategy}
                onChange={(e) => setGroupStrategy(e.target.value as AutoGroupStrategy)}
                className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-[11px] disabled:bg-slate-50"
              >
                <option value="osFamily">By OS Family</option>
                <option value="environmentCriticality">By Prod vs Test</option>
                <option value="department">By Department</option>
              </select>
              <button
                type="button"
                disabled={groupingBusy || isScanning}
                onClick={handleQuickAutoGroup}
                className="px-3 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap"
              >
                {groupingBusy ? 'Grouping…' : 'Auto-Group'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
