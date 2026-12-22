import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  FolderTree,
  KeyRound,
  Loader2,
  Plus,
  Radar,
  Square,
  XCircle,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type {
  ActivitySnapshot,
  ActivityStatus,
  ActivityTask,
  AssetType,
  ConnectionMethod,
} from '../../../shared/types.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import {
  formatActivityElapsed,
  getActivityProgressLabel,
  getActivityProgressPct,
} from '../../utils/activityProgress.ts';
import { buildAutoGroupPreview, type AutoGroupStrategy } from '../../utils/assetManagement.ts';
import type { NavView } from '../dashboard/DashboardView.tsx';

const MANUAL_DEVICE_TYPES: AssetType[] = [
  'Windows Desktop',
  'Windows Laptop',
  'Windows Server',
  'Linux Server',
  'macOS Laptop',
  'macOS Desktop',
  'Virtual Machine',
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
];

function isValidIpv4(value: string): boolean {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

function isValidIpv6(value: string): boolean {
  if (!value.includes(':') || !/^[0-9a-fA-F:]+$/.test(value)) return false;
  const segments = value.split(':');
  return segments.length >= 3 && segments.length <= 8;
}

function isValidHostname(value: string): boolean {
  if (!value || value.length > 253) return false;
  return /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/.test(
    value
  );
}

function inferConnectionMethod(assetType: AssetType): ConnectionMethod {
  if (
    assetType === 'Windows Desktop' ||
    assetType === 'Windows Laptop' ||
    assetType === 'Windows Server'
  ) {
    return 'AD / WinRM';
  }
  if (
    assetType === 'Network Switch' ||
    assetType === 'Router' ||
    assetType === 'Wireless AP' ||
    assetType === 'UPS'
  ) {
    return 'SNMPv3';
  }
  if (
    assetType === 'Firewall' ||
    assetType === 'Storage Array' ||
    assetType === 'Backup Appliance' ||
    assetType === 'Hypervisor' ||
    assetType === 'Mobile Device'
  ) {
    return 'Vendor REST API';
  }
  return 'SSH';
}

function parseManualTargets(raw: string): { valid: string[]; invalid: string[] } {
  const tokens = raw
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const seen = new Set<string>();
  const valid: string[] = [];
  const invalid: string[] = [];
  for (const token of tokens) {
    const key = token.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    if (isValidIpv4(token) || isValidIpv6(token) || isValidHostname(token)) {
      valid.push(token);
    } else {
      invalid.push(token);
    }
  }
  return { valid, invalid };
}

function ActivityStatusIcon({
  status,
  className = 'w-4 h-4 shrink-0',
}: {
  status: ActivityStatus;
  className?: string;
}) {
  if (status === 'running') return <Loader2 className={`${className} animate-spin text-blue-600`} />;
  if (status === 'completed') return <CheckCircle2 className={`${className} text-emerald-600`} />;
  if (status === 'warning') return <AlertTriangle className={`${className} text-amber-600`} />;
  return <XCircle className={`${className} text-red-600`} />;
}

export function WizardDiscoverStep({
  workspace,
  canOperate,
  onClose,
  onRefreshWorkspace,
  onNavigate,
  onNotify,
  onInlineError,
  onScanStateChange,
}: {
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onRefreshWorkspace: () => Promise<void>;
  onNavigate: (view: NavView, filterHint?: Record<string, string>) => void;
  onNotify: (message: string, isError?: boolean) => void;
  onInlineError: (err: string | null) => void;
  onScanStateChange?: (state: { isScanning: boolean; hasCompletedScan: boolean }) => void;
}) {
  const [cidrOverride, setCidrOverride] = useState(workspace.settings.autoDiscoveryCidrs || '');
  const [credentialRefId, setCredentialRefId] = useState<string>('');
  const [autoScanNewHosts, setAutoScanNewHosts] = useState(true);

  const [manualInput, setManualInput] = useState('');
  const [manualAssetType, setManualAssetType] = useState<AssetType>('Windows Desktop');
  const [manualScanNow, setManualScanNow] = useState(true);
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

  const activeTask: ActivityTask | null = activitySnapshot?.active?.[0] ?? null;
  const hasActiveBackendScan = Boolean(activeTask);
  const localActionBusy = sweepingCidr || addingManual;
  const isScanning = localActionBusy || hasActiveBackendScan;

  // Poll /api/activity inside the wizard so users see live progress % & Stop directly inside the modal
  useEffect(() => {
    let inFlight = false;
    const poll = async () => {
      if (inFlight || document.visibilityState === 'hidden') return;
      inFlight = true;
      try {
        const data = await api.getActivity();
        if (!mountedRef.current) return;
        setActivitySnapshot(data);
        if (data.active.length > 0) {
          hadActiveTaskRef.current = true;
          setLastTaskId(data.active[0].id);
        } else if (hadActiveTaskRef.current) {
          hadActiveTaskRef.current = false;
          setCompletedScanInSession(true);
          if (data.recent.length > 0) setLastTaskId(data.recent[0].id);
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
      onNotify('Stop requested — halting active scan...');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to stop scan.', true);
      if (mountedRef.current) setStoppingScan(false);
    }
  };

  const handleSubnetSweep = async () => {
    onInlineError(null);
    setDiscoverFeedback(null);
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

  const progressTone =
    displayedTask?.status === 'completed'
      ? 'border-emerald-200 bg-emerald-50/70'
      : displayedTask?.status === 'warning'
        ? 'border-amber-200 bg-amber-50/80'
        : displayedTask?.status === 'failed'
          ? 'border-red-200 bg-red-50/80'
          : 'border-blue-200 bg-blue-50/80';

  const progressFill =
    displayedTask?.status === 'completed'
      ? 'bg-emerald-600'
      : displayedTask?.status === 'warning'
        ? 'bg-amber-500'
        : displayedTask?.status === 'failed'
          ? 'bg-red-600'
          : 'bg-blue-600';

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

      {/* Live Scan Progress Card inside the Wizard */}
      {(displayedTask || localActionBusy) && (
        <div
          role="status"
          aria-live="polite"
          className={`rounded-lg border p-3.5 space-y-2.5 ${displayedTask ? progressTone : 'border-blue-200 bg-blue-50/80'}`}
        >
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              {displayedTask ? (
                <ActivityStatusIcon status={displayedTask.status} className="w-4 h-4 mt-0.5 shrink-0" />
              ) : (
                <Loader2 className="w-4 h-4 mt-0.5 shrink-0 animate-spin text-blue-600" />
              )}
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span className="font-semibold text-slate-900">
                    {displayedTask?.title ??
                      (sweepingCidr
                        ? 'CIDR Discovery & Full Inventory'
                        : 'Adding & Scanning Manual Device')}
                  </span>
                  {displayedTask?.targetLabel && (
                    <span className="font-mono text-[11px] text-slate-600 truncate max-w-[240px]">
                      {displayedTask.targetLabel}
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-slate-700 mt-0.5 break-words">
                  {displayedTask?.currentStep ?? 'Preparing scan…'}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              <div className="text-right tabular-nums">
                {displayedPct !== null && (
                  <div className="font-mono text-sm font-bold text-slate-900 leading-none">
                    {displayedPct}%
                  </div>
                )}
                <div className="font-mono text-[10px] text-slate-600 mt-0.5">
                  {displayedCountText ? `${displayedCountText} · ` : ''}
                  {displayedTask
                    ? formatActivityElapsed(displayedTask.startedAt, displayedTask.finishedAt, nowMs)
                    : '0s'}
                </div>
              </div>
              {isScanning && (
                <button
                  type="button"
                  disabled={stoppingScan}
                  onClick={handleStopScan}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-red-300 bg-white text-[11px] font-semibold text-red-700 hover:bg-red-50 disabled:opacity-60 whitespace-nowrap"
                >
                  <Square className="w-2.5 h-2.5 fill-current" />
                  <span>{stoppingScan ? 'Stopping…' : 'Stop'}</span>
                </button>
              )}
            </div>
          </div>

          <div className="h-2 w-full rounded-full bg-white/90 border border-slate-200/80 overflow-hidden">
            {displayedPct !== null ? (
              <div
                className={`h-full transition-all duration-300 ${displayedTask ? progressFill : 'bg-blue-600'}`}
                style={{ width: `${Math.max(displayedTask?.status === 'running' ? 3 : 0, displayedPct)}%` }}
              />
            ) : (
              <div className="h-full w-2/5 bg-blue-600 animate-pulse rounded-full" />
            )}
          </div>

          {displayedTask && displayedTask.steps.length > 0 && (
            <div className="pt-0.5">
              <button
                type="button"
                onClick={() => setShowSteps((v) => !v)}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 hover:text-slate-900"
              >
                <span>
                  {showSteps ? 'Hide' : 'Show'} steps ({displayedTask.steps.length})
                </span>
                {showSteps ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
              </button>
              {showSteps && (
                <div className="mt-2 rounded border border-slate-200/80 bg-white divide-y divide-slate-100 max-h-40 overflow-y-auto">
                  {displayedTask.steps.map((step) => (
                    <div key={step.id} className="px-2.5 py-1.5 flex items-start gap-2 text-[11px]">
                      <ActivityStatusIcon status={step.status} className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                      <div className="min-w-0 flex-1">
                        <div className="font-medium text-slate-800">{step.label}</div>
                        {step.detail && (
                          <div className="text-[10px] text-slate-600 break-words">{step.detail}</div>
                        )}
                      </div>
                      <span className="font-mono text-[10px] text-slate-400 tabular-nums whitespace-nowrap">
                        {formatActivityElapsed(step.startedAt, step.finishedAt, nowMs)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {discoverFeedback && (
        <div
          className={`rounded-lg border px-3.5 py-2.5 text-xs ${
            discoverFeedback.ok
              ? 'border-emerald-200 bg-emerald-50 text-emerald-900'
              : 'border-amber-200 bg-amber-50 text-amber-950'
          }`}
        >
          {discoverFeedback.msg}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
        {/* Manual Device (IP or Endpoint Name) */}
        <div className="p-4 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-3">
          <div className="space-y-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <Plus className="w-4 h-4 text-blue-700" />
                <span>Add Manual Device</span>
              </div>
              <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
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
            <div className="grid grid-cols-2 gap-2">
              <select
                aria-label="Manual device type"
                disabled={!canOperate || isScanning}
                value={manualAssetType}
                onChange={(e) => setManualAssetType(e.target.value as AssetType)}
                className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-[11px] disabled:bg-slate-50"
              >
                {MANUAL_DEVICE_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
              <select
                aria-label="Credential to assign to manual device"
                disabled={!canOperate || isScanning}
                value={credentialRefId}
                onChange={(e) => {
                  hasManuallyChosenCred.current = true;
                  setCredentialRefId(e.target.value);
                }}
                className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-[11px] disabled:bg-slate-50"
              >
                <option value="">No credential</option>
                {credentials.map((cred) => (
                  <option key={cred.id} value={cred.id}>
                    {cred.name} ({cred.protocol})
                  </option>
                ))}
              </select>
            </div>
            <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer select-none">
              <input
                type="checkbox"
                disabled={!canOperate || isScanning}
                checked={manualScanNow}
                onChange={(e) => setManualScanNow(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Scan immediately after adding</span>
            </label>
          </div>
          <button
            type="button"
            disabled={!canOperate || isScanning}
            onClick={handleAddManualDevices}
            className="w-full px-3 py-2 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
          >
            {addingManual
              ? manualScanNow
                ? 'Adding & Scanning…'
                : 'Adding…'
              : manualScanNow
                ? 'Add & Scan Device'
                : 'Add Device'}
          </button>
        </div>

        {/* Subnet (CIDR) Sweep */}
        <div className="p-4 rounded-lg border border-slate-200 bg-white flex flex-col justify-between gap-3">
          <div className="space-y-2">
            <div>
              <div className="font-semibold text-slate-900 flex items-center gap-1.5">
                <Radar className="w-4 h-4 text-blue-700" />
                <span>Subnet (CIDR) Sweep</span>
              </div>
              <p className="text-[11px] text-slate-500 mt-1 leading-relaxed">
                Sweeps full range, assigns credential, enrolls endpoints &amp; scans inventory.
              </p>
            </div>
            <input
              type="text"
              disabled={!canOperate || isScanning}
              value={cidrOverride}
              onChange={(e) => setCidrOverride(e.target.value)}
              placeholder="e.g. 192.168.1.0/24 (blank = auto)"
              className="w-full rounded border border-slate-300 px-2.5 py-1.5 text-[11px] font-mono disabled:bg-slate-50"
            />
            <div className="space-y-1">
              <label className="text-[10px] font-medium text-slate-500 flex items-center gap-1">
                <KeyRound className="w-3 h-3 text-blue-700" />
                <span>Credential to Assign</span>
              </label>
              <select
                aria-label="Credential to assign to discovered endpoints"
                disabled={!canOperate || isScanning}
                value={credentialRefId}
                onChange={(e) => {
                  hasManuallyChosenCred.current = true;
                  setCredentialRefId(e.target.value);
                }}
                className="w-full rounded border border-slate-300 bg-white px-2 py-1 text-[11px] disabled:bg-slate-50"
              >
                <option value="">None (leave unassigned)</option>
                {credentials.map((cred) => (
                  <option key={cred.id} value={cred.id}>
                    {cred.name} ({cred.protocol})
                  </option>
                ))}
              </select>
            </div>
            <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer select-none">
              <input
                type="checkbox"
                disabled={!canOperate || isScanning}
                checked={autoScanNewHosts}
                onChange={(e) => setAutoScanNewHosts(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Auto-scan new endpoints</span>
            </label>
          </div>
          <div className="flex items-center gap-1.5">
            {sweepingCidr && (
              <button
                type="button"
                disabled={stoppingScan}
                onClick={handleStopScan}
                className="inline-flex items-center justify-center gap-1 px-2.5 py-2 rounded-lg border border-red-300 bg-red-50 text-red-800 text-xs font-semibold hover:bg-red-100 disabled:opacity-50 whitespace-nowrap"
              >
                <Square className="w-3 h-3 fill-current" />
                <span>Stop</span>
              </button>
            )}
            <button
              type="button"
              disabled={!canOperate || isScanning}
              onClick={handleSubnetSweep}
              className="flex-1 px-3 py-2 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
            >
              {sweepingCidr ? 'Sweeping & Scanning…' : 'Run Subnet Sweep'}
            </button>
          </div>
        </div>
      </div>

      {/* Compact Active Directory bar */}
      <div className="px-4 py-3 rounded-lg border border-slate-200 bg-slate-50/60 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <FolderTree className="w-4 h-4 text-blue-700 shrink-0" />
          <div className="min-w-0">
            <span className="font-semibold text-slate-900">Active Directory</span>
            <span className="text-[11px] text-slate-500 ml-2">
              Query domain computers and OUs using your vaulted or inline domain login.
            </span>
          </div>
        </div>
        <button
          type="button"
          disabled={isScanning}
          onClick={() => {
            onClose();
            onNavigate('domain-scan');
          }}
          className="px-3.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-800 text-xs font-medium hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          Open AD Scanner
        </button>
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
              disabled={isScanning}
              value={groupStrategy}
              onChange={(e) => setGroupStrategy(e.target.value as AutoGroupStrategy)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs disabled:bg-slate-50"
            >
              <option value="osFamily">By OS Family</option>
              <option value="environmentCriticality">By Prod vs Test</option>
              <option value="department">By Department</option>
            </select>
            <button
              type="button"
              disabled={groupingBusy || isScanning}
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
