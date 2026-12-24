import { Clock, FolderPlus, KeyRound, RefreshCw, ShieldAlert, Square, Trash2 } from 'lucide-react';
import type {
  CredentialRef,
  DiscoveryProfile,
  DomainContextInfo,
  DomainScanJobRecord,
} from '../../../shared/types.ts';
import {
  CIDR_SPEED_PRESETS,
  DEFAULT_PORTS_TEXT,
  PORT_PROFILE_PRESETS,
  formatDurationEstimate,
} from './domainScanUtils.ts';
import { useActiveScan } from '../../utils/activityStore.ts';

interface DomainScanConfigPanelProps {
  isDomain: boolean;
  isNonWindows: boolean;
  canOperate: boolean;
  loadingContext: boolean;
  context: DomainContextInfo | null;
  onDetectContext: (notifyOnSuccess: boolean) => void;
  manualDomainOverride: boolean;
  onToggleManualDomain: () => void;
  domainInput: string;
  onDomainInputChange: (v: string) => void;
  ouFilter: string;
  onOuFilterChange: (v: string) => void;
  maxHostsInput: string;
  onMaxHostsInputChange: (v: string) => void;
  adCredentialRefId: string;
  onSelectAdCred: (id: string) => void;
  adCredentials: CredentialRef[];
  selectedAdCred: CredentialRef | null;
  bindUsername: string;
  onBindUsernameChange: (v: string) => void;
  bindPassword: string;
  onBindPasswordChange: (v: string) => void;
  cidrInput: string;
  onCidrInputChange: (v: string) => void;
  portsInput: string;
  onPortsInputChange: (v: string) => void;
  timeoutMs: number;
  onTimeoutMsChange: (v: number) => void;
  concurrency: number;
  onConcurrencyChange: (v: number) => void;
  delayMs: number;
  onDelayMsChange: (v: number) => void;
  portProbeMode: 'parallel' | 'sequential';
  onPortProbeModeChange: (v: 'parallel' | 'sequential') => void;
  probePorts: boolean;
  onProbePortsChange: (v: boolean) => void;
  includeDisabled: boolean;
  onIncludeDisabledChange: (v: boolean) => void;
  windowsOnly: boolean;
  onWindowsOnlyChange: (v: boolean) => void;
  showAdvanced: boolean;
  onToggleAdvanced: () => void;
  activeSpeedPresetId: string | undefined;
  cidrEstimate: { targetCount: number; portCount: number; worstCaseSeconds: number } | null;
  newProfileName: string;
  onNewProfileNameChange: (v: string) => void;
  savingProfile: boolean;
  onSaveProfile: () => void;
  scopedProfiles: DiscoveryProfile[];
  onApplyProfile: (profile: DiscoveryProfile) => void;
  onDeleteProfile: (profile: DiscoveryProfile) => void;
  autoEnrollNewHosts: boolean;
  onAutoEnrollNewHostsChange: (v: boolean) => void;
  scanning: boolean;
  adScanBlocked: boolean;
  onRunScan: () => void;
  onStopScan: () => void;
  activeJobId: string | null;
  activeJobMeta: Omit<DomainScanJobRecord, 'result'> | null;
  elapsedSec: number;
  scanError: string | null;
}

export function DomainScanConfigPanel(p: DomainScanConfigPanelProps) {
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const otherScanActive = Boolean(activeScan) && !p.scanning;
  return (
    <section className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-3">
      <div className="border-b border-slate-100 pb-3">
        <h3 className="text-sm font-semibold text-slate-900">
          {p.isDomain ? 'Domain Scan Parameters' : 'CIDR Scan Parameters'}
        </h3>
        <p className="text-[11px] text-slate-500 mt-0.5">
          {p.isDomain
            ? 'Leave Max Hosts blank (or 0) to enumerate every computer object in Active Directory.'
            : 'Leave Max Hosts blank (or 0) to scan every IP address across your target CIDRs and ranges.'}
        </p>
      </div>

      {p.isDomain ? (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="font-medium text-slate-700">AD Domain</label>
              <div className="flex items-center gap-2 text-[11px]">
                <button
                  type="button"
                  onClick={() => p.onDetectContext(true)}
                  disabled={p.loadingContext}
                  className="text-blue-700 hover:underline disabled:opacity-50"
                >
                  Re-detect
                </button>
                <button
                  type="button"
                  onClick={p.onToggleManualDomain}
                  className="text-slate-500 hover:text-slate-800 hover:underline"
                >
                  {p.manualDomainOverride ? 'Use Auto' : 'Custom'}
                </button>
              </div>
            </div>
            {p.manualDomainOverride ? (
              <input
                type="text"
                value={p.domainInput}
                onChange={(e) => p.onDomainInputChange(e.target.value)}
                placeholder="corp.example.com"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
              />
            ) : (
              <div className="w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-mono text-slate-800 truncate">
                {p.loadingContext
                  ? 'Auto-detecting…'
                  : p.context?.isDomainJoined
                    ? `${p.context.domainOrWorkgroup} (auto)`
                    : 'Auto-detect via RootDSE'}
              </div>
            )}
          </div>
          <div>
            <label className="block font-medium text-slate-700 mb-1">OU / Base DN Filter (Optional)</label>
            <input
              type="text"
              value={p.ouFilter}
              onChange={(e) => p.onOuFilterChange(e.target.value)}
              placeholder="e.g. OU=Workstations or full DN"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
            />
          </div>
          <div>
            <label className="block font-medium text-slate-700 mb-1">Max Hosts (blank = Unlimited)</label>
            <input
              type="number"
              min={0}
              value={p.maxHostsInput}
              onChange={(e) => p.onMaxHostsInputChange(e.target.value)}
              placeholder="Unlimited"
              className="w-28 rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
            />
          </div>
          <div className="md:col-span-2 lg:col-span-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3 space-y-2.5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <label className="font-medium text-slate-800 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5 text-blue-700" />
                <span>Vaulted AD Credential Profile</span>
              </label>
              {p.selectedAdCred && (
                <span className="text-[11px] font-mono text-slate-600">
                  {p.selectedAdCred.protocol}
                  {p.selectedAdCred.useTls ? ' · TLS/LDAPS' : ''}
                  {p.selectedAdCred.port ? ` :${p.selectedAdCred.port}` : ''}
                  {p.selectedAdCred.username ? ` · ${p.selectedAdCred.username}` : ''}
                </span>
              )}
            </div>
            <select
              value={p.adCredentialRefId}
              onChange={(e) => p.onSelectAdCred(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
            >
              <option value="">None — use ephemeral manual bind or current domain-joined Windows session</option>
              {p.adCredentials.map((cred) => (
                <option key={cred.id} value={cred.id}>
                  {cred.name} ({cred.protocol}
                  {cred.domain ? ` · ${cred.domain}` : ''}
                  {cred.username ? ` · ${cred.username}` : ''}
                  {cred.secretPresent === false ? ' · Missing Secret' : ''})
                </option>
              ))}
            </select>
            {p.selectedAdCred?.secretPresent === false && (
              <p className="text-[11px] text-amber-700">
                This credential profile does not currently have stored secret material in the vault. Update or rotate it in Credentials before running a domain scan.
              </p>
            )}
            {p.adCredentials.length === 0 && (
              <p className="text-[11px] text-slate-500">
                No AD / Windows credentials saved yet. Create a Domain User / Password, AD / LDAP Bind, or WinRM profile under Credentials to run credentialed domain scans without typing secrets.
              </p>
            )}
          </div>

          {!p.isNonWindows && !p.adCredentialRefId && (
            <>
              <div>
                <label className="block font-medium text-slate-700 mb-1">Ephemeral Bind Username (Optional)</label>
                <input
                  type="text"
                  autoComplete="off"
                  value={p.bindUsername}
                  onChange={(e) => p.onBindUsernameChange(e.target.value)}
                  placeholder="CORP\readonly-svc (blank = current user)"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                />
              </div>
              <div className="lg:col-span-2">
                <label className="block font-medium text-slate-700 mb-1">
                  Ephemeral Bind Password (Optional · never saved)
                </label>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={p.bindPassword}
                  onChange={(e) => p.onBindPasswordChange(e.target.value)}
                  placeholder="Used once in memory only; leave blank for integrated Windows auth"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                />
              </div>
            </>
          )}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 text-xs">
          <div className="md:col-span-6">
            <label className="block font-medium text-slate-700 mb-1">IPv4 CIDRs / IP Ranges (comma-separated)</label>
            <input
              type="text"
              value={p.cidrInput}
              onChange={(e) => p.onCidrInputChange(e.target.value)}
              placeholder="192.168.1.0/24, 10.0.0.0/16, 172.16.0.1-50"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
            />
          </div>
          <div className="md:col-span-4">
            <label className="block font-medium text-slate-700 mb-1">TCP Ports (comma-separated)</label>
            <input
              type="text"
              value={p.portsInput}
              onChange={(e) => p.onPortsInputChange(e.target.value)}
              placeholder={DEFAULT_PORTS_TEXT}
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block font-medium text-slate-700 mb-1">Max Hosts</label>
            <input
              type="number"
              min={0}
              value={p.maxHostsInput}
              onChange={(e) => p.onMaxHostsInputChange(e.target.value)}
              placeholder="Unlimited"
              className="w-28 rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
            />
          </div>

          <div className="md:col-span-12 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 pt-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-medium text-slate-500 mr-1">Speed preset:</span>
              {CIDR_SPEED_PRESETS.map((preset) => (
                <button
                  key={preset.id}
                  type="button"
                  title={preset.hint}
                  onClick={() => {
                    p.onTimeoutMsChange(preset.timeoutMs);
                    p.onConcurrencyChange(preset.concurrency);
                    p.onDelayMsChange(preset.delayMs);
                    p.onPortProbeModeChange(preset.portProbeMode);
                  }}
                  className={`px-2.5 py-1 rounded-md border text-[11px] font-medium transition-colors ${
                    p.activeSpeedPresetId === preset.id
                      ? 'border-blue-600 bg-blue-50 text-blue-800'
                      : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-white hover:border-slate-300'
                  }`}
                >
                  {preset.label}
                </button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] font-medium text-slate-500 mr-1">Ports:</span>
              {PORT_PROFILE_PRESETS.map((pp) => (
                <button
                  key={pp.label}
                  type="button"
                  onClick={() => p.onPortsInputChange(pp.ports)}
                  className={`px-2 py-1 rounded-md border text-[11px] transition-colors ${
                    p.portsInput.trim() === pp.ports
                      ? 'border-slate-700 bg-slate-800 text-white'
                      : 'border-slate-200 bg-white text-slate-600 hover:border-slate-400'
                  }`}
                >
                  {pp.label}
                </button>
              ))}
            </div>
          </div>

          <div className="md:col-span-12 rounded-lg border border-slate-200 bg-slate-50/70 p-3 space-y-1.5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <label className="font-medium text-slate-800 flex items-center gap-1.5">
                <KeyRound className="w-3.5 h-3.5 text-blue-700" />
                <span>Credential to Assign on Import</span>
              </label>
              {p.selectedAdCred && (
                <span className="text-[11px] font-mono text-slate-600">
                  {p.selectedAdCred.protocol}
                  {p.selectedAdCred.port ? ` :${p.selectedAdCred.port}` : ''}
                  {p.selectedAdCred.username ? ` · ${p.selectedAdCred.username}` : ''}
                </span>
              )}
            </div>
            <select
              aria-label="Credential to assign on CIDR import"
              value={p.adCredentialRefId}
              onChange={(e) => p.onSelectAdCred(e.target.value)}
              className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
            >
              <option value="">None — leave newly discovered endpoints unassigned</option>
              {p.adCredentials.map((cred) => (
                <option key={cred.id} value={cred.id}>
                  {cred.name} ({cred.protocol}
                  {cred.domain ? ` · ${cred.domain}` : ''}
                  {cred.username ? ` · ${cred.username}` : ''}
                  {cred.secretPresent === false ? ' · Missing Secret' : ''})
                </option>
              ))}
            </select>
            <p className="text-[11px] text-slate-500">
              Defaults to your primary vaulted credential. Existing explicit per-device bindings are kept unchanged.
            </p>
          </div>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-4 text-xs">
        <label className="inline-flex items-center gap-2 text-slate-800 font-medium cursor-pointer select-none">
          <input
            type="checkbox"
            checked={p.windowsOnly}
            onChange={(e) => p.onWindowsOnlyChange(e.target.checked)}
            className="rounded border-slate-300"
          />
          <span>Windows PCs &amp; Servers only (skip printers &amp; other devices)</span>
        </label>
        {p.isDomain && (
          <>
            <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={p.includeDisabled}
                onChange={(e) => p.onIncludeDisabledChange(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Include disabled AD computer accounts</span>
            </label>
            <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={p.probePorts}
                onChange={(e) => p.onProbePortsChange(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Verify reachability on TCP ports (required to detect Online vs Offline)</span>
            </label>
          </>
        )}
        <button type="button" onClick={p.onToggleAdvanced} className="text-blue-700 hover:underline font-medium">
          {p.showAdvanced
            ? 'Hide Tuning Options'
            : p.isDomain
              ? 'Ports & Tuning Options'
              : 'Advanced Tuning Options'}
        </button>
      </div>

      {p.showAdvanced && (
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 pt-2 border-t border-slate-100 text-xs">
          {p.isDomain && (
            <div className="md:col-span-5">
              <label className="block font-medium text-slate-700 mb-1">
                TCP Ports (sequential per host, comma-separated)
              </label>
              <input
                type="text"
                value={p.portsInput}
                onChange={(e) => p.onPortsInputChange(e.target.value)}
                placeholder={DEFAULT_PORTS_TEXT}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
              />
            </div>
          )}
          <div className={p.isDomain ? 'md:col-span-2' : 'md:col-span-3'}>
            <label className="block font-medium text-slate-700 mb-1">Timeout (100–10000ms)</label>
            <input
              type="number"
              min={100}
              max={10000}
              step={50}
              value={p.timeoutMs}
              onChange={(e) =>
                p.onTimeoutMsChange(Math.max(100, Math.min(10000, Number(e.target.value) || (p.isDomain ? 800 : 300))))
              }
              className="w-28 rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
            />
          </div>
          <div className={p.isDomain ? 'md:col-span-2' : 'md:col-span-3'}>
            <label className="block font-medium text-slate-700 mb-1">Workers (1–64)</label>
            <input
              type="number"
              min={1}
              max={64}
              value={p.concurrency}
              onChange={(e) =>
                p.onConcurrencyChange(Math.max(1, Math.min(64, Number(e.target.value) || (p.isDomain ? 8 : 32))))
              }
              className="w-28 rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block font-medium text-slate-700 mb-1">Pacing Delay (ms / host)</label>
            <input
              type="number"
              min={0}
              max={5000}
              step={10}
              value={p.delayMs}
              onChange={(e) => p.onDelayMsChange(Math.max(0, Math.min(5000, Number(e.target.value) || 0)))}
              className="w-28 rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
            />
          </div>
          {!p.isDomain && (
            <div className="md:col-span-3">
              <label className="block font-medium text-slate-700 mb-1">Port Probe Mode</label>
              <select
                value={p.portProbeMode}
                onChange={(e) => p.onPortProbeModeChange(e.target.value === 'sequential' ? 'sequential' : 'parallel')}
                className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs"
              >
                <option value="parallel">Parallel (fastest)</option>
                <option value="sequential">Sequential (low burst)</option>
              </select>
            </div>
          )}
        </div>
      )}

      <div className="text-[11px] text-slate-500 border-t border-slate-100 pt-2.5 flex flex-wrap items-center justify-between gap-2">
        <span>
          Non-modifying discovery ({p.concurrency} workers · {p.timeoutMs}ms timeout · {p.portProbeMode} ports · {p.delayMs}ms delay). Recorded in the audit log.
        </span>
        {p.cidrEstimate && (
          <span className="font-mono text-slate-700 tabular-nums">
            {p.cidrEstimate.targetCount.toLocaleString()} hosts × {p.cidrEstimate.portCount} ports · est. ≤
            {formatDurationEstimate(p.cidrEstimate.worstCaseSeconds)} worst-case
          </span>
        )}
      </div>

      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-1">
        <div className="flex flex-wrap items-center gap-2">
          {p.canOperate && (
            <>
              <input
                value={p.newProfileName}
                onChange={(e) => p.onNewProfileNameChange(e.target.value)}
                placeholder={p.isDomain ? 'Save domain profile…' : 'Save CIDR profile…'}
                className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs w-48"
              />
              <button
                type="button"
                disabled={p.savingProfile || !p.newProfileName.trim()}
                onClick={p.onSaveProfile}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap"
              >
                <FolderPlus className="w-3.5 h-3.5" />
                <span>Save Profile</span>
              </button>
            </>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-3 justify-end">
          {!p.isDomain && p.canOperate && (
            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer select-none whitespace-nowrap">
              <input
                type="checkbox"
                checked={p.autoEnrollNewHosts}
                onChange={(e) => p.onAutoEnrollNewHostsChange(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Auto-add &amp; scan new devices</span>
            </label>
          )}
          {(p.scanning || otherScanActive) && (
            <button
              type="button"
              disabled={stoppingScan}
              onClick={p.scanning ? p.onStopScan : () => void stopActiveScan()}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg border border-red-300 bg-red-50 text-red-800 text-xs font-semibold hover:bg-red-100 disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              <Square className="w-3.5 h-3.5 fill-current" />
              <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
            </button>
          )}
          <button
            type="button"
            disabled={!p.canOperate || p.scanning || otherScanActive || p.adScanBlocked}
            title={
              otherScanActive && activeScan
                ? `${activeScan.title} is already running. Stop it first or wait for it to finish.`
                : p.adScanBlocked
                  ? p.isNonWindows
                    ? 'Active Directory scanning requires running PatchPilot on a domain-joined Windows host or selecting a vaulted AD credential'
                    : 'Join this host to AD or enter a custom domain name'
                  : undefined
            }
            onClick={p.onRunScan}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${p.scanning || otherScanActive ? 'animate-spin' : ''}`} />
            <span>
              {p.scanning
                ? 'Running in Background…'
                : otherScanActive
                  ? 'Scan Running…'
                  : p.isDomain
                    ? 'Run Domain Scan'
                    : 'Run CIDR Scan'}
            </span>
          </button>
        </div>
      </div>

      {p.scanning && (() => {
        const prog = p.activeJobMeta?.progress;
        const pct = prog && prog.total > 0 ? Math.min(100, Math.round((prog.checked / prog.total) * 100)) : null;
        return (
          <div className="rounded-lg border border-blue-200 bg-blue-50 p-3 text-xs text-blue-900 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="font-semibold flex items-center gap-2">
                <RefreshCw className="w-3.5 h-3.5 animate-spin text-blue-700" />
                <span>
                  {prog && prog.total > 0
                    ? `${prog.phase === 'ad' ? 'Checking AD hosts' : 'Scanning subnet'}: ${prog.checked.toLocaleString()} / ${prog.total.toLocaleString()} (${pct}%) · ${prog.found.toLocaleString()} found`
                    : p.isDomain
                      ? 'Background domain scan running'
                      : 'Background CIDR scan running'}
                </span>
              </div>
              <span className="font-mono tabular-nums text-[11px] flex items-center gap-1">
                <Clock className="w-3.5 h-3.5" />
                {p.elapsedSec}s elapsed
              </span>
            </div>
            <div className="h-1.5 w-full rounded bg-blue-100 overflow-hidden">
              {pct !== null ? (
                <div className="h-full bg-blue-600 rounded transition-all duration-300" style={{ width: `${Math.max(2, pct)}%` }} />
              ) : (
                <div className="h-full w-2/5 bg-blue-600 animate-pulse rounded" />
              )}
            </div>
            <div className="text-[11px] text-blue-800">
              Job ID <span className="font-mono">{p.activeJobId?.slice(0, 12)}</span> ·{' '}
              {p.activeJobMeta?.request.cidr ? <span className="font-mono">{p.activeJobMeta.request.cidr} · </span> : null}
              Safe to refresh or leave this tab — results persist automatically.
            </div>
          </div>
        );
      })()}

      {p.scopedProfiles.length > 0 && (
        <div className="border-t border-slate-100 pt-3 space-y-2">
          <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
            {p.isDomain ? 'Saved Domain Profiles' : 'Saved CIDR Profiles'}
          </div>
          <div className="flex flex-wrap gap-2">
            {p.scopedProfiles.map((prof) => (
              <div key={prof.id} className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 overflow-hidden text-xs">
                <button
                  type="button"
                  onClick={() => p.onApplyProfile(prof)}
                  className="px-2.5 py-1 font-medium text-slate-800 hover:bg-blue-50 hover:text-blue-800"
                  title={
                    p.isDomain
                      ? `Domain: ${prof.request.domain || 'Auto'}${prof.request.ouFilter ? ` · ${prof.request.ouFilter}` : ''}`
                      : `CIDR: ${prof.request.cidr || 'None'}`
                  }
                >
                  {prof.name}
                </button>
                {p.canOperate && (
                  <button
                    type="button"
                    onClick={() => p.onDeleteProfile(prof)}
                    aria-label={`Delete profile ${prof.name}`}
                    className="px-1.5 py-1 text-slate-400 hover:text-red-700 hover:bg-red-50 border-l border-slate-200"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {!p.canOperate && (
        <div className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded px-3 py-2">
          Administrator or Operator role is required to run discovery scans and import hosts.
        </div>
      )}

      {p.scanError && (
        <div className="text-xs text-red-800 bg-red-50 border border-red-200 rounded px-3 py-2 flex items-start gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-600" />
          <span>{p.scanError}</span>
        </div>
      )}
    </section>
  );
}
