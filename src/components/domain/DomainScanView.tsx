import { Globe, HardDrive, History, Network, ShieldAlert } from 'lucide-react';
import type { CredentialRef, DiscoveryProfile, GovernanceSettings } from '../../../shared/types.ts';
import { DomainScanConfigPanel } from './DomainScanConfigPanel.tsx';
import { DomainScanResultsTable } from './DomainScanResultsTable.tsx';
import { useDomainScanController } from './useDomainScanController.ts';

export function DomainScanView({
  kind,
  canOperate,
  initialProfiles = [],
  credentialRefs = [],
  settings,
  onImported,
  onRefreshWorkspace,
  onNotify,
  onOpenAssets,
  onSwitchToCidr,
  onPromptAddCredentials,
}: {
  kind: 'ad' | 'subnet';
  canOperate: boolean;
  initialProfiles?: DiscoveryProfile[];
  credentialRefs?: CredentialRef[];
  settings?: GovernanceSettings;
  onImported: () => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onOpenAssets: () => void;
  onSwitchToCidr?: () => void;
  onPromptAddCredentials?: (actionTitle?: string, targetLabel?: string) => Promise<boolean>;
}) {
  const c = useDomainScanController({
    kind,
    initialProfiles,
    credentialRefs,
    defaultAutoEnrollNewHosts: Boolean(settings?.autoImportDiscoveredHosts),
    onImported,
    onRefreshWorkspace,
    onNotify,
    onPromptAddCredentials,
  });

  return (
    <div className="space-y-3">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900 flex items-center gap-2">
            {c.isDomain ? <Globe className="w-5 h-5 text-blue-700" /> : <Network className="w-5 h-5 text-blue-700" />}
            <span>{c.isDomain ? 'Active Directory Domain Scan' : 'CIDR & Network Subnet Scan'}</span>
          </h2>
          <p className="text-xs text-slate-600 mt-0.5 max-w-2xl">
            {c.isDomain
              ? 'Paged Active Directory computer lookup using LDAP/RootDSE (no RSAT required on Windows). Filter by OU or include disabled computer accounts — no device changes are made.'
              : 'Non-modifying IPv4 discovery for CIDRs, IP ranges, or single host addresses over selected TCP management ports.'}
          </p>
        </div>
        <button onClick={onOpenAssets} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0">
          <HardDrive className="w-3.5 h-3.5 text-slate-500" />
          <span>View Assets</span>
        </button>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white p-4 grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
        <div>
          <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">Host Platform</div>
          <div className="font-medium text-slate-900 mt-0.5 font-mono">{c.loadingContext ? 'Detecting…' : c.context?.platform || 'Unknown'}</div>
        </div>
        {c.isDomain ? (
          <>
            <div>
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">Detected Domain / Workgroup</div>
              <div className="font-medium text-slate-900 mt-0.5 truncate">{c.loadingContext ? 'Detecting…' : c.context?.domainOrWorkgroup || 'Not detected'}</div>
            </div>
            <div>
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">Active Directory Status</div>
              <div className={`font-semibold mt-0.5 ${c.context?.adAvailable ? 'text-emerald-700' : 'text-amber-700'}`}>
                {c.loadingContext ? 'Checking…' : c.context?.adAvailable ? 'AD-Joined (LDAP Ready)' : 'Not AD-Joined'}
              </div>
            </div>
          </>
        ) : (
          <div className="sm:col-span-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">Detected Local Subnets</span>
              <button type="button" onClick={() => c.detectContext(true)} disabled={c.loadingContext} className="text-[11px] text-blue-700 hover:underline disabled:opacity-50">
                Re-detect
              </button>
            </div>
            {c.loadingContext ? (
              <div className="font-mono text-slate-500 mt-0.5">Detecting…</div>
            ) : c.context?.suggestedCidrs?.length ? (
              <div className="flex flex-wrap gap-1.5 mt-1">
                {c.context.suggestedCidrs.map((cidr) => (
                  <button
                    key={cidr}
                    type="button"
                    onClick={() =>
                      c.setCidrInput((prev) => {
                        const existing = prev.split(',').map((s) => s.trim()).filter(Boolean);
                        return existing.includes(cidr) ? prev : [...existing, cidr].join(', ');
                      })
                    }
                    className="font-mono text-[11px] px-2 py-0.5 rounded border border-slate-200 bg-slate-50 text-slate-800 hover:border-blue-400 hover:bg-blue-50 hover:text-blue-800"
                  >
                    + {cidr}
                  </button>
                ))}
              </div>
            ) : (
              <div className="text-slate-500 mt-0.5">None detected — enter one or more CIDR blocks or IP ranges below.</div>
            )}
          </div>
        )}
      </div>

      {c.adUnavailableHere && !c.canQueryWithVaultFromNonWindows && (
        <div className="rounded-lg border border-amber-200 bg-amber-50/70 px-4 py-3 text-xs text-amber-950 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-600" />
            <span>
              {c.isNonWindows ? (
                <>This server runs <span className="font-mono">{c.context?.platform}</span> and is not AD-joined. Select a vaulted <span className="font-semibold">AD / LDAP Bind</span> credential profile below (requires OpenLDAP <span className="font-mono">ldapsearch</span>) or run PatchPilot on a domain-joined Windows host inside your network.</>
              ) : (
                <>This Windows host is not joined to an Active Directory domain. Select a vaulted AD credential or enter a <span className="font-semibold">Custom</span> domain with LDAP access to query computer objects.</>
              )}
            </span>
          </div>
          {onSwitchToCidr && (
            <button type="button" onClick={onSwitchToCidr} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-300 bg-white text-xs font-medium text-amber-900 hover:bg-amber-100 whitespace-nowrap shrink-0 self-start sm:self-center">
              <Network className="w-3.5 h-3.5" />
              <span>Switch to CIDR Scan</span>
            </button>
          )}
        </div>
      )}

      <DomainScanConfigPanel
        isDomain={c.isDomain}
        isNonWindows={c.isNonWindows}
        canOperate={canOperate}
        loadingContext={c.loadingContext}
        context={c.context}
        onDetectContext={c.detectContext}
        manualDomainOverride={c.manualDomainOverride}
        onToggleManualDomain={() => {
          c.setManualDomainOverride((v) => !v);
          if (c.manualDomainOverride) c.setDomainInput('');
        }}
        domainInput={c.domainInput}
        onDomainInputChange={c.setDomainInput}
        ouFilter={c.ouFilter}
        onOuFilterChange={c.setOuFilter}
        maxHostsInput={c.maxHostsInput}
        onMaxHostsInputChange={c.setMaxHostsInput}
        adCredentialRefId={c.adCredentialRefId}
        onSelectAdCred={(id) => {
          c.hasManuallyChosenAdCred.current = true;
          c.setAdCredentialRefId(id);
        }}
        adCredentials={c.adCredentials}
        selectedAdCred={c.selectedAdCred}
        bindUsername={c.bindUsername}
        onBindUsernameChange={c.setBindUsername}
        bindPassword={c.bindPassword}
        onBindPasswordChange={c.setBindPassword}
        cidrInput={c.cidrInput}
        onCidrInputChange={c.setCidrInput}
        portsInput={c.portsInput}
        onPortsInputChange={c.setPortsInput}
        timeoutMs={c.timeoutMs}
        onTimeoutMsChange={c.setTimeoutMs}
        concurrency={c.concurrency}
        onConcurrencyChange={c.setConcurrency}
        delayMs={c.delayMs}
        onDelayMsChange={c.setDelayMs}
        portProbeMode={c.portProbeMode}
        onPortProbeModeChange={c.setPortProbeMode}
        probePorts={c.probePorts}
        onProbePortsChange={c.setProbePorts}
        includeDisabled={c.includeDisabled}
        onIncludeDisabledChange={c.setIncludeDisabled}
        windowsOnly={c.windowsOnly}
        onWindowsOnlyChange={c.setWindowsOnly}
        showAdvanced={c.showAdvanced}
        onToggleAdvanced={() => c.setShowAdvanced((v) => !v)}
        activeSpeedPresetId={c.activeSpeedPresetId}
        cidrEstimate={c.cidrEstimate}
        newProfileName={c.newProfileName}
        onNewProfileNameChange={c.setNewProfileName}
        savingProfile={c.savingProfile}
        onSaveProfile={c.handleSaveProfile}
        scopedProfiles={c.scopedProfiles}
        onApplyProfile={c.applyProfile}
        onDeleteProfile={c.handleDeleteProfile}
        autoEnrollNewHosts={c.autoEnrollNewHosts}
        onAutoEnrollNewHostsChange={c.setAutoEnrollNewHosts}
        scanning={c.scanning}
        adScanBlocked={c.adScanBlocked}
        onRunScan={c.handleRunScan}
        onStopScan={c.handleStopScan}
        activeJobId={c.activeJobId}
        activeJobMeta={c.activeJobMeta}
        elapsedSec={c.elapsedSec}
        scanError={c.scanError}
      />

      {c.scopedHistory.length > 0 && (
        <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
            <History className="w-4 h-4 text-slate-500" />
            <span>{c.isDomain ? 'Recent Domain Scans' : 'Recent CIDR Scans'} ({c.scopedHistory.length})</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {c.scopedHistory.slice(0, 8).map((job) => (
              <button
                key={job.id}
                type="button"
                onClick={() => {
                  c.loadJobDetails(job.id);
                  if (job.status === 'Running') c.startPollingJob(job.id, job.startedAt);
                }}
                className={`px-3 py-1.5 rounded-lg border text-left text-[11px] transition-colors ${
                  c.activeJobId === job.id ? 'border-blue-600 bg-blue-50 text-blue-900' : 'border-slate-200 bg-slate-50 hover:bg-white text-slate-700'
                }`}
              >
                <div className="font-semibold flex items-center gap-1.5">
                  <span className="font-mono">{!c.isDomain && job.request.cidr ? job.request.cidr : job.request.domain || (job.request.mode === 'both' ? 'COMBINED' : 'AD')}</span>
                  <span className={job.status === 'Completed' ? 'text-emerald-700' : job.status === 'Running' ? 'text-blue-700' : 'text-amber-700'}>· {job.status}</span>
                </div>
                <div className="font-mono text-[10px] text-slate-500 tabular-nums">
                  {job.totalFound} host(s) · {new Date(job.startedAt).toLocaleString()}
                </div>
              </button>
            ))}
          </div>
        </section>
      )}

      {c.result && c.result.warnings.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900 space-y-1">
          <div className="font-semibold">Discovery Notes</div>
          {c.result.warnings.map((w, i) => <div key={i}>{w}</div>)}
        </div>
      )}

      <DomainScanResultsTable
        isDomain={c.isDomain}
        isNonWindows={c.isNonWindows}
        canOperate={canOperate}
        result={c.result}
        filteredHosts={c.filteredHosts}
        searchTerm={c.searchTerm}
        onSearchTermChange={c.setSearchTerm}
        filterScope={c.filterScope}
        onFilterScopeChange={c.setFilterScope}
        selectedIds={c.selectedIds}
        onToggleHost={c.toggleHost}
        onSelectAllNew={() => c.result && c.setSelectedIds(new Set(c.result.hosts.filter((h) => !h.alreadyInInventory).map((h) => h.id)))}
        onSelectAllVisible={() => c.setSelectedIds(new Set(c.filteredHosts.map((h) => h.id)))}
        onClearSelected={() => c.setSelectedIds(new Set())}
        defaultSite={c.defaultSite}
        onDefaultSiteChange={c.setDefaultSite}
        defaultDepartment={c.defaultDepartment}
        onDefaultDepartmentChange={c.setDefaultDepartment}
        autoScanNewHosts={c.autoScanNewHosts}
        onAutoScanNewHostsChange={c.setAutoScanNewHosts}
        importing={c.importing}
        onImport={c.handleImport}
      />
    </div>
  );
}
