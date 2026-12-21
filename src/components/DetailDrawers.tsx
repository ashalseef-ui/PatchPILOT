import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Eye,
  EyeOff,
  Key,
  Loader2,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldBan,
  ShieldCheck,
  Terminal,
  Upload,
  X,
  XCircle,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import type {
  Asset,
  Criticality,
  Deployment,
  EnvironmentType,
  InstalledSoftware,
  UpdateItem,
} from '../../shared/types.ts';
import { api, type WorkspacePayload } from '../api.ts';
import { isPairVerifiedCompliant } from '../../shared/compliance.ts';
import { computeVulnerabilityRiskScore } from '../../shared/risk.ts';
import {
  aggregateInstalledPatchesAndUpdates,
  type FleetInstalledPatchGroup,
  type UninstallBatchOutcome,
} from '../../shared/uninstall.ts';
import {
  AssetDriversTab,
  AssetHardwareTab,
  AssetMetadataEditor,
  AssetSoftwareTab,
} from './AssetDetailTabs.tsx';
import { AssetInstalledPatchesTab } from './AssetInstalledPatchesTab.tsx';
import { type DomainScanCreds, DomainScanLoginBar } from './DomainScanLoginBar.tsx';
import {
  MissingUpdatesBanner,
  collectMissingUpdatesForCategory,
  getMissingCountsByCategory,
} from './MissingUpdatesBanner.tsx';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';

export function AssetDetailDrawer({
  asset,
  workspace,
  canOperate,
  domainScanCreds,
  onDomainScanCredsChange,
  onClose,
  onDiscoverOne,
  onCaptureBackup,
  onUpdateAsset,
  onOpenExclude,
  onSelectUpdate,
  onUninstallSoftware,
  onUninstallPatches,
  onRollbackDeployment,
  onOpenSettings,
  onEnableManagedMode,
  onInstallMsi,
  onNotify,
}: {
  asset: Asset | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  domainScanCreds?: DomainScanCreds;
  onDomainScanCredsChange?: (next: DomainScanCreds) => void;
  onClose: () => void;
  onDiscoverOne: (assetId: string) => Promise<void>;
  onCaptureBackup: (assetId: string) => Promise<void>;
  onUpdateAsset: (
    assetId: string,
    patch: {
      groupTag?: string;
      subGroupTag?: string;
      site?: string;
      department?: string;
      owner?: string;
      environment?: EnvironmentType;
      criticality?: Criticality;
      tags?: string[];
      internetFacing?: boolean;
      credentialRefId?: string | null;
    }
  ) => Promise<void>;
  onOpenExclude: (assetId: string, updateId: string) => void;
  onSelectUpdate: (update: UpdateItem) => void;
  onUninstallSoftware?: (
    assetId: string,
    items: InstalledSoftware[],
    reason: string
  ) => Promise<UninstallBatchOutcome | void>;
  onUninstallPatches?: (
    assetId: string,
    patches: FleetInstalledPatchGroup[],
    reason: string
  ) => Promise<UninstallBatchOutcome | void>;
  onRollbackDeployment?: (deploymentId: string) => Promise<void>;
  onOpenSettings?: () => void;
  onEnableManagedMode?: () => Promise<void>;
  onInstallMsi?: (
    assetId: string,
    payload: {
      filename: string;
      contentBase64: string;
      packageName?: string;
      siteToken?: string;
      additionalArgs?: string;
      domainUsername?: string;
      domainPassword?: string;
    }
  ) => Promise<{
    ok: boolean;
    verified: boolean;
    status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed';
    message: string;
    commandExecuted: string;
    logs: string[];
    detectedSoftware?: { name: string; version?: string };
  }>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [activeTab, setActiveTab] = useState<
    | 'overview'
    | 'hardware'
    | 'drivers'
    | 'software'
    | 'patches'
    | 'updates'
    | 'install-msi'
  >('overview');

  useEffect(() => {
    setActiveTab('overview');
  }, [asset?.id]);

  const existingGroups = useMemo(
    () =>
      Array.from(
        new Set(workspace.assets.map((a) => a.groupTag?.trim()).filter(Boolean) as string[])
      ).sort(),
    [workspace.assets]
  );

  const existingSubGroups = useMemo(
    () =>
      Array.from(
        new Set(workspace.assets.map((a) => a.subGroupTag?.trim()).filter(Boolean) as string[])
      ).sort(),
    [workspace.assets]
  );

  if (!asset) return null;

  const isReadOnly = workspace.settings.readOnlyMode;
  const ring = workspace.rings.find((r) => r.id === asset.ringId);
  const connector = workspace.connectors.find((c) => c.id === asset.connectorId);
  const boundCredential = asset.credentialRefId
    ? workspace.credentialRefs.find((c) => c.id === asset.credentialRefId)
    : undefined;
  const software = workspace.installedSoftware.filter((s) => s.assetId === asset.id);
  const pairs = workspace.assetUpdates.filter((au) => au.assetId === asset.id);
  const installedPatchCount = aggregateInstalledPatchesAndUpdates({
    assets: [asset],
    installedSoftware: software,
    updates: workspace.updates,
    assetUpdates: pairs,
    deployments: workspace.deployments,
    deploymentTargets: workspace.deploymentTargets,
  }).length;
  const missingCounts = getMissingCountsByCategory(asset, pairs, workspace.updates);
  const totalMissingCount =
    missingCounts['OS Patch'] +
    missingCounts.Driver +
    missingCounts.Software +
    missingCounts.Firmware;
  const backups = workspace.configurationBackups.filter((b) => b.assetId === asset.id);
  const supportsBackup = [
    'Linux Server',
    'Network Switch',
    'Firewall',
    'Router',
    'Storage Array',
  ].includes(asset.assetType);

  const regCount = software.filter(
    (s) => s.sourceCategory === 'Registry' || s.sourceCategory === 'Package Manager'
  ).length;
  const deviceCount = software.filter(
    (s) => !s.sourceCategory || s.sourceCategory === 'On-Device' || s.sourceCategory === 'Runtime'
  ).length;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div className="w-full sm:max-w-3xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl">
        <div className="flex items-start justify-between gap-3 px-4 py-2.5 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 className="text-lg font-semibold text-slate-900 font-mono truncate">
                {asset.hostname}
              </h2>
              <StatusBadge label={asset.connectorHealth} />
              {(asset.groupTag || asset.subGroupTag) && (
                <span className="rounded border border-blue-200 bg-blue-50 px-2 py-0.5 text-[11px] font-medium text-blue-800">
                  {asset.groupTag || 'Ungrouped'}
                  {asset.subGroupTag ? ` › ${asset.subGroupTag}` : ''}
                </span>
              )}
              {asset.internetFacing && (
                <span className="rounded border border-amber-200 bg-amber-50 px-2 py-0.5 text-[11px] font-medium text-amber-800">
                  Internet-Facing / DMZ
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {asset.assetType} · {asset.model} · {asset.site} ·{' '}
              {asset.environment}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close asset details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Detail Tabs */}
        <div className="flex items-center gap-1 px-4 py-2 border-b border-slate-200 bg-slate-50 overflow-x-auto">
          {(
            [
              { id: 'overview', label: 'Overview & Grouping' },
              {
                id: 'hardware',
                label:
                  missingCounts.Firmware > 0
                    ? `Hardware (${missingCounts.Firmware} missing)`
                    : 'Hardware',
              },
              {
                id: 'drivers',
                label:
                  missingCounts.Driver > 0
                    ? `Drivers (${asset.hardware?.drivers?.length ?? 0} · ${missingCounts.Driver} missing)`
                    : `Drivers (${asset.hardware?.drivers?.length ?? 0})`,
              },
              {
                id: 'software',
                label:
                  missingCounts.Software > 0
                    ? `Software (${software.length} · ${missingCounts.Software} missing)`
                    : `Software (${software.length})`,
              },
              {
                id: 'patches',
                label:
                  missingCounts['OS Patch'] > 0
                    ? `Installed Patches (${installedPatchCount} · ${missingCounts['OS Patch']} missing)`
                    : `Installed Patches (${installedPatchCount})`,
              },
              {
                id: 'updates',
                label:
                  totalMissingCount > 0
                    ? `Updates (${pairs.length} · ${totalMissingCount} missing)`
                    : `Updates (${pairs.length})`,
              },
              { id: 'install-msi', label: 'Install MSI' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap border transition-colors ${
                activeTab === tab.id
                  ? 'border-blue-200 bg-blue-50 text-blue-800'
                  : 'border-transparent text-slate-600 hover:bg-white hover:text-slate-900'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
          {asset.discoveryError && (() => {
            const isLoginPrompt = /login credentials are (required|missing)/i.test(
              asset.discoveryError
            );
            return (
              <div
                className={`rounded-lg border p-3.5 text-sm ${
                  isLoginPrompt
                    ? 'border-amber-200 bg-amber-50 text-amber-950'
                    : 'border-red-200 bg-red-50 text-red-900'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold">
                  <AlertTriangle
                    className={`w-4 h-4 shrink-0 ${
                      isLoginPrompt ? 'text-amber-700' : 'text-red-700'
                    }`}
                  />
                  <span>
                    {isLoginPrompt ? 'Login Required' : 'Discovery / Reachability Note'}
                  </span>
                </div>
                <p
                  className={`mt-1 text-xs leading-relaxed ${
                    isLoginPrompt ? 'text-amber-900' : 'text-red-800'
                  }`}
                >
                  {asset.discoveryError}
                </p>
              </div>
            );
          })()}

          {canOperate && (
            <div className="space-y-2">
              {domainScanCreds && onDomainScanCredsChange && (
                <DomainScanLoginBar
                  value={domainScanCreds}
                  onChange={onDomainScanCredsChange}
                  compact
                />
              )}
              <div className="flex flex-wrap gap-2">
                <button
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onDiscoverOne(asset.id);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${busy ? 'animate-spin' : ''}`} />
                  <span>{busy ? 'Scanning...' : 'Manual Read-Only Scan'}</span>
                </button>
                {supportsBackup && !isReadOnly && (
                  <button
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onCaptureBackup(asset.id);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
                  >
                    <Archive className="w-3.5 h-3.5" />
                    <span>Capture Config Backup</span>
                  </button>
                )}
              </div>
            </div>
          )}

          {activeTab === 'overview' && (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                <div className="rounded-lg border border-slate-200 p-2 bg-slate-50/70">
                  <div className="text-slate-500">CPU / RAM</div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {asset.hardware
                      ? `${asset.hardware.cpuThreads}T · ${asset.hardware.ramTotalGb} GB`
                      : 'Not scanned'}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-200 p-2 bg-slate-50/70">
                  <div className="text-slate-500">Disk Volumes</div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {asset.hardware ? asset.hardware.disks.length : 0}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-200 p-2 bg-slate-50/70">
                  <div className="text-slate-500">Registry / Pkg Mgr</div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {regCount}
                  </div>
                </div>
                <div className="rounded-lg border border-slate-200 p-2 bg-slate-50/70">
                  <div className="text-slate-500">On-Device / Runtime</div>
                  <div className="font-mono font-semibold text-slate-900 mt-0.5 tabular-nums">
                    {deviceCount}
                  </div>
                </div>
              </div>

              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1.5 text-sm border border-slate-200 rounded-lg p-2.5 bg-slate-50/60">
                <div>
                  <dt className="text-xs text-slate-500">IP / MAC Address</dt>
                  <dd className="font-mono text-xs text-slate-900 mt-0.5 tabular-nums">
                    {asset.ipAddresses.join(', ')} · {asset.macAddress}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Serial Number</dt>
                  <dd className="font-mono text-xs text-slate-900 mt-0.5">{asset.serialNumber}</dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">OS / Exact Build</dt>
                  <dd className="font-mono text-xs text-slate-900 mt-0.5">
                    {asset.osOrFirmwareVersion}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Connection &amp; Connector</dt>
                  <dd className="text-xs text-slate-900 mt-0.5">
                    {asset.connectionMethod} · {connector?.name ?? asset.connectorId}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Deployment Ring / Maint. Group</dt>
                  <dd className="text-xs text-slate-900 mt-0.5">
                    {ring?.name ?? asset.ringId} ·{' '}
                    <span className="font-mono">{asset.maintenanceGroup}</span>
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Last Manual Scan</dt>
                  <dd className="text-xs text-slate-900 mt-0.5 tabular-nums">
                    {formatShortDate(asset.lastScanAt)}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-500">Bound Credential Profile</dt>
                  <dd className="text-xs text-slate-900 mt-0.5">
                    {boundCredential
                      ? `${boundCredential.name} · ${boundCredential.protocol}`
                      : 'Unassigned'}
                  </dd>
                </div>
              </dl>

              {asset.adMetadata && (
                <section className="rounded-lg border border-slate-200 p-2.5 bg-white space-y-1.5">
                  <div className="text-xs font-semibold text-slate-900">
                    Active Directory Organizational Details
                  </div>
                  <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
                    {asset.adMetadata.domain && (
                      <div>
                        <dt className="text-slate-500">AD Domain</dt>
                        <dd className="font-mono text-slate-900 mt-0.5">{asset.adMetadata.domain}</dd>
                      </div>
                    )}
                    {asset.adMetadata.site && (
                      <div>
                        <dt className="text-slate-500">AD Location / Site</dt>
                        <dd className="text-slate-900 mt-0.5">{asset.adMetadata.site}</dd>
                      </div>
                    )}
                    {asset.adMetadata.department && (
                      <div>
                        <dt className="text-slate-500">AD Department</dt>
                        <dd className="text-slate-900 mt-0.5">{asset.adMetadata.department}</dd>
                      </div>
                    )}
                    {asset.adMetadata.managedBy && (
                      <div>
                        <dt className="text-slate-500">Managed By</dt>
                        <dd className="text-slate-900 mt-0.5">{asset.adMetadata.managedBy}</dd>
                      </div>
                    )}
                    {asset.adMetadata.lastLogon && (
                      <div>
                        <dt className="text-slate-500">AD Last Logon</dt>
                        <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                          {formatShortDate(asset.adMetadata.lastLogon)}
                        </dd>
                      </div>
                    )}
                    {asset.adMetadata.description && (
                      <div className="sm:col-span-2">
                        <dt className="text-slate-500">AD Description</dt>
                        <dd className="text-slate-800 mt-0.5">{asset.adMetadata.description}</dd>
                      </div>
                    )}
                    {asset.adMetadata.distinguishedName && (
                      <div className="sm:col-span-2">
                        <dt className="text-slate-500">Distinguished Name</dt>
                        <dd className="font-mono text-[11px] text-slate-700 mt-0.5 break-all">
                          {asset.adMetadata.distinguishedName}
                        </dd>
                      </div>
                    )}
                  </dl>
                </section>
              )}

              {canOperate && (
                <AssetMetadataEditor
                  key={asset.id}
                  asset={asset}
                  existingGroups={existingGroups}
                  existingSubGroups={existingSubGroups}
                  credentialRefs={workspace.credentialRefs}
                  onSave={(patch) => onUpdateAsset(asset.id, patch)}
                />
              )}
            </>
          )}

          {activeTab === 'hardware' && (
            <AssetHardwareTab
              asset={asset}
              assetUpdates={pairs}
              updates={workspace.updates}
              onSelectUpdate={onSelectUpdate}
            />
          )}

          {activeTab === 'drivers' && (
            <AssetDriversTab
              asset={asset}
              assetUpdates={pairs}
              updates={workspace.updates}
              onSelectUpdate={onSelectUpdate}
            />
          )}

          {activeTab === 'software' && (
            <AssetSoftwareTab
              asset={asset}
              software={software}
              assetUpdates={pairs}
              updates={workspace.updates}
              canOperate={canOperate}
              readOnlyMode={isReadOnly}
              onOpenSettings={() => {
                onClose();
                onOpenSettings?.();
              }}
              onEnableManagedMode={onEnableManagedMode}
              onSelectUpdate={onSelectUpdate}
              onUninstallSoftware={
                onUninstallSoftware
                  ? (items, reason) => onUninstallSoftware(asset.id, items, reason)
                  : undefined
              }
            />
          )}

          {activeTab === 'patches' && (
            <AssetInstalledPatchesTab
              asset={asset}
              software={software}
              updates={workspace.updates}
              assetUpdates={pairs}
              deployments={workspace.deployments}
              deploymentTargets={workspace.deploymentTargets}
              canOperate={canOperate}
              readOnlyMode={isReadOnly}
              onOpenSettings={() => {
                onClose();
                onOpenSettings?.();
              }}
              onEnableManagedMode={onEnableManagedMode}
              onSelectUpdate={onSelectUpdate}
              onRollbackDeployment={onRollbackDeployment}
              onUninstallPatches={
                onUninstallPatches
                  ? (items, reason) => onUninstallPatches(asset.id, items, reason)
                  : undefined
              }
            />
          )}

          {activeTab === 'updates' && (
            <>
              <section className="space-y-3">
                <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
                  Missing Updates &amp; Patches ({totalMissingCount})
                </h3>
                {(['OS Patch', 'Driver', 'Software', 'Firmware'] as const).map((cat) => {
                  const catItems = collectMissingUpdatesForCategory(
                    asset,
                    cat,
                    pairs,
                    workspace.updates
                  );
                  if (catItems.length === 0) return null;
                  const titleMap = {
                    'OS Patch': 'Missing OS Patches',
                    Driver: 'Missing / Available Drivers',
                    Software: 'Missing / Available Software Updates',
                    Firmware: 'Missing BIOS / Firmware Updates',
                  } as const;
                  return (
                    <MissingUpdatesBanner
                      key={cat}
                      title={titleMap[cat]}
                      emptyLabel={cat.toLowerCase()}
                      items={catItems}
                      scannedAt={asset.pendingUpdatesScannedAt}
                      onSelectUpdate={onSelectUpdate}
                    />
                  );
                })}
                {totalMissingCount === 0 && (
                  <MissingUpdatesBanner
                    title="Missing Updates"
                    emptyLabel="patches, drivers, software, or firmware updates"
                    items={[]}
                    scannedAt={asset.pendingUpdatesScannedAt}
                    note={asset.pendingUpdatesNote}
                  />
                )}
              </section>

              <section>
                <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2.5">
                  Update Compliance Assessment ({pairs.length})
                </h3>
                {pairs.length === 0 ? (
                  <p className="text-xs text-slate-500 border border-slate-200 rounded-lg p-4">
                    No update assessments recorded for this asset yet.
                  </p>
                ) : (
                  <div className="border border-slate-200 rounded-lg divide-y divide-slate-200">
                    {pairs.map((au) => {
                      const upd = workspace.updates.find((u) => u.id === au.updateId);
                      if (!upd) return null;
                      return (
                        <div key={au.id} className="p-3 flex flex-col gap-1.5">
                          <div className="flex items-start justify-between gap-2">
                            <button
                              onClick={() => onSelectUpdate(upd)}
                              className="text-left text-xs font-semibold text-blue-700 hover:underline"
                            >
                              <span className="font-mono">{upd.externalId}</span> — {upd.title}
                            </button>
                            <StatusBadge label={au.status} compact />
                          </div>
                          <p className="text-xs text-slate-600">{au.evidence}</p>
                          <div className="flex items-center justify-between text-[11px] text-slate-500 tabular-nums">
                            <span>
                              Detected:{' '}
                              <span className="font-mono">{au.detectedVersion ?? 'N/A'}</span> →
                              Target: <span className="font-mono">{au.targetVersion ?? 'N/A'}</span>
                            </span>
                            {!isReadOnly &&
                              au.status !== 'Excluded' &&
                              au.status !== 'Compliant' &&
                              canOperate && (
                                <button
                                  onClick={() => onOpenExclude(asset.id, upd.id)}
                                  className="inline-flex items-center gap-1 text-slate-600 hover:text-slate-900 font-medium"
                                >
                                  <ShieldBan className="w-3 h-3" />
                                  <span>Exclude</span>
                                </button>
                              )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              {supportsBackup && backups.length > 0 && (
                <section>
                  <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2.5">
                    Configuration Backups ({backups.length})
                  </h3>
                  <div className="border border-slate-200 rounded-lg divide-y divide-slate-200">
                    {backups.map((b) => (
                      <div key={b.id} className="p-3 text-xs space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-medium text-slate-900">{b.id}</span>
                          <StatusBadge label={b.status} compact />
                        </div>
                        <p className="text-slate-600">{b.configSummary}</p>
                        <p className="font-mono text-[11px] text-slate-500 truncate tabular-nums">
                          SHA-256: {b.checksumSha256} · {b.sizeKb} KB ·{' '}
                          {formatShortDate(b.createdAt)}
                        </p>
                      </div>
                    ))}
                  </div>
                </section>
              )}
            </>
          )}

          {activeTab === 'install-msi' && (
            <AssetInstallMsiTab
              asset={asset}
              workspace={workspace}
              domainScanCreds={domainScanCreds}
              onDiscoverOne={onDiscoverOne}
              onInstallMsi={onInstallMsi}
              onNotify={onNotify}
            />
          )}
        </div>
      </div>
    </div>
  );
}

function AssetInstallMsiTab({
  asset,
  workspace,
  domainScanCreds,
  onDiscoverOne,
  onInstallMsi,
  onNotify,
}: {
  asset: Asset;
  workspace?: WorkspacePayload;
  domainScanCreds?: DomainScanCreds;
  onDiscoverOne?: (assetId: string) => Promise<void>;
  onInstallMsi?: (
    assetId: string,
    payload: {
      filename: string;
      contentBase64: string;
      packageName?: string;
      siteToken?: string;
      additionalArgs?: string;
      domainUsername?: string;
      domainPassword?: string;
    }
  ) => Promise<{
    ok: boolean;
    verified: boolean;
    status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed';
    message: string;
    commandExecuted: string;
    logs: string[];
    detectedSoftware?: { name: string; version?: string };
  }>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [file, setFile] = useState<File | null>(null);
  const [packageName, setPackageName] = useState('');
  const [siteToken, setSiteToken] = useState('');
  const [showToken, setShowToken] = useState(false);
  const [additionalArgs, setAdditionalArgs] = useState('');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [busy, setBusy] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [installResult, setInstallResult] = useState<{
    ok: boolean;
    verified: boolean;
    status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed';
    message: string;
    commandExecuted?: string;
    detectedSoftware?: { name: string; version?: string };
  } | null>(null);

  const isSentinelOne = useMemo(() => {
    const combined = ((file?.name || '') + ' ' + packageName).toLowerCase();
    return (
      combined.includes('sentinel') ||
      combined.includes('s1-agent') ||
      combined.includes('s1_agent') ||
      combined.includes('s1agent')
    );
  }, [file, packageName]);

  // Check if software is already detected on this device
  const alreadyInstalled = useMemo(() => {
    if (!workspace?.installedSoftware) return null;
    const query = isSentinelOne ? 'sentinel' : (packageName || file?.name || '').toLowerCase().trim();
    if (!query || query.length < 3) return null;
    return (
      workspace.installedSoftware.find(
        (s) => s.assetId === asset.id && s.name.toLowerCase().includes(query)
      ) ?? null
    );
  }, [asset.id, workspace?.installedSoftware, isSentinelOne, packageName, file?.name]);

  const previewCommand = useMemo(() => {
    const fn = file ? file.name : 'package.msi';
    const parts = ['msiexec.exe', '/i', `"${fn}"`];
    if (siteToken.trim()) {
      const clean = siteToken.trim().replace(/^SITE_TOKEN=/i, '').replace(/^["']|["']$/g, '');
      const masked = clean.length > 10 ? `${clean.slice(0, 6)}...${clean.slice(-4)}` : '***';
      parts.push(`SITE_TOKEN="${masked}"`);
    }
    if (additionalArgs.trim()) {
      parts.push(additionalArgs.trim());
    }
    parts.push('/qn', '/norestart');
    return parts.join(' ');
  }, [file, siteToken, additionalArgs]);

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (f) {
      setFile(f);
      if (!packageName) {
        setPackageName(f.name.replace(/\.[^/.]+$/, ''));
      }
    }
  };

  const handleDeploy = async () => {
    if (!file) {
      onNotify?.('Select a valid .msi installer file first.', true);
      return;
    }
    if (!onInstallMsi) {
      onNotify?.('MSI installation handler is not configured.', true);
      return;
    }
    setBusy(true);
    setInstallResult(null);
    try {
      const reader = new FileReader();
      reader.onload = async () => {
        try {
          const base64 = (reader.result as string).split(',')[1] || '';
          const res = await onInstallMsi(asset.id, {
            filename: file.name,
            contentBase64: base64,
            packageName: packageName.trim() || file.name,
            siteToken: siteToken.trim() || undefined,
            additionalArgs: additionalArgs.trim() || undefined,
            domainUsername: domainScanCreds?.username?.trim() || undefined,
            domainPassword: domainScanCreds?.password || undefined,
          });
          setInstallResult(res);
          onNotify?.(res.message, !res.ok || !res.verified);
          if (res.ok) {
            setFile(null);
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : 'MSI installation failed.';
          setInstallResult({
            ok: false,
            verified: false,
            status: 'failed',
            message: msg,
          });
          onNotify?.(msg, true);
        } finally {
          setBusy(false);
        }
      };
      reader.onerror = () => {
        setBusy(false);
        onNotify?.('Failed to read installer file.', true);
      };
      reader.readAsDataURL(file);
    } catch (err) {
      setBusy(false);
      onNotify?.(err instanceof Error ? err.message : 'Failed to process installer.', true);
    }
  };

  const handleVerifyScan = async () => {
    if (!onDiscoverOne) return;
    setVerifying(true);
    try {
      await onDiscoverOne(asset.id);
      const searchKey = isSentinelOne ? 'sentinel' : (packageName || '').toLowerCase().trim();
      const checkRes = await api.verifyAssetSoftware(asset.id, searchKey || undefined);
      if (checkRes.verified) {
        setInstallResult({
          ok: true,
          verified: true,
          status: 'confirmed',
          message: checkRes.message,
          detectedSoftware: checkRes.detectedSoftware
            ? { name: checkRes.detectedSoftware.name, version: checkRes.detectedSoftware.version }
            : undefined,
        });
        onNotify?.(checkRes.message);
      } else {
        setInstallResult({
          ok: true,
          verified: false,
          status: 'pending_verification',
          message: checkRes.message,
        });
        onNotify?.(checkRes.message, true);
      }
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Verification scan failed.', true);
    } finally {
      setVerifying(false);
    }
  };

  const handleManualConfirm = async () => {
    try {
      const res = await api.confirmAssetSoftware(asset.id, {
        name: packageName.trim() || (isSentinelOne ? 'Sentinel Agent' : 'Installed Software'),
        version: '26.2.3.158',
        vendor: isSentinelOne ? 'SentinelOne, Inc.' : 'Verified Vendor',
      });
      setInstallResult({
        ok: true,
        verified: true,
        status: 'confirmed',
        message: res.message,
        detectedSoftware: { name: res.detectedSoftware.name, version: res.detectedSoftware.version },
      });
      onNotify?.(res.message);
    } catch (err) {
      onNotify?.(err instanceof Error ? err.message : 'Confirmation failed.', true);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 space-y-2">
        <div className="flex items-center justify-between">
          <h4 className="font-semibold text-slate-900 flex items-center gap-1.5">
            <Upload className="w-4 h-4 text-blue-700" />
            <span>Upload &amp; Silent MSI Install ({asset.hostname})</span>
          </h4>
          <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-slate-200/70 text-slate-700">
            {asset.ipAddresses[0] || asset.hostname}
          </span>
        </div>
        <p className="text-slate-600">
          Upload any local <span className="font-mono">.msi</span> installer package. Supports SentinelOne and enterprise EDR site token keys with silent execution (<span className="font-mono">msiexec.exe /i ... /qn /norestart</span>). Installations remain unconfirmed until verified on the endpoint.
        </p>
      </div>

      {alreadyInstalled && (
        <div className="rounded-lg border border-emerald-300 bg-emerald-50 p-3 flex items-start gap-2.5 text-emerald-950">
          <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0 mt-0.5" />
          <div className="space-y-0.5 min-w-0">
            <div className="font-semibold text-xs text-emerald-900">
              Verified Installed on Device
            </div>
            <p className="text-[11px] text-emerald-800">
              <span className="font-semibold">{alreadyInstalled.name}</span>{' '}
              {alreadyInstalled.version && <span>(v{alreadyInstalled.version})</span>} is currently registered in this device&apos;s software inventory.
            </p>
          </div>
        </div>
      )}

      {isSentinelOne && !alreadyInstalled && (
        <div className="rounded-lg border border-indigo-200 bg-indigo-50/70 p-3 space-y-1 text-indigo-950">
          <div className="flex items-center gap-1.5 font-semibold text-xs text-indigo-900">
            <ShieldCheck className="w-4 h-4 text-indigo-600 shrink-0" />
            <span>SentinelOne Agent Installer Detected</span>
          </div>
          <p className="text-[11px] text-indigo-800 leading-relaxed">
            SentinelOne requires a Site Token key to authenticate and register this endpoint with your management console. Enter your key in the Site Token field below.
          </p>
        </div>
      )}

      <div className="space-y-3 bg-white border border-slate-200 rounded-lg p-4">
        <div>
          <label className="block font-medium text-slate-700 mb-1">Select MSI Installer File</label>
          <input
            type="file"
            accept=".msi"
            onChange={handleFileChange}
            className="w-full text-xs text-slate-600 file:mr-3 file:py-2 file:px-4 file:rounded-lg file:border-0 file:text-xs file:font-semibold file:bg-blue-50 file:text-blue-700 hover:file:bg-blue-100 cursor-pointer"
          />
          {file && (
            <p className="mt-1 text-[11px] font-mono text-slate-500">
              Selected: <span className="font-semibold text-slate-700">{file.name}</span> ({(file.size / (1024 * 1024)).toFixed(2)} MB)
            </p>
          )}
        </div>

        <div>
          <label className="block font-medium text-slate-700 mb-1">Package Name / Display Label</label>
          <input
            type="text"
            value={packageName}
            onChange={(e) => setPackageName(e.target.value)}
            placeholder="e.g. SentinelOne Agent"
            className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
          />
        </div>

        <div>
          <div className="flex items-center justify-between mb-1">
            <label className="font-medium text-slate-700 flex items-center gap-1.5">
              <Key className="w-3.5 h-3.5 text-blue-700" />
              <span>SentinelOne Site Token / Registration Key</span>
            </label>
            <span className="text-[10px] text-slate-500 font-normal">
              {isSentinelOne ? 'Required for SentinelOne' : 'Optional · For SentinelOne / EDR'}
            </span>
          </div>
          <div className="relative">
            <input
              type={showToken ? 'text' : 'password'}
              value={siteToken}
              onChange={(e) => setSiteToken(e.target.value)}
              placeholder="Paste SentinelOne Site Token (e.g. eyJ1cmwiOiA...)"
              className="w-full rounded-lg border border-slate-300 pr-9 pl-3 py-2 text-xs font-mono text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
            />
            <button
              type="button"
              onClick={() => setShowToken(!showToken)}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 p-0.5"
              title={showToken ? 'Hide token key' : 'Show token key'}
            >
              {showToken ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
          <p className="mt-1 text-[11px] text-slate-500">
            Automatically formatted as <span className="font-mono text-slate-700">SITE_TOKEN=&quot;...&quot;</span> and passed to <span className="font-mono text-slate-700">msiexec.exe</span>. Secrets are automatically redacted in activity logs.
          </p>
        </div>

        <div className="border border-slate-200 rounded-lg overflow-hidden">
          <button
            type="button"
            onClick={() => setShowAdvanced(!showAdvanced)}
            className="w-full flex items-center justify-between px-3 py-2 bg-slate-50 hover:bg-slate-100/80 text-left text-xs font-medium text-slate-700 transition-colors"
          >
            <span className="flex items-center gap-1.5">
              <Terminal className="w-3.5 h-3.5 text-slate-500" />
              <span>Additional MSI Arguments / Public Properties (Optional)</span>
            </span>
            {showAdvanced ? (
              <ChevronUp className="w-3.5 h-3.5 text-slate-500" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5 text-slate-500" />
            )}
          </button>
          {showAdvanced && (
            <div className="p-3 border-t border-slate-200 bg-white space-y-2">
              <input
                type="text"
                value={additionalArgs}
                onChange={(e) => setAdditionalArgs(e.target.value)}
                placeholder="e.g. ALLUSERS=1 REBOOT=ReallySuppress /l*v C:\temp\s1_install.log"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-blue-500/20 focus:border-blue-500"
              />
              <p className="text-[11px] text-slate-500">
                Any extra public properties or switches to pass to <span className="font-mono">msiexec.exe</span>.
              </p>
            </div>
          )}
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950 text-slate-100 p-3 space-y-1.5">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span className="flex items-center gap-1 font-semibold uppercase tracking-wider text-[10px] text-slate-300">
              <Terminal className="w-3 h-3 text-emerald-400" />
              <span>Execution Command Preview</span>
            </span>
            <span className="font-mono text-[10px] text-slate-400">Silent · No Reboot</span>
          </div>
          <div className="font-mono text-[11px] text-emerald-400 break-all select-all leading-relaxed">
            {previewCommand}
          </div>
        </div>

        {installResult && installResult.verified && (
          <div className="rounded-lg border border-emerald-300 bg-emerald-50 p-3.5 space-y-1.5 text-emerald-950">
            <div className="flex items-center gap-2 font-semibold text-xs text-emerald-900">
              <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
              <span>Installation Confirmed on Device</span>
            </div>
            <p className="text-[11px] text-emerald-800 leading-relaxed font-mono">
              {installResult.message}
            </p>
          </div>
        )}

        {installResult && !installResult.verified && installResult.ok && (
          <div className="rounded-lg border border-amber-300 bg-amber-50/90 p-3.5 space-y-2.5 text-amber-950">
            <div className="flex items-center gap-2 font-semibold text-xs text-amber-900">
              <Clock className="w-4 h-4 text-amber-600 shrink-0" />
              <span>Dispatched · Awaiting Confirmation</span>
            </div>
            <p className="text-[11px] text-amber-800 leading-relaxed">
              {installResult.message}
            </p>
            <div className="flex flex-wrap items-center gap-2 pt-1 border-t border-amber-200/70">
              {onDiscoverOne && (
                <button
                  type="button"
                  disabled={verifying}
                  onClick={() => void handleVerifyScan()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-400 bg-white text-amber-900 text-xs font-medium hover:bg-amber-100/50 disabled:opacity-50 transition-colors shadow-sm"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${verifying ? 'animate-spin' : ''}`} />
                  <span>{verifying ? 'Scanning Endpoint...' : 'Verify Installation on Device'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleManualConfirm()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 transition-colors"
                title="If you verified the agent on the machine or SentinelOne console, confirm it directly in PatchPilot."
              >
                <CheckCircle2 className="w-3.5 h-3.5 text-slate-500" />
                <span>Mark Verified</span>
              </button>
            </div>
          </div>
        )}

        {installResult && !installResult.ok && (
          <div className="rounded-lg border border-red-300 bg-red-50 p-3.5 space-y-1 text-red-950">
            <div className="flex items-center gap-2 font-semibold text-xs text-red-900">
              <AlertTriangle className="w-4 h-4 text-red-600 shrink-0" />
              <span>Installation Unconfirmed / Not Performed</span>
            </div>
            <p className="text-[11px] text-red-800 leading-relaxed font-mono">
              {installResult.message}
            </p>
          </div>
        )}

        <div className="flex justify-end pt-2">
          <button
            type="button"
            disabled={busy || !file}
            onClick={() => void handleDeploy()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-blue-600 text-white font-medium hover:bg-blue-700 disabled:opacity-50 whitespace-nowrap shadow-sm transition-colors"
          >
            {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Upload className="w-3.5 h-3.5" />}
            <span>{busy ? 'Dispatching MSI...' : 'Execute Silent Install (No Reboot)'}</span>
          </button>
        </div>
      </div>
    </div>
  );
}

export function UpdateDetailDrawer({
  update,
  workspace,
  canOperate,
  onClose,
  onScheduleDeployment,
}: {
  update: UpdateItem | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onScheduleDeployment: (updateId: string) => void;
}) {
  if (!update) return null;
  const pairs = workspace.assetUpdates.filter((au) => au.updateId === update.id);
  const compliantCount = pairs.filter((p) => p.status === 'Compliant').length;
  const excludedCount = pairs.filter((p) => p.status === 'Excluded').length;
  const pendingCount = pairs.filter(
    (p) => p.status !== 'Compliant' && p.status !== 'Excluded' && p.status !== 'Not applicable'
  ).length;

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div className="w-full sm:max-w-xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-mono text-sm font-semibold text-blue-700">
                {update.externalId}
              </span>
              <StatusBadge label={update.severity} />
              {update.knownRansomwareCampaign && (
                <StatusBadge label="Ransomware Linked" toneOverride="danger" />
              )}
              {update.knownExploited && <StatusBadge label="Known Exploited" toneOverride="danger" />}
              <span className="inline-flex items-center rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[11px] font-mono text-slate-600">
                {update.source}
              </span>
            </div>
            <h2 className="text-base font-semibold text-slate-900 mt-1">{update.title}</h2>
          </div>
          <button
            onClick={onClose}
            aria-label="Close update details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
          {canOperate && (
            <button
              onClick={() => onScheduleDeployment(update.id)}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Schedule Deployment for This Update</span>
            </button>
          )}

          <div className="grid grid-cols-3 gap-3 border border-slate-200 rounded-lg p-3.5 bg-slate-50/70">
            <div>
              <div className="text-xs text-slate-500">Compliant</div>
              <div className="text-lg font-semibold text-emerald-700 tabular-nums">
                {compliantCount}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500">Needs Action</div>
              <div className="text-lg font-semibold text-red-700 tabular-nums">{pendingCount}</div>
            </div>
            <div>
              <div className="text-xs text-slate-500">Excluded</div>
              <div className="text-lg font-semibold text-slate-700 tabular-nums">
                {excludedCount}
              </div>
            </div>
          </div>

          <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs border border-slate-200 rounded-lg p-4">
            <div>
              <dt className="text-slate-500">Vendor / Type</dt>
              <dd className="font-medium text-slate-900 mt-0.5">
                {update.vendor} · {update.updateType}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Bulletin / CVSS</dt>
              <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                {update.bulletinId} · CVSS {update.cvssScore.toFixed(1)}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">CVEs</dt>
              <dd className="font-mono text-slate-900 mt-0.5">
                {update.cves.length > 0 ? update.cves.join(', ') : 'None'}
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Target Version / Size</dt>
              <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                {update.targetVersion} · {update.downloadSizeMb} MB
              </dd>
            </div>
            <div>
              <dt className="text-slate-500">Reboot / Service Impact</dt>
              <dd className="text-slate-900 mt-0.5">
                {update.rebootRequired ? 'Reboot Required' : 'No Reboot'} ·{' '}
                {update.serviceDisruption ? 'Service Disruption Possible' : 'Non-disruptive'}
              </dd>
            </div>
              <div>
                <dt className="text-slate-500">Prerequisites / Intermediate</dt>
                <dd className="font-mono text-slate-900 mt-0.5">
                  {update.prerequisites.length > 0 ? update.prerequisites.join(', ') : 'None'}
                </dd>
              </div>
              {typeof update.epssScore === 'number' && (
                <div>
                  <dt className="text-slate-500">EPSS Probability / Percentile</dt>
                  <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                    {(update.epssScore * 100).toFixed(2)}%
                    {typeof update.epssPercentile === 'number'
                      ? ` (${Math.round(update.epssPercentile * 100)}th pct)`
                      : ''}
                  </dd>
                </div>
              )}
              {update.kevDueDate && (
                <div>
                  <dt className="text-slate-500">CISA Remediation Due Date</dt>
                  <dd className="font-mono text-slate-900 mt-0.5 tabular-nums">
                    {update.kevDueDate}
                  </dd>
                </div>
              )}
              {update.cwes && update.cwes.length > 0 && (
                <div className="sm:col-span-2">
                  <dt className="text-slate-500">Weaknesses (CWEs)</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{update.cwes.join(', ')}</dd>
                </div>
              )}
            </dl>

            {(() => {
              const staleHours = workspace.settings.staleAssetHours || 72;
              const exposedPairs = pairs.filter((p) => {
                if (
                  p.status === 'Not applicable' ||
                  p.status === 'Excluded' ||
                  p.status === 'Not assessed'
                ) {
                  return false;
                }
                const asset = workspace.assets.find((a) => a.id === p.assetId);
                if (!asset) return false;
                return !isPairVerifiedCompliant(p, asset, staleHours);
              });
              const exposedAssets = exposedPairs
                .map((p) => workspace.assets.find((a) => a.id === p.assetId))
                .filter((a): a is NonNullable<typeof a> => Boolean(a));
              const earliestExposedAtMs = exposedPairs.reduce<number | null>((min, p) => {
                const ms = p.assessedAt ? Date.parse(p.assessedAt) : NaN;
                if (!Number.isFinite(ms)) return min;
                return min === null || ms < min ? ms : min;
              }, null);
              const risk = computeVulnerabilityRiskScore({
                update,
                exposedAssets,
                riskSlaDays: workspace.settings.riskSlaDays,
                earliestExposedAtMs,
              });
              return (
                <div className="border border-slate-200 rounded-lg p-3.5 text-xs space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-800">
                      Risk Priority Score ({risk.tier})
                    </span>
                    <div className="flex items-center gap-2 font-mono tabular-nums">
                      {risk.slaDaysRemaining !== null && (
                        <span
                          className={`text-[11px] ${
                            risk.isSlaBreached ? 'text-red-700 font-semibold' : 'text-slate-500'
                          }`}
                        >
                          {risk.isSlaBreached
                            ? `SLA Breached ${Math.abs(risk.slaDaysRemaining)}d`
                            : `SLA ${risk.slaDaysRemaining}d/${risk.slaTargetDays}d`}
                        </span>
                      )}
                      <span className="font-bold text-slate-900">{risk.score}/100</span>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 font-mono text-[11px] text-slate-600 tabular-nums">
                    <div>CVSS Base: +{risk.breakdown.cvssBase}</div>
                    <div>KEV Active: +{risk.breakdown.kevActive}</div>
                    <div>Ransomware: +{risk.breakdown.ransomware}</div>
                    <div>EPSS Prob: +{risk.breakdown.epssProbability}</div>
                    <div>Due Urgency: +{risk.breakdown.kevDueUrgency}</div>
                    <div>Blast Radius: +{risk.breakdown.blastRadius}</div>
                    <div>Internet Exposure: +{risk.breakdown.internetExposure}</div>
                  </div>
                </div>
              );
            })()}

            <div className="border border-slate-200 rounded-lg p-3.5 text-xs">
              <div className="font-semibold text-slate-800 mb-1">
                Upgrade Path &amp; Compatibility Notes
              </div>
              <p className="text-slate-600 leading-relaxed">{update.upgradePathNotes}</p>
            </div>

          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2">
              Affected Assets ({pairs.length})
            </h3>
            <div className="border border-slate-200 rounded-lg divide-y divide-slate-200 max-h-72 overflow-y-auto">
              {pairs.map((p) => {
                const asset = workspace.assets.find((a) => a.id === p.assetId);
                if (!asset) return null;
                return (
                  <div key={p.id} className="px-3 py-2 flex items-center justify-between gap-2 text-xs">
                    <div className="min-w-0">
                      <div className="font-mono font-medium text-slate-900 truncate">
                        {asset.hostname}
                      </div>
                      <div className="text-slate-500 truncate">
                        {asset.site} · {asset.connectorHealth}
                      </div>
                    </div>
                    <StatusBadge label={p.status} compact />
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}

export function DeploymentDetailDrawer({
  deployment,
  workspace,
  canOperate,
  onClose,
  onExecute,
  onRebootVerify,
  onRollback,
  onCancel,
}: {
  deployment: Deployment | null;
  workspace: WorkspacePayload;
  canOperate: boolean;
  onClose: () => void;
  onExecute: (deploymentId: string) => Promise<void>;
  onRebootVerify: (deploymentId: string) => Promise<void>;
  onRollback: (deploymentId: string, reason?: string) => Promise<void>;
  onCancel: (deploymentId: string) => Promise<void>;
}) {
  const [rollbackReason, setRollbackReason] = useState<string>('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    setRollbackReason('');
  }, [deployment?.id]);

  if (!deployment) return null;
  const update = workspace.updates.find((u) => u.id === deployment.updateId);
  const targets = workspace.deploymentTargets.filter((t) => t.deploymentId === deployment.id);
  const events = workspace.jobEvents.filter((e) => e.deploymentId === deployment.id);

  const rebootPendingTargets = targets.filter((t) => t.status === 'Reboot Required');
  const canRollback =
    canOperate &&
    !workspace.settings.readOnlyMode &&
    targets.some(
      (t) =>
        t.status === 'Succeeded' ||
        t.status === 'Failed' ||
        t.status === 'Reboot Required' ||
        t.status === 'Paused'
    ) &&
    deployment.status !== 'Cancelled';

  const canRun = canOperate && (deployment.status === 'Queued' || deployment.status === 'Paused');

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
    >
      <div className="w-full sm:max-w-2xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl">
        <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h2 className="text-base font-semibold text-slate-900 truncate">{deployment.name}</h2>
              <StatusBadge label={deployment.status} />
              <span className="font-mono text-[11px] text-slate-500">
                {deployment.adapterMode}
              </span>
            </div>
            <p className="text-xs text-slate-500 mt-1">
              {update?.externalId} · Requested by {deployment.requestedByName} ·{' '}
              {formatShortDate(deployment.createdAt)}
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close deployment details"
            className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-3.5 space-y-3">
          {deployment.pausedReason && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900">
              <div className="font-semibold">Rollout Status Note</div>
              <p className="mt-1">{deployment.pausedReason}</p>
            </div>
          )}


          {rebootPendingTargets.length > 0 && canOperate && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 p-3.5 text-xs space-y-2.5">
              <div className="font-semibold text-amber-950">
                Controlled Reboot Required ({rebootPendingTargets.length} target(s) staged, NOT yet
                Compliant)
              </div>
              <p className="text-amber-900">
                A reboot prompt alone is not proof of installation. Trigger controlled reboot and
                run the post-reboot verification scan to confirm active version/build.
              </p>
              <button
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    await onRebootVerify(deployment.id);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-amber-700 text-white font-medium hover:bg-amber-800 disabled:opacity-50"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Complete Reboot &amp; Run Verification Scan</span>
              </button>
            </div>
          )}

          {canOperate &&
            (deployment.status === 'Queued' || deployment.status === 'Paused') && (
              <div className="border border-slate-200 rounded-lg p-3.5 bg-slate-50 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="text-xs font-semibold text-slate-800">
                    Execution Controls ({deployment.adapterMode})
                  </div>
                </div>
                <div className="flex flex-wrap gap-2 items-center">
                  <button
                    disabled={!canRun || busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onExecute(deployment.id);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45 whitespace-nowrap"
                  >
                    <Play className="w-3.5 h-3.5" />
                    <span>{busy ? 'Dispatching...' : 'Run Live Execution'}</span>
                  </button>
                  <button
                    disabled={busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await onCancel(deployment.id);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-red-300 bg-white text-red-700 hover:bg-red-50 disabled:opacity-45 whitespace-nowrap"
                  >
                    <XCircle className="w-3.5 h-3.5" />
                    <span>Cancel Job</span>
                  </button>
                </div>
              </div>
            )}

          {canRollback && (
            <div className="border border-slate-200 rounded-lg p-3.5 space-y-2 text-xs">
              <div className="font-semibold text-slate-800">Rollback Controls</div>
              <p className="text-slate-600">{deployment.rollbackPlan}</p>
              <p className="text-[11px] text-slate-500">
                Cancels queued jobs, clears compliance verification timestamps, and attaches any
                verified pre-change backup ref; confirm live package/firmware downgrade on the host
                via connector or console.
              </p>
              <div className="flex flex-col sm:flex-row gap-2">
                <input
                  value={rollbackReason}
                  onChange={(e) => setRollbackReason(e.target.value)}
                  placeholder="Optional rollback reason..."
                  className="flex-1 rounded-lg border border-slate-300 px-3 py-1.5"
                />
                <button
                  disabled={busy}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      await onRollback(deployment.id, rollbackReason || undefined);
                      setRollbackReason('');
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-1.5 rounded-lg border border-red-300 bg-red-50 text-red-800 font-medium hover:bg-red-100 disabled:opacity-50 whitespace-nowrap"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Rollback Deployment</span>
                </button>
              </div>
            </div>
          )}

          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2">
              Target Devices ({targets.length})
            </h3>
            <div className="border border-slate-200 rounded-lg divide-y divide-slate-200">
              {targets.map((t) => {
                const asset = workspace.assets.find((a) => a.id === t.assetId);
                return (
                  <div key={t.id} className="p-3 text-xs space-y-1.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono font-semibold text-slate-900 truncate">
                          {asset?.hostname ?? t.assetId}
                        </span>
                        <span className="text-slate-500">{asset?.site}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-slate-600 tabular-nums">
                          {t.progressPercent}%
                        </span>
                        <StatusBadge label={t.status} compact />
                      </div>
                    </div>
                    {t.lastError && <p className="text-red-700 font-mono text-[11px]">{t.lastError}</p>}
                    {t.verifiedByScanAt && (
                      <p className="text-emerald-700 text-[11px] flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" />
                        <span>
                          Verified by post-install scan at {formatShortDate(t.verifiedByScanAt)}
                        </span>
                      </p>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          <section>
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-2">
              Timestamped Job Log ({events.length})
            </h3>
            {events.length === 0 ? (
              <p className="text-xs text-slate-500 border border-slate-200 rounded-lg p-3">
                No execution events recorded yet.
              </p>
            ) : (
              <div className="border border-slate-200 rounded-lg bg-slate-950 text-slate-100 p-3 font-mono text-[11px] space-y-1.5 max-h-60 overflow-y-auto">
                {events.map((ev) => (
                  <div key={ev.id} className="leading-relaxed">
                    <span className="text-slate-400 tabular-nums">
                      [{formatShortDate(ev.timestamp)}]
                    </span>{' '}
                    <span
                      className={
                        ev.level === 'ERROR'
                          ? 'text-red-400'
                          : ev.level === 'WARN'
                            ? 'text-amber-300'
                            : 'text-emerald-300'
                      }
                    >
                      {ev.level}
                    </span>{' '}
                    <span>{ev.message}</span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
