import { ChevronDown, ChevronUp, ShieldBan } from 'lucide-react';
import { useMemo, useState } from 'react';
import { findMatchingStagedPatch, formatByteSize } from '../../../shared/patchRepoUtils.ts';
import type {
  Asset,
  AssetUpdate,
  ConfigurationBackup,
  Connector,
  CredentialRef,
  Criticality,
  DeploymentRing,
  EnvironmentType,
  PendingUpdateCategory,
  StagedPatchFile,
  UpdateItem,
} from '../../../shared/types.ts';
import { usePatchDownloadProgress } from '../../hooks/usePatchDownloadProgress.ts';
import { AssetMetadataEditor } from './AssetDetailTabs.tsx';
import {
  MissingUpdatesBanner,
  collectMissingUpdatesForCategory,
  summarizeMissingCategorySizes,
} from '../dashboard/MissingUpdatesBanner.tsx';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';

export function AssetOverviewTabContent({
  asset,
  softwareCount,
  missingCount,
  connector,
  ring,
  boundCredential,
  canOperate,
  existingGroups,
  existingSubGroups,
  credentialRefs,
  onUpdateAsset,
}: {
  asset: Asset;
  softwareCount: number;
  missingCount: number;
  connector?: Connector;
  ring?: DeploymentRing;
  boundCredential?: CredentialRef;
  canOperate: boolean;
  existingGroups: string[];
  existingSubGroups: string[];
  credentialRefs: CredentialRef[];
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
}) {
  const [showAdDetails, setShowAdDetails] = useState(false);

  return (
    <>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
        <div className="rounded-lg border border-slate-200 p-2.5 bg-slate-50/70">
          <div className="text-slate-500">CPU / RAM</div>
          <div className="font-mono font-semibold text-slate-900 mt-0.5 tabular-nums">
            {asset.hardware
              ? `${asset.hardware.cpuThreads}T · ${asset.hardware.ramTotalGb} GB`
              : 'Not scanned'}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 p-2.5 bg-slate-50/70">
          <div className="text-slate-500">Disk Volumes</div>
          <div className="font-mono font-semibold text-slate-900 mt-0.5 tabular-nums">
            {asset.hardware ? asset.hardware.disks.length : 0}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 p-2.5 bg-slate-50/70">
          <div className="text-slate-500">Installed Apps</div>
          <div className="font-mono font-semibold text-slate-900 mt-0.5 tabular-nums">
            {softwareCount}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 p-2.5 bg-slate-50/70">
          <div className="text-slate-500">Missing Updates</div>
          <div
            className={`font-mono font-semibold mt-0.5 tabular-nums ${
              missingCount > 0 ? 'text-amber-700' : 'text-emerald-700'
            }`}
          >
            {missingCount}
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
        <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <button
            type="button"
            onClick={() => setShowAdDetails((v) => !v)}
            className="w-full px-3 py-2 flex items-center justify-between text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            <span>Active Directory Details</span>
            {showAdDetails ? (
              <ChevronUp className="w-3.5 h-3.5 text-slate-400" />
            ) : (
              <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
            )}
          </button>
          {showAdDetails && (
            <dl className="px-3 pb-3 pt-1 border-t border-slate-100 grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1.5 text-xs">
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
          )}
        </section>
      )}

      {canOperate && (
        <AssetMetadataEditor
          key={asset.id}
          asset={asset}
          existingGroups={existingGroups}
          existingSubGroups={existingSubGroups}
          credentialRefs={credentialRefs}
          onSave={(patch) => onUpdateAsset(asset.id, patch)}
        />
      )}
    </>
  );
}

export function AssetUpdatesTabContent({
  asset,
  pairs,
  updates,
  stagedPatches = [],
  totalMissingCount,
  isReadOnly,
  canOperate,
  supportsBackup,
  backups,
  onSelectUpdate,
  onOpenExclude,
  onPreCheckExistingFiles,
  onCollectRequiredPatches,
  onScheduleDeployment,
  onEnableManagedMode,
  onNotify,
}: {
  asset: Asset;
  pairs: AssetUpdate[];
  updates: UpdateItem[];
  stagedPatches?: StagedPatchFile[];
  totalMissingCount: number;
  isReadOnly: boolean;
  canOperate: boolean;
  supportsBackup: boolean;
  backups: ConfigurationBackup[];
  onSelectUpdate: (update: UpdateItem) => void;
  onOpenExclude: (assetId: string, updateId: string) => void;
  onPreCheckExistingFiles?: () => Promise<StagedPatchFile[]>;
  onCollectRequiredPatches?: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onScheduleDeployment?: (updateId: string) => void;
  onEnableManagedMode?: () => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [downloadingCategory, setDownloadingCategory] = useState<PendingUpdateCategory | null>(
    null
  );
  const [precheckingExisting, setPrecheckingExisting] = useState(false);

  const downloadProgress = usePatchDownloadProgress(
    downloadingCategory !== null && !precheckingExisting
  );

  const categories = ['OS Patch', 'Driver', 'Software', 'Firmware'] as const;
  const titleMap: Record<PendingUpdateCategory, string> = {
    'OS Patch': 'Missing OS Patches',
    Driver: 'Missing / Available Drivers',
    Software: 'Missing / Available Software Updates',
    Firmware: 'Missing BIOS / Firmware Updates',
  };
  const downloadLabelMap: Record<PendingUpdateCategory, string> = {
    'OS Patch': 'Download OS Patches',
    Driver: 'Download Drivers',
    Software: 'Download Software',
    Firmware: 'Download Firmware',
  };

  const categoryEntries = useMemo(
    () =>
      categories.map((cat) => {
        const items = collectMissingUpdatesForCategory(asset, cat, pairs, updates, stagedPatches);
        const summary = summarizeMissingCategorySizes(items);
        return { cat, items, summary };
      }),
    [asset, pairs, updates, stagedPatches]
  );

  const allItems = useMemo(
    () => categoryEntries.flatMap((entry) => entry.items),
    [categoryEntries]
  );
  const overallSizes = useMemo(() => summarizeMissingCategorySizes(allItems), [allItems]);
  const totalStagedReadyCount = useMemo(
    () => allItems.filter((item) => Boolean(item.stagedFile)).length,
    [allItems]
  );
  const osSizeBytes = categoryEntries.find((e) => e.cat === 'OS Patch')?.summary.totalBytes ?? 0;
  const driverSizeBytes = categoryEntries.find((e) => e.cat === 'Driver')?.summary.totalBytes ?? 0;

  const handleDownloadCategory = async (
    category: PendingUpdateCategory,
    pendingIds: string[]
  ) => {
    if (!onCollectRequiredPatches || pendingIds.length === 0) return;
    setDownloadingCategory(category);
    setPrecheckingExisting(true);
    try {
      let remainingIds = pendingIds;
      if (onPreCheckExistingFiles) {
        const freshStaged = await onPreCheckExistingFiles();
        remainingIds = pendingIds.filter((id) => {
          const upd = updates.find((u) => u.id === id);
          return !findMatchingStagedPatch(freshStaged, upd ? upd : { id });
        });
      }
      if (remainingIds.length === 0) {
        onNotify?.(`All files for ${titleMap[category]} are already stored in your local repository.`);
        return;
      }
      setPrecheckingExisting(false);
      await onCollectRequiredPatches(remainingIds, titleMap[category]);
    } finally {
      setPrecheckingExisting(false);
      setDownloadingCategory(null);
    }
  };

  return (
    <>
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
              Missing Updates &amp; Patches ({totalMissingCount})
            </h3>
            {allItems.length > 0 && (
              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className="font-mono font-semibold text-slate-800 bg-slate-100 border border-slate-200 rounded px-2 py-0.5 tabular-nums">
                  Total Size: {overallSizes.label}
                </span>
                {osSizeBytes > 0 && (
                  <span className="font-mono text-slate-600 bg-white border border-slate-200 rounded px-1.5 py-0.5 tabular-nums">
                    OS: {formatByteSize(osSizeBytes)}
                  </span>
                )}
                {driverSizeBytes > 0 && (
                  <span className="font-mono text-slate-600 bg-white border border-slate-200 rounded px-1.5 py-0.5 tabular-nums">
                    Drivers: {formatByteSize(driverSizeBytes)}
                  </span>
                )}
                <span className="text-emerald-800 bg-emerald-50 border border-emerald-200 rounded px-1.5 py-0.5 font-medium tabular-nums">
                  {totalStagedReadyCount}/{allItems.length} ready in repo
                </span>
              </div>
            )}
          </div>

          {canOperate && isReadOnly && allItems.length > 0 && (
            onEnableManagedMode ? (
              <button
                type="button"
                onClick={() => void onEnableManagedMode()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-300 bg-amber-50 text-amber-900 text-xs font-medium hover:bg-amber-100 whitespace-nowrap"
              >
                <span>Enable Managed Mode to Download</span>
              </button>
            ) : (
              <span className="text-[11px] text-amber-800">
                Switch to Managed Mode to download patches.
              </span>
            )
          )}
        </div>

        {totalMissingCount > 0 && (asset.pendingUpdatesRebootPending || asset.pendingUpdatesWuaOk === false || asset.pendingUpdatesNote) && (
          <div className="mb-2.5 rounded-lg border border-amber-200 bg-amber-50/75 px-3 py-2 text-xs text-amber-950 flex items-start gap-2">
            <span className="font-medium shrink-0">
              {asset.pendingUpdatesRebootPending
                ? 'Restart required:'
                : asset.pendingUpdatesWuaOk === false
                  ? 'Windows Update check incomplete:'
                  : 'Scan note:'}
            </span>
            <span className="break-words">
              {asset.pendingUpdatesNote ||
                'Windows Update may not detect recently uninstalled patches until the device restarts or Windows Update completes cleanly.'}
            </span>
          </div>
        )}

        {categoryEntries.map(({ cat, items }) => {
          if (items.length === 0) return null;
          return (
            <MissingUpdatesBanner
              key={cat}
              category={cat}
              downloadLabel={downloadLabelMap[cat]}
              title={titleMap[cat]}
              emptyLabel={cat.toLowerCase()}
              items={items}
              scannedAt={asset.pendingUpdatesScannedAt}
              updates={updates}
              stagedPatches={stagedPatches}
              canDownload={canOperate && !isReadOnly && Boolean(onCollectRequiredPatches)}
              anyDownloadActive={downloadingCategory !== null}
              isCategoryDownloading={downloadingCategory === cat}
              precheckingExisting={downloadingCategory === cat && precheckingExisting}
              downloadProgress={downloadingCategory === cat ? downloadProgress : undefined}
              onDownloadCategory={handleDownloadCategory}
              onSelectUpdate={onSelectUpdate}
              onScheduleDeployment={canOperate && !isReadOnly ? onScheduleDeployment : undefined}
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
            wuaOk={asset.pendingUpdatesWuaOk}
            rebootPending={asset.pendingUpdatesRebootPending}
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
              const upd = updates.find((u) => u.id === au.updateId);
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
                      Detected: <span className="font-mono">{au.detectedVersion ?? 'N/A'}</span> →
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
                  SHA-256: {b.checksumSha256} · {b.sizeKb} KB · {formatShortDate(b.createdAt)}
                </p>
              </div>
            ))}
          </div>
        </section>
      )}
    </>
  );
}
