import { ChevronDown, ChevronUp, ShieldBan } from 'lucide-react';
import { useState } from 'react';
import type {
  Asset,
  AssetUpdate,
  ConfigurationBackup,
  Connector,
  CredentialRef,
  Criticality,
  DeploymentRing,
  EnvironmentType,
  UpdateItem,
} from '../../../shared/types.ts';
import { AssetMetadataEditor } from '../AssetDetailTabs.tsx';
import {
  MissingUpdatesBanner,
  collectMissingUpdatesForCategory,
} from '../MissingUpdatesBanner.tsx';
import { formatShortDate, StatusBadge } from '../StatusBadge.tsx';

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
  totalMissingCount,
  isReadOnly,
  canOperate,
  supportsBackup,
  backups,
  onSelectUpdate,
  onOpenExclude,
}: {
  asset: Asset;
  pairs: AssetUpdate[];
  updates: UpdateItem[];
  totalMissingCount: number;
  isReadOnly: boolean;
  canOperate: boolean;
  supportsBackup: boolean;
  backups: ConfigurationBackup[];
  onSelectUpdate: (update: UpdateItem) => void;
  onOpenExclude: (assetId: string, updateId: string) => void;
}) {
  return (
    <>
      <section className="space-y-3">
        <h3 className="text-xs font-semibold text-slate-500 uppercase tracking-wider">
          Missing Updates &amp; Patches ({totalMissingCount})
        </h3>
        {(['OS Patch', 'Driver', 'Software', 'Firmware'] as const).map((cat) => {
          const catItems = collectMissingUpdatesForCategory(asset, cat, pairs, updates);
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
              updates={updates}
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
