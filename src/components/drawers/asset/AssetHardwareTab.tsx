import {
  AlertTriangle,
  BatteryCharging,
  Cpu,
  HardDrive,
  Laptop,
  MemoryStick,
  Monitor,
  Network,
  ShieldCheck,
} from 'lucide-react';
import { useState } from 'react';
import { assessAssetHardwareLifecycle } from '../../../../shared/hardwareLifecycle.ts';
import type { Asset, AssetUpdate, PreInstallSafetyCheck, UpdateItem } from '../../../../shared/types/index.ts';
import {
  MissingUpdatesBanner,
  collectMissingUpdatesForCategory,
} from '../../dashboard/MissingUpdatesBanner.tsx';
import { formatShortDate, StatusBadge } from '../../ui/StatusBadge.tsx';

function Field({ label, value, breakAll = false }: { label: string; value: string; breakAll?: boolean }) {
  return (
    <div>
      <dt className="text-slate-500">{label}</dt>
      <dd className={`font-mono text-slate-900 mt-0.5 tabular-nums ${breakAll ? 'break-all' : ''}`}>
        {value}
      </dd>
    </div>
  );
}

export function AssetHardwareTab({
  asset,
  assetUpdates = [],
  updates = [],
  canOperate = false,
  onRunRestorePoint,
  onSelectUpdate,
}: {
  asset: Asset;
  assetUpdates?: AssetUpdate[];
  updates?: UpdateItem[];
  canOperate?: boolean;
  onRunRestorePoint?: (
    assetId: string,
    suspendBitlocker?: boolean
  ) => Promise<PreInstallSafetyCheck | undefined>;
  onSelectUpdate?: (update: UpdateItem) => void;
}) {
  const [suspendBitlocker, setSuspendBitlocker] = useState(false);
  const [checkingRestore, setCheckingRestore] = useState(false);
  const [lastCheck, setLastCheck] = useState<PreInstallSafetyCheck | null>(null);

  const lifecycle = assessAssetHardwareLifecycle(asset);
  const isWindowsHost = ['Windows Desktop', 'Windows Laptop', 'Windows Server'].includes(
    asset.assetType
  );
  const hw = asset.hardware;

  const lifecycleAndSafeguardCards = (
    <>
      <section className="rounded-lg border border-slate-200 p-3 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-semibold text-slate-900">
            Hardware, BIOS &amp; Warranty Lifecycle
          </span>
          <StatusBadge label={lifecycle.overallHealth} compact />
        </div>
        <dl className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[11px] tabular-nums">
          <div>
            <dt className="text-slate-500">Warranty</dt>
            <dd className="font-medium text-slate-900 mt-0.5">
              {lifecycle.warrantyStatus}
              {lifecycle.warrantyEndDate ? ` (${lifecycle.warrantyEndDate})` : ''}
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">Purchase Age</dt>
            <dd className="font-mono text-slate-900 mt-0.5">
              {lifecycle.ageYears !== null ? `${lifecycle.ageYears} yrs` : 'Unset'}
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">BIOS Health</dt>
            <dd className="font-medium text-slate-900 mt-0.5">
              {lifecycle.biosHealth}
              {lifecycle.biosAgeYears !== null ? ` (${lifecycle.biosAgeYears}y)` : ''}
            </dd>
          </div>
          <div>
            <dt className="text-slate-500">OS / Storage</dt>
            <dd className="font-medium text-slate-900 mt-0.5">
              {lifecycle.osSupportStatus} · {lifecycle.diskHealth}
            </dd>
          </div>
        </dl>
        {lifecycle.reasons.length > 0 && (
          <p className="text-[11px] text-amber-800">{lifecycle.reasons.join(' · ')}</p>
        )}
      </section>

      {isWindowsHost && canOperate && onRunRestorePoint && (
        <section className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-slate-900 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-blue-700" />
              <span>Pre-Patch Snapshot &amp; Restore Point Check</span>
            </div>
            <button
              type="button"
              disabled={checkingRestore}
              onClick={async () => {
                setCheckingRestore(true);
                try {
                  const res = await onRunRestorePoint(asset.id, suspendBitlocker);
                  if (res) setLastCheck(res);
                } finally {
                  setCheckingRestore(false);
                }
              }}
              className="px-3 py-1.5 rounded-md bg-blue-700 text-white text-[11px] font-medium hover:bg-blue-800 disabled:opacity-50"
            >
              {checkingRestore ? 'Checking…' : 'Run Pre-Patch Check & Restore Point'}
            </button>
          </div>
          <label className="flex items-center gap-2 text-[11px] text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={suspendBitlocker}
              onChange={(e) => setSuspendBitlocker(e.target.checked)}
            />
            <span>Suspend BitLocker protection for 1 reboot (for BIOS/firmware updates)</span>
          </label>
          {lastCheck && (
            <div className="rounded border border-slate-200 bg-white px-2.5 py-2 text-[11px] text-slate-700 space-y-0.5 tabular-nums">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-medium">
                <span className={lastCheck.safe ? 'text-emerald-700' : 'text-red-700'}>
                  Safety: {lastCheck.safe ? 'Clear' : lastCheck.reason || 'Blocked'}
                </span>
                <span>Restore Point: {lastCheck.restorePointStatus ?? 'Skipped'}</span>
                {lastCheck.bitlockerStatus && <span>BitLocker: {lastCheck.bitlockerStatus}</span>}
                {lastCheck.bitlockerSuspended && (
                  <span className="text-blue-700">Suspended for 1 reboot</span>
                )}
              </div>
              {lastCheck.restorePointDetail && (
                <div className="text-slate-600">{lastCheck.restorePointDetail}</div>
              )}
            </div>
          )}
        </section>
      )}
    </>
  );

  if (!hw) {
    return (
      <div className="space-y-3 text-xs">
        {lifecycleAndSafeguardCards}
        <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-center text-xs text-slate-600 space-y-1">
          <div className="font-semibold text-slate-800">No hardware inventory collected yet</div>
          <p>
            Click Scan Device to read CPU, RAM modules, physical disks, volumes, GPUs, BIOS,
            motherboard, battery, and network adapter details.
          </p>
        </div>
      </div>
    );
  }

  const ramModules = hw.ramModules ?? [];
  const physicalDisks = hw.physicalDisks ?? [];
  const gpus = hw.gpus ?? [];
  const drivers = hw.drivers ?? [];
  const warnings = hw.warnings ?? [];

  const firmwareAssessed = assetUpdates
    .map((au) => ({
      au,
      upd: updates.find((u) => u.id === au.updateId),
    }))
    .filter((entry): entry is { au: AssetUpdate; upd: UpdateItem } =>
      Boolean(entry.upd && entry.upd.updateType === 'Firmware')
    );

  const missingFirmware = collectMissingUpdatesForCategory(
    asset,
    'Firmware',
    assetUpdates,
    updates
  );

  return (
    <div className="space-y-3 text-xs">
      {lifecycleAndSafeguardCards}
      <MissingUpdatesBanner
        title="Missing BIOS / Firmware Updates"
        emptyLabel="BIOS or firmware updates"
        items={missingFirmware}
        scannedAt={asset.pendingUpdatesScannedAt}
        note={missingFirmware.length > 0 ? asset.pendingUpdatesNote : null}
        onSelectUpdate={onSelectUpdate}
      />
      {warnings.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 p-3 text-amber-900 space-y-1">
          <div className="font-semibold flex items-center gap-1.5">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>Partial Scan Notice</span>
          </div>
          {warnings.map((w, i) => (
            <p key={`${w}-${i}`} className="text-[11px]">
              {w}
            </p>
          ))}
        </div>
      )}

      {/* System Identity & OS */}
      <section className="rounded-lg border border-slate-200 p-3 space-y-3">
        <div className="font-semibold text-slate-900 flex items-center gap-1.5">
          <Laptop className="w-4 h-4 text-blue-700" />
          <span>System Identity &amp; Operating System</span>
        </div>
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2.5">
          <Field
            label="Model"
            value={hw.systemModel || asset.model || 'N/A'}
          />
          <Field
            label="Chassis / Domain"
            value={`${hw.chassisType || 'N/A'} · ${hw.domainOrWorkgroup || 'N/A'}`}
          />
          <Field
            label="OS Name &amp; Exact Version"
            value={`${hw.osName}${hw.osDisplayVersion && !hw.osName.includes(hw.osDisplayVersion) ? ` ${hw.osDisplayVersion}` : ''} ${hw.osVersion}${hw.osBuild ? ` (Build ${hw.osBuild})` : ''}`}
          />
          <Field label="Kernel / Install Date" value={`${hw.kernelVersion} · ${hw.osInstallDate || 'N/A'}`} />
          <Field label="Uptime" value={`${hw.uptimeHours} hrs`} />
          <Field label="Virtualization" value={hw.virtualization || 'Bare Metal / Physical'} />
        </dl>
      </section>

      {/* Processor */}
      <section className="rounded-lg border border-slate-200 p-3 space-y-3">
        <div className="font-semibold text-slate-900 flex items-center gap-1.5">
          <Cpu className="w-4 h-4 text-blue-700" />
          <span>Processor</span>
        </div>
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2.5">
          <Field label="CPU Model" value={hw.cpuModel} />
          <Field label="Socket" value={hw.cpuSocket || 'N/A'} />
          <Field label="Physical Cores / Threads" value={`${hw.cpuCores} cores · ${hw.cpuThreads} threads`} />
          <Field
            label="Clock / Architecture"
            value={`${hw.cpuSpeedMhz ? `${hw.cpuSpeedMhz} MHz` : 'N/A'}${hw.cpuMaxClockMhz ? ` (max ${hw.cpuMaxClockMhz} MHz)` : ''} · ${hw.architecture}`}
          />
        </dl>
      </section>

      {/* Memory & Physical RAM Modules */}
      <section className="rounded-lg border border-slate-200 overflow-hidden">
        <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 font-semibold text-slate-900 flex items-center justify-between gap-2">
          <span className="flex items-center gap-1.5">
            <MemoryStick className="w-4 h-4 text-blue-700" />
            <span>
              Memory: {hw.ramTotalGb} GB ({hw.ramTotalMb.toLocaleString()} MB)
              {typeof hw.ramAvailableGb === 'number' ? ` · ${hw.ramAvailableGb} GB free` : ''}
            </span>
          </span>
          {ramModules.length > 0 && (
            <span className="text-[11px] font-normal text-slate-600 tabular-nums">
              {ramModules.length} DIMM(s)
            </span>
          )}
        </div>
        {ramModules.length === 0 ? (
          <div className="p-4 text-slate-500">
            Physical RAM module slots not exposed by this host/environment.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">Slot</th>
                  <th scope="col" className="px-3 py-2 font-medium">Capacity / Type</th>
                  <th scope="col" className="px-3 py-2 font-medium">Speed</th>
                  <th scope="col" className="px-3 py-2 font-medium">Part #</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 font-mono text-[11px] tabular-nums">
                {ramModules.map((m, idx) => (
                  <tr key={`${m.slot}-${idx}`}>
                    <td className="px-3 py-2 font-semibold text-slate-900">{m.slot}</td>
                    <td className="px-3 py-2 text-slate-800">
                      {m.capacityGb} GB {m.memoryType}
                    </td>
                    <td className="px-3 py-2 text-slate-700">
                      {m.speedMhz ? `${m.speedMhz} MHz` : 'N/A'}
                    </td>
                    <td className="px-3 py-2 text-slate-600">
                      {m.partNumber || 'N/A'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Graphics / GPUs */}
      {gpus.length > 0 && (
        <section className="rounded-lg border border-slate-200 overflow-hidden">
          <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 font-semibold text-slate-900 flex items-center gap-1.5">
            <Monitor className="w-4 h-4 text-blue-700" />
            <span>Graphics Adapters ({gpus.length})</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">GPU Name</th>
                  <th scope="col" className="px-3 py-2 font-medium">VRAM</th>
                  <th scope="col" className="px-3 py-2 font-medium">Driver Version</th>
                  <th scope="col" className="px-3 py-2 font-medium">Driver Date</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 font-mono text-[11px] tabular-nums">
                {gpus.map((g, idx) => (
                  <tr key={`${g.name}-${idx}`}>
                    <td className="px-3 py-2 font-semibold text-slate-900">{g.name}</td>
                    <td className="px-3 py-2 text-slate-700">
                      {g.vramMb ? `${g.vramMb >= 1024 ? `${(g.vramMb / 1024).toFixed(1)} GB` : `${g.vramMb} MB`}` : 'N/A'}
                    </td>
                    <td className="px-3 py-2 text-slate-700">{g.driverVersion || 'N/A'}</td>
                    <td className="px-3 py-2 text-slate-600">{g.driverDate || 'N/A'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* BIOS & Motherboard */}
      <section className="rounded-lg border border-slate-200 p-3 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="font-semibold text-slate-900">BIOS / Firmware &amp; System Board</div>
          <div className="flex flex-wrap items-center gap-2">
            {drivers.length > 0 && (
              <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] font-mono text-slate-700 tabular-nums">
                {drivers.length} signed driver(s)
              </span>
            )}
            {firmwareAssessed.map(({ au, upd }) => (
              <span
                key={au.id}
                className="inline-flex items-center gap-1.5 text-[11px]"
              >
                <StatusBadge label={au.status} compact />
                <span className="font-mono text-slate-600">
                  {upd.externalId} ({au.detectedVersion ?? 'N/A'} → {au.targetVersion ?? upd.targetVersion})
                </span>
              </span>
            ))}
          </div>
        </div>
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-2.5">
          <Field
            label="BIOS Vendor / Version"
            value={`${hw.biosVendor || 'N/A'} · ${hw.biosVersion || 'N/A'}`}
          />
          <Field label="BIOS Release Date" value={hw.biosReleaseDate || 'N/A'} />
          <Field
            label="Motherboard"
            value={hw.boardProduct || 'N/A'}
          />
          <Field label="Board Serial" value={hw.boardSerial || 'N/A'} />
          <Field
            label="Device Serial / System UUID"
            value={`${asset.serialNumber}${hw.systemUuid ? ` / ${hw.systemUuid}` : ''}`}
            breakAll
          />
          {hw.systemFamily && <Field label="System SKU / Family" value={hw.systemFamily} />}
        </dl>
      </section>

      {/* Physical Storage Drives */}
      {physicalDisks.length > 0 && (
        <section className="rounded-lg border border-slate-200 overflow-hidden">
          <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 font-semibold text-slate-900 flex items-center gap-1.5">
            <HardDrive className="w-4 h-4 text-blue-700" />
            <span>Physical Storage Drives ({physicalDisks.length})</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">Model</th>
                  <th scope="col" className="px-3 py-2 font-medium">Type / Bus</th>
                  <th scope="col" className="px-3 py-2 font-medium text-right">Size</th>
                  <th scope="col" className="px-3 py-2 font-medium">Health / Serial</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 font-mono text-[11px] tabular-nums">
                {physicalDisks.map((d, idx) => (
                  <tr key={`${d.model}-${idx}`}>
                    <td className="px-3 py-2 font-semibold text-slate-900">{d.model}</td>
                    <td className="px-3 py-2 text-slate-700">
                      {d.mediaType} · {d.busType}
                    </td>
                    <td className="px-3 py-2 text-right font-semibold text-slate-900">
                      {d.sizeGb} GB
                    </td>
                    <td className="px-3 py-2 text-slate-600">
                      {d.healthStatus || 'N/A'}
                      {d.serialNumber ? ` · ${d.serialNumber}` : ''}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Logical Disk Volumes */}
      <section className="rounded-lg border border-slate-200 overflow-hidden">
        <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 font-semibold text-slate-900 flex items-center gap-1.5">
          <HardDrive className="w-4 h-4 text-blue-700" />
          <span>Logical Disk Volumes ({hw.disks.length})</span>
        </div>
        {hw.disks.length === 0 ? (
          <div className="p-4 text-slate-500">No disk volume details reported.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th scope="col" className="px-3 py-2 font-medium">Mount / Drive</th>
                  <th scope="col" className="px-3 py-2 font-medium">FS / Label</th>
                  <th scope="col" className="px-3 py-2 font-medium text-right">Used</th>
                  <th scope="col" className="px-3 py-2 font-medium text-right">Free</th>
                  <th scope="col" className="px-3 py-2 font-medium text-right">Total</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 font-mono text-[11px] tabular-nums">
                {hw.disks.map((d, idx) => (
                  <tr key={`${d.mount}-${idx}`}>
                    <td className="px-3 py-2 font-semibold text-slate-900">{d.mount}</td>
                    <td className="px-3 py-2 text-slate-600">
                      {d.filesystem}
                      {d.label ? ` · ${d.label}` : ''}
                    </td>
                    <td className="px-3 py-2 text-right text-slate-700">
                      {d.usedGb} GB
                      {typeof d.usedPercent === 'number' ? ` (${d.usedPercent}%)` : ''}
                    </td>
                    <td className="px-3 py-2 text-right text-emerald-700">{d.freeGb} GB</td>
                    <td className="px-3 py-2 text-right font-semibold text-slate-900">
                      {d.totalGb} GB
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Battery (if laptop/UPS) */}
      {hw.battery && (
        <section className="rounded-lg border border-slate-200 p-3 flex items-center justify-between gap-4">
          <div className="font-semibold text-slate-900 flex items-center gap-1.5">
            <BatteryCharging className="w-4 h-4 text-blue-700" />
            <span>Battery</span>
          </div>
          <div className="font-mono text-slate-800 tabular-nums">
            {hw.battery.chargePercent !== null ? `${hw.battery.chargePercent}% · ` : ''}
            {hw.battery.status}
            {hw.battery.designCapacityMwh ? ` · ${hw.battery.designCapacityMwh} mWh design` : ''}
          </div>
        </section>
      )}

      {/* Network Interfaces */}
      <section className="rounded-lg border border-slate-200 overflow-hidden">
        <div className="px-3 py-2 bg-slate-50 border-b border-slate-200 font-semibold text-slate-900 flex items-center gap-1.5">
          <Network className="w-4 h-4 text-blue-700" />
          <span>Network Interfaces ({hw.networkInterfaces.length})</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
              <tr>
                <th scope="col" className="px-3 py-2 font-medium">Interface</th>
                <th scope="col" className="px-3 py-2 font-medium">IP / Gateway</th>
                <th scope="col" className="px-3 py-2 font-medium">MAC / Link</th>
                <th scope="col" className="px-3 py-2 font-medium">Family / DNS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 font-mono text-[11px] tabular-nums">
              {hw.networkInterfaces.map((n, idx) => (
                <tr key={`${n.name}-${n.ip}-${idx}`}>
                  <td className="px-3 py-2 align-top">
                    <div className="font-medium text-slate-900">
                      {n.name}
                      {n.internal ? ' (loopback)' : ''}
                    </div>
                    {n.description && (
                      <div className="text-[10px] text-slate-500 max-w-[190px] truncate">
                        {n.description}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 align-top text-slate-800">
                    <div>{n.ip}</div>
                    {n.gateway && <div className="text-[10px] text-slate-500">GW {n.gateway}</div>}
                  </td>
                  <td className="px-3 py-2 align-top text-slate-600">
                    <div>{n.mac}</div>
                    {(n.speedMbps || n.status) && (
                      <div className="text-[10px] text-slate-500">
                        {n.status || ''}
                        {n.status && n.speedMbps ? ' · ' : ''}
                        {n.speedMbps ? `${n.speedMbps} Mbps` : ''}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 align-top text-slate-500">
                    <div>{n.family}</div>
                    {n.dnsServers && n.dnsServers.length > 0 && (
                      <div className="text-[10px] truncate max-w-[140px]">
                        DNS {n.dnsServers.join(', ')}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="text-[11px] text-slate-500">
        Collected {formatShortDate(hw.collectedAt)} via {hw.collectionSources.join(' · ')}
      </div>
    </div>
  );
}
