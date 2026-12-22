import { AlertCircle, CheckCircle2, Info } from 'lucide-react';
import type {
  Asset,
  AssetPendingUpdate,
  AssetUpdate,
  PendingUpdateCategory,
  UpdateItem,
} from '../../shared/types.ts';
import { formatShortDate } from './StatusBadge.tsx';

export interface UnifiedMissingUpdateItem {
  id: string;
  category: PendingUpdateCategory;
  title: string;
  currentVersion: string | null;
  availableVersion: string | null;
  kbId: string | null;
  severity: string | null;
  source: 'Windows Update' | 'WinGet' | 'Catalog';
  rebootRequired: boolean;
  catalogUpdate?: UpdateItem;
}

const NON_MISSING_STATUSES = new Set([
  'Compliant',
  'Excluded',
  'Not applicable',
  'Not assessed',
]);

function mapUpdateTypeToPendingCategory(updateType: UpdateItem['updateType']): PendingUpdateCategory | null {
  if (updateType === 'Firmware') return 'Firmware';
  if (updateType === 'Driver') return 'Driver';
  if (updateType === 'OS Patch') return 'OS Patch';
  if (updateType === 'Application Update') return 'Software';
  return null;
}

export function collectMissingUpdatesForCategory(
  asset: Asset,
  category: PendingUpdateCategory,
  assetUpdates: AssetUpdate[] = [],
  updates: UpdateItem[] = []
): UnifiedMissingUpdateItem[] {
  const out: UnifiedMissingUpdateItem[] = [];
  const seenKbs = new Set<string>();
  const seenTitles = new Set<string>();

  // 1. Live pending updates from Windows Update Agent / WinGet
  const live = (asset.pendingUpdates ?? []).filter((p) => p.category === category);
  for (const p of live) {
    const kbNorm = p.kbId?.trim().toUpperCase() || null;
    const titleNorm = p.title.trim().toLowerCase();
    if (kbNorm) seenKbs.add(kbNorm);
    seenTitles.add(titleNorm);
    out.push({
      id: p.id,
      category: p.category,
      title: p.title,
      currentVersion: p.currentVersion ?? null,
      availableVersion: p.availableVersion ?? null,
      kbId: kbNorm,
      severity: p.severity ?? null,
      source: p.source,
      rebootRequired: Boolean(p.rebootRequired),
    });
  }

  // 2. Open/missing catalog assessments matching this category
  for (const au of assetUpdates) {
    if (NON_MISSING_STATUSES.has(au.status)) continue;
    const upd = updates.find((u) => u.id === au.updateId);
    if (!upd) continue;
    const mapped = mapUpdateTypeToPendingCategory(upd.updateType);
    if (mapped !== category) continue;

    const kbMatch = (upd.externalId || '').match(/\bKB\d{5,8}\b/i) || upd.title.match(/\bKB\d{5,8}\b/i);
    const kbNorm = kbMatch ? kbMatch[0].toUpperCase() : null;
    const titleNorm = upd.title.trim().toLowerCase();
    if ((kbNorm && seenKbs.has(kbNorm)) || seenTitles.has(titleNorm)) continue;
    if (kbNorm) seenKbs.add(kbNorm);
    seenTitles.add(titleNorm);

    out.push({
      id: `cat-${au.id}`,
      category,
      title: `${upd.externalId} — ${upd.title}`,
      currentVersion: au.detectedVersion ?? null,
      availableVersion: au.targetVersion ?? upd.targetVersion ?? null,
      kbId: kbNorm,
      severity: upd.severity ?? null,
      source: 'Catalog',
      rebootRequired: au.status === 'Reboot required' || Boolean(upd.rebootRequired),
      catalogUpdate: upd,
    });
  }

  return out;
}

export function getMissingCountsByCategory(
  asset: Asset,
  assetUpdates: AssetUpdate[] = [],
  updates: UpdateItem[] = []
): Record<PendingUpdateCategory, number> {
  return {
    'OS Patch': collectMissingUpdatesForCategory(asset, 'OS Patch', assetUpdates, updates).length,
    Driver: collectMissingUpdatesForCategory(asset, 'Driver', assetUpdates, updates).length,
    Software: collectMissingUpdatesForCategory(asset, 'Software', assetUpdates, updates).length,
    Firmware: collectMissingUpdatesForCategory(asset, 'Firmware', assetUpdates, updates).length,
  };
}

function sourceBadgeClass(source: AssetPendingUpdate['source']): string {
  if (source === 'Windows Update') return 'border-amber-200 bg-amber-50 text-amber-900';
  if (source === 'WinGet') return 'border-blue-200 bg-blue-50 text-blue-900';
  return 'border-slate-200 bg-slate-100 text-slate-800';
}

export function MissingUpdatesBanner({
  title,
  emptyLabel,
  items,
  scannedAt,
  note,
  updates,
  onSelectUpdate,
}: {
  title: string;
  emptyLabel: string;
  items: UnifiedMissingUpdateItem[];
  scannedAt?: string | null;
  note?: string | null;
  updates?: UpdateItem[];
  onSelectUpdate?: (update: UpdateItem) => void;
}) {
  if (items.length === 0) {
    return (
      <div className="space-y-1.5">
        <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-xs text-emerald-900 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-700 shrink-0" />
            <span>
              {scannedAt
                ? `No missing ${emptyLabel} reported on last scan.`
                : `No missing ${emptyLabel} reported yet — click Scan Device to check live.`}
            </span>
          </div>
          {scannedAt && (
            <span className="text-[11px] text-emerald-800/80 font-mono">
              Scanned {formatShortDate(scannedAt)}
            </span>
          )}
        </div>
        {note && (
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-[11px] text-slate-600 flex items-start gap-1.5">
            <Info className="w-3.5 h-3.5 text-slate-500 shrink-0 mt-0.5" />
            <span className="break-words">{note}</span>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="rounded-lg border border-amber-200 bg-amber-50/60 overflow-hidden text-xs">
      <div className="px-3 py-2 border-b border-amber-200 bg-amber-50 flex flex-wrap items-center justify-between gap-2">
        <div className="font-semibold text-amber-950 flex items-center gap-1.5">
          <AlertCircle className="w-4 h-4 text-amber-700 shrink-0" />
          <span>
            {title} ({items.length})
          </span>
        </div>
        {scannedAt && (
          <span className="text-[11px] text-amber-900/80 font-mono">
            Checked {formatShortDate(scannedAt)}
          </span>
        )}
      </div>
      <div className="overflow-x-auto bg-white">
        <table className="w-full text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
            <tr>
              <th className="px-3 py-1.5 font-medium">Update</th>
              <th className="px-3 py-1.5 font-medium whitespace-nowrap">Version</th>
              <th className="px-3 py-1.5 font-medium whitespace-nowrap">KB</th>
              <th className="px-3 py-1.5 font-medium whitespace-nowrap">Source</th>
              <th className="px-3 py-1.5 font-medium whitespace-nowrap">Notes</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-[11px]">
            {items.map((item) => {
              const versionText =
                item.currentVersion && item.availableVersion
                  ? `${item.currentVersion} → ${item.availableVersion}`
                  : item.availableVersion
                    ? `→ ${item.availableVersion}`
                    : item.currentVersion || '—';
              return (
                <tr key={item.id} className="hover:bg-slate-50">
                  <td className="px-3 py-2 font-medium text-slate-900 max-w-[340px]">
                    {item.catalogUpdate && onSelectUpdate ? (
                      <button
                        type="button"
                        onClick={() => onSelectUpdate(item.catalogUpdate!)}
                        className="text-left text-blue-700 hover:underline"
                      >
                        {item.title}
                      </button>
                    ) : onSelectUpdate ? (
                      <button
                        type="button"
                        onClick={() => {
                          // Find matching update in catalog by KB or title
                          const match = updates?.find(
                            (u) =>
                              (item.kbId && (u.externalId?.toUpperCase() === item.kbId || u.bulletinId?.toUpperCase() === item.kbId || u.title?.toUpperCase().includes(item.kbId))) ||
                              u.title?.toLowerCase().includes(item.title.toLowerCase()) ||
                              item.title.toLowerCase().includes(u.title?.toLowerCase() || '')
                          );
                          if (match) {
                            onSelectUpdate(match);
                          } else {
                            // Fallback dummy update item so drawer opens
                            onSelectUpdate({
                              id: `dyn-${item.id}`,
                              externalId: item.kbId || 'UPDATE',
                              bulletinId: item.kbId || '',
                              title: item.title,
                              vendor: 'Microsoft / Vendor',
                              category: item.category,
                              severity: (item.severity as any) || 'Important',
                              cvssScore: 7.0,
                              epssScore: 0.1,
                              knownExploited: false,
                              affectedProducts: [item.title],
                              targetVersion: item.availableVersion || 'Latest',
                              minRequiredVersion: null,
                              intermediateReleases: [],
                              updateType:
                                item.category === 'OS Patch'
                                  ? 'OS Patch'
                                  : item.category === 'Driver'
                                    ? 'Driver'
                                    : item.category === 'Firmware'
                                      ? 'Firmware'
                                      : 'Application Update',
                              rebootRequired: item.rebootRequired,
                              cves: [],
                              releaseDate: new Date().toISOString(),
                              downloadSizeMb: 15,
                              source: 'Vendor Catalog',
                              supersededBy: null,
                              prerequisites: [],
                              serviceDisruption: false,
                              upgradePathNotes: '',
                              downloadUrl: null,
                              expectedSha256: null,
                              supportStatus: 'Supported',
                              eolDate: null,
                            });
                          }
                        }}
                        className="text-left text-blue-700 hover:underline"
                      >
                        {item.title}
                      </button>
                    ) : (
                      <span>{item.title}</span>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-700 tabular-nums whitespace-nowrap">
                    {versionText}
                  </td>
                  <td className="px-3 py-2 font-mono text-slate-700 whitespace-nowrap">
                    {item.kbId || '—'}
                  </td>
                  <td className="px-3 py-2 whitespace-nowrap">
                    <span
                      className={`inline-block rounded border px-1.5 py-0.5 text-[10px] font-medium ${sourceBadgeClass(item.source)}`}
                    >
                      {item.source}
                    </span>
                  </td>
                  <td className="px-3 py-2 text-slate-600 whitespace-nowrap">
                    {[
                      item.severity,
                      item.rebootRequired ? 'Reboot required' : null,
                    ]
                      .filter(Boolean)
                      .join(' · ') || '—'}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {note && (
        <div className="px-3 py-1.5 border-t border-amber-200/80 bg-amber-50/40 text-[11px] text-amber-900/80 flex items-start gap-1.5">
          <Info className="w-3.5 h-3.5 shrink-0 mt-0.5" />
          <span className="break-words">{note}</span>
        </div>
      )}
    </div>
  );
}
