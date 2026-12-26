import { ChevronDown, ChevronUp, Download, Radio, RefreshCw, Square, Tag, Trash2, Users } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { SCAN_SCOPES } from '../../../shared/scanScopes.ts';
import type { CredentialRef, Criticality, EnvironmentType, ScanScope } from '../../../shared/types/index.ts';
import { useActiveScan } from '../../utils/activityStore.ts';

export function AssetBulkBar({
  selectedCount,
  totalFilteredCount,
  allFilteredSelected,
  existingGroups,
  existingSubGroups = [],
  credentialRefs = [],
  busy,
  onSelectAllFiltered,
  onClearSelection,
  onScanSelected,
  onScanScopeSelected,
  onBulkUpdate,
  onExportSelected,
  onDeleteSelected,
  onWakeOnLan,
}: {
  selectedCount: number;
  totalFilteredCount: number;
  allFilteredSelected: boolean;
  existingGroups: string[];
  existingSubGroups?: string[];
  credentialRefs?: CredentialRef[];
  busy: boolean;
  onSelectAllFiltered: () => void;
  onClearSelection: () => void;
  onScanSelected: () => Promise<void> | void;
  onScanScopeSelected?: (scope: ScanScope) => Promise<void> | void;
  onBulkUpdate: (patch: {
    groupTag?: string;
    subGroupTag?: string;
    criticality?: Criticality;
    environment?: EnvironmentType;
    addTag?: string;
    credentialRefId?: string | null;
  }) => Promise<void>;
  onExportSelected: () => void;
  onDeleteSelected: () => Promise<void>;
  onWakeOnLan?: () => Promise<void>;
}) {
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [groupInput, setGroupInput] = useState('');
  const [subGroupInput, setSubGroupInput] = useState('');
  const [tagInput, setTagInput] = useState('');
  const [envValue, setEnvValue] = useState<EnvironmentType | ''>('');
  const [critValue, setCritValue] = useState<Criticality | ''>('');
  const [credValue, setCredValue] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [scanMenuOpen, setScanMenuOpen] = useState(false);
  const scanMenuRef = useRef<HTMLDivElement | null>(null);
  const { activeScan, stoppingScan, stopActiveScan } = useActiveScan();
  const scanActive = busy || Boolean(activeScan);

  useEffect(() => {
    if (!scanMenuOpen) return;
    const onDown = (e: MouseEvent) => {
      if (scanMenuRef.current && !scanMenuRef.current.contains(e.target as Node)) {
        setScanMenuOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setScanMenuOpen(false);
    };
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [scanMenuOpen]);

  if (selectedCount === 0) return null;

  return (
    <div className="bg-blue-50 border border-blue-200 rounded-lg px-3.5 py-2.5 text-xs space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-blue-950 tabular-nums">
            {selectedCount} selected
          </span>
          {!allFilteredSelected && totalFilteredCount > selectedCount && (
            <button
              type="button"
              onClick={onSelectAllFiltered}
              className="text-blue-700 font-medium underline hover:text-blue-900"
            >
              Select all {totalFilteredCount}
            </button>
          )}
          <div className="inline-flex items-center gap-1.5 ml-1">
            <Users className="w-3.5 h-3.5 text-blue-800" />
            <input
              list="asset-group-suggestions"
              value={groupInput}
              onChange={(e) => setGroupInput(e.target.value)}
              placeholder="Assign group..."
              className="rounded border border-blue-300 bg-white px-2 py-1 text-xs w-36"
            />
            <datalist id="asset-group-suggestions">
              {existingGroups.map((g) => (
                <option key={g} value={g} />
              ))}
            </datalist>
            <button
              type="button"
              disabled={busy || !groupInput.trim()}
              onClick={async () => {
                await onBulkUpdate({ groupTag: groupInput.trim() });
                setGroupInput('');
              }}
              className="px-2.5 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100 disabled:opacity-45"
            >
              Set
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div ref={scanMenuRef} className="relative inline-flex rounded shadow-xs">
            <button
              type="button"
              disabled={scanActive}
              onClick={onScanSelected}
              title={activeScan ? `${activeScan.title} is already running` : 'Choose scan options for selected devices'}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-l bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-50"
            >
              <RefreshCw className={`w-3 h-3 ${scanActive ? 'animate-spin' : ''}`} />
              <span>{busy ? 'Scanning...' : activeScan ? 'Scan Running…' : 'Scan'}</span>
            </button>
            <button
              type="button"
              disabled={scanActive}
              onClick={() => setScanMenuOpen((v) => !v)}
              title="Quick select scan type"
              className="inline-flex items-center px-1.5 py-1 rounded-r border-l border-blue-600 bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50"
            >
              <ChevronDown className="w-3 h-3" />
            </button>

            {scanMenuOpen && (
              <div
                role="menu"
                className="absolute right-0 top-full mt-1.5 w-68 bg-white border border-slate-200 rounded-xl shadow-xl z-30 p-1.5 space-y-1 divide-y divide-slate-100"
              >
                <div className="px-2.5 py-1 text-[11px] font-semibold text-slate-400 uppercase tracking-wider">
                  Scan Selected ({selectedCount})
                </div>
                <div className="pt-1 space-y-0.5">
                  {SCAN_SCOPES.map((scope) => (
                    <button
                      key={scope.id}
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setScanMenuOpen(false);
                        if (onScanScopeSelected) {
                          void onScanScopeSelected(scope.id);
                        } else {
                          void onScanSelected();
                        }
                      }}
                      className="w-full text-left flex items-center justify-between gap-2 px-2 py-1.5 rounded-lg text-xs hover:bg-slate-50 transition-colors"
                    >
                      <span className="font-medium text-slate-900">{scope.title}</span>
                      <span className="text-[10px] text-slate-400 font-mono">{scope.approxDuration}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
          {scanActive && (
            <button
              type="button"
              disabled={stoppingScan}
              onClick={() => void stopActiveScan()}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-300 bg-white text-red-700 font-semibold hover:bg-red-50 disabled:opacity-60"
            >
              <Square className="w-2.5 h-2.5 fill-current" />
              <span>{stoppingScan ? 'Stopping…' : 'Stop Scan'}</span>
            </button>
          )}
          {onWakeOnLan && (
            <button
              type="button"
              disabled={busy}
              onClick={onWakeOnLan}
              title="Send Wake-on-LAN magic packet to selected devices"
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100 disabled:opacity-50"
            >
              <Radio className="w-3 h-3 text-blue-700" />
              <span>Wake (WoL)</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100"
          >
            <span>More</span>
            {showAdvanced ? <ChevronUp className="w-3 h-3" /> : <ChevronDown className="w-3 h-3" />}
          </button>
          {!confirmDelete ? (
            <button
              type="button"
              disabled={busy}
              onClick={() => setConfirmDelete(true)}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-red-200 bg-white text-red-700 font-medium hover:bg-red-50 disabled:opacity-50"
            >
              <Trash2 className="w-3 h-3" />
              <span>Remove</span>
            </button>
          ) : (
            <div className="inline-flex items-center gap-1.5">
              <button
                type="button"
                disabled={busy}
                onClick={async () => {
                  setConfirmDelete(false);
                  await onDeleteSelected();
                }}
                className="px-2.5 py-1 rounded bg-red-700 text-white font-medium hover:bg-red-800"
              >
                Confirm ({selectedCount})
              </button>
              <button
                type="button"
                onClick={() => setConfirmDelete(false)}
                className="px-2 py-1 text-slate-600 hover:text-slate-900"
              >
                Cancel
              </button>
            </div>
          )}
          <button
            type="button"
            onClick={() => {
              setConfirmDelete(false);
              onClearSelection();
            }}
            className="px-2 py-1 text-slate-600 hover:text-slate-900"
          >
            Clear
          </button>
        </div>
      </div>

      {showAdvanced && (
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-blue-200/80">
          <div className="inline-flex items-center gap-1.5">
            <input
              list="asset-subgroup-suggestions"
              value={subGroupInput}
              onChange={(e) => setSubGroupInput(e.target.value)}
              placeholder="Sub-group..."
              className="rounded border border-blue-300 bg-white px-2 py-1 text-xs w-32"
            />
            <datalist id="asset-subgroup-suggestions">
              {existingSubGroups.map((sg) => (
                <option key={sg} value={sg} />
              ))}
            </datalist>
            <button
              type="button"
              disabled={busy || !subGroupInput.trim()}
              onClick={async () => {
                await onBulkUpdate({ subGroupTag: subGroupInput.trim() });
                setSubGroupInput('');
              }}
              className="px-2 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100 disabled:opacity-45"
            >
              Set Sub-Group
            </button>
          </div>

          <div className="inline-flex items-center gap-1.5">
            <Tag className="w-3.5 h-3.5 text-blue-800" />
            <input
              value={tagInput}
              onChange={(e) => setTagInput(e.target.value)}
              placeholder="Add tag..."
              className="rounded border border-blue-300 bg-white px-2 py-1 text-xs w-24"
            />
            <button
              type="button"
              disabled={busy || !tagInput.trim()}
              onClick={async () => {
                await onBulkUpdate({ addTag: tagInput.trim() });
                setTagInput('');
              }}
              className="px-2 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100 disabled:opacity-45"
            >
              Add
            </button>
          </div>

          <select
            aria-label="Bulk assign environment"
            value={envValue}
            onChange={async (e) => {
              const val = e.target.value as EnvironmentType | '';
              setEnvValue(val);
              if (val) {
                await onBulkUpdate({ environment: val });
                setEnvValue('');
              }
            }}
            className="rounded border border-blue-300 bg-white px-2 py-1 text-xs"
          >
            <option value="">Environment...</option>
            <option value="Production">Production</option>
            <option value="Staging">Staging</option>
            <option value="Corporate">Corporate</option>
            <option value="Lab">Lab</option>
          </select>

          <select
            aria-label="Bulk assign criticality"
            value={critValue}
            onChange={async (e) => {
              const val = e.target.value as Criticality | '';
              setCritValue(val);
              if (val) {
                await onBulkUpdate({ criticality: val });
                setCritValue('');
              }
            }}
            className="rounded border border-blue-300 bg-white px-2 py-1 text-xs"
          >
            <option value="">Criticality...</option>
            <option value="Critical">Critical</option>
            <option value="High">High</option>
            <option value="Medium">Medium</option>
            <option value="Low">Low</option>
          </select>

          {credentialRefs.length > 0 && (
            <select
              aria-label="Bulk bind credential profile"
              value={credValue}
              onChange={async (e) => {
                const val = e.target.value;
                setCredValue(val);
                if (val === '__UNASSIGN__') {
                  await onBulkUpdate({ credentialRefId: null });
                  setCredValue('');
                } else if (val) {
                  await onBulkUpdate({ credentialRefId: val });
                  setCredValue('');
                }
              }}
              className="rounded border border-blue-300 bg-white px-2 py-1 text-xs max-w-[200px]"
            >
              <option value="">Credential...</option>
              <option value="__UNASSIGN__">Unassign Credential</option>
              {credentialRefs.map((cr) => (
                <option key={cr.id} value={cr.id}>
                  {cr.name}
                </option>
              ))}
            </select>
          )}

          <button
            type="button"
            onClick={onExportSelected}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100 ml-auto"
          >
            <Download className="w-3 h-3" />
            <span>Export CSV</span>
          </button>
        </div>
      )}
    </div>
  );
}
