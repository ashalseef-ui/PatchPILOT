import { Download, RefreshCw, Tag, Trash2, Users } from 'lucide-react';
import { useState } from 'react';
import type { CredentialRef, Criticality, DeploymentRing, EnvironmentType } from '../../shared/types.ts';

export function AssetBulkBar({
  selectedCount,
  totalFilteredCount,
  allFilteredSelected,
  existingGroups,
  existingSubGroups = [],
  rings,
  credentialRefs = [],
  busy,
  onSelectAllFiltered,
  onClearSelection,
  onScanSelected,
  onBulkUpdate,
  onExportSelected,
  onDeleteSelected,
}: {
  selectedCount: number;
  totalFilteredCount: number;
  allFilteredSelected: boolean;
  existingGroups: string[];
  existingSubGroups?: string[];
  rings: DeploymentRing[];
  credentialRefs?: CredentialRef[];
  busy: boolean;
  onSelectAllFiltered: () => void;
  onClearSelection: () => void;
  onScanSelected: () => Promise<void>;
  onBulkUpdate: (patch: {
    groupTag?: string;
    subGroupTag?: string;
    criticality?: Criticality;
    environment?: EnvironmentType;
    ringId?: string;
    addTag?: string;
    credentialRefId?: string | null;
  }) => Promise<void>;
  onExportSelected: () => void;
  onDeleteSelected: () => Promise<void>;
}) {
  const [groupInput, setGroupInput] = useState('');
  const [subGroupInput, setSubGroupInput] = useState('');
  const [tagInput, setTagInput] = useState('');
  const [envValue, setEnvValue] = useState<EnvironmentType | ''>('');
  const [critValue, setCritValue] = useState<Criticality | ''>('');
  const [ringValue, setRingValue] = useState('');
  const [credValue, setCredValue] = useState('');
  const [confirmDelete, setConfirmDelete] = useState(false);

  if (selectedCount === 0) return null;

  return (
    <div className="bg-blue-50 border border-blue-200 rounded-lg px-4 py-3 text-xs space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-blue-950 tabular-nums">
            {selectedCount} asset(s) selected
          </span>
          {!allFilteredSelected && totalFilteredCount > selectedCount && (
            <button
              type="button"
              onClick={onSelectAllFiltered}
              className="text-blue-700 font-medium underline hover:text-blue-900"
            >
              Select all {totalFilteredCount} filtered
            </button>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={onScanSelected}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-50"
          >
            <RefreshCw className={`w-3 h-3 ${busy ? 'animate-spin' : ''}`} />
            <span>{busy ? 'Scanning...' : 'Manual Scan Selected'}</span>
          </button>
          <button
            type="button"
            onClick={onExportSelected}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100"
          >
            <Download className="w-3 h-3" />
            <span>Export CSV</span>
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
                Confirm Remove ({selectedCount})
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

      {/* Grouping & Metadata Assignment Controls */}
      <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-blue-200/80">
        <div className="inline-flex items-center gap-1.5">
          <Users className="w-3.5 h-3.5 text-blue-800" />
          <input
            list="asset-group-suggestions"
            value={groupInput}
            onChange={(e) => setGroupInput(e.target.value)}
            placeholder="Group name (e.g. Finance PCs)"
            className="rounded border border-blue-300 bg-white px-2 py-1 text-xs w-44"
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
            Set Group
          </button>
        </div>

        <div className="inline-flex items-center gap-1.5">
          <input
            list="asset-subgroup-suggestions"
            value={subGroupInput}
            onChange={(e) => setSubGroupInput(e.target.value)}
            placeholder="Sub-group (e.g. Win11)"
            className="rounded border border-blue-300 bg-white px-2 py-1 text-xs w-40"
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
            className="px-2.5 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100 disabled:opacity-45"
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
            className="rounded border border-blue-300 bg-white px-2 py-1 text-xs w-28"
          />
          <button
            type="button"
            disabled={busy || !tagInput.trim()}
            onClick={async () => {
              await onBulkUpdate({ addTag: tagInput.trim() });
              setTagInput('');
            }}
            className="px-2.5 py-1 rounded border border-blue-300 bg-white text-blue-900 font-medium hover:bg-blue-100 disabled:opacity-45"
          >
            Add Tag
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
          <option value="">Set Environment...</option>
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
          <option value="">Set Criticality...</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>

        <select
          aria-label="Bulk assign ring"
          value={ringValue}
          onChange={async (e) => {
            const val = e.target.value;
            setRingValue(val);
            if (val) {
              await onBulkUpdate({ ringId: val });
              setRingValue('');
            }
          }}
          className="rounded border border-blue-300 bg-white px-2 py-1 text-xs"
        >
          <option value="">Set Ring...</option>
          {rings.map((r) => (
            <option key={r.id} value={r.id}>
              {r.name} Ring
            </option>
          ))}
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
            className="rounded border border-blue-300 bg-white px-2 py-1 text-xs max-w-[220px]"
          >
            <option value="">Bind Credential...</option>
            <option value="__UNASSIGN__">Unassign Credential</option>
            {credentialRefs.map((cr) => (
              <option key={cr.id} value={cr.id}>
                {cr.name} ({cr.protocol})
              </option>
            ))}
          </select>
        )}
      </div>
    </div>
  );
}
