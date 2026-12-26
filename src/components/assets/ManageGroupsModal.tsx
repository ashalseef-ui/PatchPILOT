import { Trash2, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { AutoGroupRule } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

export function ManageGroupsModal({
  workspace,
  existingGroups,
  onClose,
  onRefreshWorkspace,
  onNotify,
}: {
  workspace: WorkspacePayload;
  existingGroups: string[];
  onClose: () => void;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify?: (msg: string, isError?: boolean) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [renameFromGroup, setRenameFromGroup] = useState(existingGroups[0] || '');
  const [renameToGroup, setRenameToGroup] = useState('');
  const [ruleName, setRuleName] = useState('');
  const [ruleField, setRuleField] = useState<AutoGroupRule['field']>('hostname');
  const [ruleOp, setRuleOp] = useState<AutoGroupRule['op']>('startsWith');
  const [rulePattern, setRulePattern] = useState('');
  const [ruleTargetGroup, setRuleTargetGroup] = useState('');
  const [ruleAddTag, setRuleAddTag] = useState('');
  const [ruleRunNow, setRuleRunNow] = useState(true);

  useEffect(() => {
    if (!renameFromGroup && existingGroups.length > 0) {
      setRenameFromGroup(existingGroups[0]);
    }
  }, [existingGroups, renameFromGroup]);

  useDialogA11y(true, onClose, { disabled: busy });

  return (
    <div
      onClick={(e) => {
        if (!busy && e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="manage-groups-modal-title"
        className="w-full max-w-2xl max-h-[85vh] overflow-y-auto rounded-lg bg-white border border-slate-200 p-4 space-y-3.5 shadow-xl text-xs"
      >
        <div className="flex items-start justify-between gap-3 border-b border-slate-200 pb-3">
          <div>
            <h3 id="manage-groups-modal-title" className="text-base font-semibold text-slate-900">
              Manage Asset Groups &amp; Auto-Group Rules
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Rename or merge groups, clear unused tags, or save rules that automatically classify
              newly added or imported assets. Use <span className="font-mono">Parent / Child</span>{' '}
              for hierarchy.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close group manager"
            className="p-1.5 rounded text-slate-400 hover:text-slate-700 hover:bg-slate-100"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Existing Groups: Rename/Merge & Delete */}
        <div className="space-y-2.5">
          <div className="font-semibold text-slate-900">
            Existing Groups ({existingGroups.length})
          </div>
          {existingGroups.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-200 p-4 text-center text-slate-500">
              No asset groups defined yet.
            </div>
          ) : (
            <div className="space-y-2">
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center rounded-lg border border-slate-200 bg-slate-50 p-3">
                <select
                  aria-label="Group to rename"
                  value={renameFromGroup}
                  onChange={(e) => setRenameFromGroup(e.target.value)}
                  className="sm:col-span-5 rounded border border-slate-300 bg-white px-2.5 py-1.5"
                >
                  {existingGroups.map((g) => (
                    <option key={g} value={g}>
                      {g}
                    </option>
                  ))}
                </select>
                <input
                  aria-label="New or target group name"
                  value={renameToGroup}
                  onChange={(e) => setRenameToGroup(e.target.value)}
                  placeholder="New or target group (e.g. HQ / Workstations)"
                  className="sm:col-span-5 rounded border border-slate-300 bg-white px-2.5 py-1.5"
                />
                <button
                  type="button"
                  disabled={busy || !renameFromGroup || !renameToGroup.trim()}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      const res = await api.renameAssetGroup(renameFromGroup, renameToGroup.trim());
                      await onRefreshWorkspace?.();
                      setRenameFromGroup(res.toGroup);
                      setRenameToGroup('');
                      onNotify?.(
                        `Moved ${res.movedCount} asset(s) from "${res.fromGroup}" to "${res.toGroup}".`
                      );
                    } catch (err) {
                      onNotify?.(err instanceof Error ? err.message : 'Rename failed', true);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  className="sm:col-span-2 px-3 py-1.5 rounded bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-45 whitespace-nowrap"
                >
                  Rename
                </button>
              </div>

              <div className="flex flex-wrap gap-2">
                {existingGroups.map((g) => {
                  const count = workspace.assets.filter(
                    (a) => (a.groupTag || '').trim() === g
                  ).length;
                  return (
                    <div
                      key={g}
                      className="inline-flex items-center gap-1.5 rounded border border-slate-200 bg-white px-2.5 py-1"
                    >
                      <span className="font-medium text-slate-800">{g}</span>
                      <span className="font-mono text-[10px] text-slate-400">({count})</span>
                      <button
                        type="button"
                        aria-label={`Clear group ${g} from ${count} assets`}
                        title={`Clear group "${g}" from ${count} asset(s)`}
                        onClick={async () => {
                          setBusy(true);
                          try {
                            const res = await api.deleteAssetGroup(g);
                            await onRefreshWorkspace?.();
                            onNotify?.(`Cleared group "${g}" from ${res.clearedCount} asset(s).`);
                          } catch (err) {
                            onNotify?.(err instanceof Error ? err.message : 'Delete failed', true);
                          } finally {
                            setBusy(false);
                          }
                        }}
                        className="text-slate-400 hover:text-red-700 ml-1"
                      >
                        <Trash2 className="w-3 h-3" />
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* Persistent Auto-Group Rules */}
        <div className="space-y-3 border-t border-slate-200 pt-4">
          <div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold text-slate-900">
                Saved Auto-Group Rules ({(workspace.autoGroupRules || []).length})
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    setRuleName('Mission-Critical Prod');
                    setRuleField('criticality');
                    setRuleOp('equals');
                    setRulePattern('Critical');
                    setRuleTargetGroup('Mission-Critical Production');
                    setRuleAddTag('tier:critical-prod');
                  }}
                  className="px-2 py-0.5 rounded border border-slate-200 bg-slate-50 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                >
                  Preset: Critical Prod
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setRuleName('Test & Staging Lab');
                    setRuleField('environment');
                    setRuleOp('equals');
                    setRulePattern('Lab');
                    setRuleTargetGroup('Test & Validation Lab');
                    setRuleAddTag('tier:test-lab');
                  }}
                  className="px-2 py-0.5 rounded border border-slate-200 bg-slate-50 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
                >
                  Preset: Test / Lab
                </button>
              </div>
            </div>
            <p className="text-[11px] text-slate-500">
              Automatically applied whenever new assets are created or imported from Domain Scan.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 rounded-lg border border-slate-200 bg-slate-50 p-3">
            <input
              aria-label="Rule name"
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              placeholder="Rule name (e.g. Finance Department)"
              className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <select
              aria-label="Match field"
              value={ruleField}
              onChange={(e) => setRuleField(e.target.value as AutoGroupRule['field'])}
              className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="hostname">Hostname</option>
              <option value="department">Department</option>
              <option value="os">OS / Firmware</option>
              <option value="criticality">Criticality</option>
              <option value="environment">Environment (Prod / Staging / Lab)</option>
              <option value="assetType">Asset Type</option>
              <option value="ip">IPv4 Address</option>
              <option value="site">Site</option>
              <option value="domain">Domain / Workgroup</option>
            </select>
            <select
              aria-label="Match operator"
              value={ruleOp}
              onChange={(e) => setRuleOp(e.target.value as AutoGroupRule['op'])}
              className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
            >
              <option value="startsWith">Starts with</option>
              <option value="endsWith">Ends with</option>
              <option value="contains">Contains</option>
              <option value="equals">Equals</option>
              <option value="cidrPrefix">IP Prefix (e.g. 10.20.)</option>
            </select>
            <input
              aria-label="Match pattern"
              value={rulePattern}
              onChange={(e) => setRulePattern(e.target.value)}
              placeholder="Match pattern (e.g. FIN- or 10.20.1.)"
              className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
            />
            <input
              aria-label="Target group"
              value={ruleTargetGroup}
              onChange={(e) => setRuleTargetGroup(e.target.value)}
              placeholder="Target group (Parent / Child)"
              className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <input
              aria-label="Optional tag"
              value={ruleAddTag}
              onChange={(e) => setRuleAddTag(e.target.value)}
              placeholder="Optional tag"
              className="sm:col-span-4 rounded border border-slate-300 bg-white px-2.5 py-1.5"
            />
            <div className="sm:col-span-12 flex items-center justify-between gap-2 pt-1">
              <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ruleRunNow}
                  onChange={(e) => setRuleRunNow(e.target.checked)}
                  className="rounded border-slate-300"
                />
                <span>Apply immediately to existing assets</span>
              </label>
              <button
                type="button"
                disabled={
                  busy || !ruleName.trim() || !rulePattern.trim() || !ruleTargetGroup.trim()
                }
                onClick={async () => {
                  setBusy(true);
                  try {
                    const res = await api.createAutoGroupRule({
                      name: ruleName.trim(),
                      field: ruleField,
                      op: ruleOp,
                      pattern: rulePattern.trim(),
                      targetGroup: ruleTargetGroup.trim(),
                      addTag: ruleAddTag.trim() || undefined,
                      runNow: ruleRunNow,
                    });
                    await onRefreshWorkspace?.();
                    setRuleName('');
                    setRulePattern('');
                    setRuleTargetGroup('');
                    setRuleAddTag('');
                    onNotify?.(
                      `Saved rule "${res.rule.name}"${ruleRunNow ? ` (${res.matchedCount} asset(s) updated).` : '.'}`
                    );
                  } catch (err) {
                    onNotify?.(err instanceof Error ? err.message : 'Rule creation failed', true);
                  } finally {
                    setBusy(false);
                  }
                }}
                className="px-3 py-1.5 rounded bg-slate-900 text-white font-medium hover:bg-slate-800 disabled:opacity-45"
              >
                Save Rule
              </button>
            </div>
          </div>

          {(workspace.autoGroupRules || []).length > 0 && (
            <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg overflow-hidden">
              {(workspace.autoGroupRules || []).map((rule) => (
                <div
                  key={rule.id}
                  className="px-3 py-2.5 flex items-center justify-between gap-3 bg-white"
                >
                  <div className="min-w-0">
                    <div className="font-semibold text-slate-900">{rule.name}</div>
                    <div className="font-mono text-[11px] text-slate-500 truncate">
                      {rule.field} {rule.op} &quot;{rule.pattern}&quot; → {rule.targetGroup}
                      {rule.addTag ? ` [+${rule.addTag}]` : ''}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      setBusy(true);
                      try {
                        await api.deleteAutoGroupRule(rule.id);
                        await onRefreshWorkspace?.();
                        onNotify?.(`Deleted rule "${rule.name}".`);
                      } catch (err) {
                        onNotify?.(err instanceof Error ? err.message : 'Delete failed', true);
                      } finally {
                        setBusy(false);
                      }
                    }}
                    className="p-1.5 rounded text-slate-400 hover:text-red-700 hover:bg-red-50 shrink-0"
                    aria-label={`Delete rule ${rule.name}`}
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
