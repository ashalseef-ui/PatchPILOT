import {
  CheckCircle2,
  Clock,
  Cpu,
  Package,
  Radio,
  RefreshCw,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useState } from 'react';
import { SCAN_SCOPES, type ScanScopeDefinition } from '../../../shared/scanScopes.ts';
import type { CredentialRef, ScanScope } from '../../../shared/types/index.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

function renderScopeIcon(id: ScanScope, className: string) {
  switch (id) {
    case 'reachability':
      return <Radio className={className} />;
    case 'hardware':
      return <Cpu className={className} />;
    case 'software':
      return <Package className={className} />;
    case 'pending_updates':
      return <Clock className={className} />;
    case 'compliance':
      return <ShieldCheck className={className} />;
    case 'all':
    default:
      return <RefreshCw className={className} />;
  }
}

const BADGE_STYLES: Record<ScanScopeDefinition['badgeTone'], string> = {
  info: 'bg-blue-50 text-blue-700 border-blue-200',
  success: 'bg-emerald-50 text-emerald-700 border-emerald-200',
  warning: 'bg-amber-50 text-amber-700 border-amber-200',
  neutral: 'bg-slate-100 text-slate-700 border-slate-200',
  danger: 'bg-red-50 text-red-700 border-red-200',
};

export function ScanOptionsModal({
  isOpen,
  onClose,
  onRunScan,
  targetLabel,
  targetCount,
  credentialRefs = [],
  busy = false,
  initialScope = 'all',
}: {
  isOpen: boolean;
  onClose: () => void;
  onRunScan: (scope: ScanScope, credentialRefId?: string | null) => Promise<void>;
  targetLabel: string;
  targetCount: number;
  credentialRefs?: CredentialRef[];
  busy?: boolean;
  initialScope?: ScanScope;
}) {
  const [selectedScope, setSelectedScope] = useState<ScanScope>(initialScope);
  const [selectedCredId, setSelectedCredId] = useState<string>('');
  const [executing, setExecuting] = useState(false);

  useDialogA11y(isOpen, onClose, { disabled: busy || executing });

  if (!isOpen) return null;

  const currentDef = SCAN_SCOPES.find((s) => s.id === selectedScope) ?? SCAN_SCOPES[0];
  const requiresCreds = currentDef.requiresCredentials;

  const handleStart = async () => {
    if (targetCount === 0) return;
    setExecuting(true);
    try {
      await onRunScan(selectedScope, selectedCredId || null);
      onClose();
    } finally {
      setExecuting(false);
    }
  };

  return (
    <div
      onClick={(e) => {
        if (!busy && !executing && e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4 overflow-y-auto"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="scan-modal-title"
        className="w-full max-w-2xl bg-white rounded-xl shadow-2xl border border-slate-200 overflow-hidden my-8 flex flex-col max-h-[90vh]"
      >
        {/* Header */}
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200 bg-slate-50 shrink-0">
          <div>
            <h2 id="scan-modal-title" className="text-base font-semibold text-slate-900 flex items-center gap-2">
              <RefreshCw className="w-4 h-4 text-blue-600" />
              Choose Scan Type
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Target: <span className="font-semibold text-slate-700">{targetLabel}</span> ({targetCount} {targetCount === 1 ? 'device' : 'devices'})
            </p>
          </div>
          <button
            type="button"
            disabled={busy || executing}
            onClick={onClose}
            aria-label="Close"
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-200 transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Scan Options List */}
        <div className="p-6 overflow-y-auto space-y-3 flex-1">
          {targetCount === 0 && (
            <div className="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-900 font-medium">
              No devices selected to scan. Select one or more endpoints first before starting a scan.
            </div>
          )}
          <p className="text-xs font-medium text-slate-600 mb-2">
            Select the specific inspection to perform on the target endpoints:
          </p>

          <div className="grid grid-cols-1 gap-2.5">
            {SCAN_SCOPES.map((scope) => {
              const isSelected = selectedScope === scope.id;
              return (
                <label
                  key={scope.id}
                  className={`relative flex items-start gap-3.5 p-3.5 rounded-xl border transition-all cursor-pointer ${
                    isSelected
                      ? 'border-blue-600 bg-blue-50/50 ring-1 ring-blue-600 shadow-xs'
                      : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50/60'
                  }`}
                >
                  <input
                    type="radio"
                    name="scanScope"
                    value={scope.id}
                    checked={isSelected}
                    onChange={() => setSelectedScope(scope.id)}
                    className="mt-1 h-4 w-4 text-blue-600 border-slate-300 focus:ring-blue-500"
                  />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="p-1 rounded-md bg-white border border-slate-200 text-slate-700 shadow-2xs">
                        {renderScopeIcon(scope.id, 'w-3.5 h-3.5')}
                      </span>
                      <span className="text-xs font-semibold text-slate-900">{scope.title}</span>
                      <span
                        className={`text-[10px] font-semibold px-1.5 py-0.5 rounded-full border ${
                          BADGE_STYLES[scope.badgeTone]
                        }`}
                      >
                        {scope.badge}
                      </span>
                      <span className="text-[11px] text-slate-500 ml-auto flex items-center gap-1 font-mono">
                        <Clock className="w-3 h-3 text-slate-400" />
                        {scope.approxDuration}
                      </span>
                    </div>
                    <p className="text-xs text-slate-600 mt-1 leading-relaxed">
                      {scope.description}
                    </p>
                  </div>
                </label>
              );
            })}
          </div>

          {/* Credential Profile Selection (shown if required) */}
          {requiresCreds && credentialRefs.length > 0 && (
            <div className="pt-3 border-t border-slate-200 mt-4">
              <label htmlFor="scan-cred-select" className="block text-xs font-medium text-slate-700 mb-1">
                Credential Profile (Optional override)
              </label>
              <select
                id="scan-cred-select"
                value={selectedCredId}
                onChange={(e) => setSelectedCredId(e.target.value)}
                className="w-full text-xs rounded-lg border border-slate-300 bg-white px-3 py-2 text-slate-800 shadow-2xs focus:border-blue-500 focus:ring-1 focus:ring-blue-500"
              >
                <option value="">Auto-detected / Bound Default Credential</option>
                {credentialRefs.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.protocol})
                  </option>
                ))}
              </select>
              <p className="text-[11px] text-slate-500 mt-1">
                Leave on auto-detected to use each device’s bound credential or domain login.
              </p>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between px-6 py-3.5 border-t border-slate-200 bg-slate-50 shrink-0">
          <div className="text-xs text-slate-500 flex items-center gap-1.5">
            <CheckCircle2 className="w-3.5 h-3.5 text-blue-600" />
            <span>Ready: {currentDef.shortLabel}</span>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={busy || executing}
              onClick={onClose}
              className="px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={busy || executing || targetCount === 0}
              onClick={handleStart}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 text-xs font-semibold rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 shadow-xs"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${busy || executing ? 'animate-spin' : ''}`} />
              <span>{busy || executing ? 'Starting Scan...' : `Run ${currentDef.shortLabel}`}</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
