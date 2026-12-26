import {
  Edit3,
  Link2,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  computeCredentialRotationHealth,
  getProtocolDefinition,
} from '../../../shared/credentials.ts';
import type { Asset, CredentialRef } from '../../../shared/types/index.ts';
import { formatShortDate, StatusBadge } from '../ui/StatusBadge.tsx';

export interface EnrichedCredentialRow {
  cred: CredentialRef;
  def: ReturnType<typeof getProtocolDefinition>;
  rotation: ReturnType<typeof computeCredentialRotationHealth>;
  boundAssets: Asset[];
}

function getRotationTone(status: ReturnType<typeof computeCredentialRotationHealth>['status']) {
  if (status === 'Overdue' || status === 'Missing Secret') return 'danger' as const;
  if (status === 'Due Soon') return 'warning' as const;
  if (status === 'Current') return 'success' as const;
  return 'neutral' as const;
}

export function CredentialsVaultTable({
  rows,
  totalCredentialCount,
  isAdmin,
  canOperate,
  confirmDeleteId,
  onSetConfirmDeleteId,
  onCreateFirst,
  onTest,
  onAssign,
  onRotate,
  onEdit,
  onDelete,
}: {
  rows: EnrichedCredentialRow[];
  totalCredentialCount: number;
  isAdmin: boolean;
  canOperate: boolean;
  confirmDeleteId: string | null;
  onSetConfirmDeleteId: (id: string | null) => void;
  onCreateFirst: () => void;
  onTest: (cred: CredentialRef) => void;
  onAssign: (cred: CredentialRef) => void;
  onRotate: (cred: CredentialRef) => void;
  onEdit: (cred: CredentialRef) => void;
  onDelete: (cred: CredentialRef) => Promise<void>;
}) {
  return (
    <div className="border border-slate-200 rounded-lg overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
            <tr>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Profile &amp; Scope</th>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Protocol &amp; Port</th>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Identity &amp; Elevation</th>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Bound Assets</th>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Rotation &amp; Verification</th>
              <th scope="col" className="px-3.5 py-2.5 font-semibold text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {rows.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-10 text-center space-y-2">
                  <div className="text-sm font-semibold text-slate-800">
                    {totalCredentialCount === 0
                      ? 'No credential profiles stored in the vault yet'
                      : 'No credential profiles match your active filters'}
                  </div>
                  <p className="text-xs text-slate-500 max-w-md mx-auto">
                    {totalCredentialCount === 0
                      ? 'Add Domain User / Password, WinRM / Kerberos, SSH Ed25519 keys, SNMPv3, or Vendor API Token credentials to authenticate scans and patching.'
                      : 'Clear the search input or switch category/health filters above.'}
                  </p>
                  {isAdmin && totalCredentialCount === 0 && (
                    <button
                      type="button"
                      onClick={onCreateFirst}
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800"
                    >
                      <Plus className="w-3.5 h-3.5" />
                      <span>Create First Credential</span>
                    </button>
                  )}
                </td>
              </tr>
            ) : (
              rows.map(({ cred, def, rotation, boundAssets }) => {
                const port =
                  cred.port ?? (cred.useTls && def.tlsPort ? def.tlsPort : def.defaultPort);
                const isDeleting = confirmDeleteId === cred.id;
                return (
                  <tr key={cred.id} className="hover:bg-slate-50/70">
                    <td className="px-3.5 py-3 align-top">
                      <div className="font-semibold text-slate-900">{cred.name}</div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {cred.scope}
                        {cred.description ? ` · ${cred.description}` : ''}
                      </div>
                      <div className="font-mono text-[10px] text-slate-400 mt-0.5">
                        {cred.vaultKeyId} · v{cred.keyVersion ?? 1}
                        {cred.fingerprint ? ` · ${cred.fingerprint}` : ''}
                      </div>
                    </td>
                    <td className="px-3.5 py-3 align-top">
                      <div className="font-medium text-slate-900">{cred.protocol}</div>
                      <div className="font-mono text-[11px] text-slate-500 tabular-nums mt-0.5">
                        {def.transport} {port}
                        {cred.useTls ? ' · TLS' : ''} · {def.category}
                      </div>
                      {def.securityPosture === 'Legacy' && (
                        <div className="inline-flex items-center gap-1 text-[11px] text-amber-700 font-medium mt-0.5">
                          <ShieldAlert className="w-3 h-3 shrink-0" />
                          <span>Legacy transport</span>
                        </div>
                      )}
                    </td>
                    <td className="px-3.5 py-3 align-top">
                      <div className="font-mono text-[11px] text-slate-800">
                        {cred.username || def.authType}
                        {cred.domain ? ` (${cred.domain})` : ''}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        {def.authType}
                        {cred.privilegeEscalation && cred.privilegeEscalation !== 'None'
                          ? ` · ${cred.privilegeEscalation}`
                          : ''}
                        {cred.snmpConfig
                          ? ` · ${cred.snmpConfig.securityLevel} (${cred.snmpConfig.authProtocol}/${cred.snmpConfig.privProtocol})`
                          : ''}
                      </div>
                      {cred.endpointUrl && (
                        <div className="font-mono text-[10px] text-slate-400 truncate max-w-[200px] mt-0.5">
                          {cred.endpointUrl}
                        </div>
                      )}
                    </td>
                    <td className="px-3.5 py-3 align-top whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onAssign(cred)}
                        className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:underline tabular-nums"
                      >
                        <Link2 className="w-3.5 h-3.5" />
                        <span>{boundAssets.length} asset(s)</span>
                      </button>
                      {cred.targetAssetTypes && cred.targetAssetTypes.length > 0 && (
                        <div className="text-[10px] text-slate-400 mt-0.5 max-w-[160px] truncate">
                          {cred.targetAssetTypes.slice(0, 2).join(', ')}
                          {cred.targetAssetTypes.length > 2
                            ? ` +${cred.targetAssetTypes.length - 2}`
                            : ''}
                        </div>
                      )}
                    </td>
                    <td className="px-3.5 py-3 align-top">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <StatusBadge
                          label={rotation.status}
                          toneOverride={getRotationTone(rotation.status)}
                          compact
                        />
                        <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                          {rotation.daysUntilDue !== null
                            ? rotation.daysUntilDue < 0
                              ? `${Math.abs(rotation.daysUntilDue)}d overdue`
                              : `${rotation.daysUntilDue}d left`
                            : 'Manual'}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-500 mt-1 tabular-nums">
                        Rotated {formatShortDate(cred.rotatedAt)} ·{' '}
                        <span
                          className={
                            cred.lastVerifiedStatus === 'Verified'
                              ? 'text-emerald-700 font-medium'
                              : cred.lastVerifiedStatus === 'Failed'
                                ? 'text-red-700 font-medium'
                                : 'text-slate-400'
                          }
                        >
                          {cred.lastVerifiedStatus || 'Untested'}
                        </span>
                      </div>
                    </td>
                    <td className="px-3.5 py-3 align-top text-right whitespace-nowrap">
                      {isDeleting ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onDelete(cred)}
                            className="px-2.5 py-1 rounded bg-red-700 text-white text-[11px] font-medium hover:bg-red-800"
                          >
                            Confirm Delete
                          </button>
                          <button
                            type="button"
                            onClick={() => onSetConfirmDeleteId(null)}
                            className="px-2 py-1 text-[11px] text-slate-600 hover:text-slate-900"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <div className="inline-flex items-center gap-1">
                          {canOperate && (
                            <>
                              <button
                                type="button"
                                onClick={() => onTest(cred)}
                                title="Verify vault integrity & test protocol connectivity"
                                className="inline-flex items-center gap-1 px-2 py-1 rounded border border-emerald-200 bg-white text-emerald-700 hover:bg-emerald-50 text-[11px] font-medium"
                              >
                                <ShieldCheck className="w-3 h-3" />
                                <span>Test</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => onAssign(cred)}
                                title="Assign credential to assets"
                                className="px-2 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 text-[11px] font-medium"
                              >
                                Bind
                              </button>
                            </>
                          )}
                          {isAdmin && (
                            <>
                              <button
                                type="button"
                                onClick={() => onRotate(cred)}
                                title="Rotate vaulted secret"
                                className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 text-[11px] font-medium"
                              >
                                <RefreshCw className="w-3 h-3" />
                                <span>Rotate</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => onEdit(cred)}
                                title="Edit profile metadata"
                                className="p-1.5 rounded border border-slate-300 bg-white text-slate-600 hover:bg-slate-50"
                              >
                                <Edit3 className="w-3 h-3" />
                              </button>
                              <button
                                type="button"
                                onClick={() => onSetConfirmDeleteId(cred.id)}
                                title="Delete credential"
                                className="p-1.5 rounded border border-red-200 bg-white text-red-700 hover:bg-red-50"
                              >
                                <Trash2 className="w-3 h-3" />
                              </button>
                            </>
                          )}
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
