import { Plus } from 'lucide-react';
import type { CREDENTIAL_PROTOCOL_CATALOG } from '../../../shared/credentials.ts';
import type { CredentialProtocol } from '../../../shared/types/index.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';

export function ProtocolsMatrixTable({
  protocols,
  isAdmin,
  onUseProtocol,
}: {
  protocols: typeof CREDENTIAL_PROTOCOL_CATALOG;
  isAdmin: boolean;
  onUseProtocol: (protocol: CredentialProtocol) => void;
}) {
  return (
    <div className="border border-slate-200 rounded-lg overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
            <tr>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Protocol</th>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Category &amp; Auth Type</th>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Transport &amp; Default Port</th>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Security Posture &amp; Notes</th>
              <th scope="col" className="px-3.5 py-2.5 font-semibold">Compatible Asset Types</th>
              {isAdmin && <th scope="col" className="px-3.5 py-2.5 font-semibold text-right">Use</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {protocols.map((p) => (
              <tr key={p.protocol} className="hover:bg-slate-50/70">
                <td className="px-3.5 py-3 align-top">
                  <div className="font-semibold text-slate-900">{p.protocol}</div>
                  <div className="text-[11px] text-slate-500 mt-0.5 max-w-xs">{p.description}</div>
                </td>
                <td className="px-3.5 py-3 align-top whitespace-nowrap">
                  <div className="text-slate-800 font-medium">{p.category}</div>
                  <div className="text-[11px] text-slate-500 mt-0.5">{p.authType}</div>
                </td>
                <td className="px-3.5 py-3 align-top font-mono text-[11px] text-slate-700 tabular-nums whitespace-nowrap">
                  {p.transport} {p.defaultPort}
                  {p.tlsPort && p.tlsPort !== p.defaultPort ? ` / ${p.tlsPort} TLS` : ''}
                </td>
                <td className="px-3.5 py-3 align-top max-w-sm">
                  <StatusBadge
                    label={p.securityPosture}
                    toneOverride={
                      p.securityPosture === 'Recommended'
                        ? 'success'
                        : p.securityPosture === 'Legacy'
                          ? 'warning'
                          : 'neutral'
                    }
                    compact
                  />
                  <div className="text-[11px] text-slate-600 mt-1 leading-relaxed">
                    {p.securityNote}
                  </div>
                </td>
                <td className="px-3.5 py-3 align-top text-[11px] text-slate-600 max-w-xs">
                  {p.compatibleAssetTypes.join(' · ')}
                </td>
                {isAdmin && (
                  <td className="px-3.5 py-3 align-top text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onUseProtocol(p.protocol)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 text-[11px] font-medium"
                    >
                      <Plus className="w-3 h-3" />
                      <span>Add Profile</span>
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
