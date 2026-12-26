import type { Asset, Deployment, Exclusion, UpdateItem } from '../../../shared/types/index.ts';
import { StatusBadge } from '../ui/StatusBadge.tsx';

interface ReportSummaryData {
  percent: number;
  compliant: number;
  applicable: number;
  excluded: number;
  unreachableOrStale: number;
  bySeverity: Array<{
    label: string;
    compliant: number;
    nonCompliant: number;
    excluded: number;
    applicable: number;
    percent: number;
  }>;
}

interface MissingUpdateReportRow {
  id: string;
  hostname: string;
  site: string;
  externalId: string;
  updateType: string;
  severity: string;
  knownExploited: boolean;
  status: string;
  evidence: string;
}

export function ExecutiveSummarySection({
  summary,
  inScopeAssetCount,
}: {
  summary: ReportSummaryData;
  inScopeAssetCount: number;
}) {
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div className="rounded border border-slate-200 p-3">
          <div className="text-xs text-slate-500">Verified Compliance</div>
          <div className="text-xl font-bold text-slate-900 tabular-nums mt-1">
            {summary.applicable > 0 ? `${summary.percent}%` : 'N/A'}
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums mt-0.5">
            {summary.applicable > 0
              ? `${summary.compliant}/${summary.applicable} verified pairs`
              : 'No applicable pairs'}
          </div>
        </div>
        <div className="rounded border border-slate-200 p-3">
          <div className="text-xs text-slate-500">In-Scope Assets</div>
          <div className="text-xl font-bold text-slate-900 tabular-nums mt-1">
            {inScopeAssetCount}
          </div>
        </div>
        <div className="rounded border border-slate-200 p-3">
          <div className="text-xs text-slate-500">Active Exclusions</div>
          <div className="text-xl font-bold text-slate-900 tabular-nums mt-1">
            {summary.excluded}
          </div>
        </div>
        <div className="rounded border border-slate-200 p-3">
          <div className="text-xs text-slate-500">Unreachable / Stale</div>
          <div className="text-xl font-bold text-amber-700 tabular-nums mt-1">
            {summary.unreachableOrStale}
          </div>
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left border border-slate-200">
          <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">Severity</th>
              <th scope="col" className="px-3 py-2 font-medium text-right">Verified Compliant</th>
              <th scope="col" className="px-3 py-2 font-medium text-right">Non-Compliant</th>
              <th scope="col" className="px-3 py-2 font-medium text-right">Excluded</th>
              <th scope="col" className="px-3 py-2 font-medium text-right">Rate</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 tabular-nums font-mono">
            {summary.bySeverity.map((s) => (
              <tr key={s.label}>
                <td className="px-3 py-2 font-sans font-medium text-slate-900">{s.label}</td>
                <td className="px-3 py-2 text-right text-emerald-700">{s.compliant}</td>
                <td className="px-3 py-2 text-right text-red-700">{s.nonCompliant}</td>
                <td className="px-3 py-2 text-right text-slate-600">{s.excluded}</td>
                <td className="px-3 py-2 text-right font-semibold">
                  {s.applicable > 0 ? `${s.percent}%` : 'N/A'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function MissingUpdatesTable({ rows }: { rows: MissingUpdateReportRow[] }) {
  return (
    <div className="space-y-3">
      <div className="text-xs text-slate-600 tabular-nums">
        Showing {Math.min(rows.length, 60)} of {rows.length} matching missing/unverified
        asset-update pairs.
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-xs text-left border border-slate-200">
          <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
            <tr>
              <th scope="col" className="px-3 py-2 font-medium">Hostname</th>
              <th scope="col" className="px-3 py-2 font-medium">Site</th>
              <th scope="col" className="px-3 py-2 font-medium">Update / Type</th>
              <th scope="col" className="px-3 py-2 font-medium">Severity</th>
              <th scope="col" className="px-3 py-2 font-medium">Status</th>
              <th scope="col" className="px-3 py-2 font-medium">Evidence</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200">
            {rows.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                  No missing updates match the selected report filters.
                </td>
              </tr>
            ) : (
              rows.slice(0, 60).map((row) => (
                <tr key={row.id}>
                  <td className="px-3 py-2 font-mono font-semibold text-slate-900">
                    {row.hostname}
                  </td>
                  <td className="px-3 py-2 text-slate-600">{row.site}</td>
                  <td className="px-3 py-2">
                    <span className="font-mono text-slate-900">{row.externalId}</span>
                    <div className="text-[11px] text-slate-500">{row.updateType}</div>
                  </td>
                  <td className="px-3 py-2">
                    <div className="flex items-center gap-1">
                      <StatusBadge label={row.severity} compact />
                      {row.knownExploited && (
                        <StatusBadge label="KEV" toneOverride="danger" compact />
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-2">
                    <StatusBadge label={row.status} compact />
                  </td>
                  <td className="px-3 py-2 text-[11px] text-slate-600 max-w-xs truncate">
                    {row.evidence}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function UnreachableAssetsTable({ assets }: { assets: Asset[] }) {
  const rows = assets.filter((a) => a.connectorHealth !== 'Healthy');
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs text-left border border-slate-200">
        <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
          <tr>
            <th scope="col" className="px-3 py-2 font-medium">Hostname</th>
            <th scope="col" className="px-3 py-2 font-medium">Site / Type</th>
            <th scope="col" className="px-3 py-2 font-medium">Health</th>
            <th scope="col" className="px-3 py-2 font-medium">Discovery Error</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200">
          {rows.length === 0 ? (
            <tr>
              <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                No unreachable or stale assets match the selected filters.
              </td>
            </tr>
          ) : (
            rows.map((a) => (
              <tr key={a.id}>
                <td className="px-3 py-2 font-mono font-semibold">{a.hostname}</td>
                <td className="px-3 py-2">
                  {a.site} · {a.assetType}
                </td>
                <td className="px-3 py-2">
                  <StatusBadge label={a.connectorHealth} compact />
                </td>
                <td className="px-3 py-2 font-mono text-[11px] text-red-700">
                  {a.discoveryError || 'Check-in overdue'}
                </td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

export function ExclusionsTable({
  exclusions,
  assets,
  updates,
}: {
  exclusions: Exclusion[];
  assets: Asset[];
  updates: UpdateItem[];
}) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs text-left border border-slate-200">
        <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
          <tr>
            <th scope="col" className="px-3 py-2 font-medium">Asset</th>
            <th scope="col" className="px-3 py-2 font-medium">Update</th>
            <th scope="col" className="px-3 py-2 font-medium">Reason</th>
            <th scope="col" className="px-3 py-2 font-medium">Owner / Approver</th>
            <th scope="col" className="px-3 py-2 font-medium">Expires</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200">
          {exclusions.length === 0 ? (
            <tr>
              <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                No exclusions match the selected filters.
              </td>
            </tr>
          ) : (
            exclusions.map((e) => {
              const a = assets.find((x) => x.id === e.assetId);
              const u = updates.find((x) => x.id === e.updateId);
              return (
                <tr key={e.id}>
                  <td className="px-3 py-2 font-mono font-semibold">{a?.hostname}</td>
                  <td className="px-3 py-2 font-mono">{u?.externalId}</td>
                  <td className="px-3 py-2">{e.reason}</td>
                  <td className="px-3 py-2">
                    {e.owner} / {e.approvedBy}
                  </td>
                  <td className="px-3 py-2 font-mono tabular-nums">{e.expiresAt.slice(0, 10)}</td>
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}

export function EolInventoryTable({ assets }: { assets: Asset[] }) {
  const rows = assets.filter((a) => a.supportStatus !== 'Supported');
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs text-left border border-slate-200">
        <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
          <tr>
            <th scope="col" className="px-3 py-2 font-medium">Hostname</th>
            <th scope="col" className="px-3 py-2 font-medium">OS / Firmware</th>
            <th scope="col" className="px-3 py-2 font-medium">Support Status</th>
            <th scope="col" className="px-3 py-2 font-medium">EOL Date</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200">
          {rows.length === 0 ? (
            <tr>
              <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                No end-of-life assets match the selected filters.
              </td>
            </tr>
          ) : (
            rows.map((a) => (
              <tr key={a.id}>
                <td className="px-3 py-2 font-mono font-semibold">{a.hostname}</td>
                <td className="px-3 py-2 font-mono">{a.osOrFirmwareVersion}</td>
                <td className="px-3 py-2">
                  <StatusBadge label={a.supportStatus} compact />
                </td>
                <td className="px-3 py-2 font-mono tabular-nums">{a.eolDate}</td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

export function DeploymentsReportTable({ deployments }: { deployments: Deployment[] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-xs text-left border border-slate-200">
        <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
          <tr>
            <th scope="col" className="px-3 py-2 font-medium">Deployment</th>
            <th scope="col" className="px-3 py-2 font-medium">Status</th>
            <th scope="col" className="px-3 py-2 font-medium">Verified / Failed</th>
            <th scope="col" className="px-3 py-2 font-medium">Notes</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-200">
          {deployments.length === 0 ? (
            <tr>
              <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                No deployments match the selected filters.
              </td>
            </tr>
          ) : (
            deployments.map((d) => (
              <tr key={d.id}>
                <td className="px-3 py-2 font-medium text-slate-900">{d.name}</td>
                <td className="px-3 py-2">
                  <StatusBadge label={d.status} compact />
                </td>
                <td className="px-3 py-2 font-mono tabular-nums">
                  {d.successCount} ok / {d.failureCount} fail
                </td>
                <td className="px-3 py-2">{d.pausedReason || d.validationSummary}</td>
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}
