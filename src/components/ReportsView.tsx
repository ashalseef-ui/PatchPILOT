import { Download, FileText, Printer } from 'lucide-react';
import React, { useMemo, useState } from 'react';
import type { WorkspacePayload } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';

const REPORT_TYPES = [
  { id: 'executive-summary', label: 'Executive Summary (Printable PDF)' },
  { id: 'compliance-summary', label: 'Compliance Summary' },
  { id: 'missing-updates', label: 'Missing-Update Report' },
  { id: 'deployments', label: 'Deployment Results' },
  { id: 'failed-unreachable', label: 'Failed & Unreachable Assets' },
  { id: 'approvals', label: 'Approval History' },
  { id: 'exclusions', label: 'Exclusion Report' },
  { id: 'eol-inventory', label: 'End-of-Life Inventory' },
];

export function ReportsView({
  workspace,
  onExportCsv,
}: {
  workspace: WorkspacePayload;
  onExportCsv: (reportType: string, filters: Record<string, string>) => Promise<void>;
}) {
  const [reportType, setReportType] = useState('executive-summary');
  const [site, setSite] = useState('ALL');
  const [department, setDepartment] = useState('ALL');
  const [assetType, setAssetType] = useState('ALL');
  const [severity, setSeverity] = useState('ALL');
  const [busy, setBusy] = useState(false);

  const sites = useMemo(
    () => Array.from(new Set(workspace.assets.map((a) => a.site))).sort(),
    [workspace.assets]
  );
  const departments = useMemo(
    () => Array.from(new Set(workspace.assets.map((a) => a.department))).sort(),
    [workspace.assets]
  );
  const assetTypes = useMemo(
    () => Array.from(new Set(workspace.assets.map((a) => a.assetType))).sort(),
    [workspace.assets]
  );

  const filteredAssets = workspace.assets.filter((a) => {
    if (site !== 'ALL' && a.site !== site) return false;
    if (department !== 'ALL' && a.department !== department) return false;
    if (assetType !== 'ALL' && a.assetType !== assetType) return false;
    return true;
  });

  return (
    <div className="space-y-4">
      <div className="no-print bg-white border border-slate-200 rounded-lg p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-slate-900 flex items-center gap-2">
              <FileText className="w-4 h-4 text-blue-700" />
              <span>Compliance Reports &amp; Audited Exports</span>
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Every CSV export is sanitized, credential-free, and recorded in the immutable Audit
              Log.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await onExportCsv(reportType, { site, department, assetType, severity });
                } finally {
                  setBusy(false);
                }
              }}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export CSV</span>
            </button>
            <button
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-800 hover:bg-slate-50 whitespace-nowrap"
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Print Executive PDF</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5 pt-2 border-t border-slate-200">
          <select
            value={reportType}
            onChange={(e) => setReportType(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-medium"
          >
            {REPORT_TYPES.map((rt) => (
              <option key={rt.id} value={rt.id}>
                {rt.label}
              </option>
            ))}
          </select>
          <select
            value={site}
            onChange={(e) => setSite(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Sites</option>
            {sites.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            value={department}
            onChange={(e) => setDepartment(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Departments</option>
            {departments.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>
          <select
            value={assetType}
            onChange={(e) => setAssetType(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Asset Types</option>
            {assetTypes.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Severities</option>
            <option value="Critical">Critical</option>
            <option value="Important">Important</option>
            <option value="Moderate">Moderate</option>
            <option value="Low">Low</option>
          </select>
        </div>
      </div>

      {/* Printable Report Canvas */}
      <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-200 pb-4">
          <div>
            <div className="text-xs font-mono text-slate-500 uppercase">
              {workspace.settings.orgName}
            </div>
            <h3 className="text-lg font-bold text-slate-900">
              {REPORT_TYPES.find((r) => r.id === reportType)?.label}
            </h3>
          </div>
          <div className="text-xs text-slate-500 text-right tabular-nums">
            <div>Generated: {formatShortDate(new Date().toISOString())}</div>
            <div>Prepared for: {workspace.currentUser.name} ({workspace.currentUser.role})</div>
          </div>
        </div>

        {(reportType === 'executive-summary' || reportType === 'compliance-summary') && (
          <div className="space-y-5">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="rounded border border-slate-200 p-3">
                <div className="text-xs text-slate-500">Verified Compliance</div>
                <div className="text-xl font-bold text-slate-900 tabular-nums mt-1">
                  {workspace.summary.overallCompliancePercent}%
                </div>
              </div>
              <div className="rounded border border-slate-200 p-3">
                <div className="text-xs text-slate-500">In-Scope Assets</div>
                <div className="text-xl font-bold text-slate-900 tabular-nums mt-1">
                  {filteredAssets.length}
                </div>
              </div>
              <div className="rounded border border-slate-200 p-3">
                <div className="text-xs text-slate-500">Active Exclusions</div>
                <div className="text-xl font-bold text-slate-900 tabular-nums mt-1">
                  {workspace.summary.excludedPairs}
                </div>
              </div>
              <div className="rounded border border-slate-200 p-3">
                <div className="text-xs text-slate-500">Unreachable / Stale</div>
                <div className="text-xl font-bold text-amber-700 tabular-nums mt-1">
                  {workspace.summary.unreachableAssets + workspace.summary.staleAssets}
                </div>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border border-slate-200">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium text-right">Verified Compliant</th>
                    <th className="px-3 py-2 font-medium text-right">Non-Compliant</th>
                    <th className="px-3 py-2 font-medium text-right">Excluded</th>
                    <th className="px-3 py-2 font-medium text-right">Rate</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 tabular-nums font-mono">
                  {workspace.summary.complianceBySeverity.map((s) => (
                    <tr key={s.label}>
                      <td className="px-3 py-2 font-sans font-medium text-slate-900">{s.label}</td>
                      <td className="px-3 py-2 text-right text-emerald-700">{s.compliant}</td>
                      <td className="px-3 py-2 text-right text-red-700">{s.nonCompliant}</td>
                      <td className="px-3 py-2 text-right text-slate-600">{s.excluded}</td>
                      <td className="px-3 py-2 text-right font-semibold">{s.percent}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {reportType === 'failed-unreachable' && (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border border-slate-200">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="px-3 py-2 font-medium">Hostname</th>
                  <th className="px-3 py-2 font-medium">Site / Type</th>
                  <th className="px-3 py-2 font-medium">Health</th>
                  <th className="px-3 py-2 font-medium">Discovery Error</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredAssets
                  .filter((a) => a.connectorHealth !== 'Healthy')
                  .map((a) => (
                    <tr key={a.id}>
                      <td className="px-3 py-2 font-mono font-semibold">{a.hostname}</td>
                      <td className="px-3 py-2">
                        {a.site} · {a.assetType}
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge label={a.connectorHealth} compact />
                      </td>
                      <td className="px-3 py-2 font-mono text-[11px] text-red-700">
                        {a.discoveryError}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        )}

        {reportType === 'exclusions' && (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border border-slate-200">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="px-3 py-2 font-medium">Asset</th>
                  <th className="px-3 py-2 font-medium">Update</th>
                  <th className="px-3 py-2 font-medium">Reason</th>
                  <th className="px-3 py-2 font-medium">Owner / Approver</th>
                  <th className="px-3 py-2 font-medium">Expires</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {workspace.exclusions.map((e) => {
                  const a = workspace.assets.find((x) => x.id === e.assetId);
                  const u = workspace.updates.find((x) => x.id === e.updateId);
                  return (
                    <tr key={e.id}>
                      <td className="px-3 py-2 font-mono font-semibold">{a?.hostname}</td>
                      <td className="px-3 py-2 font-mono">{u?.externalId}</td>
                      <td className="px-3 py-2">{e.reason}</td>
                      <td className="px-3 py-2">
                        {e.owner} / {e.approvedBy}
                      </td>
                      <td className="px-3 py-2 font-mono tabular-nums">
                        {e.expiresAt.slice(0, 10)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {reportType === 'approvals' && (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border border-slate-200">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                <tr>
                  <th className="px-3 py-2 font-medium">Deployment</th>
                  <th className="px-3 py-2 font-medium">Risk Level</th>
                  <th className="px-3 py-2 font-medium">Requester</th>
                  <th className="px-3 py-2 font-medium">Decisions</th>
                  <th className="px-3 py-2 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {workspace.approvals.map((ap) => {
                  const dep = workspace.deployments.find((d) => d.id === ap.deploymentId);
                  return (
                    <tr key={ap.id}>
                      <td className="px-3 py-2 font-medium">{dep?.name || ap.id}</td>
                      <td className="px-3 py-2">{ap.riskLevel}</td>
                      <td className="px-3 py-2">{ap.requestedByName}</td>
                      <td className="px-3 py-2">
                        {ap.decisions.map((d) => `${d.approverName} (${d.decision})`).join(', ')}
                      </td>
                      <td className="px-3 py-2">
                        <StatusBadge label={ap.status} compact />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {(reportType === 'missing-updates' ||
          reportType === 'deployments' ||
          reportType === 'eol-inventory') && (
          <div className="text-xs text-slate-600">
            {reportType === 'eol-inventory' ? (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border border-slate-200">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                    <tr>
                      <th className="px-3 py-2 font-medium">Hostname</th>
                      <th className="px-3 py-2 font-medium">OS / Firmware</th>
                      <th className="px-3 py-2 font-medium">Support Status</th>
                      <th className="px-3 py-2 font-medium">EOL Date</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {filteredAssets
                      .filter((a) => a.supportStatus !== 'Supported')
                      .map((a) => (
                        <tr key={a.id}>
                          <td className="px-3 py-2 font-mono font-semibold">{a.hostname}</td>
                          <td className="px-3 py-2 font-mono">{a.osOrFirmwareVersion}</td>
                          <td className="px-3 py-2">
                            <StatusBadge label={a.supportStatus} compact />
                          </td>
                          <td className="px-3 py-2 font-mono tabular-nums">{a.eolDate}</td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
            ) : reportType === 'deployments' ? (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left border border-slate-200">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                    <tr>
                      <th className="px-3 py-2 font-medium">Deployment</th>
                      <th className="px-3 py-2 font-medium">Status</th>
                      <th className="px-3 py-2 font-medium">Verified / Failed</th>
                      <th className="px-3 py-2 font-medium">Notes</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {workspace.deployments.map((d) => (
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
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p>
                Showing summary for {workspace.summary.unverifiedOrMissingPairs} unverified/missing
                asset-update pairs. Use <strong>Export CSV</strong> above to download the full
                filtered missing-update dataset.
              </p>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
