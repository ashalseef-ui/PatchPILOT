import { Download, FileText, Printer } from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  computeCompliancePercent,
  isAssetReachableAndFresh,
  isPairVerifiedCompliant,
} from '../../shared/compliance.ts';
import type { AssetUpdateStatus } from '../../shared/types.ts';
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

const MISSING_STATUSES: AssetUpdateStatus[] = [
  'Pending',
  'Not assessed',
  'Approved',
  'Scheduled',
  'Failed',
  'Reboot required',
  'Verification pending',
  'Rolled back',
  'Excluded',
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
  const [updateType, setUpdateType] = useState('ALL');
  const [ringId, setRingId] = useState('ALL');
  const [status, setStatus] = useState('ALL');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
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

  const filteredAssets = useMemo(
    () =>
      workspace.assets.filter((a) => {
        if (site !== 'ALL' && a.site !== site) return false;
        if (department !== 'ALL' && a.department !== department) return false;
        if (assetType !== 'ALL' && a.assetType !== assetType) return false;
        if (ringId !== 'ALL' && a.ringId !== ringId) return false;
        return true;
      }),
    [workspace.assets, site, department, assetType, ringId]
  );

  const missingUpdateRows = useMemo(() => {
    const assetMap = new Map(filteredAssets.map((a) => [a.id, a]));
    const updateMap = new Map(workspace.updates.map((u) => [u.id, u]));
    const ringMap = new Map(workspace.rings.map((r) => [r.id, r.name]));
    const fromTs = dateFrom ? new Date(dateFrom).getTime() : null;
    const toTs = dateTo ? new Date(`${dateTo}T23:59:59Z`).getTime() : null;

    return workspace.assetUpdates
      .filter((au) => {
        if (au.status === 'Compliant' || au.status === 'Not applicable') return false;
        const asset = assetMap.get(au.assetId);
        const upd = updateMap.get(au.updateId);
        if (!asset || !upd) return false;
        if (severity !== 'ALL' && upd.severity !== severity) return false;
        if (updateType !== 'ALL' && upd.updateType !== updateType) return false;
        if (status !== 'ALL' && au.status !== status) return false;
        const ts = new Date(au.updatedAt).getTime();
        if (fromTs && ts < fromTs) return false;
        if (toTs && ts > toTs) return false;
        return true;
      })
      .map((au) => {
        const asset = assetMap.get(au.assetId)!;
        const upd = updateMap.get(au.updateId)!;
        return {
          id: au.id,
          hostname: asset.hostname,
          site: asset.site,
          ring: ringMap.get(asset.ringId) ?? asset.ringId,
          externalId: upd.externalId,
          updateType: upd.updateType,
          severity: upd.severity,
          knownExploited: upd.knownExploited,
          status: au.status,
          evidence: au.evidence,
          updatedAt: au.updatedAt,
        };
      });
  }, [
    filteredAssets,
    workspace.updates,
    workspace.rings,
    workspace.assetUpdates,
    severity,
    updateType,
    status,
    dateFrom,
    dateTo,
  ]);

  const hasActiveFilters =
    site !== 'ALL' ||
    department !== 'ALL' ||
    assetType !== 'ALL' ||
    severity !== 'ALL' ||
    updateType !== 'ALL' ||
    ringId !== 'ALL' ||
    status !== 'ALL' ||
    Boolean(dateFrom) ||
    Boolean(dateTo);

  const resetFilters = () => {
    setSite('ALL');
    setDepartment('ALL');
    setAssetType('ALL');
    setSeverity('ALL');
    setUpdateType('ALL');
    setRingId('ALL');
    setStatus('ALL');
    setDateFrom('');
    setDateTo('');
  };

  const filteredSummary = useMemo(() => {
    const staleHours = workspace.settings.staleAssetHours || 72;
    const nowMs = Date.now();
    const assetMap = new Map(filteredAssets.map((a) => [a.id, a]));
    const updateMap = new Map(workspace.updates.map((u) => [u.id, u]));
    const fromTs = dateFrom ? new Date(dateFrom).getTime() : null;
    const toTs = dateTo ? new Date(`${dateTo}T23:59:59Z`).getTime() : null;

    const matchingPairs = workspace.assetUpdates.filter((au) => {
      if (!assetMap.has(au.assetId)) return false;
      const upd = updateMap.get(au.updateId);
      if (!upd) return false;
      if (severity !== 'ALL' && upd.severity !== severity) return false;
      if (updateType !== 'ALL' && upd.updateType !== updateType) return false;
      if (status !== 'ALL' && au.status !== status) return false;
      const ts = new Date(au.updatedAt).getTime();
      if (fromTs && ts < fromTs) return false;
      if (toTs && ts > toTs) return false;
      return true;
    });

    const isVerified = (p: (typeof matchingPairs)[number]) => {
      const asset = assetMap.get(p.assetId);
      return asset ? isPairVerifiedCompliant(p, asset, staleHours, nowMs) : false;
    };

    const excluded = matchingPairs.filter((p) => p.status === 'Excluded').length;
    const applicable = matchingPairs.filter(
      (p) => p.status !== 'Not applicable' && p.status !== 'Excluded'
    );
    const compliant = applicable.filter(isVerified).length;
    const percent = computeCompliancePercent(compliant, applicable.length, 1);
    const unreachableOrStale = filteredAssets.filter(
      (a) => !isAssetReachableAndFresh(a, staleHours, nowMs)
    ).length;

    const severities = ['Critical', 'Important', 'Moderate', 'Low'] as const;
    const bySeverity = severities
      .filter((s) => severity === 'ALL' || severity === s)
      .map((sevLabel) => {
        const sevPairs = matchingPairs.filter((p) => updateMap.get(p.updateId)?.severity === sevLabel);
        const sevExcl = sevPairs.filter((p) => p.status === 'Excluded').length;
        const sevApp = sevPairs.filter(
          (p) => p.status !== 'Not applicable' && p.status !== 'Excluded'
        );
        const sevComp = sevApp.filter(isVerified).length;
        return {
          label: sevLabel,
          compliant: sevComp,
          nonCompliant: sevApp.length - sevComp,
          excluded: sevExcl,
          applicable: sevApp.length,
          percent: computeCompliancePercent(sevComp, sevApp.length, 0),
        };
      });

    return {
      percent,
      compliant,
      applicable: applicable.length,
      excluded,
      unreachableOrStale,
      bySeverity,
    };
  }, [
    filteredAssets,
    workspace.updates,
    workspace.assetUpdates,
    workspace.settings.staleAssetHours,
    severity,
    updateType,
    status,
    dateFrom,
    dateTo,
  ]);

  const filteredDeployments = useMemo(() => {
    const updateMap = new Map(workspace.updates.map((u) => [u.id, u]));
    const fromTs = dateFrom ? new Date(dateFrom).getTime() : null;
    const toTs = dateTo ? new Date(`${dateTo}T23:59:59Z`).getTime() : null;
    return workspace.deployments.filter((d) => {
      const upd = updateMap.get(d.updateId);
      if (ringId !== 'ALL' && d.ringId !== ringId) return false;
      if (severity !== 'ALL' && upd?.severity !== severity) return false;
      if (updateType !== 'ALL' && upd?.updateType !== updateType) return false;
      const ts = new Date(d.createdAt).getTime();
      if (fromTs && ts < fromTs) return false;
      if (toTs && ts > toTs) return false;
      return true;
    });
  }, [workspace.deployments, workspace.updates, ringId, severity, updateType, dateFrom, dateTo]);

  const filteredExclusions = useMemo(() => {
    const assetIds = new Set(filteredAssets.map((a) => a.id));
    const updateMap = new Map(workspace.updates.map((u) => [u.id, u]));
    const fromTs = dateFrom ? new Date(dateFrom).getTime() : null;
    const toTs = dateTo ? new Date(`${dateTo}T23:59:59Z`).getTime() : null;
    return workspace.exclusions.filter((ex) => {
      if (!assetIds.has(ex.assetId)) return false;
      const upd = updateMap.get(ex.updateId);
      if (severity !== 'ALL' && upd?.severity !== severity) return false;
      if (updateType !== 'ALL' && upd?.updateType !== updateType) return false;
      const ts = new Date(ex.createdAt).getTime();
      if (fromTs && ts < fromTs) return false;
      if (toTs && ts > toTs) return false;
      return true;
    });
  }, [filteredAssets, workspace.updates, workspace.exclusions, severity, updateType, dateFrom, dateTo]);

  const filteredApprovals = useMemo(() => {
    const updateMap = new Map(workspace.updates.map((u) => [u.id, u]));
    const fromTs = dateFrom ? new Date(dateFrom).getTime() : null;
    const toTs = dateTo ? new Date(`${dateTo}T23:59:59Z`).getTime() : null;
    return workspace.approvals.filter((ap) => {
      const upd = updateMap.get(ap.updateId);
      if (severity !== 'ALL' && upd?.severity !== severity) return false;
      if (updateType !== 'ALL' && upd?.updateType !== updateType) return false;
      const ts = new Date(ap.requestedAt).getTime();
      if (fromTs && ts < fromTs) return false;
      if (toTs && ts > toTs) return false;
      return true;
    });
  }, [workspace.approvals, workspace.updates, severity, updateType, dateFrom, dateTo]);

  const activeFilterPayload = {
    site,
    department,
    assetType,
    severity,
    updateType,
    ringId,
    status,
    dateFrom,
    dateTo,
  };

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
          <div className="flex flex-wrap items-center gap-2">
            {hasActiveFilters && (
              <button
                onClick={resetFilters}
                className="px-3 py-2 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 whitespace-nowrap"
              >
                Reset Filters
              </button>
            )}
            <button
              disabled={busy}
              onClick={async () => {
                setBusy(true);
                try {
                  await onExportCsv(reportType, activeFilterPayload);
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
            aria-label="Report type"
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
            aria-label="Filter by site"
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
            aria-label="Filter by department"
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
            aria-label="Filter by asset type"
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
            aria-label="Filter by severity"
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

          <select
            aria-label="Filter by update type"
            value={updateType}
            onChange={(e) => setUpdateType(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Update Types</option>
            <option value="OS Patch">OS Patch</option>
            <option value="Application Update">Application Update</option>
            <option value="Driver">Driver</option>
            <option value="Firmware">Firmware</option>
            <option value="Config Backup">Config Backup</option>
          </select>
          <select
            aria-label="Filter by ring"
            value={ringId}
            onChange={(e) => setRingId(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Rings</option>
            {workspace.rings.map((r) => (
              <option key={r.id} value={r.id}>
                {r.name} Ring
              </option>
            ))}
          </select>
          <select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
          >
            <option value="ALL">All Gap Statuses</option>
            {MISSING_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <input
            type="date"
            aria-label="From date"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
          />
          <input
            type="date"
            aria-label="To date"
            value={dateTo}
            onChange={(e) => setDateTo(e.target.value)}
            className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
          />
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
          <div className="text-xs text-slate-500 sm:text-right tabular-nums">
            <div>Generated: {formatShortDate(new Date().toISOString())}</div>
            <div>
              Prepared for: {workspace.currentUser.name} ({workspace.currentUser.role})
            </div>
          </div>
        </div>

        {(reportType === 'executive-summary' || reportType === 'compliance-summary') && (
          <div className="space-y-5">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div className="rounded border border-slate-200 p-3">
                <div className="text-xs text-slate-500">Verified Compliance</div>
                <div className="text-xl font-bold text-slate-900 tabular-nums mt-1">
                  {filteredSummary.applicable > 0 ? `${filteredSummary.percent}%` : 'N/A'}
                </div>
                <div className="text-[11px] text-slate-500 tabular-nums mt-0.5">
                  {filteredSummary.applicable > 0
                    ? `${filteredSummary.compliant}/${filteredSummary.applicable} verified pairs`
                    : 'No applicable pairs'}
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
                  {filteredSummary.excluded}
                </div>
              </div>
              <div className="rounded border border-slate-200 p-3">
                <div className="text-xs text-slate-500">Unreachable / Stale</div>
                <div className="text-xl font-bold text-amber-700 tabular-nums mt-1">
                  {filteredSummary.unreachableOrStale}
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
                  {filteredSummary.bySeverity.map((s) => (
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
        )}

        {reportType === 'missing-updates' && (
          <div className="space-y-3">
            <div className="text-xs text-slate-600 tabular-nums">
              Showing {Math.min(missingUpdateRows.length, 60)} of {missingUpdateRows.length}{' '}
              matching missing/unverified asset-update pairs.
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left border border-slate-200">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="px-3 py-2 font-medium">Hostname</th>
                    <th className="px-3 py-2 font-medium">Site · Ring</th>
                    <th className="px-3 py-2 font-medium">Update / Type</th>
                    <th className="px-3 py-2 font-medium">Severity</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium">Evidence</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {missingUpdateRows.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                        No missing updates match the selected report filters.
                      </td>
                    </tr>
                  ) : (
                    missingUpdateRows.slice(0, 60).map((row) => (
                      <tr key={row.id}>
                        <td className="px-3 py-2 font-mono font-semibold text-slate-900">
                          {row.hostname}
                        </td>
                        <td className="px-3 py-2 text-slate-600">
                          {row.site} · {row.ring}
                        </td>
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
        )}

        {reportType === 'failed-unreachable' && (() => {
          const rows = filteredAssets.filter((a) => a.connectorHealth !== 'Healthy');
          return (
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
        })()}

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
                {filteredExclusions.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                      No exclusions match the selected filters.
                    </td>
                  </tr>
                ) : (
                  filteredExclusions.map((e) => {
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
                  })
                )}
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
                {filteredApprovals.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                      No approvals match the selected filters.
                    </td>
                  </tr>
                ) : (
                  filteredApprovals.map((ap) => {
                    const dep = workspace.deployments.find((d) => d.id === ap.deploymentId);
                    return (
                      <tr key={ap.id}>
                        <td className="px-3 py-2 font-medium">{dep?.name || ap.id}</td>
                        <td className="px-3 py-2">{ap.riskLevel}</td>
                        <td className="px-3 py-2">{ap.requestedByName}</td>
                        <td className="px-3 py-2">
                          {ap.decisions.map((d) => `${d.approverName} (${d.decision})`).join(', ') ||
                            'Awaiting sign-off'}
                        </td>
                        <td className="px-3 py-2">
                          <StatusBadge label={ap.status} compact />
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}

        {reportType === 'eol-inventory' && (() => {
          const rows = filteredAssets.filter((a) => a.supportStatus !== 'Supported');
          return (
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
        })()}

        {reportType === 'deployments' && (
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
                {filteredDeployments.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-6 text-center text-slate-500">
                      No deployments match the selected filters.
                    </td>
                  </tr>
                ) : (
                  filteredDeployments.map((d) => (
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
        )}
      </div>
    </div>
  );
}
