import { useMemo, useState } from 'react';
import type { WorkspacePayload } from '../api.ts';
import { formatShortDate } from './StatusBadge.tsx';
import { ReportsFilterPanel } from './reports/ReportsFilterPanel.tsx';
import {
  DeploymentsReportTable,
  EolInventoryTable,
  ExclusionsTable,
  ExecutiveSummarySection,
  MissingUpdatesTable,
  UnreachableAssetsTable,
} from './reports/ReportsTables.tsx';
import {
  computeReportViewData,
  EMPTY_REPORT_FILTERS,
  REPORT_TYPES,
  type ReportFilters,
} from './reports/reportUtils.ts';

export function ReportsView({
  workspace,
  onExportCsv,
}: {
  workspace: WorkspacePayload;
  onExportCsv: (reportType: string, filters: Record<string, string>) => Promise<void>;
}) {
  const [reportType, setReportType] = useState('executive-summary');
  const [filters, setFilters] = useState<ReportFilters>(EMPTY_REPORT_FILTERS);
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

  const reportData = useMemo(
    () => computeReportViewData(workspace, filters),
    [workspace, filters]
  );

  const handleExportCsv = async () => {
    setBusy(true);
    try {
      await onExportCsv(reportType, { ...filters });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <ReportsFilterPanel
        reportType={reportType}
        onReportTypeChange={setReportType}
        filters={filters}
        onFilterChange={(patch) => setFilters((prev) => ({ ...prev, ...patch }))}
        onResetFilters={() => setFilters(EMPTY_REPORT_FILTERS)}
        sites={sites}
        departments={departments}
        assetTypes={assetTypes}
        rings={workspace.rings}
        busy={busy}
        onExportCsv={handleExportCsv}
      />

      <div className="rounded-lg border border-slate-200 bg-white p-3.5 space-y-3">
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
          <ExecutiveSummarySection
            summary={reportData.filteredSummary}
            inScopeAssetCount={reportData.filteredAssets.length}
          />
        )}

        {reportType === 'missing-updates' && (
          <MissingUpdatesTable rows={reportData.missingUpdateRows} />
        )}

        {reportType === 'failed-unreachable' && (
          <UnreachableAssetsTable assets={reportData.filteredAssets} />
        )}

        {reportType === 'exclusions' && (
          <ExclusionsTable
            exclusions={reportData.filteredExclusions}
            assets={workspace.assets}
            updates={workspace.updates}
          />
        )}

        {reportType === 'eol-inventory' && (
          <EolInventoryTable assets={reportData.filteredAssets} />
        )}

        {reportType === 'deployments' && (
          <DeploymentsReportTable deployments={reportData.filteredDeployments} />
        )}
      </div>
    </div>
  );
}
