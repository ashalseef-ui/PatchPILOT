import { Download, FileText, Printer } from 'lucide-react';
import type { DeploymentRing } from '../../../shared/types.ts';
import {
  hasActiveReportFilters,
  MISSING_STATUSES,
  REPORT_TYPES,
  type ReportFilters,
} from './reportUtils.ts';

export function ReportsFilterPanel({
  reportType,
  onReportTypeChange,
  filters,
  onFilterChange,
  onResetFilters,
  sites,
  departments,
  assetTypes,
  rings,
  busy,
  onExportCsv,
}: {
  reportType: string;
  onReportTypeChange: (value: string) => void;
  filters: ReportFilters;
  onFilterChange: (patch: Partial<ReportFilters>) => void;
  onResetFilters: () => void;
  sites: string[];
  departments: string[];
  assetTypes: string[];
  rings: DeploymentRing[];
  busy: boolean;
  onExportCsv: () => Promise<void>;
}) {
  const hasFilters = hasActiveReportFilters(filters);

  return (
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
          {hasFilters && (
            <button
              onClick={onResetFilters}
              className="px-3 py-2 text-xs font-medium rounded-lg border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 whitespace-nowrap"
            >
              Reset Filters
            </button>
          )}
          <button
            disabled={busy}
            onClick={onExportCsv}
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
          onChange={(e) => onReportTypeChange(e.target.value)}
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
          value={filters.site}
          onChange={(e) => onFilterChange({ site: e.target.value })}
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
          value={filters.department}
          onChange={(e) => onFilterChange({ department: e.target.value })}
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
          value={filters.assetType}
          onChange={(e) => onFilterChange({ assetType: e.target.value })}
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
          value={filters.severity}
          onChange={(e) => onFilterChange({ severity: e.target.value })}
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
          value={filters.updateType}
          onChange={(e) => onFilterChange({ updateType: e.target.value })}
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
          value={filters.ringId}
          onChange={(e) => onFilterChange({ ringId: e.target.value })}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5"
        >
          <option value="ALL">All Rings</option>
          {rings.map((r) => (
            <option key={r.id} value={r.id}>
              {r.name} Ring
            </option>
          ))}
        </select>
        <select
          aria-label="Filter by status"
          value={filters.status}
          onChange={(e) => onFilterChange({ status: e.target.value })}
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
          value={filters.dateFrom}
          onChange={(e) => onFilterChange({ dateFrom: e.target.value })}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
        />
        <input
          type="date"
          aria-label="To date"
          value={filters.dateTo}
          onChange={(e) => onFilterChange({ dateTo: e.target.value })}
          className="text-xs rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
        />
      </div>
    </div>
  );
}
