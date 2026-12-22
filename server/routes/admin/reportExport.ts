import type { Asset, PatchPilotDatabase } from '../../../shared/types.ts';
import { computeDashboardSummary } from '../../engine/reporting.ts';

export interface ReportCsvResult {
  headers: string[];
  rows: Array<Array<string | number>>;
}

export function buildReportCsvData(
  db: PatchPilotDatabase,
  reportType: string,
  filters?: Record<string, string>
): ReportCsvResult {
  const filterSite = filters?.site && filters.site !== 'ALL' ? filters.site : null;
  const filterDept = filters?.department && filters.department !== 'ALL' ? filters.department : null;
  const filterType = filters?.assetType && filters.assetType !== 'ALL' ? filters.assetType : null;
  const filterSeverity = filters?.severity && filters.severity !== 'ALL' ? filters.severity : null;
  const filterUpdateType = filters?.updateType && filters.updateType !== 'ALL' ? filters.updateType : null;
  const filterRing = filters?.ringId && filters.ringId !== 'ALL' ? filters.ringId : null;
  const filterStatus = filters?.status && filters.status !== 'ALL' ? filters.status : null;
  const filterFrom = filters?.dateFrom ? new Date(filters.dateFrom).getTime() : null;
  const filterTo = filters?.dateTo ? new Date(`${filters.dateTo}T23:59:59Z`).getTime() : null;

  const matchesDateRange = (iso: string | null | undefined) => {
    if (!iso) return true;
    const ts = new Date(iso).getTime();
    if (filterFrom && ts < filterFrom) return false;
    if (filterTo && ts > filterTo) return false;
    return true;
  };

  const matchesAssetFilter = (a: Asset) => {
    if (filterSite && a.site !== filterSite) return false;
    if (filterDept && a.department !== filterDept) return false;
    if (filterType && a.assetType !== filterType) return false;
    if (filterRing && a.ringId !== filterRing) return false;
    return true;
  };

  const assetById = new Map(db.assets.map((x) => [x.id, x]));
  const updateById = new Map(db.updates.map((x) => [x.id, x]));
  const ringById = new Map(db.rings.map((r) => [r.id, r]));
  const deploymentById = new Map(db.deployments.map((d) => [d.id, d]));

  if (reportType === 'missing-updates') {
    const rows: Array<Array<string | number>> = [];
    for (const au of db.assetUpdates) {
      if (au.status === 'Compliant' || au.status === 'Not applicable') continue;
      const a = assetById.get(au.assetId);
      const u = updateById.get(au.updateId);
      if (!a || !u || !matchesAssetFilter(a)) continue;
      if (filterSeverity && u.severity !== filterSeverity) continue;
      if (filterUpdateType && u.updateType !== filterUpdateType) continue;
      if (filterStatus && au.status !== filterStatus) continue;
      if (!matchesDateRange(au.updatedAt)) continue;
      const ringName = ringById.get(a.ringId)?.name ?? a.ringId;
      rows.push([
        a.hostname,
        a.site,
        a.department,
        a.assetType,
        ringName,
        u.externalId,
        u.updateType,
        u.severity,
        u.knownExploited ? 'Yes' : 'No',
        au.status,
        au.evidence,
      ]);
    }
    return {
      headers: ['Hostname', 'Site', 'Department', 'Asset Type', 'Ring', 'Update ID', 'Type', 'Severity', 'KEV', 'Status', 'Evidence'],
      rows,
    };
  }

  if (reportType === 'failed-unreachable') {
    return {
      headers: ['Hostname', 'IP Address', 'Site', 'Asset Type', 'Health', 'Last Check-in', 'Discovery Error'],
      rows: db.assets
        .filter((a) => matchesAssetFilter(a) && a.connectorHealth !== 'Healthy')
        .map((a) => [
          a.hostname,
          a.ipAddresses[0] || '',
          a.site,
          a.assetType,
          a.connectorHealth,
          a.lastCheckInAt || 'Never',
          a.discoveryError || 'Unhealthy connector',
        ]),
    };
  }

  if (reportType === 'exclusions') {
    const rows: Array<Array<string | number>> = [];
    for (const e of db.exclusions) {
      const a = assetById.get(e.assetId);
      const u = updateById.get(e.updateId);
      if (a && !matchesAssetFilter(a)) continue;
      rows.push([
        e.id,
        a?.hostname || e.assetId,
        u?.externalId || e.updateId,
        e.reason,
        e.owner,
        e.approvedBy,
        e.expiresAt.slice(0, 10),
        e.active ? 'Active' : 'Revoked',
      ]);
    }
    return {
      headers: ['Exclusion ID', 'Hostname', 'Update', 'Reason', 'Owner', 'Approved By', 'Expires At', 'Active'],
      rows,
    };
  }

  if (reportType === 'approvals') {
    return {
      headers: ['Approval ID', 'Deployment', 'Risk Level', 'Status', 'Requester', 'Decisions', 'Maintenance Window'],
      rows: db.approvals.map((ap) => [
        ap.id,
        deploymentById.get(ap.deploymentId)?.name || ap.deploymentId,
        ap.riskLevel,
        ap.status,
        ap.requestedByName,
        ap.decisions.map((d) => `${d.approverName}:${d.decision}`).join(' | '),
        ap.maintenanceWindowSummary,
      ]),
    };
  }

  if (reportType === 'eol-inventory') {
    return {
      headers: ['Hostname', 'Asset Type', 'Model', 'OS / Firmware', 'Site', 'Support Status', 'EOL Date'],
      rows: db.assets
        .filter((a) => matchesAssetFilter(a) && a.supportStatus !== 'Supported')
        .map((a) => [
          a.hostname,
          a.assetType,
          a.model,
          a.osOrFirmwareVersion,
          a.site,
          a.supportStatus,
          a.eolDate || 'Unknown',
        ]),
    };
  }

  if (reportType === 'deployments') {
    return {
      headers: ['Deployment ID', 'Name', 'Status', 'Mode', 'Verified Targets', 'Failed Targets', 'Requester', 'Summary'],
      rows: db.deployments.map((d) => [
        d.id,
        d.name,
        d.status,
        d.adapterMode,
        d.successCount,
        d.failureCount,
        d.requestedByName,
        d.pausedReason || d.validationSummary,
      ]),
    };
  }

  const summary = computeDashboardSummary(db);
  return {
    headers: ['Metric', 'Value', 'Context'],
    rows: [
      ['Organization', db.settings.orgName, 'PatchPilot Enterprise'],
      ['Total Assets', summary.totalAssets, `${summary.reachableAssets} reachable, ${summary.unreachableAssets} unreachable, ${summary.staleAssets} stale`],
      ['Overall Compliance %', `${summary.overallCompliancePercent}%`, `${summary.compliantPairs}/${summary.applicableNonExcludedPairs} verified pairs (excludes ${summary.excludedPairs} exclusions)`],
      ['Missing Critical Pairs', summary.missingCriticalCount, `${summary.missingKevCount} known-exploited`],
      ['EOL / Support Ending Soon', summary.eolAssets, 'Assets requiring lifecycle replacement'],
    ],
  };
}
