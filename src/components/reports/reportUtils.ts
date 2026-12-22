import {
  computeCompliancePercent,
  isAssetReachableAndFresh,
  isPairVerifiedCompliant,
} from '../../../shared/compliance.ts';
import type { AssetUpdateStatus } from '../../../shared/types.ts';
import type { WorkspacePayload } from '../../api.ts';

export const REPORT_TYPES = [
  { id: 'executive-summary', label: 'Executive Summary (Printable PDF)' },
  { id: 'compliance-summary', label: 'Compliance Summary' },
  { id: 'missing-updates', label: 'Missing-Update Report' },
  { id: 'deployments', label: 'Deployment Results' },
  { id: 'failed-unreachable', label: 'Failed & Unreachable Assets' },
  { id: 'exclusions', label: 'Exclusion Report' },
  { id: 'eol-inventory', label: 'End-of-Life Inventory' },
];

export const MISSING_STATUSES: AssetUpdateStatus[] = [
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

export interface ReportFilters {
  site: string;
  department: string;
  assetType: string;
  severity: string;
  updateType: string;
  ringId: string;
  status: string;
  dateFrom: string;
  dateTo: string;
}

export const EMPTY_REPORT_FILTERS: ReportFilters = {
  site: 'ALL',
  department: 'ALL',
  assetType: 'ALL',
  severity: 'ALL',
  updateType: 'ALL',
  ringId: 'ALL',
  status: 'ALL',
  dateFrom: '',
  dateTo: '',
};

export function hasActiveReportFilters(f: ReportFilters): boolean {
  return (
    f.site !== 'ALL' ||
    f.department !== 'ALL' ||
    f.assetType !== 'ALL' ||
    f.severity !== 'ALL' ||
    f.updateType !== 'ALL' ||
    f.ringId !== 'ALL' ||
    f.status !== 'ALL' ||
    Boolean(f.dateFrom) ||
    Boolean(f.dateTo)
  );
}

export function computeReportViewData(workspace: WorkspacePayload, filters: ReportFilters) {
  const { site, department, assetType, severity, updateType, ringId, status, dateFrom, dateTo } =
    filters;
  const fromTs = dateFrom ? new Date(dateFrom).getTime() : null;
  const toTs = dateTo ? new Date(`${dateTo}T23:59:59Z`).getTime() : null;
  const inDateRange = (iso: string) => {
    const ts = new Date(iso).getTime();
    if (fromTs && ts < fromTs) return false;
    if (toTs && ts > toTs) return false;
    return true;
  };

  const filteredAssets = workspace.assets.filter((a) => {
    if (site !== 'ALL' && a.site !== site) return false;
    if (department !== 'ALL' && a.department !== department) return false;
    if (assetType !== 'ALL' && a.assetType !== assetType) return false;
    if (ringId !== 'ALL' && a.ringId !== ringId) return false;
    return true;
  });

  const assetMap = new Map(filteredAssets.map((a) => [a.id, a]));
  const updateMap = new Map(workspace.updates.map((u) => [u.id, u]));
  const ringMap = new Map(workspace.rings.map((r) => [r.id, r.name]));

  const matchingPairs = workspace.assetUpdates.filter((au) => {
    if (!assetMap.has(au.assetId)) return false;
    const upd = updateMap.get(au.updateId);
    if (!upd) return false;
    if (severity !== 'ALL' && upd.severity !== severity) return false;
    if (updateType !== 'ALL' && upd.updateType !== updateType) return false;
    if (status !== 'ALL' && au.status !== status) return false;
    return inDateRange(au.updatedAt);
  });

  const missingUpdateRows = matchingPairs
    .filter((au) => au.status !== 'Compliant' && au.status !== 'Not applicable')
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

  const staleHours = workspace.settings.staleAssetHours || 72;
  const nowMs = Date.now();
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

  const bySeverity = (['Critical', 'Important', 'Moderate', 'Low'] as const)
    .filter((s) => severity === 'ALL' || severity === s)
    .map((sevLabel) => {
      const sevPairs = matchingPairs.filter(
        (p) => updateMap.get(p.updateId)?.severity === sevLabel
      );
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

  const filteredDeployments = workspace.deployments.filter((d) => {
    const upd = updateMap.get(d.updateId);
    if (ringId !== 'ALL' && d.ringId !== ringId) return false;
    if (severity !== 'ALL' && upd?.severity !== severity) return false;
    if (updateType !== 'ALL' && upd?.updateType !== updateType) return false;
    return inDateRange(d.createdAt);
  });

  const filteredExclusions = workspace.exclusions.filter((ex) => {
    if (!assetMap.has(ex.assetId)) return false;
    const upd = updateMap.get(ex.updateId);
    if (severity !== 'ALL' && upd?.severity !== severity) return false;
    if (updateType !== 'ALL' && upd?.updateType !== updateType) return false;
    return inDateRange(ex.createdAt);
  });

  return {
    filteredAssets,
    missingUpdateRows,
    filteredSummary: {
      percent,
      compliant,
      applicable: applicable.length,
      excluded,
      unreachableOrStale,
      bySeverity,
    },
    filteredDeployments,
    filteredExclusions,
  };
}
