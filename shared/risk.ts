import { isPairVerifiedCompliant } from './compliance.ts';
import type {
  Asset,
  AssetUpdate,
  RiskSlaTargets,
  StagedPatchFile,
  UpdateItem,
} from './types/index.ts';

export type RiskTier = 'Critical' | 'High' | 'Medium' | 'Low';

export const DEFAULT_RISK_SLA_DAYS: RiskSlaTargets = {
  Critical: 7,
  High: 14,
  Medium: 30,
  Low: 90,
};

export function resolveRiskSlaTargets(
  custom?: Partial<RiskSlaTargets> | null
): RiskSlaTargets {
  const clamp = (val: unknown, fallback: number): number => {
    const n = typeof val === 'number' ? val : Number(val);
    if (!Number.isFinite(n) || n < 1) return fallback;
    return Math.min(365, Math.round(n));
  };
  return {
    Critical: clamp(custom?.Critical, DEFAULT_RISK_SLA_DAYS.Critical),
    High: clamp(custom?.High, DEFAULT_RISK_SLA_DAYS.High),
    Medium: clamp(custom?.Medium, DEFAULT_RISK_SLA_DAYS.Medium),
    Low: clamp(custom?.Low, DEFAULT_RISK_SLA_DAYS.Low),
  };
}

interface RiskScoreBreakdown {
  cvssBase: number;         // 0–28
  kevActive: number;        // 0 or 28
  ransomware: number;       // 0 or 20
  epssProbability: number;  // 0–12
  kevDueUrgency: number;    // 0–6
  blastRadius: number;      // 0–12
  internetExposure: number; // 0 or 4
}

interface RiskScoreResult {
  score: number;          // 0–100 clamped composite risk score
  tier: RiskTier;
  isOverdueKev: boolean;
  daysUntilDue: number | null;
  slaTargetDays: number;
  slaDaysRemaining: number | null;
  isSlaBreached: boolean;
  breakdown: RiskScoreBreakdown;
  factors: string[];
}

export interface RankedVulnerabilityRow {
  rank: number;
  update: UpdateItem;
  risk: RiskScoreResult;
  exposedAssetCount: number;
  criticalAssetCount: number;
  productionAssetCount: number;
  networkAssetCount: number;
  internetFacingAssetCount: number;
  verifiedCompliantCount: number;
  unassessedAssetCount: number;
  applicableAssetCount: number;
  hasStagedArtifact: boolean;
  stagedFilename: string | null;
  exposedAssetNames: string[];
}

export interface RiskPrioritizationSummary {
  totalUpdates: number;
  exposedUpdatesCount: number;
  criticalRiskCount: number;
  highRiskCount: number;
  ransomwareOpenCount: number;
  kevOpenCount: number;
  overdueKevCount: number;
  slaBreachedCount: number;
  internetFacingOpenCount: number;
  highEpssCount: number;
  totalExposedPairs: number;
  avgOpenRiskScore: number | null;
}

const NETWORK_TYPES = new Set(['Network Switch', 'Firewall', 'Router', 'Storage Array']);

function severityFallbackCvss(severity: UpdateItem['severity']): number {
  if (severity === 'Critical') return 9.0;
  if (severity === 'Important') return 7.5;
  if (severity === 'Moderate') return 5.5;
  return 3.0;
}

function getRiskTier(score: number): RiskTier {
  if (score >= 80) return 'Critical';
  if (score >= 58) return 'High';
  if (score >= 35) return 'Medium';
  return 'Low';
}

export function computeVulnerabilityRiskScore(params: {
  update: UpdateItem;
  exposedAssets: Asset[];
  riskSlaDays?: Partial<RiskSlaTargets> | null;
  earliestExposedAtMs?: number | null;
  nowMs?: number;
}): RiskScoreResult {
  const {
    update,
    exposedAssets,
    riskSlaDays,
    earliestExposedAtMs = null,
    nowMs = Date.now(),
  } = params;
  const factors: string[] = [];

  // 1. CVSS base (0–28 pts)
  const effectiveCvss =
    typeof update.cvssScore === 'number' && Number.isFinite(update.cvssScore) && update.cvssScore > 0
      ? Math.min(10, Math.max(0, update.cvssScore))
      : severityFallbackCvss(update.severity);
  const cvssBase = Math.round((effectiveCvss / 10) * 28);
  if (effectiveCvss >= 9.0) {
    factors.push(`CVSS ${effectiveCvss.toFixed(1)}`);
  }

  // 2. Active exploitation (CISA KEV) (+28 pts)
  const kevActive = update.knownExploited ? 28 : 0;
  if (update.knownExploited) {
    factors.push('Active Exploitation (KEV)');
  }

  // 3. Ransomware campaign linkage (+20 pts)
  const ransomware = update.knownRansomwareCampaign ? 20 : 0;
  if (update.knownRansomwareCampaign) {
    factors.push('Ransomware Linked');
  }

  // 4. EPSS exploitation probability (0–12 pts)
  let epssProbability = 0;
  if (typeof update.epssScore === 'number' && Number.isFinite(update.epssScore) && update.epssScore > 0) {
    const clampedEpss = Math.min(1, Math.max(0, update.epssScore));
    epssProbability = Math.round(clampedEpss * 12);
    if (clampedEpss >= 0.2) {
      factors.push(
        clampedEpss >= 0.5
          ? `High EPSS ${(clampedEpss * 100).toFixed(0)}%`
          : `EPSS ${(clampedEpss * 100).toFixed(0)}%`
      );
    }
  }

  // 5. CISA KEV remediation due-date urgency (0–6 pts)
  let kevDueUrgency = 0;
  let isOverdueKev = false;
  let daysUntilDue: number | null = null;
  if (update.kevDueDate) {
    const dueMs = Date.parse(update.kevDueDate);
    if (Number.isFinite(dueMs)) {
      const rawDays = Math.ceil((dueMs - nowMs) / 86_400_000);
      daysUntilDue = rawDays === 0 ? 0 : rawDays;
      if (daysUntilDue < 0) {
        kevDueUrgency = 6;
        isOverdueKev = true;
        factors.push(`KEV Overdue ${Math.abs(daysUntilDue)}d`);
      } else if (daysUntilDue <= 7) {
        kevDueUrgency = 4;
        factors.push(`Due in ${daysUntilDue}d`);
      } else if (daysUntilDue <= 21) {
        kevDueUrgency = 2;
      }
    }
  }

  // 6. Fleet blast radius & asset criticality (0–12 pts)
  let blastRadius = 0;
  let internetExposure = 0;
  if (exposedAssets.length > 0) {
    const criticalCount = exposedAssets.filter((a) => a.criticality === 'Critical').length;
    const highCount = exposedAssets.filter((a) => a.criticality === 'High').length;
    const prodCount = exposedAssets.filter((a) => a.environment === 'Production').length;
    const networkCount = exposedAssets.filter((a) => NETWORK_TYPES.has(a.assetType)).length;
    const dmzCount = exposedAssets.filter((a) => Boolean(a.internetFacing)).length;

    const countPts = Math.min(4, Math.ceil(Math.log2(exposedAssets.length + 1)));
    const critPts = criticalCount > 0 ? 4 : highCount > 0 ? 2 : 0;
    const envPts = prodCount > 0 ? 2 : 0;
    const netPts = networkCount > 0 ? 2 : 0;
    blastRadius = Math.min(12, countPts + critPts + envPts + netPts);

    if (dmzCount > 0) {
      internetExposure = 4;
      factors.push(dmzCount === 1 ? 'Internet-Facing' : `${dmzCount} Internet-Facing`);
    }
    if (criticalCount > 0) {
      factors.push(`${criticalCount} Critical Host${criticalCount === 1 ? '' : 's'}`);
    }
    if (networkCount > 0) {
      factors.push('Network Infra');
    }
  }

  const rawTotal =
    cvssBase +
    kevActive +
    ransomware +
    epssProbability +
    kevDueUrgency +
    blastRadius +
    internetExposure;
  const score = Math.min(100, Math.max(0, rawTotal));
  const tier = getRiskTier(score);

  const slaTargets = resolveRiskSlaTargets(riskSlaDays);
  const slaTargetDays = slaTargets[tier];
  let slaDaysRemaining: number | null = null;
  let isSlaBreached = false;

  if (exposedAssets.length > 0) {
    const releaseMs = update.releaseDate ? Date.parse(update.releaseDate) : NaN;
    const anchorMs =
      typeof earliestExposedAtMs === 'number' && Number.isFinite(earliestExposedAtMs)
        ? earliestExposedAtMs
        : Number.isFinite(releaseMs)
          ? releaseMs
          : null;
    if (anchorMs !== null) {
      const elapsedDays = Math.max(0, Math.floor((nowMs - anchorMs) / 86_400_000));
      slaDaysRemaining = slaTargetDays - elapsedDays;
      isSlaBreached = slaDaysRemaining < 0;
      if (isSlaBreached) {
        factors.push(`SLA Breached ${Math.abs(slaDaysRemaining)}d`);
      }
    }
  }

  return {
    score,
    tier,
    isOverdueKev,
    daysUntilDue,
    slaTargetDays,
    slaDaysRemaining,
    isSlaBreached,
    breakdown: {
      cvssBase,
      kevActive,
      ransomware,
      epssProbability,
      kevDueUrgency,
      blastRadius,
      internetExposure,
    },
    factors,
  };
}

export function rankVulnerabilitiesByRisk(params: {
  assets: Asset[];
  updates: UpdateItem[];
  assetUpdates: AssetUpdate[];
  stagedPatches?: StagedPatchFile[];
  staleHours?: number;
  riskSlaDays?: Partial<RiskSlaTargets> | null;
  nowMs?: number;
}): {
  rows: RankedVulnerabilityRow[];
  summary: RiskPrioritizationSummary;
} {
  const {
    assets,
    updates,
    assetUpdates,
    stagedPatches = [],
    staleHours = 72,
    riskSlaDays,
    nowMs = Date.now(),
  } = params;

  const assetMap = new Map(assets.map((a) => [a.id, a]));
  const stagedByUpdate = new Map<string, StagedPatchFile>();
  for (const s of stagedPatches) {
    if (s.updateId && s.verified && !stagedByUpdate.has(s.updateId)) {
      stagedByUpdate.set(s.updateId, s);
    }
  }

  const pairsByUpdate = new Map<string, AssetUpdate[]>();
  for (const au of assetUpdates) {
    if (!assetMap.has(au.assetId)) continue;
    let list = pairsByUpdate.get(au.updateId);
    if (!list) {
      list = [];
      pairsByUpdate.set(au.updateId, list);
    }
    list.push(au);
  }

  const rows: RankedVulnerabilityRow[] = updates.map((update) => {
    const pairs = pairsByUpdate.get(update.id) ?? [];
    const exposedAssets: Asset[] = [];
    let earliestExposedAtMs: number | null = null;
    let verifiedCompliantCount = 0;
    let unassessedAssetCount = 0;
    let applicableAssetCount = 0;

    for (const au of pairs) {
      if (au.status === 'Not applicable' || au.status === 'Excluded') continue;
      const asset = assetMap.get(au.assetId);
      if (!asset) continue;
      applicableAssetCount++;

      if (au.status === 'Not assessed') {
        unassessedAssetCount++;
        continue;
      }
      if (isPairVerifiedCompliant(au, asset, staleHours, nowMs)) {
        verifiedCompliantCount++;
        continue;
      }
      exposedAssets.push(asset);
      const assessedMs = au.assessedAt ? Date.parse(au.assessedAt) : NaN;
      if (Number.isFinite(assessedMs)) {
        if (earliestExposedAtMs === null || assessedMs < earliestExposedAtMs) {
          earliestExposedAtMs = assessedMs;
        }
      }
    }

    const risk = computeVulnerabilityRiskScore({
      update,
      exposedAssets,
      riskSlaDays,
      earliestExposedAtMs,
      nowMs,
    });

    const staged = stagedByUpdate.get(update.id);

    return {
      rank: 0,
      update,
      risk,
      exposedAssetCount: exposedAssets.length,
      criticalAssetCount: exposedAssets.filter((a) => a.criticality === 'Critical').length,
      productionAssetCount: exposedAssets.filter((a) => a.environment === 'Production').length,
      networkAssetCount: exposedAssets.filter((a) => NETWORK_TYPES.has(a.assetType)).length,
      internetFacingAssetCount: exposedAssets.filter((a) => Boolean(a.internetFacing)).length,
      verifiedCompliantCount,
      unassessedAssetCount,
      applicableAssetCount,
      hasStagedArtifact: Boolean(staged),
      stagedFilename: staged?.filename ?? null,
      exposedAssetNames: exposedAssets.slice(0, 6).map((a) => a.hostname),
    };
  });

  rows.sort((a, b) => {
    // Exposed vulnerabilities always rank above unexposed catalog entries when prioritizing remediation
    const aExposed = a.exposedAssetCount > 0 ? 1 : 0;
    const bExposed = b.exposedAssetCount > 0 ? 1 : 0;
    if (bExposed !== aExposed) return bExposed - aExposed;
    if (b.risk.score !== a.risk.score) return b.risk.score - a.risk.score;
    const aRansom = a.update.knownRansomwareCampaign ? 1 : 0;
    const bRansom = b.update.knownRansomwareCampaign ? 1 : 0;
    if (bRansom !== aRansom) return bRansom - aRansom;
    const aKev = a.update.knownExploited ? 1 : 0;
    const bKev = b.update.knownExploited ? 1 : 0;
    if (bKev !== aKev) return bKev - aKev;
    const aOverdue = a.risk.isOverdueKev ? 1 : 0;
    const bOverdue = b.risk.isOverdueKev ? 1 : 0;
    if (bOverdue !== aOverdue) return bOverdue - aOverdue;
    const aSla = a.risk.isSlaBreached ? 1 : 0;
    const bSla = b.risk.isSlaBreached ? 1 : 0;
    if (bSla !== aSla) return bSla - aSla;
    if (b.exposedAssetCount !== a.exposedAssetCount) {
      return b.exposedAssetCount - a.exposedAssetCount;
    }
    const aCvss = Number.isFinite(a.update.cvssScore) ? a.update.cvssScore : 0;
    const bCvss = Number.isFinite(b.update.cvssScore) ? b.update.cvssScore : 0;
    return bCvss - aCvss;
  });

  rows.forEach((row, idx) => {
    row.rank = idx + 1;
  });

  const exposedRows = rows.filter((r) => r.exposedAssetCount > 0);
  const avgOpenRiskScore =
    exposedRows.length > 0
      ? Math.round(exposedRows.reduce((acc, r) => acc + r.risk.score, 0) / exposedRows.length)
      : null;

  return {
    rows,
    summary: {
      totalUpdates: rows.length,
      exposedUpdatesCount: exposedRows.length,
      criticalRiskCount: exposedRows.filter((r) => r.risk.tier === 'Critical').length,
      highRiskCount: exposedRows.filter((r) => r.risk.tier === 'High').length,
      ransomwareOpenCount: exposedRows.filter((r) => r.update.knownRansomwareCampaign).length,
      kevOpenCount: exposedRows.filter((r) => r.update.knownExploited).length,
      overdueKevCount: exposedRows.filter((r) => r.risk.isOverdueKev).length,
      slaBreachedCount: exposedRows.filter((r) => r.risk.isSlaBreached).length,
      internetFacingOpenCount: exposedRows.filter((r) => r.internetFacingAssetCount > 0).length,
      highEpssCount: exposedRows.filter(
        (r) => typeof r.update.epssScore === 'number' && r.update.epssScore >= 0.5
      ).length,
      totalExposedPairs: exposedRows.reduce((acc, r) => acc + r.exposedAssetCount, 0),
      avgOpenRiskScore,
    },
  };
}
