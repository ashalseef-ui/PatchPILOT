import type { Router } from 'express';
import type { AutoGroupRule } from '../../../shared/types/index.ts';
import { appendAudit, getDatabase, persistDatabase } from '../../engine/context.ts';
import { applyAutoGroupAssignments, applySavedAutoGroupRules } from '../../domain-scan/groupRules.ts';
import { type AuthedRequest, requireRole } from '../../security/middleware.ts';

export function registerAssetGroupRoutes(router: Router): void {
  router.post(
    '/assets/auto-group',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { assignments, strategyLabel } = (req.body || {}) as {
        assignments?: Array<{ assetId: string; groupTag: string; addTag?: string }>;
        strategyLabel?: string;
      };
      if (!Array.isArray(assignments) || assignments.length === 0) {
        res.status(400).json({ error: 'Provide at least one asset group assignment to apply.' });
        return;
      }

      const batch = applyAutoGroupAssignments(db.assets, assignments);

      if (batch.updatedCount === 0) {
        res.status(400).json({
          error: 'No valid auto-group assignments could be applied. Check asset IDs and group names.',
          updatedCount: 0,
          groupCount: 0,
          skippedCount: batch.skippedCount,
          conflictCount: batch.conflictCount,
          skipped: batch.skipped.slice(0, 50),
          conflicts: batch.conflicts.slice(0, 50),
          undoAvailable: Boolean(db.lastAutoGroupUndo),
        });
        return;
      }

      if (batch.undoEntries.length > 0) {
        db.lastAutoGroupUndo = {
          id: `undo-${crypto.randomUUID().slice(0, 8)}`,
          createdAt: new Date().toISOString(),
          strategyLabel: strategyLabel || 'Auto-Group Rules',
          entries: batch.undoEntries,
        };
      }

      const detailSuffix =
        batch.transitionSamples.length > 0
          ? ` | ${batch.transitionSamples.join(', ')}${batch.updatedCount > batch.transitionSamples.length ? `, +${batch.updatedCount - batch.transitionSamples.length} more` : ''}`
          : '';
      const issueSuffix =
        batch.skippedCount > 0 || batch.conflictCount > 0
          ? ` (${batch.skippedCount} skipped, ${batch.conflictCount} conflict(s))`
          : '';

      appendAudit(
        db,
        actor,
        'ASSET_AUTO_GROUPED',
        'AssetBatch',
        db.lastAutoGroupUndo?.id || 'auto-group',
        strategyLabel || 'Auto-Group Rules',
        `${batch.undoEntries.length} asset(s) prior group state (undo available)`,
        `${batch.updatedCount} assigned across ${batch.groupCount} group(s)${issueSuffix}${detailSuffix}`,
        'Applied auto-grouping rules in inventory catalog (reversible via Undo)'
      );
      persistDatabase();
      res.json({
        updatedCount: batch.updatedCount,
        groupCount: batch.groupCount,
        skippedCount: batch.skippedCount,
        conflictCount: batch.conflictCount,
        skipped: batch.skipped.slice(0, 50),
        conflicts: batch.conflicts.slice(0, 50),
        undoAvailable: Boolean(db.lastAutoGroupUndo),
      });
    }
  );

  router.post(
    '/assets/auto-group/undo',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const undo = db.lastAutoGroupUndo;
      if (!undo || undo.entries.length === 0) {
        res.status(400).json({ error: 'No recent auto-group batch is available to undo.' });
        return;
      }
      const byId = new Map(db.assets.map((a) => [a.id, a]));
      let restored = 0;
      for (const entry of undo.entries) {
        const asset = byId.get(entry.assetId);
        if (!asset) continue;
        asset.groupTag = entry.previousGroupTag || undefined;
        restored++;
      }
      db.lastAutoGroupUndo = null;
      appendAudit(
        db,
        actor,
        'ASSET_AUTO_GROUP_UNDONE',
        'AssetBatch',
        undo.id,
        undo.strategyLabel,
        `${undo.entries.length} auto-grouped asset(s)`,
        `Restored ${restored} asset(s) to prior groups`,
        'Operator rolled back last auto-group batch'
      );
      persistDatabase();
      res.json({ restoredCount: restored });
    }
  );

  router.post(
    '/assets/groups/rename',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { fromGroup, toGroup } = (req.body || {}) as { fromGroup?: string; toGroup?: string };
      const from = (fromGroup || '').trim();
      const to = (toGroup || '').trim();
      if (!from || !to) {
        res.status(400).json({ error: 'Both source and target group names are required.' });
        return;
      }
      let moved = 0;
      for (const asset of db.assets) {
        if ((asset.groupTag || '').trim() === from) {
          asset.groupTag = to;
          moved++;
        }
      }
      if (moved === 0) {
        res.status(404).json({ error: `No assets found in group "${from}".` });
        return;
      }
      appendAudit(
        db,
        actor,
        'ASSET_GROUP_RENAMED',
        'AssetGroup',
        from,
        `${from} → ${to}`,
        from,
        `${to} (${moved} asset(s))`,
        'Administrator/Operator renamed or merged asset group'
      );
      persistDatabase();
      res.json({ movedCount: moved, fromGroup: from, toGroup: to });
    }
  );

  router.delete(
    '/assets/groups/:name',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      let name = '';
      try {
        name = decodeURIComponent(String(req.params.name || '')).trim();
      } catch {
        res.status(400).json({ error: 'Invalid URL encoding in group name.' });
        return;
      }
      if (!name) {
        res.status(400).json({ error: 'Group name is required.' });
        return;
      }
      let cleared = 0;
      for (const asset of db.assets) {
        if ((asset.groupTag || '').trim() === name) {
          asset.groupTag = undefined;
          cleared++;
        }
      }
      appendAudit(
        db,
        actor,
        'ASSET_GROUP_DELETED',
        'AssetGroup',
        name,
        name,
        `${cleared} asset(s) in "${name}"`,
        'Ungrouped',
        'Cleared group tag from matching assets (no devices deleted)'
      );
      persistDatabase();
      res.json({ clearedCount: cleared });
    }
  );

  router.get('/auto-group-rules', (_req, res) => {
    const db = getDatabase();
    res.json({ rules: db.autoGroupRules ?? [] });
  });

  router.post(
    '/auto-group-rules',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const { name, field, op, pattern, targetGroup, addTag, runNow } = (req.body || {}) as {
        name?: string;
        field?: AutoGroupRule['field'];
        op?: AutoGroupRule['op'];
        pattern?: string;
        targetGroup?: string;
        addTag?: string;
        runNow?: boolean;
      };
      const validFields: AutoGroupRule['field'][] = [
        'hostname',
        'ip',
        'os',
        'vendor',
        'domain',
        'assetType',
        'site',
        'department',
        'criticality',
        'environment',
      ];
      const validOps: AutoGroupRule['op'][] = [
        'startsWith',
        'endsWith',
        'contains',
        'equals',
        'cidrPrefix',
      ];
      if (!name?.trim() || !field || !op || !pattern?.trim() || !targetGroup?.trim()) {
        res.status(400).json({ error: 'name, field, op, pattern, and targetGroup are required.' });
        return;
      }
      if (!validFields.includes(field)) {
        res.status(400).json({ error: `Invalid rule field: ${String(field)}` });
        return;
      }
      if (!validOps.includes(op)) {
        res.status(400).json({ error: `Invalid rule operator: ${String(op)}` });
        return;
      }
      const rule: AutoGroupRule = {
        id: `agr-${crypto.randomUUID().slice(0, 8)}`,
        name: name.trim().slice(0, 80),
        field,
        op,
        pattern: pattern.trim().slice(0, 120),
        targetGroup: targetGroup.trim().slice(0, 120),
        addTag: addTag?.trim() || undefined,
        enabled: true,
        createdAt: new Date().toISOString(),
      };
      db.autoGroupRules = [rule, ...(db.autoGroupRules ?? [])].slice(0, 100);
      const changes = runNow ? applySavedAutoGroupRules([rule], db.assets, true) : [];
      appendAudit(
        db,
        actor,
        'AUTO_GROUP_RULE_CREATED',
        'AutoGroupRule',
        rule.id,
        rule.name,
        'None',
        `${rule.field} ${rule.op} "${rule.pattern}" → ${rule.targetGroup}${changes.length ? ` (${changes.length} matched)` : ''}`,
        'Saved persistent auto-group rule for newly scanned/imported assets'
      );
      persistDatabase();
      res.status(201).json({ rule, matchedCount: changes.length });
    }
  );

  router.delete(
    '/auto-group-rules/:id',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const before = (db.autoGroupRules ?? []).length;
      db.autoGroupRules = (db.autoGroupRules ?? []).filter((r) => r.id !== req.params.id);
      if (db.autoGroupRules.length === before) {
        res.status(404).json({ error: 'Auto-group rule not found.' });
        return;
      }
      persistDatabase();
      res.json({ ok: true });
    }
  );
}
