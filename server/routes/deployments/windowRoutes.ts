import crypto from 'node:crypto';
import type { Router } from 'express';
import { isValidIanaTimeZone } from '../../../shared/maintenance.ts';
import { resolveAdapterForAsset } from '../../adapters/index.ts';
import {
  appendAudit,
  getDatabase,
  persistDatabase,
  requireVaultCredentials,
} from '../../engine/context.ts';
import { type AuthedRequest, asyncHandler, requireRole } from '../../security/middleware.ts';

export function registerDeploymentWindowRoutes(router: Router): void {
  const requireWritableOp = [requireRole(['Administrator', 'Operator'])];

  router.post('/backups/capture', ...requireWritableOp, asyncHandler(async (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    if (!requireVaultCredentials(db, req.tenantId!, res)) return;
    const { assetIds } = (req.body || {}) as { assetIds?: string[] };
    if (!Array.isArray(assetIds) || assetIds.length === 0) {
      res.status(400).json({ error: 'assetIds required.' });
      return;
    }
    const created = [];
    const errors: string[] = [];

    for (const aid of assetIds) {
      const asset = db.assets.find((a) => a.id === aid);
      if (!asset) continue;
      const adapter = resolveAdapterForAsset(asset);
      if (!adapter.captureBackup) {
        errors.push(`${asset.hostname}: adapter does not support config backup`);
        continue;
      }
      const bRes = await adapter.captureBackup(asset, actor.name);
      if (bRes.success && bRes.backup) {
        const rec = { id: `bak-${crypto.randomUUID().slice(0, 8)}`, ...bRes.backup };
        db.configurationBackups.unshift(rec);
        created.push(rec);
        appendAudit(
          db,
          actor,
          'CONFIG_BACKUP_CAPTURED',
          'Asset',
          asset.id,
          asset.hostname,
          'Missing / Aged',
          `Verified (${rec.id})`,
          'Pre-change configuration backup captured and SHA-256 verified'
        );
      } else {
        errors.push(bRes.error ?? `${asset.hostname}: backup failed`);
      }
    }
    persistDatabase();
    res.status(201).json({ created, errors });
  }));

  router.post('/maintenance-windows', ...requireWritableOp, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const body = (req.body || {}) as Partial<(typeof db.maintenanceWindows)[number]>;
    if (!body.name || !body.assetGroup || !body.startTime || !body.endTime) {
      res.status(400).json({ error: 'name, assetGroup, startTime, and endTime are required.' });
      return;
    }
    const isValidTime = (v: string): boolean => {
      const m = /^(\d{1,2}):(\d{2})$/.exec(v.trim());
      if (!m) return false;
      const hh = Number(m[1]);
      const mm = Number(m[2]);
      return Number.isInteger(hh) && Number.isInteger(mm) && hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59;
    };
    if (!isValidTime(body.startTime) || !isValidTime(body.endTime)) {
      res.status(400).json({ error: 'startTime and endTime must use 24-hour HH:MM format.' });
      return;
    }
    const timezone = (body.timezone || 'America/New_York').trim();
    if (!isValidIanaTimeZone(timezone)) {
      res.status(400).json({ error: `Unrecognized IANA timezone "${timezone}".` });
      return;
    }
    const maxConcRaw = Number(body.maxConcurrentJobs ?? 5);
    const maxConcurrentJobs = Number.isFinite(maxConcRaw)
      ? Math.max(1, Math.min(50, Math.round(maxConcRaw)))
      : 5;
    const failPctRaw = Number(body.failureThresholdPercent ?? 20);
    const failureThresholdPercent = Number.isFinite(failPctRaw)
      ? Math.max(1, Math.min(100, Math.round(failPctRaw)))
      : 20;
    const blackoutDates = Array.isArray(body.blackoutDates)
      ? body.blackoutDates.map((d) => String(d).trim()).filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d))
      : [];

    const win = {
      id: `mw-${crypto.randomUUID().slice(0, 8)}`,
      name: body.name.trim().slice(0, 120),
      assetGroup: body.assetGroup.trim().slice(0, 120),
      recurrence: body.recurrence || 'Weekly',
      dayOfWeek: (body.dayOfWeek || 'Sunday').trim().slice(0, 64),
      startTime: body.startTime.trim(),
      endTime: body.endTime.trim(),
      nextRunAt: body.nextRunAt || new Date(Date.now() + 86400_000).toISOString(),
      timezone,
      blackoutDates,
      maxConcurrentJobs,
      preHealthChecks: body.preHealthChecks || ['Connector reachable', 'Disk space check'],
      postHealthChecks: body.postHealthChecks || ['Verification scan'],
      failureThresholdPercent,
      rebootCoordination: body.rebootCoordination || 'Staggered',
      sequencingStrategy: body.sequencingStrategy || 'Rolling',
      active: true,
    };
    db.maintenanceWindows.unshift(win);
    appendAudit(
      db,
      actor,
      'MAINTENANCE_WINDOW_CREATED',
      'MaintenanceWindow',
      win.id,
      win.name,
      'None',
      `${win.dayOfWeek} ${win.startTime}-${win.endTime} ${win.timezone}`,
      'Maintenance schedule configured'
    );
    persistDatabase();
    res.status(201).json({ maintenanceWindow: win });
  });

  router.patch('/maintenance-windows/:id', ...requireWritableOp, (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const win = db.maintenanceWindows.find((m) => m.id === req.params.id);
    if (!win) {
      res.status(404).json({ error: 'Maintenance window not found.' });
      return;
    }
    const { active, blackoutDates, maxConcurrentJobs, sequencingStrategy } = (req.body || {}) as {
      active?: boolean;
      blackoutDates?: string[];
      maxConcurrentJobs?: number;
      sequencingStrategy?: (typeof db.maintenanceWindows)[number]['sequencingStrategy'];
    };
    const prev = `active=${win.active}, blackouts=${win.blackoutDates.join(',') || 'none'}, maxConc=${win.maxConcurrentJobs}, seq=${win.sequencingStrategy}`;
    if (typeof active === 'boolean') win.active = active;
    if (Array.isArray(blackoutDates)) {
      win.blackoutDates = blackoutDates
        .map((d) => String(d).trim())
        .filter((d) => /^\d{4}-\d{2}-\d{2}$/.test(d));
    }
    if (typeof maxConcurrentJobs === 'number' && Number.isFinite(maxConcurrentJobs)) {
      win.maxConcurrentJobs = Math.max(1, Math.min(50, Math.round(maxConcurrentJobs)));
    }
    if (
      sequencingStrategy &&
      ['Parallel', 'Rolling', 'Redundant-Pair', 'Controller-Failover'].includes(
        sequencingStrategy
      )
    ) {
      win.sequencingStrategy = sequencingStrategy;
    }
    const nextState = `active=${win.active}, blackouts=${win.blackoutDates.join(',') || 'none'}, maxConc=${win.maxConcurrentJobs}, seq=${win.sequencingStrategy}`;
    appendAudit(
      db,
      actor,
      'MAINTENANCE_WINDOW_UPDATED',
      'MaintenanceWindow',
      win.id,
      win.name,
      prev,
      nextState,
      'Operator updated maintenance window controls'
    );
    persistDatabase();
    res.json({ maintenanceWindow: win });
  });
}
