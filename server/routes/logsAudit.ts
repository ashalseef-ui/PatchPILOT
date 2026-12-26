import { Router } from 'express';
import { getDatabase, persistDatabase } from '../engine/context.ts';
import { sanitizeForExport } from '../engine/reporting.ts';
import {
  appendAudit,
  enrichAuditEvent,
  filterAuditEvents,
  listRemotePcLogs,
  querySystemLogs,
  readRemotePcLogFile,
  verifyAuditLogIntegrity,
} from '../logging-audit/index.ts';
import { type AuthedRequest, requireAuth, requireRole } from '../security/middleware.ts';

export function createLogsAuditRouter(): Router {
  const router = Router();
  router.use(requireAuth);

  const handleGetAuditEvents = (req: AuthedRequest, res: import('express').Response) => {
    const db = getDatabase();
    const filtered = filterAuditEvents(db.auditLog, {
      search: String(req.query.search || ''),
      action: String(req.query.action || 'ALL'),
      category: String(req.query.category || 'ALL'),
      severity: String(req.query.severity || 'ALL'),
      actor: String(req.query.actor || 'ALL'),
      dateFrom: String(req.query.dateFrom || ''),
      dateTo: String(req.query.dateTo || ''),
    });
    const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 25));
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.min(totalPages, Math.max(1, Number(req.query.page) || 1));
    const items = filtered.slice((page - 1) * pageSize, page * pageSize).map(enrichAuditEvent);
    const integrity = verifyAuditLogIntegrity(db, req.tenantId);

    res.json({
      items,
      pagination: { page, pageSize, total, totalPages },
      integrity,
    });
  };

  const handleExportAuditCsv = (req: AuthedRequest, res: import('express').Response) => {
    const db = getDatabase();
    const actor = req.user!;
    const action = String(req.query.action || 'ALL');
    const category = String(req.query.category || 'ALL');
    const severity = String(req.query.severity || 'ALL');
    const dateFrom = String(req.query.dateFrom || '').trim();
    const dateTo = String(req.query.dateTo || '').trim();
    const filtered = filterAuditEvents(db.auditLog, {
      search: String(req.query.search || ''),
      action,
      category,
      severity,
      actor: String(req.query.actor || 'ALL'),
      dateFrom,
      dateTo,
    }).map(enrichAuditEvent);

    const header = [
      'Timestamp',
      'Actor',
      'Role',
      'Category',
      'Severity',
      'Outcome',
      'Action',
      'TargetType',
      'TargetLabel',
      'PreviousValue',
      'NewValue',
      'Reason',
      'CorrelationId',
      'IntegrityHash',
    ].join(',');
    const lines = filtered.map((e) =>
      [
        e.timestamp,
        e.actorName,
        e.actorRole,
        e.category || 'System',
        e.severity || 'info',
        e.outcome || 'success',
        e.action,
        e.targetType,
        e.targetLabel,
        e.previousValue,
        e.newValue,
        e.reason,
        e.correlationId,
        e.integrityHash || '',
      ]
        .map(sanitizeForExport)
        .join(',')
    );
    const csv = [header, ...lines].join('\r\n');
    const filename = `seefpatchpulse-audit-log-${new Date().toISOString().slice(0, 10)}.csv`;

    appendAudit(
      db,
      actor,
      'AUDIT_LOG_EXPORTED',
      'AuditLog',
      'audit',
      filename,
      `${filtered.length} matching event(s)`,
      'Sanitized CSV exported',
      `Exported filtered audit log (${action}${category !== 'ALL' ? `, ${category}` : ''}${dateFrom ? `, from ${dateFrom}` : ''}${dateTo ? `, to ${dateTo}` : ''})`
    );
    persistDatabase();

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(csv);
  };

  const handleArchiveAudit = (req: AuthedRequest, res: import('express').Response) => {
    const db = getDatabase();
    const actor = req.user!;
    const rawDays = Number((req.body as { retentionDays?: number })?.retentionDays);
    const retentionDays =
      Number.isFinite(rawDays) && rawDays >= 1 && rawDays <= 3650
        ? Math.floor(rawDays)
        : db.settings.auditRetentionDays || 365;
    const cutoff = Date.now() - retentionDays * 86400_000;
    const before = db.auditLog.length;
    const kept = db.auditLog.filter((e) => new Date(e.timestamp).getTime() >= cutoff);
    const archivedCount = before - kept.length;
    db.auditLog = kept;
    db.settings.auditRetentionDays = retentionDays;
    appendAudit(
      db,
      actor,
      'AUDIT_LOG_ARCHIVED',
      'AuditLog',
      'retention',
      `Retention ${retentionDays}d`,
      `${before} events`,
      `${kept.length} retained (${archivedCount} pruned)`,
      'Administrator ran audit retention policy cleanup'
    );
    persistDatabase();
    res.json({ ok: true, retentionDays, archivedCount, retainedCount: kept.length });
  };

  // Canonical endpoints + legacy /api/audit/* routes
  router.get('/audit', handleGetAuditEvents);
  router.get('/logs-audit/events', handleGetAuditEvents);

  router.get('/audit/export-csv', handleExportAuditCsv);
  router.get('/logs-audit/events/export-csv', handleExportAuditCsv);

  router.post('/audit/archive', requireRole(['Administrator']), handleArchiveAudit);
  router.post('/logs-audit/events/archive', requireRole(['Administrator']), handleArchiveAudit);

  router.get('/logs-audit/verify', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const report = verifyAuditLogIntegrity(db, req.tenantId);
    if (req.query.record === '1' && req.user) {
      appendAudit(
        db,
        req.user,
        report.intact ? 'AUDIT_INTEGRITY_VERIFIED' : 'AUDIT_INTEGRITY_TAMPER_DETECTED',
        'AuditLog',
        'chain',
        'SHA-256 Hash Chain Ledger',
        `${report.verifiedCount} verified, ${report.unlinkedLegacyCount} legacy`,
        report.intact ? 'Intact (0 anomalies)' : `${report.tamperedCount} integrity issue(s)`,
        report.intact
          ? 'Manual hash-chain integrity verification succeeded'
          : `Integrity verification detected ${report.tamperedCount} issue(s)`
      );
      persistDatabase();
    }
    res.json(report);
  });

  router.get('/logs-audit/system-logs', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const filtered = querySystemLogs(
      req.tenantId!,
      {
        search: String(req.query.search || ''),
        source: String(req.query.source || 'ALL'),
        category: String(req.query.category || 'ALL'),
        severity: String(req.query.severity || 'ALL'),
        outcome: String(req.query.outcome || 'ALL'),
        dateFrom: String(req.query.dateFrom || ''),
        dateTo: String(req.query.dateTo || ''),
      },
      db.settings.localPatchRepoPath
    );
    const pageSize = Math.min(200, Math.max(1, Number(req.query.pageSize) || 50));
    const total = filtered.length;
    const totalPages = Math.max(1, Math.ceil(total / pageSize));
    const page = Math.min(totalPages, Math.max(1, Number(req.query.page) || 1));
    res.json({
      items: filtered.slice((page - 1) * pageSize, page * pageSize),
      pagination: { page, pageSize, total, totalPages },
    });
  });

  router.get('/logs-audit/system-logs/export-csv', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const actor = req.user!;
    const filtered = querySystemLogs(
      req.tenantId!,
      {
        search: String(req.query.search || ''),
        source: String(req.query.source || 'ALL'),
        category: String(req.query.category || 'ALL'),
        severity: String(req.query.severity || 'ALL'),
        outcome: String(req.query.outcome || 'ALL'),
        dateFrom: String(req.query.dateFrom || ''),
        dateTo: String(req.query.dateTo || ''),
      },
      db.settings.localPatchRepoPath
    );
    const header = [
      'Timestamp',
      'Source',
      'Category',
      'Severity',
      'Outcome',
      'Action',
      'Title',
      'Summary',
      'Actor',
      'Role',
      'Target',
      'Method',
      'Path',
      'StatusCode',
      'DurationMs',
      'IP',
      'CorrelationId',
    ].join(',');
    const lines = filtered.map((e) =>
      [
        e.timestamp,
        e.source,
        e.category,
        e.severity,
        e.outcome,
        e.action,
        e.title,
        e.summary,
        e.actorName || '',
        e.actorRole || '',
        e.targetLabel || '',
        e.method || '',
        e.path || '',
        e.statusCode !== undefined ? String(e.statusCode) : '',
        e.durationMs !== undefined ? String(e.durationMs) : '',
        e.ip || '',
        e.correlationId || '',
      ]
        .map(sanitizeForExport)
        .join(',')
    );
    const csv = [header, ...lines].join('\r\n');
    const filename = `seefpatchpulse-activity-logs-${new Date().toISOString().slice(0, 10)}.csv`;

    appendAudit(
      db,
      actor,
      'SYSTEM_LOGS_EXPORTED',
      'SystemLogs',
      'system-logs',
      filename,
      `${filtered.length} matching log entry(s)`,
      'Sanitized CSV exported',
      'Exported filtered system & activity logs'
    );
    persistDatabase();

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(csv);
  });

  router.get('/logs-audit/remote-pc', (req: AuthedRequest, res) => {
    const db = getDatabase();
    res.json({ folders: listRemotePcLogs(db, req.tenantId) });
  });

  router.get('/logs-audit/remote-pc/file', (req: AuthedRequest, res) => {
    const db = getDatabase();
    const folder = String(req.query.folder || '').trim();
    const file = String(req.query.file || '').trim();
    if (!folder || !file) {
      res.status(400).json({ error: 'Both folder and file parameters are required.' });
      return;
    }
    try {
      const result = readRemotePcLogFile(db, folder, file, req.tenantId);
      if (req.query.download === '1' || req.query.download === 'true') {
        const safeDownloadName = `${result.folderName}-${result.filename}`.replace(/[^A-Za-z0-9._-]/g, '_');
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="${safeDownloadName}"`);
        res.send(result.content);
        return;
      }
      res.json(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to read remote PC log file.';
      const status = msg.toLowerCase().includes('not found') ? 404 : 400;
      res.status(status).json({ error: msg });
    }
  });

  return router;
}
