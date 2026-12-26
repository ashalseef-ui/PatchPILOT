export {
  redactAuditField,
  redactSecrets,
  redactSensitiveText,
  sanitizeActivityCommand,
} from './redact.ts';

export {
  clearSystemLogsForTests,
  querySystemLogs,
  recordSystemLog,
  type RecordSystemLogInput,
  type SystemLogQuery,
} from './systemLog.ts';

export {
  appendAudit,
  computeAuditEventHash,
  enrichAuditEvent,
  filterAuditEvents,
  getActiveRequestCorrelationId,
  markRequestAudited,
  resetAuditChainLedger,
  runWithAuditTracker,
  verifyAuditLogIntegrity,
  wasRequestAudited,
} from './auditService.ts';

export {
  appendRemotePcLog,
  getRemoteLogsRootDir,
  getRemotePcLogFolderName,
  listRemotePcLogs,
  readRemotePcLogFile,
  type AppendRemotePcLogOptions,
  type RemotePcLogCategory,
  type RemotePcLogStatus,
} from './remoteLogs.ts';

export {
  addActivityStep,
  clearActivityForTests,
  finishActivity,
  getActiveScanTask,
  getActivityAbortSignal,
  getActivitySnapshot,
  isActivityCancelled,
  requestStopActivity,
  requestStopAllActive,
  reserveScanSlot,
  SCAN_ACTIVITY_KINDS,
  setActivityProgress,
  startActivity,
  updateActivityStep,
} from './activityTracker.ts';

export { createAuditLoggingMiddleware } from './auditMiddleware.ts';
