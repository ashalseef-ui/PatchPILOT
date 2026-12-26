import { type ComponentProps, useEffect, useState } from 'react';
import type { GovernanceSettings } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { AuditLogView } from '../reports/AuditLogView.tsx';
import { ConnectorsView } from './ConnectorsView.tsx';
import { CredentialsView } from '../credentials/CredentialsView.tsx';
import { ReportsView } from '../reports/ReportsView.tsx';
import { AlertingTab } from './AlertingTab.tsx';
import { AppearanceTab } from './AppearanceTab.tsx';
import { BackupRestoreTab } from './BackupRestoreTab.tsx';
import { GovernancePolicyTab } from './GovernancePolicyTab.tsx';
import { ClearAllDatabaseModal } from './SettingsSafetyModals.tsx';
import { SectionTabs } from '../ui/SectionTabs.tsx';

export type SettingsTab = 'general' | 'appearance' | 'alerts' | 'connectors' | 'credentials' | 'backups' | 'audit';

export function SettingsView({
  workspace,
  isAdmin,
  canOperate = false,
  initialTab = 'general',
  initialAuditSubTab = 'log',
  onNotify,
  onUpdateSettings,
  onClearAll,
  onRefreshWorkspace,
  onRegisterConnector,
  onRotateToken,
  onDeleteConnector,
  onCaptureBackups,
  onExportCsv,
  onGoToPatchStorage,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate?: boolean;
  initialTab?: SettingsTab;
  initialAuditSubTab?: 'log' | 'reports';
  onNotify: (msg: string, isError?: boolean) => void;
  onUpdateSettings: (patch: Partial<GovernanceSettings>) => Promise<void>;
  onClearAll: () => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onRegisterConnector?: ComponentProps<typeof ConnectorsView>['onRegisterConnector'];
  onRotateToken?: ComponentProps<typeof ConnectorsView>['onRotateToken'];
  onDeleteConnector?: (connId: string) => Promise<void>;
  onCaptureBackups?: (assetIds: string[]) => Promise<void>;
  onExportCsv?: (reportType: string, filters: Record<string, string>) => Promise<void>;
  onGoToPatchStorage?: () => void;
}) {
  const [settings, setSettings] = useState(workspace.settings);
  useEffect(() => {
    setSettings(workspace.settings);
  }, [workspace.settings]);

  const [clearModalOpen, setClearModalOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<SettingsTab>(initialTab);
  const [auditSubTab, setAuditSubTab] = useState<'log' | 'reports'>(initialAuditSubTab);

  useEffect(() => {
    if (initialTab) setActiveTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    if (initialAuditSubTab) setAuditSubTab(initialAuditSubTab);
  }, [initialAuditSubTab]);

  return (
    <div className="space-y-3">
      <SectionTabs
        ariaLabel="Settings sections"
        active={activeTab}
        onChange={setActiveTab}
        tabs={[
          { id: 'general', label: 'Policy & Safety' },
          { id: 'appearance', label: 'Appearance' },
          { id: 'alerts', label: 'Webhooks & Alerts' },
          { id: 'connectors', label: 'Connectors', count: workspace.connectors.length },
          { id: 'credentials', label: 'Credentials', count: workspace.credentialRefs.length },
          { id: 'backups', label: 'Backup & Restore' },
          { id: 'audit', label: 'Audit & Reports', count: workspace.totalAuditCount },
        ]}
      />

      {activeTab === 'appearance' && <AppearanceTab onNotify={onNotify} />}

      {activeTab === 'backups' && (
        <BackupRestoreTab
          isAdmin={isAdmin}
          onNotify={onNotify}
          onRefreshWorkspace={onRefreshWorkspace}
          onGoToPatchStorage={onGoToPatchStorage}
        />
      )}

      {activeTab === 'general' && (
        <GovernancePolicyTab
          settings={settings}
          isAdmin={isAdmin}
          onSettingsChange={setSettings}
          onSave={() => onUpdateSettings(settings)}
          onOpenClearModal={() => setClearModalOpen(true)}
          onCreateSqliteBackup={async () => {
            try {
              const res = await api.createSqliteBackup();
              onNotify(`Created WAL-safe SQLite backup: ${res.backup.filename} (${Math.max(1, Math.round(res.backup.sizeBytes / 1024))} KB).`);
            } catch (err) {
              onNotify(err instanceof Error ? err.message : 'SQLite backup failed.', true);
            }
          }}
        />
      )}

      {activeTab === 'alerts' && (
        <AlertingTab
          settings={settings}
          isAdmin={isAdmin}
          onSettingsChange={setSettings}
          onSave={() => onUpdateSettings(settings)}
          onNotify={onNotify}
        />
      )}

      {activeTab === 'connectors' && (
        <ConnectorsView
          workspace={workspace}
          isAdmin={isAdmin}
          canOperate={canOperate}
          onRefreshWorkspace={onRefreshWorkspace ?? (async () => {})}
          onNotify={onNotify}
          onRegisterConnector={
            onRegisterConnector ??
            (async () => {
              throw new Error('Connector registration handler is unavailable.');
            })
          }
          onRotateToken={
            onRotateToken ??
            (async () => {
              throw new Error('Connector token rotation handler is unavailable.');
            })
          }
          onDeleteConnector={onDeleteConnector ?? (async () => {})}
          onCaptureBackups={onCaptureBackups ?? (async () => {})}
        />
      )}

      {activeTab === 'credentials' && (
        <CredentialsView
          workspace={workspace}
          isAdmin={isAdmin}
          canOperate={canOperate}
          onRefreshWorkspace={onRefreshWorkspace ?? (async () => {})}
          onNotify={onNotify}
        />
      )}

      {activeTab === 'audit' && (
        <div className="space-y-4">
          <div className="flex items-center gap-2 border-b border-slate-200 pb-2">
            <button
              type="button"
              onClick={() => setAuditSubTab('log')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                auditSubTab === 'log'
                  ? 'bg-blue-50 text-blue-800'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'
              }`}
            >
              Audit Trail ({workspace.totalAuditCount})
            </button>
            <button
              type="button"
              onClick={() => setAuditSubTab('reports')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors ${
                auditSubTab === 'reports'
                  ? 'bg-blue-50 text-blue-800'
                  : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'
              }`}
            >
              Compliance Reports &amp; CSV Export
            </button>
          </div>

          {auditSubTab === 'log' ? (
            <AuditLogView
              workspace={workspace}
              isAdmin={isAdmin}
              onRefreshWorkspace={onRefreshWorkspace}
              onNotify={onNotify}
            />
          ) : (
            <ReportsView
              workspace={workspace}
              onExportCsv={onExportCsv ?? (async () => {})}
            />
          )}
        </div>
      )}

      {clearModalOpen && (
        <ClearAllDatabaseModal
          onClose={() => setClearModalOpen(false)}
          onConfirm={onClearAll}
        />
      )}
    </div>
  );
}
