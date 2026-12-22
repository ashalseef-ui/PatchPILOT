import { useEffect, useState } from 'react';
import type { GovernanceSettings } from '../../shared/types.ts';
import type { WorkspacePayload } from '../api.ts';
import { AuditLogView } from './AuditLogView.tsx';
import { ConnectorsView } from './ConnectorsView.tsx';
import { CredentialsView } from './CredentialsView.tsx';
import { ReportsView } from './ReportsView.tsx';
import { AlertingTab } from './settings/AlertingTab.tsx';
import { GovernancePolicyTab } from './settings/GovernancePolicyTab.tsx';
import {
  ClearAllDatabaseModal,
  DisableReadOnlyModal,
} from './settings/SettingsSafetyModals.tsx';
import { SectionTabs } from './ui/SectionTabs.tsx';

export type SettingsTab = 'general' | 'alerts' | 'connectors' | 'credentials' | 'audit';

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
  onRegisterConnector?: (payload: { name: string; site: string; allowedCidrs?: string }) => Promise<any>;
  onRotateToken?: (connId: string) => Promise<any>;
  onDeleteConnector?: (connId: string) => Promise<void>;
  onCaptureBackups?: (assetIds: string[]) => Promise<void>;
  onExportCsv?: (reportType: string, filters: Record<string, string>) => Promise<void>;
}) {
  const [settings, setSettings] = useState(workspace.settings);
  useEffect(() => {
    setSettings(workspace.settings);
  }, [workspace.settings]);

  const [clearModalOpen, setClearModalOpen] = useState(false);
  const [managedModalOpen, setManagedModalOpen] = useState(false);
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
          { id: 'alerts', label: 'Webhooks & Alerts' },
          { id: 'connectors', label: 'Connectors', count: workspace.connectors.length },
          { id: 'credentials', label: 'Credentials', count: workspace.credentialRefs.length },
          { id: 'audit', label: 'Audit & Reports', count: workspace.totalAuditCount },
        ]}
      />

      {activeTab === 'general' && (
        <GovernancePolicyTab
          workspace={workspace}
          settings={settings}
          isAdmin={isAdmin}
          onSettingsChange={setSettings}
          onRequestDisableReadOnly={() => setManagedModalOpen(true)}
          onSave={() => onUpdateSettings(settings)}
          onOpenClearModal={() => setClearModalOpen(true)}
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
          onRegisterConnector={onRegisterConnector ?? (async () => ({} as any))}
          onRotateToken={onRotateToken ?? (async () => ({} as any))}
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

      {managedModalOpen && (
        <DisableReadOnlyModal
          workspace={workspace}
          onClose={() => setManagedModalOpen(false)}
          onConfirm={async () => {
            setSettings({ ...settings, readOnlyMode: false });
            setManagedModalOpen(false);
            await onUpdateSettings({ readOnlyMode: false });
          }}
        />
      )}
    </div>
  );
}
