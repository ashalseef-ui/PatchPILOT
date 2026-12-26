import { useEffect, useState } from 'react';
import type { GovernanceSettings } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import { CredentialsView } from '../credentials/CredentialsView.tsx';
import { AppearanceTab } from './AppearanceTab.tsx';
import { BackupRestoreTab } from './BackupRestoreTab.tsx';
import { GovernancePolicyTab } from './GovernancePolicyTab.tsx';
import { ClearAllDatabaseModal } from './SettingsSafetyModals.tsx';
import { SectionTabs } from '../ui/SectionTabs.tsx';

export type SettingsTab = 'general' | 'appearance' | 'credentials' | 'backups';

export function SettingsView({
  workspace,
  isAdmin,
  canOperate = false,
  initialTab = 'general',
  onNotify,
  onUpdateSettings,
  onClearAll,
  onRefreshWorkspace,
  onGoToPatchStorage,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate?: boolean;
  initialTab?: SettingsTab;
  onNotify: (msg: string, isError?: boolean) => void;
  onUpdateSettings: (patch: Partial<GovernanceSettings>) => Promise<void>;
  onClearAll: () => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onGoToPatchStorage?: () => void;
}) {
  const [settings, setSettings] = useState(workspace.settings);
  useEffect(() => {
    setSettings(workspace.settings);
  }, [workspace.settings]);

  const [clearModalOpen, setClearModalOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<SettingsTab>(initialTab);

  useEffect(() => {
    if (initialTab) setActiveTab(initialTab);
  }, [initialTab]);

  return (
    <div className="space-y-3">
      <SectionTabs
        ariaLabel="Settings sections"
        active={activeTab}
        onChange={setActiveTab}
        tabs={[
          { id: 'general', label: 'Policy & Safety' },
          { id: 'appearance', label: 'Appearance' },
          { id: 'credentials', label: 'Credentials', count: workspace.credentialRefs.length },
          { id: 'backups', label: 'Backup & Restore' },
        ]}
      />

      {activeTab === 'appearance' && <AppearanceTab onNotify={onNotify} />}

      {activeTab === 'backups' && (
        <BackupRestoreTab
          isAdmin={isAdmin}
          onNotify={onNotify}
          onRefreshWorkspace={onRefreshWorkspace}
          onGoToPatchStorage={onGoToPatchStorage}
          onCreateSqliteBackup={async () => {
            try {
              const res = await api.createSqliteBackup();
              onNotify(`Created WAL-safe SQLite snapshot: ${res.backup.filename} (${Math.max(1, Math.round(res.backup.sizeBytes / 1024))} KB).`);
            } catch (err) {
              onNotify(err instanceof Error ? err.message : 'SQLite backup failed.', true);
            }
          }}
        />
      )}

      {activeTab === 'general' && (
        <GovernancePolicyTab
          settings={settings}
          isAdmin={isAdmin}
          onSettingsChange={setSettings}
          onSave={() => onUpdateSettings(settings)}
          onOpenClearModal={() => setClearModalOpen(true)}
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

      {clearModalOpen && (
        <ClearAllDatabaseModal
          onClose={() => setClearModalOpen(false)}
          onConfirm={onClearAll}
        />
      )}
    </div>
  );
}
