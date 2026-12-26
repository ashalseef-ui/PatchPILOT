import { useEffect, useState } from 'react';
import type { WorkspacePayload } from '../../api.ts';
import { ReportsView } from '../reports/ReportsView.tsx';
import { SectionTabs } from '../ui/SectionTabs.tsx';
import { ActivitySystemLogsTab } from './ActivitySystemLogsTab.tsx';
import { AuditTrailTab } from './AuditTrailTab.tsx';
import { RemotePcLogsTab } from './RemotePcLogsTab.tsx';

export type LogsAuditTab = 'audit' | 'activity' | 'remote-pc' | 'reports';

export function LogsAuditView({
  workspace,
  isAdmin,
  initialTab = 'audit',
  onRefreshWorkspace,
  onNotify,
  onExportCsv,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  initialTab?: LogsAuditTab;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onExportCsv: (reportType: string, filters: Record<string, string>) => Promise<void>;
}) {
  const [activeTab, setActiveTab] = useState<LogsAuditTab>(initialTab);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  return (
    <div className="space-y-3">
      <SectionTabs
        ariaLabel="Logs and Auditing sections"
        active={activeTab}
        onChange={setActiveTab}
        tabs={[
          { id: 'audit', label: 'Audit Trail', count: workspace.totalAuditCount },
          { id: 'activity', label: 'Activity & System Logs' },
          { id: 'remote-pc', label: 'Remote PC Logs' },
          { id: 'reports', label: 'Compliance Reports' },
        ]}
      />

      {activeTab === 'audit' && (
        <AuditTrailTab
          workspace={workspace}
          isAdmin={isAdmin}
          onRefreshWorkspace={onRefreshWorkspace}
          onNotify={onNotify}
        />
      )}

      {activeTab === 'activity' && <ActivitySystemLogsTab onNotify={onNotify} />}

      {activeTab === 'remote-pc' && <RemotePcLogsTab onNotify={onNotify} />}

      {activeTab === 'reports' && (
        <ReportsView workspace={workspace} onExportCsv={onExportCsv} />
      )}
    </div>
  );
}
