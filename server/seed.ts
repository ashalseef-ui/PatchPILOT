import type {
  DeploymentRing,
  PatchPilotDatabase,
  UserAccount,
} from '../shared/types.ts';

export function createLiveDatabase(): PatchPilotDatabase {
  const users: UserAccount[] = [
    {
      id: 'usr-admin',
      name: 'System Administrator',
      email: 'admin@patchpilot.local',
      role: 'Administrator',
      department: 'Infrastructure Operations',
      active: true,
    },
  ];

  const rings: DeploymentRing[] = [
    {
      id: 'ring-test',
      name: 'Test',
      order: 1,
      description: 'Lab and non-production validation assets',
      criteriaSummary: 'Environment = Lab OR Staging',
    },
    {
      id: 'ring-pilot',
      name: 'Pilot',
      order: 2,
      description: 'Early-adopter endpoints and secondary cluster nodes',
      criteriaSummary: 'Pilot / Canary Assets',
    },
    {
      id: 'ring-broad',
      name: 'Broad',
      order: 3,
      description: 'Primary production servers, switches, and corporate endpoints',
      criteriaSummary: 'Broad Production Fleet',
    },
    {
      id: 'ring-all',
      name: 'All',
      order: 4,
      description: 'Mission-critical core infrastructure and tier-0 systems',
      criteriaSummary: 'Tier-0 Critical Infrastructure',
    },
  ];

  return {
    users,
    assets: [],
    installedSoftware: [],
    updates: [],
    stagedPatches: [],
    assetUpdates: [],
    rings,
    ringMembers: [],
    maintenanceWindows: [],
    deployments: [],
    deploymentTargets: [],
    approvals: [],
    exclusions: [],
    connectors: [],
    jobs: [],
    jobEvents: [],
    configurationBackups: [],
    auditLog: [],
    credentialRefs: [],
    savedFilters: [],
    settings: {
      orgName: 'Enterprise Infrastructure',
      requireSecondApproverForCritical: true,
      requireSecondApproverForProdInfra: true,
      requireBackupBeforeFirmware: true,
      defaultFailureThresholdPercent: 20,
      staleAssetHours: 72,
      connectorTokenTtlMinutes: 60,
      alertEmailRecipients: '',
      alertWebhookEnabled: false,
      alertOnKevMissing: true,
      alertOnDeploymentFailure: true,
      alertOnStaleConnector: true,
      localPatchRepoPath: './patch-repository',
      preferLocalPatchRepo: true,
      requireStagedPackageChecksum: true,
      readOnlyMode: true,
      manualScanOnly: true,
    },
    trendHistory: [],
    acknowledgedAlerts: {},
  };
}
