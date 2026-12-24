export type UserRole =
  | 'Administrator'
  | 'Operator'
  | 'Approver'
  | 'Auditor'
  | 'Read-only user';

export type AssetType =
  | 'Linux Server'
  | 'Windows Server'
  | 'Windows Desktop'
  | 'Windows Laptop'
  | 'macOS Laptop'
  | 'macOS Desktop'
  | 'Virtual Machine'
  | 'Mobile Device'
  | 'Network Switch'
  | 'Firewall'
  | 'Router'
  | 'Wireless AP'
  | 'Storage Array'
  | 'Hypervisor'
  | 'UPS'
  | 'Backup Appliance';

export type Criticality = 'Critical' | 'High' | 'Medium' | 'Low';
export type EnvironmentType = 'Production' | 'Staging' | 'Lab' | 'Corporate';

export type ConnectionMethod =
  | 'Local Host Agent'
  | 'AD / WinRM'
  | 'WMI / CIM'
  | 'SNMPv3'
  | 'SSH'
  | 'Vendor REST API'
  | 'Manual / CSV';

export type ConnectorHealth = 'Healthy' | 'Degraded' | 'Unreachable' | 'Stale';

export type SupportStatus =
  | 'Supported'
  | 'Extended Support'
  | 'End of Support Soon'
  | 'End of Life';

export type UpdateType =
  | 'OS Patch'
  | 'Application Update'
  | 'Driver'
  | 'Firmware'
  | 'Config Backup';

export type Severity = 'Critical' | 'Important' | 'Moderate' | 'Low';

export type AssetUpdateStatus =
  | 'Not assessed'
  | 'Not applicable'
  | 'Pending'
  | 'Approved'
  | 'Scheduled'
  | 'Downloading'
  | 'Installing'
  | 'Verification pending'
  | 'Compliant'
  | 'Failed'
  | 'Reboot required'
  | 'Unverified'
  | 'Not executed'
  | 'Rolled back'
  | 'Excluded';

export type DeploymentStatus =
  | 'Queued'
  | 'Running'
  | 'Paused'
  | 'Completed'
  | 'Partially Completed'
  | 'Rolled Back'
  | 'Failed'
  | 'Cancelled'
  | 'Unsaved';

export type TargetStatus =
  | 'Queued'
  | 'Waiting WoL'
  | 'Backing Up'
  | 'Downloading'
  | 'Installing'
  | 'Verifying'
  | 'Reboot Required'
  | 'Unverified'
  | 'Not executed'
  | 'Succeeded'
  | 'Failed'
  | 'Rolled Back'
  | 'Paused'
  | 'Cancelled'
  | 'Skipped';

export type DeploymentFailureType =
  | 'Auth Failed'
  | 'Safety Failed'
  | 'Exec Failed'
  | 'Wake Timeout';

export type ApprovalStatus = 'Pending' | 'Approved' | 'Rejected';

export interface UserAccount {
  id: string;
  tenantId?: string;
  name: string;
  email: string;
  role: UserRole;
  department: string;
  active: boolean;
  passwordSet?: boolean;
  lastLoginAt?: string | null;
}

export type SubscriptionStatus = 'Active' | 'Suspended';

export interface SsoConfig {
  enabled: boolean;
  provider: 'OIDC' | 'Azure AD / Entra ID' | 'Okta' | 'Google Workspace' | 'SAML (Planned)';
  issuerUrl: string;
  clientId: string;
  domainHint: string;
  enforceSso: boolean;
  defaultRole: UserRole;
  hasClientSecret?: boolean;
  lastTestedAt?: string | null;
  lastTestStatus?: string | null;
}

export interface TenantRecord {
  id: string;
  name: string;
  slug: string;
  subscriptionStatus: SubscriptionStatus;
  billingEmail: string;
  createdAt: string;
  updatedAt: string;
  ssoConfig: SsoConfig;
}

export interface TenantUsageSummary {
  subscriptionStatus: SubscriptionStatus;
  usedAssets: number;
  usedSeats: number;
  usedConnectors: number;
  storageBytes: number;
}

export interface StorageHealthInfo {
  mode: 'sqlite' | 'sharded-tenant-fs';
  lastPersistAt: string | null;
  lastPersistError: string | null;
  tenantBytes: number;
  vaultEntries: number;
  persistentKeysActive: boolean;
  vaultLoadError?: string | null;
  keyLoadError?: string | null;
  envSecretsConfigured: {
    sessionSecret: boolean;
    connectorSecret: boolean;
    vaultKey: boolean;
    adminPasscode: boolean;
  };
}

export interface AuthStatusResponse {
  needsBootstrap: boolean;
  envAdminPasscodeSet: boolean;
  allowSelfSignup: boolean;
  tenantCount: number;
  authDisabled?: boolean;
  ssoHint?: { enabled: boolean; provider: string; domainHint: string } | null;
}

export interface SetupWizardProgress {
  lastStepId: 'policy' | 'credentials' | 'discover' | 'launch';
  skippedStepIds: Array<'policy' | 'credentials' | 'discover' | 'launch'>;
  credentialsPending?: boolean;
  completedAt: string | null;
  savedAt: string | null;
}

export interface PaginationMeta {
  page: number;
  pageSize: number;
  total: number;
  totalPages: number;
}
