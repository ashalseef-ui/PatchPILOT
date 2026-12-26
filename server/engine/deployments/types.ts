import type { Asset, MaintenanceWindow, PreInstallSafetyCheck, UpdateItem } from '../../../shared/types/index.ts';
import type { DeploymentExecutionResult, VerificationResult } from '../../adapters/index.ts';
import type { VaultedCredentialContext } from '../../remote-scan/index.ts';

export interface UnsavedDeploymentRecord {
  tenantId: string;
  deploymentId: string;
  deploymentName: string;
  error: string;
  at: string;
}

export type SafetyCheckerFn = (
  asset: Asset,
  update: UpdateItem,
  options: {
    isLocal: boolean;
    credCtx: VaultedCredentialContext | null;
    signal?: AbortSignal;
    checkDisk?: boolean;
    createRestorePoint?: boolean;
    suspendBitlocker?: boolean;
  }
) => Promise<PreInstallSafetyCheck>;

export type DeployExecutorFn = (ctx: {
  asset: Asset;
  update: UpdateItem;
  stagedPayload: { filename: string; sha256: string; absolutePath: string } | null;
  credCtx: VaultedCredentialContext | null;
  isLocal: boolean;
  signal: AbortSignal;
}) => Promise<{
  deployRes: DeploymentExecutionResult;
  verifyRes: VerificationResult | null;
  adapterName: string;
}>;

export interface RunDeploymentExecutionOptions {
  referenceIsoDate?: string;
  skipPersist?: boolean;
  persistFn?: () => void;
  onCheckpoint?: () => void;
  tenantId?: string;
  targetAssetIds?: string[];
  overrideCredentialRefId?: string | null;
  ephemeralDomainCtx?: VaultedCredentialContext | null;
  sequencingStrategy?: MaintenanceWindow['sequencingStrategy'];
  perDeviceTimeoutMs?: number;
  deferredRetryDelayMs?: number;
  isDeferredRetryPass?: boolean;
  autoRollbackOnFailure?: boolean;
  skipPreInstallCheck?: boolean;
  enforceTransportSupport?: boolean;
  reachabilityProbe?: (asset: Asset) => Promise<boolean>;
  wolSender?: (mac: string) => Promise<{ mac: string; success: boolean }>;
  wolTimeoutMs?: number;
  wolPollIntervalMs?: number;
  safetyChecker?: SafetyCheckerFn;
  deployExecutor?: DeployExecutorFn;
}
