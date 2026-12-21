import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { buildInstallSequencePlan } from '../shared/installSequence.ts';
import type { Asset, AssetUpdate, UpdateItem } from '../shared/types.ts';

function makeAsset(overrides: Partial<Asset> & Pick<Asset, 'id' | 'hostname'>): Asset {
  const now = new Date().toISOString();
  return {
    ipAddresses: ['10.10.2.10'],
    macAddress: '00:11:22:33:44:55',
    serialNumber: 'SN-1',
    assetType: 'Windows Desktop',
    manufacturer: 'Dell',
    model: 'Latitude 5440',
    osOrFirmwareVersion: 'Windows 11 Pro 24H2',
    site: 'HQ',
    department: 'IT',
    owner: 'Ops',
    environment: 'Production',
    criticality: 'Medium',
    ringId: 'ring-1',
    maintenanceGroup: 'MG-1',
    tags: [],
    lastDiscoveryAt: now,
    lastCheckInAt: now,
    lastScanAt: now,
    lastSuccessfulUpdateAt: null,
    connectionMethod: 'AD / WinRM',
    connectorId: 'direct',
    connectorHealth: 'Healthy',
    discoveryError: null,
    supportStatus: 'Supported',
    eolDate: null,
    credentialRefId: null,
    ...overrides,
  };
}

function makeUpdate(overrides: Partial<UpdateItem> & Pick<UpdateItem, 'id' | 'externalId'>): UpdateItem {
  return {
    title: overrides.externalId,
    updateType: 'OS Patch',
    vendor: 'Microsoft',
    category: 'Security Updates',
    bulletinId: overrides.externalId,
    cves: [],
    severity: 'Important',
    cvssScore: 7.0,
    knownExploited: false,
    affectedProducts: ['Windows 11 24H2'],
    targetVersion: '1.0.0',
    minRequiredVersion: null,
    intermediateReleases: [],
    releaseDate: '2026-10-01T00:00:00.000Z',
    downloadSizeMb: 100,
    source: 'Microsoft MSRC Live',
    supersededBy: null,
    prerequisites: [],
    rebootRequired: false,
    serviceDisruption: false,
    upgradePathNotes: '',
    supportStatus: 'Supported',
    eolDate: null,
    ...overrides,
  };
}

function makePair(assetId: string, updateId: string): AssetUpdate {
  const now = new Date().toISOString();
  return {
    id: `${assetId}-${updateId}`,
    assetId,
    updateId,
    status: 'Pending',
    detectedVersion: '0.9.0',
    targetVersion: '1.0.0',
    evidence: 'missing',
    assessedAt: now,
    updatedAt: now,
    verifiedAt: null,
    exclusionId: null,
  };
}

describe('Windows install sequence planner (shared/installSequence.ts)', () => {
  const winClient = makeAsset({ id: 'ws-1', hostname: 'PC-FIN-01', assetType: 'Windows Desktop' });
  const winServer = makeAsset({
    id: 'srv-1',
    hostname: 'SRV-SQL-01',
    assetType: 'Windows Server',
    osOrFirmwareVersion: 'Windows Server 2022',
    criticality: 'Critical',
  });

  const ssu = makeUpdate({
    id: 'u-ssu',
    externalId: 'KB5040001-SSU',
    title: 'Servicing Stack Update for Windows 11 24H2',
    severity: 'Moderate',
    cvssScore: 5.0,
  });
  const fw = makeUpdate({
    id: 'u-fw',
    externalId: 'DELL-BIOS-1.20',
    title: 'Dell Latitude BIOS 1.20',
    updateType: 'Firmware',
    vendor: 'Dell',
    category: 'Firmware',
    rebootRequired: true,
    serviceDisruption: true,
  });
  const drv = makeUpdate({
    id: 'u-drv',
    externalId: 'INTEL-NIC-12.20',
    title: 'Intel I219-LM Ethernet Driver',
    updateType: 'Driver',
    vendor: 'Intel',
    category: 'Driver',
    severity: 'Moderate',
    cvssScore: 4.5,
  });
  const oldKb = makeUpdate({
    id: 'u-kb-old',
    externalId: 'KB5041111',
    title: '2026-08 Cumulative Update for Windows 11 24H2',
    supersededBy: 'KB5044284',
    rebootRequired: true,
  });
  const newKb = makeUpdate({
    id: 'u-kb-new',
    externalId: 'KB5044284',
    title: '2026-10 Cumulative Update for Windows 11 24H2',
    severity: 'Critical',
    cvssScore: 9.1,
    knownExploited: true,
    knownRansomwareCampaign: true,
    prerequisites: ['KB5040001-SSU'],
    rebootRequired: true,
  });
  const app = makeUpdate({
    id: 'u-app',
    externalId: 'CHROME-131',
    title: 'Google Chrome 131 Security Update',
    updateType: 'Application Update',
    vendor: 'Google',
    severity: 'Important',
    cvssScore: 7.5,
  });

  const allUpdates = [ssu, fw, drv, oldKb, newKb, app];
  const pairs = [
    ...allUpdates.map((u) => makePair(winClient.id, u.id)),
    makePair(winServer.id, newKb.id),
  ];

  it('orders phases as SSU/Prerequisites -> Firmware -> Drivers -> OS Cumulative -> 3rd-Party Apps and hides superseded KBs', () => {
    const plan = buildInstallSequencePlan({
      assets: [winClient, winServer],
      updates: allUpdates,
      assetUpdates: pairs,
      stagedPatches: [],
      mode: 'all',
      hideSuperseded: true,
      includePrerequisites: true,
    });

    assert.equal(plan.summary.supersededHiddenCount, 1);
    assert.deepEqual(
      plan.steps.map((s) => s.update.externalId),
      ['KB5040001-SSU', 'DELL-BIOS-1.20', 'INTEL-NIC-12.20', 'KB5044284', 'CHROME-131']
    );
    assert.equal(plan.summary.rebootCheckpoints >= 2, true);
    assert.equal(plan.steps[0].prerequisiteFor.includes('KB5044284'), true);
    assert.equal(plan.steps[3].dependsOn.includes('KB5040001-SSU'), true);
  });

  it('auto-includes prerequisites in Urgent mode and isolates Risky Fix changes cleanly', () => {
    const urgentPlan = buildInstallSequencePlan({
      assets: [winClient, winServer],
      updates: allUpdates,
      assetUpdates: pairs,
      stagedPatches: [],
      mode: 'urgent',
      includePrerequisites: true,
    });

    assert.deepEqual(
      urgentPlan.steps.map((s) => s.update.externalId),
      ['KB5040001-SSU', 'KB5044284']
    );
    assert.equal(urgentPlan.steps[0].includedAsPrerequisite, true);
    assert.equal(urgentPlan.summary.prerequisiteAddedCount, 1);

    const riskyPlan = buildInstallSequencePlan({
      assets: [winClient, winServer],
      updates: allUpdates,
      assetUpdates: pairs,
      stagedPatches: [],
      mode: 'risky',
      includePrerequisites: false,
      hideSuperseded: true,
    });
    const riskyIds = riskyPlan.steps.map((s) => s.update.externalId);
    assert.equal(riskyIds.includes('DELL-BIOS-1.20'), true);
    assert.equal(riskyIds.includes('KB5044284'), true);
    assert.equal(riskyIds.includes('CHROME-131'), false);
  });

  it('scopes cleanly to Windows Servers only or a specific endpoint', () => {
    const serverPlan = buildInstallSequencePlan({
      assets: [winClient, winServer],
      updates: allUpdates,
      assetUpdates: pairs,
      stagedPatches: [],
      scope: 'windows_servers',
      mode: 'all',
    });
    assert.deepEqual(
      serverPlan.steps.map((s) => s.update.externalId),
      ['KB5044284']
    );
    assert.equal(serverPlan.summary.serverTargetCount, 1);
  });
});
