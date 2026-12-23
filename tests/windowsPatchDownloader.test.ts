import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  assertSufficientDiskSpace,
  collectRequiredPatchesToRepo,
  preflightPatchDownload,
} from '../server/patchRepo.ts';
import {
  extractKbNumber,
  getDriverCatalogQueries,
  isAllowedMicrosoftDownloadHost,
  isLinuxOnlyUpdate,
  parseCatalogDownloadUrls,
  parseCatalogSearchResults,
  streamHttpsDownloadToDisk,
} from '../server/patchRepo/windowsDownloader.ts';
import type { Asset, AssetHardwareDetails, UpdateItem } from '../shared/types.ts';

function makeAsset(overrides: Partial<Asset> = {}): Asset {
  const now = new Date().toISOString();
  return {
    id: overrides.id || 'asset-win11',
    hostname: overrides.hostname || 'WIN11-WS-01',
    ipAddresses: ['10.10.1.25'],
    macAddress: '00:11:22:33:44:55',
    serialNumber: 'SN1234',
    assetType: 'Windows Desktop',
    manufacturer: 'Dell',
    model: 'Latitude 5440',
    osOrFirmwareVersion: 'Windows 11 24H2 x64',
    site: 'HQ',
    department: 'IT',
    owner: 'IT Ops',
    environment: 'Production',
    criticality: 'Medium',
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

function makeHardwareWithDriver(): AssetHardwareDetails {
  return {
    cpuModel: 'Intel Core i7-1365U',
    cpuCores: 10,
    cpuThreads: 12,
    cpuSpeedMhz: 1800,
    architecture: 'x64',
    ramTotalMb: 16384,
    ramTotalGb: 16,
    disks: [],
    networkInterfaces: [],
    biosVendor: 'Dell Inc.',
    biosVersion: '1.19.0',
    biosReleaseDate: '2026-06-01',
    boardManufacturer: 'Dell Inc.',
    boardProduct: '0ABCD1',
    systemUuid: 'uuid-1',
    osName: 'Windows 11 Pro',
    osVersion: '24H2',
    osBuild: '26100.1742',
    kernelVersion: '10.0.26100',
    uptimeHours: 1,
    platform: 'Windows',
    virtualization: 'Physical',
    collectionSources: ['WinRM'],
    collectedAt: new Date().toISOString(),
    drivers: [
      {
        deviceName: 'Intel(R) Ethernet Connection I219-LM',
        provider: 'Intel',
        driverVersion: '12.19.1.37',
        driverDate: '2025-11-12',
        deviceClass: 'Net',
        hardwareId: 'PCI\\VEN_8086&DEV_0D4E',
      },
    ],
  };
}

function makeUpdate(overrides: Partial<UpdateItem> = {}): UpdateItem {
  return {
    id: overrides.id || 'upd-1',
    externalId: overrides.externalId || 'KB5044284',
    title:
      overrides.title ||
      '2026-10 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5044284)',
    updateType: overrides.updateType || 'OS Patch',
    vendor: overrides.vendor || 'Microsoft',
    category: overrides.category || 'Security Updates',
    bulletinId: overrides.bulletinId || 'KB5044284',
    cves: overrides.cves || ['CVE-2026-1001'],
    severity: overrides.severity || 'Critical',
    cvssScore: overrides.cvssScore ?? 8.8,
    knownExploited: overrides.knownExploited ?? true,
    affectedProducts: overrides.affectedProducts || ['Windows 11 24H2'],
    targetVersion: overrides.targetVersion || '10.0.26100.2033',
    minRequiredVersion: null,
    intermediateReleases: [],
    releaseDate: '2026-10-08T00:00:00.000Z',
    downloadSizeMb: 450,
    source: overrides.source || 'Microsoft MSRC Live',
    supersededBy: null,
    prerequisites: [],
    rebootRequired: true,
    serviceDisruption: false,
    upgradePathNotes: '',
    supportStatus: 'Supported',
    eolDate: null,
    ...overrides,
  };
}

describe('Windows-focused automatic patch downloader', () => {
  it('identifies Linux-only updates to skip while keeping Windows KBs, drivers, firmware, and 3rd-party apps', () => {
    const linuxPkg = makeUpdate({
      id: 'upd-lnx',
      externalId: 'USN-7001-1',
      title: 'Ubuntu 24.04 OpenSSL Security Update',
      vendor: 'Canonical',
      source: 'OS Package Repo',
      affectedProducts: ['Ubuntu 24.04'],
      updateType: 'OS Patch',
      bulletinId: 'USN-7001-1',
    });
    const winKb = makeUpdate();
    const driver = makeUpdate({
      id: 'upd-drv',
      externalId: 'DRV-INTEL-NET',
      bulletinId: 'DRV-INTEL-NET',
      updateType: 'Driver',
      vendor: 'Intel',
      source: 'Vendor Catalog',
      title: 'Intel Ethernet Adapter Driver',
      affectedProducts: ['Intel(R) Ethernet Connection I219-LM'],
    });
    const firmware = makeUpdate({
      id: 'upd-fw',
      externalId: 'DELL-BIOS-1.20',
      bulletinId: 'DELL-BIOS-1.20',
      updateType: 'Firmware',
      vendor: 'Dell',
      source: 'Vendor Catalog',
      title: 'Dell Latitude 5440 BIOS Update',
    });
    const linuxWithUrl = makeUpdate({
      ...linuxPkg,
      downloadUrl: 'https://vendor.example.com/custom-installer.msi',
    });

    assert.equal(isLinuxOnlyUpdate(linuxPkg), true);
    assert.equal(isLinuxOnlyUpdate(winKb), false);
    assert.equal(isLinuxOnlyUpdate(driver), false);
    assert.equal(isLinuxOnlyUpdate(firmware), false);
    assert.equal(isLinuxOnlyUpdate(linuxWithUrl), false);
    assert.equal(extractKbNumber(winKb), 'KB5044284');
  });

  it('strictly allowlists Microsoft download hosts and prefers .msu over .cab URLs', () => {
    assert.equal(isAllowedMicrosoftDownloadHost('catalog.sf.dl.delivery.mp.microsoft.com'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('download.windowsupdate.com'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('evil-microsoft.com'), false);
    assert.equal(isAllowedMicrosoftDownloadHost('catalog.update.microsoft.com.attacker.test'), false);

    const dialogHtml = `
      downloadInformation[0].files[0].url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/abc/windows11.0-kb5044284-x64.cab';
      downloadInformation[0].files[1].url = 'https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/xyz/windows11.0-kb5044284-x64.msu';
      downloadInformation[0].files[2].url = 'https://attacker.example/fake-kb5044284.msu';
      downloadInformation[0].files[3].url = 'https://download.windowsupdate.com/not-an-installer.html';
    `;
    const urls = parseCatalogDownloadUrls(dialogHtml);
    assert.equal(urls.length, 2);
    assert.equal(urls[0].endsWith('.msu'), true);
    assert.equal(urls[1].endsWith('.cab'), true);
  });

  it('scores Microsoft Update Catalog rows by OS version and CPU architecture', () => {
    const searchHtml = `
      <table>
        <tr id="11111111-1111-1111-1111-111111111111_R0">
          <td></td>
          <td>2026-10 Cumulative Update for Windows 11 Version 24H2 for ARM64-based Systems (KB5044284)</td>
          <td>Windows 11</td>
          <td>Security Updates</td>
          <td>10/8/2026</td>
          <td>410 MB</td>
        </tr>
        <tr id="22222222-2222-2222-2222-222222222222_R1">
          <td></td>
          <td>2026-10 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5044284)</td>
          <td>Windows 11</td>
          <td>Security Updates</td>
          <td>10/8/2026</td>
          <td>450 MB</td>
        </tr>
        <tr id="33333333-3333-3333-3333-333333333333_R2">
          <td></td>
          <td>2026-10 Dynamic Update for Windows 11 Version 24H2 for x64-based Systems (KB5044284)</td>
          <td>Windows 11</td>
          <td>Security Updates</td>
          <td>10/8/2026</td>
          <td>120 MB</td>
        </tr>
      </table>
    `;
    const ranked = parseCatalogSearchResults(searchHtml, 'KB5044284', [makeAsset()]);
    assert.equal(ranked.length, 3);
    assert.equal(ranked[0].uid, '22222222-2222-2222-2222-222222222222');
  });

  it('collects Windows KBs, drivers, firmware (saved URL), and 3rd-party apps while skipping Linux packages', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-win-dl-'));
    try {
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpDir;
      db.settings.organizeByUpdateFolders = true;

      const winAsset = makeAsset({
        hardware: makeHardwareWithDriver(),
      });
      const kb = makeUpdate({ id: 'u-kb', externalId: 'KB5044284' });
      const drv = makeUpdate({
        id: 'u-drv',
        externalId: 'DRV-I219',
        bulletinId: 'DRV-I219',
        updateType: 'Driver',
        vendor: 'Intel',
        source: 'Vendor Catalog',
        title: 'Intel Ethernet I219-LM Driver',
        affectedProducts: ['Intel(R) Ethernet Connection I219-LM'],
      });
      const fw = makeUpdate({
        id: 'u-fw',
        externalId: 'DELL-BIOS-1.20',
        bulletinId: 'DELL-BIOS-1.20',
        updateType: 'Firmware',
        vendor: 'Dell',
        source: 'Vendor Catalog',
        title: 'Dell Latitude 5440 BIOS 1.20',
        downloadUrl: 'https://downloads.dell.com/bios/Latitude5440_1.20.exe',
      });
      const app = makeUpdate({
        id: 'u-app',
        externalId: '7ZIP-24.09',
        bulletinId: '7ZIP-24.09',
        updateType: 'Application Update',
        vendor: '7-Zip',
        source: 'Vendor Catalog',
        title: '7-Zip 24.09 x64',
        affectedProducts: ['7-Zip'],
      });
      const linux = makeUpdate({
        id: 'u-lnx',
        externalId: 'USN-7001-1',
        bulletinId: 'USN-7001-1',
        updateType: 'OS Patch',
        vendor: 'Canonical',
        source: 'OS Package Repo',
        title: 'Ubuntu OpenSSL Patch',
        affectedProducts: ['Ubuntu 24.04'],
      });

      db.assets = [winAsset];
      db.updates = [kb, drv, fw, app, linux];
      db.stagedPatches = [];
      const nowIso = new Date().toISOString();
      db.assetUpdates = db.updates.map((u, idx) => ({
        id: `au-${idx}`,
        assetId: winAsset.id,
        updateId: u.id,
        status: 'Pending' as const,
        detectedVersion: '1.0.0',
        targetVersion: u.targetVersion,
        evidence: 'test',
        assessedAt: nowIso,
        updatedAt: nowIso,
        verifiedAt: null,
        exclusionId: null,
      }));

      assert.deepEqual(getDriverCatalogQueries(drv, [winAsset]), [
        'PCI\\VEN_8086&DEV_0D4E',
        'Intel(R) Ethernet Connection I219-LM',
      ]);

      const writeFake = (dir: string, name: string, bytes: string) => {
        const filePath = path.join(dir, name);
        fs.writeFileSync(filePath, bytes);
        return {
          filename: name,
          filePath,
          sizeBytes: Buffer.byteLength(bytes),
          sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
          contentType: 'application/octet-stream',
        };
      };

      const res = await collectRequiredPatchesToRepo(db, undefined, undefined, {
        msCatalogDownloader: async (query, destDir) => {
          const fname = query.startsWith('KB') ? 'windows11-kb5044284-x64.msu' : 'intel-i219.cab';
          const dl = writeFake(destDir, fname, `catalog:${query}`);
          return {
            ok: true,
            query,
            matchedTitle: `Matched ${query}`,
            downloaded: { ...dl, finalUrl: `https://download.windowsupdate.com/${fname}` },
          };
        },
        urlDownloader: async (rawUrl, destDir) => {
          const dl = writeFake(destDir, 'Latitude5440_1.20.exe', `vendor:${rawUrl}`);
          return { ...dl, finalUrl: rawUrl };
        },
        wingetDownloader: async (_upd, destDir) => {
          const dl = writeFake(destDir, '7z2409-x64.msi', 'winget:7zip');
          return { ok: true, ...dl };
        },
      });

      assert.equal(res.downloadedCount, 4);
      assert.equal(res.skippedLinuxCount, 1);
      assert.deepEqual(res.skippedLinuxIds, ['USN-7001-1']);
      assert.equal(res.awaitingManualIds.length, 0);

      const stagedByExt = new Map(db.stagedPatches.map((s) => [s.externalId, s]));
      assert.equal(stagedByExt.get('KB5044284')?.sourceType, 'MS Update Catalog');
      assert.equal(stagedByExt.get('DRV-I219')?.sourceType, 'MS Update Catalog');
      assert.equal(stagedByExt.get('DELL-BIOS-1.20')?.sourceType, 'HTTPS Fetch');
      assert.equal(stagedByExt.get('7ZIP-24.09')?.sourceType, 'Winget Collect');
      assert.equal(stagedByExt.has('USN-7001-1'), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('checks available disk space in preflight and blocks downloads when free disk space is insufficient', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-disk-check-'));
    try {
      const db = createLiveDatabase();
      db.settings.localPatchRepoPath = tmpDir;
      const winAsset = makeAsset();
      const bigKb = makeUpdate({
        id: 'u-big-kb',
        externalId: 'KB5050001',
        bulletinId: 'KB5050001',
        downloadSizeMb: 450,
      });
      db.assets = [winAsset];
      db.updates = [bigKb];
      db.stagedPatches = [];
      const nowIso = new Date().toISOString();
      db.assetUpdates = [
        {
          id: 'au-big',
          assetId: winAsset.id,
          updateId: bigKb.id,
          status: 'Pending',
          detectedVersion: '10.0',
          targetVersion: bigKb.targetVersion,
          evidence: 'missing',
          assessedAt: nowIso,
          updatedAt: nowIso,
          verifiedAt: null,
          exclusionId: null,
        },
      ];

      // Preflight with insufficient free space (100 MB free vs 450 MB update + reserve)
      const lowPreflight = preflightPatchDownload(
        db,
        { updateIds: [bigKb.id] },
        undefined,
        { getFreeBytes: () => 100 * 1024 * 1024 }
      );
      assert.equal(lowPreflight.resolvedPath, tmpDir);
      assert.equal(lowPreflight.writable, true);
      assert.equal(lowPreflight.pendingCount, 1);
      assert.equal(lowPreflight.sufficientSpace, false);
      assert.match(lowPreflight.warning || '', /Not enough free disk space/i);

      // Preflight with plenty of free space (2 GB free)
      const okPreflight = preflightPatchDownload(
        db,
        { updateIds: [bigKb.id] },
        undefined,
        { getFreeBytes: () => 2 * 1024 * 1024 * 1024 }
      );
      assert.equal(okPreflight.sufficientSpace, true);
      assert.equal(okPreflight.warning, null);

      // Direct disk guard throws with clear path & space details
      assert.throws(
        () => assertSufficientDiskSpace(tmpDir, 200 * 1024 * 1024, 'KB5050001', () => 50 * 1024 * 1024),
        /Insufficient disk space/
      );

      // Collector blocks before starting downloads if disk space is insufficient
      await assert.rejects(
        () =>
          collectRequiredPatchesToRepo(db, [bigKb.id], undefined, {
            getFreeBytes: () => 20 * 1024 * 1024,
            msCatalogDownloader: async () => {
              throw new Error('Should not reach network downloader when disk space is insufficient');
            },
          }),
        /Insufficient disk space/
      );

      // HTTPS downloader rejects before issuing network request if disk space is insufficient
      await assert.rejects(
        () =>
          streamHttpsDownloadToDisk('https://download.windowsupdate.com/kb5050001.msu', tmpDir, {
            estimatedBytes: 100 * 1024 * 1024,
            getFreeBytes: () => 10 * 1024 * 1024,
          }),
        /Insufficient disk space/
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
