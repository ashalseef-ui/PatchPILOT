import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  compareComparableVersions,
  doesAssetMatchAffectedProduct,
  extractComparableFirmwareOrBiosVersion,
  extractFixedVersionFromText,
  extractVersionAfterProduct,
} from '../server/adapters.ts';
import {
  assessAllAssetsAgainstUpdates,
  extractFixedVersionFromNvdCve,
} from '../server/feeds.ts';
import { normalizeDateString } from '../server/inventory/helpers.ts';
import { parsePosixDfOutput } from '../server/inventory/posix.ts';
import {
  parseCatalogDownloadUrls,
  resolveAndDownloadFromMsCatalog,
} from '../server/patchRepo/windowsDownloader.ts';
import { parseSshInventoryOutput } from '../server/remoteScan/networkProbes.ts';
import { parseSnmpV2cSysDescrResponse } from '../server/remoteScan/snmpProbe.ts';
import { normalizeRemoteWindowsCollectorPayload } from '../server/remoteScan/windowsInventory.ts';
import {
  normalizeRawWindowsPendingUpdates,
  parseWinGetUpgradeOutput,
} from '../server/remoteScan/windowsPending.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { makeAsset, makeHardware, makeSoftware, makeUpdate } from './testFixtures.ts';

describe('End-to-end real-world messy vendor payload audit', () => {
  it('unescapes ASP.NET DownloadDialog JS URLs and falls back through top Microsoft Catalog candidates', async () => {
    const realisticDialogHtml = `
      <script type="text/javascript">
        var downloadInformation = new Array();
        downloadInformation[0] = new Object();
        downloadInformation[0].files = new Array();
        downloadInformation[0].files[0] = new Object();
        downloadInformation[0].files[0].url = 'https:\\/\\/catalog.s.download.windowsupdate.com\\/c\\/msdownload\\/update\\/software\\/secu\\/2025\\/02\\/windows11.0-kb5051987-x64_0123456789abcdef.msu?t\\u003d123\\u0026amp;sig=xyz';
        downloadInformation[0].files[1] = new Object();
        downloadInformation[0].files[1].url = 'https:\\u002f\\u002fcatalog.s.download.windowsupdate.com\\u002fd\\u002fmsdownload\\u002fupdate\\u002fsoftware\\u002fsecu\\u002f2025\\u002f02\\u002fsetup.cab';
      </script>
    `;
    const urls = parseCatalogDownloadUrls(realisticDialogHtml);
    assert.equal(urls.length, 2);
    assert.ok(urls[0].endsWith('.msu?t=123&sig=xyz') || urls[0].includes('windows11.0-kb5051987-x64'));
    assert.equal(urls[1], 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2025/02/setup.cab');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-msu-fallback-'));
    try {
      const searchHtml = `
        <table>
          <tr id="11111111-1111-1111-1111-111111111111_R0">
            <td><input type="checkbox"/></td>
            <td>2025-02 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5051987)</td>
            <td>Windows 11</td>
            <td>Security Updates</td>
            <td>2/11/2025</td>
            <td>612.4 MB</td>
          </tr>
          <tr id="22222222-2222-2222-2222-222222222222_R1">
            <td><input type="checkbox"/></td>
            <td>2025-02 Cumulative Update for Windows 11 for x64-based Systems (KB5051987)</td>
            <td>Windows 11</td>
            <td>Security Updates</td>
            <td>2/11/2025</td>
            <td>598.0 MB</td>
          </tr>
        </table>
      `;
      let dialogAttempt = 0;
      const outcome = await resolveAndDownloadFromMsCatalog(
        'KB5051987',
        tmpDir,
        [makeAsset({ id: 'w1', hostname: 'W11-01', osOrFirmwareVersion: 'Windows 11 Pro 23H2' })],
        {
          fetchFn: async (url) => {
            if (url.includes('Search.aspx')) {
              return { status: 200, headers: {}, body: Buffer.from(searchHtml, 'utf8') };
            }
            dialogAttempt++;
            if (dialogAttempt === 1) {
              // First candidate yields no usable .msu link
              return { status: 200, headers: {}, body: Buffer.from('<html>no links</html>', 'utf8') };
            }
            return { status: 200, headers: {}, body: Buffer.from(realisticDialogHtml, 'utf8') };
          },
          streamDownloadFn: async (url, dir) => {
            const target = path.join(dir, 'windows11.0-kb5051987-x64.msu');
            fs.writeFileSync(target, 'msu-bytes');
            return {
              finalUrl: url,
              filename: 'windows11.0-kb5051987-x64.msu',
              filePath: target,
              sizeBytes: 9,
              sha256: 'abc123',
              contentType: 'application/octet-stream',
            };
          },
        }
      );

      assert.equal(outcome.ok, true);
      assert.equal(dialogAttempt, 2);
      assert.ok(outcome.matchedTitle?.includes('KB5051987'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('parses noisy WinGet upgrade tables (ANSI spinners, overflowed columns, < prefixes) and WUA /Date() driver timestamps', () => {
    const noisyWinget = [
      '\x1b[36m   -\x1b[0m\r\x1b[36m   \\\x1b[0m\rName                                         Id                                   Version     Available    Source',
      '------------------------------------------------------------------------------------------------------------------------------',
      'Microsoft Visual C++ 2015-2022 Redistributa…  Microsoft.VCRedist.2015+.x64       14.38.33135  14.42.34433  winget',
      '7-Zip 23.01 (x64)                             7zip.7zip                          < 23.01.0    24.09        winget',
      '\x1b[32mPowerToys (Preview) x64\x1b[0m                       Microsoft.PowerToys                0.84.0       0.88.0       winget',
      '3 upgrades available.',
      '1 package(s) have version numbers that cannot be determined.',
    ].join('\r\n');

    const wg = parseWinGetUpgradeOutput(noisyWinget);
    assert.equal(wg.length, 3);
    assert.equal(wg[0].id, 'winget-microsoft.vcredist.2015-.x64');
    assert.equal(wg[0].currentVersion, '14.38.33135');
    assert.equal(wg[0].availableVersion, '14.42.34433');
    assert.equal(wg[1].currentVersion, '23.01.0');
    assert.equal(wg[1].availableVersion, '24.09');
    assert.equal(wg[2].title, 'PowerToys (Preview) x64');

    const wua = normalizeRawWindowsPendingUpdates([
      {
        title: 'Intel - Net - 12.19.2.60',
        updateId: 'aaaa1111-2222-3333-4444-555566667777',
        type: 2,
        categories: ['Drivers'],
        driverVerDate: '/Date(1760227200000)/',
        driverClass: 'Net',
      },
    ]);
    assert.equal(wua.length, 1);
    assert.equal(wua[0].category, 'Driver');
    assert.equal(wua[0].availableVersion, '2025-10-12');

    // Zeroed CIM date must become null rather than "0000-00-00"
    assert.equal(normalizeDateString('00000000000000.000000+000'), null);
    assert.equal(normalizeDateString('20251012000000.000000+000'), '2025-10-12');
  });

  it('preserves Store and Package Manager categories on remote Windows software payloads', () => {
    const res = normalizeRemoteWindowsCollectorPayload(
      {
        ok: true,
        transport: 'WinRM',
        hostname: 'FIN-WS-09',
        os: 'Microsoft Windows 11 Enterprise (10.0.22631)',
        software: [
          {
            name: 'Microsoft.VCLibs.140.00.UWPDesktop',
            version: '14.0.33728.0',
            vendor: 'Microsoft Corporation',
            source: 'Microsoft Store / Appx',
            sourceCategory: 'On-Device',
          },
          {
            name: 'Mozilla Firefox',
            version: '134.0.1',
            vendor: 'Mozilla',
            source: 'WinGet Package List',
            sourceCategory: 'Package Manager',
          },
          {
            name: 'Windows Hotfix KB5051987',
            version: 'KB5051987',
            vendor: 'Microsoft Corporation',
            source: 'Win32_QuickFixEngineering',
            sourceCategory: 'On-Device',
          },
        ],
      },
      '2026-12-24T12:00:00Z',
      'WinRM'
    );

    assert.equal(res.software.find((s) => s.name.includes('VCLibs'))?.sourceCategory, 'On-Device');
    assert.equal(res.software.find((s) => s.name === 'Mozilla Firefox')?.sourceCategory, 'Package Manager');
    assert.equal(res.software.find((s) => s.name.includes('KB5051987'))?.sourceCategory, 'On-Device');
  });

  it('handles AD LDIF Windows 10.0 (22631) builds, Lenovo BIOS parenthetical strings, Cisco IOS-XE banners >160 chars, and FortiGate models without falling back to Not assessed', () => {
    // 1) Long Cisco SNMPv2c sysDescr (>160 chars) + IOS XE lettered maintenance comparison
    const longSysDescr =
      'Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3) Technical Support: http://www.cisco.com/techsupport Copyright (c) 1986-2024 by Cisco Systems, Inc. Compiled Fri 19-Jan-24 14:22 by mcpre';
    const valBuf = Buffer.from(longSysDescr, 'utf8');
    const oidBytes = Buffer.from([0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
    const valLenBytes = valBuf.length >= 128
      ? Buffer.from([0x04, 0x81, valBuf.length])
      : Buffer.from([0x04, valBuf.length]);
    const snmpPacket = Buffer.concat([
      Buffer.from([0x30, 0x82, 0x01, 0x20, 0x02, 0x01, 0x01, 0x04, 0x06]),
      Buffer.from('public'),
      Buffer.from([0xa2, 0x82, 0x01, 0x10, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x82, 0x01, 0x00, 0x30, 0x82, 0x00, 0xfc]),
      oidBytes,
      valLenBytes,
      valBuf,
    ]);
    const snmpParsed = parseSnmpV2cSysDescrResponse(snmpPacket);
    assert.equal(snmpParsed.ok, true);
    assert.ok(snmpParsed.sysDescr && snmpParsed.sysDescr.includes('Version 17.9.4a'));

    // 2) Lenovo SMBIOS parenthetical version extraction
    assert.equal(extractComparableFirmwareOrBiosVersion('N3CET49W (1.29 )'), '1.29');
    assert.equal(extractComparableFirmwareOrBiosVersion('Version 17.9.4a, RELEASE SOFTWARE'), '17.9.4a');

    // 3) AD nested build "10.0 (22631)" extraction
    assert.equal(
      extractVersionAfterProduct('Windows 11 Enterprise (10.0 (22631))', 'Windows 11'),
      '10.0.22631'
    );

    // 4) Cisco release-letter ordering
    assert.equal(compareComparableVersions('17.9.4a', '17.9.4b'), -1);
    assert.equal(compareComparableVersions('17.9.4b', '17.9.4a'), 1);
    assert.equal(compareComparableVersions('17.9.4', '17.9.4a'), -1);

    // 5) Full assessment against messy assets
    const nowIso = '2026-12-24T12:00:00Z';
    const adWinAsset = makeAsset({
      id: 'ad-win11',
      hostname: 'AD-WKS-01',
      assetType: 'Windows Desktop',
      manufacturer: 'Lenovo',
      model: 'ThinkPad T14 Gen 4',
      osOrFirmwareVersion: 'Windows 11 Enterprise (10.0 (22631))',
      hardware: makeHardware({ platform: 'win32', osName: 'Windows 11 Enterprise', biosVersion: 'N3CET49W (1.29 )' }),
    });
    const ciscoSwitch = makeAsset({
      id: 'sw-cat9k',
      hostname: 'CORE-SW-01',
      assetType: 'Network Switch',
      manufacturer: 'Cisco',
      model: 'Catalyst 9300',
      osOrFirmwareVersion: snmpParsed.sysDescr!,
      hardware: undefined,
    });
    const fortiFw = makeAsset({
      id: 'fw-fg60f',
      hostname: 'EDGE-FW-01',
      assetType: 'Firewall',
      manufacturer: 'Fortinet',
      model: 'FortiGate-60F',
      osOrFirmwareVersion: 'FortiGate-60F v7.2.4,build1396 (GA)',
      hardware: undefined,
    });

    assert.equal(doesAssetMatchAffectedProduct(ciscoSwitch, 'Cisco IOS XE'), true);
    assert.equal(doesAssetMatchAffectedProduct(fortiFw, 'FortiOS'), true);

    const db = createLiveDatabase();
    db.assets = [adWinAsset, ciscoSwitch, fortiFw];
    db.installedSoftware = [
      makeSoftware({ id: 'sw-1', assetId: adWinAsset.id, name: 'Hotfix', version: 'KB5040000' }),
    ];
    db.updates = [
      makeUpdate({
        id: 'upd-msrc',
        externalId: 'CVE-2026-1001',
        bulletinId: 'KB5046617',
        title: 'Windows 11 Version 23H2 Security Update (KB5046617)',
        updateType: 'OS Patch',
        vendor: 'Microsoft',
        affectedProducts: ['Windows 11'],
        targetVersion: '10.0.22631.4460',
        releaseDate: nowIso,
      }),
      makeUpdate({
        id: 'upd-lenovo-bios',
        externalId: 'LEN-BIOS-1.32',
        bulletinId: 'N3CET52W',
        title: 'ThinkPad T14 Gen 4 System BIOS Update 1.32',
        updateType: 'Firmware',
        vendor: 'Lenovo',
        affectedProducts: ['ThinkPad T14 Gen 4 BIOS'],
        targetVersion: '1.32',
        releaseDate: nowIso,
      }),
      makeUpdate({
        id: 'upd-iosxe',
        externalId: 'cisco-sa-iosxe-2026',
        bulletinId: 'cisco-sa-iosxe',
        title: 'Cisco IOS XE Software Privilege Escalation',
        updateType: 'Firmware',
        vendor: 'Cisco',
        affectedProducts: ['Cisco IOS XE'],
        targetVersion: '17.9.4b',
        releaseDate: nowIso,
      }),
      makeUpdate({
        id: 'upd-fortios',
        externalId: 'FG-IR-24-001',
        bulletinId: 'FG-IR-24-001',
        title: 'FortiOS SSL-VPN Heap Overflow',
        updateType: 'Firmware',
        vendor: 'Fortinet',
        affectedProducts: ['FortiOS'],
        targetVersion: '7.2.10',
        releaseDate: nowIso,
      }),
    ];

    assessAllAssetsAgainstUpdates(db);

    const winRes = db.assetUpdates.find((a) => a.assetId === adWinAsset.id && a.updateId === 'upd-msrc');
    assert.equal(winRes?.status, 'Pending');
    assert.equal(winRes?.detectedVersion, '10.0.22631');

    const biosRes = db.assetUpdates.find((a) => a.assetId === adWinAsset.id && a.updateId === 'upd-lenovo-bios');
    assert.equal(biosRes?.status, 'Pending');
    assert.equal(biosRes?.detectedVersion, '1.29');

    const iosRes = db.assetUpdates.find((a) => a.assetId === ciscoSwitch.id && a.updateId === 'upd-iosxe');
    assert.equal(iosRes?.status, 'Pending');
    assert.equal(iosRes?.detectedVersion, '17.9.4a');

    const fgRes = db.assetUpdates.find((a) => a.assetId === fortiFw.id && a.updateId === 'upd-fortios');
    assert.equal(fgRes?.status, 'Pending');
    assert.equal(fgRes?.detectedVersion, '7.2.4');
  });

  it('ignores SSH MOTD banners, builds Linux OS from NAME+VERSION_ID without PRETTY_NAME, strips RPM (none), and preserves mount spaces in df -P', () => {
    const sshStdout = [
      '***************************************************************',
      'WARNING: Unauthorized access to this system is prohibited.',
      '***************************************************************',
      'PP_UNAME=Linux 5.14.0-427.16.1.el9_4.x86_64 x86_64',
      'NAME="Rocky Linux"',
      'VERSION_ID="9.4"',
      '===PKG:RPM===',
      'openssl\t3.0.7-27.el9\tx86_64\tRocky Enterprise Software Foundation',
      'custom-local-pkg\t1.2.3-1\tnoarch\t(none)',
    ].join('\n');

    const parsedSsh = parseSshInventoryOutput(sshStdout);
    assert.equal(parsedSsh.osOrFirmwareVersion, 'Rocky Linux 9.4');
    assert.equal(parsedSsh.software.length, 2);
    assert.equal(parsedSsh.software[1].vendor, 'RPM Vendor');

    const macDf = [
      'Filesystem     1024-blocks      Used Available Capacity  Mounted on',
      '/dev/disk3s5     971350180 123456789 847893391    13%    /Volumes/Macintosh HD',
      '/dev/disk4s1     209715200  52428800 157286400    25%    /Volumes/Corp Backup Drive',
    ].join('\n');
    const vols = parsePosixDfOutput(macDf, false);
    assert.equal(vols.length, 2);
    assert.equal(vols[0].mount, '/Volumes/Macintosh HD');
    assert.equal(vols[1].mount, '/Volumes/Corp Backup Drive');
  });

  it('extracts multi-word KEV fixed versions and nested NVD v2.0 boolean configuration trees', () => {
    const panFixed = extractFixedVersionFromText(
      'Apply vendor mitigation and upgrade Palo Alto PAN-OS to version 10.2.9-h1 or 11.1.2-h3.'
    );
    assert.equal(panFixed, '10.2.9-h1');
    assert.equal(compareComparableVersions('10.2.8', panFixed!), -1);
    assert.equal(
      extractFixedVersionFromText('Update Fortinet FortiOS to 7.2.10 immediately.'),
      '7.2.10'
    );

    const nestedNvdFixed = extractFixedVersionFromNvdCve(
      {
        configurations: [
          {
            nodes: [
              {
                operator: 'OR',
                nodes: [
                  {
                    operator: 'AND',
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*',
                        versionEndExcluding: '10.2.9-h1',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      },
      ['PAN-OS']
    );
    assert.equal(nestedNvdFixed, '10.2.9-h1');
    assert.equal(compareComparableVersions('10.2.9', nestedNvdFixed!), -1);
  });
});
