import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  compareComparableVersions,
  doesAssetMatchAffectedProduct,
  extractVersionAfterProduct,
  isComparableVersion,
  UNSPECIFIED_TARGET_VERSION,
} from '../server/adapters.ts';
import {
  assessAllAssetsAgainstUpdates,
  extractFixedVersionFromEndoflife,
  extractFixedVersionFromNvdCve,
  extractFixedVersionFromOsvVuln,
  extractMsrcCvrfDetails,
  inferOsFirmwareEndoflifeSlug,
  syncLiveVulnerabilityFeeds,
} from '../server/feeds.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import { makeAsset, makeUpdate } from './testFixtures.ts';

describe('Windows OS build parsing & fixed-version resolution', () => {
  it('extracts parenthesized Windows OS builds and compares 2-part builds vs 10.0.build.ubr symmetrically', () => {
    const srv = makeAsset({
      id: 'win-srv-1',
      hostname: 'DC-01',
      assetType: 'Windows Server',
      osOrFirmwareVersion: 'Windows Server 2022 (10.0.20348.2227)',
    });
    const w11 = makeAsset({
      id: 'win-11-1',
      hostname: 'WS-23H2-01',
      assetType: 'Windows Desktop',
      osOrFirmwareVersion: 'Microsoft Windows 11 Pro 23H2 (Build 22631.4317)',
    });

    assert.equal(
      extractVersionAfterProduct(srv.osOrFirmwareVersion, 'Windows Server 2022'),
      '10.0.20348.2227'
    );
    assert.equal(
      extractVersionAfterProduct(w11.osOrFirmwareVersion, 'Windows 11 Version 23H2'),
      '22631.4317'
    );

    assert.equal(doesAssetMatchAffectedProduct(w11, 'Windows 11 Version 23H2'), true);
    assert.equal(doesAssetMatchAffectedProduct(w11, 'Windows 11 Version 24H2'), false);
    assert.equal(doesAssetMatchAffectedProduct(srv, 'Windows Server 2022'), true);
    assert.equal(doesAssetMatchAffectedProduct(srv, 'Windows Server 2019'), false);

    assert.equal(compareComparableVersions('22631.4317', '10.0.22631.4602'), -1);
    assert.equal(compareComparableVersions('22631.4602', '10.0.22631.4602'), 0);
    assert.equal(compareComparableVersions('10.0.22631.4602', '22631.4317'), 1);
    assert.equal(isComparableVersion('a1b2c3d4e5f6789012345678901234567890abcd'), false);
  });

  it('extracts numeric fixed versions from NVD versionEndExcluding, OSV.dev fixed events, and OS/firmware endoflife.date cycles', () => {
    const nvdFixed = extractFixedVersionFromNvdCve(
      {
        configurations: [
          {
            nodes: [
              {
                cpeMatch: [
                  {
                    vulnerable: true,
                    criteria: 'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*',
                    versionEndExcluding: '7.2.10',
                  },
                  {
                    vulnerable: true,
                    criteria: 'cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*',
                    versionEndIncluding: '7.2.9',
                  },
                ],
              },
            ],
          },
        ],
      },
      ['FortiOS']
    );
    assert.equal(nvdFixed, '7.2.10');

    // Ignores bogus major-only "10.0" on Windows OS CPEs
    assert.equal(
      extractFixedVersionFromNvdCve(
        {
          configurations: [
            {
              nodes: [
                {
                  cpeMatch: [
                    {
                      vulnerable: true,
                      criteria: 'cpe:2.3:o:microsoft:windows_server_2022:-:*:*:*:*:*:*:*',
                      versionEndExcluding: '10.0',
                    },
                  ],
                },
              ],
            },
          ],
        },
        ['Windows Server 2022']
      ),
      null
    );

    const osvFixed = extractFixedVersionFromOsvVuln(
      {
        affected: [
          {
            package: { name: 'openssl', ecosystem: 'GIT' },
            ranges: [
              {
                type: 'GIT',
                events: [{ introduced: '0' }, { fixed: '1234567890abcdef1234567890abcdef12345678' }],
              },
            ],
          },
          {
            package: { name: 'openssl', ecosystem: 'Debian:12' },
            ranges: [
              {
                type: 'ECOSYSTEM',
                events: [{ introduced: '0' }, { fixed: '3.0.15-1~deb12u1' }],
              },
            ],
          },
        ],
      },
      ['OpenSSL']
    );
    assert.equal(osvFixed, '3.0.15-1~deb12u1');

    // endoflife.date resolves OS/firmware slugs only — excludes 3rd-party desktop applications
    assert.deepEqual(inferOsFirmwareEndoflifeSlug(['FortiOS'], 'Fortinet FortiOS 7.2 Auth Bypass', 'Fortinet'), {
      slug: 'fortios',
      cycleHint: '7.2',
    });
    assert.equal(inferOsFirmwareEndoflifeSlug(['Google Chrome'], 'Chrome V8 Bug', 'Google'), null);

    assert.equal(
      extractFixedVersionFromEndoflife(
        [
          { cycle: '7.4', releaseDate: '2023-05-11', eol: false, latest: '7.4.5' },
          { cycle: '7.2', releaseDate: '2022-03-31', eol: '2026-09-30', latest: '7.2.10' },
        ],
        'fortios',
        '7.2'
      ),
      '7.2.10'
    );
    // Rejects bare year strings for Windows Server
    assert.equal(
      extractFixedVersionFromEndoflife([{ cycle: '2022', latest: '2022', eol: false }], 'windows-server', '2022'),
      null
    );
  });

  it('parses MSRC CVRF Remediations + FixedBuild into concrete KB updates and assesses Windows builds cleanly', () => {
    const details = extractMsrcCvrfDetails({
      ProductTree: {
        FullProductName: [
          { ProductID: '11923', Value: 'Windows Server 2022 (Server Core installation)' },
          { ProductID: '12242', Value: 'Windows 11 Version 23H2 for x64-based Systems' },
          { ProductID: '12300', Value: 'Windows 11 Version 24H2 for ARM64-based Systems' },
        ],
      },
      Vulnerability: [
        {
          CVE: 'CVE-2026-1001',
          CVSSScoreSets: [{ BaseScore: 9.8, ProductID: ['11923'] }],
          Threats: [{ Type: 3, Description: { Value: 'Critical' }, ProductID: ['11923'] }],
          Remediations: [
            {
              Type: 2,
              Description: { Value: '5048654' },
              ProductID: ['11923'],
              FixedBuild: '10.0.20348.2966',
              RestartRequired: { Value: 'Yes' },
            },
            {
              Type: 2,
              Description: { Value: '5048685' },
              ProductID: ['12242'],
              FixedBuild: '10.0.22631.4602',
              RestartRequired: { Value: 'Yes' },
            },
          ],
        },
        {
          CVE: 'CVE-2026-1002',
          CVSSScoreSets: [{ BaseScore: 7.8, ProductID: ['12242'] }],
          Remediations: [
            {
              Type: 2,
              Description: { Value: '5048685' },
              ProductID: ['12242'],
              FixedBuild: '10.0.22631.4602',
            },
          ],
        },
      ],
    });

    assert.equal(details.remediations.length, 2);
    const kbW11 = details.remediations.find((r) => r.kbId === 'KB5048685')!;
    assert.equal(kbW11.fixedBuild, '10.0.22631.4602');
    assert.deepEqual(kbW11.affectedProducts, ['Windows 11 Version 23H2']);
    assert.deepEqual(kbW11.cves, ['CVE-2026-1001', 'CVE-2026-1002']);
    assert.equal(kbW11.severity, 'Critical');

    const nowIso = new Date().toISOString();
    const db = createLiveDatabase();
    db.assets = [
      makeAsset({
        id: 'w11-old',
        hostname: 'PC-OLD',
        osOrFirmwareVersion: 'Microsoft Windows 11 Pro 23H2 (Build 22631.4317)',
        lastCheckInAt: nowIso,
        lastScanAt: nowIso,
      }),
      makeAsset({
        id: 'w11-patched',
        hostname: 'PC-OK',
        osOrFirmwareVersion: 'Microsoft Windows 11 Pro 23H2 (Build 22631.4602)',
        lastCheckInAt: nowIso,
        lastScanAt: nowIso,
      }),
    ];
    db.updates = [
      makeUpdate({
        id: 'upd-kb5048685',
        externalId: kbW11.kbId,
        bulletinId: kbW11.kbId,
        title: kbW11.title,
        affectedProducts: kbW11.affectedProducts,
        targetVersion: kbW11.fixedBuild,
        source: 'Microsoft MSRC Live',
      }),
    ];
    db.assetUpdates = [];
    assert.equal(assessAllAssetsAgainstUpdates(db), 2);
    assert.equal(db.assetUpdates.find((au) => au.assetId === 'w11-old')?.status, 'Pending');
    assert.equal(db.assetUpdates.find((au) => au.assetId === 'w11-patched')?.status, 'Compliant');
  });

  it('resolves MSRC bulletins and un-versioned KEV advisories online during syncLiveVulnerabilityFeeds', async () => {
    const db = createLiveDatabase();
    const nowIso = new Date().toISOString();
    const srv = makeAsset({
      id: 'srv-msrc',
      hostname: 'DC-MSRC-01',
      assetType: 'Windows Server',
      osOrFirmwareVersion: 'Windows Server 2022 (10.0.20348.2227)',
      lastCheckInAt: nowIso,
      lastScanAt: nowIso,
    });
    const fw = makeAsset({
      id: 'fw-eol',
      hostname: 'FW-BRANCH-01',
      assetType: 'Firewall',
      manufacturer: 'Fortinet',
      model: 'FortiGate 60F',
      osOrFirmwareVersion: 'FortiOS 7.2.4',
      lastCheckInAt: nowIso,
      lastScanAt: nowIso,
    });
    const linux = makeAsset({
      id: 'lin-osv',
      hostname: 'APP-DEB-01',
      assetType: 'Linux Server',
      manufacturer: 'Dell',
      model: 'PowerEdge R650',
      osOrFirmwareVersion: 'Ubuntu 22.04',
      lastCheckInAt: nowIso,
      lastScanAt: nowIso,
    });
    db.assets = [srv, fw, linux];
    db.updates = [
      // Pre-existing MSRC umbrella with month bulletin ID that previously stayed Not assessed
      makeUpdate({
        id: 'upd-old-msrc',
        externalId: 'MSRC-2026-Dec',
        bulletinId: '2026-Dec',
        title: 'December 2026 Security Updates',
        affectedProducts: ['Windows Server', 'Windows 10', 'Windows 11'],
        targetVersion: '2026-Dec',
        source: 'Microsoft MSRC Live',
      }),
      // Pre-existing un-versioned OS KEV whose NVD/OSV lookup has no version -> falls back to endoflife.date
      makeUpdate({
        id: 'upd-kev-forti',
        externalId: 'CVE-2026-5555',
        bulletinId: 'CVE-2026-5555',
        cves: ['CVE-2026-5555'],
        updateType: 'Firmware',
        vendor: 'Fortinet',
        title: 'FortiOS Critical Advisory',
        affectedProducts: ['FortiOS'],
        targetVersion: UNSPECIFIED_TARGET_VERSION,
        knownExploited: true,
        source: 'CISA KEV Live',
      }),
    ];
    db.assetUpdates = [];

    const origFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

      if (url.includes('/cvrf/v3.0/updates')) {
        return new Response(
          JSON.stringify({
            value: [
              {
                ID: '2026-Dec',
                DocumentTitle: 'December 2026 Security Updates',
                Severity: 'Critical',
                InitialReleaseDate: '2026-12-08T00:00:00Z',
                CurrentReleaseDate: '2026-12-08T00:00:00Z',
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }

      if (url.includes('/cvrf/v3.0/cvrf/2026-Dec')) {
        return new Response(
          JSON.stringify({
            ProductTree: {
              FullProductName: [{ ProductID: '11923', Value: 'Windows Server 2022' }],
            },
            Vulnerability: [
              {
                CVE: 'CVE-2026-49112',
                CVSSScoreSets: [{ BaseScore: 9.8, ProductID: ['11923'] }],
                Threats: [{ Type: 3, Description: { Value: 'Critical' }, ProductID: ['11923'] }],
                Remediations: [
                  {
                    Type: 2,
                    Description: { Value: '5048654' },
                    ProductID: ['11923'],
                    FixedBuild: '10.0.20348.2966',
                  },
                ],
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }

      if (url.includes('known_exploited_vulnerabilities.json')) {
        return new Response(
          JSON.stringify({
            vulnerabilities: [
              {
                cveID: 'CVE-2026-7777',
                vendorProject: 'Canonical',
                product: 'Ubuntu',
                vulnerabilityName: 'Ubuntu Kernel Privilege Escalation',
                dateAdded: '2026-12-10',
                shortDescription: 'Kernel flaw on Ubuntu.',
                requiredAction: 'Apply mitigations per vendor instructions.',
                dueDate: '2026-12-24',
                knownRansomwareCampaignUse: 'Known',
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }

      if (url.includes('api.first.org/data/v1/epss')) {
        return new Response(JSON.stringify({ data: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }

      if (url.includes('services.nvd.nist.gov')) {
        if (url.includes('CVE-2026-7777')) {
          return new Response(
            JSON.stringify({
              vulnerabilities: [
                {
                  cve: {
                    metrics: { cvssMetricV31: [{ cvssData: { baseScore: 8.4 } }] },
                    configurations: [
                      {
                        nodes: [
                          {
                            cpeMatch: [
                              {
                                vulnerable: true,
                                criteria: 'cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*',
                                versionEndExcluding: '22.04.5',
                              },
                            ],
                          },
                        ],
                      },
                    ],
                  },
                },
              ],
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          );
        }
        return new Response(JSON.stringify({ vulnerabilities: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }

      if (url.includes('api.osv.dev/v1/vulns/CVE-2026-5555')) {
        return new Response(JSON.stringify({ id: 'CVE-2026-5555', affected: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }

      if (url.includes('endoflife.date/api/fortios.json')) {
        return new Response(
          JSON.stringify([
            { cycle: '7.4', releaseDate: '2023-05-11', eol: false, latest: '7.4.5' },
            { cycle: '7.2', releaseDate: '2022-03-31', eol: '2026-09-30', latest: '7.2.10' },
          ]),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }

      return new Response('{}', { status: 404 });
    }) as typeof fetch;

    try {
      const result = await syncLiveVulnerabilityFeeds(db);
      assert.equal(result.errors.length, 0);
      assert.ok(result.fixedVersionsResolvedCount >= 3);

      // Umbrella MSRC-2026-Dec replaced with KB5048654 @ 10.0.20348.2966
      assert.equal(db.updates.some((u) => u.externalId === 'MSRC-2026-Dec'), false);
      const kb5048654 = db.updates.find((u) => u.externalId === 'KB5048654');
      assert.equal(kb5048654?.targetVersion, '10.0.20348.2966');

      // FortiOS KEV resolved from Unspecified -> 7.2.10 via endoflife.date cycle hint "7.2"
      const fortiUpd = db.updates.find((u) => u.externalId === 'CVE-2026-5555');
      assert.equal(fortiUpd?.targetVersion, '7.2.10');

      // Ubuntu KEV resolved from NVD CPE versionEndExcluding -> 22.04.5
      const ubuntuUpd = db.updates.find((u) => u.externalId === 'CVE-2026-7777');
      assert.equal(ubuntuUpd?.targetVersion, '22.04.5');

      // All three fleet hosts assess cleanly as Pending (none left as Not assessed!)
      const pairs = db.assetUpdates.filter((au) => ['srv-msrc', 'fw-eol', 'lin-osv'].includes(au.assetId));
      assert.equal(pairs.length, 3);
      assert.ok(pairs.every((p) => p.status === 'Pending'));
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});
