import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  type CustomUpdateSource,
  findMatchingSourceEntries,
  formatAllowlistExport,
  isAllowedMicrosoftDownloadHost,
  isAllowedUpdateSourceHost,
  matchesHostPattern,
  normalizeHostInput,
  PATCH_FEED_URLS,
  UPDATE_SOURCE_CATEGORIES,
  UPDATE_SOURCE_ENTRIES,
} from '../shared/updateSources.ts';

describe('shared/updateSources centralized registry', () => {
  it('contains all 5 Microsoft endpoint sections and every requested domain pattern', () => {
    const hosts = new Set(UPDATE_SOURCE_ENTRIES.map((e) => e.hostPattern));
    const expectedPatterns = [
      // 1. Windows OS & WSUS Core Updates
      '*.windowsupdate.com',
      '*.update.microsoft.com',
      '*.windowsupdate.microsoft.com',
      '*.download.windowsupdate.com',
      '*.download.microsoft.com',
      '*.delivery.mp.microsoft.com',
      '*.prod.do.dsp.mp.microsoft.com',
      'tsfe.trafficshaping.dsp.mp.microsoft.com',
      'wustat.windows.com',
      'ntservicepack.microsoft.com',
      'go.microsoft.com',
      'adl.windows.com',
      // 2. Microsoft 365 & Office Apps
      '*.officecdn.microsoft.com',
      '*.cdn.office.net',
      '*.res.cdn.office.net',
      '*.static.microsoft',
      'officeclient.microsoft.com',
      'officeredir.microsoft.com',
      'activation.sls.microsoft.com',
      // 3. Microsoft Edge & WebView2
      'msedge.api.cdp.microsoft.com',
      'config.edge.skype.com',
      'edge.microsoft.com',
      '*.dl.delivery.mp.microsoft.com',
      // 4. Microsoft Defender Antivirus & EDR
      'definitionupdates.microsoft.com',
      '*.wd.microsoft.com',
      'wdcp.microsoft.com',
      '*.smartscreen.microsoft.com',
      '*.checkappexec.microsoft.com',
      'packages.microsoft.com',
      'msdefender.download.prss.microsoft.com',
      // 5. Microsoft Store, Intune & Certificate Validation
      'storeedgefd.dsx.mp.microsoft.com',
      'livetileedge.dsx.mp.microsoft.com',
      '*.wns.windows.com',
      '*.manage.microsoft.com',
      'crl.microsoft.com',
      'windowsupdate.com',
      // Active feeds & Update Catalog
      'api.msrc.microsoft.com',
      'www.cisa.gov',
      'api.first.org',
      'services.nvd.nist.gov',
      'api.osv.dev',
      'endoflife.date',
      'www.catalog.update.microsoft.com',
      '*.azureedge.net',
    ];

    for (const pattern of expectedPatterns) {
      assert.equal(hosts.has(pattern), true, `Missing expected host pattern: ${pattern}`);
    }

    const rootWindowsUpdate = UPDATE_SOURCE_ENTRIES.find(
      (e) => e.hostPattern === 'windowsupdate.com'
    );
    assert.equal(rootWindowsUpdate?.url, 'https://windowsupdate.com');
    assert.equal(UPDATE_SOURCE_CATEGORIES.length, 7);
  });

  it('builds properly encoded PatchPilot feed and catalog URLs', () => {
    assert.equal(PATCH_FEED_URLS.msrcUpdatesUrl, 'https://api.msrc.microsoft.com/cvrf/v3.0/updates');
    assert.equal(
      PATCH_FEED_URLS.msrcCvrfDocUrl('2026-Dec'),
      'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Dec'
    );
    assert.equal(
      PATCH_FEED_URLS.cisaKevUrl,
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
    );
    assert.equal(
      PATCH_FEED_URLS.firstEpssUrl(['CVE-2025-0001', 'CVE-2025-0002']),
      'https://api.first.org/data/v1/epss?cve=CVE-2025-0001%2CCVE-2025-0002'
    );
    assert.equal(
      PATCH_FEED_URLS.nvdCveUrl('CVE-2025-0001'),
      'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-0001'
    );
    assert.equal(
      PATCH_FEED_URLS.osvVulnUrl('CVE-2025-0001'),
      'https://api.osv.dev/v1/vulns/CVE-2025-0001'
    );
    assert.equal(
      PATCH_FEED_URLS.endoflifeProductUrl('fortios'),
      'https://endoflife.date/api/fortios.json'
    );
    assert.equal(
      PATCH_FEED_URLS.msCatalogSearchUrl('KB5048667 Windows 11'),
      'https://www.catalog.update.microsoft.com/Search.aspx?q=KB5048667%20Windows%2011'
    );
    assert.equal(
      PATCH_FEED_URLS.msCatalogDownloadDialogUrl,
      'https://www.catalog.update.microsoft.com/DownloadDialog.aspx'
    );
  });

  it('enforces strict subdomain boundary matching and rejects malformed or spoofed hosts', () => {
    assert.equal(matchesHostPattern('download.windowsupdate.com', '*.windowsupdate.com'), true);
    assert.equal(
      matchesHostPattern('CATALOG.SF.DL.DELIVERY.MP.MICROSOFT.COM.', '*.dl.delivery.mp.microsoft.com'),
      true
    );
    assert.equal(matchesHostPattern('msedge.b.dl.delivery.mp.microsoft.com', '*.dl.delivery.mp.microsoft.com'), true);
    assert.equal(matchesHostPattern('x.cp.wd.microsoft.com', '*.wd.microsoft.com'), true);
    assert.equal(matchesHostPattern('statics.teams.cdn.office.net', '*.cdn.office.net'), true);
    assert.equal(matchesHostPattern('teams.static.microsoft', '*.static.microsoft'), true);
    assert.equal(matchesHostPattern('windowsupdate.com', 'windowsupdate.com'), true);

    // Reject bare apex when wildcard requires subdomain, lookalikes, and suffix attacks
    assert.equal(matchesHostPattern('windowsupdate.com', '*.windowsupdate.com'), false);
    assert.equal(matchesHostPattern('notwindowsupdate.com', '*.windowsupdate.com'), false);
    assert.equal(matchesHostPattern('evil-microsoft.com', '*.update.microsoft.com'), false);
    assert.equal(
      matchesHostPattern('catalog.update.microsoft.com.attacker.test', '*.update.microsoft.com'),
      false
    );
    assert.equal(normalizeHostInput('https://bad.example.com/path'), null);
    assert.equal(normalizeHostInput('user@example.com'), null);
    assert.equal(normalizeHostInput('*.*.example.com'), null);
    assert.equal(normalizeHostInput('example.com:8443'), null);
  });

  it('allows Microsoft download CDNs strictly and rejects untrusted hosts', () => {
    assert.equal(isAllowedMicrosoftDownloadHost('catalog.sf.dl.delivery.mp.microsoft.com'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('download.windowsupdate.com'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('officecdn.microsoft.com.edgesuite.net'), false);
    assert.equal(isAllowedMicrosoftDownloadHost('f.c2r.ts.cdn.office.net'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('statics.static.microsoft'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('packages.microsoft.com'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('msdefender.download.prss.microsoft.com'), true);
    assert.equal(isAllowedMicrosoftDownloadHost('evil-microsoft.com'), false);
    assert.equal(isAllowedMicrosoftDownloadHost('catalog.update.microsoft.com.attacker.test'), false);
    // Non-binary allowlist hosts (e.g. CRL / activation) should not be treated as binary download CDNs
    assert.equal(isAllowedMicrosoftDownloadHost('crl.microsoft.com'), false);
    assert.equal(isAllowedMicrosoftDownloadHost('api.first.org'), false);
  });

  it('supports enabled custom sources for matching and host checks', () => {
    const custom: CustomUpdateSource[] = [
      {
        id: 'custom-1',
        category: 'ms-catalog',
        label: 'Vendor Mirror',
        hostPattern: '*.vendorcdn.example',
        url: 'https://downloads.vendorcdn.example/patches',
        description: 'Approved vendor CDN',
        protocol: 'HTTPS',
        allowBinaryDownload: true,
        enabled: true,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
      {
        id: 'custom-2',
        category: 'ms-catalog',
        label: 'Disabled Host',
        hostPattern: 'disabled.example',
        description: 'Turned off',
        protocol: 'HTTPS',
        allowBinaryDownload: true,
        enabled: false,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      },
    ];

    assert.equal(isAllowedUpdateSourceHost('files.vendorcdn.example', custom, { binaryDownloadOnly: true }), true);
    assert.equal(isAllowedUpdateSourceHost('disabled.example', custom), false);
    const hits = findMatchingSourceEntries('https://files.vendorcdn.example/app.msi', custom);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].id, 'custom-1');
  });

  it('exports deduplicated TXT, formula-safe CSV, and structured JSON allowlists', () => {
    const sample = [
      {
        id: 's1',
        category: 'windows-os-wsus' as const,
        groupLabel: 'Primary Windows Update',
        label: '=FORMULA_TEST',
        hostPattern: '*.windowsupdate.com',
        protocol: 'HTTPS' as const,
        usage: 'endpoint-allowlist' as const,
        allowBinaryDownload: true,
        requiredFor: 'Update scans',
        description: 'Core scan endpoint, comma test',
      },
      {
        id: 's2',
        category: 'windows-os-wsus' as const,
        groupLabel: 'Primary Windows Update',
        label: 'Duplicate host',
        hostPattern: '*.windowsupdate.com',
        protocol: 'HTTPS' as const,
        usage: 'endpoint-allowlist' as const,
        allowBinaryDownload: true,
        requiredFor: 'Update scans',
        description: 'Duplicate entry',
      },
    ];

    const txt = formatAllowlistExport(sample, 'txt');
    assert.equal(txt.match(/\*\.windowsupdate\.com/g)?.length, 1);

    const csv = formatAllowlistExport(sample, 'csv');
    assert.ok(csv.includes("'=FORMULA_TEST"));
    assert.ok(csv.includes('"Core scan endpoint, comma test"'));

    const parsed = JSON.parse(formatAllowlistExport(sample, 'json')) as {
      totalEntries: number;
      uniqueHostPatterns: string[];
    };
    assert.equal(parsed.totalEntries, 2);
    assert.deepEqual(parsed.uniqueHostPatterns, ['*.windowsupdate.com']);
  });
});
