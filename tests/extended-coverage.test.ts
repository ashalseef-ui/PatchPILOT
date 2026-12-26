import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { describe, it } from 'node:test';
import { createLiveDatabase } from '../server/storage/seed.ts';

describe('Extended Coverage: Vault Rotation, Parsers, Reporting, Gates & SQLite Indexes', () => {
  it('rotates vault master key atomically across tenants and blocks rotation when env-pinned', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-rotate-'));
    const keysFile = path.join(tmpDir, 'keys.json');
    const sqliteFile = path.join(tmpDir, 'patchpilot.sqlite');
    const script = `
      import assert from 'node:assert/strict';
      const vault = await import('./server/security/vault.ts');
      vault.storeVaultSecret('k-a', 'alpha-secret-value', 'tenant-a');
      vault.storeVaultSecret('k-b', 'beta-secret-value', 'tenant-b');
      const diagBefore = vault.getVaultDiagnostics();
      assert.equal(diagBefore.keyRotationSupported, true);
      assert.equal(diagBefore.keyFilePermissionsRestricted, true);

      const rotated = vault.rotateVaultMasterKey({ rotateSessionSecret: true });
      assert.equal(rotated.rotatedCount, 2);
      assert.equal(rotated.sessionSecretRotated, true);
      assert.equal(vault.getVaultSecret('k-a', 'tenant-a'), 'alpha-secret-value');
      assert.equal(vault.getVaultSecret('k-b', 'tenant-b'), 'beta-secret-value');
      assert.equal(vault.getVaultSecret('k-a', 'tenant-b'), null);

      process.env.PATCHPILOT_VAULT_KEY = 'v'.repeat(40);
      assert.throws(() => vault.rotateVaultMasterKey(), /pinned by environment/);
      assert.equal(vault.getVaultDiagnostics().keyRotationSupported, false);
    `;
    try {
      execFileSync(process.execPath, ['--input-type=module', '-e', script], {
        cwd: process.cwd(),
        env: {
          ...process.env,
          NODE_ENV: 'test',
          PATCHPILOT_DATA_DIR: tmpDir,
          PATCHPILOT_KEYS_FILE: keysFile,
          PATCHPILOT_SQLITE_FILE: sqliteFile,
          PATCHPILOT_VAULT_KEY: '',
          PATCHPILOT_SESSION_SECRET: '',
          PATCHPILOT_CONNECTOR_SECRET: '',
        },
        stdio: 'pipe',
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('refuses production startup without env secrets unless PATCHPILOT_ALLOW_DISK_KEYS=true', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-prod-keys-'));
    try {
      let failed = false;
      try {
        execFileSync(
          process.execPath,
          ['--input-type=module', '-e', "await import('./server/security/vault.ts');"],
          {
            cwd: process.cwd(),
            env: {
              ...process.env,
              NODE_ENV: 'production',
              PATCHPILOT_ALLOW_DISK_KEYS: '',
              PATCHPILOT_DATA_DIR: tmpDir,
              PATCHPILOT_KEYS_FILE: path.join(tmpDir, 'keys.json'),
              PATCHPILOT_SQLITE_FILE: path.join(tmpDir, 'db.sqlite'),
              PATCHPILOT_SESSION_SECRET: '',
              PATCHPILOT_CONNECTOR_SECRET: '',
              PATCHPILOT_VAULT_KEY: '',
            },
            stdio: 'pipe',
          }
        );
      } catch (err) {
        failed = true;
        const stderr = (err as { stderr?: Buffer }).stderr?.toString('utf8') || '';
        assert.match(stderr, /Production startup requires env secrets/);
      }
      assert.equal(failed, true);

      // Opt-in standalone mode succeeds
      execFileSync(
        process.execPath,
        ['--input-type=module', '-e', "await import('./server/security/vault.ts');"],
        {
          cwd: process.cwd(),
          env: {
            ...process.env,
            NODE_ENV: 'production',
            PATCHPILOT_ALLOW_DISK_KEYS: 'true',
            PATCHPILOT_DATA_DIR: tmpDir,
            PATCHPILOT_KEYS_FILE: path.join(tmpDir, 'keys.json'),
            PATCHPILOT_SQLITE_FILE: path.join(tmpDir, 'db.sqlite'),
            PATCHPILOT_SESSION_SECRET: '',
            PATCHPILOT_CONNECTOR_SECRET: '',
            PATCHPILOT_VAULT_KEY: '',
          },
          stdio: 'pipe',
        }
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('parses IPv4 spans, CIDRs, and AD LDIF entries accurately', async () => {
    const ipv4 = await import('../server/domain-scan/ipv4.ts');
    const ad = await import('../server/domain-scan/adParser.ts');

    assert.equal(ipv4.intToIp(0xc0a80101), '192.168.1.1');
    assert.equal(ipv4.isLinkLocalIpv4('169.254.10.2'), true);
    assert.equal(ipv4.isLinkLocalIpv4('10.0.0.5'), false);

    const spans = ipv4.parseIpv4TargetSpans('10.0.1.0/30, 10.0.2.10-10.0.2.12');
    assert.equal(spans.length, 2);
    assert.equal(ipv4.countSpanTargets(spans), 5);
    assert.deepEqual(ipv4.expandIpv4Cidr('10.0.1.0/30'), ['10.0.1.1', '10.0.1.2']);

    assert.equal(ad.extractCnFromDn('CN=WKSTN-01,OU=Workstations,DC=corp,DC=local'), 'WKSTN-01');
    const groupings = ad.extractAdGroupingDetails({
      distinguishedName: 'CN=SRV-APP01,OU=Finance,OU=Servers,DC=corp,DC=local',
      memberOf: ['CN=SeefPatchPulse-Wave1,OU=Groups,DC=corp,DC=local'],
    });
    assert.ok(groupings.adDepartment !== null || groupings.adGroups.length >= 1);
    assert.equal(ad.isNonPatchablePeripheralHint('HP LaserJet Pro Printer', [9100]), true);
    assert.equal(
      ad.isWindowsManagedHost({
        osHint: 'Windows Server 2022 Standard',
        suggestedAssetType: 'Windows Server',
        openPorts: [5985],
      }),
      true
    );
    assert.equal(ad.inferAssetType('Windows Server 2022', [5985], 'SQL01'), 'Windows Server');

    const ldif = [
      'dn: CN=APP01,OU=Servers,DC=corp,DC=local',
      'cn: APP01',
      'dNSHostName: app01.corp.local',
      'operatingSystem: Windows Server 2022',
      '',
    ].join('\n');
    const parsed = ad.parseLdifComputerEntries(ldif);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].dnsHostName, 'app01.corp.local');
  });

  it('extracts fixed versions from OSV/EOL metadata and normalizes MSRC product names', async () => {
    const fv = await import('../server/feeds/fixedVersions.ts');

    assert.equal(fv.inferOsFirmwareEndoflifeSlug(['Microsoft Windows Server 2022'])?.slug, 'windows-server');
    assert.equal(fv.inferOsFirmwareEndoflifeSlug(['Microsoft Windows Server 2022'])?.cycleHint, '2022');
    assert.equal(fv.normalizeMsrcProductName('Windows Server 2022 (Server Core installation)'), 'Windows Server 2022');

    const osvFixed = fv.extractFixedVersionFromOsvVuln({
      id: 'GHSA-test-0001',
      affected: [
        {
          package: { name: 'openssl' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '3.0.0' }, { fixed: '3.0.14' }] }],
        },
      ],
    });
    assert.equal(osvFixed, '3.0.14');
  });

  it('validates uninstall matching, deferred retry cancellation, WoL MAC validation, reporting, gates, and composite SQLite indexes', async () => {
    const { doesSoftwareMatchPackage } = await import('../server/engine/uninstallHelpers.ts');
    const { registerDeferredRetryTimer, cancelDeferredInstallRetries } = await import('../server/engine/retryTimers.ts');
    const { sendWakeOnLanPacket } = await import('../server/services/wol.ts');
    const { computeDashboardSummary, sanitizeForExport } = await import('../server/engine/reporting.ts');
    const { buildReportCsvData } = await import('../server/routes/admin/reportExport.ts');
    const { countActiveEligibleApprovers, hasRecentVerifiedBackup } = await import('../server/engine/gates.ts');
    const { NORMALIZED_SCHEMA_SQL } = await import('../server/storage/sqlite/schema.ts');

    assert.equal(doesSoftwareMatchPackage({ name: 'Security Update for Microsoft Windows (KB5034441)', version: '1.0' }, 'KB5034441'), true);
    assert.equal(doesSoftwareMatchPackage({ name: '7-Zip', version: '24.00' }, 'KB5034441'), false);

    let fired = false;
    registerDeferredRetryTimer('dep-test', 'asset-test', 60_000, () => {
      fired = true;
    });
    const cancelled = cancelDeferredInstallRetries('dep-test', 'asset-test');
    assert.equal(cancelled, 1);
    assert.equal(fired, false);

    const badWol = await sendWakeOnLanPacket('not-a-mac');
    assert.equal(badWol.success, false);
    assert.match(badWol.error || '', /invalid mac/i);

    assert.ok(sanitizeForExport('=CMD|"/c calc"!A0').startsWith('"\'=CMD'));

    const db = createLiveDatabase();
    const summary = computeDashboardSummary(db);
    assert.equal(summary.totalAssets, 0);
    const csv = buildReportCsvData(db, 'assets');
    assert.ok(csv.headers.length > 0);
    assert.equal(hasRecentVerifiedBackup(db, 'missing-asset'), false);
    assert.equal(countActiveEligibleApprovers(db), 1);

    const sqlite = new DatabaseSync(':memory:');
    sqlite.exec(NORMALIZED_SCHEMA_SQL);
    const indexes = sqlite
      .prepare(`SELECT name FROM sqlite_master WHERE type = 'index'`)
      .all() as Array<{ name: string }>;
    const names = new Set(indexes.map((r) => r.name));
    for (const expected of [
      'idx_jobs_tenant_deployment',
      'idx_jobs_tenant_state',
      'idx_connectors_tenant_status',
      'idx_exclusions_tenant_status',
      'idx_domain_scan_jobs_tenant_status',
      'idx_uninstall_jobs_tenant_status',
    ]) {
      assert.equal(names.has(expected), true, `Missing expected index: ${expected}`);
    }
    sqlite.close();
  });

  it('validates generated Windows PowerShell and standalone agent scripts for escaping, quoting, and legacy Server fallbacks', async () => {
    const { buildStandaloneAgentScript } = await import('../server/services/agentScript.ts');
    const { buildRemoteWindowsDeployPsScript, buildRemoteWindowsVerifyPsScript } = await import(
      '../server/remote-scan/windowsDeploy.ts'
    );
    const { buildRemoteUninstallPowerShellScript } = await import('../server/remote-scan/windowsUninstall.ts');

    const agentSource = buildStandaloneAgentScript();
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pp-agent-syntax-'));
    const agentFile = path.join(tmpDir, 'seefpatchpulse-agent.mjs');
    try {
      fs.writeFileSync(agentFile, agentSource, 'utf8');
      execFileSync(process.execPath, ['--check', agentFile], { stdio: 'pipe' });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }

    assert.ok(agentSource.includes('HKLM:\\\\SOFTWARE\\\\Microsoft\\\\Windows NT\\\\CurrentVersion'));
    assert.ok(agentSource.includes('HKLM:\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Uninstall\\\\*'));
    assert.ok(agentSource.includes('Get-WmiObject Win32_QuickFixEngineering'));

    const deployPs = buildRemoteWindowsDeployPsScript();
    assert.ok(deployPs.includes('\'"\' + $wrapFile + \'"\''));
    assert.equal(deployPs.includes("'\\\"' + $wrapFile + '\\\"'"), false);
    assert.ok(deployPs.includes('pnputil.exe -i -a'));

    const verifyPs = buildRemoteWindowsVerifyPsScript();
    assert.ok(verifyPs.includes("Get-WmiObject -Class 'Win32_OperatingSystem'"));

    const uninstallPs = buildRemoteUninstallPowerShellScript();
    assert.ok(uninstallPs.includes("Get-WmiObject -Class 'Win32_Process'"));
    assert.ok(uninstallPs.includes('$proc=Start-Process @spArgs'));
    assert.ok(uninstallPs.includes('$lastErr=Short-Err $_.Exception.Message'));
  });

  it('validates Windows installer and native Windows Service wrapper scripts', () => {
    const repoRoot = path.resolve(import.meta.dirname, '..');
    const installBat = fs.readFileSync(path.join(repoRoot, 'install.bat'), 'utf8');
    const serviceControlBat = fs.readFileSync(path.join(repoRoot, 'service-control.bat'), 'utf8');
    const servicePs1 = fs.readFileSync(path.join(repoRoot, 'scripts', 'windows-service.ps1'), 'utf8');

    assert.ok(installBat.includes('windows-service.ps1'));
    assert.ok(installBat.includes('--service'));
    assert.ok(installBat.includes('--no-service'));
    assert.ok(installBat.includes('SHASUMS256.txt'));

    assert.ok(serviceControlBat.includes('windows-service.ps1'));
    assert.ok(serviceControlBat.includes('-Action uninstall'));

    assert.ok(servicePs1.includes('System.ServiceProcess'));
    assert.ok(servicePs1.includes('sc.exe failure'));
    assert.ok(servicePs1.includes('PATCHPILOT_ALLOW_DISK_KEYS'));
    assert.ok(servicePs1.includes('service.log'));
    assert.ok(servicePs1.includes('schtasks.exe'));
  });
});
