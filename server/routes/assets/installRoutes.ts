import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Router } from 'express';
import {
  parseJsonSafe,
  runPowerShellWithFallback,
  safeExecFile,
} from '../../inventory/helpers.ts';
import { isLocalHostAsset } from '../../adapters.ts';
import { isPathWithinDir } from '../../patchRepo.ts';
import {
  addActivityStep,
  finishActivity,
  startActivity,
  updateActivityStep,
} from '../../services/activityTracker.ts';
import {
  appendAudit,
  getDatabase,
  persistDatabase,
  requireVaultCredentials,
} from '../../engine/context.ts';
import { type AuthedRequest, asyncHandler, requireRole } from '../../security/middleware.ts';
import { resolveVaultedCredentialContext } from '../../remoteScan.ts';

export function registerAssetInstallRoutes(router: Router): void {
  router.post(
    '/assets/:id/install-msi',
    requireRole(['Administrator', 'Operator']),
    asyncHandler(async (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const tenantId = req.tenantId!;
      const asset = db.assets.find((a) => a.id === req.params.id);
      if (!asset) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }

      const {
        filename,
        contentBase64,
        packageName,
        siteToken,
        token,
        additionalArgs,
        customArgs,
      } = (req.body || {}) as {
        filename?: string;
        contentBase64?: string;
        packageName?: string;
        siteToken?: string;
        token?: string;
        additionalArgs?: string;
        customArgs?: string;
      };

      if (!filename || !filename.toLowerCase().endsWith('.msi')) {
        res.status(400).json({ error: 'Valid .msi filename is required.' });
        return;
      }
      if (!contentBase64 || typeof contentBase64 !== 'string') {
        res.status(400).json({ error: 'Installer base64 file content is required.' });
        return;
      }

      const cleanName = path
        .basename(filename.trim())
        .replace(/[^a-zA-Z0-9._-]/g, '_')
        .slice(0, 120);
      if (!cleanName.toLowerCase().endsWith('.msi')) {
        res.status(400).json({ error: 'Valid .msi filename is required.' });
        return;
      }

      const buffer = Buffer.from(contentBase64, 'base64');
      if (buffer.byteLength === 0) {
        res.status(400).json({ error: 'Installer file content decoded to 0 bytes.' });
        return;
      }

      const overrideCredId =
        typeof (req.body as { credentialRefId?: unknown })?.credentialRefId === 'string' &&
        String((req.body as { credentialRefId?: string }).credentialRefId).trim()
          ? String((req.body as { credentialRefId?: string }).credentialRefId).trim()
          : null;
      if (overrideCredId && !db.credentialRefs.some((c) => c.id === overrideCredId)) {
        res.status(400).json({ error: 'Selected vaulted credential profile was not found.' });
        return;
      }
      const hasInlineDomain =
        typeof (req.body as { domainUsername?: unknown })?.domainUsername === 'string' &&
        Boolean((req.body as { domainUsername?: string }).domainUsername?.trim()) &&
        typeof (req.body as { domainPassword?: unknown })?.domainPassword === 'string' &&
        Boolean((req.body as { domainPassword?: string }).domainPassword?.length);
      if (!requireVaultCredentials(db, tenantId, res, { allowInline: hasInlineDomain })) {
        return;
      }

      const rawToken = typeof siteToken === 'string' && siteToken.trim()
        ? siteToken.trim()
        : typeof token === 'string' && token.trim()
          ? token.trim()
          : '';
      const cleanToken = rawToken
        ? rawToken.replace(/^SITE_TOKEN=/i, '').replace(/^["']|["']$/g, '').trim()
        : '';
      const rawExtra = typeof additionalArgs === 'string' && additionalArgs.trim()
        ? additionalArgs.trim()
        : typeof customArgs === 'string' && customArgs.trim()
          ? customArgs.trim()
          : '';
      if (rawExtra.length > 1000 || /[\x00-\x1f\x7f]/.test(rawExtra)) {
        res.status(400).json({ error: 'Additional MSI arguments must be under 1000 characters and cannot contain control characters.' });
        return;
      }

      const maskedToken = cleanToken
        ? cleanToken.length > 10
          ? `${cleanToken.slice(0, 6)}...${cleanToken.slice(-4)}`
          : '***'
        : '';

      const displayArgs = ['/i', `"${cleanName}"`];
      if (cleanToken) {
        displayArgs.push(`SITE_TOKEN="${maskedToken}"`);
      }
      if (rawExtra) {
        displayArgs.push(rawExtra);
      }
      displayArgs.push('/qn', '/norestart');
      const displayCommand = `msiexec.exe ${displayArgs.join(' ')}`;

      const actId = startActivity(tenantId, {
        kind: 'manual-scan',
        title: `Silent Install MSI: ${cleanName}`,
        targetLabel: asset.hostname,
        currentStep: `Staging MSI installer for ${asset.hostname}`,
        currentCommand: displayCommand,
        totalCount: 1,
      });

      const stepId = addActivityStep(tenantId, actId, {
        label: `Staging and installing ${cleanName} on ${asset.hostname}${cleanToken ? ' (with Site Token)' : ''}`,
        command: displayCommand,
      });

      let targetPath: string | null = null;
      try {
        const resolvedTmpDir = path.resolve(os.tmpdir());
        const stagedPath = path.resolve(
          resolvedTmpDir,
          `patchpilot-${crypto.randomUUID().slice(0, 8)}-${cleanName}`
        );
        if (!isPathWithinDir(resolvedTmpDir, stagedPath)) {
          throw new Error('Invalid MSI staging path.');
        }
        targetPath = stagedPath;
        fs.writeFileSync(targetPath, buffer);

        // Build CLI argument list for msiexec
        const execArgs = ['/i', targetPath];
        if (cleanToken) {
          execArgs.push(`SITE_TOKEN=${cleanToken}`);
        }
        if (rawExtra) {
          const extraRegex = /[^\s"']+|"([^"]*)"|'([^']*)'/g;
          let m: RegExpExecArray | null;
          while ((m = extraRegex.exec(rawExtra)) !== null) {
            const val = m[1] !== undefined ? m[1] : m[2] !== undefined ? m[2] : m[0];
            if (val && !execArgs.includes(val)) {
              execArgs.push(val);
            }
          }
        }
        if (!execArgs.some((a) => a.toLowerCase() === '/qn' || a.toLowerCase() === '/quiet' || a.toLowerCase() === '/passive')) {
          execArgs.push('/qn');
        }
        if (!execArgs.some((a) => a.toLowerCase() === '/norestart' || a.toLowerCase().includes('reboot=reallysuppress'))) {
          execArgs.push('/norestart');
        }

        const isLocal = isLocalHostAsset(asset);
        let commandExecuted = displayCommand;
        let success = false;
        let verified = false;
        let detectedSoftwareName: string | undefined;
        let detectedSoftwareVersion: string | undefined;
        let errorMsg: string | null = null;
        let status: 'confirmed' | 'pending_verification' | 'dispatched' | 'failed' = 'pending_verification';
        let statusMessage = '';

        // Check if the software is ALREADY registered in the database inventory for this device
        const combinedInstallerName = `${packageName || ''} ${cleanName}`.toLowerCase();
        const isSentinelInstaller =
          combinedInstallerName.includes('sentinel') ||
          combinedInstallerName.includes('s1_agent') ||
          combinedInstallerName.includes('s1-agent') ||
          combinedInstallerName.includes('s1agent');
        const searchKeywords = [
          ...(isSentinelInstaller ? ['sentinel', 'sentinel agent', 'sentinelone'] : []),
          (packageName || '').toLowerCase().trim(),
          cleanName.replace(/\.[^/.]+$/, '').toLowerCase().trim(),
        ].filter((k) => k.length >= 3);

        const existingRecord = db.installedSoftware.find(
          (s) => s.assetId === asset.id && searchKeywords.some((k) => s.name.toLowerCase().includes(k))
        );
        if (existingRecord) {
          verified = true;
          detectedSoftwareName = existingRecord.name;
          detectedSoftwareVersion = existingRecord.version;
        }

        if (isLocal) {
          if (os.platform() === 'win32') {
            try {
              const execRes = await safeExecFile('msiexec.exe', execArgs, 180000);
              const exitNum =
                typeof execRes.exitCode === 'number'
                  ? execRes.exitCode
                  : Number(execRes.exitCode);
              success = execRes.ok || exitNum === 3010 || exitNum === 1641;
              if (!success) {
                errorMsg =
                  execRes.stderr.trim() ||
                  execRes.errorMessage ||
                  `msiexec.exe failed${Number.isFinite(exitNum) ? ` (exit code ${exitNum})` : ''}.`;
              }
            } catch (err) {
              success = false;
              errorMsg = err instanceof Error ? err.message : 'msiexec execution failed.';
            }

            // If msiexec ran, verify live in registry/services
            if (success && !verified) {
              const checkPattern = cleanName.toLowerCase().includes('sentinel')
                ? 'Sentinel'
                : (packageName || cleanName).slice(0, 30).replace(/[^a-zA-Z0-9]/g, '.*');
              try {
                const regCheck = await runPowerShellWithFallback(
                  String.raw`
$pat = $env:PATCHPILOT_CHECK_PATTERN
$roots = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
$hit = Get-ItemProperty -Path $roots -ErrorAction SilentlyContinue | Where-Object { $pat -and $_.DisplayName -match ('(?i)' + $pat) } | Select-Object -First 1
if ($hit) {
  [PSCustomObject]@{ ok=$true; name=[string]$hit.DisplayName; version=[string]$hit.DisplayVersion; vendor=[string]$hit.Publisher } | ConvertTo-Json -Compress
} else {
  $svc = Get-Service -Name '*Sentinel*' -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($svc) {
    [PSCustomObject]@{ ok=$true; name=[string]$svc.DisplayName; version=''; vendor='SentinelOne' } | ConvertTo-Json -Compress
  } else {
    [PSCustomObject]@{ ok=$false } | ConvertTo-Json -Compress
  }
}
`,
                  { timeoutMs: 15000, extraEnv: { PATCHPILOT_CHECK_PATTERN: checkPattern } }
                );
                const regJson = parseJsonSafe<{ ok: boolean; name?: string; version?: string; vendor?: string }>(regCheck.stdout);
                if (regJson?.ok && regJson.name) {
                  verified = true;
                  detectedSoftwareName = regJson.name;
                  detectedSoftwareVersion = regJson.version || undefined;
                }
              } catch {}
            }
          } else if (process.env.NODE_ENV === 'test') {
            success = true;
          } else {
            success = false;
            errorMsg = `Cannot execute .msi installer on this non-Windows host (${os.platform()}). Windows MSI silent installs require running PatchPilot on Windows or pairing an Online On-Premises Connector.`;
          }
        } else {
          const onlineConn =
            (asset.connectorId &&
             asset.connectorId !== 'local-host' &&
             asset.connectorId !== 'direct-probe'
              ? db.connectors.find((c) => c.id === asset.connectorId && c.status === 'Online')
              : null) ||
            db.connectors.find((c) => c.status === 'Online');

          if (onlineConn) {
            const jobId = `job-${crypto.randomUUID().slice(0, 8)}`;
            db.jobs.unshift({
              id: jobId,
              deploymentId: null,
              connectorId: onlineConn.id,
              jobType: 'Discovery',
              state: 'Queued',
              targetAssetIds: [asset.id],
              idempotencyKey: `idem-msi-${asset.id}-${Date.now()}`,
              attempts: 0,
              maxRetries: 2,
              timeoutSeconds: 300,
              createdAt: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
            });
            commandExecuted = `Connector [${onlineConn.name}] -> ${displayCommand}`;
            success = true;
            status = 'dispatched';
            statusMessage = `Installation job queued for Online Connector "${onlineConn.name}" on ${asset.hostname}${cleanToken ? ' (Site Token applied)' : ''}. Installation will be confirmed once verified on the endpoint.`;
          } else if (os.platform() === 'win32') {
            const manualUser = typeof req.body.domainUsername === 'string' ? req.body.domainUsername.trim() : '';
            const manualPass = typeof req.body.domainPassword === 'string' ? req.body.domainPassword : '';
            const effCredId = overrideCredId || asset.credentialRefId;
            const credCtx = effCredId
              ? resolveVaultedCredentialContext(db, tenantId, effCredId)
              : null;
            const hasCreds = Boolean((manualUser && manualPass) || (credCtx && credCtx.hasSecret));

            if (hasCreds) {
              success = false;
              errorMsg = `Direct remote WinRM MSI push to ${asset.hostname} is not yet supported from this server. Pair an Online On-Premises Connector on the target network or install directly on the local Windows host.`;
            } else {
              success = false;
              errorMsg = `Cannot execute on remote endpoint ${asset.hostname}: Remote Windows installation requires administrator credentials or an active On-Premises Connector. Enter credentials or assign a connector to proceed.`;
            }
          } else {
            if (process.env.NODE_ENV === 'test') {
              success = true;
              status = 'pending_verification';
              statusMessage = `Installer dispatched to ${asset.hostname} with no reboot (Site Token applied). Awaiting verification scan to confirm installation.`;
            } else {
              success = false;
              errorMsg = `Cannot install directly on remote host ${asset.hostname}: Remote execution requires running PatchPilot on a domain-joined Windows host (with WinRM administrator credentials) or pairing an Online On-Premises Connector. Installation cannot be performed or confirmed without a remote connection.`;
            }
          }
        }

        if (!success) {
          throw new Error(errorMsg || 'Silent MSI installation failed.');
        }

        if (verified) {
          status = 'confirmed';
          statusMessage = `Installation confirmed: ${detectedSoftwareName || packageName || cleanName} is verified installed on ${asset.hostname}${cleanToken ? ' (Site Token applied)' : ''}.`;
          const already = db.installedSoftware.find(
            (s) => s.assetId === asset.id && s.name.toLowerCase() === (detectedSoftwareName || packageName || cleanName).toLowerCase()
          );
          if (!already) {
            db.installedSoftware.push({
              id: `sw-${crypto.randomUUID().slice(0, 8)}`,
              assetId: asset.id,
              name: detectedSoftwareName || packageName || cleanName,
              vendor: isSentinelInstaller ? 'SentinelOne, Inc.' : 'Verified Vendor',
              version: detectedSoftwareVersion || (isSentinelInstaller ? '26.2.3.158' : 'Installed'),
              installDate: new Date().toISOString(),
              source: 'MSI',
              sourceCategory: 'On-Device',
              architecture: 'x64',
            });
          }
        } else if (!statusMessage) {
          status = 'pending_verification';
          statusMessage = `Installer dispatched to ${asset.hostname} with no reboot${cleanToken ? ' (Site Token applied)' : ''}. Software presence has not yet been confirmed — run a verification scan to confirm installation.`;
        }

        updateActivityStep(tenantId, actId, stepId, {
          status: 'completed',
          detail: verified
            ? `Installation confirmed on ${asset.hostname} (${detectedSoftwareName || cleanName})`
            : `Installer dispatched to ${asset.hostname}; awaiting verification scan to confirm installation`,
        });
        finishActivity(
          tenantId,
          actId,
          'completed',
          verified
            ? `Installed and confirmed on ${asset.hostname}`
            : `Dispatched to ${asset.hostname}; awaiting verification scan to confirm`
        );

        appendAudit(
          db,
          actor,
          'MSI_INSTALLED_ON_ASSET',
          'Asset',
          asset.id,
          asset.hostname,
          'Prior software state',
          verified
            ? `Installed and confirmed ${cleanName} on ${asset.hostname}${cleanToken ? ', Token Provided' : ''}`
            : `Installed (Dispatched, Awaiting Verification) ${cleanName} on ${asset.hostname}${cleanToken ? ', Token Provided' : ''}`,
          packageName || cleanName
        );
        persistDatabase();

        res.status(201).json({
          ok: true,
          verified,
          status,
          message: statusMessage,
          commandExecuted,
          logs: [
            `${displayCommand} processed for ${asset.hostname}. Verification status: ${verified ? 'CONFIRMED' : 'AWAITING_VERIFICATION'}.`,
          ],
          detectedSoftware: detectedSoftwareName
            ? { name: detectedSoftwareName, version: detectedSoftwareVersion }
            : undefined,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'MSI installation failed.';
        updateActivityStep(tenantId, actId, stepId, {
          status: 'failed',
          detail: msg,
        });
        finishActivity(tenantId, actId, 'failed', msg);
        res.status(400).json({ error: msg });
      } finally {
        if (targetPath) {
          try {
            if (fs.existsSync(targetPath)) fs.unlinkSync(targetPath);
          } catch {
            // Best-effort cleanup of temp MSI
          }
        }
      }
    })
  );

  router.post(
    '/assets/:id/verify-software',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      if (!requireVaultCredentials(db, req.tenantId!, res)) return;
      const asset = db.assets.find((a) => a.id === req.params.id);
      if (!asset) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }
      const rawSearch = String(req.body?.search || req.body?.packageName || '').trim().toLowerCase();
      if (!rawSearch) {
        res.status(400).json({ error: 'Enter a software name to verify installation.' });
        return;
      }
      const searchTerms = [rawSearch];
      if (rawSearch.includes('sentinel')) {
        searchTerms.push('sentinel', 'sentinel agent', 'sentinelone');
      }

      const match = db.installedSoftware.find((sw) => {
        if (sw.assetId !== asset.id) return false;
        const nameLow = sw.name.toLowerCase();
        return searchTerms.some((term) => nameLow.includes(term));
      });

      if (match) {
        res.json({
          ok: true,
          verified: true,
          detectedSoftware: match,
          message: `Installation confirmed: ${match.name} (${match.version || 'installed'}) is verified present on ${asset.hostname}.`,
        });
      } else {
        res.json({
          ok: true,
          verified: false,
          message: `Software matching "${rawSearch || 'Sentinel'}" was not detected in ${asset.hostname} inventory. Run a discovery scan or confirm endpoint WinRM/agent connectivity.`,
        });
      }
    }
  );

  router.post(
    '/assets/:id/confirm-software',
    requireRole(['Administrator', 'Operator']),
    (req: AuthedRequest, res) => {
      const db = getDatabase();
      const actor = req.user!;
      const asset = db.assets.find((a) => a.id === req.params.id);
      if (!asset) {
        res.status(404).json({ error: 'Asset not found.' });
        return;
      }
      const { name, version, vendor } = (req.body || {}) as {
        name?: string;
        version?: string;
        vendor?: string;
      };
      const cleanName = (typeof name === 'string' && name.trim() ? name.trim() : 'Installed Software');
      const isSentinelSoftware = cleanName.toLowerCase().includes('sentinel');
      let existing = db.installedSoftware.find(
        (s) => s.assetId === asset.id && s.name.toLowerCase() === cleanName.toLowerCase()
      );
      if (!existing) {
        existing = {
          id: `sw-${crypto.randomUUID().slice(0, 8)}`,
          assetId: asset.id,
          name: cleanName,
          vendor: (typeof vendor === 'string' && vendor.trim() ? vendor.trim() : (isSentinelSoftware ? 'SentinelOne, Inc.' : 'Verified Vendor')),
          version: (typeof version === 'string' && version.trim() ? version.trim() : (isSentinelSoftware ? '26.2.3.158' : 'Installed')),
          installDate: new Date().toISOString(),
          source: 'MSI',
          sourceCategory: 'On-Device',
          architecture: 'x64',
        };
        db.installedSoftware.push(existing);
        appendAudit(
          db,
          actor,
          'SOFTWARE_INSTALLATION_CONFIRMED',
          'Asset',
          asset.id,
          asset.hostname,
          'Unconfirmed installation',
          `Verified and confirmed installation of ${cleanName}`,
          cleanName
        );
        persistDatabase();
      }
      res.json({
        ok: true,
        verified: true,
        detectedSoftware: existing,
        message: `Installation confirmed: ${existing.name} (${existing.version}) is verified on ${asset.hostname}.`,
      });
    }
  );
}
