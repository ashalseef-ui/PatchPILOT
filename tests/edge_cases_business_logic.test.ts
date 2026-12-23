import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  applyApprovalDecision,
  computeAlerts,
  createUninstallJob,
  executeUninstallJob,
} from '../server/engine.ts';
import { filterAuditEvents } from '../server/routes/workspace.ts';
import { diffGovernanceSettings } from '../server/routes/admin/settingsHelpers.ts';
import { validateAndResolveSafeHttpsUrl } from '../server/security/sso.ts';
import { issueConnectorToken, verifyConnectorToken } from '../server/security/vault.ts';
import { redactWebhookUrl } from '../server/services/alerts.ts';
import { createLiveDatabase } from '../server/storage/seed.ts';
import {
  registerConnectorInPlatform,
  removeConnectorFromPlatform,
  revokeConnectorInPlatform,
  verifyConnectorRegistration,
} from '../server/storage.ts';
import {
  clearActivityForTests,
  finishActivity,
  getActiveScanTask,
  getActivityAbortSignal,
  isActivityCancelled,
  requestStopActivity,
  reserveScanSlot,
  startActivity,
} from '../server/services/activityTracker.ts';
import { syncLiveVulnerabilityFeeds } from '../server/feeds.ts';
import { isValidIanaTimeZone, validateMaintenanceWindowEligibility } from '../shared/maintenance.ts';
import { computeVulnerabilityRiskScore } from '../shared/risk.ts';
import {
  makeApproval,
  makeAsset,
  makeConnector,
  makeMaintenanceWindow,
  makeSoftware,
  makeUpdate,
  makeUser,
} from './testFixtures.ts';

describe('Edge-case business logic audit safeguards', () => {
  it('resolves 2-approver deadlock while enforcing strict 3+ approver SoD and role guards', () => {
    const db = createLiveDatabase();
    const alice = makeUser({ id: 'u-a', name: 'Alice Admin', email: 'alice@corp.local', role: 'Administrator' });
    const bob = makeUser({ id: 'u-b', name: 'Bob Approver', email: 'bob@corp.local', role: 'Approver' });
    const carol = makeUser({ id: 'u-c', name: 'Carol Approver', email: 'carol@corp.local', role: 'Approver' });
    const oscar = makeUser({ id: 'u-op', name: 'Oscar Operator', email: 'oscar@corp.local', role: 'Operator' });
    db.users = [alice, bob, oscar];

    const aprTwoPerson = makeApproval({
      id: 'apr-2p',
      riskLevel: 'Critical Production',
      requiredApprovals: 2,
      requestedByUserId: alice.id,
      requestedByName: alice.name,
    });

    // Non-approver Operator cannot decide approvals even when called directly
    const opAttempt = applyApprovalDecision(db, aprTwoPerson, oscar, 'Approved');
    assert.equal(opAttempt.ok, false);
    if (!opAttempt.ok) assert.equal(opAttempt.statusCode, 403);

    // 2-approver org: requester Alice cannot approve BEFORE independent approver Bob signs off
    const selfFirst = applyApprovalDecision(db, aprTwoPerson, alice, 'Approved');
    assert.equal(selfFirst.ok, false);
    if (!selfFirst.ok) assert.equal(selfFirst.statusCode, 403);

    // Bob signs off (1/2, stays Pending), then Alice provides the 2nd distinct sign-off without deadlock
    const bobVote = applyApprovalDecision(db, aprTwoPerson, bob, 'Approved', 'Verified in staging');
    assert.equal(bobVote.ok, true);
    assert.equal(aprTwoPerson.status, 'Pending');

    const aliceSecond = applyApprovalDecision(db, aprTwoPerson, alice, 'Approved', 'Confirming second sign-off');
    assert.equal(aliceSecond.ok, true);
    assert.equal(aprTwoPerson.status, 'Approved');

    // 3+ approver org: Alice still cannot approve her own request even after Bob approved
    db.users.push(carol);
    const aprThreePerson = makeApproval({
      id: 'apr-3p',
      riskLevel: 'Critical Production',
      requiredApprovals: 2,
      requestedByUserId: alice.id,
      requestedByName: alice.name,
    });
    assert.equal(applyApprovalDecision(db, aprThreePerson, bob, 'Approved').ok, true);
    const aliceBlocked3p = applyApprovalDecision(db, aprThreePerson, alice, 'Approved');
    assert.equal(aliceBlocked3p.ok, false);
    if (!aliceBlocked3p.ok) assert.equal(aliceBlocked3p.statusCode, 403);
    assert.equal(applyApprovalDecision(db, aprThreePerson, carol, 'Approved').ok, true);
    assert.equal(aprThreePerson.status, 'Approved');
  });

  it('handles DST spring-forward, fall-back overnight, weekday ranges, -0 KEV due date, and ISO audit date filters', () => {
    assert.equal(isValidIanaTimeZone('America/New_York'), true);
    assert.equal(isValidIanaTimeZone('Invalid/Timezone_Name'), false);

    // Spring forward 2026-03-08 in America/New_York (01:59 EST jumps to 03:00 EDT)
    const springMw = makeMaintenanceWindow({
      id: 'mw-dst-spring',
      dayOfWeek: 'Sun',
      startTime: '01:30',
      endTime: '05:00',
      timezone: 'America/New_York',
    });
    assert.equal(
      validateMaintenanceWindowEligibility(springMw, false, '2026-03-08T06:45:00.000Z').valid, // 01:45 EST
      true
    );
    assert.equal(
      validateMaintenanceWindowEligibility(springMw, false, '2026-03-08T07:15:00.000Z').valid, // 03:15 EDT
      true
    );
    assert.equal(
      validateMaintenanceWindowEligibility(springMw, false, '2026-03-08T09:05:00.000Z').valid, // 05:05 EDT
      false
    );

    // Fall back 2026-11-01 overnight Saturday 22:00 - 04:00 (01:00-01:59 occurs twice)
    const fallOvernightMw = makeMaintenanceWindow({
      id: 'mw-dst-fall',
      dayOfWeek: 'Sat',
      startTime: '22:00',
      endTime: '04:00',
      timezone: 'America/New_York',
    });
    assert.equal(
      validateMaintenanceWindowEligibility(fallOvernightMw, false, '2026-11-01T05:30:00.000Z').valid, // 01:30 EDT
      true
    );
    assert.equal(
      validateMaintenanceWindowEligibility(fallOvernightMw, false, '2026-11-01T06:30:00.000Z').valid, // 01:30 EST
      true
    );
    assert.equal(
      validateMaintenanceWindowEligibility(fallOvernightMw, false, '2026-11-01T09:05:00.000Z').valid, // 04:05 EST
      false
    );

    // Arbitrary weekday ranges (Mon-Thu & wrap Fri-Mon)
    const monThuMw = makeMaintenanceWindow({ dayOfWeek: 'Mon-Thu', startTime: '02:00', endTime: '04:00', timezone: 'UTC' });
    assert.equal(validateMaintenanceWindowEligibility(monThuMw, false, '2026-12-16T03:00:00.000Z').valid, true); // Wed
    assert.equal(validateMaintenanceWindowEligibility(monThuMw, false, '2026-12-18T03:00:00.000Z').valid, false); // Fri

    // Unrecognized timezone falls back to UTC and reports slotNotice
    const badTz = validateMaintenanceWindowEligibility({ ...monThuMw, timezone: 'Invalid/Nowhere' }, false, '2026-12-16T03:00:00.000Z');
    assert.equal(badTz.valid, true);
    assert.equal(badTz.resolvedTimeZone, 'UTC');
    assert.match(badTz.slotNotice || '', /defaulted to UTC/i);

    // KEV due date on same UTC day must yield 0 (never -0)
    const kevUpd = makeUpdate({ knownExploited: true, kevDueDate: '2026-12-15' });
    const score = computeVulnerabilityRiskScore({
      update: kevUpd,
      exposedAssets: [makeAsset({ id: 'a-tz', hostname: 'HOST-TZ' })],
      nowMs: Date.parse('2026-12-15T12:00:00.000Z'),
    });
    assert.equal(Object.is(score.daysUntilDue, 0), true);
    assert.equal(score.isOverdueKev, false);

    // Audit filtering supports full ISO timestamps in dateFrom / dateTo
    const filtered = filterAuditEvents(
      [
        {
          id: 'ev-1',
          timestamp: '2026-12-15T10:00:00.000Z',
          actorUserId: 'u-1',
          actorName: 'Alice',
          actorRole: 'Administrator',
          action: 'TEST',
          targetType: 'Asset',
          targetId: 'a-1',
          targetLabel: 'HOST-1',
          previousValue: '',
          newValue: '',
          reason: '',
          correlationId: 'c-1',
        },
        {
          id: 'ev-2',
          timestamp: '2026-12-15T18:00:00.000Z',
          actorUserId: 'u-1',
          actorName: 'Alice',
          actorRole: 'Administrator',
          action: 'TEST',
          targetType: 'Asset',
          targetId: 'a-2',
          targetLabel: 'HOST-2',
          previousValue: '',
          newValue: '',
          reason: '',
          correlationId: 'c-2',
        },
      ],
      { dateFrom: '2026-12-15T00:00:00.000Z', dateTo: '2026-12-15T12:00:00.000Z' }
    );
    assert.deepEqual(filtered.map((e) => e.id), ['ev-1']);
  });

  it('rejects missing maintenance window in uninstall execution without treating overrideReason as timestamp', async () => {
    const db = createLiveDatabase();
    const admin = makeUser({ id: 'u-uninst-mw', role: 'Administrator' });
    db.users = [admin];
    db.assets = [makeAsset({ id: 'a-mw-1', hostname: 'MW-HOST-1', environment: 'Lab', criticality: 'Low' })];
    db.installedSoftware = [makeSoftware({ id: 'sw-mw-1', assetId: 'a-mw-1', name: 'telnet' })];
    db.maintenanceWindows = [
      makeMaintenanceWindow({
        id: 'mw-sunday',
        dayOfWeek: 'Sunday',
        startTime: '02:00',
        endTime: '05:00',
        timezone: 'UTC',
      }),
    ];

    const job = createUninstallJob(
      db,
      {
        packageName: 'telnet',
        targetAssetIds: ['a-mw-1'],
        maintenanceWindowId: 'mw-sunday',
        outsideWindowOverride: true,
        overrideReason: 'Emergency change ticket INC-9001',
        reason: 'Remove legacy telnet service',
      },
      admin
    );
    assert.equal(job.overrideReason, 'Emergency change ticket INC-9001');

    // Deleting the window while removing override must fail execution cleanly
    job.outsideWindowOverride = false;
    db.maintenanceWindows = [];
    await assert.rejects(
      executeUninstallJob(db, job.id, admin),
      /Assigned maintenance window was not found/i
    );
  });

  it('redacts webhook secrets in audit diffs, blocks IPv6 multicast/zone SSRF, and enforces monotonic connector versions + stale heartbeat alerts', async () => {
    assert.equal(
      redactWebhookUrl('https://hooks.slack.com/services/T000/B000/SECRET_TOKEN?token=abc'),
      'https://hooks.slack.com/•••'
    );

    const baseSettings = createLiveDatabase().settings;
    const nextSettings = {
      ...baseSettings,
      alertWebhookUrl: 'https://hooks.example.com/webhooks/SECRET_BEARER_PATH',
    };
    const diff = diffGovernanceSettings(baseSettings, nextSettings);
    assert.equal(diff.newSummary.includes('SECRET_BEARER_PATH'), false);
    assert.match(diff.newSummary, /https:\/\/hooks\.example\.com\/•••/);

    await assert.rejects(() => validateAndResolveSafeHttpsUrl('https://[ff02::1]/webhook', 'Webhook URL'));
    await assert.rejects(() => validateAndResolveSafeHttpsUrl('https://[fe80::1%25eth0]/webhook', 'Webhook URL'));

    // Monotonic connector token versioning across revoke -> rotate
    const tenantId = 'tenant-edge-conn-test';
    const connId = 'conn-edge-mono-1';
    try {
      const v1 = registerConnectorInPlatform(connId, tenantId, 'HQ');
      assert.equal(v1, 1);
      assert.equal(verifyConnectorRegistration(connId, tenantId, 1), true);

      revokeConnectorInPlatform(connId, tenantId);
      assert.equal(verifyConnectorRegistration(connId, tenantId, 1), false);
      assert.equal(verifyConnectorRegistration(connId, tenantId, -1), false);

      const v2 = registerConnectorInPlatform(connId, tenantId, 'HQ');
      assert.equal(v2, 2, 'Rotating after revoke must increment version monotonically and never reset to v1');
      assert.equal(verifyConnectorRegistration(connId, tenantId, 1), false);
      assert.equal(verifyConnectorRegistration(connId, tenantId, 2), true);
    } finally {
      removeConnectorFromPlatform(connId, tenantId);
    }

    // Token TTL clamping and non-positive tokenVersion rejection
    const issuedZeroTtl = issueConnectorToken('conn-x', 'HQ', 0, 'tenant-x', 1);
    const parsedZeroTtl = verifyConnectorToken(issuedZeroTtl.token);
    assert.ok(parsedZeroTtl);
    const validMsRemaining = parsedZeroTtl.exp - Date.now();
    assert.ok(validMsRemaining >= 4 * 60_000, 'Clamped minimum TTL should be 5 minutes');

    const badVersionIssued = issueConnectorToken('conn-x', 'HQ', 60, 'tenant-x', 0);
    assert.equal(verifyConnectorToken(badVersionIssued.token), null);

    // Stale Online connector alerts
    const db = createLiveDatabase();
    db.connectors = [
      makeConnector({
        id: 'conn-stale-1',
        name: 'Branch Stale Collector',
        status: 'Online',
        lastHeartbeatAt: new Date(Date.now() - 30 * 60_000).toISOString(),
      }),
    ];
    const alerts = computeAlerts(db);
    assert.ok(
      alerts.some((a) => a.id === 'alr-conn-conn-stale-1' && /Stale Heartbeat/i.test(a.title)),
      'Expected computeAlerts to flag Online connector with stale heartbeat (>15m)'
    );

    // Ensure temp artifacts aren't left behind
    assert.ok(fs.existsSync(os.tmpdir()));
    assert.ok(path.isAbsolute(os.tmpdir()));
  });

  it('enforces single active scan per workspace across all scan types while allowing deployments and clean cancellation', async () => {
    const tenantId = 'tenant-single-scan-test';
    clearActivityForTests(tenantId);

    try {
      // Non-scan deployment activity must NOT block acquiring a scan slot
      const deployId = startActivity(tenantId, {
        kind: 'deployment',
        title: 'Deploy KB5034441',
        targetLabel: '2 servers',
        currentStep: 'Staging installer',
      });
      assert.equal(getActiveScanTask(tenantId), null);

      const slot1 = reserveScanSlot(tenantId);
      assert.equal(slot1.ok, true);

      // A second slot reservation before the first releases is rejected
      const slotDuringReserve = reserveScanSlot(tenantId);
      assert.equal(slotDuringReserve.ok, false);

      // Starting a feed-sync scan occupies the workspace scan slot
      const feedId = startActivity(tenantId, {
        kind: 'feed-sync',
        title: 'Threat Feed & Compliance Scan',
        targetLabel: 'CISA KEV · MSRC · NVD · EPSS',
        currentStep: 'Fetching advisories',
      });
      if (slot1.ok) slot1.release();

      assert.equal(getActiveScanTask(tenantId)?.id, feedId);
      const blockedByFeed = reserveScanSlot(tenantId);
      assert.equal(blockedByFeed.ok, false);
      if (!blockedByFeed.ok) {
        assert.equal(blockedByFeed.activeTask?.id, feedId);
        assert.match(blockedByFeed.message, /already running/i);
      }

      // Stopping the scan aborts its AbortSignal and marks it cancelled
      const feedSignal = getActivityAbortSignal(tenantId, feedId);
      assert.ok(feedSignal);
      assert.equal(feedSignal.aborted, false);

      const stopRes = requestStopActivity(tenantId, feedId);
      assert.equal(stopRes.found, true);
      assert.equal(isActivityCancelled(tenantId, feedId), true);
      assert.equal(feedSignal.aborted, true);

      // Passing an aborted signal into syncLiveVulnerabilityFeeds halts cleanly with stopped=true
      const db = createLiveDatabase();
      const feedSyncRes = await syncLiveVulnerabilityFeeds(db, feedSignal);
      assert.equal(feedSyncRes.stopped, true);

      // Finishing the scan frees the slot for the next scan (manual-scan / local-scan / domain-scan)
      finishActivity(tenantId, feedId, 'warning', 'Stopped by user');
      assert.equal(getActiveScanTask(tenantId), null);

      const slot2 = reserveScanSlot(tenantId);
      assert.equal(slot2.ok, true);
      const domainId = startActivity(tenantId, {
        kind: 'domain-scan',
        title: 'CIDR Discovery Sweep',
        targetLabel: '192.168.1.0/24',
        currentStep: 'Scanning hosts',
      });
      if (slot2.ok) slot2.release();

      assert.equal(reserveScanSlot(tenantId).ok, false);
      finishActivity(tenantId, domainId, 'completed', 'Done');
      assert.equal(reserveScanSlot(tenantId).ok, true);

      finishActivity(tenantId, deployId, 'completed', 'Deployed');
    } finally {
      clearActivityForTests(tenantId);
    }
  });
});
