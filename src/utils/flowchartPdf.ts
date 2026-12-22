import { jsPDF } from 'jspdf';

type RGB = [number, number, number];

const COLORS = {
  bg: [248, 250, 252] as RGB,
  white: [255, 255, 255] as RGB,
  slate900: [15, 23, 42] as RGB,
  slate700: [51, 65, 85] as RGB,
  slate600: [71, 85, 105] as RGB,
  slate500: [100, 116, 139] as RGB,
  slate400: [148, 163, 184] as RGB,
  slate300: [203, 213, 225] as RGB,
  slate200: [226, 232, 240] as RGB,
  slate50: [248, 250, 252] as RGB,
  blue800: [30, 64, 175] as RGB,
  blue900: [30, 58, 138] as RGB,
  blue700: [29, 78, 216] as RGB,
  blue500: [59, 130, 246] as RGB,
  blue300: [147, 197, 253] as RGB,
  blue200: [191, 219, 254] as RGB,
  blue100: [219, 234, 254] as RGB,
  blue50: [239, 246, 255] as RGB,
  emerald900: [6, 78, 59] as RGB,
  emerald800: [6, 95, 70] as RGB,
  emerald700: [4, 120, 87] as RGB,
  emerald500: [16, 185, 129] as RGB,
  emerald300: [110, 231, 183] as RGB,
  emerald50: [236, 253, 245] as RGB,
  amber900: [120, 53, 15] as RGB,
  amber800: [146, 64, 14] as RGB,
  amber700: [180, 83, 9] as RGB,
  amber400: [251, 191, 36] as RGB,
  amber300: [252, 211, 77] as RGB,
  amber50: [255, 251, 235] as RGB,
};

function drawArrowHead(
  doc: jsPDF,
  x: number,
  y: number,
  dir: 'right' | 'down' | 'left' | 'up',
  color: RGB,
  size = 1.6
) {
  doc.setFillColor(...color);
  if (dir === 'right') {
    doc.triangle(x, y, x - size * 1.35, y - size * 0.78, x - size * 1.35, y + size * 0.78, 'F');
  } else if (dir === 'left') {
    doc.triangle(x, y, x + size * 1.35, y - size * 0.78, x + size * 1.35, y + size * 0.78, 'F');
  } else if (dir === 'down') {
    doc.triangle(x, y, x - size * 0.78, y - size * 1.35, x + size * 0.78, y - size * 1.35, 'F');
  } else {
    doc.triangle(x, y, x - size * 0.78, y + size * 1.35, x + size * 0.78, y + size * 1.35, 'F');
  }
}

export function downloadWorkflowFlowchartPdf(options?: {
  orgName?: string;
  readOnlyMode?: boolean;
}) {
  // Landscape A4: 297 x 210 mm
  const doc = new jsPDF({
    orientation: 'landscape',
    unit: 'mm',
    format: 'a4',
    compress: true,
  });

  const W = 297;
  const H = 210;
  const M = 10;
  const innerW = W - M * 2; // 277 mm

  // Page backdrop
  doc.setFillColor(...COLORS.bg);
  doc.rect(0, 0, W, H, 'F');

  // Header
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.setTextColor(...COLORS.slate900);
  doc.text('PatchPilot — Current Setup & Execution Flowchart', M, 15);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(...COLORS.slate500);
  const subtitleParts = [
    'Guided onboarding, 5-view console, read-only scanning, on-demand credential popup, and verified disk persistence',
  ];
  if (options?.orgName) subtitleParts.push(`Org: ${options.orgName}`);
  if (typeof options?.readOnlyMode === 'boolean') {
    subtitleParts.push(options.readOnlyMode ? 'Mode: Read-Only' : 'Mode: Managed');
  }
  doc.text(subtitleParts.join('  ·  '), M, 20.2);

  doc.setFontSize(7.5);
  doc.setTextColor(...COLORS.slate400);
  doc.text(`Generated ${new Date().toLocaleDateString()}`, W - M, 15, { align: 'right' });

  // === ROW 1: START -> CHECK -> AUTO-OPEN ===
  const r1Y = 26;
  const startBox = { x: M, y: r1Y, w: 42, h: 15 };
  doc.setFillColor(...COLORS.slate900);
  doc.roundedRect(startBox.x, startBox.y, startBox.w, startBox.h, 2, 2, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.8);
  doc.setTextColor(...COLORS.white);
  doc.text('Open PatchPilot', startBox.x + startBox.w / 2, startBox.y + 6.5, { align: 'center' });
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(6.8);
  doc.setTextColor(...COLORS.slate300);
  doc.text('Web Console', startBox.x + startBox.w / 2, startBox.y + 11, { align: 'center' });

  // Arrow start -> diamond
  doc.setDrawColor(...COLORS.slate500);
  doc.setLineWidth(0.45);
  doc.line(startBox.x + startBox.w, r1Y + 7.5, 64, r1Y + 7.5);
  drawArrowHead(doc, 64, r1Y + 7.5, 'right', COLORS.slate500, 1.35);

  // Diamond: Empty Workspace?
  const dCx = 84;
  const dCy = r1Y + 7.5;
  const dRx = 20;
  const dRy = 8.2;
  doc.setFillColor(...COLORS.blue50);
  doc.setDrawColor(...COLORS.blue700);
  doc.setLineWidth(0.45);
  doc.lines(
    [
      [dRx, dRy],
      [-dRx, dRy],
      [-dRx, -dRy],
      [dRx, -dRy],
    ],
    dCx,
    dCy - dRy,
    [1, 1],
    'FD',
    true
  );
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(...COLORS.blue900);
  doc.text('Empty', dCx, dCy - 0.8, { align: 'center' });
  doc.text('Workspace?', dCx, dCy + 2.8, { align: 'center' });

  // Arrow Yes -> Auto-open box
  doc.setDrawColor(...COLORS.blue700);
  doc.setLineWidth(0.45);
  doc.line(dCx + dRx, dCy, 117, dCy);
  drawArrowHead(doc, 117, dCy, 'right', COLORS.blue700, 1.35);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(6.6);
  doc.setTextColor(...COLORS.blue700);
  doc.text('Yes', 110.5, dCy - 1.6, { align: 'center' });

  // Auto-open box
  const autoBox = { x: 117, y: r1Y + 0.5, w: 62, h: 14 };
  doc.setFillColor(...COLORS.white);
  doc.setDrawColor(...COLORS.blue200);
  doc.setLineWidth(0.4);
  doc.roundedRect(autoBox.x, autoBox.y, autoBox.w, autoBox.h, 2, 2, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.8);
  doc.setTextColor(...COLORS.blue800);
  doc.text('Auto-Opens Startup Wizard', autoBox.x + autoBox.w / 2, autoBox.y + 6, {
    align: 'center',
  });
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(6.5);
  doc.setTextColor(...COLORS.slate500);
  doc.text('Progress tracked per tenant', autoBox.x + autoBox.w / 2, autoBox.y + 10.2, {
    align: 'center',
  });

  // Key highlight pill-free summary box on top-right
  const summaryBox = { x: 192, y: r1Y + 0.5, w: W - M - 192, h: 14 };
  doc.setFillColor(...COLORS.emerald50);
  doc.setDrawColor(...COLORS.emerald300);
  doc.setLineWidth(0.35);
  doc.roundedRect(summaryBox.x, summaryBox.y, summaryBox.w, summaryBox.h, 2, 2, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(...COLORS.emerald800);
  doc.text('Design Rule: Zero Upfront Login Bars', summaryBox.x + 4, summaryBox.y + 5.7);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(6.4);
  doc.setTextColor(...COLORS.emerald900);
  doc.text(
    'Credentials popup only when installing, uninstalling, deploying, or rolling back.',
    summaryBox.x + 4,
    summaryBox.y + 10.1
  );

  // Connector Auto-Open -> Wizard Step 1
  doc.setDrawColor(...COLORS.blue700);
  doc.setLineWidth(0.42);
  doc.line(autoBox.x + autoBox.w / 2, autoBox.y + autoBox.h, autoBox.x + autoBox.w / 2, 44);
  doc.line(autoBox.x + autoBox.w / 2, 44, 34, 44);
  doc.line(34, 44, 34, 54.5);
  drawArrowHead(doc, 34, 54.5, 'down', COLORS.blue700, 1.3);

  // Connector Diamond "No" -> Main Console (bypass along right margin)
  doc.setDrawColor(...COLORS.slate500);
  doc.setLineWidth(0.38);
  doc.setLineDashPattern([1.2, 1.1], 0);
  doc.line(dCx, dCy + dRy, dCx, 45.8);
  doc.line(dCx, 45.8, W - 6.8, 45.8);
  doc.line(W - 6.8, 45.8, W - 6.8, 84.5);
  doc.line(W - 6.8, 84.5, W - 18, 84.5);
  doc.line(W - 18, 84.5, W - 18, 87.8);
  doc.setLineDashPattern([], 0);
  drawArrowHead(doc, W - 18, 87.8, 'down', COLORS.slate500, 1.3);
  doc.setFillColor(...COLORS.bg);
  doc.rect(198, 43.3, 56, 4.6, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(6.2);
  doc.setTextColor(...COLORS.slate600);
  doc.text('No (Reopen via Header -> Setup)', 226, 46.7, { align: 'center' });

  // === BAND 1: STARTUP SETUP WIZARD (5 STEPS) ===
  const wBand = { x: M, y: 48, w: innerW, h: 32 };
  doc.setFillColor(...COLORS.white);
  doc.setDrawColor(...COLORS.blue300);
  doc.setLineWidth(0.45);
  doc.setLineDashPattern([1.8, 1.1], 0);
  doc.roundedRect(wBand.x, wBand.y, wBand.w, wBand.h, 2.5, 2.5, 'FD');
  doc.setLineDashPattern([], 0);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(...COLORS.blue700);
  doc.text('STARTUP SETUP WIZARD  (5 GUIDED STEPS)', wBand.x + 4, wBand.y + 5.2);

  const wSteps = [
    {
      title: '1. Safety Mode',
      l1: 'Organization name',
      l2: 'Read-Only (default) or',
      l3: 'Managed Mode toggle',
    },
    {
      title: '2. Vault Credentials',
      l1: 'AES-256 encrypted login',
      l2: 'Test IP / PC name + port',
      l3: 'Auto-bind & 1-click bind',
    },
    {
      title: '3. Discover & Group',
      l1: 'Local Host · CIDR sweep',
      l2: 'AD Scanner (auto-picks cred)',
      l3: 'Auto-group: OS / Tier / Dept',
    },
    {
      title: '4. Threat Feeds',
      l1: 'Sync CISA KEV (exploited)',
      l2: 'MSRC advisories + EPSS',
      l3: 'Match against inventory',
    },
    {
      title: '5. Launch Summary',
      l1: 'Readiness KPIs overview',
      l2: 'Shortcuts to Patches &',
      l3: 'Deployment Rings',
    },
  ];
  const stepGap = 4.5;
  const stepW = (innerW - 8 - stepGap * 4) / 5;
  wSteps.forEach((st, i) => {
    const sx = wBand.x + 4 + i * (stepW + stepGap);
    const sy = wBand.y + 7.5;
    const sh = 21;
    doc.setFillColor(...(i === 4 ? COLORS.blue100 : COLORS.blue50));
    doc.setDrawColor(...(i === 4 ? COLORS.blue500 : COLORS.blue300));
    doc.setLineWidth(0.35);
    doc.roundedRect(sx, sy, stepW, sh, 1.8, 1.8, 'FD');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.6);
    doc.setTextColor(...COLORS.blue900);
    doc.text(st.title, sx + 3, sy + 5.6);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.4);
    doc.setTextColor(...COLORS.slate700);
    doc.text(st.l1, sx + 3, sy + 10.4);
    doc.text(st.l2, sx + 3, sy + 14.2);
    doc.text(st.l3, sx + 3, sy + 18);

    if (i < 4) {
      doc.setDrawColor(...COLORS.blue700);
      doc.setLineWidth(0.4);
      doc.line(sx + stepW, sy + sh / 2, sx + stepW + stepGap - 0.3, sy + sh / 2);
      drawArrowHead(doc, sx + stepW + stepGap - 0.2, sy + sh / 2, 'right', COLORS.blue700, 1.15);
    }
  });

  // Connector Wizard Step 5 -> Main Console
  const s5MidX = wBand.x + 4 + 4 * (stepW + stepGap) + stepW / 2;
  doc.setDrawColor(...COLORS.slate500);
  doc.setLineWidth(0.42);
  doc.line(s5MidX, wBand.y + 28.5, s5MidX, 83.2);
  doc.line(s5MidX, 83.2, W / 2, 83.2);
  doc.line(W / 2, 83.2, W / 2, 87.8);
  drawArrowHead(doc, W / 2, 87.8, 'down', COLORS.slate500, 1.3);

  // === BAND 2: MAIN 5-VIEW CONSOLE ===
  const mBand = { x: M, y: 88, w: innerW, h: 31 };
  doc.setFillColor(...COLORS.white);
  doc.setDrawColor(...COLORS.slate300);
  doc.setLineWidth(0.45);
  doc.roundedRect(mBand.x, mBand.y, mBand.w, mBand.h, 2.5, 2.5, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(...COLORS.slate700);
  doc.text('MAIN 5-VIEW CONSOLE', mBand.x + 4, mBand.y + 5.2);

  const views = [
    { title: 'Overview', l1: 'Executive KPIs & risk mix', l2: 'Live Setup Checklist bar' },
    { title: 'Endpoints', l1: 'Inventory · Software · AD · CIDR', l2: 'Device drawer shows bound cred' },
    { title: 'Patches', l1: 'Risk · Sequence · Compliance', l2: 'Patch Storage & Update Sources' },
    { title: 'Deployments', l1: 'Test -> Pilot -> Broad -> All', l2: '1-click ring rollout & rollback' },
    { title: 'Settings', l1: 'General · Alerts · Connectors', l2: 'Credentials · Audit & Reports' },
  ];
  const vGap = 4.5;
  const vW = (innerW - 8 - vGap * 4) / 5;
  views.forEach((v, i) => {
    const vx = mBand.x + 4 + i * (vW + vGap);
    const vy = mBand.y + 7.5;
    const vh = 20;
    doc.setFillColor(...COLORS.slate50);
    doc.setDrawColor(...COLORS.slate300);
    doc.setLineWidth(0.32);
    doc.roundedRect(vx, vy, vW, vh, 1.8, 1.8, 'FD');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8);
    doc.setTextColor(...COLORS.slate900);
    doc.text(v.title, vx + 3, vy + 5.8);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.3);
    doc.setTextColor(...COLORS.slate600);
    doc.text(v.l1, vx + 3, vy + 11.2);
    doc.setTextColor(...COLORS.slate500);
    doc.text(v.l2, vx + 3, vy + 15.8);
  });

  // === SPLIT: READ-ONLY vs CHANGE-EXECUTING ACTIONS ===
  const b3Y = 128;
  const b3H = 26;

  // Connector to Read-Only
  doc.setDrawColor(...COLORS.emerald700);
  doc.setLineWidth(0.45);
  doc.line(74, mBand.y + mBand.h, 74, b3Y - 0.3);
  drawArrowHead(doc, 74, b3Y - 0.2, 'down', COLORS.emerald700, 1.35);

  // Read-only box
  const roBox = { x: M, y: b3Y, w: 86, h: b3H };
  doc.setFillColor(...COLORS.emerald50);
  doc.setDrawColor(...COLORS.emerald300);
  doc.setLineWidth(0.45);
  doc.roundedRect(roBox.x, roBox.y, roBox.w, roBox.h, 2.2, 2.2, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(...COLORS.emerald800);
  doc.text('READ-ONLY ACTIONS  (No Login Popup)', roBox.x + 3.5, roBox.y + 5.5);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(6.5);
  doc.setTextColor(...COLORS.emerald900);
  doc.text('• Browse devices, software & missing updates', roBox.x + 3.5, roBox.y + 11);
  doc.text('• Manual Scan · CIDR Sweep · AD Discovery', roBox.x + 3.5, roBox.y + 15.4);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(6.2);
  doc.setTextColor(...COLORS.emerald700);
  doc.text('Uses bound vault credential or host login', roBox.x + 3.5, roBox.y + 21);

  // Connectors to Change Actions
  doc.setDrawColor(...COLORS.amber700);
  doc.setLineWidth(0.45);
  doc.line(148, mBand.y + mBand.h, 148, 123.5);
  doc.line(204, mBand.y + mBand.h, 204, 123.5);
  doc.line(102, mBand.y + mBand.h, 102, 123.5);
  doc.line(102, 123.5, 204, 123.5);
  doc.line(194, 123.5, 194, b3Y - 0.3);
  drawArrowHead(doc, 194, b3Y - 0.2, 'down', COLORS.amber700, 1.35);

  // Change Actions box
  const chBox = { x: 102, y: b3Y, w: W - M - 102, h: b3H };
  doc.setFillColor(...COLORS.amber50);
  doc.setDrawColor(...COLORS.amber300);
  doc.setLineWidth(0.45);
  doc.roundedRect(chBox.x, chBox.y, chBox.w, chBox.h, 2.2, 2.2, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(...COLORS.amber800);
  doc.text('CHANGE-EXECUTING ACTIONS  (Triggers Credential Popup)', chBox.x + 3.5, chBox.y + 5.5);

  const actions = [
    { label: 'Install Software', sub: 'Silent MSI + Site Token' },
    { label: 'Uninstall Software', sub: 'Single or bulk removal' },
    { label: 'Uninstall Patch', sub: 'KB / MSP / package' },
    { label: 'Updates & Rollback', sub: 'Ring execute / revert' },
  ];
  const aGap = 3;
  const aW = (chBox.w - 7 - aGap * 3) / 4;
  actions.forEach((a, i) => {
    const ax = chBox.x + 3.5 + i * (aW + aGap);
    const ay = chBox.y + 8.5;
    doc.setFillColor(...COLORS.white);
    doc.setDrawColor(...COLORS.amber400);
    doc.setLineWidth(0.32);
    doc.roundedRect(ax, ay, aW, 14, 1.5, 1.5, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.9);
    doc.setTextColor(...COLORS.amber900);
    doc.text(a.label, ax + 2.5, ay + 5.5);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(5.9);
    doc.setTextColor(...COLORS.amber800);
    doc.text(a.sub, ax + 2.5, ay + 10.2);
  });

  // Arrow Change Actions -> Credential Popup
  const chMidX = chBox.x + chBox.w / 2;
  const popY = 163;
  doc.setDrawColor(...COLORS.amber700);
  doc.setLineWidth(0.45);
  doc.line(chMidX, chBox.y + chBox.h, chMidX, 158.5);
  doc.line(chMidX, 158.5, 92, 158.5);
  doc.line(92, 158.5, 92, popY - 0.3);
  drawArrowHead(doc, 92, popY - 0.2, 'down', COLORS.amber700, 1.35);

  // === BAND 3: ON-DEMAND CREDENTIAL POPUP -> EXECUTE -> PERSIST ===
  const popBox = { x: M, y: popY, w: 164, h: 28 };
  doc.setFillColor(...COLORS.blue50);
  doc.setDrawColor(...COLORS.blue500);
  doc.setLineWidth(0.45);
  doc.roundedRect(popBox.x, popBox.y, popBox.w, popBox.h, 2.2, 2.2, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.setTextColor(...COLORS.blue900);
  doc.text('ON-DEMAND CREDENTIAL POPUP  (ActionCredentialModal)', popBox.x + 3.5, popBox.y + 5.5);

  const opts = [
    {
      title: '1. Vaulted Credential',
      l1: 'Pre-selects bound profile;',
      l2: 'supports per-run override',
    },
    {
      title: '2. One-Time Login',
      l1: 'Memory only; Admins can',
      l2: 'check "Save to Vault & bind"',
    },
    {
      title: '3. Current Session',
      l1: 'Host Windows login or',
      l2: 'paired On-Prem Connector',
    },
  ];
  const oGap = 3;
  const oW = (popBox.w - 7 - oGap * 2) / 3;
  opts.forEach((o, i) => {
    const ox = popBox.x + 3.5 + i * (oW + oGap);
    const oy = popBox.y + 8.5;
    doc.setFillColor(...COLORS.white);
    doc.setDrawColor(...COLORS.blue300);
    doc.setLineWidth(0.32);
    doc.roundedRect(ox, oy, oW, 16, 1.5, 1.5, 'FD');
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.8);
    doc.setTextColor(...COLORS.blue900);
    doc.text(o.title, ox + 2.5, oy + 5.2);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(5.9);
    doc.setTextColor(...COLORS.slate600);
    doc.text(o.l1, ox + 2.5, oy + 9.7);
    doc.text(o.l2, ox + 2.5, oy + 13.1);
  });

  // Arrow Popup -> Execute
  doc.setDrawColor(...COLORS.blue700);
  doc.setLineWidth(0.45);
  doc.line(popBox.x + popBox.w, popY + 14, 184.5, popY + 14);
  drawArrowHead(doc, 184.5, popY + 14, 'right', COLORS.blue700, 1.35);

  const execBox = { x: 185, y: popY + 2, w: 46, h: 24 };
  doc.setFillColor(...COLORS.slate900);
  doc.roundedRect(execBox.x, execBox.y, execBox.w, execBox.h, 2, 2, 'F');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.8);
  doc.setTextColor(...COLORS.white);
  doc.text('Execute & Verify', execBox.x + execBox.w / 2, execBox.y + 8.2, { align: 'center' });
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(6.4);
  doc.setTextColor(...COLORS.slate300);
  doc.text('Local · WinRM · SSH', execBox.x + execBox.w / 2, execBox.y + 13.5, { align: 'center' });
  doc.text('or Online Connector', execBox.x + execBox.w / 2, execBox.y + 17.8, { align: 'center' });

  // Arrow Execute -> Persist
  doc.setDrawColor(...COLORS.emerald700);
  doc.setLineWidth(0.45);
  doc.line(execBox.x + execBox.w, popY + 14, 241.5, popY + 14);
  drawArrowHead(doc, 241.5, popY + 14, 'right', COLORS.emerald700, 1.35);

  const saveBox = { x: 242, y: popY, w: W - M - 242, h: 28 };
  doc.setFillColor(...COLORS.emerald50);
  doc.setDrawColor(...COLORS.emerald500);
  doc.setLineWidth(0.48);
  doc.roundedRect(saveBox.x, saveBox.y, saveBox.w, saveBox.h, 2, 2, 'FD');
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.8);
  doc.setTextColor(...COLORS.emerald800);
  doc.text('Saved to Disk', saveBox.x + saveBox.w / 2, saveBox.y + 7, { align: 'center' });
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(6.3);
  doc.setTextColor(...COLORS.emerald900);
  doc.text('• Update inventory state', saveBox.x + 3.5, saveBox.y + 12.8);
  doc.text('• Append Audit Log entry', saveBox.x + 3.5, saveBox.y + 17.3);
  doc.setFont('helvetica', 'bold');
  doc.text('• persistDatabase()', saveBox.x + 3.5, saveBox.y + 22);

  // === FOOTER LEGEND ===
  const legY = 199.5;
  doc.setDrawColor(...COLORS.slate200);
  doc.setLineWidth(0.25);
  doc.line(M, 195, W - M, 195);

  const legend = [
    { color: COLORS.blue700, label: 'Setup & Credentials', x: M },
    { color: COLORS.emerald700, label: 'Read-Only & Verified Disk Persistence', x: 54 },
    { color: COLORS.amber700, label: 'Mutating Action (Requires Popup)', x: 118 },
  ];
  legend.forEach((item) => {
    doc.setFillColor(...item.color);
    doc.circle(item.x + 1.5, legY - 0.8, 1.4, 'F');
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.8);
    doc.setTextColor(...COLORS.slate600);
    doc.text(item.label, item.x + 4.5, legY);
  });

  doc.setFontSize(6.6);
  doc.setTextColor(...COLORS.slate400);
  doc.text('Cancelling the credential popup leaves selections & devices unchanged.', W - M, legY, {
    align: 'right',
  });

  doc.save('PatchPilot-Workflow-Flowchart.pdf');
}
