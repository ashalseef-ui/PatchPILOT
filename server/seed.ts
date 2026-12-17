import type {
  ApprovalRequest,
  Asset,
  AssetType,
  AssetUpdate,
  AssetUpdateStatus,
  AuditEvent,
  ComplianceTrendPoint,
  ConfigurationBackup,
  Connector,
  CredentialRef,
  Deployment,
  DeploymentRing,
  DeploymentTarget,
  Exclusion,
  InstalledSoftware,
  Job,
  JobEvent,
  MaintenanceWindow,
  PatchPilotDatabase,
  RingMember,
  SavedFilter,
  UpdateItem,
  UserAccount,
} from '../shared/types.ts';

function isoDaysAgo(days: number, hoursOffset = 0): string {
  const d = new Date(Date.now() - days * 86400_000 - hoursOffset * 3600_000);
  return d.toISOString();
}

function isoDaysFromNow(days: number): string {
  const d = new Date(Date.now() + days * 86400_000);
  return d.toISOString();
}

export function createSeedDatabase(): PatchPilotDatabase {
  const users: UserAccount[] = [
    {
      id: 'usr-admin',
      name: 'Elena Vance',
      email: 'elena.vance@northstar-infra.internal',
      role: 'Administrator',
      department: 'Platform Security',
      active: true,
    },
    {
      id: 'usr-operator',
      name: 'Marcus Chen',
      email: 'marcus.chen@northstar-infra.internal',
      role: 'Operator',
      department: 'Infrastructure Operations',
      active: true,
    },
    {
      id: 'usr-approver',
      name: 'Priya Nair',
      email: 'priya.nair@northstar-infra.internal',
      role: 'Approver',
      department: 'Change Advisory Board',
      active: true,
    },
    {
      id: 'usr-auditor',
      name: 'David Thorne',
      email: 'david.thorne@northstar-infra.internal',
      role: 'Auditor',
      department: 'Internal Risk & Compliance',
      active: true,
    },
    {
      id: 'usr-readonly',
      name: 'Hannah Abbott',
      email: 'hannah.abbott@northstar-infra.internal',
      role: 'Read-only user',
      department: 'Executive IT',
      active: true,
    },
  ];

  const rings: DeploymentRing[] = [
    {
      id: 'ring-test',
      name: 'Test',
      order: 1,
      description: 'Lab and non-production validation assets',
      criteriaSummary: 'Environment = Lab OR Staging',
    },
    {
      id: 'ring-pilot',
      name: 'Pilot',
      order: 2,
      description: 'Early-adopter IT endpoints and secondary cluster nodes',
      criteriaSummary: 'IT Operations + Canary Hosts (15%)',
    },
    {
      id: 'ring-broad',
      name: 'Broad',
      order: 3,
      description: 'Primary production servers, switches, and corporate endpoints',
      criteriaSummary: 'Corporate + Regional Production',
    },
    {
      id: 'ring-all',
      name: 'All',
      order: 4,
      description: 'Mission-critical core databases, firewalls, and storage fabrics',
      criteriaSummary: 'Critical Tier-0 Infrastructure',
    },
  ];

  const connectors: Connector[] = [
    {
      id: 'conn-nyc',
      name: 'NYC-ONPREM-CONN-01',
      site: 'HQ-NYC',
      hostname: 'nyc-pp-conn01.corp.internal',
      version: '2.4.1',
      status: 'Online',
      authMode: 'mTLS + Short-Lived Token',
      tokenExpiresAt: isoDaysFromNow(1),
      lastHeartbeatAt: isoDaysAgo(0, 0.05),
      capabilities: ['AD / WinRM', 'WMI / CIM', 'SNMPv3', 'SSH', 'Vendor REST API'],
      managedAssetCount: 33,
      isSimulated: true,
    },
    {
      id: 'conn-fra',
      name: 'FRA-ONPREM-CONN-01',
      site: 'EU-FRA',
      hostname: 'fra-pp-conn01.corp.internal',
      version: '2.4.1',
      status: 'Online',
      authMode: 'mTLS + Short-Lived Token',
      tokenExpiresAt: isoDaysFromNow(1),
      lastHeartbeatAt: isoDaysAgo(0, 0.1),
      capabilities: ['AD / WinRM', 'SNMPv3', 'SSH', 'Vendor REST API'],
      managedAssetCount: 15,
      isSimulated: true,
    },
    {
      id: 'conn-sea',
      name: 'USW-ONPREM-CONN-01',
      site: 'US-WEST',
      hostname: 'sea-pp-conn01.corp.internal',
      version: '2.3.8',
      status: 'Degraded',
      authMode: 'mTLS + Short-Lived Token',
      tokenExpiresAt: isoDaysFromNow(1),
      lastHeartbeatAt: isoDaysAgo(0, 2.5),
      capabilities: ['AD / WinRM', 'SNMPv3', 'SSH'],
      managedAssetCount: 12,
      isSimulated: true,
    },
  ];

  const credentialRefs: CredentialRef[] = [
    {
      id: 'cred-winrm-prod',
      name: 'AD Service Account (Production WinRM)',
      protocol: 'WinRM / Kerberos',
      scope: 'Production Windows Servers',
      rotatedAt: isoDaysAgo(14),
      vaultKeyId: 'vault-winrm-prod',
    },
    {
      id: 'cred-winrm-corp',
      name: 'Endpoint Management WMI Profile',
      protocol: 'WinRM / Kerberos',
      scope: 'Corporate Windows 10/11',
      rotatedAt: isoDaysAgo(21),
      vaultKeyId: 'vault-winrm-corp',
    },
    {
      id: 'cred-snmpv3-net',
      name: 'Network SNMPv3 AuthPriv Profile',
      protocol: 'SNMPv3',
      scope: 'Switches, Routers, APs',
      rotatedAt: isoDaysAgo(30),
      vaultKeyId: 'vault-snmpv3-net',
    },
    {
      id: 'cred-ssh-net',
      name: 'NetOps Automation Key',
      protocol: 'SSH Ed25519',
      scope: 'Core Switching & Firewalls',
      rotatedAt: isoDaysAgo(12),
      vaultKeyId: 'vault-ssh-net',
    },
    {
      id: 'cred-storage-api',
      name: 'Storage Array Read/Upgrade Token',
      protocol: 'Vendor API Token',
      scope: 'NetApp & Dell Storage',
      rotatedAt: isoDaysAgo(9),
      vaultKeyId: 'vault-storage-api',
    },
  ];

  // Build 60 realistic enterprise assets
  const assets: Asset[] = [];
  const addAsset = (partial: Omit<Asset, 'isSimulated'>) => {
    assets.push({ ...partial, isSimulated: true });
  };

  // 18 Windows Servers
  const serverSpecs: Array<{
    id: string;
    hostname: string;
    ip: string;
    site: string;
    dept: string;
    env: Asset['environment'];
    crit: Asset['criticality'];
    ring: string;
    os: string;
    model: string;
    mfg: string;
    health?: Asset['connectorHealth'];
    err?: string | null;
    support?: Asset['supportStatus'];
    eol?: string | null;
    lastCheckHours?: number;
  }> = [
    { id: 'ast-srv-01', hostname: 'NYC-DC-01', ip: '10.10.4.11', site: 'HQ-NYC', dept: 'Identity Services', env: 'Production', crit: 'Critical', ring: 'ring-all', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'PowerEdge R750', mfg: 'Dell' },
    { id: 'ast-srv-02', hostname: 'NYC-DC-02', ip: '10.10.4.12', site: 'HQ-NYC', dept: 'Identity Services', env: 'Production', crit: 'Critical', ring: 'ring-pilot', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'PowerEdge R750', mfg: 'Dell' },
    { id: 'ast-srv-03', hostname: 'NYC-SQL-01', ip: '10.10.8.21', site: 'HQ-NYC', dept: 'Core Data', env: 'Production', crit: 'Critical', ring: 'ring-all', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'ProLiant DL380 Gen10', mfg: 'HPE' },
    { id: 'ast-srv-04', hostname: 'NYC-SQL-02', ip: '10.10.8.22', site: 'HQ-NYC', dept: 'Core Data', env: 'Production', crit: 'High', ring: 'ring-pilot', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'ProLiant DL380 Gen10', mfg: 'HPE' },
    { id: 'ast-srv-05', hostname: 'NYC-APP-01', ip: '10.10.12.31', site: 'HQ-NYC', dept: 'ERP Applications', env: 'Production', crit: 'High', ring: 'ring-broad', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'VMware Virtual Platform', mfg: 'VMware' },
    { id: 'ast-srv-06', hostname: 'NYC-APP-02', ip: '10.10.12.32', site: 'HQ-NYC', dept: 'ERP Applications', env: 'Staging', crit: 'Medium', ring: 'ring-test', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'VMware Virtual Platform', mfg: 'VMware' },
    {
      id: 'ast-srv-07',
      hostname: 'NYC-FILE-03',
      ip: '10.10.14.18',
      site: 'HQ-NYC',
      dept: 'Corporate Storage',
      env: 'Production',
      crit: 'High',
      ring: 'ring-broad',
      os: 'Windows Server 2019 1809 (17763.6414)',
      model: 'VMware Virtual Platform',
      mfg: 'VMware',
      health: 'Unreachable',
      err: 'WinRM TCP/5985 connection timed out after 15000ms (host isolated or firewall blocking management subnet)',
      lastCheckHours: 96,
    },
    { id: 'ast-srv-08', hostname: 'NYC-IIS-01', ip: '10.10.16.40', site: 'HQ-NYC', dept: 'Customer Portal', env: 'Production', crit: 'High', ring: 'ring-broad', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'VMware Virtual Platform', mfg: 'VMware' },
    { id: 'ast-srv-09', hostname: 'NYC-HV-01', ip: '10.10.2.10', site: 'HQ-NYC', dept: 'Compute Fabric', env: 'Production', crit: 'Critical', ring: 'ring-broad', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'PowerEdge R750xs', mfg: 'Dell' },
    { id: 'ast-srv-10', hostname: 'NYC-HV-02', ip: '10.10.2.11', site: 'HQ-NYC', dept: 'Compute Fabric', env: 'Lab', crit: 'Low', ring: 'ring-test', os: 'Windows Server 2022 21H2 (20348.2966)', model: 'PowerEdge R650', mfg: 'Dell' },
    { id: 'ast-srv-11', hostname: 'FRA-DC-01', ip: '10.20.4.11', site: 'EU-FRA', dept: 'Identity Services', env: 'Production', crit: 'Critical', ring: 'ring-broad', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'ProLiant DL360 Gen10', mfg: 'HPE' },
    { id: 'ast-srv-12', hostname: 'FRA-APP-01', ip: '10.20.12.25', site: 'EU-FRA', dept: 'ERP Applications', env: 'Production', crit: 'High', ring: 'ring-broad', os: 'Windows Server 2019 1809 (17763.6414)', model: 'VMware Virtual Platform', mfg: 'VMware' },
    { id: 'ast-srv-13', hostname: 'FRA-SQL-01', ip: '10.20.8.20', site: 'EU-FRA', dept: 'Core Data', env: 'Production', crit: 'Critical', ring: 'ring-all', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'PowerEdge R750', mfg: 'Dell' },
    { id: 'ast-srv-14', hostname: 'FRA-FILE-01', ip: '10.20.14.15', site: 'EU-FRA', dept: 'Corporate Storage', env: 'Production', crit: 'Medium', ring: 'ring-pilot', os: 'Windows Server 2019 1809 (17763.6414)', model: 'VMware Virtual Platform', mfg: 'VMware' },
    { id: 'ast-srv-15', hostname: 'SEA-APP-01', ip: '10.30.12.14', site: 'US-WEST', dept: 'Engineering Tools', env: 'Staging', crit: 'Medium', ring: 'ring-pilot', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'VMware Virtual Platform', mfg: 'VMware' },
    { id: 'ast-srv-16', hostname: 'SEA-HV-01', ip: '10.30.2.10', site: 'US-WEST', dept: 'Compute Fabric', env: 'Production', crit: 'High', ring: 'ring-broad', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'PowerEdge R750', mfg: 'Dell' },
    { id: 'ast-srv-17', hostname: 'CHI-DR-SQL-01', ip: '10.40.8.30', site: 'DR-CHI', dept: 'Core Data', env: 'Production', crit: 'Critical', ring: 'ring-all', os: 'Windows Server 2022 21H2 (20348.2849)', model: 'ProLiant DL380 Gen10', mfg: 'HPE' },
    {
      id: 'ast-srv-18',
      hostname: 'NYC-LEGACY-01',
      ip: '10.10.19.99',
      site: 'HQ-NYC',
      dept: 'Finance Archive',
      env: 'Production',
      crit: 'High',
      ring: 'ring-broad',
      os: 'Windows Server 2012 R2 (9600)',
      model: 'VMware Virtual Platform',
      mfg: 'VMware',
      support: 'End of Life',
      eol: '2023-10-10',
    },
  ];

  serverSpecs.forEach((s, idx) => {
    const connId = s.site === 'EU-FRA' ? 'conn-fra' : s.site === 'US-WEST' ? 'conn-sea' : 'conn-nyc';
    const checkHours = s.lastCheckHours ?? 1;
    addAsset({
      id: s.id,
      hostname: s.hostname,
      ipAddresses: [s.ip],
      macAddress: `00:50:56:8A:${(10 + idx).toString(16).toUpperCase().padStart(2, '0')}:1${idx % 9}`,
      serialNumber: `SRV-${s.site.replace('-', '')}-${1040 + idx}`,
      assetType: 'Windows Server',
      manufacturer: s.mfg,
      model: s.model,
      osOrFirmwareVersion: s.os,
      site: s.site,
      department: s.dept,
      owner: s.dept === 'Core Data' ? 'DBA Platform Team' : 'Marcus Chen',
      environment: s.env,
      criticality: s.crit,
      ringId: s.ring,
      maintenanceGroup: s.env === 'Production' ? 'MG-PROD-SERVERS-SUN' : 'MG-NONPROD-WEEKDAY',
      lastDiscoveryAt: isoDaysAgo(0, checkHours),
      lastCheckInAt: isoDaysAgo(0, checkHours),
      lastScanAt: s.health === 'Unreachable' ? isoDaysAgo(4, 3) : isoDaysAgo(0, 2),
      lastSuccessfulUpdateAt: s.health === 'Unreachable' ? isoDaysAgo(38) : isoDaysAgo(6 + (idx % 12)),
      connectionMethod: 'AD / WinRM',
      connectorId: connId,
      connectorHealth: s.health ?? 'Healthy',
      discoveryError: s.err ?? null,
      supportStatus: s.support ?? 'Supported',
      eolDate: s.eol ?? '2031-10-14',
      credentialRefId: 'cred-winrm-prod',
    });
  });

  // 22 Windows 10/11 Desktops & Laptops
  const desktopDepts = [
    { prefix: 'FIN-WKS', count: 6, dept: 'Finance', site: 'HQ-NYC', ring: 'ring-broad', os: 'Windows 11 Enterprise 23H2 (22631.4460)' },
    { prefix: 'ENG-LAP', count: 6, dept: 'Engineering', site: 'US-WEST', ring: 'ring-pilot', os: 'Windows 11 Enterprise 24H2 (26100.2314)' },
    { prefix: 'LEG-WKS', count: 4, dept: 'Legal', site: 'EU-FRA', ring: 'ring-broad', os: 'Windows 11 Enterprise 23H2 (22631.4460)' },
    { prefix: 'OPS-WKS', count: 4, dept: 'IT Operations', site: 'HQ-NYC', ring: 'ring-pilot', os: 'Windows 11 Enterprise 23H2 (22631.4460)' },
    { prefix: 'EXEC-LAP', count: 2, dept: 'Executive', site: 'HQ-NYC', ring: 'ring-all', os: 'Windows 11 Enterprise 23H2 (22631.4460)' },
  ];
  let wksCounter = 1;
  desktopDepts.forEach((grp) => {
    for (let i = 1; i <= grp.count; i++) {
      const num = String(i).padStart(2, '0');
      const hostname = `${grp.prefix}-${num}`;
      const isUnreachable = hostname === 'OPS-WKS-04';
      const isStale = hostname === 'ENG-LAP-06';
      const isWin10Soon = hostname === 'FIN-WKS-06';
      const ringId = hostname === 'ENG-LAP-01' || hostname === 'OPS-WKS-01' ? 'ring-test' : grp.ring;
      const connId = grp.site === 'EU-FRA' ? 'conn-fra' : grp.site === 'US-WEST' ? 'conn-sea' : 'conn-nyc';
      addAsset({
        id: `ast-wks-${String(wksCounter).padStart(2, '0')}`,
        hostname,
        ipAddresses: [`10.${grp.site === 'EU-FRA' ? 20 : grp.site === 'US-WEST' ? 30 : 10}.120.${20 + wksCounter}`],
        macAddress: `3C:22:FB:44:${(10 + wksCounter).toString(16).toUpperCase().padStart(2, '0')}:A${i}`,
        serialNumber: `LNV-PF4${200 + wksCounter}`,
        assetType: 'Windows Desktop',
        manufacturer: i % 2 === 0 ? 'Lenovo' : 'Dell',
        model: i % 2 === 0 ? 'ThinkPad T14 Gen 4' : 'Latitude 5440',
        osOrFirmwareVersion: isWin10Soon ? 'Windows 10 Enterprise 22H2 (19045.5011)' : grp.os,
        site: grp.site,
        department: grp.dept,
        owner: `${grp.dept} End-User Pool`,
        environment: 'Corporate',
        criticality: grp.dept === 'Executive' || grp.dept === 'Finance' ? 'High' : 'Medium',
        ringId,
        maintenanceGroup: 'MG-CORP-WORKSTATIONS',
        lastDiscoveryAt: isUnreachable ? isoDaysAgo(5) : isStale ? isoDaysAgo(4) : isoDaysAgo(0, 1),
        lastCheckInAt: isUnreachable ? isoDaysAgo(5) : isStale ? isoDaysAgo(4) : isoDaysAgo(0, 1),
        lastScanAt: isUnreachable ? isoDaysAgo(6) : isStale ? isoDaysAgo(4) : isoDaysAgo(0, 2),
        lastSuccessfulUpdateAt: isUnreachable || isStale ? isoDaysAgo(35) : isoDaysAgo(5 + (wksCounter % 9)),
        connectionMethod: 'WMI / CIM',
        connectorId: connId,
        connectorHealth: isUnreachable ? 'Unreachable' : isStale ? 'Stale' : 'Healthy',
        discoveryError: isUnreachable
          ? 'Device offline or VPN tunnel disconnected during WMI poll'
          : isStale
            ? 'Last check-in exceeded 72h stale threshold (96h since heartbeat)'
            : null,
        supportStatus: isWin10Soon ? 'End of Support Soon' : 'Supported',
        eolDate: isWin10Soon ? '2025-10-14' : '2027-11-10',
        credentialRefId: 'cred-winrm-corp',
      });
      wksCounter++;
    }
  });

  // 8 Network Switches
  const switchSpecs: Array<{
    id: string;
    hostname: string;
    ip: string;
    site: string;
    model: string;
    mfg: string;
    fw: string;
    ring: string;
    crit: Asset['criticality'];
    health?: Asset['connectorHealth'];
    err?: string | null;
    support?: Asset['supportStatus'];
    eol?: string | null;
  }> = [
    { id: 'ast-sw-01', hostname: 'NYC-CORE-SW01', ip: '10.10.0.11', site: 'HQ-NYC', model: 'Catalyst 9500-48Y4C', mfg: 'Cisco', fw: 'IOS-XE 17.9.5', ring: 'ring-all', crit: 'Critical' },
    { id: 'ast-sw-02', hostname: 'NYC-CORE-SW02', ip: '10.10.0.12', site: 'HQ-NYC', model: 'Catalyst 9500-48Y4C', mfg: 'Cisco', fw: 'IOS-XE 17.9.5', ring: 'ring-all', crit: 'Critical' },
    { id: 'ast-sw-03', hostname: 'NYC-ACC-SW01', ip: '10.10.0.21', site: 'HQ-NYC', model: 'Catalyst 9300-48P', mfg: 'Cisco', fw: 'IOS-XE 17.9.5', ring: 'ring-broad', crit: 'High' },
    { id: 'ast-sw-04', hostname: 'NYC-ACC-SW02', ip: '10.10.0.22', site: 'HQ-NYC', model: 'Catalyst 9300-48P', mfg: 'Cisco', fw: 'IOS-XE 17.6.5', ring: 'ring-broad', crit: 'High' },
    { id: 'ast-sw-05', hostname: 'FRA-CORE-SW01', ip: '10.20.0.11', site: 'EU-FRA', model: 'Catalyst 9300-48UXM', mfg: 'Cisco', fw: 'IOS-XE 17.9.5', ring: 'ring-pilot', crit: 'High' },
    { id: 'ast-sw-06', hostname: 'FRA-ACC-SW01', ip: '10.20.0.21', site: 'EU-FRA', model: 'CX 6300M 48G', mfg: 'Aruba', fw: 'AOS-CX 10.13.1000', ring: 'ring-broad', crit: 'Medium' },
    { id: 'ast-sw-07', hostname: 'SEA-ACC-SW01', ip: '10.30.0.21', site: 'US-WEST', model: 'Catalyst 9300-24P', mfg: 'Cisco', fw: 'IOS-XE 17.9.5', ring: 'ring-pilot', crit: 'Medium' },
    {
      id: 'ast-sw-08',
      hostname: 'NYC-OLD-SW09',
      ip: '10.10.0.99',
      site: 'HQ-NYC',
      model: 'Catalyst 2960X-48FPS',
      mfg: 'Cisco',
      fw: 'IOS 15.2(7)E6',
      ring: 'ring-test',
      crit: 'Low',
      support: 'End of Life',
      eol: '2024-10-31',
    },
  ];
  switchSpecs.forEach((sw, idx) => {
    addAsset({
      id: sw.id,
      hostname: sw.hostname,
      ipAddresses: [sw.ip],
      macAddress: `A4:B2:39:11:${(20 + idx).toString(16).toUpperCase().padStart(2, '0')}:01`,
      serialNumber: `FCW251${800 + idx}GH`,
      assetType: 'Network Switch',
      manufacturer: sw.mfg,
      model: sw.model,
      osOrFirmwareVersion: sw.fw,
      site: sw.site,
      department: 'Network Engineering',
      owner: 'NetOps Team',
      environment: sw.ring === 'ring-test' ? 'Lab' : 'Production',
      criticality: sw.crit,
      ringId: sw.ring,
      maintenanceGroup: 'MG-NET-REDUNDANT-PAIR',
      lastDiscoveryAt: isoDaysAgo(0, 1),
      lastCheckInAt: isoDaysAgo(0, 1),
      lastScanAt: isoDaysAgo(0, 3),
      lastSuccessfulUpdateAt: isoDaysAgo(42 + idx * 4),
      connectionMethod: 'SNMPv3',
      connectorId: sw.site === 'EU-FRA' ? 'conn-fra' : sw.site === 'US-WEST' ? 'conn-sea' : 'conn-nyc',
      connectorHealth: sw.health ?? 'Healthy',
      discoveryError: sw.err ?? null,
      supportStatus: sw.support ?? 'Supported',
      eolDate: sw.eol ?? '2029-12-31',
      credentialRefId: 'cred-snmpv3-net',
    });
  });

  // 4 Firewalls & Routers
  const edgeSpecs: Array<{
    id: string;
    hostname: string;
    ip: string;
    site: string;
    type: AssetType;
    mfg: string;
    model: string;
    fw: string;
    ring: string;
  }> = [
    { id: 'ast-fw-01', hostname: 'NYC-FW-01', ip: '10.10.1.1', site: 'HQ-NYC', type: 'Firewall', mfg: 'Palo Alto Networks', model: 'PA-3220', fw: 'PAN-OS 11.1.4-h1', ring: 'ring-all' },
    { id: 'ast-fw-02', hostname: 'NYC-FW-02', ip: '10.10.1.2', site: 'HQ-NYC', type: 'Firewall', mfg: 'Palo Alto Networks', model: 'PA-3220', fw: 'PAN-OS 11.1.4-h1', ring: 'ring-pilot' },
    { id: 'ast-fw-03', hostname: 'FRA-FW-01', ip: '10.20.1.1', site: 'EU-FRA', type: 'Firewall', mfg: 'Fortinet', model: 'FortiGate 200F', fw: 'FortiOS 7.4.4', ring: 'ring-broad' },
    { id: 'ast-rtr-01', hostname: 'SEA-RTR-01', ip: '10.30.1.1', site: 'US-WEST', type: 'Router', mfg: 'Cisco', model: 'ISR 4431', fw: 'IOS-XE 17.9.5', ring: 'ring-broad' },
  ];
  edgeSpecs.forEach((ed, idx) => {
    addAsset({
      id: ed.id,
      hostname: ed.hostname,
      ipAddresses: [ed.ip],
      macAddress: `D8:9E:F3:02:0${idx}:44`,
      serialNumber: `PA-0129400${idx + 11}`,
      assetType: ed.type,
      manufacturer: ed.mfg,
      model: ed.model,
      osOrFirmwareVersion: ed.fw,
      site: ed.site,
      department: 'Perimeter Security',
      owner: 'SecOps & NetOps',
      environment: 'Production',
      criticality: 'Critical',
      ringId: ed.ring,
      maintenanceGroup: 'MG-EDGE-HA-PAIR',
      lastDiscoveryAt: isoDaysAgo(0, 1),
      lastCheckInAt: isoDaysAgo(0, 1),
      lastScanAt: isoDaysAgo(0, 2),
      lastSuccessfulUpdateAt: isoDaysAgo(24 + idx * 5),
      connectionMethod: 'SSH',
      connectorId: ed.site === 'EU-FRA' ? 'conn-fra' : ed.site === 'US-WEST' ? 'conn-sea' : 'conn-nyc',
      connectorHealth: 'Healthy',
      discoveryError: null,
      supportStatus: 'Supported',
      eolDate: '2029-06-30',
      credentialRefId: 'cred-ssh-net',
    });
  });

  // 4 Wireless Access Points
  const apSpecs = [
    { id: 'ast-ap-01', hostname: 'NYC-AP-101', ip: '10.10.50.101', site: 'HQ-NYC', mfg: 'Cisco', model: 'Catalyst 9130AXI', fw: '17.9.5', health: 'Healthy' as const, err: null },
    { id: 'ast-ap-02', hostname: 'NYC-AP-102', ip: '10.10.50.102', site: 'HQ-NYC', mfg: 'Cisco', model: 'Catalyst 9130AXI', fw: '17.9.5', health: 'Healthy' as const, err: null },
    { id: 'ast-ap-03', hostname: 'FRA-AP-201', ip: '10.20.50.201', site: 'EU-FRA', mfg: 'Aruba', model: 'AP-635', fw: 'AOS 10.6.0.2', health: 'Healthy' as const, err: null },
    {
      id: 'ast-ap-04',
      hostname: 'SEA-AP-301',
      ip: '10.30.50.301'.replace('301', '201'),
      site: 'US-WEST',
      mfg: 'Cisco',
      model: 'Catalyst 9130AXI',
      fw: '17.9.4',
      health: 'Unreachable' as const,
      err: 'SNMPv3 poll timeout on management VLAN 50 (PoE port link-down suspected)',
    },
  ];
  apSpecs.forEach((ap, idx) => {
    addAsset({
      id: ap.id,
      hostname: ap.hostname,
      ipAddresses: [ap.ip],
      macAddress: `70:69:5A:C2:1${idx}:88`,
      serialNumber: `KWC26110${idx + 10}`,
      assetType: 'Wireless AP',
      manufacturer: ap.mfg,
      model: ap.model,
      osOrFirmwareVersion: ap.fw,
      site: ap.site,
      department: 'Workplace Network',
      owner: 'NetOps Team',
      environment: 'Corporate',
      criticality: 'Medium',
      ringId: 'ring-broad',
      maintenanceGroup: 'MG-WIRELESS-AFTERHOURS',
      lastDiscoveryAt: ap.health === 'Unreachable' ? isoDaysAgo(3) : isoDaysAgo(0, 1),
      lastCheckInAt: ap.health === 'Unreachable' ? isoDaysAgo(3) : isoDaysAgo(0, 1),
      lastScanAt: ap.health === 'Unreachable' ? isoDaysAgo(4) : isoDaysAgo(0, 3),
      lastSuccessfulUpdateAt: isoDaysAgo(48),
      connectionMethod: 'SNMPv3',
      connectorId: ap.site === 'EU-FRA' ? 'conn-fra' : ap.site === 'US-WEST' ? 'conn-sea' : 'conn-nyc',
      connectorHealth: ap.health,
      discoveryError: ap.err,
      supportStatus: 'Supported',
      eolDate: '2030-03-31',
      credentialRefId: 'cred-snmpv3-net',
    });
  });

  // 4 Storage Arrays
  const storageSpecs = [
    { id: 'ast-san-01', hostname: 'NYC-SAN-01', ip: '10.10.3.11', site: 'HQ-NYC', mfg: 'NetApp', model: 'AFF A250', fw: 'ONTAP 9.14.1P6', ring: 'ring-all' },
    { id: 'ast-san-02', hostname: 'NYC-SAN-02', ip: '10.10.3.12', site: 'HQ-NYC', mfg: 'Dell', model: 'PowerStore 500T', fw: 'PowerStoreOS 3.6.1.0', ring: 'ring-pilot' },
    { id: 'ast-san-03', hostname: 'FRA-NAS-01', ip: '10.20.3.11', site: 'EU-FRA', mfg: 'NetApp', model: 'AFF A250', fw: 'ONTAP 9.14.1P6', ring: 'ring-broad' },
    { id: 'ast-san-04', hostname: 'CHI-DR-SAN-01', ip: '10.40.3.11', site: 'DR-CHI', mfg: 'NetApp', model: 'FAS2750', fw: 'ONTAP 9.13.1P9', ring: 'ring-test' },
  ];
  storageSpecs.forEach((st, idx) => {
    addAsset({
      id: st.id,
      hostname: st.hostname,
      ipAddresses: [st.ip],
      macAddress: `00:A0:98:77:0${idx}:C2`,
      serialNumber: `NTAP-952100${idx + 1}`,
      assetType: 'Storage Array',
      manufacturer: st.mfg,
      model: st.model,
      osOrFirmwareVersion: st.fw,
      site: st.site,
      department: 'Storage Infrastructure',
      owner: 'Storage Platform Team',
      environment: st.ring === 'ring-test' ? 'Staging' : 'Production',
      criticality: 'Critical',
      ringId: st.ring,
      maintenanceGroup: 'MG-STORAGE-NDU-CONTROLLERS',
      lastDiscoveryAt: isoDaysAgo(0, 1),
      lastCheckInAt: isoDaysAgo(0, 1),
      lastScanAt: isoDaysAgo(0, 2),
      lastSuccessfulUpdateAt: isoDaysAgo(55 + idx * 7),
      connectionMethod: 'Vendor REST API',
      connectorId: st.site === 'EU-FRA' ? 'conn-fra' : 'conn-nyc',
      connectorHealth: 'Healthy',
      discoveryError: null,
      supportStatus: 'Supported',
      eolDate: '2030-09-30',
      credentialRefId: 'cred-storage-api',
    });
  });

  // Ensure exactly 60 assets
  // 18 + 22 + 8 + 4 + 4 + 4 = 60

  // Installed software inventory for Windows hosts
  const installedSoftware: InstalledSoftware[] = [];
  let swSeq = 1;
  assets
    .filter((a) => a.assetType === 'Windows Server' || a.assetType === 'Windows Desktop')
    .forEach((a, idx) => {
      const chromeOutdated = idx % 2 === 0 || a.assetType === 'Windows Desktop';
      installedSoftware.push({
        id: `sw-${swSeq++}`,
        assetId: a.id,
        name: 'Google Chrome',
        vendor: 'Google LLC',
        version: chromeOutdated ? '131.0.6778.86' : '131.0.6778.140',
        installDate: '2026-11-12',
        source: 'WMI Win32_Product / Registry',
      });
      installedSoftware.push({
        id: `sw-${swSeq++}`,
        assetId: a.id,
        name: 'Microsoft Edge',
        vendor: 'Microsoft Corporation',
        version: idx % 3 === 0 ? '131.0.2903.63' : '131.0.2903.99',
        installDate: '2026-11-18',
        source: 'WMI Registry',
      });
      installedSoftware.push({
        id: `sw-${swSeq++}`,
        assetId: a.id,
        name: '7-Zip',
        vendor: 'Igor Pavlov',
        version: idx % 4 === 0 ? '24.07' : '24.09',
        installDate: '2026-10-05',
        source: 'WMI Registry',
      });
      if (a.assetType === 'Windows Server') {
        installedSoftware.push({
          id: `sw-${swSeq++}`,
          assetId: a.id,
          name: '.NET Hosting Bundle 8.0',
          vendor: 'Microsoft Corporation',
          version: idx % 3 === 0 ? '8.0.10' : '8.0.11',
          installDate: '2026-11-01',
          source: 'WMI Registry',
        });
      }
      if (a.department === 'Legal' || a.department === 'Finance') {
        installedSoftware.push({
          id: `sw-${swSeq++}`,
          assetId: a.id,
          name: 'Adobe Acrobat Reader',
          vendor: 'Adobe Inc.',
          version: '24.004.20243',
          installDate: '2026-10-20',
          source: 'WMI Registry',
        });
      }
    });

  // Unified Update Catalog
  const updates: UpdateItem[] = [
    {
      id: 'upd-win-kb5048667',
      externalId: 'KB5048667',
      title: '2026-12 Cumulative Security Update for Windows Server 2022',
      updateType: 'OS Patch',
      vendor: 'Microsoft',
      category: 'Security Updates',
      bulletinId: 'MSRC-2026-DEC-01',
      cves: ['CVE-2026-49102', 'CVE-2026-49118'],
      severity: 'Critical',
      cvssScore: 9.8,
      knownExploited: true,
      affectedProducts: ['Windows Server 2022 21H2'],
      targetVersion: '20348.2966',
      minRequiredVersion: '20348.169',
      intermediateReleases: [],
      releaseDate: isoDaysAgo(18),
      downloadSizeMb: 684,
      source: 'Microsoft Update',
      isSampleData: true,
      supersededBy: null,
      prerequisites: ['SSU-20348.2700'],
      rebootRequired: true,
      serviceDisruption: true,
      upgradePathNotes: 'Requires SSU 20348.2700 or later. Full OS reboot required for verification.',
      supportStatus: 'Supported',
      eolDate: '2031-10-14',
    },
    {
      id: 'upd-win11-kb5048685',
      externalId: 'KB5048685',
      title: '2026-12 Cumulative Update for Windows 11 Enterprise (23H2/24H2)',
      updateType: 'OS Patch',
      vendor: 'Microsoft',
      category: 'Security Updates',
      bulletinId: 'MSRC-2026-DEC-02',
      cves: ['CVE-2026-49102', 'CVE-2026-49144'],
      severity: 'Critical',
      cvssScore: 8.8,
      knownExploited: true,
      affectedProducts: ['Windows 11 Enterprise 23H2', 'Windows 11 Enterprise 24H2'],
      targetVersion: '22631.4602',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: isoDaysAgo(18),
      downloadSizeMb: 540,
      source: 'Microsoft Update',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: true,
      serviceDisruption: false,
      upgradePathNotes: 'Reboot required outside business hours.',
      supportStatus: 'Supported',
      eolDate: '2027-11-10',
    },
    {
      id: 'upd-win2019-kb5048661',
      externalId: 'KB5048661',
      title: '2026-12 Cumulative Update for Windows Server 2019',
      updateType: 'OS Patch',
      vendor: 'Microsoft',
      category: 'Security Updates',
      bulletinId: 'MSRC-2026-DEC-03',
      cves: ['CVE-2026-49102'],
      severity: 'Important',
      cvssScore: 7.8,
      knownExploited: false,
      affectedProducts: ['Windows Server 2019 1809'],
      targetVersion: '17763.6659',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: isoDaysAgo(18),
      downloadSizeMb: 492,
      source: 'Microsoft Update',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: true,
      serviceDisruption: true,
      upgradePathNotes: 'Standard cumulative update.',
      supportStatus: 'Extended Support',
      eolDate: '2029-01-09',
    },
    {
      id: 'upd-chrome-131',
      externalId: 'CHROME-131.0.6778.140',
      title: 'Google Chrome Enterprise Security Update (Zero-Day V8 Fix)',
      updateType: 'Application Update',
      vendor: 'Google LLC',
      category: 'Web Browsers',
      bulletinId: 'CHROME-ADV-2026-12',
      cves: ['CVE-2026-11409', 'CVE-2026-11412'],
      severity: 'Critical',
      cvssScore: 9.3,
      knownExploited: true,
      affectedProducts: ['Google Chrome < 131.0.6778.140'],
      targetVersion: '131.0.6778.140',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: isoDaysAgo(9),
      downloadSizeMb: 118,
      source: 'Vendor Catalog',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: 'Applies cleanly in background; active browser tabs reload on next launch.',
      supportStatus: 'Supported',
      eolDate: null,
    },
    {
      id: 'upd-edge-131',
      externalId: 'EDGE-131.0.2903.99',
      title: 'Microsoft Edge Stable Security Release',
      updateType: 'Application Update',
      vendor: 'Microsoft',
      category: 'Web Browsers',
      bulletinId: 'MSRC-EDGE-2026-12',
      cves: ['CVE-2026-11409'],
      severity: 'Important',
      cvssScore: 8.1,
      knownExploited: false,
      affectedProducts: ['Microsoft Edge < 131.0.2903.99'],
      targetVersion: '131.0.2903.99',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: isoDaysAgo(7),
      downloadSizeMb: 142,
      source: 'Microsoft Update',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: 'In-place MSI update.',
      supportStatus: 'Supported',
      eolDate: null,
    },
    {
      id: 'upd-7zip-2409',
      externalId: '7ZIP-24.09',
      title: '7-Zip Zstandard Decompression Heap Overflow Patch',
      updateType: 'Application Update',
      vendor: 'Igor Pavlov',
      category: 'Utilities',
      bulletinId: '7ZIP-SA-2026-02',
      cves: ['CVE-2026-31094'],
      severity: 'Important',
      cvssScore: 7.5,
      knownExploited: false,
      affectedProducts: ['7-Zip < 24.09'],
      targetVersion: '24.09',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: isoDaysAgo(22),
      downloadSizeMb: 2,
      source: 'Sample Catalog',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: 'Silent MSI replacement.',
      supportStatus: 'Supported',
      eolDate: null,
    },
    {
      id: 'upd-dotnet-8011',
      externalId: 'DOTNET-8.0.11',
      title: '.NET 8.0.11 Security & Runtime Hosting Bundle',
      updateType: 'Application Update',
      vendor: 'Microsoft',
      category: 'Runtimes',
      bulletinId: 'MSRC-DOTNET-2026-11',
      cves: ['CVE-2026-43480'],
      severity: 'Important',
      cvssScore: 7.4,
      knownExploited: false,
      affectedProducts: ['.NET Hosting Bundle < 8.0.11'],
      targetVersion: '8.0.11',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: isoDaysAgo(25),
      downloadSizeMb: 85,
      source: 'Microsoft Update',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: true,
      upgradePathNotes: 'Restarts IIS worker processes briefly.',
      supportStatus: 'Supported',
      eolDate: '2026-11-10',
    },
    {
      id: 'upd-dell-nic-drv',
      externalId: 'DELL-BNXT-22.8.1',
      title: 'Broadcom NetXtreme-E Windows Server Driver & Firmware Pack',
      updateType: 'Driver',
      vendor: 'Dell Technologies',
      category: 'Network Drivers',
      bulletinId: 'DSA-2026-412',
      cves: ['CVE-2026-38011'],
      severity: 'Moderate',
      cvssScore: 5.9,
      knownExploited: false,
      affectedProducts: ['PowerEdge R750', 'PowerEdge R750xs', 'PowerEdge R650'],
      targetVersion: '22.8.1',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: isoDaysAgo(14),
      downloadSizeMb: 64,
      source: 'Vendor Catalog',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: true,
      serviceDisruption: true,
      upgradePathNotes: 'Brief NIC link reset during driver bind; drain Hyper-V live guests first.',
      supportStatus: 'Supported',
      eolDate: null,
    },
    {
      id: 'upd-cisco-iosxe-1795',
      externalId: 'IOSXE-17.9.5',
      title: 'Cisco Catalyst 9300/9500 IOS-XE 17.9.5 Intermediate Maintenance Release',
      updateType: 'Firmware',
      vendor: 'Cisco',
      category: 'Switch Firmware',
      bulletinId: 'cisco-sa-iosxe-2026-09',
      cves: ['CVE-2026-20118'],
      severity: 'Important',
      cvssScore: 7.2,
      knownExploited: false,
      affectedProducts: ['Catalyst 9300-48P', 'Catalyst 9500-48Y4C'],
      targetVersion: 'IOS-XE 17.9.5',
      minRequiredVersion: 'IOS-XE 17.6.1',
      intermediateReleases: [],
      releaseDate: isoDaysAgo(60),
      downloadSizeMb: 980,
      source: 'Vendor Catalog',
      isSampleData: true,
      supersededBy: 'IOSXE-17.12.4',
      prerequisites: [],
      rebootRequired: true,
      serviceDisruption: true,
      upgradePathNotes: 'Required intermediate release before jumping from 17.6.x to 17.12.4.',
      supportStatus: 'Supported',
      eolDate: '2028-04-30',
    },
    {
      id: 'upd-cisco-iosxe-17124',
      externalId: 'IOSXE-17.12.4',
      title: 'Cisco IOS-XE 17.12.4 Security Firmware Release (WebUI & SNMPv3 Hardening)',
      updateType: 'Firmware',
      vendor: 'Cisco',
      category: 'Switch & Router Firmware',
      bulletinId: 'cisco-sa-iosxe-webui-2026-11',
      cves: ['CVE-2026-20401', 'CVE-2026-20409'],
      severity: 'Critical',
      cvssScore: 9.1,
      knownExploited: true,
      affectedProducts: ['Catalyst 9300-48P', 'Catalyst 9300-48UXM', 'Catalyst 9300-24P', 'Catalyst 9500-48Y4C', 'ISR 4431'],
      targetVersion: 'IOS-XE 17.12.4',
      minRequiredVersion: 'IOS-XE 17.9.5',
      intermediateReleases: ['IOSXE-17.9.5'],
      releaseDate: isoDaysAgo(14),
      downloadSizeMb: 1120,
      source: 'Vendor Catalog',
      isSampleData: true,
      supersededBy: null,
      prerequisites: ['IOSXE-17.9.5'],
      rebootRequired: true,
      serviceDisruption: true,
      upgradePathNotes: 'Devices on 17.6.x MUST install intermediate IOS-XE 17.9.5 first. Pre-change running-config backup mandatory.',
      supportStatus: 'Supported',
      eolDate: '2029-12-31',
    },
    {
      id: 'upd-panos-1115',
      externalId: 'PANOS-11.1.5-h2',
      title: 'Palo Alto PAN-OS 11.1.5-h2 Critical Management Plane Security Release',
      updateType: 'Firmware',
      vendor: 'Palo Alto Networks',
      category: 'Firewall Firmware',
      bulletinId: 'PAN-SA-2026-0018',
      cves: ['CVE-2026-0012'],
      severity: 'Critical',
      cvssScore: 9.4,
      knownExploited: true,
      affectedProducts: ['PA-3220'],
      targetVersion: 'PAN-OS 11.1.5-h2',
      minRequiredVersion: 'PAN-OS 11.1.0',
      intermediateReleases: [],
      releaseDate: isoDaysAgo(11),
      downloadSizeMb: 860,
      source: 'Vendor Catalog',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: true,
      serviceDisruption: true,
      upgradePathNotes: 'Upgrade passive HA peer first, validate session sync, failover, then upgrade primary peer.',
      supportStatus: 'Supported',
      eolDate: '2028-11-01',
    },
    {
      id: 'upd-netapp-ontap-915',
      externalId: 'ONTAP-9.15.1P3',
      title: 'NetApp ONTAP 9.15.1P3 Non-Disruptive Storage Controller Firmware',
      updateType: 'Firmware',
      vendor: 'NetApp',
      category: 'Storage Firmware',
      bulletinId: 'NTAP-20261119-0004',
      cves: ['CVE-2026-39901'],
      severity: 'Important',
      cvssScore: 7.9,
      knownExploited: false,
      affectedProducts: ['AFF A250', 'FAS2750'],
      targetVersion: 'ONTAP 9.15.1P3',
      minRequiredVersion: 'ONTAP 9.13.1',
      intermediateReleases: [],
      releaseDate: isoDaysAgo(20),
      downloadSizeMb: 2450,
      source: 'Vendor Catalog',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: 'Automated NDU controller takeover/giveback. Requires verified cluster config backup.',
      supportStatus: 'Supported',
      eolDate: '2029-05-30',
    },
    {
      id: 'upd-dell-powerstore-40',
      externalId: 'POWERSTORE-4.0.1.0',
      title: 'Dell PowerStoreOS 4.0.1.0 Firmware & NVMe Controller Update',
      updateType: 'Firmware',
      vendor: 'Dell Technologies',
      category: 'Storage Firmware',
      bulletinId: 'DSA-2026-390',
      cves: ['CVE-2026-35012'],
      severity: 'Important',
      cvssScore: 7.1,
      knownExploited: false,
      affectedProducts: ['PowerStore 500T'],
      targetVersion: 'PowerStoreOS 4.0.1.0',
      minRequiredVersion: 'PowerStoreOS 3.5.0.0',
      intermediateReleases: [],
      releaseDate: isoDaysAgo(16),
      downloadSizeMb: 3120,
      source: 'Vendor Catalog',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: 'Pre-upgrade health check (PUHC) + config backup required.',
      supportStatus: 'Supported',
      eolDate: '2030-01-31',
    },
    {
      id: 'upd-net-cfg-backup',
      externalId: 'CFG-BACKUP-POLICY-2026',
      title: 'Pre-Change Running Configuration & HA State Backup Baseline',
      updateType: 'Config Backup',
      vendor: 'PatchPilot Governance',
      category: 'Configuration Backup',
      bulletinId: 'PP-POL-CFG-01',
      cves: [],
      severity: 'Moderate',
      cvssScore: 0,
      knownExploited: false,
      affectedProducts: ['Network Switch', 'Firewall', 'Router', 'Storage Array'],
      targetVersion: 'Verified < 7d',
      minRequiredVersion: null,
      intermediateReleases: [],
      releaseDate: isoDaysAgo(30),
      downloadSizeMb: 1,
      source: 'Sample Catalog',
      isSampleData: true,
      supersededBy: null,
      prerequisites: [],
      rebootRequired: false,
      serviceDisruption: false,
      upgradePathNotes: 'Required before any network or storage firmware rollout.',
      supportStatus: 'Supported',
      eolDate: null,
    },
  ];

  // Exclusions
  const exclusions: Exclusion[] = [
    {
      id: 'exc-01',
      assetId: 'ast-srv-18', // NYC-LEGACY-01 (Win 2012 R2 EOL)
      updateId: 'upd-win-kb5048667',
      reason: 'Legacy Finance payroll archive scheduled for decommission Q1 2027; isolated VLAN with host firewall compensating controls.',
      owner: 'Finance IT Lead (R. Kapoor)',
      approvedBy: 'Priya Nair (Approver)',
      createdAt: isoDaysAgo(12),
      expiresAt: isoDaysFromNow(60),
      active: true,
    },
    {
      id: 'exc-02',
      assetId: 'ast-srv-03', // NYC-SQL-01
      updateId: 'upd-dotnet-8011',
      reason: 'SQL Server host does not run public IIS workloads; held until next quarterly SQL cluster failover window.',
      owner: 'DBA Platform Team',
      approvedBy: 'Elena Vance (Administrator)',
      createdAt: isoDaysAgo(8),
      expiresAt: isoDaysFromNow(22),
      active: true,
    },
  ];

  // Configuration backups for network & storage devices (deliberately omit NYC-ACC-SW02 & FRA-CORE-SW01 so backup gating is testable!)
  const configurationBackups: ConfigurationBackup[] = [
    {
      id: 'bak-01',
      assetId: 'ast-sw-01',
      createdAt: isoDaysAgo(1),
      sizeKb: 142,
      checksumSha256: '8f4a21c9d0e112b3897a440c1f6e2049c5a9987a2e1d3055f7120e310c4a9b11',
      configSummary: 'Catalyst 9500 running-config + BGP/OSPF + VTP state',
      triggeredBy: 'Scheduled Daily Policy',
      status: 'Verified',
      isSimulated: true,
    },
    {
      id: 'bak-02',
      assetId: 'ast-sw-02',
      createdAt: isoDaysAgo(1),
      sizeKb: 144,
      checksumSha256: '3c19b8e4f0021c8819a2d5e7f1230445990ab12cd34ef56ab78cd90ef12ab345',
      configSummary: 'Catalyst 9500 running-config + StackWise Virtual state',
      triggeredBy: 'Scheduled Daily Policy',
      status: 'Verified',
      isSimulated: true,
    },
    {
      id: 'bak-03',
      assetId: 'ast-sw-03',
      createdAt: isoDaysAgo(2),
      sizeKb: 118,
      checksumSha256: '7120a9c8e12b33d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8',
      configSummary: 'Catalyst 9300 running-config + dot1x port templates',
      triggeredBy: 'Marcus Chen',
      status: 'Verified',
      isSimulated: true,
    },
    {
      id: 'bak-04',
      assetId: 'ast-fw-01',
      createdAt: isoDaysAgo(1),
      sizeKb: 428,
      checksumSha256: '9b22e8c4d1a05f6e7d8c9b0a1f2e3d4c5b6a79887766554433221100ffeeddcc',
      configSummary: 'PAN-OS XML device-state + HA cluster config export',
      triggeredBy: 'Scheduled Daily Policy',
      status: 'Verified',
      isSimulated: true,
    },
    {
      id: 'bak-05',
      assetId: 'ast-san-01',
      createdAt: isoDaysAgo(2),
      sizeKb: 860,
      checksumSha256: '4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e',
      configSummary: 'ONTAP cluster backup + LIF/SnapMirror configuration',
      triggeredBy: 'Scheduled Daily Policy',
      status: 'Verified',
      isSimulated: true,
    },
  ];

  // Build Assessment & Compliance Matrix (asset_updates)
  const assetUpdates: AssetUpdate[] = [];
  let auSeq = 1;

  const pushAU = (
    assetId: string,
    updateId: string,
    status: AssetUpdateStatus,
    evidence: string,
    detectedVersion: string | null,
    targetVersion: string | null,
    assessedDaysAgo: number | null,
    verifiedDaysAgo: number | null,
    exclusionId: string | null = null
  ) => {
    assetUpdates.push({
      id: `au-${String(auSeq++).padStart(4, '0')}`,
      assetId,
      updateId,
      status,
      evidence,
      detectedVersion,
      targetVersion,
      assessedAt: assessedDaysAgo !== null ? isoDaysAgo(assessedDaysAgo) : null,
      updatedAt: isoDaysAgo(assessedDaysAgo ?? 1),
      verifiedAt: verifiedDaysAgo !== null ? isoDaysAgo(verifiedDaysAgo) : null,
      exclusionId,
    });
  };

  for (const a of assets) {
    const isUnreachableOrStale = a.connectorHealth === 'Unreachable' || a.connectorHealth === 'Stale';

    // Windows Server 2022 Cumulative Update
    if (a.assetType === 'Windows Server' && a.osOrFirmwareVersion.includes('2022')) {
      if (a.ringId === 'ring-test') {
        pushAU(a.id, 'upd-win-kb5048667', 'Compliant', '[Simulated] Verified KB5048667 (20348.2966) via WMI QuickFixEngineering', '20348.2966', '20348.2966', 1, 1);
      } else if (a.ringId === 'ring-pilot') {
        // Pilot ring is partially verified & ready for promotion to Broad
        if (a.hostname === 'NYC-DC-02') {
          pushAU(a.id, 'upd-win-kb5048667', 'Compliant', '[Simulated] Verified KB5048667 (20348.2966) post-reboot scan', '20348.2966', '20348.2966', 2, 2);
        } else {
          pushAU(a.id, 'upd-win-kb5048667', 'Pending', '[Simulated] Missing KB5048667; current build 20348.2849', '20348.2849', '20348.2966', 1, null);
        }
      } else {
        pushAU(a.id, 'upd-win-kb5048667', 'Pending', '[Simulated] Missing KB5048667; current build 20348.2849', '20348.2849', '20348.2966', 1, null);
      }
    }

    // Windows Server 2019 Update
    if (a.assetType === 'Windows Server' && a.osOrFirmwareVersion.includes('2019')) {
      if (isUnreachableOrStale) {
        pushAU(a.id, 'upd-win2019-kb5048661', 'Not assessed', `Host ${a.connectorHealth}: ${a.discoveryError}`, a.osOrFirmwareVersion, '17763.6659', null, null);
      } else if (a.hostname === 'FRA-FILE-01') {
        pushAU(a.id, 'upd-win2019-kb5048661', 'Reboot required', '[Simulated] Staged KB5048661; awaiting reboot & post-reboot verification scan', '17763.6414', '17763.6659', 1, null);
      } else {
        pushAU(a.id, 'upd-win2019-kb5048661', 'Pending', '[Simulated] Missing KB5048661; current build 17763.6414', '17763.6414', '17763.6659', 1, null);
      }
    }

    // Windows Server 2012 R2 EOL excluded item
    if (a.id === 'ast-srv-18') {
      pushAU(a.id, 'upd-win-kb5048667', 'Excluded', 'Excluded via exc-01: Legacy OS EOL compensating controls active', '9600', '20348.2966', 12, null, 'exc-01');
    }

    // Windows 11 Cumulative Update
    if (a.assetType === 'Windows Desktop' && a.osOrFirmwareVersion.includes('Windows 11')) {
      if (isUnreachableOrStale) {
        pushAU(a.id, 'upd-win11-kb5048685', 'Not assessed', `Device ${a.connectorHealth}: ${a.discoveryError}`, null, '22631.4602', null, null);
      } else if (a.ringId === 'ring-test' || a.hostname.endsWith('01') || a.hostname.endsWith('02')) {
        pushAU(a.id, 'upd-win11-kb5048685', 'Compliant', '[Simulated] Post-reboot scan confirmed build 22631.4602', '22631.4602', '22631.4602', 2, 2);
      } else if (a.hostname === 'FIN-WKS-04') {
        pushAU(a.id, 'upd-win11-kb5048685', 'Failed', '[Simulated] Error 0x800f0922: insufficient EFI partition space', '22631.4460', '22631.4602', 1, null);
      } else {
        pushAU(a.id, 'upd-win11-kb5048685', 'Pending', '[Simulated] Missing KB5048685', '22631.4460', '22631.4602', 1, null);
      }
    }

    // Software updates for Windows machines
    const hostSoftware = installedSoftware.filter((sw) => sw.assetId === a.id);
    const chrome = hostSoftware.find((sw) => sw.name === 'Google Chrome');
    if (chrome) {
      if (isUnreachableOrStale) {
        pushAU(a.id, 'upd-chrome-131', 'Not assessed', `Unable to verify Chrome version (${a.connectorHealth})`, chrome.version, '131.0.6778.140', null, null);
      } else if (chrome.version === '131.0.6778.140') {
        pushAU(a.id, 'upd-chrome-131', 'Compliant', '[Simulated] Registry version 131.0.6778.140 verified', chrome.version, '131.0.6778.140', 1, 1);
      } else {
        pushAU(a.id, 'upd-chrome-131', 'Pending', `[Simulated] Outdated Chrome ${chrome.version} detected; CVE-2026-11409 exposed`, chrome.version, '131.0.6778.140', 1, null);
      }
    }

    const edge = hostSoftware.find((sw) => sw.name === 'Microsoft Edge');
    if (edge) {
      if (isUnreachableOrStale) {
        pushAU(a.id, 'upd-edge-131', 'Not assessed', `Device ${a.connectorHealth}`, edge.version, '131.0.2903.99', null, null);
      } else if (edge.version === '131.0.2903.99') {
        pushAU(a.id, 'upd-edge-131', 'Compliant', '[Simulated] Edge 131.0.2903.99 verified', edge.version, '131.0.2903.99', 1, 1);
      } else {
        pushAU(a.id, 'upd-edge-131', 'Pending', `[Simulated] Edge ${edge.version} requires update`, edge.version, '131.0.2903.99', 1, null);
      }
    }

    const sevenZip = hostSoftware.find((sw) => sw.name === '7-Zip');
    if (sevenZip && !isUnreachableOrStale) {
      pushAU(
        a.id,
        'upd-7zip-2409',
        sevenZip.version === '24.09' ? 'Compliant' : 'Pending',
        sevenZip.version === '24.09' ? '[Simulated] 7-Zip 24.09 verified' : `[Simulated] Outdated 7-Zip ${sevenZip.version}`,
        sevenZip.version,
        '24.09',
        1,
        sevenZip.version === '24.09' ? 1 : null
      );
    }

    const dotnet = hostSoftware.find((sw) => sw.name.includes('.NET'));
    if (dotnet && !isUnreachableOrStale) {
      if (a.id === 'ast-srv-03') {
        pushAU(a.id, 'upd-dotnet-8011', 'Excluded', 'Excluded via exc-02 until SQL failover window', dotnet.version, '8.0.11', 8, null, 'exc-02');
      } else {
        pushAU(
          a.id,
          'upd-dotnet-8011',
          dotnet.version === '8.0.11' ? 'Compliant' : 'Pending',
          dotnet.version === '8.0.11' ? '[Simulated] .NET 8.0.11 verified' : `[Simulated] Outdated .NET ${dotnet.version}`,
          dotnet.version,
          '8.0.11',
          2,
          dotnet.version === '8.0.11' ? 2 : null
        );
      }
    }

    // Dell NIC Driver
    if (a.manufacturer === 'Dell' && a.assetType === 'Windows Server') {
      pushAU(
        a.id,
        'upd-dell-nic-drv',
        a.ringId === 'ring-test' ? 'Compliant' : 'Pending',
        a.ringId === 'ring-test' ? '[Simulated] Broadcom driver 22.8.1 verified' : '[Simulated] Running Broadcom 22.4.0',
        a.ringId === 'ring-test' ? '22.8.1' : '22.4.0',
        '22.8.1',
        3,
        a.ringId === 'ring-test' ? 3 : null
      );
    }

    // Cisco IOS-XE Firmware
    if (a.manufacturer === 'Cisco' && (a.assetType === 'Network Switch' || a.assetType === 'Router') && a.supportStatus === 'Supported') {
      if (a.osOrFirmwareVersion === 'IOS-XE 17.6.5') {
        pushAU(a.id, 'upd-cisco-iosxe-1795', 'Pending', '[Simulated] Intermediate 17.9.5 required before 17.12.4', a.osOrFirmwareVersion, 'IOS-XE 17.9.5', 1, null);
        pushAU(a.id, 'upd-cisco-iosxe-17124', 'Pending', '[Simulated] Blocked by prerequisite IOSXE-17.9.5', a.osOrFirmwareVersion, 'IOS-XE 17.12.4', 1, null);
      } else {
        pushAU(a.id, 'upd-cisco-iosxe-1795', 'Compliant', '[Simulated] Running IOS-XE 17.9.5 prerequisite', a.osOrFirmwareVersion, 'IOS-XE 17.9.5', 10, 10);
        pushAU(a.id, 'upd-cisco-iosxe-17124', 'Pending', '[Simulated] Available critical security firmware 17.12.4 (CVE-2026-20401)', a.osOrFirmwareVersion, 'IOS-XE 17.12.4', 1, null);
      }
    }

    // Palo Alto Firewall
    if (a.model === 'PA-3220') {
      pushAU(
        a.id,
        'upd-panos-1115',
        a.hostname === 'NYC-FW-02' ? 'Approved' : 'Pending',
        '[Simulated] Running PAN-OS 11.1.4-h1; 11.1.5-h2 available',
        a.osOrFirmwareVersion,
        'PAN-OS 11.1.5-h2',
        1,
        null
      );
    }

    // Storage Arrays
    if (a.assetType === 'Storage Array' && a.manufacturer === 'NetApp') {
      pushAU(a.id, 'upd-netapp-ontap-915', 'Pending', `[Simulated] Running ${a.osOrFirmwareVersion}; ONTAP 9.15.1P3 available`, a.osOrFirmwareVersion, 'ONTAP 9.15.1P3', 2, null);
    }
    if (a.assetType === 'Storage Array' && a.manufacturer === 'Dell') {
      pushAU(a.id, 'upd-dell-powerstore-40', 'Pending', `[Simulated] Running ${a.osOrFirmwareVersion}; PowerStoreOS 4.0.1.0 available`, a.osOrFirmwareVersion, 'PowerStoreOS 4.0.1.0', 2, null);
    }

    // Config Backup baseline for Network & Storage
    if (['Network Switch', 'Firewall', 'Router', 'Storage Array'].includes(a.assetType)) {
      const hasBak = configurationBackups.some((b) => b.assetId === a.id && b.status === 'Verified');
      pushAU(
        a.id,
        'upd-net-cfg-backup',
        hasBak ? 'Compliant' : 'Pending',
        hasBak ? '[Simulated] Verified SHA-256 config backup within 48h' : 'No recent verified configuration backup found',
        hasBak ? 'Verified < 48h' : 'Missing',
        'Verified < 7d',
        1,
        hasBak ? 1 : null
      );
    }
  }

  // Ring Memberships
  const ringMembers: RingMember[] = assets.map((a, idx) => ({
    id: `rm-${idx + 1}`,
    ringId: a.ringId,
    assetId: a.id,
    assignedBy: 'Rule',
    assignedAt: isoDaysAgo(30),
  }));

  // Maintenance Windows
  const maintenanceWindows: MaintenanceWindow[] = [
    {
      id: 'mw-prod-sun',
      name: 'Production Windows Sunday Window',
      assetGroup: 'MG-PROD-SERVERS-SUN',
      recurrence: 'Weekly',
      dayOfWeek: 'Sunday',
      startTime: '01:00',
      endTime: '05:00',
      nextRunAt: isoDaysFromNow(3),
      timezone: 'America/New_York',
      blackoutDates: ['2026-12-24', '2026-12-25', '2026-12-31', '2027-01-01'],
      maxConcurrentJobs: 6,
      preHealthChecks: ['AD replication healthy', 'Cluster quorum online', 'Free disk >= 15%'],
      postHealthChecks: ['WUA scan verified', 'Core Windows services running', 'RPC/SMB responsive'],
      failureThresholdPercent: 20,
      rebootCoordination: 'Cluster-Aware',
      sequencingStrategy: 'Rolling',
      active: true,
    },
    {
      id: 'mw-corp-wks',
      name: 'Corporate Workstations Nightly Window',
      assetGroup: 'MG-CORP-WORKSTATIONS',
      recurrence: 'Weekly',
      dayOfWeek: 'Wednesday',
      startTime: '22:00',
      endTime: '04:00',
      nextRunAt: isoDaysFromNow(1),
      timezone: 'America/New_York',
      blackoutDates: ['2026-12-25', '2027-01-01'],
      maxConcurrentJobs: 20,
      preHealthChecks: ['AC power connected or battery > 40%', 'VPN/LAN reachable'],
      postHealthChecks: ['Post-reboot WMI software & build scan'],
      failureThresholdPercent: 25,
      rebootCoordination: 'Staggered',
      sequencingStrategy: 'Parallel',
      active: true,
    },
    {
      id: 'mw-net-pair',
      name: 'Network Redundant-Pair Change Window',
      assetGroup: 'MG-NET-REDUNDANT-PAIR',
      recurrence: 'Weekly',
      dayOfWeek: 'Saturday',
      startTime: '02:00',
      endTime: '05:30',
      nextRunAt: isoDaysFromNow(2),
      timezone: 'America/New_York',
      blackoutDates: ['2026-12-24', '2026-12-25', '2026-12-31'],
      maxConcurrentJobs: 2,
      preHealthChecks: ['Verified config backup < 7d', 'HSRP/VRRP peer active', 'Flash space >= 1.5 GB'],
      postHealthChecks: ['SNMPv3 sysDescr version check', 'BGP/OSPF neighbor adjacency restored', 'Zero interface CRC errors'],
      failureThresholdPercent: 15,
      rebootCoordination: 'Staggered',
      sequencingStrategy: 'Redundant-Pair',
      active: true,
    },
    {
      id: 'mw-storage-ndu',
      name: 'Storage NDU Controller Sequencing Window',
      assetGroup: 'MG-STORAGE-NDU-CONTROLLERS',
      recurrence: 'Monthly',
      dayOfWeek: 'Sunday',
      startTime: '00:30',
      endTime: '06:00',
      nextRunAt: isoDaysFromNow(6),
      timezone: 'America/New_York',
      blackoutDates: ['2026-12-31'],
      maxConcurrentJobs: 1,
      preHealthChecks: ['HA interconnect healthy', 'No aggregate rebuilds', 'Cluster config backup verified'],
      postHealthChecks: ['Multipath I/O all paths active', 'Controller firmware parity check'],
      failureThresholdPercent: 10,
      rebootCoordination: 'Suppress',
      sequencingStrategy: 'Controller-Failover',
      active: true,
    },
  ];

  // Historical & Active/Failed Deployments so Dashboard immediately shows real operational state
  const deployments: Deployment[] = [
    {
      id: 'dep-failed-01',
      name: 'Win11 KB5048685 Pilot Wave #1',
      updateId: 'upd-win11-kb5048685',
      ringId: 'ring-pilot',
      maintenanceWindowId: 'mw-corp-wks',
      status: 'Partially Completed',
      requestedByUserId: 'usr-operator',
      requestedByName: 'Marcus Chen',
      outsideWindowOverride: false,
      overrideReason: null,
      requirePreBackup: false,
      adapterMode: 'Simulated',
      isSimulated: true,
      createdAt: isoDaysAgo(2, 5),
      startedAt: isoDaysAgo(2, 4),
      completedAt: isoDaysAgo(2, 3),
      failureCount: 1,
      successCount: 2,
      pausedReason: 'Target FIN-WKS-04 failed EFI partition space pre-check; 1 target unreachable (ENG-LAP-06).',
      rollbackPlan: 'Automatic wusa.exe /uninstall on CBS failure; preserve prior LKG snapshot.',
      validationSummary: '2/4 targets verified Compliant post-reboot; 1 Failed; 1 Unreachable.',
    },
    {
      id: 'dep-paused-02',
      name: 'PAN-OS 11.1.5-h2 Passive Firewall Rollout',
      updateId: 'upd-panos-1115',
      ringId: 'ring-pilot',
      maintenanceWindowId: 'mw-net-pair',
      status: 'Paused',
      requestedByUserId: 'usr-operator',
      requestedByName: 'Marcus Chen',
      outsideWindowOverride: false,
      overrideReason: null,
      requirePreBackup: true,
      adapterMode: 'Simulated',
      isSimulated: true,
      createdAt: isoDaysAgo(1, 2),
      startedAt: null,
      completedAt: null,
      failureCount: 0,
      successCount: 0,
      pausedReason: 'Awaiting second independent Approver sign-off for Critical Production Firewall firmware.',
      rollbackPlan: 'Boot secondary partition PAN-OS 11.1.4-h1 and restore XML device-state backup.',
      validationSummary: 'Pre-change config backup verified; 1/2 required approvals collected.',
    },
    {
      id: 'dep-complete-03',
      name: 'Test Ring KB5048667 Validation',
      updateId: 'upd-win-kb5048667',
      ringId: 'ring-test',
      maintenanceWindowId: 'mw-prod-sun',
      status: 'Completed',
      requestedByUserId: 'usr-operator',
      requestedByName: 'Marcus Chen',
      outsideWindowOverride: false,
      overrideReason: null,
      requirePreBackup: false,
      adapterMode: 'Simulated',
      isSimulated: true,
      createdAt: isoDaysAgo(3),
      startedAt: isoDaysAgo(3),
      completedAt: isoDaysAgo(3),
      failureCount: 0,
      successCount: 2,
      pausedReason: null,
      rollbackPlan: 'Revert VMware snapshot or uninstall KB5048667.',
      validationSummary: '100% Test ring targets verified Compliant post-reboot.',
    },
  ];

  const deploymentTargets: DeploymentTarget[] = [
    {
      id: 'dt-01',
      deploymentId: 'dep-failed-01',
      assetId: 'ast-wks-01',
      status: 'Succeeded',
      progressPercent: 100,
      preBackupId: null,
      attempts: 1,
      lastError: null,
      verifiedByScanAt: isoDaysAgo(2, 3),
      isSimulated: true,
    },
    {
      id: 'dt-02',
      deploymentId: 'dep-failed-01',
      assetId: 'ast-wks-02',
      status: 'Succeeded',
      progressPercent: 100,
      preBackupId: null,
      attempts: 1,
      lastError: null,
      verifiedByScanAt: isoDaysAgo(2, 3),
      isSimulated: true,
    },
    {
      id: 'dt-03',
      deploymentId: 'dep-failed-01',
      assetId: 'ast-wks-04',
      status: 'Failed',
      progressPercent: 40,
      preBackupId: null,
      attempts: 3,
      lastError: '[Simulated] Error 0x800f0922: CBS_E_INSTALLERS_FAILED — insufficient EFI system partition free space (14 MB free, 50 MB required)',
      verifiedByScanAt: null,
      isSimulated: true,
    },
    {
      id: 'dt-04',
      deploymentId: 'dep-failed-01',
      assetId: 'ast-wks-12',
      status: 'Skipped',
      progressPercent: 0,
      preBackupId: null,
      attempts: 0,
      lastError: 'Device stale/unreachable > 72h; excluded from compliance count',
      verifiedByScanAt: null,
      isSimulated: true,
    },
    {
      id: 'dt-05',
      deploymentId: 'dep-paused-02',
      assetId: 'ast-fw-02',
      status: 'Queued',
      progressPercent: 0,
      preBackupId: 'bak-04',
      attempts: 0,
      lastError: null,
      verifiedByScanAt: null,
      isSimulated: true,
    },
    {
      id: 'dt-06',
      deploymentId: 'dep-complete-03',
      assetId: 'ast-srv-06',
      status: 'Succeeded',
      progressPercent: 100,
      preBackupId: null,
      attempts: 1,
      lastError: null,
      verifiedByScanAt: isoDaysAgo(3),
      isSimulated: true,
    },
    {
      id: 'dt-07',
      deploymentId: 'dep-complete-03',
      assetId: 'ast-srv-10',
      status: 'Succeeded',
      progressPercent: 100,
      preBackupId: null,
      attempts: 1,
      lastError: null,
      verifiedByScanAt: isoDaysAgo(3),
      isSimulated: true,
    },
  ];

  // Approvals (one pending dual-approval, one completed historical approval)
  const approvals: ApprovalRequest[] = [
    {
      id: 'apr-01',
      deploymentId: 'dep-paused-02',
      updateId: 'upd-panos-1115',
      targetCount: 1,
      riskLevel: 'Critical Production',
      requiredApprovals: 2,
      status: 'Pending',
      requestedByUserId: 'usr-operator',
      requestedByName: 'Marcus Chen',
      requestedAt: isoDaysAgo(1, 2),
      proposedTargetsSummary: 'NYC-FW-02 (PA-3220, Production Perimeter, Pilot Ring)',
      maintenanceWindowSummary: 'Network Redundant-Pair Change Window (Sat 02:00-05:30 EST)',
      rollbackPlan: 'Boot secondary partition PAN-OS 11.1.4-h1 and restore XML device-state backup (bak-04).',
      validationResults: 'Pre-change config backup verified; passive HA peer check passed. Requires 2nd independent approver.',
      decisions: [
        {
          approverUserId: 'usr-approver',
          approverName: 'Priya Nair',
          approverRole: 'Approver',
          decision: 'Approved',
          comment: 'HA passive node upgrade path validated; awaiting second independent sign-off.',
          decidedAt: isoDaysAgo(1, 1),
        },
      ],
    },
    {
      id: 'apr-02',
      deploymentId: 'dep-complete-03',
      updateId: 'upd-win-kb5048667',
      targetCount: 2,
      riskLevel: 'High-Risk',
      requiredApprovals: 1,
      status: 'Approved',
      requestedByUserId: 'usr-operator',
      requestedByName: 'Marcus Chen',
      requestedAt: isoDaysAgo(3, 4),
      proposedTargetsSummary: 'NYC-APP-02, NYC-HV-02 (Test Ring)',
      maintenanceWindowSummary: 'Production Windows Sunday Window',
      rollbackPlan: 'Revert VMware snapshot or uninstall KB5048667.',
      validationResults: 'SSU prerequisite satisfied; no unreachable targets in Test ring.',
      decisions: [
        {
          approverUserId: 'usr-approver',
          approverName: 'Priya Nair',
          approverRole: 'Approver',
          decision: 'Approved',
          comment: 'Approved for Test ring validation.',
          decidedAt: isoDaysAgo(3, 3),
        },
      ],
    },
  ];

  // Jobs & Job Events
  const jobs: Job[] = [
    {
      id: 'job-01',
      deploymentId: 'dep-failed-01',
      connectorId: 'conn-nyc',
      jobType: 'Deployment',
      state: 'Partially Completed',
      idempotencyKey: 'idem-dep-failed-01',
      attempts: 3,
      maxRetries: 3,
      timeoutSeconds: 900,
      createdAt: isoDaysAgo(2, 5),
      updatedAt: isoDaysAgo(2, 3),
    },
    {
      id: 'job-02',
      deploymentId: 'dep-complete-03',
      connectorId: 'conn-nyc',
      jobType: 'Verification',
      state: 'Completed',
      idempotencyKey: 'idem-dep-complete-03',
      attempts: 1,
      maxRetries: 3,
      timeoutSeconds: 600,
      createdAt: isoDaysAgo(3),
      updatedAt: isoDaysAgo(3),
    },
  ];

  const jobEvents: JobEvent[] = [
    {
      id: 'je-01',
      jobId: 'job-01',
      deploymentId: 'dep-failed-01',
      assetId: 'ast-wks-01',
      timestamp: isoDaysAgo(2, 4),
      level: 'INFO',
      message: '[Simulated] Win11 KB5048685 installed & reboot completed; post-reboot scan verified build 22631.4602.',
      isSimulated: true,
    },
    {
      id: 'je-02',
      jobId: 'job-01',
      deploymentId: 'dep-failed-01',
      assetId: 'ast-wks-04',
      timestamp: isoDaysAgo(2, 3.5),
      level: 'ERROR',
      message: '[Simulated] Target FIN-WKS-04 failed after 3 retries (0x800f0922: EFI partition space < 50 MB). Marked Failed.',
      isSimulated: true,
    },
    {
      id: 'je-03',
      jobId: 'job-02',
      deploymentId: 'dep-complete-03',
      assetId: 'ast-srv-06',
      timestamp: isoDaysAgo(3),
      level: 'INFO',
      message: '[Simulated] Post-reboot QuickFixEngineering scan confirmed KB5048667 (20348.2966) active.',
      isSimulated: true,
    },
  ];

  // Audit Log
  const auditLog: AuditEvent[] = [
    {
      id: 'aud-01',
      timestamp: isoDaysAgo(12),
      actorUserId: 'usr-approver',
      actorName: 'Priya Nair',
      actorRole: 'Approver',
      action: 'EXCLUSION_CREATED',
      targetType: 'Exclusion',
      targetId: 'exc-01',
      targetLabel: 'NYC-LEGACY-01 / KB5048667',
      previousValue: 'Pending',
      newValue: 'Excluded (expires in 60d)',
      reason: 'Legacy Finance payroll archive scheduled for decommission Q1 2027; isolated VLAN compensating controls.',
      correlationId: 'corr-98210-exc01',
    },
    {
      id: 'aud-02',
      timestamp: isoDaysAgo(3, 3),
      actorUserId: 'usr-approver',
      actorName: 'Priya Nair',
      actorRole: 'Approver',
      action: 'APPROVAL_GRANTED',
      targetType: 'Approval',
      targetId: 'apr-02',
      targetLabel: 'Test Ring KB5048667 Validation',
      previousValue: 'Pending',
      newValue: 'Approved',
      reason: 'Approved for Test ring validation.',
      correlationId: 'corr-98245-apr02',
    },
    {
      id: 'aud-03',
      timestamp: isoDaysAgo(2, 3),
      actorUserId: 'usr-operator',
      actorName: 'Marcus Chen',
      actorRole: 'Operator',
      action: 'DEPLOYMENT_PARTIAL_FAILURE',
      targetType: 'Deployment',
      targetId: 'dep-failed-01',
      targetLabel: 'Win11 KB5048685 Pilot Wave #1',
      previousValue: 'Running',
      newValue: 'Partially Completed (1 Failed, 1 Unreachable)',
      reason: 'FIN-WKS-04 failed EFI partition pre-check; ENG-LAP-06 stale > 72h.',
      correlationId: 'corr-98301-dep01',
    },
    {
      id: 'aud-04',
      timestamp: isoDaysAgo(1, 2),
      actorUserId: 'usr-operator',
      actorName: 'Marcus Chen',
      actorRole: 'Operator',
      action: 'DEPLOYMENT_REQUESTED',
      targetType: 'Deployment',
      targetId: 'dep-paused-02',
      targetLabel: 'PAN-OS 11.1.5-h2 Passive Firewall Rollout',
      previousValue: 'None',
      newValue: 'Paused (Awaiting Dual Approval)',
      reason: 'Critical perimeter firewall security patch CVE-2026-0012.',
      correlationId: 'corr-98412-dep02',
    },
    {
      id: 'aud-05',
      timestamp: isoDaysAgo(1, 1),
      actorUserId: 'usr-approver',
      actorName: 'Priya Nair',
      actorRole: 'Approver',
      action: 'APPROVAL_PARTIAL',
      targetType: 'Approval',
      targetId: 'apr-01',
      targetLabel: 'PAN-OS 11.1.5-h2 Passive Firewall Rollout',
      previousValue: '0/2 Approvals',
      newValue: '1/2 Approvals',
      reason: 'HA passive node upgrade path validated; awaiting second independent sign-off.',
      correlationId: 'corr-98412-dep02',
    },
  ];

  // 30-day Compliance Trend
  const trendHistory: ComplianceTrendPoint[] = [];
  for (let i = 29; i >= 0; i--) {
    const d = new Date(Date.now() - i * 86400_000);
    const dateStr = d.toISOString().slice(0, 10);
    const basePct = 42 + Math.round(((29 - i) / 29) * 18 + Math.sin(i * 0.5) * 2);
    trendHistory.push({
      date: dateStr,
      compliancePercent: Math.min(92, Math.max(35, basePct)),
      compliantPairs: 70 + Math.round((29 - i) * 1.4),
      nonCompliantPairs: 150 - Math.round((29 - i) * 1.1),
      excludedPairs: 2,
    });
  }

  const savedFilters: SavedFilter[] = [
    {
      id: 'sf-1',
      view: 'assets',
      name: 'Unreachable & Stale Devices',
      criteria: { health: 'UnreachableOrStale' },
    },
    {
      id: 'sf-2',
      view: 'assets',
      name: 'End of Life / Support Soon',
      criteria: { support: 'EOL' },
    },
    {
      id: 'sf-3',
      view: 'compliance',
      name: 'Critical KEV Missing',
      criteria: { severity: 'Critical', kevOnly: 'true', status: 'Pending' },
    },
  ];

  return {
    users,
    assets,
    installedSoftware,
    updates,
    assetUpdates,
    rings,
    ringMembers,
    maintenanceWindows,
    deployments,
    deploymentTargets,
    approvals,
    exclusions,
    connectors,
    jobs,
    jobEvents,
    configurationBackups,
    auditLog,
    credentialRefs,
    savedFilters,
    settings: {
      orgName: 'Northstar Global Infrastructure',
      requireSecondApproverForCritical: true,
      requireSecondApproverForProdInfra: true,
      requireBackupBeforeFirmware: true,
      defaultFailureThresholdPercent: 20,
      staleAssetHours: 72,
      connectorTokenTtlMinutes: 60,
      alertEmailRecipients: 'secops-alerts@northstar-infra.internal',
      alertWebhookEnabled: true,
      alertOnKevMissing: true,
      alertOnDeploymentFailure: true,
      alertOnStaleConnector: true,
    },
    trendHistory,
    acknowledgedAlerts: {},
  };
}
