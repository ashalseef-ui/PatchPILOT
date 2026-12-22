export type UpdateSourceCategoryId =
  | 'threat-feeds'
  | 'ms-catalog'
  | 'windows-os-wsus'
  | 'm365-office'
  | 'edge-webview2'
  | 'defender-edr'
  | 'store-intune-crl';

export type UpdateSourceProtocol = 'HTTPS' | 'HTTP/HTTPS' | 'API';

export type UpdateSourceUsage = 'active-fetch' | 'binary-download' | 'endpoint-allowlist';

export interface UpdateSourceCategoryMeta {
  id: UpdateSourceCategoryId;
  title: string;
  shortTitle: string;
  summary: string;
  referenceNote?: string;
}

export interface UpdateSourceEntry {
  id: string;
  category: UpdateSourceCategoryId;
  groupLabel: string;
  label: string;
  hostPattern: string;
  url?: string;
  description: string;
  protocol: UpdateSourceProtocol;
  usage: UpdateSourceUsage;
  allowBinaryDownload: boolean;
  requiredFor: string;
  builtIn: true;
  critical?: boolean;
}

export interface CustomUpdateSource {
  id: string;
  category: UpdateSourceCategoryId;
  label: string;
  hostPattern: string;
  url?: string;
  description: string;
  protocol: UpdateSourceProtocol;
  allowBinaryDownload: boolean;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface UpdateSourceCheckResult {
  id: string;
  label: string;
  hostPattern: string;
  url: string | null;
  checked: boolean;
  reachable: boolean;
  statusCode: number | null;
  latencyMs: number | null;
  checkedAt: string;
  reason?: string;
  error?: string;
}

export const PATCH_FEED_URLS = {
  msrcUpdatesUrl: 'https://api.msrc.microsoft.com/cvrf/v3.0/updates',
  msrcCvrfDocUrl: (releaseId: string): string =>
    `https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/${encodeURIComponent(releaseId)}`,
  cisaKevUrl:
    'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  firstEpssBaseUrl: 'https://api.first.org/data/v1/epss',
  firstEpssUrl: (cves: string[]): string =>
    `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cves.join(','))}`,
  nvdCveBaseUrl: 'https://services.nvd.nist.gov/rest/json/cves/2.0',
  nvdCveUrl: (cveId: string): string =>
    `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`,
  msCatalogSearchBaseUrl: 'https://www.catalog.update.microsoft.com/Search.aspx',
  msCatalogSearchUrl: (query: string): string =>
    `https://www.catalog.update.microsoft.com/Search.aspx?q=${encodeURIComponent(query)}`,
  msCatalogDownloadDialogUrl: 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx',
} as const;

export const UPDATE_SOURCE_CATEGORIES: UpdateSourceCategoryMeta[] = [
  {
    id: 'threat-feeds',
    title: 'Threat Intelligence & Advisory Feeds',
    shortTitle: 'Threat Feeds',
    summary:
      'Pull-only public security feeds used by PatchPilot to import KEVs, Microsoft advisories, CVSS scores, and exploit likelihood (EPSS).',
  },
  {
    id: 'ms-catalog',
    title: 'Microsoft Update Catalog & Patch Downloads',
    shortTitle: 'Update Catalog',
    summary:
      'Endpoints used by PatchPilot to search KBs and resolve direct Microsoft-signed binary download links into local Patch Storage.',
  },
  {
    id: 'windows-os-wsus',
    title: 'Windows OS & WSUS Core Updates',
    shortTitle: 'Windows & WSUS',
    summary:
      'Domains that handle update scans, metadata syncs, Delivery Optimization peer discovery, legacy compatibility, and OS binary downloads.',
  },
  {
    id: 'm365-office',
    title: 'Microsoft 365 & Office Apps',
    shortTitle: 'M365 & Office',
    summary:
      'Click-to-Run Office update CDNs, modern Teams MSIX packages, and redirect/activation endpoints.',
    referenceNote:
      'Matches Microsoft 365 URLs guidance and Delivery Optimization endpoint categories.',
  },
  {
    id: 'edge-webview2',
    title: 'Microsoft Edge & WebView2',
    shortTitle: 'Edge & WebView2',
    summary:
      'Endpoints for Microsoft Edge browser and WebView2 runtime version checks, configuration, and binary/extension delivery.',
    referenceNote: 'Matches Microsoft Edge endpoints allowlist documentation.',
  },
  {
    id: 'defender-edr',
    title: 'Microsoft Defender Antivirus & EDR',
    shortTitle: 'Defender & EDR',
    summary:
      'Security intelligence signatures, engine updates, cloud protection, SmartScreen checks, and Linux/macOS Defender repositories.',
    referenceNote: 'Matches Microsoft Defender connectivity guide endpoints.',
  },
  {
    id: 'store-intune-crl',
    title: 'Microsoft Store, Intune & Certificate Validation',
    shortTitle: 'Store, Intune & CRL',
    summary:
      'Store app updates, push notifications, Intune Win32 app delivery, and certificate revocation lists required to trust signed updates.',
  },
];

export const UPDATE_SOURCE_ENTRIES: UpdateSourceEntry[] = [
  // ── Threat Intelligence & Advisory Feeds ─────────────────────────────────
  {
    id: 'feed-msrc-updates',
    category: 'threat-feeds',
    groupLabel: 'Vulnerability Feeds (Active Pull)',
    label: 'MSRC Security Updates Index',
    hostPattern: 'api.msrc.microsoft.com',
    url: PATCH_FEED_URLS.msrcUpdatesUrl,
    description: 'Lists monthly Microsoft Security Response Center (MSRC) CVRF update releases.',
    protocol: 'API',
    usage: 'active-fetch',
    allowBinaryDownload: false,
    requiredFor: 'Microsoft Patch Tuesday sync',
    builtIn: true,
    critical: true,
  },
  {
    id: 'feed-msrc-cvrf',
    category: 'threat-feeds',
    groupLabel: 'Vulnerability Feeds (Active Pull)',
    label: 'MSRC CVRF Advisory Documents',
    hostPattern: 'api.msrc.microsoft.com',
    url: 'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{releaseId}',
    description: 'Detailed KB, CVE, severity, and product mapping per monthly MSRC release.',
    protocol: 'API',
    usage: 'active-fetch',
    allowBinaryDownload: false,
    requiredFor: 'KB & CVE advisory import',
    builtIn: true,
    critical: true,
  },
  {
    id: 'feed-cisa-kev',
    category: 'threat-feeds',
    groupLabel: 'Vulnerability Feeds (Active Pull)',
    label: 'CISA Known Exploited Vulnerabilities (KEV)',
    hostPattern: 'www.cisa.gov',
    url: PATCH_FEED_URLS.cisaKevUrl,
    description: 'Official CISA JSON feed of actively exploited CVEs and ransomware linkages.',
    protocol: 'API',
    usage: 'active-fetch',
    allowBinaryDownload: false,
    requiredFor: 'Urgent KEV & ransomware risk scoring',
    builtIn: true,
    critical: true,
  },
  {
    id: 'feed-first-epss',
    category: 'threat-feeds',
    groupLabel: 'Vulnerability Feeds (Active Pull)',
    label: 'FIRST.org EPSS Probability API',
    hostPattern: 'api.first.org',
    url: PATCH_FEED_URLS.firstEpssBaseUrl,
    description: 'Returns Exploit Prediction Scoring System (EPSS) scores and percentiles per CVE.',
    protocol: 'API',
    usage: 'active-fetch',
    allowBinaryDownload: false,
    requiredFor: 'EPSS exploit likelihood scoring',
    builtIn: true,
    critical: true,
  },
  {
    id: 'feed-nvd-cve',
    category: 'threat-feeds',
    groupLabel: 'Vulnerability Feeds (Active Pull)',
    label: 'NIST NVD CVE v2.0 API',
    hostPattern: 'services.nvd.nist.gov',
    url: PATCH_FEED_URLS.nvdCveBaseUrl,
    description: 'Enriches imported advisories with authoritative CVSS v3.x/v2.0 severity scores.',
    protocol: 'API',
    usage: 'active-fetch',
    allowBinaryDownload: false,
    requiredFor: 'CVSS severity enrichment',
    builtIn: true,
    critical: true,
  },

  // ── Microsoft Update Catalog & Patch Downloads ───────────────────────────
  {
    id: 'catalog-search',
    category: 'ms-catalog',
    groupLabel: 'Microsoft Update Catalog',
    label: 'Catalog Search Page',
    hostPattern: 'www.catalog.update.microsoft.com',
    url: PATCH_FEED_URLS.msCatalogSearchBaseUrl,
    description: 'Searches standalone Windows KB packages, drivers, and servicing stack updates.',
    protocol: 'HTTPS',
    usage: 'active-fetch',
    allowBinaryDownload: true,
    requiredFor: 'KB & driver package lookup',
    builtIn: true,
    critical: true,
  },
  {
    id: 'catalog-download-dialog',
    category: 'ms-catalog',
    groupLabel: 'Microsoft Update Catalog',
    label: 'Catalog Download Dialog',
    hostPattern: 'www.catalog.update.microsoft.com',
    url: PATCH_FEED_URLS.msCatalogDownloadDialogUrl,
    description: 'Resolves direct HTTPS .msu, .cab, and .exe payload URLs from Catalog UpdateIDs.',
    protocol: 'HTTPS',
    usage: 'active-fetch',
    allowBinaryDownload: true,
    requiredFor: 'Automated Patch Storage downloads',
    builtIn: true,
    critical: true,
  },
  {
    id: 'catalog-azureedge-cdn',
    category: 'ms-catalog',
    groupLabel: 'Catalog Delivery CDN',
    label: 'Microsoft Azure Edge CDN',
    hostPattern: '*.azureedge.net',
    description: 'Content delivery edge nodes hosting Microsoft-signed update & driver artifacts.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Allowlisted binary downloads',
    builtIn: true,
  },

  // ── 1. Windows OS & WSUS Core Updates ────────────────────────────────────
  {
    id: 'win-wu-wildcard',
    category: 'windows-os-wsus',
    groupLabel: 'Primary Windows Update',
    label: 'Windows Update Core',
    hostPattern: '*.windowsupdate.com',
    description: 'Core Windows Update scan and catalog metadata services.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: true,
    requiredFor: 'Update scan & catalog sync',
    builtIn: true,
  },
  {
    id: 'win-update-ms-wildcard',
    category: 'windows-os-wsus',
    groupLabel: 'Primary Windows Update',
    label: 'Microsoft Update Service',
    hostPattern: '*.update.microsoft.com',
    description: 'Core Microsoft Update metadata and WSUS synchronization endpoints.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: true,
    requiredFor: 'Update scan & catalog sync',
    builtIn: true,
  },
  {
    id: 'win-wu-ms-wildcard',
    category: 'windows-os-wsus',
    groupLabel: 'Primary Windows Update',
    label: 'Legacy Windows Update Microsoft Domain',
    hostPattern: '*.windowsupdate.microsoft.com',
    description: 'Primary update service compatibility endpoints for Windows Update clients.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: true,
    requiredFor: 'Update scan & catalog sync',
    builtIn: true,
  },
  {
    id: 'win-dl-windowsupdate',
    category: 'windows-os-wsus',
    groupLabel: 'Payload & Delivery CDN',
    label: 'Windows Update Download CDN',
    hostPattern: '*.download.windowsupdate.com',
    description: 'Hosts actual Windows patch payload files (.msu, .cab, .esd, .psf).',
    protocol: 'HTTP/HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'OS patch file downloads',
    builtIn: true,
    critical: true,
  },
  {
    id: 'win-dl-microsoft',
    category: 'windows-os-wsus',
    groupLabel: 'Payload & Delivery CDN',
    label: 'Microsoft Download Center CDN',
    hostPattern: '*.download.microsoft.com',
    description: 'Direct binary downloads for standalone updates, drivers, and frameworks.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Patch & driver file downloads',
    builtIn: true,
    critical: true,
  },
  {
    id: 'win-delivery-mp',
    category: 'windows-os-wsus',
    groupLabel: 'Payload & Delivery CDN',
    label: 'Microsoft Delivery CDN',
    hostPattern: '*.delivery.mp.microsoft.com',
    description: 'Primary Delivery Optimization & Unified Update Platform (UUP) payload CDN.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Windows 10/11 & Server patch payloads',
    builtIn: true,
    critical: true,
  },
  {
    id: 'win-do-prod',
    category: 'windows-os-wsus',
    groupLabel: 'Delivery Optimization',
    label: 'Delivery Optimization Cloud Discovery',
    hostPattern: '*.prod.do.dsp.mp.microsoft.com',
    description: 'Cloud peer discovery and content metadata for Delivery Optimization.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'LAN/cloud peer discovery',
    builtIn: true,
  },
  {
    id: 'win-do-tsfe',
    category: 'windows-os-wsus',
    groupLabel: 'Delivery Optimization',
    label: 'Delivery Optimization Traffic Shaping',
    hostPattern: 'tsfe.trafficshaping.dsp.mp.microsoft.com',
    description: 'Bandwidth shaping and regional CDN routing for Delivery Optimization.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Bandwidth optimization',
    builtIn: true,
  },
  {
    id: 'win-legacy-wustat',
    category: 'windows-os-wsus',
    groupLabel: 'Legacy & Compatibility',
    label: 'Windows Update Statistics / Compat',
    hostPattern: 'wustat.windows.com',
    description: 'Legacy compatibility check and update service endpoint.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Compatibility database & legacy checks',
    builtIn: true,
  },
  {
    id: 'win-legacy-ntsp',
    category: 'windows-os-wsus',
    groupLabel: 'Legacy & Compatibility',
    label: 'NT Service Pack Archive',
    hostPattern: 'ntservicepack.microsoft.com',
    description: 'Legacy service pack redirect and compatibility metadata host.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Legacy service pack references',
    builtIn: true,
  },
  {
    id: 'win-legacy-go',
    category: 'windows-os-wsus',
    groupLabel: 'Legacy & Compatibility',
    label: 'Microsoft Redirect Links (go.microsoft.com)',
    hostPattern: 'go.microsoft.com',
    url: 'https://go.microsoft.com',
    description: 'Official short-link redirect service used by Windows installers and advisories.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Installer & documentation redirects',
    builtIn: true,
  },
  {
    id: 'win-legacy-adl',
    category: 'windows-os-wsus',
    groupLabel: 'Legacy & Compatibility',
    label: 'Windows Compatibility Database',
    hostPattern: 'adl.windows.com',
    description: 'Application and driver compatibility database downloads.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Feature upgrade compatibility checks',
    builtIn: true,
  },

  // ── 2. Microsoft 365 & Office Apps ───────────────────────────────────────
  {
    id: 'm365-officecdn',
    category: 'm365-office',
    groupLabel: 'Office Update CDNs',
    label: 'Office Click-to-Run CDN',
    hostPattern: '*.officecdn.microsoft.com',
    description: 'Primary Click-to-Run binary CDN for Microsoft 365 Apps & Office updates.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Microsoft 365 & Office patching',
    builtIn: true,
  },
  {
    id: 'm365-cdn-office-net',
    category: 'm365-office',
    groupLabel: 'Office Update CDNs',
    label: 'Office CDN (office.net)',
    hostPattern: '*.cdn.office.net',
    description: 'Content delivery network serving Office client components and updates.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Office app components & updates',
    builtIn: true,
  },
  {
    id: 'm365-res-cdn-office-net',
    category: 'm365-office',
    groupLabel: 'Office Update CDNs',
    label: 'Office Resource CDN',
    hostPattern: '*.res.cdn.office.net',
    description: 'Resource CDN for modern Office, Outlook, and web-backed client assets.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Office & Outlook resources',
    builtIn: true,
  },
  {
    id: 'm365-teams-static',
    category: 'm365-office',
    groupLabel: 'Modern Apps (New Teams)',
    label: 'New Microsoft Teams MSIX CDN',
    hostPattern: '*.static.microsoft',
    description: 'Hosts MSIX installation and auto-update packages for the modern Teams client.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Modern Teams MSIX packages',
    builtIn: true,
  },
  {
    id: 'm365-officeclient',
    category: 'm365-office',
    groupLabel: 'Redirect & Activation Services',
    label: 'Office Client Configuration Service',
    hostPattern: 'officeclient.microsoft.com',
    description: 'Handles Microsoft 365 client update channel policies and service routing.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Office channel config & updates',
    builtIn: true,
  },
  {
    id: 'm365-officeredir',
    category: 'm365-office',
    groupLabel: 'Redirect & Activation Services',
    label: 'Office Redirect Service',
    hostPattern: 'officeredir.microsoft.com',
    description: 'Redirects Office installers and Click-to-Run updaters to current builds.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Office build discovery & redirects',
    builtIn: true,
  },
  {
    id: 'm365-activation-sls',
    category: 'm365-office',
    groupLabel: 'Redirect & Activation Services',
    label: 'Software Licensing & Activation (SLS)',
    hostPattern: 'activation.sls.microsoft.com',
    description: 'Validates Office and Windows activation tokens during updates and upgrades.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Office & Windows activation',
    builtIn: true,
  },

  // ── 3. Microsoft Edge & WebView2 ─────────────────────────────────────────
  {
    id: 'edge-cdp-api',
    category: 'edge-webview2',
    groupLabel: 'Update & Config Checks',
    label: 'Edge & WebView2 Update API',
    hostPattern: 'msedge.api.cdp.microsoft.com',
    description: 'Checks available releases for Microsoft Edge and WebView2 Runtime.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Edge & WebView2 version checks',
    builtIn: true,
  },
  {
    id: 'edge-config-skype',
    category: 'edge-webview2',
    groupLabel: 'Update & Config Checks',
    label: 'Edge Experiment & Config Service',
    hostPattern: 'config.edge.skype.com',
    description: 'Delivers Edge browser runtime configuration and updater settings.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Edge updater configuration',
    builtIn: true,
  },
  {
    id: 'edge-microsoft-com',
    category: 'edge-webview2',
    groupLabel: 'Browser & Extension Downloads',
    label: 'Edge Extensions & Update Portal',
    hostPattern: 'edge.microsoft.com',
    url: 'https://edge.microsoft.com',
    description: 'Serves Microsoft Edge browser metadata, extensions, and update checks.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Browser & extension updates',
    builtIn: true,
  },
  {
    id: 'edge-dl-delivery',
    category: 'edge-webview2',
    groupLabel: 'Browser & Extension Downloads',
    label: 'Edge & Delivery Download Subdomains',
    hostPattern: '*.dl.delivery.mp.microsoft.com',
    description: 'Covers all msedge.*.dl.delivery.mp.microsoft.com and catalog payload subdomains.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Edge, WebView2 & catalog downloads',
    builtIn: true,
    critical: true,
  },

  // ── 4. Microsoft Defender Antivirus & EDR ────────────────────────────────
  {
    id: 'defender-definitions',
    category: 'defender-edr',
    groupLabel: 'Signature & Engine Updates',
    label: 'Defender Definition Updates',
    hostPattern: 'definitionupdates.microsoft.com',
    description: 'Distributes Microsoft Defender antivirus security intelligence signatures.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Antivirus signature & engine updates',
    builtIn: true,
  },
  {
    id: 'defender-wd-wildcard',
    category: 'defender-edr',
    groupLabel: 'Signature & Engine Updates',
    label: 'Defender Intelligence Delivery',
    hostPattern: '*.wd.microsoft.com',
    description: 'Includes hosts such as x.cp.wd.microsoft.com for rapid Defender signature sync.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Defender cloud & signature updates',
    builtIn: true,
  },
  {
    id: 'defender-wdcp',
    category: 'defender-edr',
    groupLabel: 'Cloud Protection & SmartScreen',
    label: 'Defender Cloud Protection (MAPS)',
    hostPattern: 'wdcp.microsoft.com',
    description: 'Microsoft Defender cloud protection telemetry and real-time verdict lookups.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Cloud-delivered protection',
    builtIn: true,
  },
  {
    id: 'defender-smartscreen',
    category: 'defender-edr',
    groupLabel: 'Cloud Protection & SmartScreen',
    label: 'SmartScreen Reputation Service',
    hostPattern: '*.smartscreen.microsoft.com',
    description: 'Checks installer and download reputation before execution.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'SmartScreen download validation',
    builtIn: true,
  },
  {
    id: 'defender-checkappexec',
    category: 'defender-edr',
    groupLabel: 'Cloud Protection & SmartScreen',
    label: 'App Reputation Check Service',
    hostPattern: '*.checkappexec.microsoft.com',
    description: 'Verifies application execution reputation for Defender & SmartScreen.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'SmartScreen app verification',
    builtIn: true,
  },
  {
    id: 'defender-packages-ms',
    category: 'defender-edr',
    groupLabel: 'Linux/macOS Repositories',
    label: 'Microsoft Packages Repository',
    hostPattern: 'packages.microsoft.com',
    url: 'https://packages.microsoft.com',
    description: 'Official APT/YUM/RPM repository for Defender for Linux and Microsoft tools.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'Linux Defender & runtime packages',
    builtIn: true,
  },
  {
    id: 'defender-prss-download',
    category: 'defender-edr',
    groupLabel: 'Linux/macOS Repositories',
    label: 'Defender macOS/Linux Binary CDN',
    hostPattern: 'msdefender.download.prss.microsoft.com',
    description: 'Hosts Defender installer and update binaries for macOS and Linux endpoints.',
    protocol: 'HTTPS',
    usage: 'binary-download',
    allowBinaryDownload: true,
    requiredFor: 'macOS & Linux Defender updates',
    builtIn: true,
  },

  // ── 5. Microsoft Store, Intune & Certificate Validation ──────────────────
  {
    id: 'store-edgefd',
    category: 'store-intune-crl',
    groupLabel: 'Microsoft Store & WNS',
    label: 'Microsoft Store Front Door',
    hostPattern: 'storeedgefd.dsx.mp.microsoft.com',
    description: 'Catalog and download metadata endpoint for Microsoft Store & winget apps.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Store & WinGet app updates',
    builtIn: true,
  },
  {
    id: 'store-livetileedge',
    category: 'store-intune-crl',
    groupLabel: 'Microsoft Store & WNS',
    label: 'Microsoft Store Live Tile Service',
    hostPattern: 'livetileedge.dsx.mp.microsoft.com',
    description: 'Supports Microsoft Store app metadata and update notification feeds.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Store client metadata',
    builtIn: true,
  },
  {
    id: 'store-wns',
    category: 'store-intune-crl',
    groupLabel: 'Microsoft Store & WNS',
    label: 'Windows Notification Service (WNS)',
    hostPattern: '*.wns.windows.com',
    description: 'Delivers push notifications for Intune, Store, and Windows update triggers.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Push sync & MDM notifications',
    builtIn: true,
  },
  {
    id: 'intune-manage',
    category: 'store-intune-crl',
    groupLabel: 'Intune Win32 Apps',
    label: 'Microsoft Intune Management & Apps',
    hostPattern: '*.manage.microsoft.com',
    description: 'Check-in, policy sync, and Win32 app management endpoints for Intune.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Intune Win32 app deployment',
    builtIn: true,
  },
  {
    id: 'crl-microsoft',
    category: 'store-intune-crl',
    groupLabel: 'Certificate Revocation (CRL)',
    label: 'Microsoft CRL Distribution Point',
    hostPattern: 'crl.microsoft.com',
    description: 'Certificate revocation list checks so Windows trusts signed update packages.',
    protocol: 'HTTP/HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Code-signing trust validation',
    builtIn: true,
  },
  {
    id: 'crl-windowsupdate-root',
    category: 'store-intune-crl',
    groupLabel: 'Certificate Revocation (CRL)',
    label: 'Windows Update Root Trust Endpoint',
    hostPattern: 'windowsupdate.com',
    url: 'https://windowsupdate.com',
    description: 'Root Windows Update trust/CRL endpoint required for signed package verification.',
    protocol: 'HTTPS',
    usage: 'endpoint-allowlist',
    allowBinaryDownload: false,
    requiredFor: 'Signed update package trust',
    builtIn: true,
  },
];

export function normalizeHostInput(raw: string): string | null {
  const trimmed = String(raw || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!trimmed) return null;
  if (/\s/.test(trimmed) || trimmed.includes('/') || trimmed.includes('@') || trimmed.includes('?') || trimmed.includes('#') || trimmed.includes(':')) {
    return null;
  }
  const withoutWildcard = trimmed.startsWith('*.') ? trimmed.slice(2) : trimmed;
  if (!withoutWildcard || withoutWildcard.startsWith('.') || withoutWildcard.includes('*') || withoutWildcard.includes('..')) {
    return null;
  }
  if (!/^[a-z0-9.-]+$/.test(withoutWildcard)) return null;
  const labels = withoutWildcard.split('.');
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (!label || label.length > 63 || label.startsWith('-') || label.endsWith('-')) return null;
  }
  return trimmed;
}

/**
 * Matches a concrete hostname against an exact domain or strict `*.domain` wildcard.
 * Enforces leading-dot subdomain boundaries so `evil-microsoft.com` or
 * `catalog.update.microsoft.com.attacker.test` never match.
 */
export function matchesHostPattern(rawHostname: string, rawPattern: string): boolean {
  const host = String(rawHostname || '').trim().toLowerCase().replace(/\.+$/, '');
  const pattern = normalizeHostInput(rawPattern);
  if (!host || !pattern) return false;
  if (/\s|\/|@|\?|#|:\d|\*/.test(host)) return false;

  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(2);
    return host.length > suffix.length + 1 && host.endsWith(`.${suffix}`);
  }
  return host === pattern;
}

const BUILTIN_BINARY_DOWNLOAD_PATTERNS: string[] = Array.from(
  new Set(
    UPDATE_SOURCE_ENTRIES.filter((entry) => entry.allowBinaryDownload).map(
      (entry) => entry.hostPattern
    )
  )
);

/**
 * Checks whether a hostname belongs to PatchPilot's allowlisted Microsoft/CDN
 * binary download endpoints derived from `UPDATE_SOURCE_ENTRIES`.
 */
export function isAllowedMicrosoftDownloadHost(rawHostname: string): boolean {
  const host = String(rawHostname || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!host) return false;
  return BUILTIN_BINARY_DOWNLOAD_PATTERNS.some((pattern) => matchesHostPattern(host, pattern));
}

export function isAllowedUpdateSourceHost(
  rawHostname: string,
  customSources: CustomUpdateSource[] = [],
  options?: { binaryDownloadOnly?: boolean }
): boolean {
  const host = String(rawHostname || '').trim().toLowerCase().replace(/\.+$/, '');
  if (!host) return false;
  const binaryOnly = Boolean(options?.binaryDownloadOnly);

  const matchesBuiltIn = UPDATE_SOURCE_ENTRIES.some(
    (entry) => (!binaryOnly || entry.allowBinaryDownload) && matchesHostPattern(host, entry.hostPattern)
  );
  if (matchesBuiltIn) return true;

  return customSources.some(
    (entry) =>
      entry.enabled &&
      (!binaryOnly || entry.allowBinaryDownload) &&
      matchesHostPattern(host, entry.hostPattern)
  );
}

export function extractHostnameFromUrlOrPattern(rawUrlOrHost: string): string | null {
  const trimmed = String(rawUrlOrHost || '').trim();
  if (!trimmed) return null;
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      return new URL(trimmed).hostname.toLowerCase().replace(/\.+$/, '');
    } catch {
      return null;
    }
  }
  return normalizeHostInput(trimmed);
}

export function findMatchingSourceEntries(
  rawUrlOrHost: string,
  customSources: CustomUpdateSource[] = []
): Array<UpdateSourceEntry | CustomUpdateSource> {
  const host = extractHostnameFromUrlOrPattern(rawUrlOrHost);
  if (!host) return [];
  const normalizedHost = host.startsWith('*.') ? host.slice(2) : host;
  const results: Array<UpdateSourceEntry | CustomUpdateSource> = [];
  for (const entry of UPDATE_SOURCE_ENTRIES) {
    if (
      matchesHostPattern(normalizedHost, entry.hostPattern) ||
      entry.hostPattern.toLowerCase() === host
    ) {
      results.push(entry);
    }
  }
  for (const custom of customSources) {
    if (!custom.enabled) continue;
    if (
      matchesHostPattern(normalizedHost, custom.hostPattern) ||
      custom.hostPattern.toLowerCase() === host
    ) {
      results.push(custom);
    }
  }
  return results;
}

export type ExportableUpdateSource = {
  id: string;
  category: UpdateSourceCategoryId;
  groupLabel: string;
  label: string;
  hostPattern: string;
  url?: string;
  protocol: UpdateSourceProtocol;
  usage: UpdateSourceUsage | 'custom';
  allowBinaryDownload: boolean;
  requiredFor: string;
  description: string;
};

function escapeCsvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function formatAllowlistExport(
  entries: ExportableUpdateSource[],
  format: 'txt' | 'csv' | 'json'
): string {
  if (format === 'json') {
    const uniqueHosts = Array.from(new Set(entries.map((e) => e.hostPattern)));
    return JSON.stringify(
      {
        exportedAt: new Date().toISOString(),
        totalEntries: entries.length,
        uniqueHostPatterns: uniqueHosts,
        entries: entries.map((e) => ({
          id: e.id,
          category: e.category,
          group: e.groupLabel,
          label: e.label,
          hostPattern: e.hostPattern,
          url: e.url || null,
          protocol: e.protocol,
          usage: e.usage,
          allowBinaryDownload: e.allowBinaryDownload,
          requiredFor: e.requiredFor,
          description: e.description,
        })),
      },
      null,
      2
    );
  }

  if (format === 'csv') {
    const header = [
      'Category',
      'Group',
      'Label',
      'Host Pattern',
      'Direct URL',
      'Protocol',
      'Type',
      'Binary Download',
      'Required For',
      'Description',
    ].join(',');
    const rows = entries.map((e) =>
      [
        e.category,
        e.groupLabel,
        e.label,
        e.hostPattern,
        e.url || '',
        e.protocol,
        e.usage,
        e.allowBinaryDownload ? 'Yes' : 'No',
        e.requiredFor,
        e.description,
      ]
        .map((cell) => escapeCsvCell(String(cell)))
        .join(',')
    );
    return [header, ...rows].join('\n');
  }

  // Plain-text firewall/proxy host list (deduplicated, grouped as comments)
  const seen = new Set<string>();
  const lines: string[] = [
    '# PatchPilot Update Sources & Firewall Allowlist',
    `# Exported: ${new Date().toISOString()}`,
    '',
  ];
  const byCategory = new Map<UpdateSourceCategoryId, ExportableUpdateSource[]>();
  for (const entry of entries) {
    const list = byCategory.get(entry.category) || [];
    list.push(entry);
    byCategory.set(entry.category, list);
  }
  for (const [catId, list] of byCategory.entries()) {
    const meta = UPDATE_SOURCE_CATEGORIES.find((c) => c.id === catId);
    lines.push(`# ── ${meta ? meta.title : catId} ──`);
    for (const item of list) {
      if (seen.has(item.hostPattern)) continue;
      seen.add(item.hostPattern);
      lines.push(item.hostPattern);
    }
    lines.push('');
  }
  return lines.join('\n').trimEnd() + '\n';
}

export function getUpdateSourceCategoryMeta(
  categoryId: UpdateSourceCategoryId
): UpdateSourceCategoryMeta | undefined {
  return UPDATE_SOURCE_CATEGORIES.find((c) => c.id === categoryId);
}
