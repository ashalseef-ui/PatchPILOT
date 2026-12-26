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
  osvVulnBaseUrl: 'https://api.osv.dev/v1/vulns',
  osvVulnUrl: (cveId: string): string =>
    `https://api.osv.dev/v1/vulns/${encodeURIComponent(cveId)}`,
  endoflifeBaseUrl: 'https://endoflife.date/api',
  endoflifeProductUrl: (slug: string): string =>
    `https://endoflife.date/api/${encodeURIComponent(slug)}.json`,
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
      'Pull-only public security feeds used by SeefPatchPulse to import KEVs, Microsoft advisories, CVSS scores, and exploit likelihood (EPSS).',
  },
  {
    id: 'ms-catalog',
    title: 'Microsoft Update Catalog & Patch Downloads',
    shortTitle: 'Update Catalog',
    summary:
      'Endpoints used by SeefPatchPulse to search KBs and resolve direct Microsoft-signed binary download links into local Patch Storage.',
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
