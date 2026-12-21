import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import os from 'node:os';
import type {
  Asset,
  DomainDiscoveredHost,
  DomainScanMode,
  DomainScanProgress,
  DomainScanRequest,
  DomainScanResult,
} from '../../shared/types.ts';
import { cleanStr, ensureArray, normalizeDateString } from '../inventory/helpers.ts';
import { probeSnmpV3Udp } from '../adapters.ts';
import { queryActiveDirectoryComputers, type EphemeralAdAuth } from './adLdap.ts';
import { extractAdGroupingDetails, inferAssetType } from './adParser.ts';
import {
  countSpanTargets,
  intToIp,
  isLinkLocalIpv4,
  parseIpv4TargetSpans,
  scanIpSpans,
  sleepMs,
} from './ipv4.ts';

export const DEFAULT_READ_ONLY_PORTS = [445, 135, 5985, 3389, 22, 443];

function sanitizePorts(ports?: number[]): number[] {
  if (!Array.isArray(ports) || ports.length === 0) {
    return [...DEFAULT_READ_ONLY_PORTS];
  }
  const unique = new Set<number>();
  for (const p of ports) {
    const n = Number(p);
    if (Number.isInteger(n) && n >= 1 && n <= 65535) {
      unique.add(n);
    }
  }
  return unique.size > 0 ? Array.from(unique) : [...DEFAULT_READ_ONLY_PORTS];
}

function probeTcpPort(
  host: string,
  port: number,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<boolean> {
  if (signal?.aborted) return Promise.resolve(false);
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    const onAbort = () => finish(false);
    const finish = (open: boolean) => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', onAbort);
      socket.removeAllListeners();
      socket.destroy();
      resolve(open);
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    try {
      socket.connect(port, host);
    } catch {
      finish(false);
    }
  });
}

async function probeDiscoveryPort(
  host: string,
  port: number,
  timeoutMs: number,
  signal?: AbortSignal
): Promise<boolean> {
  if (signal?.aborted) return false;
  if (port === 161) {
    const [udpRes, tcpOk] = await Promise.all([
      probeSnmpV3Udp(host, 161, timeoutMs),
      probeTcpPort(host, 161, timeoutMs, signal),
    ]);
    return !signal?.aborted && (udpRes.reachable || tcpOk);
  }
  return probeTcpPort(host, port, timeoutMs, signal);
}

async function probeHostPorts(
  host: string,
  ports: number[],
  timeoutMs: number,
  signal?: AbortSignal,
  portProbeMode: 'parallel' | 'sequential' = 'parallel'
): Promise<number[]> {
  if (signal?.aborted || ports.length === 0) return [];
  if (portProbeMode === 'parallel') {
    const results = await Promise.all(
      ports.map((port) => probeDiscoveryPort(host, port, timeoutMs, signal))
    );
    return ports.filter((_, idx) => results[idx]);
  }
  const open: number[] = [];
  for (const port of ports) {
    if (signal?.aborted) break;
    const isOpen = await probeDiscoveryPort(host, port, timeoutMs, signal);
    if (isOpen) open.push(port);
  }
  return open;
}

async function runWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  delayMs: number,
  worker: (item: T) => Promise<R>,
  signal?: AbortSignal
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let idx = 0;
  const runners = Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, async () => {
    while (idx < items.length) {
      if (signal?.aborted) break;
      const current = idx++;
      results[current] = await worker(items[current]);
      if (delayMs > 0 && idx < items.length && !signal?.aborted) {
        await sleepMs(delayMs);
      }
    }
  });
  await Promise.all(runners);
  return results;
}

async function resolveIpv4Safe(hostname: string): Promise<string | null> {
  try {
    const res = await dns.lookup(hostname, { family: 4 });
    return res.address || null;
  } catch {
    return null;
  }
}

async function reverseDnsSafe(ip: string): Promise<string | null> {
  try {
    const names = await dns.reverse(ip);
    return names[0] || null;
  } catch {
    return null;
  }
}

export interface AssetLookupIndex {
  byHost: Map<string, Asset>;
  byShortHost: Map<string, Asset>;
  byIp: Map<string, Asset>;
}

export function buildAssetLookupIndex(assets: Asset[]): AssetLookupIndex {
  const byHost = new Map<string, Asset>();
  const byShortHost = new Map<string, Asset>();
  const byIp = new Map<string, Asset>();
  for (const a of assets) {
    const lowerHost = a.hostname.toLowerCase();
    const shortHost = lowerHost.split('.')[0];
    if (!byHost.has(lowerHost)) byHost.set(lowerHost, a);
    if (shortHost && !byShortHost.has(shortHost)) byShortHost.set(shortHost, a);
    for (const ip of a.ipAddresses || []) {
      if (ip && !byIp.has(ip)) byIp.set(ip, a);
    }
  }
  return { byHost, byShortHost, byIp };
}

function findExistingAssetIndexed(
  index: AssetLookupIndex,
  hostname: string,
  fqdn: string | null,
  ip: string | null
): Asset | null {
  const lowerHost = hostname.toLowerCase();
  const shortHost = lowerHost.split('.')[0];
  const lowerFqdn = fqdn ? fqdn.toLowerCase() : null;
  return (
    index.byHost.get(lowerHost) ||
    (lowerFqdn ? index.byHost.get(lowerFqdn) : undefined) ||
    index.byShortHost.get(shortHost) ||
    (ip ? index.byIp.get(ip) : undefined) ||
    null
  );
}

export function indexAdDiscoveredEntry(
  adEntriesByIp: Map<string, DomainDiscoveredHost[]>,
  adEntriesByName: Map<string, DomainDiscoveredHost[]>,
  entry: DomainDiscoveredHost
): void {
  if (entry.ip) {
    const list = adEntriesByIp.get(entry.ip) ?? [];
    list.push(entry);
    adEntriesByIp.set(entry.ip, list);
  }
  const names = new Set<string>();
  const h = entry.hostname?.trim().toLowerCase();
  const f = entry.fqdn?.trim().toLowerCase();
  if (h) {
    names.add(h);
    const short = h.split('.')[0];
    if (short) names.add(short);
  }
  if (f) {
    names.add(f);
    const short = f.split('.')[0];
    if (short) names.add(short);
  }
  for (const name of names) {
    const list = adEntriesByName.get(name) ?? [];
    list.push(entry);
    adEntriesByName.set(name, list);
  }
}

export function findMatchingAdEntries(
  adEntriesByIp: Map<string, DomainDiscoveredHost[]>,
  adEntriesByName: Map<string, DomainDiscoveredHost[]>,
  ip: string,
  rdns: string | null
): DomainDiscoveredHost[] {
  const matched = new Map<string, DomainDiscoveredHost>();
  for (const e of adEntriesByIp.get(ip) ?? []) {
    matched.set(e.id, e);
  }
  if (rdns) {
    const lowerRdns = rdns.trim().toLowerCase();
    const shortRdns = lowerRdns.split('.')[0];
    for (const key of [lowerRdns, shortRdns]) {
      if (!key) continue;
      for (const e of adEntriesByName.get(key) ?? []) {
        matched.set(e.id, e);
      }
    }
  }
  return Array.from(matched.values());
}

export async function scanDomainAndNetwork(
  request: DomainScanRequest,
  existingAssets: Asset[],
  signal?: AbortSignal,
  ephemeralAdAuth?: EphemeralAdAuth,
  onProgress?: (progress: DomainScanProgress) => void
): Promise<DomainScanResult> {
  const startedAt = Date.now();
  const assetIndex = buildAssetLookupIndex(existingAssets);
  let lastProgressAt = 0;
  const emitProgress = (progress: DomainScanProgress, force = false) => {
    if (!onProgress) return;
    const now = Date.now();
    if (!force && now - lastProgressAt < 350) return;
    lastProgressAt = now;
    onProgress(progress);
  };
  const mode: DomainScanMode = ['ad', 'subnet', 'both'].includes(request.mode)
    ? request.mode
    : 'both';

  const rawMax = request.maxHosts;
  const maxHosts =
    rawMax === null || rawMax === undefined || Number(rawMax) <= 0
      ? 0
      : Math.floor(Number(rawMax));

  const probePorts = mode === 'ad' ? Boolean(request.probePorts) : request.probePorts !== false;
  const ports = sanitizePorts(request.ports);
  const portProbeMode: 'parallel' | 'sequential' =
    request.portProbeMode === 'sequential' || request.portProbeMode === 'parallel'
      ? request.portProbeMode
      : mode === 'ad'
        ? 'sequential'
        : 'parallel';
  const defaultTimeout = mode === 'ad' ? 800 : 300;
  const defaultConcurrency = mode === 'ad' ? 8 : 32;
  const defaultDelay = mode === 'ad' ? 25 : 0;
  const timeoutMs = Math.max(100, Math.min(Number(request.timeoutMs) || defaultTimeout, 10_000));
  const concurrency = Math.max(1, Math.min(Number(request.concurrency) || defaultConcurrency, 256));
  const delayMs =
    request.delayMs === undefined || request.delayMs === null
      ? defaultDelay
      : Math.max(0, Math.min(Number(request.delayMs) || 0, 5000));
  const includeDisabled = request.includeDisabled !== false;

  const warnings: string[] = [];
  const hostMap = new Map<string, DomainDiscoveredHost>();
  const adEntriesByIp = new Map<string, DomainDiscoveredHost[]>();
  const adEntriesByName = new Map<string, DomainDiscoveredHost[]>();

  let domainQueried: string | null = null;
  let cidrScanned: string | null = null;
  let totalTargetsChecked = 0;
  let aborted = false;

  if (mode === 'ad' || mode === 'both') {
    emitProgress({ checked: 0, total: 0, found: 0, phase: 'ad' }, true);
    const adRes = await queryActiveDirectoryComputers(
      request.domain,
      request.ouFilter,
      maxHosts,
      includeDisabled,
      ephemeralAdAuth
    );
    domainQueried = adRes.domainName;
    warnings.push(...adRes.warnings);

    const adTargets = maxHosts > 0 ? adRes.computers.slice(0, maxHosts) : adRes.computers;
    totalTargetsChecked += adTargets.length;
    let adProcessed = 0;
    emitProgress({ checked: 0, total: adTargets.length, found: 0, phase: 'ad' }, true);

    await runWithConcurrency(
      adTargets,
      concurrency,
      delayMs,
      async (comp) => {
        const shortName = cleanStr(comp.name) || cleanStr(comp.dnsHostName)?.split('.')[0];
        if (!shortName) return;
        const fqdn = cleanStr(comp.dnsHostName);
        const lookupTarget = fqdn || shortName;
        const ip = await resolveIpv4Safe(lookupTarget);
        const openPorts =
          probePorts && (ip || fqdn)
            ? await probeHostPorts(ip || fqdn!, ports, timeoutMs, signal, portProbeMode)
            : [];
        const osHintBase = cleanStr(comp.operatingSystem) || 'Windows / AD Computer';
        const sp = cleanStr(comp.operatingSystemServicePack);
        const osHint = sp && !osHintBase.includes(sp) ? `${osHintBase} ${sp}` : osHintBase;
        const existing = findExistingAssetIndexed(assetIndex, shortName, fqdn, ip);
        const adGrouping = extractAdGroupingDetails({
          distinguishedName: cleanStr(comp.distinguishedName),
          location: cleanStr(comp.location),
          department: cleanStr(comp.department),
          company: cleanStr(comp.company),
          description: cleanStr(comp.description),
          managedBy: cleanStr(comp.managedBy),
          memberOf: ensureArray(comp.memberOf).filter((x): x is string => typeof x === 'string'),
        });

        const entry: DomainDiscoveredHost = {
          id: `disc-${crypto
            .createHash('sha1')
            .update((fqdn || shortName).toLowerCase())
            .digest('hex')
            .slice(0, 10)}`,
          hostname: fqdn || shortName,
          fqdn,
          ip,
          osHint: comp.disabled ? `${osHint} (Disabled in AD)` : osHint,
          osVersion: cleanStr(comp.operatingSystemVersion),
          suggestedAssetType: inferAssetType(
            osHint,
            openPorts,
            `${fqdn || shortName} ${adGrouping.adDescription || ''} ${adGrouping.ouPath}`
          ),
          ouGroup: adGrouping.ouGroup,
          subGroup: adGrouping.subGroup,
          ouPath: adGrouping.ouPath,
          distinguishedName: cleanStr(comp.distinguishedName),
          domain: domainQueried,
          adSite: adGrouping.adSite,
          adDepartment: adGrouping.adDepartment,
          adDescription: adGrouping.adDescription,
          adManagedBy: adGrouping.adManagedBy,
          adGroups: adGrouping.adGroups,
          lastLogon: normalizeDateString(comp.lastLogonTimestamp || comp.whenChanged),
          openPorts,
          reachable: openPorts.length > 0,
          portProbed: probePorts,
          source: 'AD Directory',
          alreadyInInventory: Boolean(existing),
          existingAssetId: existing?.id ?? null,
        };
        hostMap.set(`ad:${entry.hostname.toLowerCase()}`, entry);
        indexAdDiscoveredEntry(adEntriesByIp, adEntriesByName, entry);
        adProcessed++;
        emitProgress({ checked: adProcessed, total: adTargets.length, found: hostMap.size, phase: 'ad' });
      },
      signal
    );

    if (signal?.aborted) aborted = true;
  }

  if ((mode === 'subnet' || mode === 'both') && !aborted) {
    const rawCidr = request.cidr?.trim();
    if (rawCidr) {
      const spans = parseIpv4TargetSpans(rawCidr);
      cidrScanned = rawCidr;
      const totalSpanCount = countSpanTargets(spans);
      const effectiveTotal = maxHosts > 0 ? Math.min(totalSpanCount, maxHosts) : totalSpanCount;
      emitProgress({ checked: 0, total: effectiveTotal, found: hostMap.size, phase: 'subnet' }, true);
      if (totalSpanCount > 65_536 && maxHosts === 0) {
        warnings.push(
          `Scanning ${totalSpanCount.toLocaleString()} addresses across "${rawCidr}" (${concurrency} workers, ${timeoutMs}ms timeout, ${portProbeMode} ports, ${delayMs}ms delay). Click Stop Scan anytime.`
        );
      }

      const scanRes = await scanIpSpans(
        spans,
        concurrency,
        delayMs,
        maxHosts,
        async (ip) => {
          const openPorts = await probeHostPorts(ip, ports, timeoutMs, signal, portProbeMode);
          if (openPorts.length === 0) return;

          const rdns = await reverseDnsSafe(ip);
          const matchingAdEntries = findMatchingAdEntries(adEntriesByIp, adEntriesByName, ip, rdns);
          if (matchingAdEntries.length > 0) {
            for (const existingEntry of matchingAdEntries) {
              if (!existingEntry.ip) existingEntry.ip = ip;
              existingEntry.openPorts = Array.from(
                new Set([...existingEntry.openPorts, ...openPorts])
              );
              existingEntry.reachable = true;
              existingEntry.portProbed = true;
              existingEntry.source = 'AD + LAN Probe';
              if (!existingEntry.fqdn && rdns) existingEntry.fqdn = rdns;
            }
            return;
          }

          const displayHost = rdns || ip;
          const existing = findExistingAssetIndexed(assetIndex, displayHost, rdns, ip);
          const osHint =
            openPorts.includes(62078) || openPorts.includes(5555)
              ? 'Mobile Device (iOS / Android)'
              : openPorts.includes(548)
                ? 'macOS / Apple Host'
                : openPorts.includes(902)
                  ? 'VMware ESXi / Hypervisor'
                  : openPorts.includes(5985) || openPorts.includes(5986) || openPorts.includes(3389)
                    ? 'Windows Host (port signature)'
                    : openPorts.includes(445) || openPorts.includes(139) || openPorts.includes(135)
                      ? 'SMB / Windows or NAS Host'
                      : openPorts.includes(22)
                        ? 'Linux / SSH Managed Host'
                        : openPorts.includes(161) || openPorts.includes(9100)
                          ? 'Network / SNMP / Printer Device'
                          : 'Network / Web Managed Host';

          hostMap.set(ip, {
            id: `disc-${crypto.createHash('sha1').update(ip).digest('hex').slice(0, 10)}`,
            hostname: displayHost,
            fqdn: rdns,
            ip,
            osHint,
            osVersion: null,
            suggestedAssetType: inferAssetType(osHint, openPorts, displayHost),
            ouGroup: `Subnet ${rawCidr.split(/[\s,;]+/)[0]}`,
            distinguishedName: null,
            domain: domainQueried,
            lastLogon: new Date().toISOString().slice(0, 10),
            openPorts,
            reachable: true,
            portProbed: true,
            source: 'LAN Subnet Probe',
            alreadyInInventory: Boolean(existing),
            existingAssetId: existing?.id ?? null,
          });
        },
        signal,
        (completedCount) => {
          emitProgress({
            checked: completedCount,
            total: effectiveTotal,
            found: hostMap.size,
            phase: 'subnet',
          });
        }
      );

      emitProgress(
        { checked: scanRes.checkedCount, total: effectiveTotal, found: hostMap.size, phase: 'subnet' },
        true
      );

      totalTargetsChecked += scanRes.checkedCount;
      if (scanRes.aborted) aborted = true;

      if (!aborted && scanRes.checkedCount > 0 && hostMap.size === 0) {
        const hasLinkLocalTarget = spans.some(
          (s) => isLinkLocalIpv4(intToIp(s.start)) || isLinkLocalIpv4(intToIp(s.end))
        );
        if (hasLinkLocalTarget) {
          warnings.push(
            'The target includes link-local (169.254.x.x) addresses, which are typically virtual or metadata interfaces rather than LAN endpoints. Enter your real private subnet (e.g., 192.168.1.0/24 or 10.0.0.0/24).'
          );
        }
        warnings.push(
          `No reachable hosts answered on TCP ports ${ports.join(', ')} from this server (${os.platform()} / ${os.hostname()}). Make sure the server running PatchPilot has direct network access to the target subnet, or run PatchPilot / an on-prem connector inside your LAN.`
        );
      }
    } else if (mode === 'subnet') {
      throw new Error(
        'Provide an IPv4 CIDR, IP range, or address (e.g. 192.168.1.0/24 or 10.0.0.0/16) for Network Subnet scan.'
      );
    }
  }

  const hosts = Array.from(hostMap.values()).sort((a, b) => {
    if (a.alreadyInInventory !== b.alreadyInInventory) return a.alreadyInInventory ? 1 : -1;
    if (a.reachable !== b.reachable) return a.reachable ? -1 : 1;
    return a.hostname.localeCompare(b.hostname);
  });

  const reachableCount = hosts.filter((h) => h.reachable).length;
  const existingCount = hosts.filter((h) => h.alreadyInInventory).length;
  const newCount = hosts.length - existingCount;
  const portProbingEnabled = mode === 'ad' ? probePorts : true;

  if (mode === 'ad' && hosts.length > 0) {
    if (!probePorts) {
      warnings.push(
        'Port reachability probing was disabled (LDAP-only mode), so host online status was not tested. Enable "Verify reachability on TCP ports" to test live TCP reachability.'
      );
    } else if (reachableCount === 0 && !aborted) {
      warnings.push(
        `AD returned ${hosts.length} computer account(s), but none answered on TCP ports ${ports.join(', ')} from this host. This usually occurs when Windows Firewall blocks inbound SMB/RPC/WinRM (445/135/5985/3389), DNS resolution fails from this server, or endpoints are on a separate subnet.`
      );
    }
  }

  return {
    mode,
    domainQueried,
    cidrScanned,
    hosts,
    totalFound: hosts.length,
    reachableCount,
    newCount,
    existingCount,
    durationMs: Date.now() - startedAt,
    warnings,
    scannedAt: new Date().toISOString(),
    totalTargetsChecked,
    aborted,
    portProbingEnabled,
  };
}
