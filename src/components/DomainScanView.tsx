import {
  CheckCircle2,
  Clock,
  Download,
  FolderPlus,
  Globe,
  HardDrive,
  History,
  KeyRound,
  Network,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Square,
  Trash2,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import type {
  CredentialRef,
  DiscoveryProfile,
  DomainContextInfo,
  DomainDiscoveredHost,
  DomainScanJobRecord,
  DomainScanRequest,
  DomainScanResult,
  GovernanceSettings,
} from '../../shared/types.ts';
import { api } from '../api.ts';
import { formatShortDate } from './StatusBadge.tsx';
import { SegmentedToggle } from './ui/DashboardCharts.tsx';

const DEFAULT_PORTS_TEXT = '445, 135, 5985, 3389, 22, 443';

const CIDR_SPEED_PRESETS: Array<{
  id: 'fast' | 'balanced' | 'wan' | 'gentle';
  label: string;
  hint: string;
  timeoutMs: number;
  concurrency: number;
  delayMs: number;
  portProbeMode: 'parallel' | 'sequential';
}> = [
  {
    id: 'fast',
    label: 'Fast LAN',
    hint: '128 workers · 150ms · parallel',
    timeoutMs: 150,
    concurrency: 128,
    delayMs: 0,
    portProbeMode: 'parallel',
  },
  {
    id: 'balanced',
    label: 'Balanced',
    hint: '32 workers · 300ms · parallel',
    timeoutMs: 300,
    concurrency: 32,
    delayMs: 0,
    portProbeMode: 'parallel',
  },
  {
    id: 'wan',
    label: 'WAN / VPN',
    hint: '24 workers · 700ms · parallel',
    timeoutMs: 700,
    concurrency: 24,
    delayMs: 10,
    portProbeMode: 'parallel',
  },
  {
    id: 'gentle',
    label: 'Gentle',
    hint: '8 workers · 600ms · sequential',
    timeoutMs: 600,
    concurrency: 8,
    delayMs: 25,
    portProbeMode: 'sequential',
  },
];

const PORT_PROFILE_PRESETS: Array<{ label: string; ports: string }> = [
  { label: 'Default (6)', ports: DEFAULT_PORTS_TEXT },
  { label: 'Fast Core (4)', ports: '445, 3389, 22, 443' },
  { label: 'Windows / AD (4)', ports: '445, 135, 5985, 3389' },
  { label: 'Linux / Net (4)', ports: '22, 443, 80, 161' },
];

function estimateIpv4TargetCount(raw: string): number {
  const tokens = raw
    .split(/[\s,;]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  let total = 0;
  for (const token of tokens) {
    const cidr = token.match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
    if (cidr) {
      const prefix = Number(cidr[2]);
      if (prefix >= 0 && prefix <= 32) {
        if (prefix === 32) total += 1;
        else if (prefix === 31) total += 2;
        else total += Math.max(0, Math.pow(2, 32 - prefix) - 2);
      }
      continue;
    }
    const shortRange = token.match(/^\d{1,3}\.\d{1,3}\.\d{1,3}\.(\d{1,3})-(\d{1,3})$/);
    if (shortRange) {
      total += Math.abs(Number(shortRange[2]) - Number(shortRange[1])) + 1;
      continue;
    }
    const fullRange = token.match(/^(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (fullRange) {
      const toNum = (ip: string) =>
        ip.split('.').reduce((acc, part) => (acc * 256) + Number(part), 0);
      total += Math.abs(toNum(fullRange[2]) - toNum(fullRange[1])) + 1;
      continue;
    }
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(token)) total += 1;
  }
  return total;
}

function formatDurationEstimate(seconds: number): string {
  if (seconds < 1) return '<1s';
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const mins = Math.floor(seconds / 60);
  const secs = Math.round(seconds % 60);
  if (mins < 60) return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return remMins > 0 ? `${hrs}h ${remMins}m` : `${hrs}h`;
}

function parsePortsInput(text: string): number[] | undefined {
  const nums = text
    .split(/[\s,;]+/)
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
  return nums.length > 0 ? Array.from(new Set(nums)) : undefined;
}

export function DomainScanView({
  kind,
  canOperate,
  initialProfiles = [],
  credentialRefs = [],
  settings,
  onImported,
  onRefreshWorkspace,
  onNotify,
  onOpenAssets,
  onSwitchToCidr,
}: {
  kind: 'ad' | 'subnet';
  canOperate: boolean;
  initialProfiles?: DiscoveryProfile[];
  credentialRefs?: CredentialRef[];
  settings?: GovernanceSettings;
  onImported: () => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onOpenAssets: () => void;
  onSwitchToCidr?: () => void;
}) {
  const [autoDiscoveryBusy, setAutoDiscoveryBusy] = useState(false);
  const [autoDiscoveryEnroll, setAutoDiscoveryEnroll] = useState(
    Boolean(settings?.autoImportDiscoveredHosts)
  );
  const isDomain = kind === 'ad';
  const [context, setContext] = useState<DomainContextInfo | null>(null);
  const [loadingContext, setLoadingContext] = useState(true);

  const [domainInput, setDomainInput] = useState('');
  const [manualDomainOverride, setManualDomainOverride] = useState(false);
  const [ouFilter, setOuFilter] = useState('');
  const [adCredentialRefId, setAdCredentialRefId] = useState('');
  const [bindUsername, setBindUsername] = useState('');
  const [bindPassword, setBindPassword] = useState('');
  const [cidrInput, setCidrInput] = useState('');
  const [maxHostsInput, setMaxHostsInput] = useState(''); // blank = unlimited
  const [portsInput, setPortsInput] = useState(DEFAULT_PORTS_TEXT);
  const [timeoutMs, setTimeoutMs] = useState(isDomain ? 800 : 300);
  const [concurrency, setConcurrency] = useState(isDomain ? 8 : 32);
  const [delayMs, setDelayMs] = useState(isDomain ? 25 : 0);
  const [portProbeMode, setPortProbeMode] = useState<'parallel' | 'sequential'>(
    isDomain ? 'sequential' : 'parallel'
  );
  const [probePorts, setProbePorts] = useState(!isDomain);
  const [includeDisabled, setIncludeDisabled] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [result, setResult] = useState<DomainScanResult | null>(null);
  const [activeJobId, setActiveJobId] = useState<string | null>(null);
  const [activeJobMeta, setActiveJobMeta] = useState<Omit<DomainScanJobRecord, 'result'> | null>(null);
  const [scanHistory, setScanHistory] = useState<Array<Omit<DomainScanJobRecord, 'result'>>>([]);
  const [elapsedSec, setElapsedSec] = useState(0);
  const pollTimerRef = useRef<number | null>(null);
  const tickTimerRef = useRef<number | null>(null);

  const [profiles, setProfiles] = useState<DiscoveryProfile[]>(initialProfiles);
  const [newProfileName, setNewProfileName] = useState('');
  const [savingProfile, setSavingProfile] = useState(false);

  const [searchTerm, setSearchTerm] = useState('');
  const [filterScope, setFilterScope] = useState<'all' | 'new' | 'reachable' | 'existing'>('all');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  const [importing, setImporting] = useState(false);
  const [defaultSite, setDefaultSite] = useState('');
  const [defaultDepartment, setDefaultDepartment] = useState('IT Operations');

  useEffect(() => {
    setProfiles(initialProfiles);
  }, [initialProfiles]);

  const scopedProfiles = useMemo(
    () => profiles.filter((p) => p.request.mode === kind || p.request.mode === 'both'),
    [profiles, kind]
  );

  const adCredentials = useMemo(
    () =>
      credentialRefs.filter(
        (c) =>
          c.protocol === 'Domain User / Password' ||
          c.protocol === 'AD / LDAP Bind' ||
          c.protocol === 'WinRM / Kerberos' ||
          c.protocol === 'WinRM / NTLM'
      ),
    [credentialRefs]
  );

  const selectedAdCred = useMemo(
    () => adCredentials.find((c) => c.id === adCredentialRefId) || null,
    [adCredentials, adCredentialRefId]
  );

  const scopedHistory = useMemo(
    () => scanHistory.filter((job) => job.request.mode === kind || job.request.mode === 'both'),
    [scanHistory, kind]
  );

  const detectContext = async (notifyOnSuccess = false) => {
    setLoadingContext(true);
    try {
      const info = await api.getDomainInfo();
      setContext(info);
      if (isDomain && info.isDomainJoined) {
        if (!manualDomainOverride) setDomainInput('');
        setDefaultSite((prev) => prev || info.domainOrWorkgroup);
      }
      if (!isDomain && info.suggestedCidrs.length > 0) {
        setCidrInput((prev) => prev || info.suggestedCidrs.join(', '));
      }
      if (notifyOnSuccess) {
        if (isDomain) {
          onNotify(
            info.isDomainJoined
              ? `Detected AD domain: ${info.domainOrWorkgroup}`
              : `This host is not joined to an Active Directory domain (${info.domainOrWorkgroup}).`
          );
        } else {
          onNotify(
            info.suggestedCidrs.length > 0
              ? `Detected local subnet(s): ${info.suggestedCidrs.join(', ')}`
              : 'No routable local subnets detected. Enter a CIDR range manually.'
          );
        }
      }
    } catch (err) {
      onNotify(
        err instanceof Error
          ? err.message
          : isDomain
            ? 'Unable to detect domain info'
            : 'Unable to detect local subnets',
        true
      );
    } finally {
      setLoadingContext(false);
    }
  };

  const clearTimers = () => {
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
    if (tickTimerRef.current !== null) {
      window.clearInterval(tickTimerRef.current);
      tickTimerRef.current = null;
    }
  };

  const refreshJobHistory = async () => {
    try {
      const res = await api.getDomainScanJobs();
      const jobs = res.jobs || [];
      setScanHistory(jobs);
      return jobs;
    } catch {
      return [];
    }
  };

  const loadJobDetails = async (jobId: string, silent = false) => {
    try {
      const { job } = await api.getDomainScanJob(jobId);
      setActiveJobId(job.id);
      const { result: jobResult, ...meta } = job;
      setActiveJobMeta(meta);
      if (jobResult) {
        setResult(jobResult);
        if (!silent) {
          setSelectedIds(
            new Set(jobResult.hosts.filter((h) => !h.alreadyInInventory).map((h) => h.id))
          );
        }
      }
      if (job.status === 'Failed' && job.error) {
        setScanError(job.error);
      }
      return job;
    } catch (err) {
      if (!silent) {
        onNotify(err instanceof Error ? err.message : 'Unable to load scan job', true);
      }
      return null;
    }
  };

  const startPollingJob = (jobId: string, startedAtIso?: string) => {
    clearTimers();
    setScanning(true);
    setActiveJobId(jobId);
    const startMs = startedAtIso ? new Date(startedAtIso).getTime() : Date.now();
    setElapsedSec(Math.max(0, Math.floor((Date.now() - startMs) / 1000)));
    tickTimerRef.current = window.setInterval(() => {
      setElapsedSec(Math.max(0, Math.floor((Date.now() - startMs) / 1000)));
    }, 1000);

    pollTimerRef.current = window.setInterval(async () => {
      const job = await loadJobDetails(jobId, true);
      if (!job) return;
      if (job.status !== 'Running') {
        clearTimers();
        setScanning(false);
        await refreshJobHistory();
        const label = isDomain ? 'Domain scan' : 'CIDR scan';
        if (job.status === 'Completed' && job.result) {
          setSelectedIds(
            new Set(job.result.hosts.filter((h) => !h.alreadyInInventory).map((h) => h.id))
          );
          onNotify(
            `${label} complete in ${(job.result.durationMs / 1000).toFixed(1)}s: ${job.result.totalFound} host(s) found (${job.result.newCount} new, ${job.result.reachableCount} reachable).`
          );
        } else if (job.status === 'Cancelled') {
          onNotify(`${label} cancelled.`);
        } else if (job.status === 'Failed') {
          const msg = job.error || `${label} failed.`;
          setScanError(msg);
          onNotify(msg, true);
        }
      }
    }, 800);
  };

  useEffect(() => {
    detectContext(false);
    (async () => {
      const jobs = await refreshJobHistory();
      const matching = jobs.filter((j) => j.request.mode === kind || j.request.mode === 'both');
      if (matching.length > 0) {
        const latest = matching[0];
        await loadJobDetails(latest.id, true);
        if (latest.status === 'Running') {
          startPollingJob(latest.id, latest.startedAt);
        }
      }
    })();
    return () => {
      clearTimers();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind]);

  const buildCurrentRequest = (): DomainScanRequest => {
    const trimmedMax = maxHostsInput.trim();
    const parsedMax = trimmedMax === '' ? 0 : Math.max(0, Math.floor(Number(trimmedMax) || 0));
    const shouldProbe = isDomain ? probePorts : true;
    return {
      mode: kind,
      domain: isDomain && manualDomainOverride ? domainInput.trim() || undefined : undefined,
      ouFilter: isDomain ? ouFilter.trim() || undefined : undefined,
      cidr: isDomain ? undefined : cidrInput.trim() || undefined,
      maxHosts: parsedMax,
      probePorts: shouldProbe,
      ports: shouldProbe ? parsePortsInput(portsInput) : undefined,
      timeoutMs,
      concurrency,
      delayMs,
      portProbeMode,
      includeDisabled: isDomain ? includeDisabled : false,
      ...(isDomain && adCredentialRefId ? { adCredentialRefId } : {}),
    };
  };

  const applyProfile = (profile: DiscoveryProfile) => {
    const req = profile.request;
    if (isDomain) {
      if (req.domain) {
        setManualDomainOverride(true);
        setDomainInput(req.domain);
      } else {
        setManualDomainOverride(false);
        setDomainInput('');
      }
      setOuFilter(req.ouFilter || '');
      setAdCredentialRefId(req.adCredentialRefId || '');
      setBindPassword('');
      setProbePorts(Boolean(req.probePorts));
      setIncludeDisabled(req.includeDisabled !== false);
    } else {
      setCidrInput(req.cidr || '');
      setProbePorts(true);
    }
    setMaxHostsInput(req.maxHosts && req.maxHosts > 0 ? String(req.maxHosts) : '');
    setPortsInput(req.ports?.length ? req.ports.join(', ') : DEFAULT_PORTS_TEXT);
    setTimeoutMs(req.timeoutMs || (isDomain ? 800 : 300));
    setConcurrency(req.concurrency || (isDomain ? 8 : 32));
    setDelayMs(req.delayMs ?? (isDomain ? 25 : 0));
    setPortProbeMode(
      req.portProbeMode === 'sequential' || req.portProbeMode === 'parallel'
        ? req.portProbeMode
        : isDomain
          ? 'sequential'
          : 'parallel'
    );
    onNotify(`Loaded profile "${profile.name}".`);
  };

  const handleSaveProfile = async () => {
    const name = newProfileName.trim();
    if (!name) return;
    setSavingProfile(true);
    try {
      const res = await api.createDiscoveryProfile(name, buildCurrentRequest());
      setProfiles((prev) => [res.profile, ...prev]);
      setNewProfileName('');
      await onRefreshWorkspace?.();
      onNotify(`Saved ${isDomain ? 'domain' : 'CIDR'} profile "${res.profile.name}".`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to save profile', true);
    } finally {
      setSavingProfile(false);
    }
  };

  const handleDeleteProfile = async (profile: DiscoveryProfile) => {
    try {
      await api.deleteDiscoveryProfile(profile.id);
      setProfiles((prev) => prev.filter((p) => p.id !== profile.id));
      await onRefreshWorkspace?.();
      onNotify(`Deleted profile "${profile.name}".`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to delete profile', true);
    }
  };

  const handleStopScan = async () => {
    if (!activeJobId) return;
    try {
      await api.cancelDomainScanJob(activeJobId);
      onNotify('Cancellation requested for active scan job.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to stop scan', true);
    }
  };

  const handleRunScan = async () => {
    if (!isDomain && !cidrInput.trim()) {
      const msg =
        'Enter an IPv4 CIDR, IP range, or host IP (e.g. 192.168.1.0/24 or 10.0.0.1-50) before running a CIDR scan.';
      setScanError(msg);
      onNotify(msg, true);
      return;
    }
    clearTimers();
    setScanning(true);
    setScanError(null);
    setSelectedIds(new Set());

    try {
      const payload = {
        ...buildCurrentRequest(),
        ...(isDomain && bindUsername.trim() && bindPassword
          ? { bindUsername: bindUsername.trim(), bindPassword }
          : {}),
      };
      setBindPassword('');
      const { jobId, job } = await api.startDomainScanJob(payload);
      setActiveJobId(jobId);
      setActiveJobMeta(job);
      await refreshJobHistory();
      startPollingJob(jobId, job.startedAt);
      onNotify(
        isDomain
          ? 'Background domain scan started — results persist even if you refresh this tab.'
          : 'Background CIDR scan started — results persist even if you refresh this tab.'
      );
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : isDomain
            ? 'Domain scan failed to start.'
            : 'CIDR scan failed to start.';
      setScanError(message);
      setScanning(false);
      onNotify(message, true);
    }
  };

  const filteredHosts = useMemo(() => {
    if (!result) return [];
    const q = searchTerm.trim().toLowerCase();
    return result.hosts.filter((h) => {
      if (filterScope === 'new' && h.alreadyInInventory) return false;
      if (filterScope === 'existing' && !h.alreadyInInventory) return false;
      if (filterScope === 'reachable' && !h.reachable) return false;
      if (!q) return true;
      return (
        h.hostname.toLowerCase().includes(q) ||
        (h.ip || '').toLowerCase().includes(q) ||
        h.osHint.toLowerCase().includes(q) ||
        h.ouGroup.toLowerCase().includes(q) ||
        (h.subGroup || '').toLowerCase().includes(q) ||
        (h.ouPath || '').toLowerCase().includes(q) ||
        (h.adSite || '').toLowerCase().includes(q) ||
        (h.adDepartment || '').toLowerCase().includes(q) ||
        (h.adManagedBy || '').toLowerCase().includes(q) ||
        (h.adGroups || []).some((g) => g.toLowerCase().includes(q))
      );
    });
  }, [result, searchTerm, filterScope]);

  const toggleHost = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectAllVisible = () => {
    setSelectedIds(new Set(filteredHosts.map((h) => h.id)));
  };

  const selectAllNew = () => {
    if (!result) return;
    setSelectedIds(new Set(result.hosts.filter((h) => !h.alreadyInInventory).map((h) => h.id)));
  };

  const handleImport = async () => {
    if (!result || selectedIds.size === 0) return;
    const chosen: DomainDiscoveredHost[] = result.hosts.filter((h) => selectedIds.has(h.id));
    setImporting(true);
    try {
      const res = await api.importDomainHosts({
        hosts: chosen,
        defaultSite: defaultSite.trim() || undefined,
        defaultDepartment: defaultDepartment.trim() || undefined,
      });
      await onImported();
      setResult((prev) =>
        prev
          ? {
              ...prev,
              hosts: prev.hosts.map((h) =>
                selectedIds.has(h.id) ? { ...h, alreadyInInventory: true } : h
              ),
              newCount: Math.max(
                0,
                prev.hosts.filter((h) => !h.alreadyInInventory && !selectedIds.has(h.id)).length
              ),
              existingCount: prev.hosts.filter(
                (h) => h.alreadyInInventory || selectedIds.has(h.id)
              ).length,
            }
          : prev
      );
      setSelectedIds(new Set());
      onNotify(
        `Imported ${res.createdCount} new asset(s) and updated ${res.updatedCount} existing asset(s).`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to import discovered hosts', true);
    } finally {
      setImporting(false);
    }
  };

  const isNonWindows = Boolean(context && context.platform !== 'win32');
  const adUnavailableHere = isDomain && !loadingContext && Boolean(context && !context.adAvailable);
  const hasEffectiveAdDomain = Boolean(
    (manualDomainOverride && domainInput.trim()) || selectedAdCred?.domain?.trim()
  );
  const canQueryWithVaultFromNonWindows = Boolean(
    isNonWindows &&
      selectedAdCred &&
      hasEffectiveAdDomain &&
      selectedAdCred.secretPresent !== false
  );
  const adScanBlocked =
    isDomain &&
    ((isNonWindows && !canQueryWithVaultFromNonWindows) ||
      Boolean(!isNonWindows && context && !context.adAvailable && !hasEffectiveAdDomain));

  const cidrEstimate = useMemo(() => {
    if (isDomain) return null;
    const rawCount = estimateIpv4TargetCount(cidrInput);
    const cap = Number(maxHostsInput.trim());
    const targetCount = cap > 0 ? Math.min(rawCount, Math.floor(cap)) : rawCount;
    const portCount = (parsePortsInput(portsInput) ?? [445, 135, 5985, 3389, 22, 443]).length;
    if (targetCount <= 0) return null;
    const perHostWorstMs =
      (portProbeMode === 'parallel' ? timeoutMs : timeoutMs * portCount) + delayMs;
    const waves = Math.ceil(targetCount / Math.max(1, concurrency));
    const worstCaseSeconds = (waves * perHostWorstMs) / 1000;
    return { targetCount, portCount, worstCaseSeconds };
  }, [isDomain, cidrInput, maxHostsInput, portsInput, timeoutMs, concurrency, delayMs, portProbeMode]);

  const activeSpeedPresetId = CIDR_SPEED_PRESETS.find(
    (p) =>
      p.timeoutMs === timeoutMs &&
      p.concurrency === concurrency &&
      p.delayMs === delayMs &&
      p.portProbeMode === portProbeMode
  )?.id;

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
        <div>
          <h2 className="font-display text-lg font-bold text-slate-900 flex items-center gap-2">
            {isDomain ? (
              <Globe className="w-5 h-5 text-blue-700" />
            ) : (
              <Network className="w-5 h-5 text-blue-700" />
            )}
            <span>{isDomain ? 'Active Directory Domain Scan' : 'CIDR & Network Subnet Scan'}</span>
          </h2>
          <p className="text-xs text-slate-600 mt-0.5 max-w-2xl">
            {isDomain
              ? 'Read-only, paged Active Directory computer enumeration using LDAP/RootDSE (no RSAT required on Windows). Filter by OU or include disabled computer accounts.'
              : 'Read-only IPv4 discovery for CIDRs, IP ranges, or single host addresses over selected TCP management ports.'}
          </p>
        </div>
        <button
          onClick={onOpenAssets}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
        >
          <HardDrive className="w-3.5 h-3.5 text-slate-500" />
          <span>View Assets</span>
        </button>
      </div>

      {/* Dedicated Context Strip */}
      {isDomain ? (
        <div className="rounded-lg border border-slate-200 bg-white p-4 grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
          <div>
            <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
              Host Platform
            </div>
            <div className="font-medium text-slate-900 mt-0.5 font-mono">
              {loadingContext ? 'Detecting…' : context?.platform || 'Unknown'}
            </div>
          </div>
          <div>
            <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
              Detected Domain / Workgroup
            </div>
            <div className="font-medium text-slate-900 mt-0.5 truncate">
              {loadingContext ? 'Detecting…' : context?.domainOrWorkgroup || 'Not detected'}
            </div>
          </div>
          <div>
            <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
              Active Directory Status
            </div>
            <div
              className={`font-semibold mt-0.5 ${
                context?.adAvailable ? 'text-emerald-700' : 'text-amber-700'
              }`}
            >
              {loadingContext
                ? 'Checking…'
                : context?.adAvailable
                  ? 'AD-Joined (LDAP Ready)'
                  : 'Not AD-Joined'}
            </div>
          </div>
        </div>
      ) : (
        <div className="rounded-lg border border-slate-200 bg-white p-4 grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
          <div>
            <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
              Host Platform
            </div>
            <div className="font-medium text-slate-900 mt-0.5 font-mono">
              {loadingContext ? 'Detecting…' : context?.platform || 'Unknown'}
            </div>
          </div>
          <div className="sm:col-span-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Detected Local Subnets
              </span>
              <button
                type="button"
                onClick={() => detectContext(true)}
                disabled={loadingContext}
                className="text-[11px] text-blue-700 hover:underline disabled:opacity-50"
              >
                Re-detect
              </button>
            </div>
            {loadingContext ? (
              <div className="font-mono text-slate-500 mt-0.5">Detecting…</div>
            ) : context?.suggestedCidrs?.length ? (
              <div className="flex flex-wrap gap-1.5 mt-1">
                {context.suggestedCidrs.map((cidr) => (
                  <button
                    key={cidr}
                    type="button"
                    onClick={() =>
                      setCidrInput((prev) => {
                        const existing = prev
                          .split(',')
                          .map((s) => s.trim())
                          .filter(Boolean);
                        if (existing.includes(cidr)) return prev;
                        return [...existing, cidr].join(', ');
                      })
                    }
                    className="font-mono text-[11px] px-2 py-0.5 rounded border border-slate-200 bg-slate-50 text-slate-800 hover:border-blue-400 hover:bg-blue-50 hover:text-blue-800"
                  >
                    + {cidr}
                  </button>
                ))}
              </div>
            ) : (
              <div className="text-slate-500 mt-0.5">
                None detected — enter one or more CIDR blocks or IP ranges below.
              </div>
            )}
          </div>
        </div>
      )}

      {/* Context Warning Banner */}
      {adUnavailableHere && !canQueryWithVaultFromNonWindows && (
        <div className="rounded-lg border border-amber-200 bg-amber-50/70 px-4 py-3 text-xs text-amber-950 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-600" />
            <span>
              {isNonWindows ? (
                <>
                  This server runs <span className="font-mono">{context?.platform}</span> and is not AD-joined. Select a vaulted <span className="font-semibold">AD / LDAP Bind</span> credential profile below (requires OpenLDAP <span className="font-mono">ldapsearch</span>) or run PatchPilot on a domain-joined Windows host inside your network.
                </>
              ) : (
                <>
                  This Windows host is not joined to an Active Directory domain. Select a vaulted AD credential or enter a <span className="font-semibold">Custom</span> domain with LDAP access to query computer objects.
                </>
              )}
            </span>
          </div>
          {onSwitchToCidr && (
            <button
              type="button"
              onClick={onSwitchToCidr}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-300 bg-white text-xs font-medium text-amber-900 hover:bg-amber-100 whitespace-nowrap shrink-0 self-start sm:self-center"
            >
              <Network className="w-3.5 h-3.5" />
              <span>Switch to CIDR Scan</span>
            </button>
          )}
        </div>
      )}
      {!loadingContext && !isDomain && (
        <div className="rounded-lg border border-slate-200 bg-white px-4 py-3 text-xs text-slate-700 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="flex items-start gap-2.5 min-w-0">
            <Radar className="w-4 h-4 shrink-0 mt-0.5 text-blue-700" />
            <div className="space-y-0.5">
              <div className="font-semibold text-slate-900">
                Automatic Network Discovery Sweep (Laptops, Servers, VMs &amp; Mobile)
              </div>
              <div className="text-[11px] text-slate-500">
                {settings?.autoDiscoveryIntervalHours && settings.autoDiscoveryIntervalHours > 0
                  ? settings.manualScanOnly
                    ? `Schedule: Every ${settings.autoDiscoveryIntervalHours}h (paused while Manual Scan Only is enabled in Settings).`
                    : `Schedule: Runs automatically every ${settings.autoDiscoveryIntervalHours}h.`
                  : 'Schedule: Manual sweep only (configure interval under Settings → General).'}
                {settings?.lastAutoDiscoveryAt && (
                  <span className="font-mono ml-2 text-slate-600">
                    Last sweep: {formatShortDate(settings.lastAutoDiscoveryAt)}
                    {settings.lastAutoDiscoverySummary ? ` · ${settings.lastAutoDiscoverySummary}` : ''}
                  </span>
                )}
              </div>
            </div>
          </div>
          {canOperate && (
            <div className="flex flex-wrap items-center gap-3 shrink-0">
              <label className="inline-flex items-center gap-1.5 text-[11px] text-slate-600 cursor-pointer whitespace-nowrap">
                <input
                  type="checkbox"
                  checked={autoDiscoveryEnroll}
                  onChange={(e) => setAutoDiscoveryEnroll(e.target.checked)}
                />
                <span>Auto-enroll new endpoints</span>
              </label>
              <button
                type="button"
                disabled={autoDiscoveryBusy}
                onClick={async () => {
                  setAutoDiscoveryBusy(true);
                  try {
                    const res = await api.runAutoDiscovery({
                      cidrOverride: cidrInput.trim() || undefined,
                      autoEnroll: autoDiscoveryEnroll,
                    });
                    await (onRefreshWorkspace ? onRefreshWorkspace() : onImported());
                    onNotify(res.result.summary);
                  } catch (err) {
                    onNotify(err instanceof Error ? err.message : 'Auto-discovery sweep failed', true);
                  } finally {
                    setAutoDiscoveryBusy(false);
                  }
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${autoDiscoveryBusy ? 'animate-spin' : ''}`} />
                <span>{autoDiscoveryBusy ? 'Sweeping…' : 'Run Auto-Discovery Sweep'}</span>
              </button>
            </div>
          )}
        </div>
      )}

      {/* Dedicated Scan Configuration Form */}
      <section className="rounded-lg border border-slate-200 bg-white p-5 space-y-4">
        <div className="border-b border-slate-100 pb-3">
          <h3 className="text-sm font-semibold text-slate-900">
            {isDomain ? 'Domain Scan Parameters' : 'CIDR Scan Parameters'}
          </h3>
          <p className="text-[11px] text-slate-500 mt-0.5">
            {isDomain
              ? 'Leave Max Hosts blank (or 0) to enumerate every computer object in Active Directory.'
              : 'Leave Max Hosts blank (or 0) to scan every IP address across your target CIDRs and ranges.'}
          </p>
        </div>

        {isDomain ? (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 text-xs">
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="font-medium text-slate-700">AD Domain</label>
                <div className="flex items-center gap-2 text-[11px]">
                  <button
                    type="button"
                    onClick={() => detectContext(true)}
                    disabled={loadingContext}
                    className="text-blue-700 hover:underline disabled:opacity-50"
                  >
                    Re-detect
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setManualDomainOverride((v) => !v);
                      if (manualDomainOverride) setDomainInput('');
                    }}
                    className="text-slate-500 hover:text-slate-800 hover:underline"
                  >
                    {manualDomainOverride ? 'Use Auto' : 'Custom'}
                  </button>
                </div>
              </div>
              {manualDomainOverride ? (
                <input
                  type="text"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  placeholder="corp.example.com"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                />
              ) : (
                <div className="w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-xs font-mono text-slate-800 truncate">
                  {loadingContext
                    ? 'Auto-detecting…'
                    : context?.isDomainJoined
                      ? `${context.domainOrWorkgroup} (auto)`
                      : 'Auto-detect via RootDSE'}
                </div>
              )}
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">
                OU / Base DN Filter (Optional)
              </label>
              <input
                type="text"
                value={ouFilter}
                onChange={(e) => setOuFilter(e.target.value)}
                placeholder="e.g. OU=Workstations or full DN"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 mb-1">
                Max Hosts (blank = Unlimited)
              </label>
              <input
                type="number"
                min={0}
                value={maxHostsInput}
                onChange={(e) => setMaxHostsInput(e.target.value)}
                placeholder="Unlimited"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
              />
            </div>
            <div className="md:col-span-2 lg:col-span-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3 space-y-2.5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <label className="font-medium text-slate-800 flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-blue-700" />
                  <span>Vaulted AD Credential Profile</span>
                </label>
                {selectedAdCred && (
                  <span className="text-[11px] font-mono text-slate-600">
                    {selectedAdCred.protocol}
                    {selectedAdCred.useTls ? ' · TLS/LDAPS' : ''}
                    {selectedAdCred.port ? ` :${selectedAdCred.port}` : ''}
                    {selectedAdCred.username ? ` · ${selectedAdCred.username}` : ''}
                  </span>
                )}
              </div>
              <select
                value={adCredentialRefId}
                onChange={(e) => setAdCredentialRefId(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
              >
                <option value="">
                  None — use ephemeral manual bind or current domain-joined Windows session
                </option>
                {adCredentials.map((cred) => (
                  <option key={cred.id} value={cred.id}>
                    {cred.name} ({cred.protocol}
                    {cred.domain ? ` · ${cred.domain}` : ''}
                    {cred.username ? ` · ${cred.username}` : ''}
                    {cred.secretPresent === false ? ' · Missing Secret' : ''})
                  </option>
                ))}
              </select>
              {selectedAdCred?.secretPresent === false && (
                <p className="text-[11px] text-amber-700">
                  This credential profile does not currently have stored secret material in the vault. Update or rotate it in Credentials before running a domain scan.
                </p>
              )}
              {adCredentials.length === 0 && (
                <p className="text-[11px] text-slate-500">
                  No AD / Windows credentials saved yet. Create a Domain User / Password, AD / LDAP Bind, or WinRM profile under Credentials to run credentialed domain scans without typing secrets.
                </p>
              )}
            </div>

            {!isNonWindows && !adCredentialRefId && (
              <>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">
                    Ephemeral Bind Username (Optional)
                  </label>
                  <input
                    type="text"
                    autoComplete="off"
                    value={bindUsername}
                    onChange={(e) => setBindUsername(e.target.value)}
                    placeholder="CORP\\readonly-svc (blank = current user)"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-2">
                  <label className="block font-medium text-slate-700 mb-1">
                    Ephemeral Bind Password (Optional · never saved)
                  </label>
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={bindPassword}
                    onChange={(e) => setBindPassword(e.target.value)}
                    placeholder="Used once in memory only; leave blank for integrated Windows auth"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                  />
                </div>
              </>
            )}
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-4 text-xs">
            <div className="md:col-span-6">
              <label className="block font-medium text-slate-700 mb-1">
                IPv4 CIDRs / IP Ranges (comma-separated)
              </label>
              <input
                type="text"
                value={cidrInput}
                onChange={(e) => setCidrInput(e.target.value)}
                placeholder="192.168.1.0/24, 10.0.0.0/16, 172.16.0.1-50"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
              />
            </div>
            <div className="md:col-span-4">
              <label className="block font-medium text-slate-700 mb-1">
                TCP Ports (comma-separated)
              </label>
              <input
                type="text"
                value={portsInput}
                onChange={(e) => setPortsInput(e.target.value)}
                placeholder={DEFAULT_PORTS_TEXT}
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block font-medium text-slate-700 mb-1">
                Max Hosts
              </label>
              <input
                type="number"
                min={0}
                value={maxHostsInput}
                onChange={(e) => setMaxHostsInput(e.target.value)}
                placeholder="Unlimited"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
              />
            </div>

            <div className="md:col-span-12 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 pt-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-medium text-slate-500 mr-1">Speed preset:</span>
                {CIDR_SPEED_PRESETS.map((preset) => {
                  const selected = activeSpeedPresetId === preset.id;
                  return (
                    <button
                      key={preset.id}
                      type="button"
                      title={preset.hint}
                      onClick={() => {
                        setTimeoutMs(preset.timeoutMs);
                        setConcurrency(preset.concurrency);
                        setDelayMs(preset.delayMs);
                        setPortProbeMode(preset.portProbeMode);
                      }}
                      className={`px-2.5 py-1 rounded-md border text-[11px] font-medium transition-colors ${
                        selected
                          ? 'border-blue-600 bg-blue-50 text-blue-800'
                          : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-white hover:border-slate-300'
                      }`}
                    >
                      {preset.label}
                    </button>
                  );
                })}
              </div>
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[11px] font-medium text-slate-500 mr-1">Ports:</span>
                {PORT_PROFILE_PRESETS.map((pp) => {
                  const selected = portsInput.trim() === pp.ports;
                  return (
                    <button
                      key={pp.label}
                      type="button"
                      onClick={() => setPortsInput(pp.ports)}
                      className={`px-2 py-1 rounded-md border text-[11px] transition-colors ${
                        selected
                          ? 'border-slate-700 bg-slate-800 text-white'
                          : 'border-slate-200 bg-white text-slate-600 hover:border-slate-400'
                      }`}
                    >
                      {pp.label}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        <div className="flex flex-wrap items-center gap-4 text-xs">
          {isDomain && (
            <>
              <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={includeDisabled}
                  onChange={(e) => setIncludeDisabled(e.target.checked)}
                  className="rounded border-slate-300"
                />
                <span>Include disabled AD computer accounts</span>
              </label>
              <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={probePorts}
                  onChange={(e) => setProbePorts(e.target.checked)}
                  className="rounded border-slate-300"
                />
                <span>Verify reachability on TCP ports (required to detect Online vs Offline)</span>
              </label>
            </>
          )}

          <button
            type="button"
            onClick={() => setShowAdvanced((v) => !v)}
            className="text-blue-700 hover:underline font-medium"
          >
            {showAdvanced
              ? 'Hide Tuning Options'
              : isDomain
                ? 'Ports & Tuning Options'
                : 'Advanced Tuning Options'}
          </button>
        </div>

        {showAdvanced && (
          <div className="grid grid-cols-1 md:grid-cols-12 gap-4 pt-2 border-t border-slate-100 text-xs">
            {isDomain && (
              <div className="md:col-span-5">
                <label className="block font-medium text-slate-700 mb-1">
                  TCP Ports (sequential per host, comma-separated)
                </label>
                <input
                  type="text"
                  value={portsInput}
                  onChange={(e) => setPortsInput(e.target.value)}
                  placeholder={DEFAULT_PORTS_TEXT}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono"
                />
              </div>
            )}
            <div className={isDomain ? 'md:col-span-2' : 'md:col-span-3'}>
              <label className="block font-medium text-slate-700 mb-1">Timeout (100–10000ms)</label>
              <input
                type="number"
                min={100}
                max={10000}
                step={50}
                value={timeoutMs}
                onChange={(e) =>
                  setTimeoutMs(
                    Math.max(100, Math.min(10000, Number(e.target.value) || (isDomain ? 800 : 300)))
                  )
                }
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
              />
            </div>
            <div className={isDomain ? 'md:col-span-2' : 'md:col-span-3'}>
              <label className="block font-medium text-slate-700 mb-1">Workers (1–256)</label>
              <input
                type="number"
                min={1}
                max={256}
                value={concurrency}
                onChange={(e) =>
                  setConcurrency(
                    Math.max(1, Math.min(256, Number(e.target.value) || (isDomain ? 8 : 32)))
                  )
                }
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
              />
            </div>
            <div className={isDomain ? 'md:col-span-3' : 'md:col-span-3'}>
              <label className="block font-medium text-slate-700 mb-1">
                Pacing Delay (ms / host)
              </label>
              <input
                type="number"
                min={0}
                max={5000}
                step={10}
                value={delayMs}
                onChange={(e) =>
                  setDelayMs(Math.max(0, Math.min(5000, Number(e.target.value) || 0)))
                }
                className="w-full rounded-lg border border-slate-300 px-3 py-2 text-xs font-mono tabular-nums"
              />
            </div>
            {!isDomain && (
              <div className="md:col-span-3">
                <label className="block font-medium text-slate-700 mb-1">Port Probe Mode</label>
                <select
                  value={portProbeMode}
                  onChange={(e) =>
                    setPortProbeMode(e.target.value === 'sequential' ? 'sequential' : 'parallel')
                  }
                  className="w-full rounded-lg border border-slate-300 bg-white px-2.5 py-2 text-xs"
                >
                  <option value="parallel">Parallel (fastest)</option>
                  <option value="sequential">Sequential (low burst)</option>
                </select>
              </div>
            )}
          </div>
        )}

        <div className="text-[11px] text-slate-500 border-t border-slate-100 pt-2.5 flex flex-wrap items-center justify-between gap-2">
          <span>
            Strictly read-only ({concurrency} workers · {timeoutMs}ms timeout · {portProbeMode} ports · {delayMs}ms delay). Recorded in the audit log.
          </span>
          {cidrEstimate && (
            <span className="font-mono text-slate-700 tabular-nums">
              {cidrEstimate.targetCount.toLocaleString()} hosts × {cidrEstimate.portCount} ports · est. ≤{formatDurationEstimate(cidrEstimate.worstCaseSeconds)} worst-case
            </span>
          )}
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-1">
          <div className="flex flex-wrap items-center gap-2">
            {canOperate && (
              <>
                <input
                  value={newProfileName}
                  onChange={(e) => setNewProfileName(e.target.value)}
                  placeholder={isDomain ? 'Save domain profile…' : 'Save CIDR profile…'}
                  className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs w-48"
                />
                <button
                  type="button"
                  disabled={savingProfile || !newProfileName.trim()}
                  onClick={handleSaveProfile}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 disabled:opacity-45 whitespace-nowrap"
                >
                  <FolderPlus className="w-3.5 h-3.5" />
                  <span>Save Profile</span>
                </button>
              </>
            )}
          </div>
          <div className="flex items-center gap-2 justify-end">
            {scanning && (
              <button
                type="button"
                onClick={handleStopScan}
                className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-lg border border-red-300 bg-red-50 text-red-800 text-xs font-semibold hover:bg-red-100 whitespace-nowrap shrink-0"
              >
                <Square className="w-3.5 h-3.5 fill-current" />
                <span>Stop Scan</span>
              </button>
            )}
            <button
              type="button"
              disabled={!canOperate || scanning || adScanBlocked}
              title={
                adScanBlocked
                  ? isNonWindows
                    ? 'Active Directory scanning requires running PatchPilot on a domain-joined Windows host'
                    : 'Join this host to AD or enter a custom domain name'
                  : undefined
              }
              onClick={handleRunScan}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
              <span>
                {scanning
                  ? 'Running in Background…'
                  : isDomain
                    ? 'Run Domain Scan'
                    : 'Run CIDR Scan'}
              </span>
            </button>
          </div>
        </div>

        {/* Live Background Progress Bar */}
        {scanning && (() => {
          const prog = activeJobMeta?.progress;
          const pct =
            prog && prog.total > 0
              ? Math.min(100, Math.round((prog.checked / prog.total) * 100))
              : null;
          return (
            <div className="rounded-lg border border-blue-200 bg-blue-50 p-3 text-xs text-blue-900 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <div className="font-semibold flex items-center gap-2">
                  <RefreshCw className="w-3.5 h-3.5 animate-spin text-blue-700" />
                  <span>
                    {prog && prog.total > 0
                      ? `${prog.phase === 'ad' ? 'Checking AD hosts' : 'Scanning subnet'}: ${prog.checked.toLocaleString()} / ${prog.total.toLocaleString()} (${pct}%) · ${prog.found.toLocaleString()} found`
                      : isDomain
                        ? 'Background domain scan running'
                        : 'Background CIDR scan running'}
                  </span>
                </div>
                <span className="font-mono tabular-nums text-[11px] flex items-center gap-1">
                  <Clock className="w-3.5 h-3.5" />
                  {elapsedSec}s elapsed
                </span>
              </div>
              <div className="h-1.5 w-full rounded bg-blue-100 overflow-hidden">
                {pct !== null ? (
                  <div
                    className="h-full bg-blue-600 rounded transition-all duration-300"
                    style={{ width: `${Math.max(2, pct)}%` }}
                  />
                ) : (
                  <div className="h-full w-2/5 bg-blue-600 animate-pulse rounded" />
                )}
              </div>
              <div className="text-[11px] text-blue-800">
                Job ID <span className="font-mono">{activeJobId?.slice(0, 12)}</span> ·{' '}
                {activeJobMeta?.request.cidr ? (
                  <span className="font-mono">{activeJobMeta.request.cidr} · </span>
                ) : null}
                Safe to refresh or leave this tab — results persist automatically.
              </div>
            </div>
          );
        })()}

        {/* Saved Profiles for this scan type */}
        {scopedProfiles.length > 0 && (
          <div className="border-t border-slate-100 pt-3 space-y-2">
            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
              {isDomain ? 'Saved Domain Profiles' : 'Saved CIDR Profiles'}
            </div>
            <div className="flex flex-wrap gap-2">
              {scopedProfiles.map((p) => (
                <div
                  key={p.id}
                  className="inline-flex items-center rounded-md border border-slate-200 bg-slate-50 overflow-hidden text-xs"
                >
                  <button
                    type="button"
                    onClick={() => applyProfile(p)}
                    className="px-2.5 py-1 font-medium text-slate-800 hover:bg-blue-50 hover:text-blue-800"
                    title={
                      isDomain
                        ? `Domain: ${p.request.domain || 'Auto'}${p.request.ouFilter ? ` · ${p.request.ouFilter}` : ''}`
                        : `CIDR: ${p.request.cidr || 'None'}`
                    }
                  >
                    {p.name}
                  </button>
                  {canOperate && (
                    <button
                      type="button"
                      onClick={() => handleDeleteProfile(p)}
                      aria-label={`Delete profile ${p.name}`}
                      className="px-1.5 py-1 text-slate-400 hover:text-red-700 hover:bg-red-50 border-l border-slate-200"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {!canOperate && (
          <div className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 rounded px-3 py-2">
            Administrator or Operator role is required to run discovery scans and import hosts.
          </div>
        )}

        {scanError && (
          <div className="text-xs text-red-800 bg-red-50 border border-red-200 rounded px-3 py-2 flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-600" />
            <span>{scanError}</span>
          </div>
        )}
      </section>

      {/* Scoped Scan Job History */}
      {scopedHistory.length > 0 && (
        <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-2.5">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
            <History className="w-4 h-4 text-slate-500" />
            <span>
              {isDomain ? 'Recent Domain Scans' : 'Recent CIDR Scans'} ({scopedHistory.length})
            </span>
          </div>
          <div className="flex flex-wrap gap-2">
            {scopedHistory.slice(0, 8).map((job) => {
              const selected = activeJobId === job.id;
              return (
                <button
                  key={job.id}
                  type="button"
                  onClick={() => {
                    loadJobDetails(job.id);
                    if (job.status === 'Running') {
                      startPollingJob(job.id, job.startedAt);
                    }
                  }}
                  className={`px-3 py-1.5 rounded-lg border text-left text-[11px] transition-colors ${
                    selected
                      ? 'border-blue-600 bg-blue-50 text-blue-900'
                      : 'border-slate-200 bg-slate-50 hover:bg-white text-slate-700'
                  }`}
                >
                  <div className="font-semibold flex items-center gap-1.5">
                    <span className="font-mono">
                      {!isDomain && job.request.cidr
                        ? job.request.cidr
                        : job.request.domain || (job.request.mode === 'both' ? 'COMBINED' : 'AD')}
                    </span>
                    <span
                      className={
                        job.status === 'Completed'
                          ? 'text-emerald-700'
                          : job.status === 'Running'
                            ? 'text-blue-700'
                            : 'text-amber-700'
                      }
                    >
                      · {job.status}
                    </span>
                  </div>
                  <div className="font-mono text-[10px] text-slate-500 tabular-nums">
                    {job.totalFound} host(s) · {new Date(job.startedAt).toLocaleString()}
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {/* Warnings */}
      {result && result.warnings.length > 0 && (
        <div className="rounded-lg border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900 space-y-1">
          <div className="font-semibold">Discovery Notes</div>
          {result.warnings.map((w, i) => (
            <div key={i}>{w}</div>
          ))}
        </div>
      )}

      {/* Results Area */}
      {result ? (
        <section className="space-y-4">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Discovered Hosts
              </div>
              <div className="font-display text-2xl font-bold text-slate-900 tabular-nums mt-1">
                {result.totalFound.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                {(result.durationMs / 1000).toFixed(1)}s
                {typeof result.totalTargetsChecked === 'number'
                  ? ` · ${result.totalTargetsChecked.toLocaleString()} checked${
                      result.durationMs > 0 && result.totalTargetsChecked > 0
                        ? ` (${Math.round(result.totalTargetsChecked / (result.durationMs / 1000))}/s)`
                        : ''
                    }`
                  : ''}
              </div>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Reachable Online
              </div>
              {result.portProbingEnabled === false ? (
                <>
                  <div className="font-display text-2xl font-bold text-slate-500 tabular-nums mt-1">
                    Not Probed
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5">
                    LDAP-only mode (TCP probe off)
                  </div>
                </>
              ) : (
                <>
                  <div className="font-display text-2xl font-bold text-emerald-700 tabular-nums mt-1">
                    {result.reachableCount.toLocaleString()}
                  </div>
                  <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                    {result.totalFound > 0
                      ? `${Math.round((result.reachableCount / result.totalFound) * 100)}% responding`
                      : '0% responding'}
                  </div>
                </>
              )}
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                New to Inventory
              </div>
              <div className="font-display text-2xl font-bold text-blue-700 tabular-nums mt-1">
                {result.newCount.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">Ready to import</div>
            </div>
            <div className="rounded-lg border border-slate-200 bg-white p-4">
              <div className="text-[11px] uppercase tracking-wide font-semibold text-slate-400">
                Already Tracked
              </div>
              <div className="font-display text-2xl font-bold text-slate-700 tabular-nums mt-1">
                {result.existingCount.toLocaleString()}
              </div>
              <div className="text-[11px] text-slate-500 mt-0.5">Matched hostname/IP</div>
            </div>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-200 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <div className="relative">
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                  <input
                    value={searchTerm}
                    onChange={(e) => setSearchTerm(e.target.value)}
                    placeholder={
                      isDomain
                        ? 'Filter hostname, IP, OS, OU, AD group…'
                        : 'Filter hostname, IP, OS…'
                    }
                    className="pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 text-xs w-56"
                  />
                </div>
                <SegmentedToggle
                  value={filterScope}
                  onChange={setFilterScope}
                  options={[
                    { value: 'all', label: `All (${result.totalFound})` },
                    { value: 'new', label: `New (${result.newCount})` },
                    { value: 'reachable', label: `Online (${result.reachableCount})` },
                    { value: 'existing', label: `Tracked (${result.existingCount})` },
                  ]}
                />
              </div>

              <div className="flex flex-wrap items-center gap-2 text-xs">
                <input
                  value={defaultSite}
                  onChange={(e) => setDefaultSite(e.target.value)}
                  placeholder="Site for import"
                  className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs w-36"
                />
                <input
                  value={defaultDepartment}
                  onChange={(e) => setDefaultDepartment(e.target.value)}
                  placeholder="Department"
                  className="rounded-lg border border-slate-300 px-2.5 py-1.5 text-xs w-32"
                />
                <button
                  type="button"
                  onClick={selectAllNew}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  Select New
                </button>
                <button
                  type="button"
                  onClick={selectAllVisible}
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap"
                >
                  Select Visible
                </button>
                <button
                  type="button"
                  disabled={!canOperate || importing || selectedIds.size === 0}
                  onClick={handleImport}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-700 text-white font-semibold hover:bg-emerald-800 disabled:opacity-50 whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>
                    {importing
                      ? 'Importing…'
                      : `Import Selected (${selectedIds.size.toLocaleString()})`}
                  </span>
                </button>
              </div>
            </div>

            {filteredHosts.length === 0 ? (
              <div className="p-10 text-center space-y-2">
                <div className="text-xs font-semibold text-slate-700">
                  {result.totalFound === 0
                    ? 'No reachable hosts found'
                    : 'No discovered hosts match the active filter'}
                </div>
                <p className="text-[11px] text-slate-500 max-w-md mx-auto">
                  {result.totalFound === 0
                    ? isDomain
                      ? 'No Active Directory computer objects were returned. Verify LDAP access to a domain controller, credentials, and OU filter.'
                      : 'None of the checked addresses answered on the selected TCP ports from this server. Verify routing to the target subnet or use an on-prem connector.'
                    : 'Clear the search box or switch the scope filter above to view all discovered hosts.'}
                </p>
                {result.totalFound === 0 && result.warnings.length > 0 && (
                  <div className="mt-2 max-w-xl mx-auto rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-left text-[11px] text-amber-900 space-y-1">
                    {result.warnings.map((w, idx) => (
                      <div key={idx}>{w}</div>
                    ))}
                  </div>
                )}
              </div>
            ) : (
              <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 text-slate-500 uppercase tracking-wide text-[10px] sticky top-0 z-10">
                    <tr>
                      <th className="w-10 px-4 py-2.5">
                        <input
                          type="checkbox"
                          aria-label="Toggle all visible hosts"
                          checked={
                            filteredHosts.length > 0 &&
                            filteredHosts.every((h) => selectedIds.has(h.id))
                          }
                          onChange={(e) => {
                            if (e.target.checked) selectAllVisible();
                            else setSelectedIds(new Set());
                          }}
                        />
                      </th>
                      <th className="px-3 py-2.5 font-semibold">Hostname</th>
                      <th className="px-3 py-2.5 font-semibold">IPv4</th>
                      <th className="px-3 py-2.5 font-semibold">OS / Role Hint</th>
                      {isDomain && (
                        <>
                          <th className="px-3 py-2.5 font-semibold">Group / Sub-Group &amp; OU</th>
                          <th className="px-3 py-2.5 font-semibold">AD Details &amp; Security Groups</th>
                        </>
                      )}
                      <th className="px-3 py-2.5 font-semibold">Open Ports</th>
                      <th className="px-3 py-2.5 font-semibold">Source</th>
                      <th className="px-3 py-2.5 font-semibold">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredHosts.map((h) => {
                      const checked = selectedIds.has(h.id);
                      return (
                        <tr
                          key={h.id}
                          onClick={() => toggleHost(h.id)}
                          className={`cursor-pointer transition-colors ${
                            checked ? 'bg-blue-50/40' : 'hover:bg-slate-50'
                          }`}
                        >
                          <td className="px-4 py-2.5" onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              aria-label={`Select ${h.hostname}`}
                              checked={checked}
                              onChange={() => toggleHost(h.id)}
                            />
                          </td>
                          <td className="px-3 py-2.5 font-medium text-slate-900">
                            <div className="flex items-center gap-1.5">
                              {h.suggestedAssetType.includes('Server') ? (
                                <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                              ) : (
                                <Globe className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                              )}
                              <span>{h.hostname}</span>
                            </div>
                          </td>
                          <td className="px-3 py-2.5 font-mono text-slate-700 tabular-nums">
                            {h.ip || '—'}
                          </td>
                          <td className="px-3 py-2.5 text-slate-700">
                            <div>{h.osHint}</div>
                            {h.osVersion && (
                              <div className="font-mono text-[10px] text-slate-400">
                                {h.osVersion}
                              </div>
                            )}
                          </td>
                          {isDomain && (
                            <>
                              <td className="px-3 py-2.5 text-slate-700">
                                <div className="font-medium text-slate-900">
                                  {h.ouGroup}
                                  {h.subGroup && (
                                    <span className="font-normal text-slate-500">
                                      {' '}› {h.subGroup}
                                    </span>
                                  )}
                                </div>
                                {h.ouPath && (
                                  <div className="font-mono text-[10px] text-slate-400 truncate max-w-[210px]">
                                    {h.ouPath}
                                  </div>
                                )}
                              </td>
                              <td className="px-3 py-2.5 text-slate-600">
                                {(h.adSite || h.adDepartment || h.adManagedBy) && (
                                  <div className="text-[11px] text-slate-700">
                                    {[h.adSite, h.adDepartment, h.adManagedBy]
                                      .filter(Boolean)
                                      .join(' · ')}
                                  </div>
                                )}
                                {(h.adGroups || []).length > 0 && (
                                  <div className="flex flex-wrap gap-1 mt-0.5">
                                    {(h.adGroups || []).slice(0, 3).map((grp) => (
                                      <span
                                        key={grp}
                                        className="rounded border border-slate-200 bg-slate-50 px-1 py-0 text-[10px] font-mono text-slate-600"
                                      >
                                        {grp}
                                      </span>
                                    ))}
                                    {(h.adGroups || []).length > 3 && (
                                      <span
                                        title={(h.adGroups || []).join(', ')}
                                        className="text-[10px] font-mono text-slate-400"
                                      >
                                        +{(h.adGroups || []).length - 3}
                                      </span>
                                    )}
                                  </div>
                                )}
                                {!h.adSite &&
                                  !h.adDepartment &&
                                  !h.adManagedBy &&
                                  !(h.adGroups && h.adGroups.length > 0) && (
                                    <span className="text-slate-400">—</span>
                                  )}
                              </td>
                            </>
                          )}
                          <td className="px-3 py-2.5 font-mono text-[11px] text-slate-600 tabular-nums">
                            {h.openPorts.length > 0 ? h.openPorts.join(', ') : '—'}
                          </td>
                          <td className="px-3 py-2.5 text-slate-500">{h.source}</td>
                          <td className="px-3 py-2.5 whitespace-nowrap">
                            {h.alreadyInInventory ? (
                              <span className="inline-flex items-center gap-1 text-emerald-700 font-medium">
                                <CheckCircle2 className="w-3.5 h-3.5" />
                                <span>Tracked</span>
                              </span>
                            ) : h.reachable ? (
                              <span className="text-blue-700 font-medium">New · Online</span>
                            ) : h.portProbed === false || result.portProbingEnabled === false ? (
                              <span
                                className="text-slate-500"
                                title="LDAP-only scan: TCP port probing was disabled"
                              >
                                New · Not Probed
                              </span>
                            ) : (
                              <span
                                className="text-slate-500"
                                title="No configured TCP ports responded from this server"
                              >
                                New · Offline
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      ) : (
        <section className="rounded-lg border border-dashed border-slate-300 bg-white p-10 text-center space-y-2">
          {isDomain ? (
            <Globe className="w-8 h-8 text-slate-300 mx-auto" />
          ) : (
            <Network className="w-8 h-8 text-slate-300 mx-auto" />
          )}
          <div className="text-sm font-semibold text-slate-800">
            {isDomain
              ? isNonWindows
                ? 'Active Directory scanning is unavailable on this Linux server'
                : 'Ready for Active Directory domain scan'
              : 'Ready for CIDR & subnet scan'}
          </div>
          <p className="text-xs text-slate-500 max-w-md mx-auto">
            {isDomain ? (
              isNonWindows ? (
                <>
                  Active Directory discovery queries LDAP using Windows domain credentials and requires hosting PatchPilot on a domain-joined Windows machine.
                </>
              ) : (
                <>
                  Click <span className="font-medium text-slate-700">Run Domain Scan</span> to enumerate Active Directory computer objects with optional OU filtering.
                </>
              )
            ) : (
              <>
                Enter one or more IPv4 CIDRs or IP ranges above, then click{' '}
                <span className="font-medium text-slate-700">Run CIDR Scan</span>.
              </>
            )}
          </p>
        </section>
      )}
    </div>
  );
}
