import { useEffect, useMemo, useRef, useState } from 'react';
import type {
  CredentialRef,
  DiscoveryProfile,
  DomainContextInfo,
  DomainDiscoveredHost,
  DomainScanJobRecord,
  DomainScanRequest,
  DomainScanResult,
} from '../../../shared/types.ts';
import { api } from '../../api.ts';
import { refreshActivitySnapshot, stopActiveScanGlobal } from '../../utils/activityStore.ts';
import type { HostFilterScope } from './DomainScanResultsTable.tsx';
import { CIDR_SPEED_PRESETS, DEFAULT_PORTS_TEXT, estimateIpv4TargetCount, parsePortsInput } from './domainScanUtils.ts';

export function useDomainScanController(params: {
  kind: 'ad' | 'subnet';
  initialProfiles: DiscoveryProfile[];
  credentialRefs: CredentialRef[];
  defaultAutoEnrollNewHosts?: boolean;
  onImported: () => Promise<void>;
  onRefreshWorkspace?: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
  onPromptAddCredentials?: (actionTitle?: string, targetLabel?: string) => Promise<boolean>;
}) {
  const {
    kind,
    initialProfiles,
    credentialRefs,
    defaultAutoEnrollNewHosts = false,
    onImported,
    onRefreshWorkspace,
    onNotify,
    onPromptAddCredentials,
  } = params;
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
  const [maxHostsInput, setMaxHostsInput] = useState('');
  const [portsInput, setPortsInput] = useState(DEFAULT_PORTS_TEXT);
  const [timeoutMs, setTimeoutMs] = useState(isDomain ? 800 : 300);
  const [concurrency, setConcurrency] = useState(isDomain ? 8 : 32);
  const [delayMs, setDelayMs] = useState(isDomain ? 25 : 0);
  const [portProbeMode, setPortProbeMode] = useState<'parallel' | 'sequential'>(isDomain ? 'sequential' : 'parallel');
  const [probePorts, setProbePorts] = useState(!isDomain);
  const [includeDisabled, setIncludeDisabled] = useState(true);
  const [windowsOnly, setWindowsOnly] = useState(true);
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
  const hasManuallyChosenAdCred = useRef(false);

  const [profiles, setProfiles] = useState<DiscoveryProfile[]>(initialProfiles);
  const [newProfileName, setNewProfileName] = useState('');
  const [savingProfile, setSavingProfile] = useState(false);

  const [searchTerm, setSearchTerm] = useState('');
  const [filterScope, setFilterScope] = useState<HostFilterScope>('all');
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [importing, setImporting] = useState(false);
  const [defaultSite, setDefaultSite] = useState('');
  const [defaultDepartment, setDefaultDepartment] = useState('IT Operations');
  const [autoScanNewHosts, setAutoScanNewHosts] = useState(true);
  const [autoEnrollNewHosts, setAutoEnrollNewHosts] = useState(defaultAutoEnrollNewHosts);
  const autoEnrollRef = useRef(autoEnrollNewHosts);
  const autoScanRef = useRef(autoScanNewHosts);
  const adCredRef = useRef(adCredentialRefId);
  const defaultSiteRef = useRef(defaultSite);
  const defaultDeptRef = useRef(defaultDepartment);
  const autoEnrolledJobIdsRef = useRef<Set<string>>(new Set());

  useEffect(() => { autoEnrollRef.current = autoEnrollNewHosts; }, [autoEnrollNewHosts]);
  useEffect(() => { autoScanRef.current = autoScanNewHosts; }, [autoScanNewHosts]);
  useEffect(() => { adCredRef.current = adCredentialRefId; }, [adCredentialRefId]);
  useEffect(() => { defaultSiteRef.current = defaultSite; }, [defaultSite]);
  useEffect(() => { defaultDeptRef.current = defaultDepartment; }, [defaultDepartment]);

  useEffect(() => setProfiles(initialProfiles), [initialProfiles]);

  const scopedProfiles = useMemo(() => profiles.filter((p) => p.request.mode === kind || p.request.mode === 'both'), [profiles, kind]);
  const adCredentials = useMemo(
    () =>
      isDomain
        ? credentialRefs.filter(
            (c) => c.protocol === 'Domain User / Password' || c.protocol === 'AD / LDAP Bind' || c.protocol === 'WinRM / Kerberos' || c.protocol === 'WinRM / NTLM'
          )
        : credentialRefs,
    [credentialRefs, isDomain]
  );
  const selectedAdCred = useMemo(() => adCredentials.find((c) => c.id === adCredentialRefId) || null, [adCredentials, adCredentialRefId]);

  useEffect(() => {
    if (hasManuallyChosenAdCred.current || adCredentialRefId) return;
    const preferred = adCredentials.find((c) => c.secretPresent !== false);
    if (preferred) setAdCredentialRefId(preferred.id);
  }, [adCredentials, adCredentialRefId]);

  const scopedHistory = useMemo(() => scanHistory.filter((job) => job.request.mode === kind || job.request.mode === 'both'), [scanHistory, kind]);

  const detectContext = async (notifyOnSuccess = false) => {
    setLoadingContext(true);
    try {
      const info = await api.getDomainInfo();
      setContext(info);
      if (isDomain && info.isDomainJoined) {
        if (!manualDomainOverride) setDomainInput('');
        setDefaultSite((prev) => prev || info.domainOrWorkgroup);
      }
      if (!isDomain && info.suggestedCidrs.length > 0) setCidrInput((prev) => prev || info.suggestedCidrs.join(', '));
      if (notifyOnSuccess) {
        onNotify(
          isDomain
            ? info.isDomainJoined
              ? `Detected AD domain: ${info.domainOrWorkgroup}`
              : `This host is not joined to an Active Directory domain (${info.domainOrWorkgroup}).`
            : info.suggestedCidrs.length > 0
              ? `Detected local subnet(s): ${info.suggestedCidrs.join(', ')}`
              : 'No routable local subnets detected. Enter a CIDR range manually.'
        );
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : isDomain ? 'Unable to detect domain info' : 'Unable to detect local subnets', true);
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
        if (!silent) setSelectedIds(new Set(jobResult.hosts.filter((h) => !h.alreadyInInventory).map((h) => h.id)));
      }
      if (job.status === 'Failed' && job.error) setScanError(job.error);
      return job;
    } catch (err) {
      if (!silent) onNotify(err instanceof Error ? err.message : 'Unable to load scan job', true);
      return null;
    }
  };

  const startPollingJob = (jobId: string, startedAtIso?: string) => {
    clearTimers();
    setScanning(true);
    setActiveJobId(jobId);
    const startMs = startedAtIso ? new Date(startedAtIso).getTime() : Date.now();
    setElapsedSec(Math.max(0, Math.floor((Date.now() - startMs) / 1000)));
    tickTimerRef.current = window.setInterval(() => setElapsedSec(Math.max(0, Math.floor((Date.now() - startMs) / 1000))), 1000);
    pollTimerRef.current = window.setInterval(async () => {
      const job = await loadJobDetails(jobId, true);
      if (!job || job.status === 'Running') return;
      clearTimers();
      setScanning(false);
      await refreshJobHistory();
      const label = isDomain ? 'Domain scan' : 'CIDR scan';
      if (job.status === 'Completed' && job.result) {
        const newHosts = job.result.hosts.filter((h) => !h.alreadyInInventory);
        if (!isDomain && autoEnrollRef.current && newHosts.length > 0 && !autoEnrolledJobIdsRef.current.has(job.id)) {
          autoEnrolledJobIdsRef.current.add(job.id);
          try {
            const importRes = await api.importDomainHosts({
              hosts: newHosts,
              defaultSite: defaultSiteRef.current.trim() || undefined,
              defaultDepartment: defaultDeptRef.current.trim() || undefined,
              credentialRefId: adCredRef.current ? adCredRef.current : null,
              autoScanNewHosts: autoScanRef.current,
            });
            await onImported();
            const newIdSet = new Set(newHosts.map((h) => h.id));
            setResult((prev) =>
              prev
                ? {
                    ...prev,
                    hosts: prev.hosts.map((h) => (newIdSet.has(h.id) ? { ...h, alreadyInInventory: true } : h)),
                    newCount: 0,
                    existingCount: prev.hosts.length,
                  }
                : prev
            );
            setSelectedIds(new Set());
            onNotify(
              `${label} complete in ${(job.result.durationMs / 1000).toFixed(1)}s: found ${job.result.totalFound} host(s), auto-added ${importRes.createdCount} new device(s)${
                importRes.autoScanStarted ? ' and started full inventory scanning.' : '.'
              }`
            );
          } catch (err) {
            setSelectedIds(new Set(newHosts.map((h) => h.id)));
            onNotify(
              `${label} complete (${job.result.totalFound} found), but auto-add failed: ${err instanceof Error ? err.message : 'unknown error'}`,
              true
            );
          }
        } else {
          setSelectedIds(new Set(newHosts.map((h) => h.id)));
          const skippedSuffix =
            job.result.skippedNonWindowsCount && job.result.skippedNonWindowsCount > 0
              ? ` · skipped ${job.result.skippedNonWindowsCount} printer/non-Windows`
              : '';
          onNotify(`${label} complete in ${(job.result.durationMs / 1000).toFixed(1)}s: ${job.result.totalFound} host(s) found (${job.result.newCount} new, ${job.result.reachableCount} reachable${skippedSuffix}).`);
        }
      } else if (job.status === 'Cancelled') {
        onNotify(`${label} cancelled.`);
      } else if (job.status === 'Failed') {
        const msg = job.error || `${label} failed.`;
        setScanError(msg);
        onNotify(msg, true);
      }
    }, 800);
  };

  useEffect(() => {
    detectContext(false);
    (async () => {
      const jobs = await refreshJobHistory();
      const matching = jobs.filter((j) => j.request.mode === kind || j.request.mode === 'both');
      if (matching.length > 0) {
        await loadJobDetails(matching[0].id, true);
        if (matching[0].status === 'Running') startPollingJob(matching[0].id, matching[0].startedAt);
      }
    })();
    return () => clearTimers();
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
      windowsOnly,
      ...(isDomain && adCredentialRefId ? { adCredentialRefId } : {}),
    };
  };

  const applyProfile = (profile: DiscoveryProfile) => {
    const req = profile.request;
    if (isDomain) {
      setManualDomainOverride(Boolean(req.domain));
      setDomainInput(req.domain || '');
      setOuFilter(req.ouFilter || '');
      hasManuallyChosenAdCred.current = true;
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
    setWindowsOnly(req.windowsOnly !== false);
    setTimeoutMs(req.timeoutMs || (isDomain ? 800 : 300));
    setConcurrency(req.concurrency || (isDomain ? 8 : 32));
    setDelayMs(req.delayMs ?? (isDomain ? 25 : 0));
    setPortProbeMode(req.portProbeMode === 'sequential' || req.portProbeMode === 'parallel' ? req.portProbeMode : isDomain ? 'sequential' : 'parallel');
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
    try {
      if (activeJobId) {
        await api.cancelDomainScanJob(activeJobId);
      }
      await stopActiveScanGlobal();
      onNotify('Cancellation requested for active scan job.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to stop scan', true);
    }
  };

  const handleRunScan = async () => {
    if (!isDomain && !cidrInput.trim()) {
      const msg = 'Enter an IPv4 CIDR, IP range, or host IP (e.g. 192.168.1.0/24 or 10.0.0.1-50) before running a CIDR scan.';
      setScanError(msg);
      onNotify(msg, true);
      return;
    }
    const hasVaultCred = credentialRefs.some((c) => c.secretPresent !== false);
    const hasInlineCred = Boolean(bindUsername.trim() && bindPassword.length > 0);
    if (!hasVaultCred && !hasInlineCred && onPromptAddCredentials) {
      const ready = await onPromptAddCredentials(
        isDomain ? 'Run Domain Scan' : 'Run CIDR Scan',
        isDomain ? domainInput.trim() || 'Active Directory' : cidrInput.trim() || 'Local Subnet'
      );
      if (!ready) return;
    }
    clearTimers();
    setScanning(true);
    setScanError(null);
    setSelectedIds(new Set());
    try {
      const payload = {
        ...buildCurrentRequest(),
        ...(isDomain && bindUsername.trim() && bindPassword ? { bindUsername: bindUsername.trim(), bindPassword } : {}),
      };
      setBindPassword('');
      const { jobId, job } = await api.startDomainScanJob(payload);
      setActiveJobId(jobId);
      setActiveJobMeta(job);
      void refreshActivitySnapshot();
      await refreshJobHistory();
      startPollingJob(jobId, job.startedAt);
      onNotify(`Background ${isDomain ? 'domain' : 'CIDR'} scan started — results persist even if you refresh this tab.`);
    } catch (err) {
      const message = err instanceof Error ? err.message : `${isDomain ? 'Domain' : 'CIDR'} scan failed to start.`;
      setScanError(message);
      setScanning(false);
      onNotify(message, true);
    }
  };

  const filteredHosts = useMemo(() => {
    if (!result) return [];
    const q = searchTerm.trim().toLowerCase();
    const sourceList = filterScope === 'skipped' ? (result.skippedHosts ?? []) : result.hosts;
    return sourceList.filter((h) => {
      if (filterScope === 'new' && h.alreadyInInventory) return false;
      if (filterScope === 'existing' && !h.alreadyInInventory) return false;
      if (filterScope === 'reachable' && !h.reachable) return false;
      if (!q) return true;
      return [
        h.hostname,
        h.ip,
        h.osHint,
        h.ouGroup,
        h.subGroup,
        h.adSite,
        h.adDepartment,
        h.adManagedBy,
        h.skipReason,
        h.verificationNote,
      ].some((v) => (v || '').toLowerCase().includes(q));
    });
  }, [result, searchTerm, filterScope]);

  const toggleHost = (id: string) =>
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const handleImport = async () => {
    if (!result || selectedIds.size === 0) return;
    const pool = [...result.hosts, ...(result.skippedHosts ?? [])];
    const chosen: DomainDiscoveredHost[] = pool.filter((h) => selectedIds.has(h.id));
    if (chosen.length === 0) return;
    setImporting(true);
    try {
      const res = await api.importDomainHosts({
        hosts: chosen,
        defaultSite: defaultSite.trim() || undefined,
        defaultDepartment: defaultDepartment.trim() || undefined,
        credentialRefId: adCredentialRefId ? adCredentialRefId : null,
        autoScanNewHosts,
      });
      await onImported();
      setResult((prev) =>
        prev
          ? {
              ...prev,
              hosts: prev.hosts.map((h) => (selectedIds.has(h.id) ? { ...h, alreadyInInventory: true } : h)),
              skippedHosts: prev.skippedHosts?.map((h) => (selectedIds.has(h.id) ? { ...h, alreadyInInventory: true } : h)),
              newCount: Math.max(0, prev.hosts.filter((h) => !h.alreadyInInventory && !selectedIds.has(h.id)).length),
              existingCount: prev.hosts.filter((h) => h.alreadyInInventory || selectedIds.has(h.id)).length,
            }
          : prev
      );
      setSelectedIds(new Set());
      onNotify(
        `Imported ${res.createdCount} new asset(s) and updated ${res.updatedCount} existing asset(s)${
          res.autoScanStarted
            ? ' — full hardware/software inventory scan started in background.'
            : '.'
        }`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Failed to import discovered hosts', true);
    } finally {
      setImporting(false);
    }
  };

  const isNonWindows = Boolean(context && context.platform !== 'win32');
  const adUnavailableHere = isDomain && !loadingContext && Boolean(context && !context.adAvailable);
  const hasEffectiveAdDomain = Boolean((manualDomainOverride && domainInput.trim()) || selectedAdCred?.domain?.trim());
  const canQueryWithVaultFromNonWindows = Boolean(isNonWindows && selectedAdCred && hasEffectiveAdDomain && selectedAdCred.secretPresent !== false);
  const adScanBlocked =
    isDomain &&
    ((isNonWindows && !canQueryWithVaultFromNonWindows) || Boolean(!isNonWindows && context && !context.adAvailable && !hasEffectiveAdDomain));

  const cidrEstimate = useMemo(() => {
    if (isDomain) return null;
    const rawCount = estimateIpv4TargetCount(cidrInput);
    const cap = Number(maxHostsInput.trim());
    const targetCount = cap > 0 ? Math.min(rawCount, Math.floor(cap)) : rawCount;
    const portCount = (parsePortsInput(portsInput) ?? [445, 135, 5985, 5986, 3389]).length;
    if (targetCount <= 0) return null;
    const perHostWorstMs = (portProbeMode === 'parallel' ? timeoutMs : timeoutMs * portCount) + delayMs;
    return { targetCount, portCount, worstCaseSeconds: (Math.ceil(targetCount / Math.max(1, concurrency)) * perHostWorstMs) / 1000 };
  }, [isDomain, cidrInput, maxHostsInput, portsInput, timeoutMs, concurrency, delayMs, portProbeMode]);

  const activeSpeedPresetId = CIDR_SPEED_PRESETS.find(
    (p) => p.timeoutMs === timeoutMs && p.concurrency === concurrency && p.delayMs === delayMs && p.portProbeMode === portProbeMode
  )?.id;

  return {
    isDomain, context, loadingContext, domainInput, setDomainInput, manualDomainOverride, setManualDomainOverride,
    ouFilter, setOuFilter, adCredentialRefId, setAdCredentialRefId, hasManuallyChosenAdCred, bindUsername, setBindUsername,
    bindPassword, setBindPassword, cidrInput, setCidrInput, maxHostsInput, setMaxHostsInput, portsInput, setPortsInput,
    timeoutMs, setTimeoutMs, concurrency, setConcurrency, delayMs, setDelayMs, portProbeMode, setPortProbeMode,
    probePorts, setProbePorts, includeDisabled, setIncludeDisabled, windowsOnly, setWindowsOnly, showAdvanced, setShowAdvanced, scanning, scanError,
    result, activeJobId, activeJobMeta, elapsedSec, newProfileName, setNewProfileName, savingProfile, scopedProfiles,
    adCredentials, selectedAdCred, scopedHistory, detectContext, loadJobDetails, startPollingJob, applyProfile,
    handleSaveProfile, handleDeleteProfile, handleStopScan, handleRunScan, searchTerm, setSearchTerm, filterScope,
    setFilterScope, selectedIds, setSelectedIds, filteredHosts, toggleHost, importing, defaultSite, setDefaultSite,
    defaultDepartment, setDefaultDepartment, autoScanNewHosts, setAutoScanNewHosts, autoEnrollNewHosts, setAutoEnrollNewHosts, handleImport, isNonWindows,
    adUnavailableHere, canQueryWithVaultFromNonWindows, adScanBlocked, cidrEstimate, activeSpeedPresetId,
  };
}
