import {
  CheckCircle2,
  Edit3,
  KeyRound,
  Link2,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  computeCredentialRotationHealth,
  CREDENTIAL_CATEGORIES,
  CREDENTIAL_PROTOCOL_CATALOG,
  type CredentialSecretFieldKey,
  doesAssetMatchCredential,
  getProtocolDefinition,
  type VaultedSecretPayload,
} from '../../shared/credentials.ts';
import type {
  AssetType,
  CredentialCategory,
  CredentialProtocol,
  CredentialRef,
  PrivilegeEscalationMethod,
  SnmpV3Config,
} from '../../shared/types.ts';
import { api, type WorkspacePayload } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';
import { SectionTabs } from './ui/SectionTabs.tsx';

const ALL_ASSET_TYPES: AssetType[] = [
  'Windows Server',
  'Windows Desktop',
  'Windows Laptop',
  'macOS Laptop',
  'macOS Desktop',
  'Linux Server',
  'Virtual Machine',
  'Mobile Device',
  'Network Switch',
  'Firewall',
  'Router',
  'Wireless AP',
  'Storage Array',
  'Hypervisor',
  'UPS',
  'Backup Appliance',
];

const ROTATION_INTERVAL_OPTIONS = [
  { value: 30, label: '30 days (High-privilege PAM)' },
  { value: 60, label: '60 days' },
  { value: 90, label: '90 days (Enterprise default)' },
  { value: 180, label: '180 days' },
  { value: 365, label: '365 days (Annual cert/key)' },
  { value: 0, label: 'Manual rotation only' },
];

type RotationFilter = 'all' | 'healthy' | 'attention' | 'legacy' | 'unassigned';

function getRotationTone(status: ReturnType<typeof computeCredentialRotationHealth>['status']) {
  if (status === 'Overdue' || status === 'Missing Secret') return 'danger' as const;
  if (status === 'Due Soon') return 'warning' as const;
  if (status === 'Current') return 'success' as const;
  return 'neutral' as const;
}

export function CredentialsView({
  workspace,
  isAdmin,
  canOperate,
  onRefreshWorkspace,
  onNotify,
}: {
  workspace: WorkspacePayload;
  isAdmin: boolean;
  canOperate: boolean;
  onRefreshWorkspace: () => Promise<void>;
  onNotify: (msg: string, isError?: boolean) => void;
}) {
  const [subTab, setSubTab] = useState<'vault' | 'matrix'>('vault');
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | CredentialCategory>('ALL');
  const [rotationFilter, setRotationFilter] = useState<RotationFilter>('all');

  // Create / Edit Profile Drawer State
  const [formOpen, setFormOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [savingForm, setSavingForm] = useState(false);
  const [formName, setFormName] = useState('');
  const [formDescription, setFormDescription] = useState('');
  const [formProtocol, setFormProtocol] = useState<CredentialProtocol>('WinRM / Kerberos');
  const [formUsername, setFormUsername] = useState('');
  const [formDomain, setFormDomain] = useState('');
  const [formPort, setFormPort] = useState<string>('5986');
  const [formUseTls, setFormUseTls] = useState(true);
  const [formEscalation, setFormEscalation] = useState<PrivilegeEscalationMethod>('None');
  const [formSnmpConfig, setFormSnmpConfig] = useState<SnmpV3Config>({
    securityLevel: 'authPriv',
    authProtocol: 'SHA-256',
    privProtocol: 'AES-128',
    contextName: '',
  });
  const [formEndpointUrl, setFormEndpointUrl] = useState('');
  const [formScope, setFormScope] = useState('Assigned Fleet Assets');
  const [formAssetTypes, setFormAssetTypes] = useState<AssetType[]>(['Windows Server', 'Windows Desktop']);
  const [formRotationDays, setFormRotationDays] = useState<number>(90);
  const [formAutoBindOnSave, setFormAutoBindOnSave] = useState(false);
  const [formSecrets, setFormSecrets] = useState<Partial<Record<CredentialSecretFieldKey, string>>>({});

  // Rotate Secret Modal
  const [rotateTarget, setRotateTarget] = useState<CredentialRef | null>(null);
  const [rotateSecrets, setRotateSecrets] = useState<Partial<Record<CredentialSecretFieldKey, string>>>({});
  const [rotateReason, setRotateReason] = useState('');
  const [rotating, setRotating] = useState(false);

  // Test & Live Handshake Modal
  const [testTarget, setTestTarget] = useState<CredentialRef | null>(null);
  const [testAssetId, setTestAssetId] = useState<string>('');
  const [testCustomHost, setTestCustomHost] = useState<string>('');
  const [testPort, setTestPort] = useState<string>('');
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{
    ok: boolean;
    message: string;
    detail?: string;
    keyVersion?: number;
    byteLength?: number;
    verifiedAt?: string;
  } | null>(null);

  // Asset Binding Modal
  const [assignTarget, setAssignTarget] = useState<CredentialRef | null>(null);
  const [assignSelectedAssetIds, setAssignSelectedAssetIds] = useState<Set<string>>(new Set());
  const [assignSearch, setAssignSearch] = useState('');
  const [assigning, setAssigning] = useState(false);

  // Delete confirmation
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  const boundAssetsByCredId = useMemo(() => {
    const map = new Map<string, typeof workspace.assets>();
    for (const a of workspace.assets) {
      if (!a.credentialRefId) continue;
      const list = map.get(a.credentialRefId) ?? [];
      list.push(a);
      map.set(a.credentialRefId, list);
    }
    return map;
  }, [workspace.assets]);

  const enrichedCreds = useMemo(() => {
    return workspace.credentialRefs.map((cr) => {
      const def = getProtocolDefinition(cr.protocol);
      const rotation = computeCredentialRotationHealth(cr);
      const boundAssets = boundAssetsByCredId.get(cr.id) ?? [];
      return {
        cred: cr,
        def,
        rotation,
        boundAssets,
      };
    });
  }, [workspace.credentialRefs, boundAssetsByCredId]);

  const metrics = useMemo(() => {
    const totalProfiles = enrichedCreds.length;
    const totalBoundAssets = workspace.assets.filter((a) => Boolean(a.credentialRefId)).length;
    const totalAssets = workspace.assets.length;
    const coveragePct = totalAssets > 0 ? Math.round((totalBoundAssets / totalAssets) * 100) : 0;

    let currentCount = 0;
    let attentionCount = 0;
    let legacyCount = 0;
    const byCategory: Record<CredentialCategory, number> = {
      'Windows / AD': 0,
      'Linux / Unix': 0,
      'Network / SNMP': 0,
      'API & Cloud': 0,
      'Out-of-Band / BMC': 0,
      'Certificates & Elev.': 0,
    };

    for (const row of enrichedCreds) {
      byCategory[row.def.category] = (byCategory[row.def.category] || 0) + 1;
      if (row.rotation.status === 'Current' || row.rotation.status === 'Manual') {
        currentCount++;
      } else {
        attentionCount++;
      }
      if (row.def.securityPosture === 'Legacy') {
        legacyCount++;
      }
    }

    return {
      totalProfiles,
      totalBoundAssets,
      totalAssets,
      coveragePct,
      currentCount,
      attentionCount,
      legacyCount,
      byCategory,
    };
  }, [enrichedCreds, workspace.assets]);

  const filteredCreds = useMemo(() => {
    const q = search.trim().toLowerCase();
    return enrichedCreds.filter(({ cred, def, rotation, boundAssets }) => {
      if (categoryFilter !== 'ALL' && def.category !== categoryFilter) return false;
      if (rotationFilter === 'healthy' && rotation.status !== 'Current' && rotation.status !== 'Manual') {
        return false;
      }
      if (rotationFilter === 'attention' && rotation.status !== 'Due Soon' && rotation.status !== 'Overdue' && rotation.status !== 'Missing Secret') {
        return false;
      }
      if (rotationFilter === 'legacy' && def.securityPosture !== 'Legacy') return false;
      if (rotationFilter === 'unassigned' && boundAssets.length > 0) return false;
      if (!q) return true;
      return (
        cred.name.toLowerCase().includes(q) ||
        cred.protocol.toLowerCase().includes(q) ||
        (cred.username || '').toLowerCase().includes(q) ||
        (cred.domain || '').toLowerCase().includes(q) ||
        cred.scope.toLowerCase().includes(q) ||
        cred.vaultKeyId.toLowerCase().includes(q)
      );
    });
  }, [enrichedCreds, search, categoryFilter, rotationFilter]);

  const filteredProtocols = useMemo(() => {
    const q = search.trim().toLowerCase();
    return CREDENTIAL_PROTOCOL_CATALOG.filter((p) => {
      if (categoryFilter !== 'ALL' && p.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        p.protocol.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        p.description.toLowerCase().includes(q) ||
        p.authType.toLowerCase().includes(q) ||
        p.compatibleAssetTypes.some((t) => t.toLowerCase().includes(q))
      );
    });
  }, [search, categoryFilter]);

  const applyProtocolDefaults = (protocol: CredentialProtocol) => {
    const def = getProtocolDefinition(protocol);
    setFormProtocol(protocol);
    setFormUseTls(def.defaultTls);
    setFormPort(String(def.defaultTls && def.tlsPort ? def.tlsPort : def.defaultPort));
    setFormAssetTypes([...def.compatibleAssetTypes]);
    if (!def.supportsEscalation) {
      setFormEscalation('None');
    } else if (protocol.startsWith('SSH')) {
      setFormEscalation('sudo');
    }
    if (!def.supportsEndpointUrl) {
      setFormEndpointUrl('');
    }
  };

  const openCreateForm = (initialProtocol: CredentialProtocol = 'WinRM / Kerberos') => {
    setEditingId(null);
    setFormName('');
    setFormDescription('');
    setFormUsername('');
    setFormDomain('');
    setFormScope('Assigned Fleet Assets');
    setFormRotationDays(90);
    setFormAutoBindOnSave(false);
    setFormSecrets({});
    setFormSnmpConfig({
      securityLevel: 'authPriv',
      authProtocol: 'SHA-256',
      privProtocol: 'AES-128',
      contextName: '',
    });
    applyProtocolDefaults(initialProtocol);
    setFormOpen(true);
  };

  const openEditForm = (cr: CredentialRef) => {
    const def = getProtocolDefinition(cr.protocol);
    setEditingId(cr.id);
    setFormName(cr.name);
    setFormDescription(cr.description || '');
    setFormProtocol(cr.protocol);
    setFormUsername(cr.username || '');
    setFormDomain(cr.domain || '');
    setFormUseTls(cr.useTls ?? def.defaultTls);
    setFormPort(String(cr.port ?? (cr.useTls && def.tlsPort ? def.tlsPort : def.defaultPort)));
    setFormEscalation(cr.privilegeEscalation || 'None');
    setFormSnmpConfig(
      cr.snmpConfig || {
        securityLevel: 'authPriv',
        authProtocol: 'SHA-256',
        privProtocol: 'AES-128',
        contextName: '',
      }
    );
    setFormEndpointUrl(cr.endpointUrl || '');
    setFormScope(cr.scope);
    setFormAssetTypes(cr.targetAssetTypes || [...def.compatibleAssetTypes]);
    setFormRotationDays(cr.rotationIntervalDays ?? 90);
    setFormAutoBindOnSave(false);
    setFormSecrets({});
    setFormOpen(true);
  };

  const openTestModal = (cr: CredentialRef) => {
    const def = getProtocolDefinition(cr.protocol);
    const bound = boundAssetsByCredId.get(cr.id) ?? [];
    setTestTarget(cr);
    setTestAssetId(bound[0]?.id || '');
    setTestCustomHost('');
    setTestPort(String(cr.port ?? (cr.useTls && def.tlsPort ? def.tlsPort : def.defaultPort)));
    setTestResult(null);
  };

  const openAssignModal = (cr: CredentialRef) => {
    const boundIds = new Set((boundAssetsByCredId.get(cr.id) ?? []).map((a) => a.id));
    setAssignTarget(cr);
    setAssignSelectedAssetIds(boundIds);
    setAssignSearch('');
  };

  const handleSaveForm = async () => {
    if (!formName.trim()) {
      onNotify('Enter a credential profile name.', true);
      return;
    }
    const def = getProtocolDefinition(formProtocol);
    const portNum = Number(formPort);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      onNotify('Port must be a valid integer between 1 and 65535.', true);
      return;
    }

    setSavingForm(true);
    try {
      const metadataPayload = {
        name: formName.trim(),
        description: formDescription.trim() || undefined,
        protocol: formProtocol,
        username: def.supportsUsername ? formUsername.trim() || undefined : undefined,
        domain: def.supportsDomain ? formDomain.trim() || undefined : undefined,
        port: portNum,
        useTls: def.supportsTls ? formUseTls : false,
        privilegeEscalation: def.supportsEscalation ? formEscalation : undefined,
        snmpConfig: def.supportsSnmpConfig ? formSnmpConfig : undefined,
        endpointUrl: def.supportsEndpointUrl ? formEndpointUrl.trim() || undefined : undefined,
        scope: formScope.trim() || 'Assigned Fleet Assets',
        targetAssetTypes: formAssetTypes,
        rotationIntervalDays: formRotationDays,
      };

      if (editingId) {
        await api.updateCredentialRef(editingId, metadataPayload);
        onNotify(`Updated credential profile "${formName.trim()}".`);
      } else {
        const cleanSecrets: Partial<VaultedSecretPayload> = {};
        for (const field of def.secretFields) {
          const val = formSecrets[field.key]?.trim();
          if (val) cleanSecrets[field.key] = val;
        }
        const bindAssetIds = formAutoBindOnSave
          ? workspace.assets
              .filter(
                (a) =>
                  !a.credentialRefId &&
                  doesAssetMatchCredential(a, {
                    protocol: formProtocol,
                    targetAssetTypes: formAssetTypes,
                    scope: formScope,
                  })
              )
              .map((a) => a.id)
          : undefined;
        await api.createCredentialRef({
          ...metadataPayload,
          secrets: cleanSecrets,
          bindAssetIds,
        });
        onNotify(
          bindAssetIds && bindAssetIds.length > 0
            ? `Stored encrypted "${formName.trim()}" in AES-256-GCM vault and bound ${bindAssetIds.length} matching asset(s).`
            : `Stored encrypted "${formName.trim()}" in server-side AES-256-GCM vault.`
        );
      }
      setFormSecrets({});
      setFormOpen(false);
      await onRefreshWorkspace();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Unable to save credential profile', true);
    } finally {
      setSavingForm(false);
    }
  };

  const activeFormDef = getProtocolDefinition(formProtocol);

  return (
    <div className="space-y-5">
      {/* Summary Metrics Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">Vaulted Profiles</div>
          <div className="font-display text-2xl font-bold text-slate-900 tabular-nums mt-1">
            {metrics.totalProfiles}
          </div>
          <div className="text-[11px] text-slate-500 mt-1 tabular-nums">
            {metrics.byCategory['Windows / AD']} Win/AD · {metrics.byCategory['Linux / Unix']} Linux ·{' '}
            {metrics.byCategory['Network / SNMP'] + metrics.byCategory['API & Cloud'] + metrics.byCategory['Out-of-Band / BMC']} Net/API/BMC
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">Fleet Asset Coverage</div>
          <div className="font-display text-2xl font-bold text-slate-900 tabular-nums mt-1">
            {metrics.coveragePct}%
          </div>
          <div className="text-[11px] text-slate-500 mt-1 tabular-nums">
            {metrics.totalBoundAssets} / {metrics.totalAssets} assets assigned a credential
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">Rotation Health</div>
          <div
            className={`font-display text-2xl font-bold tabular-nums mt-1 ${
              metrics.attentionCount > 0 ? 'text-amber-700' : 'text-emerald-700'
            }`}
          >
            {metrics.attentionCount === 0 ? 'Compliant' : `${metrics.attentionCount} Due`}
          </div>
          <div className="text-[11px] text-slate-500 mt-1 tabular-nums">
            {metrics.currentCount} current · {metrics.attentionCount} due soon or overdue
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-4">
          <div className="text-xs font-medium text-slate-500">Vault Encryption &amp; Posture</div>
          <div className="font-display text-2xl font-bold text-slate-900 font-mono tabular-nums mt-1">
            AES-256-GCM
          </div>
          <div
            className={`text-[11px] mt-1 tabular-nums ${
              metrics.legacyCount > 0 ? 'text-amber-700' : 'text-emerald-700'
            }`}
          >
            {metrics.legacyCount > 0
              ? `${metrics.legacyCount} legacy protocol profile(s) flagged`
              : 'All profiles use encrypted transport'}
          </div>
        </div>
      </section>

      {/* Section Sub-Navigation */}
      <SectionTabs
        ariaLabel="Credential Manager views"
        active={subTab}
        onChange={setSubTab}
        tabs={[
          { id: 'vault', label: 'Credential Vault', count: workspace.credentialRefs.length },
          { id: 'matrix', label: 'Supported Protocols', count: CREDENTIAL_PROTOCOL_CATALOG.length },
        ]}
      />

      {/* Filter & Search Toolbar */}
      <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={
                  subTab === 'vault'
                    ? 'Search name, protocol, username, scope, key ID…'
                    : 'Search protocol, port, auth method, asset type…'
                }
                className="pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 text-xs w-72"
              />
            </div>

            <select
              aria-label="Filter by protocol category"
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as 'ALL' | CredentialCategory)}
              className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
            >
              <option value="ALL">All Protocol Categories</option>
              {CREDENTIAL_CATEGORIES.map((cat) => (
                <option key={cat} value={cat}>
                  {cat}
                </option>
              ))}
            </select>

            {subTab === 'vault' && (
              <div className="inline-flex items-center rounded-lg bg-slate-100 p-0.5 text-xs">
                {(
                  [
                    { id: 'all', label: 'All' },
                    { id: 'healthy', label: 'Current' },
                    { id: 'attention', label: 'Rotation Due' },
                    { id: 'legacy', label: 'Legacy' },
                    { id: 'unassigned', label: 'Unassigned' },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setRotationFilter(opt.id)}
                    className={`px-2.5 py-1 rounded-md font-medium whitespace-nowrap transition-colors ${
                      rotationFilter === opt.id
                        ? 'bg-white text-slate-900 shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            )}
          </div>

          {isAdmin && (
            <button
              type="button"
              onClick={() => openCreateForm('WinRM / Kerberos')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 whitespace-nowrap shrink-0 self-start xl:self-auto"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New Credential Profile</span>
            </button>
          )}
        </div>

        {/* Tab 1: Credential Vault Table */}
        {subTab === 'vault' ? (
          <div className="border border-slate-200 rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="px-3.5 py-2.5 font-semibold">Profile &amp; Scope</th>
                    <th className="px-3.5 py-2.5 font-semibold">Protocol &amp; Port</th>
                    <th className="px-3.5 py-2.5 font-semibold">Identity &amp; Elevation</th>
                    <th className="px-3.5 py-2.5 font-semibold">Bound Assets</th>
                    <th className="px-3.5 py-2.5 font-semibold">Rotation &amp; Verification</th>
                    <th className="px-3.5 py-2.5 font-semibold text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {filteredCreds.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-10 text-center space-y-2">
                        <div className="text-sm font-semibold text-slate-800">
                          {workspace.credentialRefs.length === 0
                            ? 'No credential profiles stored in the vault yet'
                            : 'No credential profiles match your active filters'}
                        </div>
                        <p className="text-xs text-slate-500 max-w-md mx-auto">
                          {workspace.credentialRefs.length === 0
                            ? 'Add WinRM/Kerberos, SSH Ed25519 keys, SNMPv3 USM, Redfish BMC, or Vendor API credentials to authenticate agentless scans and patching.'
                            : 'Clear the search input or switch category/health filters above.'}
                        </p>
                        {isAdmin && workspace.credentialRefs.length === 0 && (
                          <button
                            type="button"
                            onClick={() => openCreateForm('WinRM / Kerberos')}
                            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-blue-700 text-white text-xs font-medium hover:bg-blue-800"
                          >
                            <Plus className="w-3.5 h-3.5" />
                            <span>Create First Credential</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  ) : (
                    filteredCreds.map(({ cred, def, rotation, boundAssets }) => {
                      const port = cred.port ?? (cred.useTls && def.tlsPort ? def.tlsPort : def.defaultPort);
                      const isDeleting = confirmDeleteId === cred.id;
                      return (
                        <tr key={cred.id} className="hover:bg-slate-50/70">
                          <td className="px-3.5 py-3 align-top">
                            <div className="font-semibold text-slate-900">{cred.name}</div>
                            <div className="text-[11px] text-slate-500 mt-0.5">
                              {cred.scope}
                              {cred.description ? ` · ${cred.description}` : ''}
                            </div>
                            <div className="font-mono text-[10px] text-slate-400 mt-0.5">
                              {cred.vaultKeyId} · v{cred.keyVersion ?? 1}
                              {cred.fingerprint ? ` · ${cred.fingerprint}` : ''}
                            </div>
                          </td>

                          <td className="px-3.5 py-3 align-top">
                            <div className="font-medium text-slate-900">{cred.protocol}</div>
                            <div className="font-mono text-[11px] text-slate-500 tabular-nums mt-0.5">
                              {def.transport} {port}
                              {cred.useTls ? ' · TLS' : ''}
                              {' · '}
                              {def.category}
                            </div>
                            {def.securityPosture === 'Legacy' && (
                              <div className="inline-flex items-center gap-1 text-[11px] text-amber-700 font-medium mt-0.5">
                                <ShieldAlert className="w-3 h-3 shrink-0" />
                                <span>Legacy transport</span>
                              </div>
                            )}
                          </td>

                          <td className="px-3.5 py-3 align-top">
                            <div className="font-mono text-[11px] text-slate-800">
                              {cred.username || def.authType}
                              {cred.domain ? ` (${cred.domain})` : ''}
                            </div>
                            <div className="text-[11px] text-slate-500 mt-0.5">
                              {def.authType}
                              {cred.privilegeEscalation && cred.privilegeEscalation !== 'None'
                                ? ` · ${cred.privilegeEscalation}`
                                : ''}
                              {cred.snmpConfig
                                ? ` · ${cred.snmpConfig.securityLevel} (${cred.snmpConfig.authProtocol}/${cred.snmpConfig.privProtocol})`
                                : ''}
                            </div>
                            {cred.endpointUrl && (
                              <div className="font-mono text-[10px] text-slate-400 truncate max-w-[200px] mt-0.5">
                                {cred.endpointUrl}
                              </div>
                            )}
                          </td>

                          <td className="px-3.5 py-3 align-top whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => openAssignModal(cred)}
                              className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:underline tabular-nums"
                            >
                              <Link2 className="w-3.5 h-3.5" />
                              <span>{boundAssets.length} asset(s)</span>
                            </button>
                            {cred.targetAssetTypes && cred.targetAssetTypes.length > 0 && (
                              <div className="text-[10px] text-slate-400 mt-0.5 max-w-[160px] truncate">
                                {cred.targetAssetTypes.slice(0, 2).join(', ')}
                                {cred.targetAssetTypes.length > 2
                                  ? ` +${cred.targetAssetTypes.length - 2}`
                                  : ''}
                              </div>
                            )}
                          </td>

                          <td className="px-3.5 py-3 align-top">
                            <div className="flex items-center gap-1.5 flex-wrap">
                              <StatusBadge
                                label={rotation.status}
                                toneOverride={getRotationTone(rotation.status)}
                                compact
                              />
                              <span className="font-mono text-[11px] text-slate-500 tabular-nums">
                                {rotation.daysUntilDue !== null
                                  ? rotation.daysUntilDue < 0
                                    ? `${Math.abs(rotation.daysUntilDue)}d overdue`
                                    : `${rotation.daysUntilDue}d left`
                                  : 'Manual'}
                              </span>
                            </div>
                            <div className="text-[11px] text-slate-500 mt-1 tabular-nums">
                              Rotated {formatShortDate(cred.rotatedAt)}
                              {' · '}
                              <span
                                className={
                                  cred.lastVerifiedStatus === 'Verified'
                                    ? 'text-emerald-700 font-medium'
                                    : cred.lastVerifiedStatus === 'Failed'
                                      ? 'text-red-700 font-medium'
                                      : 'text-slate-400'
                                }
                              >
                                {cred.lastVerifiedStatus || 'Untested'}
                              </span>
                            </div>
                          </td>

                          <td className="px-3.5 py-3 align-top text-right whitespace-nowrap">
                            {isDeleting ? (
                              <div className="inline-flex items-center gap-1.5">
                                <button
                                  type="button"
                                  onClick={async () => {
                                    try {
                                      const res = await api.deleteCredentialRef(cred.id);
                                      setConfirmDeleteId(null);
                                      await onRefreshWorkspace();
                                      onNotify(
                                        `Deleted credential "${cred.name}"${res.clearedAssets ? ` and unlinked ${res.clearedAssets} asset(s)` : ''}.`
                                      );
                                    } catch (err) {
                                      onNotify(
                                        err instanceof Error ? err.message : 'Delete failed',
                                        true
                                      );
                                    }
                                  }}
                                  className="px-2.5 py-1 rounded bg-red-700 text-white text-[11px] font-medium hover:bg-red-800"
                                >
                                  Confirm Delete
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteId(null)}
                                  className="px-2 py-1 text-[11px] text-slate-600 hover:text-slate-900"
                                >
                                  Cancel
                                </button>
                              </div>
                            ) : (
                              <div className="inline-flex items-center gap-1">
                                {canOperate && (
                                  <button
                                    type="button"
                                    onClick={() => openTestModal(cred)}
                                    title="Verify vault integrity & test protocol connectivity"
                                    className="inline-flex items-center gap-1 px-2 py-1 rounded border border-emerald-200 bg-white text-emerald-700 hover:bg-emerald-50 text-[11px] font-medium"
                                  >
                                    <ShieldCheck className="w-3 h-3" />
                                    <span>Test</span>
                                  </button>
                                )}
                                {canOperate && (
                                  <button
                                    type="button"
                                    onClick={() => openAssignModal(cred)}
                                    title="Assign credential to assets"
                                    className="px-2 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 text-[11px] font-medium"
                                  >
                                    Bind
                                  </button>
                                )}
                                {isAdmin && (
                                  <>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setRotateTarget(cred);
                                        setRotateSecrets({});
                                        setRotateReason('');
                                      }}
                                      title="Rotate vaulted secret"
                                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 text-[11px] font-medium"
                                    >
                                      <RefreshCw className="w-3 h-3" />
                                      <span>Rotate</span>
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => openEditForm(cred)}
                                      title="Edit profile metadata"
                                      className="p-1.5 rounded border border-slate-300 bg-white text-slate-600 hover:bg-slate-50"
                                    >
                                      <Edit3 className="w-3 h-3" />
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => setConfirmDeleteId(cred.id)}
                                      title="Delete credential"
                                      className="p-1.5 rounded border border-red-200 bg-white text-red-700 hover:bg-red-50"
                                    >
                                      <Trash2 className="w-3 h-3" />
                                    </button>
                                  </>
                                )}
                              </div>
                            )}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>
        ) : (
          /* Tab 2: Enterprise Protocol Matrix */
          <div className="border border-slate-200 rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="bg-slate-50 border-b border-slate-200 text-slate-600">
                  <tr>
                    <th className="px-3.5 py-2.5 font-semibold">Protocol</th>
                    <th className="px-3.5 py-2.5 font-semibold">Category &amp; Auth Type</th>
                    <th className="px-3.5 py-2.5 font-semibold">Transport &amp; Default Port</th>
                    <th className="px-3.5 py-2.5 font-semibold">Security Posture &amp; Notes</th>
                    <th className="px-3.5 py-2.5 font-semibold">Compatible Asset Types</th>
                    {isAdmin && <th className="px-3.5 py-2.5 font-semibold text-right">Use</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {filteredProtocols.map((p) => (
                    <tr key={p.protocol} className="hover:bg-slate-50/70">
                      <td className="px-3.5 py-3 align-top">
                        <div className="font-semibold text-slate-900">{p.protocol}</div>
                        <div className="text-[11px] text-slate-500 mt-0.5 max-w-xs">
                          {p.description}
                        </div>
                      </td>
                      <td className="px-3.5 py-3 align-top whitespace-nowrap">
                        <div className="text-slate-800 font-medium">{p.category}</div>
                        <div className="text-[11px] text-slate-500 mt-0.5">{p.authType}</div>
                      </td>
                      <td className="px-3.5 py-3 align-top font-mono text-[11px] text-slate-700 tabular-nums whitespace-nowrap">
                        {p.transport} {p.defaultPort}
                        {p.tlsPort && p.tlsPort !== p.defaultPort ? ` / ${p.tlsPort} TLS` : ''}
                      </td>
                      <td className="px-3.5 py-3 align-top max-w-sm">
                        <StatusBadge
                          label={p.securityPosture}
                          toneOverride={
                            p.securityPosture === 'Recommended'
                              ? 'success'
                              : p.securityPosture === 'Legacy'
                                ? 'warning'
                                : 'neutral'
                          }
                          compact
                        />
                        <div className="text-[11px] text-slate-600 mt-1 leading-relaxed">
                          {p.securityNote}
                        </div>
                      </td>
                      <td className="px-3.5 py-3 align-top text-[11px] text-slate-600 max-w-xs">
                        {p.compatibleAssetTypes.join(' · ')}
                      </td>
                      {isAdmin && (
                        <td className="px-3.5 py-3 align-top text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => {
                              setSubTab('vault');
                              openCreateForm(p.protocol);
                            }}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-blue-200 bg-blue-50 text-blue-800 hover:bg-blue-100 text-[11px] font-medium"
                          >
                            <Plus className="w-3 h-3" />
                            <span>Add Profile</span>
                          </button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Create / Edit Credential Drawer */}
      {formOpen && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              setFormSecrets({});
              setFormOpen(false);
            }
          }}
          className="fixed inset-0 z-50 flex justify-end bg-slate-900/35 backdrop-blur-[1px]"
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="cred-form-title"
            className="w-full sm:max-w-2xl bg-white h-full border-l border-slate-200 flex flex-col shadow-xl"
          >
            <div className="flex items-start justify-between gap-4 px-5 py-4 border-b border-slate-200">
              <div>
                <h3 id="cred-form-title" className="text-base font-semibold text-slate-900 flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-blue-700" />
                  <span>
                    {editingId ? 'Edit Credential Profile Metadata' : 'Add Vaulted Credential Profile'}
                  </span>
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  Secret payloads are encrypted server-side with AES-256-GCM and never stored in browser storage.
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setFormSecrets({});
                  setFormOpen(false);
                }}
                aria-label="Close credential editor"
                className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Profile Name *</label>
                  <input
                    value={formName}
                    onChange={(e) => setFormName(e.target.value)}
                    placeholder="e.g. Prod Windows Kerberos Service Account"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Protocol *</label>
                  <select
                    value={formProtocol}
                    onChange={(e) => applyProtocolDefaults(e.target.value as CredentialProtocol)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2"
                  >
                    {CREDENTIAL_CATEGORIES.map((cat) => (
                      <optgroup key={cat} label={cat}>
                        {CREDENTIAL_PROTOCOL_CATALOG.filter((p) => p.category === cat).map((p) => (
                          <option key={p.protocol} value={p.protocol}>
                            {p.protocol} ({p.transport} {p.defaultPort})
                          </option>
                        ))}
                      </optgroup>
                    ))}
                  </select>
                </div>
              </div>

              {/* Protocol Posture Hint */}
              <div
                className={`rounded-lg border p-3 space-y-1 ${
                  activeFormDef.securityPosture === 'Legacy'
                    ? 'border-amber-200 bg-amber-50/70 text-amber-950'
                    : 'border-slate-200 bg-slate-50 text-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold">
                    {activeFormDef.category} · {activeFormDef.authType} · {activeFormDef.transport}
                  </span>
                  <StatusBadge
                    label={activeFormDef.securityPosture}
                    toneOverride={
                      activeFormDef.securityPosture === 'Recommended'
                        ? 'success'
                        : activeFormDef.securityPosture === 'Legacy'
                          ? 'warning'
                          : 'neutral'
                    }
                    compact
                  />
                </div>
                <p className="text-[11px] leading-relaxed">{activeFormDef.securityNote}</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                {activeFormDef.supportsUsername && (
                  <div className={activeFormDef.supportsDomain ? 'sm:col-span-2' : 'sm:col-span-2'}>
                    <label className="block font-medium text-slate-700 mb-1">
                      {activeFormDef.usernameLabel || 'Username'}
                    </label>
                    <input
                      value={formUsername}
                      onChange={(e) => setFormUsername(e.target.value)}
                      placeholder={activeFormDef.usernamePlaceholder}
                      className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                    />
                  </div>
                )}

                <div>
                  <label className="block font-medium text-slate-700 mb-1">Target Port</label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={formPort}
                    onChange={(e) => setFormPort(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono tabular-nums"
                  />
                </div>

                {activeFormDef.supportsDomain && (
                  <div className="sm:col-span-2">
                    <label className="block font-medium text-slate-700 mb-1">
                      {activeFormDef.domainLabel || 'Domain / Realm'}
                    </label>
                    <input
                      value={formDomain}
                      onChange={(e) => setFormDomain(e.target.value)}
                      placeholder={activeFormDef.domainPlaceholder}
                      className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                    />
                  </div>
                )}

                {activeFormDef.supportsTls && (
                  <label className="flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 bg-slate-50 cursor-pointer self-end">
                    <input
                      type="checkbox"
                      checked={formUseTls}
                      onChange={(e) => {
                        const next = e.target.checked;
                        setFormUseTls(next);
                        if (activeFormDef.tlsPort) {
                          setFormPort(String(next ? activeFormDef.tlsPort : activeFormDef.defaultPort));
                        }
                      }}
                    />
                    <span className="font-medium text-slate-800">Enforce TLS / HTTPS</span>
                  </label>
                )}

                {activeFormDef.supportsEndpointUrl && (
                  <div className="sm:col-span-3">
                    <label className="block font-medium text-slate-700 mb-1">
                      {activeFormDef.endpointLabel || 'Endpoint URL'}
                    </label>
                    <input
                      value={formEndpointUrl}
                      onChange={(e) => setFormEndpointUrl(e.target.value)}
                      placeholder={activeFormDef.endpointPlaceholder}
                      className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                    />
                  </div>
                )}

                {activeFormDef.supportsEscalation && (
                  <div className="sm:col-span-3">
                    <label className="block font-medium text-slate-700 mb-1">
                      Privilege Escalation Method
                    </label>
                    <select
                      value={formEscalation}
                      onChange={(e) =>
                        setFormEscalation(e.target.value as PrivilegeEscalationMethod)
                      }
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2"
                    >
                      <option value="None">None (direct privileged user)</option>
                      <option value="sudo">sudo (Linux / macOS standard)</option>
                      <option value="su">su (Switch user)</option>
                      <option value="doas">doas (OpenBSD / hardened Linux)</option>
                      <option value="pbrun">pbrun (BeyondTrust PowerBroker)</option>
                      <option value="dzdo">dzdo (Centrify DirectAuthorize)</option>
                    </select>
                  </div>
                )}
              </div>

              {/* SNMPv3 Security Model Settings */}
              {activeFormDef.supportsSnmpConfig && (
                <div className="rounded-lg border border-slate-200 p-3.5 space-y-2.5 bg-slate-50/60">
                  <div className="font-semibold text-slate-900">SNMPv3 USM Security Parameters</div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-[11px] text-slate-600 mb-1">Security Level</label>
                      <select
                        value={formSnmpConfig.securityLevel}
                        onChange={(e) =>
                          setFormSnmpConfig((prev) => ({
                            ...prev,
                            securityLevel: e.target.value as SnmpV3Config['securityLevel'],
                          }))
                        }
                        className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
                      >
                        <option value="authPriv">authPriv (Auth + Encryption · Recommended)</option>
                        <option value="authNoPriv">authNoPriv (Auth only)</option>
                        <option value="noAuthNoPriv">noAuthNoPriv (Unauthenticated)</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-600 mb-1">Context Name (Optional)</label>
                      <input
                        value={formSnmpConfig.contextName || ''}
                        onChange={(e) =>
                          setFormSnmpConfig((prev) => ({ ...prev, contextName: e.target.value }))
                        }
                        placeholder="e.g. vlan-mgmt"
                        className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5 font-mono"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-600 mb-1">Auth Protocol</label>
                      <select
                        value={formSnmpConfig.authProtocol}
                        onChange={(e) =>
                          setFormSnmpConfig((prev) => ({
                            ...prev,
                            authProtocol: e.target.value as SnmpV3Config['authProtocol'],
                          }))
                        }
                        className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
                      >
                        <option value="SHA-256">SHA-256 (Recommended)</option>
                        <option value="SHA-512">SHA-512</option>
                        <option value="SHA-1">SHA-1</option>
                        <option value="MD5">MD5 (Legacy)</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-600 mb-1">Privacy Encryption</label>
                      <select
                        value={formSnmpConfig.privProtocol}
                        onChange={(e) =>
                          setFormSnmpConfig((prev) => ({
                            ...prev,
                            privProtocol: e.target.value as SnmpV3Config['privProtocol'],
                          }))
                        }
                        className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
                      >
                        <option value="AES-128">AES-128 (Recommended)</option>
                        <option value="AES-256">AES-256</option>
                        <option value="DES">DES (Legacy)</option>
                        <option value="None">None</option>
                      </select>
                    </div>
                  </div>
                </div>
              )}

              {/* Vaulted Secret Inputs (only on creation; updates rotate via Rotate Secret) */}
              {!editingId ? (
                <div className="rounded-lg border border-slate-200 p-3.5 space-y-3 bg-slate-50/70">
                  <div className="font-semibold text-slate-900">
                    Encrypted Secret Material (AES-256-GCM Vaulted)
                  </div>
                  {activeFormDef.secretFields.map((field) => (
                    <div key={field.key}>
                      <label className="block font-medium text-slate-700 mb-1">
                        {field.label} {field.required ? '*' : ''}
                      </label>
                      {field.multiline ? (
                        <textarea
                          rows={4}
                          autoComplete="off"
                          value={formSecrets[field.key] || ''}
                          onChange={(e) =>
                            setFormSecrets((prev) => ({ ...prev, [field.key]: e.target.value }))
                          }
                          placeholder={field.placeholder}
                          className="w-full rounded-lg border border-slate-300 bg-white p-2.5 font-mono text-[11px]"
                        />
                      ) : (
                        <input
                          type="password"
                          autoComplete="new-password"
                          value={formSecrets[field.key] || ''}
                          onChange={(e) =>
                            setFormSecrets((prev) => ({ ...prev, [field.key]: e.target.value }))
                          }
                          placeholder={field.placeholder}
                          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono"
                        />
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-[11px] text-slate-600">
                  Existing secret material stays sealed in the server vault. Use the <strong>Rotate</strong> action on the profile row to update passwords, SSH keys, or tokens.
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Target Scope Label</label>
                  <input
                    value={formScope}
                    onChange={(e) => setFormScope(e.target.value)}
                    placeholder="e.g. Production Subnets · Site HQ"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2"
                  />
                </div>
                <div>
                  <label className="block font-medium text-slate-700 mb-1">Rotation Policy</label>
                  <select
                    value={formRotationDays}
                    onChange={(e) => setFormRotationDays(Number(e.target.value))}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2"
                  >
                    {ROTATION_INTERVAL_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="sm:col-span-2">
                  <label className="block font-medium text-slate-700 mb-1">Description (Optional)</label>
                  <input
                    value={formDescription}
                    onChange={(e) => setFormDescription(e.target.value)}
                    placeholder="Operational notes, least-privilege scope, or PAM owner"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2"
                  />
                </div>
              </div>

              <div>
                <div className="font-medium text-slate-700 mb-1.5">Compatible Asset Types</div>
                <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
                  {ALL_ASSET_TYPES.map((at) => {
                    const checked = formAssetTypes.includes(at);
                    return (
                      <label
                        key={at}
                        className={`flex items-center gap-2 rounded border px-2.5 py-1.5 cursor-pointer ${
                          checked
                            ? 'border-blue-300 bg-blue-50/70 text-blue-950'
                            : 'border-slate-200 bg-white text-slate-700'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) =>
                            setFormAssetTypes((prev) =>
                              e.target.checked ? [...prev, at] : prev.filter((x) => x !== at)
                            )
                          }
                        />
                        <span className="truncate">{at}</span>
                      </label>
                    );
                  })}
                </div>
              </div>

              {!editingId && (
                <label className="flex items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={formAutoBindOnSave}
                    onChange={(e) => setFormAutoBindOnSave(e.target.checked)}
                  />
                  <span className="text-slate-800">
                    Auto-bind unassigned compatible fleet assets immediately on save
                  </span>
                </label>
              )}
            </div>

            <div className="px-5 py-3.5 border-t border-slate-200 flex items-center justify-end gap-2 bg-slate-50">
              <button
                type="button"
                onClick={() => {
                  setFormSecrets({});
                  setFormOpen(false);
                }}
                className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={savingForm || !formName.trim()}
                onClick={handleSaveForm}
                className="px-4 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 disabled:opacity-50"
              >
                {savingForm
                  ? 'Encrypting & Saving…'
                  : editingId
                    ? 'Save Metadata Changes'
                    : 'Encrypt & Store Profile'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Rotate Secret Modal */}
      {rotateTarget && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) {
              setRotateSecrets({});
              setRotateTarget(null);
            }
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="rotate-cred-title"
            className="w-full max-w-lg rounded-lg bg-white border border-slate-200 p-5 space-y-4 shadow-xl text-xs"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 id="rotate-cred-title" className="text-base font-semibold text-slate-900">
                  Rotate Vaulted Secret · {rotateTarget.name}
                </h3>
                <p className="text-slate-500 mt-0.5">
                  {rotateTarget.protocol} · Current version v{rotateTarget.keyVersion ?? 1}
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setRotateSecrets({});
                  setRotateTarget(null);
                }}
                className="p-1 text-slate-500 hover:text-slate-900"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3">
              {getProtocolDefinition(rotateTarget.protocol).secretFields.map((field) => (
                <div key={field.key}>
                  <label className="block font-medium text-slate-700 mb-1">
                    New {field.label} {field.required ? '*' : ''}
                  </label>
                  {field.multiline ? (
                    <textarea
                      rows={4}
                      autoComplete="off"
                      value={rotateSecrets[field.key] || ''}
                      onChange={(e) =>
                        setRotateSecrets((prev) => ({ ...prev, [field.key]: e.target.value }))
                      }
                      placeholder={field.placeholder}
                      className="w-full rounded-lg border border-slate-300 p-2.5 font-mono text-[11px]"
                    />
                  ) : (
                    <input
                      type="password"
                      autoComplete="new-password"
                      value={rotateSecrets[field.key] || ''}
                      onChange={(e) =>
                        setRotateSecrets((prev) => ({ ...prev, [field.key]: e.target.value }))
                      }
                      placeholder={field.placeholder}
                      className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                    />
                  )}
                </div>
              ))}

              <div>
                <label className="block font-medium text-slate-700 mb-1">Rotation Reason (Audit Log)</label>
                <input
                  value={rotateReason}
                  onChange={(e) => setRotateReason(e.target.value)}
                  placeholder="Scheduled 90-day credential rotation"
                  className="w-full rounded-lg border border-slate-300 px-3 py-2"
                />
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
              <button
                type="button"
                onClick={() => {
                  setRotateSecrets({});
                  setRotateTarget(null);
                }}
                className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={rotating}
                onClick={async () => {
                  setRotating(true);
                  try {
                    const res = await api.rotateCredentialRef(rotateTarget.id, {
                      secrets: rotateSecrets,
                      reason: rotateReason.trim() || undefined,
                    });
                    setRotateSecrets({});
                    setRotateTarget(null);
                    await onRefreshWorkspace();
                    onNotify(
                      `Rotated secret for ${rotateTarget.name} cleanly (now vault v${res.credentialRef.keyVersion}).`
                    );
                  } catch (err) {
                    onNotify(err instanceof Error ? err.message : 'Secret rotation failed', true);
                  } finally {
                    setRotating(false);
                  }
                }}
                className="px-4 py-2 rounded-lg bg-blue-700 text-white font-semibold hover:bg-blue-800 disabled:opacity-50"
              >
                {rotating ? 'Rotating…' : 'Rotate Vault Secret'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Test Vault & Live Protocol Handshake Modal */}
      {testTarget && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setTestTarget(null);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="test-cred-title"
            className="w-full max-w-lg rounded-lg bg-white border border-slate-200 p-5 space-y-4 shadow-xl text-xs"
          >
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 id="test-cred-title" className="text-base font-semibold text-slate-900">
                  Verify &amp; Probe · {testTarget.name}
                </h3>
                <p className="text-slate-500 mt-0.5">
                  Tests server-side AES-256-GCM decryption and optional live {testTarget.protocol} port handshake.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setTestTarget(null)}
                className="p-1 text-slate-500 hover:text-slate-900"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  Target Fleet Asset (Optional)
                </label>
                <select
                  value={testAssetId}
                  onChange={(e) => setTestAssetId(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2"
                >
                  <option value="">Vault integrity check only (no network probe)</option>
                  {workspace.assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.hostname} ({a.ipAddresses[0] || a.assetType})
                      {a.credentialRefId === testTarget.id ? ' · Bound' : ''}
                    </option>
                  ))}
                </select>
              </div>

              {!testAssetId && (
                <div>
                  <label className="block font-medium text-slate-700 mb-1">
                    Or Custom Target Host / IP (Optional)
                  </label>
                  <input
                    value={testCustomHost}
                    onChange={(e) => setTestCustomHost(e.target.value)}
                    placeholder="e.g. 10.20.1.15 or dc01.corp.local"
                    className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
                  />
                </div>
              )}

              <div>
                <label className="block font-medium text-slate-700 mb-1">
                  Protocol Port Override
                </label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={testPort}
                  onChange={(e) => setTestPort(e.target.value)}
                  className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono tabular-nums"
                />
              </div>

              {testResult && (
                <div
                  className={`rounded-lg border p-3 space-y-1 ${
                    testResult.ok
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-950'
                      : 'border-red-200 bg-red-50 text-red-950'
                  }`}
                >
                  <div className="font-semibold flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    <span>{testResult.message}</span>
                  </div>
                  {testResult.detail && (
                    <div className="font-mono text-[11px]">{testResult.detail}</div>
                  )}
                  {testResult.verifiedAt && (
                    <div className="font-mono text-[10px] opacity-80 tabular-nums">
                      Vault v{testResult.keyVersion} · {testResult.byteLength} bytes decrypted ·{' '}
                      {formatShortDate(testResult.verifiedAt)}
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200">
              <button
                type="button"
                onClick={() => setTestTarget(null)}
                className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700"
              >
                Close
              </button>
              <button
                type="button"
                disabled={testing}
                onClick={async () => {
                  setTesting(true);
                  try {
                    const res = await api.testCredentialRef(testTarget.id, {
                      assetId: testAssetId || undefined,
                      targetHost: !testAssetId && testCustomHost.trim() ? testCustomHost.trim() : undefined,
                      port: testPort ? Number(testPort) : undefined,
                    });
                    setTestResult({
                      ok: res.ok,
                      message: res.transportProbe?.tested
                        ? res.ok
                          ? 'Vault decrypted and endpoint handshake succeeded'
                          : 'Vault decrypted, but endpoint probe failed'
                        : 'Vault AES-256-GCM integrity verified',
                      detail: res.transportProbe?.detail,
                      keyVersion: res.keyVersion,
                      byteLength: res.byteLength,
                      verifiedAt: res.verifiedAt,
                    });
                    await onRefreshWorkspace();
                  } catch (err) {
                    setTestResult({
                      ok: false,
                      message: err instanceof Error ? err.message : 'Verification failed',
                    });
                  } finally {
                    setTesting(false);
                  }
                }}
                className="px-4 py-2 rounded-lg bg-emerald-700 text-white font-semibold hover:bg-emerald-800 disabled:opacity-50"
              >
                {testing ? 'Testing…' : 'Run Verification'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Asset Assignment Modal */}
      {assignTarget && (
        <div
          onClick={(e) => {
            if (e.target === e.currentTarget) setAssignTarget(null);
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
        >
          <div
            role="dialog"
            aria-modal="true"
            aria-labelledby="assign-cred-title"
            className="w-full max-w-2xl rounded-lg bg-white border border-slate-200 flex flex-col max-h-[85vh] shadow-xl text-xs"
          >
            <div className="flex items-start justify-between gap-3 px-5 py-4 border-b border-slate-200">
              <div>
                <h3 id="assign-cred-title" className="text-base font-semibold text-slate-900">
                  Bind Assets · {assignTarget.name}
                </h3>
                <p className="text-slate-500 mt-0.5">
                  {assignTarget.protocol} · {assignSelectedAssetIds.size} selected
                </p>
              </div>
              <button
                type="button"
                onClick={() => setAssignTarget(null)}
                className="p-1 text-slate-500 hover:text-slate-900"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="px-5 py-3 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-2">
              <input
                value={assignSearch}
                onChange={(e) => setAssignSearch(e.target.value)}
                placeholder="Filter fleet assets by hostname, IP, type, or site…"
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 w-64"
              />
              <button
                type="button"
                disabled={assigning}
                onClick={async () => {
                  setAssigning(true);
                  try {
                    const res = await api.assignCredentialAssets(assignTarget.id, {
                      autoMatch: true,
                      overwriteExisting: false,
                    });
                    await onRefreshWorkspace();
                    const nextBound = new Set(assignSelectedAssetIds);
                    for (const a of workspace.assets) {
                      if (!a.credentialRefId && doesAssetMatchCredential(a, assignTarget)) {
                        nextBound.add(a.id);
                      }
                    }
                    setAssignSelectedAssetIds(nextBound);
                    onNotify(
                      `Auto-matched ${res.boundCount} unassigned compatible asset(s) to ${assignTarget.name}.`
                    );
                  } catch (err) {
                    onNotify(err instanceof Error ? err.message : 'Auto-match failed', true);
                  } finally {
                    setAssigning(false);
                  }
                }}
                className="px-3 py-1.5 rounded-lg border border-blue-300 bg-white text-blue-800 font-medium hover:bg-blue-50"
              >
                Auto-Match Compatible Assets
              </button>
            </div>

            <div className="flex-1 overflow-y-auto divide-y divide-slate-200">
              {workspace.assets
                .filter((a) => {
                  const q = assignSearch.trim().toLowerCase();
                  if (!q) return true;
                  return (
                    a.hostname.toLowerCase().includes(q) ||
                    a.assetType.toLowerCase().includes(q) ||
                    a.site.toLowerCase().includes(q) ||
                    a.ipAddresses.some((ip) => ip.includes(q))
                  );
                })
                .map((a) => {
                  const selected = assignSelectedAssetIds.has(a.id);
                  const otherCred =
                    a.credentialRefId && a.credentialRefId !== assignTarget.id
                      ? workspace.credentialRefs.find((c) => c.id === a.credentialRefId)?.name
                      : null;
                  const compatible = doesAssetMatchCredential(a, assignTarget);
                  return (
                    <label
                      key={a.id}
                      className="flex items-center justify-between gap-3 px-5 py-2.5 hover:bg-slate-50 cursor-pointer"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <input
                          type="checkbox"
                          checked={selected}
                          onChange={(e) =>
                            setAssignSelectedAssetIds((prev) => {
                              const next = new Set(prev);
                              if (e.target.checked) next.add(a.id);
                              else next.delete(a.id);
                              return next;
                            })
                          }
                        />
                        <div className="min-w-0">
                          <div className="font-medium text-slate-900 font-mono truncate">
                            {a.hostname}
                          </div>
                          <div className="text-[11px] text-slate-500">
                            {a.assetType} · {a.connectionMethod} · {a.site}
                            {a.ipAddresses[0] ? ` · ${a.ipAddresses[0]}` : ''}
                          </div>
                        </div>
                      </div>
                      <div className="text-right shrink-0 text-[11px]">
                        {otherCred ? (
                          <span className="text-amber-700">Currently: {otherCred}</span>
                        ) : compatible ? (
                          <span className="text-emerald-700 font-medium">Compatible</span>
                        ) : (
                          <span className="text-slate-400">Different type</span>
                        )}
                      </div>
                    </label>
                  );
                })}
            </div>

            <div className="flex justify-end gap-2 px-5 py-3.5 border-t border-slate-200 bg-slate-50">
              <button
                type="button"
                onClick={() => setAssignTarget(null)}
                className="px-3.5 py-2 rounded-lg border border-slate-300 bg-white text-slate-700"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={assigning}
                onClick={async () => {
                  setAssigning(true);
                  try {
                    const res = await api.assignCredentialAssets(assignTarget.id, {
                      assetIds: Array.from(assignSelectedAssetIds),
                      mode: 'replace',
                    });
                    setAssignTarget(null);
                    await onRefreshWorkspace();
                    onNotify(
                      `Saved asset bindings: ${res.totalBound} asset(s) now use ${assignTarget.name}.`
                    );
                  } catch (err) {
                    onNotify(err instanceof Error ? err.message : 'Assignment failed', true);
                  } finally {
                    setAssigning(false);
                  }
                }}
                className="px-4 py-2 rounded-lg bg-blue-700 text-white font-semibold hover:bg-blue-800 disabled:opacity-50"
              >
                {assigning ? 'Saving Bindings…' : `Save Bindings (${assignSelectedAssetIds.size})`}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
