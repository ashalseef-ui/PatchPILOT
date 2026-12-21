import {
  Edit3,
  Link2,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  CREDENTIAL_CATEGORIES,
  CREDENTIAL_PROTOCOL_CATALOG,
  computeCredentialRotationHealth,
  doesAssetMatchCredential,
  getProtocolDefinition,
  type VaultedSecretPayload,
} from '../../shared/credentials.ts';
import type { CredentialCategory, CredentialProtocol, CredentialRef } from '../../shared/types.ts';
import { api, type WorkspacePayload } from '../api.ts';
import { formatShortDate, StatusBadge } from './StatusBadge.tsx';
import {
  AssignAssetsModal,
  RotateCredentialModal,
  TestCredentialModal,
} from './credentials/CredentialActionModals.tsx';
import {
  CredentialFormDrawer,
  type CredentialFormState,
} from './credentials/CredentialFormDrawer.tsx';
import { StatCard } from './ui/ModalShell.tsx';
import { SectionTabs } from './ui/SectionTabs.tsx';

type RotationFilter = 'all' | 'healthy' | 'attention' | 'legacy' | 'unassigned';

function getRotationTone(status: ReturnType<typeof computeCredentialRotationHealth>['status']) {
  if (status === 'Overdue' || status === 'Missing Secret') return 'danger' as const;
  if (status === 'Due Soon') return 'warning' as const;
  if (status === 'Current') return 'success' as const;
  return 'neutral' as const;
}

const DEFAULT_FORM_STATE: CredentialFormState = {
  editingId: null,
  savingForm: false,
  name: '',
  description: '',
  protocol: 'WinRM / Kerberos',
  username: '',
  domain: '',
  port: '5986',
  useTls: true,
  escalation: 'None',
  snmpConfig: {
    securityLevel: 'authPriv',
    authProtocol: 'SHA-256',
    privProtocol: 'AES-128',
    contextName: '',
  },
  endpointUrl: '',
  scope: 'Assigned Fleet Assets',
  assetTypes: ['Windows Server', 'Windows Desktop'],
  rotationDays: 90,
  autoBindOnSave: false,
  secrets: {},
};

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

  const [formOpen, setFormOpen] = useState(false);
  const [form, setForm] = useState<CredentialFormState>(DEFAULT_FORM_STATE);
  const [rotateTarget, setRotateTarget] = useState<CredentialRef | null>(null);
  const [testTarget, setTestTarget] = useState<CredentialRef | null>(null);
  const [assignTarget, setAssignTarget] = useState<CredentialRef | null>(null);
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

  const enrichedCreds = useMemo(
    () =>
      workspace.credentialRefs.map((cred) => ({
        cred,
        def: getProtocolDefinition(cred.protocol),
        rotation: computeCredentialRotationHealth(cred),
        boundAssets: boundAssetsByCredId.get(cred.id) ?? [],
      })),
    [workspace.credentialRefs, boundAssetsByCredId]
  );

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
    };

    for (const row of enrichedCreds) {
      byCategory[row.def.category] = (byCategory[row.def.category] || 0) + 1;
      if (row.rotation.status === 'Current' || row.rotation.status === 'Manual') currentCount++;
      else attentionCount++;
      if (row.def.securityPosture === 'Legacy') legacyCount++;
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
      if (
        rotationFilter === 'attention' &&
        rotation.status !== 'Due Soon' &&
        rotation.status !== 'Overdue' &&
        rotation.status !== 'Missing Secret'
      ) {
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

  const buildProtocolDefaults = (protocol: CredentialProtocol): Partial<CredentialFormState> => {
    const def = getProtocolDefinition(protocol);
    return {
      protocol,
      useTls: def.defaultTls,
      port: String(def.defaultTls && def.tlsPort ? def.tlsPort : def.defaultPort),
      assetTypes: [...def.compatibleAssetTypes],
      escalation: !def.supportsEscalation ? 'None' : protocol.startsWith('SSH') ? 'sudo' : 'None',
      ...(!def.supportsEndpointUrl ? { endpointUrl: '' } : {}),
    };
  };

  const openCreateForm = (initialProtocol: CredentialProtocol = 'WinRM / Kerberos') => {
    setForm({
      ...DEFAULT_FORM_STATE,
      ...buildProtocolDefaults(initialProtocol),
    });
    setFormOpen(true);
  };

  const openEditForm = (cr: CredentialRef) => {
    const def = getProtocolDefinition(cr.protocol);
    setForm({
      editingId: cr.id,
      savingForm: false,
      name: cr.name,
      description: cr.description || '',
      protocol: cr.protocol,
      username: cr.username || '',
      domain: cr.domain || '',
      useTls: cr.useTls ?? def.defaultTls,
      port: String(cr.port ?? (cr.useTls && def.tlsPort ? def.tlsPort : def.defaultPort)),
      escalation: cr.privilegeEscalation || 'None',
      snmpConfig: cr.snmpConfig || DEFAULT_FORM_STATE.snmpConfig,
      endpointUrl: cr.endpointUrl || '',
      scope: cr.scope,
      assetTypes: cr.targetAssetTypes || [...def.compatibleAssetTypes],
      rotationDays: cr.rotationIntervalDays ?? 90,
      autoBindOnSave: false,
      secrets: {},
    });
    setFormOpen(true);
  };

  const handleSaveForm = async () => {
    if (!form.name.trim()) {
      onNotify('Enter a credential profile name.', true);
      return;
    }
    const def = getProtocolDefinition(form.protocol);
    const portNum = Number(form.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      onNotify('Port must be a valid integer between 1 and 65535.', true);
      return;
    }

    setForm((prev) => ({ ...prev, savingForm: true }));
    try {
      const metadataPayload = {
        name: form.name.trim(),
        description: form.description.trim() || undefined,
        protocol: form.protocol,
        username: def.supportsUsername ? form.username.trim() || undefined : undefined,
        domain: def.supportsDomain ? form.domain.trim() || undefined : undefined,
        port: portNum,
        useTls: def.supportsTls ? form.useTls : false,
        privilegeEscalation: def.supportsEscalation ? form.escalation : undefined,
        snmpConfig: def.supportsSnmpConfig ? form.snmpConfig : undefined,
        endpointUrl: def.supportsEndpointUrl ? form.endpointUrl.trim() || undefined : undefined,
        scope: form.scope.trim() || 'Assigned Fleet Assets',
        targetAssetTypes: form.assetTypes,
        rotationIntervalDays: form.rotationDays,
      };

      if (form.editingId) {
        await api.updateCredentialRef(form.editingId, metadataPayload);
        onNotify(`Updated credential profile "${form.name.trim()}".`);
      } else {
        const cleanSecrets: Partial<VaultedSecretPayload> = {};
        for (const field of def.secretFields) {
          const val = form.secrets[field.key]?.trim();
          if (val) cleanSecrets[field.key] = val;
        }
        const bindAssetIds = form.autoBindOnSave
          ? workspace.assets
              .filter(
                (a) =>
                  !a.credentialRefId &&
                  doesAssetMatchCredential(a, {
                    protocol: form.protocol,
                    targetAssetTypes: form.assetTypes,
                    scope: form.scope,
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
            ? `Stored encrypted "${form.name.trim()}" in AES-256-GCM vault and bound ${bindAssetIds.length} matching asset(s).`
            : `Stored encrypted "${form.name.trim()}" in server-side AES-256-GCM vault.`
        );
      }
      setForm((prev) => ({ ...prev, secrets: {}, savingForm: false }));
      setFormOpen(false);
      await onRefreshWorkspace();
    } catch (err) {
      setForm((prev) => ({ ...prev, savingForm: false }));
      onNotify(err instanceof Error ? err.message : 'Unable to save credential profile', true);
    }
  };

  return (
    <div className="space-y-3">
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <StatCard label="Vaulted Profiles" labelClassName="text-xs font-medium text-slate-500" value={metrics.totalProfiles}
          subtext={`${metrics.byCategory['Windows / AD']} Win/AD · ${metrics.byCategory['Linux / Unix']} Linux · ${metrics.byCategory['Network / SNMP'] + metrics.byCategory['API & Cloud']} Net/API`} />
        <StatCard label="Fleet Asset Coverage" labelClassName="text-xs font-medium text-slate-500" value={`${metrics.coveragePct}%`}
          subtext={`${metrics.totalBoundAssets} / ${metrics.totalAssets} assets assigned a credential`} />
        <StatCard label="Rotation Health" labelClassName="text-xs font-medium text-slate-500"
          value={metrics.attentionCount === 0 ? 'Compliant' : `${metrics.attentionCount} Due`}
          valueClassName={metrics.attentionCount > 0 ? 'text-amber-700' : 'text-emerald-700'}
          subtext={`${metrics.currentCount} current · ${metrics.attentionCount} due soon or overdue`} />
        <StatCard label="Vault Encryption & Posture" labelClassName="text-xs font-medium text-slate-500"
          value="AES-256-GCM" valueClassName="text-slate-900 font-mono"
          subtextClassName={metrics.legacyCount > 0 ? 'text-amber-700' : 'text-emerald-700'}
          subtext={metrics.legacyCount > 0 ? `${metrics.legacyCount} legacy protocol profile(s) flagged` : 'All profiles use encrypted transport'} />
      </section>

      <SectionTabs
        ariaLabel="Credential Manager views"
        active={subTab}
        onChange={setSubTab}
        tabs={[
          { id: 'vault', label: 'Credential Vault', count: workspace.credentialRefs.length },
          { id: 'matrix', label: 'Supported Protocols', count: CREDENTIAL_PROTOCOL_CATALOG.length },
        ]}
      />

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
                            ? 'Add Domain User / Password, WinRM / Kerberos, SSH Ed25519 keys, SNMPv3, or Vendor API Token credentials to authenticate scans and patching.'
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
                              {cred.useTls ? ' · TLS' : ''} · {def.category}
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
                              onClick={() => setAssignTarget(cred)}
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
                              Rotated {formatShortDate(cred.rotatedAt)} ·{' '}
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
                                      onNotify(`Deleted credential "${cred.name}"${res.clearedAssets ? ` and unlinked ${res.clearedAssets} asset(s)` : ''}.`);
                                    } catch (err) {
                                      onNotify(err instanceof Error ? err.message : 'Delete failed', true);
                                    }
                                  }}
                                  className="px-2.5 py-1 rounded bg-red-700 text-white text-[11px] font-medium hover:bg-red-800"
                                >
                                  Confirm Delete
                                </button>
                                <button type="button" onClick={() => setConfirmDeleteId(null)} className="px-2 py-1 text-[11px] text-slate-600 hover:text-slate-900">
                                  Cancel
                                </button>
                              </div>
                            ) : (
                              <div className="inline-flex items-center gap-1">
                                {canOperate && (
                                  <>
                                    <button type="button" onClick={() => setTestTarget(cred)} title="Verify vault integrity & test protocol connectivity"
                                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-emerald-200 bg-white text-emerald-700 hover:bg-emerald-50 text-[11px] font-medium">
                                      <ShieldCheck className="w-3 h-3" /><span>Test</span>
                                    </button>
                                    <button type="button" onClick={() => setAssignTarget(cred)} title="Assign credential to assets"
                                      className="px-2 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 text-[11px] font-medium">
                                      Bind
                                    </button>
                                  </>
                                )}
                                {isAdmin && (
                                  <>
                                    <button type="button" onClick={() => setRotateTarget(cred)} title="Rotate vaulted secret"
                                      className="inline-flex items-center gap-1 px-2 py-1 rounded border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 text-[11px] font-medium">
                                      <RefreshCw className="w-3 h-3" /><span>Rotate</span>
                                    </button>
                                    <button type="button" onClick={() => openEditForm(cred)} title="Edit profile metadata"
                                      className="p-1.5 rounded border border-slate-300 bg-white text-slate-600 hover:bg-slate-50">
                                      <Edit3 className="w-3 h-3" />
                                    </button>
                                    <button type="button" onClick={() => setConfirmDeleteId(cred.id)} title="Delete credential"
                                      className="p-1.5 rounded border border-red-200 bg-white text-red-700 hover:bg-red-50">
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
                        <div className="text-[11px] text-slate-500 mt-0.5 max-w-xs">{p.description}</div>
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

      {formOpen && (
        <CredentialFormDrawer
          form={form}
          onChange={(patch) => setForm((prev) => ({ ...prev, ...patch }))}
          onProtocolChange={(protocol) =>
            setForm((prev) => ({ ...prev, ...buildProtocolDefaults(protocol) }))
          }
          onClose={() => {
            setForm((prev) => ({ ...prev, secrets: {} }));
            setFormOpen(false);
          }}
          onSave={handleSaveForm}
        />
      )}

      {rotateTarget && (
        <RotateCredentialModal
          target={rotateTarget}
          onClose={() => setRotateTarget(null)}
          onRefreshWorkspace={onRefreshWorkspace}
          onNotify={onNotify}
        />
      )}

      {testTarget && (() => {
        const def = getProtocolDefinition(testTarget.protocol);
        const bound = boundAssetsByCredId.get(testTarget.id) ?? [];
        const initPort = String(
          testTarget.port ?? (testTarget.useTls && def.tlsPort ? def.tlsPort : def.defaultPort)
        );
        return (
          <TestCredentialModal
            target={testTarget}
            assets={workspace.assets}
            initialAssetId={bound[0]?.id || ''}
            initialPort={initPort}
            onClose={() => setTestTarget(null)}
            onRefreshWorkspace={onRefreshWorkspace}
          />
        );
      })()}

      {assignTarget && (
        <AssignAssetsModal
          target={assignTarget}
          workspace={workspace}
          initialSelectedIds={
            new Set((boundAssetsByCredId.get(assignTarget.id) ?? []).map((a) => a.id))
          }
          onClose={() => setAssignTarget(null)}
          onRefreshWorkspace={onRefreshWorkspace}
          onNotify={onNotify}
        />
      )}
    </div>
  );
}
