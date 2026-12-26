import { Plus, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import {
  CREDENTIAL_CATEGORIES,
  CREDENTIAL_PROTOCOL_CATALOG,
  computeCredentialRotationHealth,
  doesAssetMatchCredential,
  getProtocolDefinition,
  type VaultedSecretPayload,
} from '../../../shared/credentials.ts';
import type { CredentialCategory, CredentialProtocol, CredentialRef } from '../../../shared/types/index.ts';
import { api, type WorkspacePayload } from '../../api.ts';
import {
  AssignAssetsModal,
  RotateCredentialModal,
  TestCredentialModal,
} from './CredentialActionModals.tsx';
import {
  CredentialFormDrawer,
  type CredentialFormState,
} from './CredentialFormDrawer.tsx';
import {
  CredentialsVaultTable,
  type EnrichedCredentialRow,
} from './CredentialsVaultTable.tsx';
import { ProtocolsMatrixTable } from './ProtocolsMatrixTable.tsx';

type RotationFilter = 'all' | 'healthy' | 'attention' | 'legacy' | 'unassigned';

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

  const enrichedCreds = useMemo<EnrichedCredentialRow[]>(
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

    let attentionCount = 0;
    let legacyCount = 0;

    for (const row of enrichedCreds) {
      if (row.rotation.status !== 'Current' && row.rotation.status !== 'Manual') {
        attentionCount++;
      }
      if (row.def.securityPosture === 'Legacy') legacyCount++;
    }

    return {
      totalProfiles,
      totalBoundAssets,
      totalAssets,
      coveragePct,
      attentionCount,
      legacyCount,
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

  const openCreateForm = (initialProtocol: CredentialProtocol = 'Domain User / Password') => {
    setForm({ ...DEFAULT_FORM_STATE, ...buildProtocolDefaults(initialProtocol) });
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

  const handleDeleteCredential = async (cred: CredentialRef) => {
    try {
      const res = await api.deleteCredentialRef(cred.id);
      setConfirmDeleteId(null);
      await onRefreshWorkspace();
      onNotify(
        `Deleted credential "${cred.name}"${res.clearedAssets ? ` and unlinked ${res.clearedAssets} asset(s)` : ''}.`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Delete failed', true);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 tabular-nums">
          <span>
            <strong className="font-semibold text-slate-900">{metrics.totalProfiles}</strong> profile{metrics.totalProfiles === 1 ? '' : 's'}
          </span>
          <span aria-hidden="true" className="text-slate-300">·</span>
          <span>
            {metrics.totalBoundAssets}/{metrics.totalAssets} assets assigned ({metrics.coveragePct}%)
          </span>
          {metrics.attentionCount > 0 && (
            <>
              <span aria-hidden="true" className="text-slate-300">·</span>
              <span className="text-amber-700 font-medium">{metrics.attentionCount} rotation due</span>
            </>
          )}
          {metrics.legacyCount > 0 && (
            <>
              <span aria-hidden="true" className="text-slate-300">·</span>
              <span className="text-amber-700 font-medium">{metrics.legacyCount} legacy</span>
            </>
          )}
        </div>
        <button
          type="button"
          onClick={() => setSubTab((t) => (t === 'vault' ? 'matrix' : 'vault'))}
          className="text-xs font-medium text-blue-700 hover:underline whitespace-nowrap"
        >
          {subTab === 'vault'
            ? `View Supported Protocols (${CREDENTIAL_PROTOCOL_CATALOG.length})`
            : 'Back to Credential Vault'}
        </button>
      </div>

      <section className="rounded-lg border border-slate-200 bg-white p-3 sm:p-3.5 space-y-3">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <div className="relative w-full sm:w-64 lg:w-72">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={
                  subTab === 'vault'
                    ? 'Search name, username, protocol…'
                    : 'Search protocol, port, asset type…'
                }
                className="pl-8 pr-3 py-1.5 rounded-lg border border-slate-300 text-xs w-full"
              />
            </div>

            {subTab === 'matrix' && (
              <select
                aria-label="Filter by protocol category"
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value as 'ALL' | CredentialCategory)}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs"
              >
                <option value="ALL">All Categories</option>
                {CREDENTIAL_CATEGORIES.map((cat) => (
                  <option key={cat} value={cat}>
                    {cat}
                  </option>
                ))}
              </select>
            )}

            {subTab === 'vault' && workspace.credentialRefs.length > 3 && (
              <div className="inline-flex flex-wrap items-center rounded-lg bg-slate-100 p-0.5 text-xs max-w-full">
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
              onClick={() => openCreateForm()}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-blue-700 text-white text-xs font-semibold hover:bg-blue-800 whitespace-nowrap shrink-0 self-start xl:self-auto"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>New Credential</span>
            </button>
          )}
        </div>

        {subTab === 'vault' ? (
          <CredentialsVaultTable
            rows={filteredCreds}
            totalCredentialCount={workspace.credentialRefs.length}
            isAdmin={isAdmin}
            canOperate={canOperate}
            confirmDeleteId={confirmDeleteId}
            onSetConfirmDeleteId={setConfirmDeleteId}
            onCreateFirst={() => openCreateForm()}
            onTest={setTestTarget}
            onAssign={setAssignTarget}
            onRotate={setRotateTarget}
            onEdit={openEditForm}
            onDelete={handleDeleteCredential}
          />
        ) : (
          <ProtocolsMatrixTable
            protocols={filteredProtocols}
            isAdmin={isAdmin}
            onUseProtocol={(protocol) => {
              setSubTab('vault');
              openCreateForm(protocol);
            }}
          />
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
