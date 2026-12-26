import { useEffect, useState } from 'react';
import type { Asset, CredentialRef, Criticality, EnvironmentType } from '../../../../shared/types/index.ts';

export function AssetMetadataEditor({
  asset,
  existingGroups,
  existingSubGroups = [],
  credentialRefs = [],
  onSave,
}: {
  asset: Asset;
  existingGroups: string[];
  existingSubGroups?: string[];
  credentialRefs?: CredentialRef[];
  onSave: (patch: {
    groupTag?: string;
    subGroupTag?: string;
    site?: string;
    department?: string;
    owner?: string;
    environment?: EnvironmentType;
    criticality?: Criticality;
    tags?: string[];
    internetFacing?: boolean;
    credentialRefId?: string | null;
    warrantyEndDate?: string | null;
    purchaseDate?: string | null;
    eolDate?: string | null;
  }) => Promise<void>;
}) {
  const [groupTag, setGroupTag] = useState(asset.groupTag || '');
  const [subGroupTag, setSubGroupTag] = useState(asset.subGroupTag || '');
  const [site, setSite] = useState(asset.site);
  const [department, setDepartment] = useState(asset.department);
  const [owner, setOwner] = useState(asset.owner);
  const [environment, setEnvironment] = useState<EnvironmentType>(asset.environment);
  const [criticality, setCriticality] = useState<Criticality>(asset.criticality);
  const [tagsText, setTagsText] = useState((asset.tags || []).join(', '));
  const [internetFacing, setInternetFacing] = useState(Boolean(asset.internetFacing));
  const [credentialRefId, setCredentialRefId] = useState(asset.credentialRefId || '');
  const [purchaseDate, setPurchaseDate] = useState(asset.purchaseDate || '');
  const [warrantyEndDate, setWarrantyEndDate] = useState(asset.warrantyEndDate || '');
  const [eolDate, setEolDate] = useState(asset.eolDate || '');
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setCredentialRefId(asset.credentialRefId || '');
  }, [asset.credentialRefId]);

  return (
    <section className="rounded-lg border border-slate-200 p-4 space-y-3 text-xs bg-white">
      <div className="font-semibold text-slate-900">Asset Grouping &amp; Classification (Inventory Only)</div>
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Asset Group</label>
          <input list="drawer-group-list" value={groupTag} onChange={(e) => setGroupTag(e.target.value)} placeholder="e.g. Workstations" className="w-full rounded border border-slate-300 px-2.5 py-1.5" />
          <datalist id="drawer-group-list">{existingGroups.map((g) => <option key={g} value={g} />)}</datalist>
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Sub-Group</label>
          <input list="drawer-subgroup-list" value={subGroupTag} onChange={(e) => setSubGroupTag(e.target.value)} placeholder="e.g. Finance / Win11" className="w-full rounded border border-slate-300 px-2.5 py-1.5" />
          <datalist id="drawer-subgroup-list">{existingSubGroups.map((sg) => <option key={sg} value={sg} />)}</datalist>
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Site</label>
          <input value={site} onChange={(e) => setSite(e.target.value)} className="w-full rounded border border-slate-300 px-2.5 py-1.5" />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Department</label>
          <input value={department} onChange={(e) => setDepartment(e.target.value)} className="w-full rounded border border-slate-300 px-2.5 py-1.5" />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Owner</label>
          <input value={owner} onChange={(e) => setOwner(e.target.value)} className="w-full rounded border border-slate-300 px-2.5 py-1.5" />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Environment</label>
          <select value={environment} onChange={(e) => setEnvironment(e.target.value as EnvironmentType)} className="w-full rounded border border-slate-300 px-2.5 py-1.5 bg-white">
            {(['Production', 'Staging', 'Corporate', 'Lab'] as const).map((v) => <option key={v} value={v}>{v}</option>)}
          </select>
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Criticality</label>
          <select value={criticality} onChange={(e) => setCriticality(e.target.value as Criticality)} className="w-full rounded border border-slate-300 px-2.5 py-1.5 bg-white">
            {(['Critical', 'High', 'Medium', 'Low'] as const).map((v) => <option key={v} value={v}>{v}</option>)}
          </select>
        </div>
        <div className="sm:col-span-2">
          <label className="block text-[11px] text-slate-500 mb-1">Bound Credential Profile (Vault Ref)</label>
          <select value={credentialRefId} onChange={(e) => setCredentialRefId(e.target.value)} className="w-full rounded border border-slate-300 px-2.5 py-1.5 bg-white">
            <option value="">Unassigned (use discovery defaults)</option>
            {credentialRefs.map((cr) => (
              <option key={cr.id} value={cr.id}>{cr.name} — {cr.protocol}{cr.username ? ` (${cr.username})` : ''}</option>
            ))}
          </select>
          {credentialRefs.length > 0 && !credentialRefId && (
            <p className="text-[11px] text-slate-500 mt-1 tabular-nums">
              {credentialRefs.length} credential{credentialRefs.length === 1 ? '' : 's'} available in the vault — select one above and click Save to bind this device.
            </p>
          )}
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Purchase Date</label>
          <input
            type="date"
            aria-label="Purchase Date"
            value={purchaseDate}
            onChange={(e) => setPurchaseDate(e.target.value)}
            className="w-full font-mono rounded border border-slate-300 px-2.5 py-1.5 bg-white"
          />
        </div>
        <div>
          <label className="block text-[11px] text-slate-500 mb-1">Warranty End Date</label>
          <input
            type="date"
            aria-label="Warranty End Date"
            value={warrantyEndDate}
            onChange={(e) => setWarrantyEndDate(e.target.value)}
            className="w-full font-mono rounded border border-slate-300 px-2.5 py-1.5 bg-white"
          />
        </div>
        <div className="sm:col-span-2">
          <label className="block text-[11px] text-slate-500 mb-1">OS / Firmware End-of-Life Date</label>
          <input
            type="date"
            aria-label="OS End-of-Life Date"
            value={eolDate}
            onChange={(e) => setEolDate(e.target.value)}
            className="w-full sm:w-1/2 font-mono rounded border border-slate-300 px-2.5 py-1.5 bg-white"
          />
        </div>
        <div className="sm:col-span-2">
          <label className="block text-[11px] text-slate-500 mb-1">Tags (comma-separated)</label>
          <input value={tagsText} onChange={(e) => setTagsText(e.target.value)} placeholder="e.g. floor-2, finance, windows-11" className="w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono" />
        </div>
        <label className="sm:col-span-2 flex items-center gap-2 rounded border border-slate-200 px-2.5 py-2 bg-slate-50 cursor-pointer">
          <input type="checkbox" checked={internetFacing} onChange={(e) => setInternetFacing(e.target.checked)} />
          <span className="text-slate-800">
            <span className="font-medium">Internet-Facing / DMZ Exposure</span>
            <span className="text-slate-500 ml-1">— adds +4 priority risk weight when exposed to open CVEs</span>
          </span>
        </label>
      </div>
      <div className="flex justify-end">
        <button
          disabled={saving}
          onClick={async () => {
            setSaving(true);
            try {
              await onSave({
                groupTag: groupTag.trim(),
                subGroupTag: subGroupTag.trim(),
                site: site.trim(),
                department: department.trim(),
                owner: owner.trim(),
                environment,
                criticality,
                internetFacing,
                credentialRefId: credentialRefId || null,
                purchaseDate: purchaseDate || null,
                warrantyEndDate: warrantyEndDate || null,
                eolDate: eolDate || null,
                tags: tagsText.split(',').map((t) => t.trim()).filter(Boolean),
              });
            } finally {
              setSaving(false);
            }
          }}
          className="px-3.5 py-1.5 rounded-lg bg-blue-700 text-white font-medium hover:bg-blue-800 disabled:opacity-50"
        >
          {saving ? 'Saving...' : 'Save Grouping & Metadata'}
        </button>
      </div>
    </section>
  );
}
