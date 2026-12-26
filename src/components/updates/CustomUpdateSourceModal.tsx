import type React from 'react';
import {
  UPDATE_SOURCE_CATEGORIES,
  type CustomUpdateSource,
  type UpdateSourceCategoryId,
  type UpdateSourceProtocol,
} from '../../../shared/update-sources/index.ts';
import { ModalShell } from '../ui/ModalShell.tsx';

export function CustomUpdateSourceModal({
  editingSource,
  saving,
  formError,
  formLabel,
  formCategory,
  formProtocol,
  formHost,
  formUrl,
  formDescription,
  formAllowBinary,
  onLabelChange,
  onCategoryChange,
  onProtocolChange,
  onHostChange,
  onUrlChange,
  onDescriptionChange,
  onAllowBinaryChange,
  onSubmit,
  onClose,
}: {
  editingSource: CustomUpdateSource | null;
  saving: boolean;
  formError: string | null;
  formLabel: string;
  formCategory: UpdateSourceCategoryId;
  formProtocol: UpdateSourceProtocol;
  formHost: string;
  formUrl: string;
  formDescription: string;
  formAllowBinary: boolean;
  onLabelChange: (v: string) => void;
  onCategoryChange: (v: UpdateSourceCategoryId) => void;
  onProtocolChange: (v: UpdateSourceProtocol) => void;
  onHostChange: (v: string) => void;
  onUrlChange: (v: string) => void;
  onDescriptionChange: (v: string) => void;
  onAllowBinaryChange: (v: boolean) => void;
  onSubmit: (e: React.FormEvent) => void;
  onClose: () => void;
}) {
  return (
    <ModalShell
      titleId="custom-update-source-title"
      title={editingSource ? 'Edit Custom Update Source' : 'Add Custom Update Source'}
      subtitle="Add an approved vendor download host or internal allowlist domain (HTTPS only)."
      onClose={onClose}
      footer={
        <>
          <button
            type="button"
            onClick={onClose}
            className="px-3 py-1.5 rounded-md border border-slate-300 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            form="custom-update-source-form"
            disabled={saving}
            className="px-3 py-1.5 rounded-md bg-blue-700 text-white text-xs font-medium hover:bg-blue-800 disabled:opacity-50"
          >
            {saving ? 'Saving…' : editingSource ? 'Save Changes' : 'Add Source'}
          </button>
        </>
      }
    >
      <form id="custom-update-source-form" onSubmit={onSubmit} className="space-y-3">
        {formError && (
          <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-xs text-red-700">
            {formError}
          </div>
        )}

        <div className="space-y-1">
          <label htmlFor="cus-label" className="block text-[11px] font-medium text-slate-700">Source Name</label>
          <input
            id="cus-label"
            type="text"
            value={formLabel}
            onChange={(e) => onLabelChange(e.target.value)}
            placeholder="e.g., Dell Command Update Catalog"
            className="w-full px-3 py-1.5 rounded-md border border-slate-300 text-xs text-slate-900"
          />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div className="space-y-1">
            <label htmlFor="cus-category" className="block text-[11px] font-medium text-slate-700">Category</label>
            <select
              id="cus-category"
              value={formCategory}
              onChange={(e) => onCategoryChange(e.target.value as UpdateSourceCategoryId)}
              className="w-full px-2.5 py-1.5 rounded-md border border-slate-300 text-xs text-slate-900 bg-white"
            >
              {UPDATE_SOURCE_CATEGORIES.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.shortTitle}
                </option>
              ))}
            </select>
          </div>
          <div className="space-y-1">
            <label htmlFor="cus-protocol" className="block text-[11px] font-medium text-slate-700">Protocol</label>
            <select
              id="cus-protocol"
              value={formProtocol}
              onChange={(e) => onProtocolChange(e.target.value as UpdateSourceProtocol)}
              className="w-full px-2.5 py-1.5 rounded-md border border-slate-300 text-xs text-slate-900 bg-white"
            >
              <option value="HTTPS">HTTPS</option>
              <option value="API">API</option>
              <option value="HTTP/HTTPS">HTTP/HTTPS</option>
            </select>
          </div>
        </div>

        <div className="space-y-1">
          <label htmlFor="cus-host" className="block text-[11px] font-medium text-slate-700">
            Host Pattern (domain or *.wildcard)
          </label>
          <input
            id="cus-host"
            type="text"
            value={formHost}
            onChange={(e) => onHostChange(e.target.value)}
            placeholder="e.g., downloads.dell.com or *.vendorcdn.com"
            className="w-full px-3 py-1.5 rounded-md border border-slate-300 font-mono text-xs text-slate-900"
          />
        </div>

        <div className="space-y-1">
          <label htmlFor="cus-url" className="block text-[11px] font-medium text-slate-700">
            Direct HTTPS URL (optional, used for link checks)
          </label>
          <input
            id="cus-url"
            type="url"
            value={formUrl}
            onChange={(e) => onUrlChange(e.target.value)}
            placeholder="https://downloads.vendor.com/catalog"
            className="w-full px-3 py-1.5 rounded-md border border-slate-300 font-mono text-xs text-slate-900"
          />
        </div>

        <div className="space-y-1">
          <label htmlFor="cus-desc" className="block text-[11px] font-medium text-slate-700">
            Description / Purpose
          </label>
          <textarea
            id="cus-desc"
            rows={2}
            value={formDescription}
            onChange={(e) => onDescriptionChange(e.target.value)}
            placeholder="Explain what patches or firmware packages come from this source."
            className="w-full px-3 py-1.5 rounded-md border border-slate-300 text-xs text-slate-900"
          />
        </div>

        <label className="flex items-start gap-2 cursor-pointer pt-1">
          <input
            type="checkbox"
            checked={formAllowBinary}
            onChange={(e) => onAllowBinaryChange(e.target.checked)}
            className="mt-0.5 rounded border-slate-300 text-blue-700"
          />
          <span className="text-[11px] text-slate-700">
            Allow this domain in binary patch download allowlist checks
          </span>
        </label>
      </form>
    </ModalShell>
  );
}
