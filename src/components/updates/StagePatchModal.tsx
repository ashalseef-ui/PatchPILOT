import { useEffect, useState } from 'react';
import type { UpdateItem } from '../../../shared/types/index.ts';
import { formatByteSize } from '../../../shared/patchRepoUtils.ts';
import { useDialogA11y } from '../../hooks/useDialogA11y.ts';

function readFileBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error('Failed to read selected file.'));
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const commaIdx = result.indexOf(',');
      resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
    };
    reader.readAsDataURL(file);
  });
}

export function StagePatchModal({
  open,
  preselectedUpdateId,
  updates,
  repoBusy,
  setRepoBusy,
  onClose,
  onStagePatchFile,
  onCollectPatchFromUrl,
}: {
  open: boolean;
  preselectedUpdateId: string;
  updates: UpdateItem[];
  repoBusy: 'scan' | 'collect' | 'stage' | 'config' | null;
  setRepoBusy: (busy: 'scan' | 'collect' | 'stage' | 'config' | null) => void;
  onClose: () => void;
  onStagePatchFile: (payload: {
    filename: string;
    contentBase64: string;
    updateId?: string | null;
    expectedSha256?: string;
  }) => Promise<void>;
  onCollectPatchFromUrl: (payload: {
    url: string;
    updateId?: string | null;
    filename?: string;
    expectedSha256?: string;
  }) => Promise<boolean | void>;
}) {
  const [stageMode, setStageMode] = useState<'file' | 'url'>('file');
  const [stageUpdateId, setStageUpdateId] = useState('');
  const [stageUrl, setStageUrl] = useState('');
  const [stageFilename, setStageFilename] = useState('');
  const [stageExpectedSha, setStageExpectedSha] = useState('');
  const [stageFileObj, setStageFileObj] = useState<File | null>(null);
  const [stageFormError, setStageFormError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    const matched = preselectedUpdateId
      ? updates.find((u) => u.id === preselectedUpdateId)
      : undefined;
    setStageUpdateId(preselectedUpdateId);
    setStageUrl(matched?.downloadUrl || '');
    setStageFilename('');
    setStageExpectedSha(matched?.expectedSha256 || '');
    setStageMode(matched?.downloadUrl ? 'url' : 'file');
    setStageFileObj(null);
    setStageFormError(null);
  }, [open, preselectedUpdateId, updates]);

  useDialogA11y(open, onClose, { disabled: repoBusy === 'stage' });

  if (!open) return null;

  const handleStageSubmit = async () => {
    setStageFormError(null);
    const linkedId = stageUpdateId || null;
    const expectedSha = stageExpectedSha.trim() || undefined;

    if (stageMode === 'file') {
      if (!stageFileObj) {
        setStageFormError('Choose a patch/installer file to stage.');
        return;
      }
      if (stageFileObj.size > 25 * 1024 * 1024) {
        setStageFormError(
          'Browser upload limit is 25 MB. For larger ISOs/packages, copy them directly into the local repository folder and click Scan Local Folder.'
        );
        return;
      }
      setRepoBusy('stage');
      try {
        const contentBase64 = await readFileBase64(stageFileObj);
        await onStagePatchFile({
          filename: stageFileObj.name,
          contentBase64,
          updateId: linkedId,
          expectedSha256: expectedSha,
        });
        onClose();
      } catch (err) {
        setStageFormError(err instanceof Error ? err.message : 'Staging failed');
      } finally {
        setRepoBusy(null);
      }
      return;
    }

    if (!stageUrl.trim()) {
      setStageFormError('Enter an HTTPS vendor package URL.');
      return;
    }
    setRepoBusy('stage');
    try {
      const result = await onCollectPatchFromUrl({
        url: stageUrl.trim(),
        updateId: linkedId,
        filename: stageFilename.trim() || undefined,
        expectedSha256: expectedSha,
      });
      if (result !== false) onClose();
    } catch (err) {
      setStageFormError(err instanceof Error ? err.message : 'Download failed');
    } finally {
      setRepoBusy(null);
    }
  };

  return (
    <div
      onClick={(e) => {
        if (e.target === e.currentTarget && repoBusy !== 'stage') onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="stage-patch-modal-title"
        className="w-full max-w-md rounded-lg bg-white border border-slate-200 p-4 space-y-3 shadow-xl text-xs"
      >
        <h3 id="stage-patch-modal-title" className="text-base font-semibold text-slate-900">
          Stage Patch to Central Local Storage
        </h3>
        <div className="grid grid-cols-2 gap-2">
          <button
            type="button"
            onClick={() => {
              setStageMode('file');
              setStageFormError(null);
            }}
            className={`px-3 py-2 rounded-lg border font-medium ${
              stageMode === 'file'
                ? 'border-blue-600 bg-blue-50 text-blue-800'
                : 'border-slate-300 bg-white text-slate-700'
            }`}
          >
            Upload Local File
          </button>
          <button
            type="button"
            onClick={() => {
              setStageMode('url');
              setStageFormError(null);
            }}
            className={`px-3 py-2 rounded-lg border font-medium ${
              stageMode === 'url'
                ? 'border-blue-600 bg-blue-50 text-blue-800'
                : 'border-slate-300 bg-white text-slate-700'
            }`}
          >
            Fetch HTTPS URL
          </button>
        </div>

        <div>
          <label htmlFor="stage-patch-update" className="block font-medium text-slate-700 mb-1">
            Link to Advisory / Update (optional)
          </label>
          <select
            id="stage-patch-update"
            value={stageUpdateId}
            onChange={(e) => setStageUpdateId(e.target.value)}
            className="w-full rounded-lg border border-slate-300 px-2.5 py-2 bg-white"
          >
            <option value="">Auto-match by filename</option>
            {updates.map((u) => (
              <option key={u.id} value={u.id}>
                {u.externalId} — {u.title}
              </option>
            ))}
          </select>
        </div>

        {stageMode === 'file' ? (
          <div>
            <label htmlFor="stage-patch-file" className="block font-medium text-slate-700 mb-1">
              Windows Installer / Package (.msu, .cab, .msi, .exe, .msix, .zip, .bin)
            </label>
            <input
              id="stage-patch-file"
              type="file"
              onChange={(e) => {
                setStageFileObj(e.target.files?.[0] ?? null);
                setStageFormError(null);
              }}
              className="w-full rounded-lg border border-slate-300 px-2.5 py-2 bg-white"
            />
            {stageFileObj && (
              <div className="mt-1 font-mono text-[11px] text-slate-600">
                Selected: {stageFileObj.name} ({formatByteSize(stageFileObj.size)})
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-2.5">
            <div>
              <label htmlFor="stage-patch-url" className="block font-medium text-slate-700 mb-1">
                Verified Vendor HTTPS URL (saved on linked update for auto-download)
              </label>
              <input
                id="stage-patch-url"
                type="url"
                value={stageUrl}
                onChange={(e) => setStageUrl(e.target.value)}
                placeholder="https://download.vendor.com/patches/update-x64.msu"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
              />
            </div>
            <div>
              <label htmlFor="stage-patch-filename" className="block font-medium text-slate-700 mb-1">
                Save As Filename (optional)
              </label>
              <input
                id="stage-patch-filename"
                type="text"
                value={stageFilename}
                onChange={(e) => setStageFilename(e.target.value)}
                placeholder="Defaults to URL filename"
                className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
              />
            </div>
          </div>
        )}

        <div>
          <label htmlFor="stage-patch-sha" className="block font-medium text-slate-700 mb-1">
            Expected SHA-256 Checksum (optional)
          </label>
          <input
            id="stage-patch-sha"
            type="text"
            value={stageExpectedSha}
            onChange={(e) => setStageExpectedSha(e.target.value)}
            placeholder="64-character hex digest for strict verification"
            className="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono"
          />
        </div>

        {stageFormError && (
          <div role="alert" className="rounded border border-red-200 bg-red-50 px-3 py-2 text-red-900">
            {stageFormError}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            disabled={repoBusy === 'stage'}
            onClick={onClose}
            className="px-3.5 py-2 rounded-lg border border-slate-300 text-slate-700"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={repoBusy === 'stage'}
            onClick={handleStageSubmit}
            className="px-4 py-2 font-medium rounded-lg bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-45"
          >
            {repoBusy === 'stage'
              ? 'Staging...'
              : stageMode === 'file'
                ? 'Upload & Verify'
                : 'Download & Verify'}
          </button>
        </div>
      </div>
    </div>
  );
}
