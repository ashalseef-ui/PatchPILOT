import { findMatchingStagedPatch } from '../../shared/patchRepoUtils.ts';
import type { StagedPatchFile, UpdateItem } from '../../shared/types/index.ts';
import { api } from '../api.ts';

/**
 * Re-scans local patch storage before triggering a download so already-staged
 * installers are skipped consistently across all download buttons.
 */
export async function runPrecheckedPatchCollect(opts: {
  targetIds: string[];
  updates: UpdateItem[];
  categoryLabel: string;
  onCollect: (updateIds?: string[], categoryLabel?: string) => Promise<void>;
  onStartPrecheck: () => void;
  onFinishPrecheck: () => void;
  onFinish: () => void;
  loadStagedFiles?: () => Promise<StagedPatchFile[]>;
  onAllAlreadyStaged?: () => void;
}): Promise<void> {
  const {
    targetIds,
    updates,
    categoryLabel,
    onCollect,
    onStartPrecheck,
    onFinishPrecheck,
    onFinish,
    loadStagedFiles,
    onAllAlreadyStaged,
  } = opts;

  if (targetIds.length === 0) return;

  onStartPrecheck();
  try {
    const stagedPatches = loadStagedFiles
      ? await loadStagedFiles()
      : (await api.scanPatchRepo()).stagedPatches;

    const remaining = targetIds.filter((id) => {
      const upd = updates.find((u) => u.id === id);
      return !findMatchingStagedPatch(stagedPatches, upd ?? { id });
    });

    if (remaining.length === 0 && onAllAlreadyStaged) {
      onAllAlreadyStaged();
      return;
    }

    onFinishPrecheck();
    await onCollect(remaining.length > 0 ? remaining : targetIds, categoryLabel);
  } finally {
    onFinishPrecheck();
    onFinish();
  }
}
